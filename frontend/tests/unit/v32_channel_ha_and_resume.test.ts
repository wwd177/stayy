import { webcrypto } from 'node:crypto';
import { DecompressionStream as NodeDecompressionStream } from 'node:stream/web';
import { gzipSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveRemoteHostEndpoint } from '../../src/net/beacon';
import {
  clearEndpointFailure,
  collectHostCandidates,
  isEndpointCoolingDown,
  markEndpointFailure,
  resetEndpointCooldowns,
  resolveTwoPhaseEndpoint,
} from '../../src/net/connector';
import {
  bindSocketEvents,
  computeAdaptivePongWaitMs,
  computeReconnectDelayMs,
  decompressStgzFrame,
  handleNetworkChange,
  isStgzFrame,
} from '../../src/net/ws-client';
import { getHostProfile, upsertHostProfile } from '../../src/state/host-store';
import { actions, state } from '../../src/state/store';
import type { BeaconEnvelope, DecryptedBeaconPayload } from '../../src/types/protocol';

if (!globalThis.window.crypto?.subtle) {
  Object.defineProperty(globalThis.window, 'crypto', {
    value: webcrypto,
    configurable: true,
  });
}

if (typeof globalThis.DecompressionStream !== 'function') {
  Object.defineProperty(globalThis, 'DecompressionStream', {
    value: NodeDecompressionStream,
    configurable: true,
  });
}

function bytesToB64u(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

async function encryptBeaconEnvelope(
  payload: DecryptedBeaconPayload,
  secretToken: string,
  iter = 1000
): Promise<BeaconEnvelope> {
  const salt = new Uint8Array(16).map((_, idx) => idx + 9);
  const nonce = new Uint8Array(16).map((_, idx) => idx + 31);
  const pt = new TextEncoder().encode(JSON.stringify(payload));
  const baseKey = await webcrypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secretToken.trim()),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const derived = new Uint8Array(
    await webcrypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, baseKey, 512)
  );
  const encKey = await webcrypto.subtle.importKey('raw', derived.slice(0, 32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const macKey = await webcrypto.subtle.importKey('raw', derived.slice(32, 64), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const ct = new Uint8Array(pt.length);
  const blocks = Math.ceil(pt.length / 32);
  for (let idx = 0; idx < blocks; idx++) {
    const blkIn = new Uint8Array(20);
    blkIn.set(nonce, 0);
    new DataView(blkIn.buffer).setUint32(16, idx, false);
    const ks = new Uint8Array(await webcrypto.subtle.sign('HMAC', encKey, blkIn));
    const start = idx * 32;
    const end = Math.min(start + 32, pt.length);
    for (let j = start; j < end; j++) ct[j] = pt[j] ^ ks[j - start];
  }
  const tagPrefix = new TextEncoder().encode('STAYY-BEACON-V1');
  const macInput = new Uint8Array(tagPrefix.length + salt.length + nonce.length + ct.length);
  macInput.set(tagPrefix, 0);
  macInput.set(salt, tagPrefix.length);
  macInput.set(nonce, tagPrefix.length + salt.length);
  macInput.set(ct, tagPrefix.length + salt.length + nonce.length);
  const mac = new Uint8Array(await webcrypto.subtle.sign('HMAC', macKey, macInput));
  return {
    v: 1,
    iter,
    salt: bytesToB64u(salt),
    nonce: bytesToB64u(nonce),
    ct: bytesToB64u(ct),
    mac: bytesToB64u(mac),
  };
}

function makeStgzArrayBuffer(obj: Record<string, unknown>): ArrayBuffer {
  const gz = gzipSync(Buffer.from(JSON.stringify(obj), 'utf-8'));
  const out = new Uint8Array(4 + gz.byteLength);
  out.set([0x53, 0x54, 0x47, 0x5a], 0);
  out.set(gz, 4);
  return out.buffer;
}

describe('Stayy V3.2 dual-tunnel failover, STGZ ordering, ring-buffer resume & network change', () => {
  const origFetch = globalThis.fetch;

  beforeEach(() => {
    localStorage.clear();
    resetEndpointCooldowns();
    document.body.innerHTML =
      '<div id="netReconnPill"><span id="netReconnTxt"></span></div><div id="connDot"></div><div id="subInfo"></div><div id="chatScroll"><div id="row-existing">kept</div></div>';
    state.userDisconnected = false;
    state.wasHidden = false;
    state.wakeWatchdogActive = false;
    state.connectingBeacon = false;
    state.isStreaming = false;
    state.activeStreamMsgId = '';
    state.activeHostId = '';
    state.expectedHostId = '';
    state.activeSlot = '';
    state.activeConvId = '';
    state.activeConvStore = '';
    state.lastServerSeq = 0;
    state.lastServerBootId = '';
    state.ewmaRttMs = null;
    state.lastNetChangeProbeTs = 0;
    state.inboundSeq = 0;
    state.connEpoch = 1;
    state.pongWatchdog = null;
    state.reconnectTimer = null;
    state.ws = null;
    state.outboundQueue = [];
    state.streamBuffers.clear();
    state.renderedIds.clear();
    actions.refreshHeaderSubtitle = vi.fn();
    actions.renderAssistantHub = vi.fn();
    actions.renderActiveSlotsBanner = vi.fn();
    actions.syncAppChromeState = vi.fn();
    actions.renderHostSwitcher = vi.fn();
    actions.renderWsPickerTargets = vi.fn();
    actions.applySlotsOverview = vi.fn();
    actions.setStreamingState = vi.fn((val: boolean) => {
      state.isStreaming = val;
    });
    actions.ensureAssistantRow = vi.fn();
    actions.scheduleStreamRender = vi.fn();
    actions.clearOptimisticPlaceholder = vi.fn();
    actions.renderHistoryBatch = vi.fn();
    actions.restoreSlotDraft = vi.fn();
    actions.renderHeroDeck = vi.fn();
    actions.resetRenderedHistoryState = vi.fn();
    actions.syncDrawerCleanerBadge = vi.fn();
    actions.renderDeskMonitorBar = vi.fn();
    actions.renderDeskWindowsBar = vi.fn();
    actions.revokeDeskBlobUrl = vi.fn();
    actions.refreshVoiceUi = vi.fn();
    actions.closeAiCleanerModal = vi.fn();
    actions.closeSuperTeamsModal = vi.fn();
    actions.renderPendingAttachments = vi.fn();
    actions.refreshSendBtnVisual = vi.fn();
    actions.clearConversationLoading = vi.fn();
    actions.clearPendingNewConversation = vi.fn();
  });

  afterEach(() => {
    vi.useRealTimers();
    globalThis.fetch = origFetch;
    resetEndpointCooldowns();
    if (state.pongWatchdog) {
      clearTimeout(state.pongWatchdog);
      state.pongWatchdog = null;
    }
    if (state.reconnectTimer) {
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }
    state.ws = null;
  });

  it('persists backupTunnelUrls and prefers healthy standby tunnel over recently failed primary via cooldown pool', async () => {
    const pri = 'https://aaa-primary.trycloudflare.com';
    const stb = 'https://zzz-standby.trycloudflare.com';
    const prof = upsertHostProfile(
      {
        hostId: 'host-ha-1',
        hostLabel: 'Workstation',
        token: 'tok-ha',
        endpoints: {
          tunnelUrl: pri,
          backupTunnelUrls: [pri, stb, stb],
        },
      },
      true
    );
    expect(prof.endpoints.backupTunnelUrls).toEqual([stb]);
    const cands = collectHostCandidates(prof.endpoints);
    expect(cands.map((c) => c.origin)).toEqual([pri, stb]);

    // Mark primary as recently dropped -> cooldown pool demotes primary behind healthy standby
    markEndpointFailure(pri, 15000);
    expect(isEndpointCoolingDown(pri)).toBe(true);
    expect(isEndpointCoolingDown(stb)).toBe(false);

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u.startsWith(pri) || u.startsWith(stb)) {
        return new Response(
          JSON.stringify({ ok: true, service: 'stayy', host_id: 'host-ha-1', host_label: 'Workstation' }),
          { status: 200 }
        );
      }
      return new Response('', { status: 404 });
    }) as typeof fetch;

    const resolved = await resolveTwoPhaseEndpoint({
      candidates: cands,
      expectedHostId: 'host-ha-1',
      pageProtocol: 'https:',
      timeoutMs: 2500,
    });
    expect(resolved.winner.origin).toBe(stb);

    // Even when ALL endpoints are cooling down, connector still resolves reachable fallback (never starves)
    markEndpointFailure(stb, 15000);
    const fallbackRes = await resolveTwoPhaseEndpoint({
      candidates: cands,
      expectedHostId: 'host-ha-1',
      pageProtocol: 'https:',
      timeoutMs: 2500,
    });
    expect([pri, stb]).toContain(fallbackRes.winner.origin);
    clearEndpointFailure(pri);
    expect(isEndpointCoolingDown(pri)).toBe(false);
  });

  it('extracts backup_tunnel_urls from encrypted beacon.json and switches seamlessly when primary is dead', async () => {
    const token = 'secret-beacon-ha';
    const hostId = 'host-beacon-ha';
    const deadPrimary = 'https://dead-pri.trycloudflare.com';
    const liveStandby = 'https://live-stb.trycloudflare.com';

    state.activeHostId = hostId;
    state.expectedHostId = hostId;
    state.token = token;
    state.beaconRepo = 'demo/stayy';

    const env = await encryptBeaconEnvelope(
      {
        host_id: hostId,
        host_label: 'HA-PC',
        tunnel_url: deadPrimary,
        backup_tunnel_urls: [liveStandby],
        ts: Date.now(),
      },
      token
    );

    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const u = String(input);
      if (u.includes('beacon.json')) {
        return new Response(JSON.stringify(env), { status: 200 });
      }
      if (u.startsWith(`${liveStandby}/ping`)) {
        return new Response(
          JSON.stringify({ ok: true, service: 'stayy', host_id: hostId, host_label: 'HA-PC' }),
          { status: 200 }
        );
      }
      return new Response('', { status: 530 });
    }) as typeof fetch;

    const res = await resolveRemoteHostEndpoint(true);
    expect(res.origin).toBe(liveStandby);
    expect(res.endpoints.tunnelUrl).toBe(deadPrimary);
    expect(res.endpoints.backupTunnelUrls).toEqual([liveStandby]);
  });

  it('decodes STGZ binary gzip frames strictly in FIFO order ahead of trailing plain-text stream_delta frames', async () => {
    const gzBuf = makeStgzArrayBuffer({
      type: 'stream_start',
      slot: 'ide:s1',
      msg_id: 'msg-order-1',
      _seq: 10,
    });
    expect(isStgzFrame(gzBuf)).toBe(true);
    expect(JSON.parse(await decompressStgzFrame(gzBuf)).msg_id).toBe('msg-order-1');

    const fakeWs = {
      readyState: 1,
      bufferedAmount: 0,
      send: vi.fn(),
      close: vi.fn(),
      onopen: null as ((ev: Event) => void) | null,
      onmessage: null as ((ev: MessageEvent) => void) | null,
      onerror: null as ((ev: Event) => void) | null,
      onclose: null as ((ev: CloseEvent) => void) | null,
    } as unknown as WebSocket;

    state.ws = fakeWs;
    state.connEpoch = 5;
    state.activeSlot = 'ide:s1';
    bindSocketEvents(fakeWs, 5);

    // Send STGZ stream_start followed immediately by plain-text stream_delta
    fakeWs.onmessage!({ data: gzBuf } as MessageEvent);
    fakeWs.onmessage!({
      data: JSON.stringify({
        type: 'stream_delta',
        slot: 'ide:s1',
        msg_id: 'msg-order-1',
        delta: 'world!',
        _seq: 11,
      }),
    } as MessageEvent);

    // Wait for async STGZ decompression chain to drain
    await new Promise((r) => setTimeout(r, 40));

    expect(state.activeStreamMsgId).toBe('msg-order-1');
    expect(state.streamBuffers.get('msg-order-1')).toBe('world!');
    expect(state.lastServerSeq).toBe(11);
  });

  it('preserves existing chat DOM on resumed hello and persists endpoints_update live', () => {
    const hostId = 'host-resume-dom';
    upsertHostProfile(
      {
        hostId,
        hostLabel: 'MyPC',
        token: 'tok-r',
        endpoints: { tunnelUrl: 'https://pri-1.trycloudflare.com' },
      },
      true
    );
    state.activeHostId = hostId;
    state.expectedHostId = hostId;
    state.activeSlot = 'ide:c1';
    state.activeConvId = 'c1';
    state.activeStreamMsgId = 'm-stream';
    state.streamBuffers.set('m-stream', 'before-drop ');

    const fakeWs = {
      readyState: 1,
      bufferedAmount: 0,
      send: vi.fn(),
      close: vi.fn(),
      onopen: null,
      onmessage: null,
      onerror: null,
      onclose: null,
    } as unknown as WebSocket;
    state.ws = fakeWs;
    state.connEpoch = 3;
    bindSocketEvents(fakeWs, 3);

    // 1) Resumed hello MUST keep existing DOM & streamBuffers untouched
    fakeWs.onmessage!({
      data: JSON.stringify({
        type: 'hello',
        resumed: true,
        resume_seq: 20,
        host_id: hostId,
        host_label: 'MyPC',
        server_boot_id: 'boot-abc',
        nav_seq: 2,
        slot: 'ide:c1',
        active_conversation_id: 'c1',
        active_store: 'ide',
        busy: true,
        history: [],
        endpoints: {
          tunnel_url: 'https://pri-1.trycloudflare.com',
          backup_tunnel_urls: ['https://stb-2.trycloudflare.com'],
        },
      }),
    } as MessageEvent);

    expect(document.getElementById('row-existing')?.textContent).toBe('kept');
    expect(actions.renderHistoryBatch).not.toHaveBeenCalled();
    expect(state.streamBuffers.get('m-stream')).toBe('before-drop ');
    expect(state.lastServerSeq).toBe(20);
    expect(getHostProfile(hostId)?.endpoints.backupTunnelUrls).toEqual(['https://stb-2.trycloudflare.com']);

    // 2) Trailing replayed stream_delta appends seamlessly
    fakeWs.onmessage!({
      data: JSON.stringify({
        type: 'stream_delta',
        slot: 'ide:c1',
        msg_id: 'm-stream',
        delta: 'after-resume',
        _seq: 21,
      }),
    } as MessageEvent);
    expect(state.streamBuffers.get('m-stream')).toBe('before-drop after-resume');
    expect(state.lastServerSeq).toBe(21);

    // 3) Live endpoints_update refreshes stored standby tunnel immediately
    fakeWs.onmessage!({
      data: JSON.stringify({
        type: 'endpoints_update',
        endpoints: {
          tunnel_url: 'https://stb-2.trycloudflare.com',
          backup_tunnel_urls: ['https://stb-3.trycloudflare.com'],
        },
      }),
    } as MessageEvent);
    const updatedProf = getHostProfile(hostId);
    expect(updatedProf?.endpoints.tunnelUrl).toBe('https://stb-2.trycloudflare.com');
    expect(updatedProf?.endpoints.backupTunnelUrls).toEqual(['https://stb-3.trycloudflare.com']);
  });

  it('probes immediately on navigator.connection change and uses fast first-hop jitter + adaptive RTT wait', () => {
    vi.useFakeTimers();
    const sent: Array<Record<string, unknown>> = [];
    const fakeWs = {
      readyState: 1,
      bufferedAmount: 0,
      send: (raw: string) => sent.push(JSON.parse(raw)),
      close: vi.fn(),
    } as unknown as WebSocket;
    state.ws = fakeWs;
    state.connEpoch = 9;
    state.inboundSeq = 50;

    handleNetworkChange();
    expect(sent).toHaveLength(1);
    expect(sent[0].type).toBe('ping');
    expect(state.wakeWatchdogActive).toBe(true);

    // Fast first reconnect hop is 280..460ms; adaptive RTT bounds stay within [9000, 16000]
    expect(computeReconnectDelayMs(0, () => 0)).toBe(280);
    expect(computeReconnectDelayMs(0, () => 0.99)).toBeLessThanOrEqual(460);
    expect(computeAdaptivePongWaitMs(null)).toBe(12000);
    expect(computeAdaptivePongWaitMs(100)).toBe(9000);
    expect(computeAdaptivePongWaitMs(2200)).toBe(13200);
    expect(computeAdaptivePongWaitMs(5000)).toBe(16000);
  });
});
