import { webcrypto } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveRemoteHostEndpoint } from '../../src/net/beacon';
import { handleAppWakeup } from '../../src/net/ws-client';
import { upsertHostProfile } from '../../src/state/host-store';
import { actions, state } from '../../src/state/store';
import type { BeaconEnvelope, DecryptedBeaconPayload } from '../../src/types/protocol';

if (!globalThis.window.crypto?.subtle) {
  Object.defineProperty(globalThis.window, 'crypto', {
    value: webcrypto,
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
  const salt = new Uint8Array(16).map((_, idx) => idx + 5);
  const nonce = new Uint8Array(16).map((_, idx) => idx + 25);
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

describe('V3.1 mobile connection stability fixes', () => {
  const origFetch = globalThis.fetch;

  beforeEach(() => {
    localStorage.clear();
    document.body.innerHTML = '<div id="netReconnPill"><span id="netReconnTxt"></span></div><div id="connDot"></div><div id="subInfo"></div>';
    state.userDisconnected = false;
    state.wasHidden = false;
    state.wakeWatchdogActive = false;
    state.connectingBeacon = false;
    state.isStreaming = false;
    state.activeConvId = 'conv-active-1';
    state.activeConvStore = 'ide';
    state.inboundSeq = 10;
    state.connEpoch = 1;
    state.pongWatchdog = null;
    state.ws = null;
    actions.scheduleViewportSync = vi.fn();
  });

  afterEach(() => {
    vi.useRealTimers();
    globalThis.fetch = origFetch;
    if (state.pongWatchdog) {
      clearTimeout(state.pongWatchdog);
      state.pongWatchdog = null;
    }
    state.ws = null;
  });

  it('ignores non-background window focus jitter on an active socket without triggering disconnect or blind refresh_conversation', () => {
    vi.useFakeTimers();
    const sent: Array<Record<string, unknown>> = [];
    const closeSpy = vi.fn();
    const fakeWs = {
      readyState: 1,
      bufferedAmount: 0,
      send: (raw: string) => sent.push(JSON.parse(raw)),
      close: closeSpy,
    } as unknown as WebSocket;

    state.ws = fakeWs;
    state.wasHidden = false;
    state.lastInboundTs = Date.now() - 9000; // 9s since last inbound (< 25s active threshold)

    handleAppWakeup(new Event('focus'));
    vi.advanceTimersByTime(15000);

    expect(sent).toHaveLength(0);
    expect(closeSpy).not.toHaveBeenCalled();
    expect(state.ws).toBe(fakeWs);
  });

  it('switches cleanly from an unreachable stale Quick Tunnel to the fresh beacon tunnel_url on reconnect', async () => {
    const token = 'stayy-secret-v31-token';
    const hostId = 'host-v31-conn-01';
    const staleOrigin = 'https://stale-old-tunnel.trycloudflare.com';
    const freshOrigin = 'https://fresh-live-tunnel.trycloudflare.com';

    upsertHostProfile(
      {
        hostId,
        hostLabel: 'MyPC',
        token,
        endpoints: { tunnelUrl: staleOrigin },
        lastWorkingUrl: staleOrigin,
        lastEndpointKind: 'tunnel',
        lastConnectedAt: Date.now() - 60000,
      },
      true
    );

    state.activeHostId = hostId;
    state.expectedHostId = hostId;
    state.token = token;
    state.beaconRepo = 'demo-user/stayy';

    const freshEnvelope = await encryptBeaconEnvelope(
      {
        host_id: hostId,
        host_label: 'MyPC',
        tunnel_url: freshOrigin,
        ts: Date.now(),
      },
      token
    );

    const probedUrls: string[] = [];
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      probedUrls.push(url);
      if (url.startsWith(`${staleOrigin}/ping`)) {
        throw new Error('ECONNREFUSED');
      }
      if (url.startsWith(`${freshOrigin}/ping`)) {
        return new Response(
          JSON.stringify({ ok: true, service: 'stayy', host_id: hostId, host_label: 'MyPC', protocol_version: 2 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('beacon.json') && !url.includes('api.github.com')) {
        return new Response(JSON.stringify(freshEnvelope), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('api.github.com')) {
        return new Response(
          JSON.stringify({ content: Buffer.from(JSON.stringify(freshEnvelope), 'utf-8').toString('base64') }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('not found', { status: 404 });
    }) as unknown as typeof fetch;

    const resolved = await resolveRemoteHostEndpoint(true);
    expect(resolved.origin).toBe(freshOrigin);
    expect(resolved.hostId).toBe(hostId);
    // Once beacon provides a fresh tunnel_url, stale Quick Tunnel lastWorkingUrl is not probed again in phase 2
    const stalePingCalls = probedUrls.filter((u) => u.startsWith(`${staleOrigin}/ping`));
    expect(stalePingCalls.length).toBe(1);
  });
});
