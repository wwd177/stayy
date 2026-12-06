import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetPromptHistoryState, restoreSlotDraft, saveCurrentSlotState, sendChat } from '../../src/features/chat/composer';
import { prependOlderHistoryBatch, renderHistoryBatch, resetRenderedHistoryState } from '../../src/features/chat/history';
import {
  abortActiveVoiceRecognition,
  grantCloudSttConsent,
  hasCloudSttConsent,
  initVoiceBindings,
  revokeCloudSttConsent,
} from '../../src/features/voice/voice-controller';
import { openWsModal } from '../../src/features/workspace/inspector';
import { handleTasksCatalog } from '../../src/features/workspace/tasks-git';
import { handleTermError } from '../../src/features/workspace/terminal-ui';
import { resolveRemoteHostEndpoint } from '../../src/net/beacon';
import { bindSocketEvents, disconnectActiveHost, flushOutboundQueue } from '../../src/net/ws-client';
import { upsertHostProfile } from '../../src/state/host-store';
import { actions, state } from '../../src/state/store';

function buildMinimalDom(): void {
  document.body.innerHTML = `
    <div id="connDot"></div>
    <div id="connLabel"></div>
    <div id="topSubTitle"></div>
    <div id="reconnectBanner"></div>
    <div id="reconnectText"></div>
    <div id="toast"></div>
    <div id="chatScroll"><div id="emptyHero" class="empty-hero"></div></div>
    <textarea id="msgInput"></textarea>
    <div id="attachBar"></div>
    <button id="sendBtn" type="button"></button>
    <button id="voiceBtn" type="button"></button>
    <button id="localTtsBtn" type="button"></button>
    <span id="localTtsState"></span>
    <span id="voiceCloudState"></span>
    <div id="slashMenu"></div>
    <div id="voiceConsentModal">
      <input id="voiceConsentAgreeCheck" type="checkbox" />
      <button id="voiceConsentConfirmBtn" type="button"></button>
      <button id="voiceConsentCancelBtn" type="button"></button>
    </div>
    <div id="wsModal"><div id="wsBody"></div></div>
    <div id="wsPickerModal"></div>
    <div id="canvasModal"></div>
    <div id="modelModal"></div>
    <div id="deskModal"></div>
    <div id="lightbox"></div>
    <div id="settingsModal"></div>
    <div id="hostList"></div>
    <div id="authModal"></div>
    <div id="authDesc"></div>
    <div id="tokenInput"></div>
    <button id="jumpBottomBtn" type="button"></button>
    <span id="taskRunBadge"></span>
  `;
}

class FakeWs {
  readyState = 1;
  bufferedAmount = 0;
  sent: string[] = [];
  onopen: ((ev: unknown) => void) | null = null;
  onclose: ((ev: unknown) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: unknown) => void) | null = null;
  private listeners = new Map<string, Array<(ev: unknown) => void>>();

  addEventListener(evt: string, fn: (ev: unknown) => void): void {
    const arr = this.listeners.get(evt) || [];
    arr.push(fn);
    this.listeners.set(evt, arr);
  }

  dispatch(evt: string, payload: unknown): void {
    if (evt === 'message' && this.onmessage) this.onmessage(payload);
    else if (evt === 'open' && this.onopen) this.onopen(payload);
    else if (evt === 'close' && this.onclose) this.onclose(payload);
    else if (evt === 'error' && this.onerror) this.onerror(payload);
    (this.listeners.get(evt) || []).forEach((fn) => fn(payload));
  }

  send(raw: string): void {
    this.sent.push(raw);
  }

  close(): void {
    this.readyState = 3;
  }
}

describe('Stayy V2.1 Bug Audit Frontend Unit Fixes', () => {
  const origFetch = globalThis.fetch;

  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    buildMinimalDom();
    Object.assign(actions, {
      renderPendingAttachments: vi.fn(),
      refreshSendBtnVisual: vi.fn(),
      renderWsInspector: vi.fn(),
      renderHeroDeck: vi.fn(),
      renderConvList: vi.fn(),
      updateConvCounts: vi.fn(),
      refreshHeaderSubtitle: vi.fn(),
      syncAppChromeState: vi.fn(),
      renderHostSwitcher: vi.fn(),
      syncManifestToken: vi.fn(),
      openWsModal: vi.fn(),
      openDesktopModal: vi.fn(),
      closeDesktopModal: vi.fn(),
      setPlusOpen: vi.fn(),
      setMainView: vi.fn(),
      saveCurrentSlotState,
      restoreSlotDraft,
      resetRenderedHistoryState: vi.fn(),
      resetPromptHistoryState,
      clearConversationLoading: vi.fn(),
      abortActiveVoiceRecognition,
    });
    state.activeSlot = 'slot-A';
    state.activeConvId = 'cid-A';
    state.activeHostId = 'host-A';
    state.expectedHostId = 'host-A';
    state.token = 'tok-A';
    state.apiBase = window.location.origin;
    state.isStreaming = false;
    state.pendingAttachments = [];
    state.slotAttachments = {};
    state.slotDrafts = {};
    state.activeUploads.clear();
    state.outboundQueue = [];
    state.pendingLocalUserIds.clear();
    state.recentSentPrompts = [];
    state.lastAppliedNavSeq = 0;
    state.lastServerBootId = '';
    state.userDisconnected = false;
    state.optimisticWaitRowId = null;
    state.optimisticWaitClientId = '';
    state.latestPcSysData = null;
    state.taskRuns.clear();
    state.taskRunOrder = [];
    state.termId = '';
    state.termStatus = 'idle';
  });

  afterEach(() => {
    globalThis.fetch = origFetch;
    vi.restoreAllMocks();
    abortActiveVoiceRecognition();
  });

  it('#04 isolates slot attachments and drops cross-host upload_done events', () => {
    const fakeWs = new FakeWs();
    state.ws = fakeWs as unknown as WebSocket;

    state.activeSlot = 'slot-A';
    state.pendingAttachments = [{ media_id: 'mA', name: 'a.txt', size: 10, is_image: false }];
    saveCurrentSlotState();

    state.activeSlot = 'slot-B';
    restoreSlotDraft('slot-B');
    expect(state.pendingAttachments).toEqual([]);

    const inp = document.getElementById('msgInput') as HTMLTextAreaElement;
    inp.value = 'message for B only';
    sendChat();
    const sentB = JSON.parse(fakeWs.sent[0]) as { slot: string; attachments: unknown[] };
    expect(sentB.slot).toBe('slot-B');
    expect(sentB.attachments).toEqual([]);

    // Switching back to A restores A's pending attachment
    state.activeSlot = 'slot-A';
    restoreSlotDraft('slot-A');
    expect(state.pendingAttachments).toHaveLength(1);
    expect(state.pendingAttachments[0].media_id).toBe('mA');

    // Cross-host upload_done must be discarded cleanly (#04)
    bindSocketEvents(fakeWs as unknown as WebSocket, state.connEpoch);
    state.activeUploads.set('up-foreign', { name: 'foreign.png', hostId: 'host-OTHER', slot: 'slot-A' });
    fakeWs.dispatch('message', {
      data: JSON.stringify({
        type: 'upload_done',
        upload_id: 'up-foreign',
        media_id: 'm-foreign',
        name: 'foreign.png',
        size: 99,
        is_image: true,
      }),
    });
    expect(state.pendingAttachments.some((a) => a.media_id === 'm-foreign')).toBe(false);

    // Same-host upload finished after switching away goes only into origin slot's attachment list
    state.activeUploads.set('up-bg', { name: 'bg.txt', hostId: 'host-A', slot: 'slot-C' });
    fakeWs.dispatch('message', {
      data: JSON.stringify({
        type: 'upload_done',
        upload_id: 'up-bg',
        media_id: 'm-bg',
        name: 'bg.txt',
        size: 12,
        is_image: false,
      }),
    });
    expect(state.pendingAttachments.some((a) => a.media_id === 'm-bg')).toBe(false);
    expect((state.slotAttachments['slot-C'] || []).map((a) => a.media_id)).toEqual(['m-bg']);
  });

  it('#05 prevents Host B reconnect from probing Host A page beacon after beacon host_id is remembered', async () => {
    localStorage.setItem('stayy_page_beacon_host_id', 'host-A');
    upsertHostProfile(
      {
        hostId: 'host-B',
        hostLabel: 'Host B',
        token: 'tok-B',
        endpoints: { tunnelUrl: 'https://down-b.trycloudflare.com' },
      },
      true
    );
    state.activeHostId = 'host-B';
    state.expectedHostId = 'host-B';
    state.token = 'tok-B';

    const fetchedUrls: string[] = [];
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const u = String(input);
      fetchedUrls.push(u);
      throw new Error('offline');
    }) as typeof fetch;

    await expect(resolveRemoteHostEndpoint(true)).rejects.toThrow('BEACON_NOT_FOUND');
    expect(fetchedUrls.some((u) => u.includes('down-b.trycloudflare.com/ping'))).toBe(true);
    expect(fetchedUrls.some((u) => u.includes('beacon.json'))).toBe(false);
  });

  it('#06 resets lastAppliedNavSeq when server_boot_id changes on hello', () => {
    const fakeWs = new FakeWs();
    state.ws = fakeWs as unknown as WebSocket;
    state.lastAppliedNavSeq = 99;
    state.lastServerBootId = 'boot-old';
    bindSocketEvents(fakeWs as unknown as WebSocket, state.connEpoch);

    fakeWs.dispatch('message', {
      data: JSON.stringify({
        type: 'hello',
        server_boot_id: 'boot-new',
        nav_seq: 1,
        capabilities: {},
      }),
    });
    expect(state.lastServerBootId).toBe('boot-new');
    expect(state.lastAppliedNavSeq).toBe(1);
    fakeWs.dispatch('message', {
      data: JSON.stringify({
        type: 'conversation_loaded',
        server_boot_id: 'boot-new',
        nav_seq: 2,
        slot: 'slot-A',
        conversation_id: 'cid-new',
        store: 'cli',
        history: [],
      }),
    });
    expect(state.lastAppliedNavSeq).toBe(2);
  });

  it('#11 skips pendingAttachments and prompt history for slash override commands', () => {
    const fakeWs = new FakeWs();
    state.ws = fakeWs as unknown as WebSocket;
    state.pendingAttachments = [{ media_id: 'keep-me', name: 'k.png', size: 5, is_image: true }];
    state.recentSentPrompts = ['normal prompt'];

    sendChat('/model gpt-5.3-codex', { includeAttachments: false, recordHistory: false });
    const sent = JSON.parse(fakeWs.sent[0]) as { text: string; attachments: unknown[] };
    expect(sent.text).toBe('/model gpt-5.3-codex');
    expect(sent.attachments).toEqual([]);
    expect(state.pendingAttachments).toHaveLength(1);
    expect(state.recentSentPrompts).toEqual(['normal prompt']);
  });

  it('#12 recovers expired outboundQueue text and attachments without re-sending', () => {
    const fakeWs = new FakeWs();
    state.ws = fakeWs as unknown as WebSocket;
    state.pendingLocalUserIds.add('c-expired');
    state.outboundQueue.push({
      type: 'chat',
      slot: 'slot-A',
      client_id: 'c-expired',
      text: 'stale queued msg',
      attachments: [{ media_id: 'att-exp', name: 'doc.txt', size: 20, is_image: false }],
      _queuedAt: Date.now() - 180_000,
    });

    flushOutboundQueue(fakeWs as unknown as WebSocket);
    expect(fakeWs.sent).toEqual([]);
    expect(state.pendingLocalUserIds.has('c-expired')).toBe(false);
    expect((document.getElementById('msgInput') as HTMLTextAreaElement).value).toContain('stale queued msg');
    expect(state.pendingAttachments.map((a) => a.media_id)).toContain('att-exp');
  });

  it('#15 & #16 clear prompt history on reset and render disabled clipboard controls in headless sys tab', () => {
    state.recentSentPrompts = ['host-a-secret-prompt'];
    resetPromptHistoryState();
    expect(state.recentSentPrompts).toEqual([]);

    state.ws = new FakeWs() as unknown as WebSocket;
    state.latestPcSysData = {
      system: { ok: true, cpu_pct: 12, ram_pct: 40, ram_used_gb: 3.2, ram_total_gb: 8.0, disk_free_gb: 20 },
      clipboard: { disabled: true, text: '', reason: 'headless_disabled' },
    };
    openWsModal('sys');
    const clipArea = document.getElementById('pcClipArea') as HTMLTextAreaElement | null;
    const pushBtn = document.getElementById('pushPcClipBtn') as HTMLButtonElement | null;
    const pullBtn = document.getElementById('pullPcClipBtn') as HTMLButtonElement | null;
    const copyBtn = document.getElementById('copyPcClipToPhoneBtn') as HTMLButtonElement | null;
    const quoteBtn = document.getElementById('quoteClipToChatBtn') as HTMLButtonElement | null;
    expect(clipArea?.disabled).toBe(true);
    expect(pushBtn?.disabled).toBe(true);
    expect(pullBtn?.disabled).toBe(true);
    expect(copyBtn?.disabled).toBe(true);
    expect(quoteBtn?.disabled).toBe(true);
  });

  it('#16 shows loading state on openWsModal(sys) and clears stale clipboard UI', () => {
    state.latestPcSysData = null;
    state.ws = new FakeWs() as unknown as WebSocket;
    openWsModal('sys');
    expect(document.getElementById('wsBody')?.textContent).toContain('正在读取电脑状态');
  });

  it('#17 disconnectActiveHost sets userDisconnected and calls same-origin POST /api/auth/logout', () => {
    const calls: Array<{ url: string; method: string }> = [];
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push({ url: String(input), method: String(init?.method || 'GET') });
      return new Response('{"ok":true}', { status: 200 });
    }) as typeof fetch;

    state.isStaticShell = false;
    state.useRemoteHostRouting = false;
    state.apiBase = window.location.origin;

    disconnectActiveHost();
    expect(state.userDisconnected).toBe(true);
    expect(calls.some((c) => c.url === '/api/auth/logout' && c.method === 'POST')).toBe(true);
  });

  it('#23 reconciles stale running tasks and dead terminals', () => {
    state.taskRuns.set('r-stale', {
      run_id: 'r-stale',
      task_id: 'build',
      label: 'Build',
      status: 'running',
      exit_code: null,
      started_ms: 1,
      truncated: false,
      output: '',
    });
    handleTasksCatalog({ enabled: true, tasks: [], running: [] });
    expect(state.taskRuns.get('r-stale')?.status).toBe('cancelled');

    state.termId = 't-dead';
    state.termStatus = 'running';
    handleTermError({ error_code: 'not_found', message: '终端不存在或已关闭' });
    expect(state.termStatus).toBe('closed');
    expect(state.termId).toBe('');
  });

  it('#26 gates non-local SpeechRecognition behind per-host cloud consent and aborts on revoke', async () => {
    const started: number[] = [];
    const aborted: number[] = [];
    class MockSpeechRec {
      lang = 'zh-CN';
      interimResults = false;
      onstart: (() => void) | null = null;
      onresult: ((ev: unknown) => void) | null = null;
      onend: (() => void) | null = null;
      onerror: ((ev: unknown) => void) | null = null;
      start(): void {
        started.push(1);
        this.onstart?.();
      }
      stop(): void {}
      abort(): void {
        aborted.push(1);
      }
    }
    (window as unknown as Record<string, unknown>).SpeechRecognition = MockSpeechRec;
    initVoiceBindings(document.getElementById('msgInput') as HTMLTextAreaElement);

    const voiceBtn = document.getElementById('voiceBtn') as HTMLButtonElement;
    voiceBtn.click();
    await new Promise((r) => setTimeout(r, 10));
    expect(started).toHaveLength(0);
    expect(document.getElementById('voiceConsentModal')?.classList.contains('show')).toBe(true);

    grantCloudSttConsent('host-A');
    expect(hasCloudSttConsent('host-A')).toBe(true);
    voiceBtn.click();
    await new Promise((r) => setTimeout(r, 10));
    expect(started).toHaveLength(1);

    revokeCloudSttConsent('host-A');
    expect(aborted).toHaveLength(1);
  });

  it('#06/#13 preserves 400 loaded messages and load-more button across silent 200-tail refresh (both keyed and unkeyed)', () => {
    for (const withIds of [true, false]) {
      resetRenderedHistoryState();
      state.ws = new FakeWs() as unknown as WebSocket;
      state.activeSlot = withIds ? 'cli:hist-420-keyed' : 'cli:hist-420-unkeyed';
      state.activeConvStore = 'cli';
      state.activeConvId = withIds ? 'hist-420-keyed' : 'hist-420-unkeyed';
      state.serverCapabilities = { history_pagination: { enabled: true } };
      state.hasMoreHistory = true;
      state.totalConvMessages = 420;

      const makeItem = (idx: number) => ({
        ...(withIds ? { id: `m-${idx}` } : {}),
        role: (idx % 2 === 0 ? 'user' : 'assistant') as 'user' | 'assistant',
        text: `Hist-Msg-${idx}`,
      });

      const initialTail = Array.from({ length: 200 }, (_, i) => makeItem(220 + i));
      state.historyWindowStart = 220;
      state.oldestRenderedIndex = 220;
      renderHistoryBatch(initialTail, false, true, 220);
      expect(document.querySelectorAll('.msg-row')).toHaveLength(200);
      expect(document.querySelector('.load-more-btn')).not.toBeNull();

      const olderChunk = Array.from({ length: 200 }, (_, i) => makeItem(20 + i));
      prependOlderHistoryBatch(olderChunk, 20, true, 420);
      expect(state.oldestRenderedIndex).toBe(20);
      expect(document.querySelectorAll('.msg-row')).toHaveLength(400);
      expect(document.getElementById('chatScroll')?.textContent).toContain('Hist-Msg-20');
      expect(document.querySelector('.load-more-btn')).not.toBeNull();

      // Silent 200-tail refresh delivers tail slice starting at window_start=220 + 1 new item (421)
      state.totalConvMessages = 421;
      state.hasMoreHistory = true;
      state.historyWindowStart = 220;
      const silentRefreshTail = Array.from({ length: 201 }, (_, i) => makeItem(220 + i));
      renderHistoryBatch(silentRefreshTail, true, false, 220);

      expect(document.querySelectorAll('.msg-row')).toHaveLength(401);
      expect(document.getElementById('chatScroll')?.textContent).toContain('Hist-Msg-20');
      expect(document.getElementById('chatScroll')?.textContent).toContain('Hist-Msg-420');
      expect(document.querySelector('.load-more-btn')).not.toBeNull();
    }
  });
});
