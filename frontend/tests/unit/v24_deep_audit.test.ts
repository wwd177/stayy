import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  clearAllUnackedSends,
  clearOptimisticPlaceholder,
  restoreSlotDraft,
  saveCurrentSlotState,
  sendChat,
  setStreamingState,
} from '../../src/features/chat/composer';
import {
  appendUserBubble,
  finalizeAssistantBubble,
  prependOlderHistoryBatch,
  renderHistoryBatch,
  resetRenderedHistoryState,
  trackLiveHistoryRow,
} from '../../src/features/chat/history';
import {
  closeAiCleanerModal,
  handleAiCleanerMessage,
  openAiCleanerModal,
} from '../../src/features/ecosystem/ai-cleaner-ui';
import {
  handleSuperTeamsMessage,
  openSuperTeamsModal,
  requestSuperTeamsChatDetail,
  safeHexColor,
} from '../../src/features/ecosystem/super-teams-ui';
import { resolveTwoPhaseEndpoint } from '../../src/net/connector';
import { bindSocketEvents, resetWorkspacePhase2State } from '../../src/net/ws-client';
import { actions, state } from '../../src/state/store';
import { copyTextSafe } from '../../src/utils/escape';
import { formatInlineMarkdown, handleCodeCardClick } from '../../src/utils/markdown';

class MockWebSocket {
  readyState = 1;
  bufferedAmount = 0;
  binaryType = 'arraybuffer';
  sent: Array<Record<string, unknown>> = [];
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;

  send(raw: string): void {
    this.sent.push(JSON.parse(raw));
  }

  close(): void {
    this.readyState = 3;
  }

  emitMessage(payload: Record<string, unknown>): void {
    this.onmessage?.({ data: JSON.stringify(payload) } as MessageEvent);
  }

  emitClose(code = 1006): void {
    this.readyState = 3;
    this.onclose?.({ code } as CloseEvent);
  }
}

describe('Stayy V2.4 Deep Audit Frontend & Ecosystem Regressions', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    localStorage.clear();
    document.body.innerHTML = `
      <div id="toast" class="toast"></div>
      <span id="connDot" class="conn-dot"></span>
      <div id="subInfo"></div>
      <div id="netReconnPill"><span id="netReconnTxt"></span></div>
      <div id="chatScroll"><div id="emptyHero" class="empty-hero"></div></div>
      <div id="attStrip"></div>
      <textarea id="msgInput"></textarea>
      <button id="sendBtn"></button>
      <button id="stopBtn"></button>
      <div id="aiCleanerModal"><div id="aiCleanerSub"></div><div id="aiCleanerBody"></div></div>
      <div id="superTeamsModal">
        <span id="stConnBadge"></span>
        <button id="stWakeBtn"></button>
        <button id="stFocusBtn"></button>
        <div id="superTeamsBody"></div>
      </div>
    `;
    clearAllUnackedSends();
    clearOptimisticPlaceholder();
    resetRenderedHistoryState();
    resetWorkspacePhase2State();
    state.ws = null;
    state.connEpoch = 1;
    state.activeSlot = 'ide:conv-1';
    state.activeConvId = 'conv-1';
    state.activeConvStore = 'ide';
    state.activeHostId = '';
    state.expectedHostId = '';
    state.isStreaming = false;
    state.activeStreamMsgId = '';
    state.wakeWatchdogActive = false;
    state.outboundQueue = [];
    state.slotDrafts = {};
    state.slotAttachments = {};
    state.pendingAttachments = [];
    state.activeUploads.clear();
    state.failedUploads.clear();
    state.hasMoreHistory = false;
    state.historyWindowStart = 0;
    state.oldestRenderedIndex = null;
    state.totalConvMessages = 0;

    actions.appendUserBubble = appendUserBubble;
    actions.finalizeAssistantBubble = finalizeAssistantBubble;
    actions.renderHistoryBatch = renderHistoryBatch;
    actions.prependOlderHistoryBatch = prependOlderHistoryBatch;
    actions.resetRenderedHistoryState = resetRenderedHistoryState;
    actions.clearOptimisticPlaceholder = clearOptimisticPlaceholder;
    actions.setStreamingState = setStreamingState;
    actions.restoreSlotDraft = restoreSlotDraft;
    actions.saveCurrentSlotState = saveCurrentSlotState;
    actions.connect = vi.fn();
  });

  afterEach(() => {
    vi.useRealTimers();
    clearAllUnackedSends();
    globalThis.fetch = originalFetch;
  });

  it('F-P1-1: requeues unacked sends on half-open socket close and clears optimistic wait placeholder', () => {
    const sock = new MockWebSocket();
    state.ws = sock as unknown as WebSocket;
    bindSocketEvents(state.ws, state.connEpoch);

    const inp = document.getElementById('msgInput') as HTMLTextAreaElement;
    inp.value = 'critical message on flaky cellular';
    sendChat();

    expect(sock.sent).toHaveLength(1);
    const sentClientId = String(sock.sent[0].client_id);
    expect(state.unackedSends.has(sentClientId)).toBe(true);
    expect(state.optimisticWaitRowId).not.toBeNull();

    // Socket closes before server acks -> optimistic placeholder cleared & message requeued at front
    sock.emitClose(1006);
    expect(state.optimisticWaitRowId).toBeNull();
    expect(state.outboundQueue.some((q) => q.client_id === sentClientId)).toBe(true);
  });

  it('F-P1-1 / Ergonomic #1: unacked send turns into clickable resend button after 15s reusing client_id', () => {
    vi.useFakeTimers();
    const sock = new MockWebSocket();
    state.ws = sock as unknown as WebSocket;

    const inp = document.getElementById('msgInput') as HTMLTextAreaElement;
    inp.value = 'delayed ack test';
    sendChat();
    const cid = String(sock.sent[0].client_id);

    vi.advanceTimersByTime(15100);
    const retryBtn = document.querySelector(`#rcpt-${cid} .rcpt-retry-btn`) as HTMLButtonElement | null;
    expect(retryBtn).not.toBeNull();
    expect(retryBtn?.textContent).toContain('点按重发');

    retryBtn!.click();
    const chatFrames = sock.sent.filter((m) => m.type === 'chat');
    expect(chatFrames).toHaveLength(2);
    expect(chatFrames[1].client_id).toBe(cid);
  });

  it('F-P1-2 & F-P2-3: live rows align renderedHistoryOrder and reconnect hello preserves expanded older history', () => {
    const sock = new MockWebSocket();
    state.ws = sock as unknown as WebSocket;
    bindSocketEvents(state.ws, state.connEpoch);

    const initialTail = Array.from({ length: 4 }, (_, i) => ({
      id: `m-${10 + i}`,
      role: i % 2 === 0 ? 'user' : 'assistant',
      text: `msg ${10 + i}`,
    }));
    state.hasMoreHistory = true;
    state.historyWindowStart = 10;
    state.totalConvMessages = 14;
    renderHistoryBatch(initialTail, false, true, 10);

    // Prepend 4 older messages -> oldestRenderedIndex becomes 6
    const older = Array.from({ length: 4 }, (_, i) => ({
      id: `m-${6 + i}`,
      role: i % 2 === 0 ? 'user' : 'assistant',
      text: `msg ${6 + i}`,
    }));
    prependOlderHistoryBatch(older, 6, true, 14);
    expect(state.oldestRenderedIndex).toBe(6);
    expect(state.renderedHistoryOrder).toHaveLength(8);

    // Send a live message and receive live reply -> renderedHistoryOrder grows cleanly to 10
    const uItem = { id: 'u-live-1', role: 'user', text: 'live follow-up' };
    appendUserBubble(uItem, false);
    trackLiveHistoryRow(uItem);
    const aItem = { id: 'a-live-1', role: 'assistant', text: 'live answer' };
    finalizeAssistantBubble(aItem, false);
    trackLiveHistoryRow(aItem);
    expect(state.renderedHistoryOrder).toHaveLength(10);

    // Reconnect hello for SAME slot/conv with trailing window [12..15] must NOT wipe prepended older rows [6..11]
    sock.emitMessage({
      type: 'hello',
      slot: 'ide:conv-1',
      active_conversation_id: 'conv-1',
      active_store: 'ide',
      active_title: 'Long Conv',
      has_more: true,
      window_start: 12,
      total_messages: 16,
      history: [
        initialTail[2],
        initialTail[3],
        uItem,
        aItem,
      ],
    });
    expect(state.oldestRenderedIndex).toBe(6);
    expect(document.getElementById('row-m-6')).not.toBeNull();
    expect(document.getElementById('row-a-live-1')).not.toBeNull();
  });

  it('F-P2-4 & F-P3-11: force restoreSlotDraft overwrites focused textarea and deletes empty draft keys', () => {
    const inp = document.getElementById('msgInput') as HTMLTextAreaElement;
    state.slotDrafts = { 'slot-a': 'draft A', 'slot-b': 'draft B' };
    inp.value = 'draft A';
    inp.focus();
    expect(document.activeElement).toBe(inp);

    restoreSlotDraft('slot-b', true);
    expect(inp.value).toBe('draft B');

    inp.value = '';
    state.activeSlot = 'slot-b';
    saveCurrentSlotState();
    expect(Object.prototype.hasOwnProperty.call(state.slotDrafts, 'slot-b')).toBe(false);
  });

  it('F-P2-7: blocks automatic external Markdown image loading and reveals on explicit click with no-referrer', () => {
    const html = formatInlineMarkdown('![pixel](https://tracker.evil.example/leak.png)');
    expect(html).not.toContain('<img ');
    expect(html).toContain('ext-img-gate');
    expect(html).toContain('tracker.evil.example');

    const wrap = document.createElement('div');
    wrap.innerHTML = html;
    document.body.appendChild(wrap);
    const gateBtn = wrap.querySelector('.ext-img-gate') as HTMLElement;
    expect(handleCodeCardClick(gateBtn)).toBe(true);

    const img = wrap.querySelector('img.chat-img') as HTMLImageElement | null;
    expect(img).not.toBeNull();
    expect(img?.getAttribute('referrerpolicy')).toBe('no-referrer');
    expect(img?.src).toBe('https://tracker.evil.example/leak.png');
  });

  it('F-P2-9: fast Tailscale endpoint resolves immediately without waiting for hanging LAN probe', async () => {
    globalThis.fetch = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.startsWith('https://fast.tail1.ts.net/ping')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ ok: true, service: 'stayy', host_id: 'h-1', host_label: 'PC' }),
            { status: 200 }
          )
        );
      }
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
      });
    }) as typeof fetch;

    const started = Date.now();
    const res = await resolveTwoPhaseEndpoint({
      expectedHostId: 'h-1',
      pageProtocol: 'http:',
      timeoutMs: 3500,
      candidates: [
        { origin: 'https://fast.tail1.ts.net', kind: 'tailscale' },
        { origin: 'http://192.168.1.99:8766', kind: 'lan' },
      ],
    });
    const elapsed = Date.now() - started;
    expect(res.winner.origin).toBe('https://fast.tail1.ts.net');
    expect(elapsed).toBeLessThan(600);
  });

  it('F-P3-10: double-tapping copyTextSafe restores original SVG icon instead of sticking on checkmark', async () => {
    vi.useFakeTimers();
    Object.defineProperty(document, 'execCommand', { configurable: true, writable: true, value: vi.fn(() => true) });
    const btn = document.createElement('button');
    btn.innerHTML = '<svg data-testid="orig-ico"><rect/></svg><span>复制</span>';
    document.body.appendChild(btn);

    await copyTextSafe('abc', btn, '已复制');
    vi.advanceTimersByTime(400);
    await copyTextSafe('abc', btn, '已复制');
    vi.advanceTimersByTime(1700);

    expect(btn.classList.contains('copied')).toBe(false);
    expect(btn.querySelector('[data-testid="orig-ico"]')).not.toBeNull();
    expect(btn.textContent).toContain('复制');
  });

  it('F-P3-14: unrelated stream_end does not prematurely clear isStreaming for active stream', () => {
    const sock = new MockWebSocket();
    state.ws = sock as unknown as WebSocket;
    bindSocketEvents(state.ws, state.connEpoch);
    state.isStreaming = true;
    state.activeStreamMsgId = 'a-main-stream';

    sock.emitMessage({
      type: 'stream_end',
      slot: 'ide:conv-1',
      item: { id: 'sys-status-1', role: 'assistant', text: 'status info' },
    });
    expect(state.isStreaming).toBe(true);
    expect(state.activeStreamMsgId).toBe('a-main-stream');

    sock.emitMessage({
      type: 'stream_end',
      slot: 'ide:conv-1',
      item: { id: 'a-main-stream', role: 'assistant', text: 'final answer' },
    });
    expect(state.isStreaming).toBe(false);
  });

  it('E-P1-2 & E-P1-3: closing AI Cleaner during plan loading cancels server plan & discards late responses', () => {
    vi.useFakeTimers();
    const sock = new MockWebSocket();
    state.ws = sock as unknown as WebSocket;
    openAiCleanerModal();
    state.aiCleanerPlanLoading = true;

    closeAiCleanerModal();
    expect(sock.sent.some((f) => f.type === 'ai_cleaner_daily_cancel')).toBe(true);

    // Late plan result arriving after close must be cancelled & ignored
    sock.sent = [];
    handleAiCleanerMessage({
      type: 'ai_cleaner_daily_plan_result',
      ok: true,
      empty: false,
      plan_id: 'late-plan-99',
      mode: 'DailySafe',
      ttlSec: 30,
      totalBytes: 1024,
      rows: [{ id: 1, title: 'Tmp', pathLabel: 'x', sizeBytes: 1024, sizeFormatted: '1 KB', fileCount: 1, action: 'Delete' }],
    });
    expect(state.aiCleanerPlan).toBeNull();
    expect(sock.sent.some((f) => f.type === 'ai_cleaner_daily_cancel' && f.plan_id === 'late-plan-99')).toBe(true);

    // Expiry timer auto-clears active plan
    openAiCleanerModal();
    handleAiCleanerMessage({
      type: 'ai_cleaner_daily_plan_result',
      ok: true,
      empty: false,
      plan_id: 'expiring-plan',
      mode: 'DailySafe',
      ttlSec: 15,
      totalBytes: 1024,
      rows: [{ id: 1, title: 'Tmp', pathLabel: 'x', sizeBytes: 1024, sizeFormatted: '1 KB', fileCount: 1, action: 'Delete' }],
    });
    expect(state.aiCleanerPlan?.planId).toBe('expiring-plan');
    vi.advanceTimersByTime(15500);
    expect(state.aiCleanerPlan).toBeNull();
  });

  it('E-P1-5 & E-P2-9: discards stale/mismatched st_chat_detail and sanitizes avatarBg against CSS injection', () => {
    expect(safeHexColor('#10a37f')).toBe('#10a37f');
    expect(safeHexColor('red;background-image:url(https://evil.example)')).toBe('#6366f1');
    expect(safeHexColor('javascript:alert(1)')).toBe('#6366f1');

    const sock = new MockWebSocket();
    state.ws = sock as unknown as WebSocket;
    openSuperTeamsModal();
    state.superTeamsActiveChatId = 'chat-B';

    requestSuperTeamsChatDetail('chat-A');
    const seqA = Number(sock.sent[sock.sent.length - 1].req_seq);
    requestSuperTeamsChatDetail('chat-B');
    const seqB = Number(sock.sent[sock.sent.length - 1].req_seq);
    expect(seqB).toBeGreaterThan(seqA);

    // Late response for chat-A (stale req_seq + mismatched id) must be dropped
    handleSuperTeamsMessage({
      type: 'st_chat_detail',
      ok: true,
      req_seq: seqA,
      chat: { id: 'chat-A', name: 'Wrong Chat', messages: [], tasks: [], pinboard: null },
    });
    expect(state.superTeamsActiveChat).toBeNull();

    // Valid response for chat-B is applied
    handleSuperTeamsMessage({
      type: 'st_chat_detail',
      ok: true,
      req_seq: seqB,
      chat: { id: 'chat-B', name: 'Active Chat', messages: [], tasks: [], pinboard: null },
    });
    expect(state.superTeamsActiveChat?.id).toBe('chat-B');
  });
});
