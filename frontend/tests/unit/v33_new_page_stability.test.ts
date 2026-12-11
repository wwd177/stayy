import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  clearPendingNewConversation,
  requestConversationsListIfStale,
  startNewConversation,
} from '../../src/features/navigation/sidebar';
import { bindSocketEvents, switchActiveHost } from '../../src/net/ws-client';
import { loadHostActiveConv, saveHostActiveConv, upsertHostProfile } from '../../src/state/host-store';
import { actions, state } from '../../src/state/store';

function makeFakeSocket() {
  const sent: Array<Record<string, unknown>> = [];
  const sock = {
    readyState: 1,
    bufferedAmount: 0,
    send: vi.fn((raw: string) => {
      sent.push(JSON.parse(raw));
    }),
    close: vi.fn(),
    onopen: null as ((ev: Event) => void) | null,
    onmessage: null as ((ev: MessageEvent) => void) | null,
    onerror: null as ((ev: Event) => void) | null,
    onclose: null as ((ev: CloseEvent) => void) | null,
  } as unknown as WebSocket;
  return { sock, sent };
}

describe('Stayy V3.3 new-page connection stability & reconnect preservation', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    document.body.innerHTML =
      '<div id="toast"></div><div id="netReconnPill"><span id="netReconnTxt"></span></div><div id="connDot"></div><div id="subInfo"></div><div id="headerTitle"></div><div id="chatScroll"><div id="emptyHero" class="empty-hero"></div></div><textarea id="msgInput"></textarea><div id="wsPickerModal"></div><div id="sidebarDrawer"></div><div id="drawerBackdrop"></div>';
    state.userDisconnected = false;
    state.isStaticShell = false;
    state.token = 'tok-v33-fe';
    state.apiBase = '';
    state.activeHostId = 'host-v33-1';
    state.expectedHostId = 'host-v33-1';
    state.activeHostLabel = 'Workstation';
    state.useRemoteHostRouting = false;
    state.connectingBeacon = false;
    state.wasHidden = false;
    state.wakeWatchdogActive = false;
    state.isStreaming = false;
    state.activeStreamMsgId = '';
    state.activeSlot = 'ide:old-conv-1';
    state.activeConvId = 'old-conv-1';
    state.activeConvStore = 'ide';
    state.activeConvTitle = '旧会话';
    state.newChatTarget = 'ide';
    state.lastAppliedNavSeq = 0;
    state.lastServerBootId = '';
    state.lastServerSeq = 0;
    state.connEpoch = 1;
    state.connOpenedAt = 0;
    state.inboundSeq = 0;
    state.lastInboundTs = 0;
    state.lastConvListFetchedAt = 0;
    state.lastConvListRequestedAt = 0;
    state.pendingControlFrame = null;
    state.pendingSelectConvId = '';
    state.pendingSelectConvStore = '';
    state.pendingReattachCid = '';
    state.pendingNewConvReqId = '';
    state.pendingNewConvTarget = '';
    state.pendingNewConvWorkspace = '';
    state.pendingNewConvOpenPc = false;
    state.pendingNewConvPrev = null;
    state.pendingSwitchDraftSlot = '';
    state.pendingSwitchDispatch = null;
    state.expiredNewConvReqIds.clear();
    state.allConvItems = [];
    state.outboundQueue = [];
    state.renderedIds.clear();
    state.slotDrafts = {};
    state.slotAttachments = {};
    state.pendingAttachments = [];
    state.ws = null;

    actions.connect = vi.fn();
    actions.handleAppWakeup = vi.fn();
    actions.refreshHeaderSubtitle = vi.fn();
    actions.refreshSendBtnVisual = vi.fn();
    actions.renderPendingAttachments = vi.fn();
    actions.renderAssistantHub = vi.fn();
    actions.renderActiveSlotsBanner = vi.fn();
    actions.syncAppChromeState = vi.fn();
    actions.renderHostSwitcher = vi.fn();
    actions.renderWsPickerTargets = vi.fn();
    actions.applySlotsOverview = vi.fn();
    actions.setStreamingState = vi.fn((val: boolean) => {
      state.isStreaming = val;
    });
    actions.clearOptimisticPlaceholder = vi.fn();
    actions.clearConversationLoading = vi.fn();
    actions.renderHistoryBatch = vi.fn();
    actions.restoreSlotDraft = vi.fn();
    actions.saveCurrentSlotState = vi.fn();
    actions.renderHeroDeck = vi.fn();
    actions.resetRenderedHistoryState = vi.fn(() => {
      state.renderedIds.clear();
    });
    actions.closeDrawer = vi.fn();
    actions.setMainView = vi.fn();
    actions.syncSuperTeamsSubscription = vi.fn();
    actions.closeConflictingMainSheets = vi.fn();
    actions.clearPendingNewConversation = clearPendingNewConversation;
    actions.syncDrawerCleanerBadge = vi.fn();
    actions.renderDeskMonitorBar = vi.fn();
    actions.renderDeskWindowsBar = vi.fn();
    actions.revokeDeskBlobUrl = vi.fn();
    actions.refreshVoiceUi = vi.fn();
    actions.closeAiCleanerModal = vi.fn();
    actions.closeSuperTeamsModal = vi.fn();
    actions.renderConvList = vi.fn();
    actions.updateConvCounts = vi.fn();
    actions.renderWorkspaceChips = vi.fn();
    actions.renderMoreBentoGrid = vi.fn();
    actions.resetPromptHistoryState = vi.fn();
    actions.abortActiveVoiceRecognition = vi.fn();
    actions.closeDesktopModal = vi.fn();
    actions.closeVoiceConsentModal = vi.fn();
    actions.closeCommandPalette = vi.fn();
    actions.renderIdeActionButtons = vi.fn();
  });

  afterEach(() => {
    vi.useRealTimers();
    clearPendingNewConversation('', false);
    if (state.pongWatchdog) {
      clearTimeout(state.pongWatchdog);
      state.pongWatchdog = null;
    }
    if (state.reconnectTimer) {
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }
    if (state.pingTimer) {
      clearInterval(state.pingTimer);
      state.pingTimer = null;
    }
    state.ws = null;
  });

  it('never kicks an explicit new:<hex> blank page back to an old conversation on full hello reconnect, while default-chat still reattaches', () => {
    saveHostActiveConv('host-v33-1', { cid: 'old-conv-1', store: 'ide' });
    const { sock, sent } = makeFakeSocket();
    state.ws = sock;
    state.connEpoch = 2;
    bindSocketEvents(sock, 2);

    // 1) Server is explicitly on a blank `new:*` slot -> MUST stay blank and NOT send `select_conversation`
    sock.onmessage!({
      data: JSON.stringify({
        type: 'hello',
        resumed: false,
        resume_seq: 5,
        host_id: 'host-v33-1',
        host_label: 'Workstation',
        server_boot_id: 'boot-v33',
        nav_seq: 3,
        slot: 'new:abcd1234',
        active_conversation_id: '',
        active_store: 'ide',
        active_title: '新建电脑对话',
        busy: false,
        history: [],
      }),
    } as MessageEvent);

    expect(sent.some((m) => m.type === 'select_conversation')).toBe(false);
    expect(state.activeSlot).toBe('new:abcd1234');
    expect(state.activeConvId).toBe('');
    expect(loadHostActiveConv('host-v33-1')).toBeNull();

    // 2) Cold restart onto `default-chat` with remembered conversation -> still reattaches normally
    saveHostActiveConv('host-v33-1', { cid: 'old-conv-2', store: 'codex' });
    state.activeConvId = 'old-conv-2';
    state.activeConvStore = 'codex';
    sock.onmessage!({
      data: JSON.stringify({
        type: 'hello',
        resumed: false,
        resume_seq: 1,
        host_id: 'host-v33-1',
        host_label: 'Workstation',
        server_boot_id: 'boot-cold',
        nav_seq: 0,
        slot: 'default-chat',
        active_conversation_id: '',
        active_store: '',
        busy: false,
        history: [],
      }),
    } as MessageEvent);

    const sel = sent.find((m) => m.type === 'select_conversation');
    expect(sel).toBeDefined();
    expect(sel?.conversation_id).toBe('old-conv-2');
    expect(sel?.store).toBe('codex');
  });

  it('queues startNewConversation seamlessly across offline/mid-reconnect drops and dispatches after hello without reattaching old chat', () => {
    saveHostActiveConv('host-v33-1', { cid: 'old-conv-1', store: 'ide' });
    state.renderedIds.add('msg-old-1');

    // (a) Click new page while socket is temporarily disconnected -> queues cleanly without failing
    state.ws = null;
    startNewConversation('F:\\Projects\\demo', 'codex', false);
    expect(state.pendingNewConvReqId).toBeTruthy();
    expect(state.pendingControlFrame?.payload?.type).toBe('new_conversation');
    expect(state.pendingControlFrame?.payload?.workspace).toBe('F:\\Projects\\demo');
    expect(state.renderedIds.size).toBe(0);

    // Reconnect and receive full hello -> MUST dispatch queued `new_conversation` and NOT reattach `old-conv-1`
    const { sock: sock1, sent: sent1 } = makeFakeSocket();
    state.ws = sock1;
    state.connEpoch = 4;
    bindSocketEvents(sock1, 4);

    sock1.onmessage!({
      data: JSON.stringify({
        type: 'hello',
        resumed: false,
        resume_seq: 1,
        host_id: 'host-v33-1',
        host_label: 'Workstation',
        server_boot_id: 'boot-1',
        nav_seq: 1,
        slot: 'default-chat',
        active_conversation_id: '',
        active_store: '',
        busy: false,
        history: [],
      }),
    } as MessageEvent);

    expect(sent1.some((m) => m.type === 'select_conversation')).toBe(false);
    const queuedNew = sent1.find((m) => m.type === 'new_conversation');
    expect(queuedNew).toBeDefined();
    expect(queuedNew?.workspace).toBe('F:\\Projects\\demo');
    expect(queuedNew?.target).toBe('codex');

    // (b) Drop socket mid-flight AFTER sending `new_conversation` and BEFORE `clear_history` arrives -> preserves pending request for retry
    const reqIdInflight = state.pendingNewConvReqId;
    sock1.onclose!({ code: 1006 } as CloseEvent);
    expect(state.pendingNewConvReqId).toBe(reqIdInflight);
    expect(state.pendingControlFrame?.payload?.type).toBe('new_conversation');
    expect(state.pendingControlFrame?.payload?.req_id).toBe(reqIdInflight);
  });

  it('drops stale late clear_history frames whose req_id already timed out and rolled back', () => {
    vi.useFakeTimers();
    const { sock } = makeFakeSocket();
    state.ws = sock;
    state.connEpoch = 6;
    state.activeConvId = 'conv-stay-open';
    state.activeConvStore = 'ide';
    state.activeSlot = 'ide:conv-stay-open';
    bindSocketEvents(sock, 6);

    startNewConversation('', 'ide', true);
    const timedOutReqId = state.pendingNewConvReqId;
    expect(timedOutReqId).toBeTruthy();

    // Advance 8s -> timeout rolls back activeConvId and records reqId as expired
    vi.advanceTimersByTime(8100);
    expect(state.pendingNewConvReqId).toBe('');
    expect(state.activeConvId).toBe('conv-stay-open');
    expect(state.expiredNewConvReqIds.has(timedOutReqId)).toBe(true);

    // Late `clear_history` arrives at 9s -> MUST be dropped so rolled-back session is not wiped
    sock.onmessage!({
      data: JSON.stringify({
        type: 'clear_history',
        nav_seq: 9,
        slot: 'new:late9999',
        target_store: 'ide',
        req_id: timedOutReqId,
      }),
    } as MessageEvent);

    expect(state.activeConvId).toBe('conv-stay-open');
    expect(state.activeSlot).toBe('ide:conv-stay-open');
    expect(state.expiredNewConvReqIds.has(timedOutReqId)).toBe(false);
  });

  it('deduplicates rapid list_conversations requests within 2.5s window while allowing forced refresh', () => {
    vi.useFakeTimers();
    const { sock, sent } = makeFakeSocket();
    state.ws = sock;
    state.connEpoch = 7;
    bindSocketEvents(sock, 7);

    // First call sends immediately
    expect(requestConversationsListIfStale(false)).toBe(true);
    expect(sent.filter((m) => m.type === 'list_conversations')).toHaveLength(1);

    // Server replies with conversations_list -> marks fresh timestamp & caches items
    sock.onmessage!({
      data: JSON.stringify({
        type: 'conversations_list',
        active_id: '',
        current_workspace: 'F:\\Projects\\stayy',
        items: [
          {
            conversation_id: 'c1',
            store: 'ide',
            title: 'Demo',
            preview: '',
            workspace: 'F:\\Projects\\stayy',
            updated_ms: Date.now(),
          },
        ],
        workspaces: ['F:\\Projects\\stayy'],
      }),
    } as MessageEvent);

    // Burst opens of wsPickerModal / drawer within 2.5s -> skipped
    expect(requestConversationsListIfStale(false)).toBe(false);
    expect(requestConversationsListIfStale(false)).toBe(false);
    expect(sent.filter((m) => m.type === 'list_conversations')).toHaveLength(1);

    // Explicit force=true bypasses TTL
    expect(requestConversationsListIfStale(true)).toBe(true);
    expect(sent.filter((m) => m.type === 'list_conversations')).toHaveLength(2);

    // After 2.6s TTL expiry, normal call refreshes again
    vi.advanceTimersByTime(2600);
    expect(requestConversationsListIfStale(false)).toBe(true);
    expect(sent.filter((m) => m.type === 'list_conversations')).toHaveLength(3);
  });

  it('keeps same-origin Cookie mode on same-origin routing when switching host without a Bearer token', () => {
    const prof = upsertHostProfile(
      {
        hostId: 'cookie-host-1',
        hostLabel: 'CookiePC',
        token: '',
        endpoints: {
          tunnelUrl: 'https://pri-cookie.trycloudflare.com',
          backupTunnelUrls: ['https://stb-cookie.trycloudflare.com'],
        },
      },
      true
    );
    state.isStaticShell = false;
    state.token = '';
    state.useRemoteHostRouting = false;

    switchActiveHost(prof.hostId);
    expect(state.token).toBe('');
    expect(state.useRemoteHostRouting).toBe(false);
  });
});
