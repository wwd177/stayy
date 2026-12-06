import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  handleAiCleanerEscape,
  handleAiCleanerMessage,
  openAiCleanerModal,
} from '../../src/features/ecosystem/ai-cleaner-ui';
import {
  handleSuperTeamsEscape,
  handleSuperTeamsMessage,
  openSuperTeamsModal,
  renderSuperTeamsModal,
} from '../../src/features/ecosystem/super-teams-ui';
import {
  finalizeAssistantBubble,
  initChatHistoryBindings,
  resetRenderedHistoryState,
} from '../../src/features/chat/history';
import { renderDiffDetail } from '../../src/features/workspace/inspector';
import { actions, state } from '../../src/state/store';

class MockSocket {
  readyState = 1;
  sent: Array<Record<string, unknown>> = [];
  send(raw: string): void {
    this.sent.push(JSON.parse(raw));
  }
}

describe('Stayy V2.6 Native-Standard Integration Cohesion', () => {
  let sock: MockSocket;

  beforeEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = `
      <div id="toast" class="toast"></div>
      <div id="chatScroll"><div id="emptyHero"></div></div>
      <button id="jumpBottomBtn" type="button"></button>
      <textarea id="msgInput"></textarea>
      <div id="wsModal" class="overlay show">
        <div id="wsBody"></div>
      </div>
      <div id="aiCleanerModal" class="overlay">
        <div id="aiCleanerSub"></div>
        <div id="aiCleanerBody"></div>
      </div>
      <div id="superTeamsModal" class="overlay">
        <span id="stConnBadge"></span>
        <button id="stWakeBtn"></button>
        <button id="stFocusBtn"></button>
        <div id="superTeamsBody"></div>
      </div>
    `;
    sock = new MockSocket();
    state.ws = sock as unknown as WebSocket;
    state.activeSlot = 'ide:conv-1';
    state.slotDrafts = {};
    state.serverCapabilities = {
      super_teams: { enabled: true },
      ai_cleaner: { enabled: true },
    } as typeof state.serverCapabilities;
    state.aiCleanerOverview = null;
    state.aiCleanerPlan = null;
    state.aiCleanerPlanSelectedIds = [];
    state.aiCleanerPlanConfirming = false;
    state.aiCleanerPartialBlocked = null;
    state.aiCleanerLastApplyResult = null;
    state.aiCleanerSelectedZoneTab = 'all';

    state.superTeamsState = null;
    state.superTeamsActiveChatId = '';
    state.superTeamsActiveChat = null;
    state.superTeamsActiveTab = 'chat';
    state.superTeamsActiveSubModal = '';
    state.superTeamsEditingAgentId = '';
    state.superTeamsPendingConfirmAction = '';
    state.superTeamsRevertConfirming = false;
    state.superTeamsWorkspaces = [];
    state.superTeamsSnapshotDiff = null;
    state.superTeamsPipeline = null;
    state.swRegRef = null;

    resetRenderedHistoryState();
    actions.setMainView = vi.fn();
    actions.openWsModal = vi.fn();
    actions.openSuperTeamsWithDraft = vi.fn();
  });

  it('Escape closes Super Teams confirmation -> sub-drawer -> outer modal in strict layered order', () => {
    openSuperTeamsModal();
    handleSuperTeamsMessage({
      type: 'st_state',
      ok: true,
      embedded: true,
      online: true,
      mode: 'embedded_daemon',
      stayy_write_allowed: true,
      agents: [{ id: 'ag-1', name: 'Astra', role: '红队', adapter: 'openai_api', enabled: true, ready: true, isApiAdapter: true }],
      chats: [
        {
          id: 'grp-1',
          type: 'group',
          name: '核心架构组',
          groupMode: 'dual_core',
          workspaceLabel: 'stayy',
          memberIds: ['ag-1'],
          busy: false,
          readOnly: false,
        },
      ],
    });
    handleSuperTeamsMessage({
      type: 'st_chat_detail',
      ok: true,
      chat: {
        id: 'grp-1',
        type: 'group',
        name: '核心架构组',
        groupMode: 'dual_core',
        workspaceLabel: 'stayy',
        memberIds: ['ag-1'],
        messages: [],
        tasks: [],
        busy: false,
        readOnly: false,
        totalMessages: 0,
        hasMore: false,
        oldestMessageId: '',
      },
    });
    state.superTeamsActiveSubModal = 'snapshot_diff';
    state.superTeamsSnapshotDiff = {
      id: 'snap-1',
      chatId: 'grp-1',
      totalAdded: 2,
      totalRemoved: 1,
      reverted: false,
      partiallyReverted: false,
      files: [{ relPath: 'app.ts', status: 'modified', added: 2, removed: 1, reversible: true, itemReverted: false, diffText: '+ok' }],
    };
    state.superTeamsRevertConfirming = true;
    renderSuperTeamsModal();

    // 1st Escape cancels revert confirmation only
    expect(handleSuperTeamsEscape()).toBe(true);
    expect(state.superTeamsRevertConfirming).toBe(false);
    expect(state.superTeamsActiveSubModal).toBe('snapshot_diff');
    expect(document.getElementById('superTeamsModal')!.classList.contains('show')).toBe(true);

    // 2nd Escape closes sub-drawer only
    expect(handleSuperTeamsEscape()).toBe(true);
    expect(state.superTeamsActiveSubModal).toBe('');
    expect(document.getElementById('superTeamsModal')!.classList.contains('show')).toBe(true);

    // 3rd Escape closes outer Super Teams modal and unsubscribes
    expect(handleSuperTeamsEscape()).toBe(true);
    expect(document.getElementById('superTeamsModal')!.classList.contains('show')).toBe(false);
    expect(sock.sent.some((m) => m.type === 'st_unsubscribe')).toBe(true);
  });

  it('Escape cancels AI Cleaner confirmation first, then closes modal on second press', () => {
    openAiCleanerModal();
    handleAiCleanerMessage({
      type: 'ai_cleaner_overview',
      ok: true,
      installed: true,
      bundled: true,
      appVersion: '3.5.0',
      scanning: false,
      zones: [],
      cumulativeFreedBytes: 0,
      cumulativeRecycledBytes: 0,
      history: [],
      lastFullScan: null,
      zoneScans: {},
    });
    handleAiCleanerMessage({
      type: 'ai_cleaner_daily_plan_result',
      ok: true,
      plan_id: 'plan-esc-1',
      mode: 'DailySafe',
      ttlSec: 90,
      rows: [{ id: 1, title: 'Temp', pathLabel: '~\\Temp', sizeBytes: 4096, sizeFormatted: '4 KB', fileCount: 2, action: 'Delete' }],
      totalBytes: 4096,
      totalFormatted: '4 KB',
    });
    (document.getElementById('aiCleanerPlanApplyBtn') as HTMLButtonElement).click();
    expect(state.aiCleanerPlanConfirming).toBe(true);

    // 1st Escape exits confirmation step without closing modal
    expect(handleAiCleanerEscape()).toBe(true);
    expect(state.aiCleanerPlanConfirming).toBe(false);
    expect(document.getElementById('aiCleanerModal')!.classList.contains('show')).toBe(true);

    // 2nd Escape closes modal and cancels plan
    expect(handleAiCleanerEscape()).toBe(true);
    expect(document.getElementById('aiCleanerModal')!.classList.contains('show')).toBe(false);
    expect(sock.sent.some((m) => m.type === 'ai_cleaner_daily_cancel')).toBe(true);
  });

  it('AI Cleaner hands off redacted scan summary and partial-block context to Stayy main chat with zero raw host paths', () => {
    openAiCleanerModal();
    handleAiCleanerMessage({
      type: 'ai_cleaner_overview',
      ok: true,
      installed: true,
      bundled: true,
      appVersion: '3.5.0',
      scanning: false,
      zones: [
        {
          slug: 'antigravity',
          id: 'antigravity',
          displayName: 'Antigravity',
          isReadOnlyZone: false,
          detected: true,
          running: true,
          runningProcessCount: 1,
          runningProcesses: ['Antigravity.exe'],
        },
      ],
      cumulativeFreedBytes: 0,
      cumulativeRecycledBytes: 0,
      history: [],
      lastFullScan: {
        scan_id: 'sc-1',
        scope: 'full',
        zone: null,
        status: 'partial',
        generatedAt: '2026-12-06T10:00:00Z',
        readOnly: true,
        exitCode: 3,
        recycleBin: { available: true, bytes: 0, items: 0, formatted: '0 B' },
        summary: {
          safeOnlineBytes: 1048576,
          recycleCandidateBytes: 2097152,
          offlineCacheBytes: 3145728,
          diagnosticBytes: 4194304,
          reclaimableBytesExclDiagnostic: 6291456,
        },
        zones: [
          {
            slug: 'antigravity',
            id: 'antigravity',
            displayName: 'Antigravity',
            isReadOnlyZone: false,
            detected: true,
            status: 'partial',
            accessDeniedCount: 1,
            ioErrorCount: 0,
            elapsedMs: 120,
            errorMessage: '',
            running: true,
            runningProcessCount: 1,
            safeOnlineBytes: 1048576,
            recycleCandidateBytes: 2097152,
            offlineCacheBytes: 3145728,
            diagnosticBytes: 4194304,
            candidates: [],
          },
        ],
      },
      zoneScans: {},
    });

    const askBtn = document.getElementById('aiCleanerAskStayyBtn') as HTMLButtonElement;
    expect(askBtn).not.toBeNull();
    askBtn.click();

    const inp = document.getElementById('msgInput') as HTMLTextAreaElement;
    expect(document.getElementById('aiCleanerModal')!.classList.contains('show')).toBe(false);
    expect(actions.setMainView).toHaveBeenCalledWith('home');
    expect(inp.value).toContain('AI 清理助手');
    expect(inp.value).toContain('Antigravity.exe');
    expect(inp.value).toContain('1.00 MB');
    expect(inp.value).not.toContain('C:\\Users');
  });

  it('Main Chat reply and Workspace Git Diff trigger Super Teams review; Super Teams jumps to Stayy Workspace & pre-selects active project', () => {
    initChatHistoryBindings();
    finalizeAssistantBubble({ id: 'a-100', role: 'assistant', text: '建议采用双队列架构分离高频帧与控制信令。' }, false);
    const teamBtn = document.querySelector('.team-review-msg-btn[data-mid="a-100"]') as HTMLButtonElement;
    expect(teamBtn).not.toBeNull();
    teamBtn.click();
    expect(actions.openSuperTeamsWithDraft).toHaveBeenCalledWith(expect.stringContaining('双队列架构'));

    renderDiffDetail({ path: 'src/core.ts', diff: '@@ -1,2 +1,3 @@\n+export const ok = true;\n' });
    const diffTeamBtn = document.getElementById('teamReviewDiffBtn') as HTMLButtonElement;
    expect(diffTeamBtn).not.toBeNull();
    diffTeamBtn.click();
    expect(document.getElementById('wsModal')!.classList.contains('show')).toBe(false);
    expect(actions.openSuperTeamsWithDraft).toHaveBeenCalledWith(expect.stringContaining('src/core.ts'));

    // Super Teams header workspace jump + active project auto-selection in create_chat
    openSuperTeamsModal();
    handleSuperTeamsMessage({
      type: 'st_workspaces',
      ok: true,
      workspaces: [
        { id: 'ws-other', label: 'other-repo', is_stayy_active: false },
        { id: 'ws-stayy', label: 'stayy', is_stayy_active: true },
      ],
    });
    handleSuperTeamsMessage({
      type: 'st_state',
      ok: true,
      embedded: true,
      online: true,
      mode: 'embedded_daemon',
      stayy_write_allowed: false,
      agents: [{ id: 'ag-1', name: 'Astra', role: '红队', adapter: 'openai_api', enabled: true, ready: true, isApiAdapter: true }],
      chats: [
        {
          id: 'grp-1',
          type: 'group',
          name: '架构审校群',
          groupMode: 'dual_core',
          workspaceLabel: 'stayy',
          memberIds: ['ag-1'],
          busy: false,
          readOnly: true,
        },
      ],
    });
    handleSuperTeamsMessage({
      type: 'st_chat_detail',
      ok: true,
      chat: {
        id: 'grp-1',
        type: 'group',
        name: '架构审校群',
        groupMode: 'dual_core',
        workspaceLabel: 'stayy',
        memberIds: ['ag-1'],
        messages: [],
        tasks: [],
        busy: false,
        readOnly: true,
        totalMessages: 0,
        hasMore: false,
        oldestMessageId: '',
      },
    });

    // Open create_chat and assert active Stayy workspace is selected by default
    (document.getElementById('stNewGroupBtn') as HTMLButtonElement).click();
    const wsSel = document.getElementById('stCreateChatWs') as HTMLSelectElement;
    expect(wsSel.value).toBe('ws-stayy');
    expect(wsSel.options[wsSel.selectedIndex].text).toContain('Stayy 当前项目');
    (document.getElementById('stCloseSubDrawerBtn') as HTMLButtonElement).click();

    // Click workspace Git jump button -> closes Super Teams and opens Stayy native wsModal('git')
    const openWsBtn = document.getElementById('stOpenStayyWsBtn') as HTMLButtonElement;
    expect(openWsBtn).not.toBeNull();
    openWsBtn.click();
    expect(document.getElementById('superTeamsModal')!.classList.contains('show')).toBe(false);
    expect(actions.openWsModal).toHaveBeenCalledWith('git');
  });

  it('Super Teams keyboard shortcuts (Ctrl+Enter send, Ctrl+S pinboard save, Enter add task) and background completion notification work', () => {
    const showNotifSpy = vi.fn().mockResolvedValue(undefined);
    state.swRegRef = { showNotification: showNotifSpy } as unknown as ServiceWorkerRegistration;
    vi.stubGlobal('Notification', { permission: 'granted' });
    Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true });

    openSuperTeamsModal();
    handleSuperTeamsMessage({
      type: 'st_state',
      ok: true,
      embedded: true,
      online: true,
      mode: 'embedded_daemon',
      stayy_write_allowed: false,
      agents: [],
      chats: [{ id: 'grp-k', type: 'group', name: '快捷群', groupMode: 'roundtable', busy: true, readOnly: true }],
    });
    handleSuperTeamsMessage({
      type: 'st_chat_detail',
      ok: true,
      chat: {
        id: 'grp-k',
        type: 'group',
        name: '快捷群',
        groupMode: 'roundtable',
        messages: [],
        tasks: [],
        pinboard: { version: 2, content: '契约v2', updatedAt: 1000, updatedBy: '我' },
        busy: true,
        readOnly: true,
        totalMessages: 0,
        hasMore: false,
        oldestMessageId: '',
      },
    });

    // Busy -> Idle in hidden tab fires native SW background notification
    handleSuperTeamsMessage({
      type: 'st_event',
      event_name: 'chat_status',
      payload: { chatId: 'grp-k', busy: false, runToken: 'run-9' },
    });
    expect(showNotifSpy).toHaveBeenCalledWith(
      'Super Teams · Stayy',
      expect.objectContaining({ tag: 'stayy-super-teams' })
    );

    // Ctrl+Enter sends chat message
    const chatInp = document.getElementById('stMsgInput') as HTMLTextAreaElement;
    chatInp.value = '请审查权限模型';
    chatInp.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', ctrlKey: true, bubbles: true }));
    expect(sock.sent.some((m) => m.type === 'st_send' && m.content === '请审查权限模型')).toBe(true);

    // Ctrl+S saves pinboard
    (document.getElementById('stTab_pinboard') as HTMLButtonElement).click();
    const pbTa = document.getElementById('stPinboardEditor') as HTMLTextAreaElement;
    pbTa.value = '更新后的架构红线';
    pbTa.dispatchEvent(new KeyboardEvent('keydown', { key: 's', ctrlKey: true, bubbles: true }));
    expect(sock.sent.some((m) => m.type === 'st_pinboard_save' && m.content === '更新后的架构红线')).toBe(true);

    // Enter adds task
    (document.getElementById('stTab_tasks') as HTMLButtonElement).click();
    const taskInp = document.getElementById('stNewTaskInput') as HTMLInputElement;
    taskInp.value = '补充压力测试';
    taskInp.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    expect(sock.sent.some((m) => m.type === 'st_task_upsert')).toBe(true);
  });
});
