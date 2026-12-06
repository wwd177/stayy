import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  renderFilePreview,
  renderGitCommitDetail,
  renderWsInspector,
  renderWsSearchResult,
  requestWsSearch,
} from '../../src/features/workspace/inspector';
import { handleDesktopSnapshotAttached, renderDeskWindowsBar } from '../../src/features/remote/desktop';
import { renderMissionDashboard } from '../../src/features/mission/dashboard';
import { applySlotsOverview, renderActiveSlotsBanner } from '../../src/features/navigation/sidebar';
import { appendUserBubble, buildCurrentChatMarkdown, finalizeAssistantBubble, resetRenderedHistoryState } from '../../src/features/chat/history';
import { actions, state } from '../../src/state/store';

class MockSocket {
  readyState = 1;
  sent: Array<Record<string, unknown>> = [];
  send(raw: string): void {
    this.sent.push(JSON.parse(raw));
  }
}

describe('Stayy V2.5 Native Core Capability Enhancements', () => {
  let sock: MockSocket;

  beforeEach(() => {
    vi.restoreAllMocks();
    document.body.innerHTML = `
      <div id="toast" class="toast"></div>
      <div id="subInfo" data-ws-name="stayy"></div>
      <span id="activityBadge"></span>
      <div id="activeSlotsBanner" class="active-slots-banner" hidden></div>
      <div id="chatScroll"><div id="emptyHero"></div></div>
      <textarea id="msgInput"></textarea>
      <div id="wsModal" class="overlay show">
        <span id="wsModalTitle"></span>
        <span id="gitCntBadge"></span>
        <span id="gitBranchLbl"></span>
        <div id="wsBody"></div>
      </div>
      <div id="deskModal" class="overlay show">
        <div id="deskWindowsBar"></div>
        <button id="deskAttachAiBtn">截屏发给 AI</button>
      </div>
      <div id="missionControlBox"></div>
    `;
    sock = new MockSocket();
    state.ws = sock as unknown as WebSocket;
    state.activeSlot = 'ide:conv-main';
    state.activeConvId = 'conv-main';
    state.activeConvStore = 'ide';
    state.activeConvTitle = 'V2.5 核心能力验证';
    state.wsTab = 'files';
    state.wsSearchQuery = '';
    state.wsSearchLoading = false;
    state.wsSearchResult = null;
    state.sysPortFilter = '';
    state.pendingAttachments = [];
    state.slotAttachments = {};
    state.deskWindows = [];
    state.deskWindowsOpen = false;
    state.deskSnapAttaching = false;
    state.slotsOverview = { running: [], unread: [] };
    resetRenderedHistoryState();
    actions.renderPendingAttachments = vi.fn();
    actions.setMainView = vi.fn();
    actions.openWsModal = vi.fn();
    actions.openDesktopModal = vi.fn();
    actions.openDrawer = vi.fn();
    actions.storeDisplayName = (s) => (s === 'codex' ? 'Codex 电脑端' : 'Antigravity 电脑端');
    actions.renderWsInspector = renderWsInspector;
  });

  it('workspace full search renders hits, opens line window, and line-range selection quotes exact path:L2-L4', () => {
    state.latestWsData = {
      workspace: 'F:/Projects/stayy',
      git: { is_git: true, branch: 'main', ahead: 2, behind: 1, changes: [], recent_commits: [] },
      dir: { rel_dir: '', entries: [] },
    };
    requestWsSearch('targetFn');
    expect(sock.sent).toHaveLength(1);
    expect(sock.sent[0]).toMatchObject({ type: 'workspace_search', query: 'targetFn', mode: 'all' });

    renderWsSearchResult({
      ok: true,
      query: 'targetFn',
      files: [{ path: 'src/core.ts', name: 'core.ts', size: 1024 }],
      matches: [{ path: 'src/core.ts', line: 42, preview: 'export function targetFn() {' }],
      scanned_files: 12,
    });

    const hitBtn = document.querySelector('.ws-search-hit') as HTMLButtonElement | null;
    expect(hitBtn).not.toBeNull();
    hitBtn!.click();
    expect(sock.sent[1]).toMatchObject({
      type: 'workspace_file',
      path: 'src/core.ts',
      start_line: 17,
      line_count: 140,
      highlight_line: 42,
    });

    // Open highlighted line-numbered file preview and select L2..L4
    renderFilePreview({
      ok: true,
      path: 'src/core.ts',
      name: 'core.ts',
      start_line: 1,
      total_lines: 5,
      highlight_line: 2,
      content: 'const a = 1;\nexport function targetFn() {\n  return a + 2;\n}\nconsole.log(targetFn());',
    });

    const ln2 = document.querySelector('.ws-code-line[data-line="2"]') as HTMLElement;
    const ln4 = document.querySelector('.ws-code-line[data-line="4"]') as HTMLElement;
    expect(ln2.classList.contains('is-hit')).toBe(true);
    ln2.click();
    ln4.click();
    const quoteBtn = document.getElementById('quoteFileBtn') as HTMLButtonElement;
    expect(quoteBtn.textContent).toBe('引用 L2-L4');
    quoteBtn.click();

    const inp = document.getElementById('msgInput') as HTMLTextAreaElement;
    expect(inp.value).toContain('`src/core.ts:L2-L4`');
    expect(inp.value).toContain('export function targetFn()');
    expect(inp.value).toContain('return a + 2;');
  });

  it('Git tab displays ahead/behind, AI review all changes, recent commits, and commit detail view', () => {
    state.wsTab = 'git';
    state.serverCapabilities = { remote_git_write: { enabled: false } };
    state.latestWsData = {
      workspace: 'F:/Projects/stayy',
      git: {
        is_git: true,
        branch: 'main',
        ahead: 3,
        behind: 1,
        changes: [{ path: 'src/app.py', status: 'M' }],
        recent_commits: [
          { sha: 'abcdef1234567890', short_sha: 'abcdef12', subject: 'feat: native core', author: 'Dev', rel_time: '2m ago' },
        ],
      },
      dir: { rel_dir: '', entries: [] },
    };
    renderWsInspector();
    expect(document.getElementById('gitBranchLbl')?.textContent).toBe('⎇ main · ↑3 ↓1');

    const reviewBtn = document.getElementById('gitAiReviewAllBtn') as HTMLButtonElement | null;
    expect(reviewBtn).not.toBeNull();
    reviewBtn!.click();
    expect((document.getElementById('msgInput') as HTMLTextAreaElement).value).toContain('src/app.py');

    const commitRow = document.querySelector('.git-commit-row') as HTMLButtonElement | null;
    expect(commitRow).not.toBeNull();
    commitRow!.click();
    expect(sock.sent[0]).toEqual({ type: 'workspace_git_commit', sha: 'abcdef1234567890' });

    renderGitCommitDetail({
      ok: true,
      sha: 'abcdef1234567890',
      short_sha: 'abcdef12',
      subject: 'feat: native core',
      author: 'Dev',
      rel_time: '2m ago',
      diff: '+print("hello")\n-print("old")',
    });
    (document.getElementById('askCommitBtn') as HTMLButtonElement).click();
    expect((document.getElementById('msgInput') as HTMLTextAreaElement).value).toContain('abcdef12');
  });

  it('remote desktop window switcher and snapshot-to-AI attachment work cleanly', () => {
    state.deskWindowsOpen = true;
    state.deskWindows = [
      { hwnd: 1001, title: 'VS Code', process: 'Code', active: false },
      { hwnd: 2002, title: 'Chrome', process: 'chrome', active: true },
    ];
    renderDeskWindowsBar();
    const chip = document.querySelector('#deskWindowsBar .desk-mon-chip[data-hwnd="1001"]') as HTMLButtonElement;
    expect(chip).not.toBeNull();
    chip.click();
    expect(sock.sent[0]).toEqual({ type: 'desktop_focus_window', hwnd: 1001 });

    handleDesktopSnapshotAttached({
      ok: true,
      media_id: 'snap-mid-1',
      media_ticket: 'snap-tk-1',
      name: 'desk_snap_120000_ab12cd.jpg',
      path: 'F:/Projects/stayy/.runtime/inbox/desk_snap_120000_ab12cd.jpg',
      is_image: true,
    });
    expect(state.pendingAttachments).toHaveLength(1);
    expect(state.pendingAttachments[0].media_id).toBe('snap-mid-1');
    expect(state.slotAttachments['ide:conv-main']).toHaveLength(1);
    expect(actions.renderPendingAttachments).toHaveBeenCalled();
    expect((document.getElementById('msgInput') as HTMLTextAreaElement).value).toContain('电脑截屏');
  });

  it('Mission Control renders actionable running chats, Active Slots Banner toggles cleanly, and Markdown export works', () => {
    state.latestMissionData = {
      agents: [],
      running_chats: [
        { slot: 'codex:c2', conversation_id: 'c2', store: 'codex', title: '重构任务', status: '正在生成代码' },
      ],
      running_tasks: [],
      terminal_count: 1,
      pending_approvals: [],
      unread_items: [],
      notify_channels: [],
    };
    const box = document.getElementById('missionControlBox')!;
    renderMissionDashboard(box);
    expect(box.textContent).toContain('运行中 · 重构任务');
    expect(box.textContent).toContain('受控交互终端活跃 (1)');
    const stopBtn = box.querySelector('.running-chat .git-act-btn') as HTMLButtonElement;
    stopBtn.click();
    expect(sock.sent[0]).toEqual({ type: 'cancel', slot: 'codex:c2', msg_id: '' });

    // Background slots switcher strip appears only for non-active slots
    applySlotsOverview({
      running: [
        { slot: 'ide:conv-main', conversation_id: 'conv-main', store: 'ide', title: '当前对话' },
        { slot: 'codex:c2', conversation_id: 'c2', store: 'codex', title: '后台 Codex' },
      ],
      unread: [],
    });
    const banner = document.getElementById('activeSlotsBanner') as HTMLElement;
    expect(banner.hidden).toBe(false);
    expect(banner.textContent).toContain('后台 Codex');
    expect(banner.textContent).not.toContain('当前对话');

    state.slotsOverview = { running: [], unread: [] };
    renderActiveSlotsBanner();
    expect(banner.hidden).toBe(true);

    // Markdown export collects user & assistant turns
    appendUserBubble({ id: 'u1', role: 'user', text: '请帮我看报错' }, false);
    finalizeAssistantBubble({ id: 'a1', role: 'assistant', text: '原因如下：\n```py\nprint(1)\n```' }, false);
    const md = buildCurrentChatMarkdown();
    expect(md.count).toBe(2);
    expect(md.markdown).toContain('# V2.5 核心能力验证');
    expect(md.markdown).toContain('## 用户');
    expect(md.markdown).toContain('请帮我看报错');
    expect(md.markdown).toContain('## 助手');
    expect(md.markdown).toContain('print(1)');

    // PC Ports filter
    state.wsTab = 'sys';
    state.latestPcSysData = {
      system: {
        cpu_pct: 22,
        ram_pct: 48,
        ram_used_gb: 15,
        ram_total_gb: 32,
        ports: [
          { port: 8766, process: 'python', pid: 101 },
          { port: 5173, process: 'node', pid: 202 },
        ],
      },
      clipboard: { ok: true, text: 'hello' },
    };
    renderWsInspector();
    const filterInp = document.getElementById('sysPortFilterInput') as HTMLInputElement;
    filterInp.value = '5173';
    filterInp.dispatchEvent(new Event('input'));
    expect(document.querySelectorAll('#sysPortList .port-row')).toHaveLength(1);
    (document.querySelector('#sysPortList .port-diag-btn') as HTMLButtonElement).click();
    expect((document.getElementById('msgInput') as HTMLTextAreaElement).value).toContain(':5173');
  });
});
