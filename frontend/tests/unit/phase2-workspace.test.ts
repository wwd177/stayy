import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { initWorkspaceBindings, renderWsInspector } from '../../src/features/workspace/inspector';
import {
  clearDiscardTimer,
  handleGitActionResult,
  handleTaskFinished,
  handleTaskOutput,
  handleTaskStarted,
  handleTasksCatalog,
  renderGitTab,
  renderTasksTab,
} from '../../src/features/workspace/tasks-git';
import { actions, state } from '../../src/state/store';

describe('Phase 2 workspace Tasks & Controlled Git Write UI', () => {
  const sentFrames: Array<Record<string, unknown>> = [];

  beforeEach(() => {
    vi.useFakeTimers();
    sentFrames.length = 0;
    document.body.innerHTML = `
      <div id="wsModal" class="overlay show">
        <span id="wsModalTitle">工作区</span>
        <span id="gitCntBadge">0</span>
        <span id="gitBranchLbl"></span>
        <span id="taskRunBadge">0</span>
        <button id="refreshWsBtn"></button>
        <button id="closeWsBtn"></button>
        <button id="wsTabGit"></button>
        <button id="wsTabFiles"></button>
        <button id="wsTabTasks"></button>
        <button id="wsTabSys"></button>
        <div id="wsBody"></div>
      </div>
      <textarea id="msgInput"></textarea>
    `;

    state.wsTab = 'git';
    state.serverCapabilities = null;
    state.latestWsData = {
      workspace: 'C:\\repo\\demo',
      git: {
        is_git: true,
        branch: 'main',
        changes: [
          { path: 'staged.ts', status: 'M ', staged: true, unstaged: false },
          { path: 'dirty.ts', status: ' M', staged: false, unstaged: true },
        ],
      },
      dir: { rel_dir: '', entries: [] },
    };
    state.taskCatalog = [];
    state.taskRunnerEnabled = false;
    state.taskConfigError = '';
    state.taskRuns.clear();
    state.taskRunOrder = [];
    state.activeTaskRunId = '';
    state.gitCommitMsg = '';
    state.gitBusy = false;
    state.gitDiscardPendingPath = '';
    state.ws = {
      readyState: 1,
      send: (raw: string) => {
        sentFrames.push(JSON.parse(raw) as Record<string, unknown>);
      },
    } as unknown as WebSocket;

    actions.renderWsInspector = renderWsInspector;
    initWorkspaceBindings();
  });

  afterEach(() => {
    clearDiscardTimer();
    vi.useRealTimers();
  });

  it('keeps Git write controls locked when remote_git_write is disabled and unlocks stage/discard/commit when enabled', () => {
    const body = document.getElementById('wsBody')!;
    renderGitTab(body, state.latestWsData!.git!.changes!);
    expect(body.textContent).toContain('只读视图');
    expect(document.getElementById('gitCommitBtn')).toBeNull();

    body.innerHTML = '';
    state.serverCapabilities = { remote_git_write: { enabled: true } };
    renderGitTab(body, state.latestWsData!.git!.changes!);
    expect(body.textContent).toContain('已暂存 (1)');
    expect(body.textContent).toContain('未暂存 / 未跟踪 (1)');

    const stageBtn = body.querySelector('[data-git-act="stage"][data-path="dirty.ts"]') as HTMLButtonElement;
    stageBtn.click();
    expect(sentFrames.pop()).toEqual({
      type: 'git_stage',
      path: 'dirty.ts',
      slot: '',
      workspace: 'C:\\repo\\demo',
    });

    // Double-click confirmation guard for discard
    state.gitBusy = false;
    renderWsInspector();
    const disBtn1 = document.querySelector('[data-git-act="discard"][data-path="dirty.ts"]') as HTMLButtonElement;
    expect(disBtn1.textContent).toBe('还原');
    disBtn1.click();
    expect(sentFrames).toHaveLength(0);
    const disBtn2 = document.querySelector('[data-git-act="discard"][data-path="dirty.ts"]') as HTMLButtonElement;
    expect(disBtn2.textContent).toBe('确认还原?');
    disBtn2.click();
    expect(sentFrames.pop()).toEqual({
      type: 'git_discard',
      path: 'dirty.ts',
      slot: '',
      workspace: 'C:\\repo\\demo',
    });

    // Commit flow
    state.gitBusy = false;
    renderWsInspector();
    const inp = document.getElementById('gitCommitMsgInput') as HTMLInputElement;
    const cmBtn = document.getElementById('gitCommitBtn') as HTMLButtonElement;
    expect(cmBtn.disabled).toBe(true);
    inp.value = 'feat: unit commit';
    inp.dispatchEvent(new Event('input'));
    expect(cmBtn.disabled).toBe(false);
    cmBtn.click();
    expect(sentFrames.pop()).toEqual({
      type: 'git_commit',
      message: 'feat: unit commit',
      slot: '',
      workspace: 'C:\\repo\\demo',
    });

    handleGitActionResult({ ok: true, action: 'commit', commit_sha: 'abc1234' });
    expect(state.gitCommitMsg).toBe('');
    expect(state.gitBusy).toBe(false);
  });

  it('renders whitelisted tasks, streams incremental output without wiping panel, and cancels active run', () => {
    state.wsTab = 'tasks';
    const body = document.getElementById('wsBody')!;
    renderTasksTab(body);
    expect(body.textContent).toContain('远程任务运行器默认关闭');

    handleTasksCatalog({
      enabled: true,
      tasks: [{ id: 'pytest-fast', label: '快速测试', command_preview: 'python -m pytest -q' }],
      running: [],
      config_error: '',
    });
    const runBtn = body.querySelector('.task-run-btn[data-task-id="pytest-fast"]') as HTMLButtonElement;
    expect(runBtn).not.toBeNull();
    runBtn.click();
    expect(sentFrames.pop()).toEqual({ type: 'task_run', task_id: 'pytest-fast' });

    handleTaskStarted({ run_id: 'tr_1', task_id: 'pytest-fast', label: '快速测试', started_ms: 100 });
    expect(document.getElementById('taskRunBadge')?.textContent).toBe('1');

    const logPreBefore = document.getElementById('taskLogOutput');
    handleTaskOutput({ run_id: 'tr_1', chunk: 'line 1\n' });
    handleTaskOutput({ run_id: 'tr_1', chunk: 'line 2\n' });
    const logPreAfter = document.getElementById('taskLogOutput');
    expect(logPreAfter).toBe(logPreBefore);
    expect(logPreAfter?.textContent).toContain('line 1\nline 2');

    const stopBtn = document.getElementById('stopTaskRunBtn') as HTMLButtonElement;
    stopBtn.click();
    expect(sentFrames.pop()).toEqual({ type: 'task_cancel', run_id: 'tr_1' });

    handleTaskFinished({ run_id: 'tr_1', task_id: 'pytest-fast', status: 'cancelled', exit_code: 1 });
    expect(document.getElementById('taskRunBadge')?.textContent).toBe('0');
    expect(document.getElementById('taskStatusBadge')?.textContent).toBe('已取消');
  });
});
