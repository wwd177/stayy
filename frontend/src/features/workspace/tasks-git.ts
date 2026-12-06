import { $, actions, state } from '../../state/store';
import type { TaskCatalogItem, TaskRunState, WorkspaceGitChange, WorkspaceGitCommit } from '../../types/protocol';
import { copyTextSafe, escapeHtml } from '../../utils/escape';

const MAX_LOG_CHARS = 260000;
let discardConfirmTimer: ReturnType<typeof setTimeout> | null = null;

function sendWs(payload: Record<string, unknown>): boolean {
  if (state.ws && state.ws.readyState === 1) {
    state.ws.send(JSON.stringify(payload));
    return true;
  }
  return false;
}

export function clearDiscardTimer(): void {
  if (discardConfirmTimer) {
    clearTimeout(discardConfirmTimer);
    discardConfirmTimer = null;
  }
}

export function isGitWriteEnabled(): boolean {
  return Boolean(state.serverCapabilities?.remote_git_write?.enabled);
}

export function isTaskRunnerEnabled(): boolean {
  return Boolean(state.taskRunnerEnabled || state.serverCapabilities?.remote_task_runner?.enabled);
}

export function requestTasksList(): void {
  sendWs({ type: 'tasks_list' });
}

export function updateTaskRunBadge(): void {
  const badge = $('taskRunBadge');
  const tabBtn = $('wsTabTasks');
  let runningCnt = 0;
  state.taskRuns.forEach((r) => {
    if (r.status === 'running') runningCnt++;
  });
  if (badge) badge.textContent = String(runningCnt);
  if (tabBtn) tabBtn.classList.toggle('has-running-task', runningCnt > 0);
}

function appendChangeRowWithActions(
  container: HTMLElement,
  ch: WorkspaceGitChange,
  mode: 'staged' | 'unstaged' | 'readonly',
  allowWrite: boolean
): void {
  const stUp = (ch.status || 'M').toUpperCase();
  const stCls = stUp.includes('D') ? 'd' : stUp.includes('A') || stUp.includes('?') ? 'a' : 'm';

  const item = document.createElement('div');
  item.className = 'git-file-item';

  const mainBtn = document.createElement('button');
  mainBtn.type = 'button';
  mainBtn.className = 'git-file-main';
  mainBtn.innerHTML = `
    <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1">${escapeHtml(ch.path)}</span>
    <span class="git-st ${stCls}">${escapeHtml(stUp)}</span>
  `;
  mainBtn.onclick = () => {
    sendWs({ type: 'workspace_diff', path: ch.path });
  };
  item.appendChild(mainBtn);

  if (allowWrite && mode !== 'readonly') {
    const acts = document.createElement('div');
    acts.className = 'git-file-actions';

    if (mode === 'staged') {
      const unBtn = document.createElement('button');
      unBtn.type = 'button';
      unBtn.className = 'git-act-btn';
      unBtn.dataset.gitAct = 'unstage';
      unBtn.dataset.path = ch.path;
      unBtn.textContent = '取消暂存';
      unBtn.disabled = state.gitBusy;
      unBtn.onclick = () => {
        state.gitBusy = true;
        actions.renderWsInspector();
        if (
          !sendWs({
            type: 'git_unstage',
            path: ch.path,
            slot: state.activeSlot,
            workspace: state.latestWsData?.workspace || '',
          })
        ) {
          state.gitBusy = false;
          actions.renderWsInspector();
        }
      };
      acts.appendChild(unBtn);
    } else {
      const stBtn = document.createElement('button');
      stBtn.type = 'button';
      stBtn.className = 'git-act-btn';
      stBtn.dataset.gitAct = 'stage';
      stBtn.dataset.path = ch.path;
      stBtn.textContent = '暂存';
      stBtn.disabled = state.gitBusy;
      stBtn.onclick = () => {
        state.gitBusy = true;
        actions.renderWsInspector();
        if (
          !sendWs({
            type: 'git_stage',
            path: ch.path,
            slot: state.activeSlot,
            workspace: state.latestWsData?.workspace || '',
          })
        ) {
          state.gitBusy = false;
          actions.renderWsInspector();
        }
      };
      acts.appendChild(stBtn);

      const isConfirming = state.gitDiscardPendingPath === ch.path;
      const disBtn = document.createElement('button');
      disBtn.type = 'button';
      disBtn.className = 'git-act-btn' + (isConfirming ? ' danger-confirm' : '');
      disBtn.dataset.gitAct = 'discard';
      disBtn.dataset.path = ch.path;
      disBtn.textContent = isConfirming ? '确认还原?' : '还原';
      disBtn.disabled = state.gitBusy;
      disBtn.onclick = () => {
        if (state.gitDiscardPendingPath !== ch.path) {
          clearDiscardTimer();
          state.gitDiscardPendingPath = ch.path;
          discardConfirmTimer = setTimeout(() => {
            if (state.gitDiscardPendingPath === ch.path) {
              state.gitDiscardPendingPath = '';
              if (state.wsTab === 'git') actions.renderWsInspector();
            }
          }, 3500);
          actions.renderWsInspector();
          return;
        }
        clearDiscardTimer();
        state.gitDiscardPendingPath = '';
        state.gitBusy = true;
        actions.renderWsInspector();
        if (
          !sendWs({
            type: 'git_discard',
            path: ch.path,
            slot: state.activeSlot,
            workspace: state.latestWsData?.workspace || '',
          })
        ) {
          state.gitBusy = false;
          actions.renderWsInspector();
        }
      };
      acts.appendChild(disBtn);
    }

    item.appendChild(acts);
  }

  container.appendChild(item);
}

function appendRecentCommitsSection(body: HTMLElement, commits: WorkspaceGitCommit[]): void {
  if (!Array.isArray(commits) || !commits.length) return;
  const hdr = document.createElement('div');
  hdr.className = 'git-sec-hdr';
  hdr.style.marginTop = '12px';
  hdr.textContent = `最近提交记录 (${commits.length})`;
  body.appendChild(hdr);

  commits.forEach((c) => {
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'git-commit-row';
    row.dataset.sha = c.sha;
    row.innerHTML = `
      <div class="git-commit-top">
        <span class="git-commit-sha">${escapeHtml(c.short_sha || c.sha.slice(0, 8))}</span>
        <span class="git-commit-subj">${escapeHtml(c.subject || '(无提交说明)')}</span>
      </div>
      <div class="git-commit-meta">${escapeHtml(c.author || '')}${c.rel_time ? ` · ${escapeHtml(c.rel_time)}` : ''}</div>
    `;
    row.onclick = () => {
      sendWs({ type: 'workspace_git_commit', sha: c.sha });
    };
    body.appendChild(row);
  });
}

function triggerAiReviewAllChanges(changes: WorkspaceGitChange[]): void {
  if (!changes.length) return;
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  $('wsModal')?.classList.remove('show');
  if (!msgInput) return;
  const listed = changes
    .slice(0, 20)
    .map((c) => `- [${c.status || 'M'}] \`${c.path}\``)
    .join('\n');
  const moreNote = changes.length > 20 ? `\n（其余 ${changes.length - 20} 个文件已略）` : '';
  msgInput.value = `请帮我审阅当前工作区全部 ${changes.length} 项 Git 变更（重点排查逻辑缺陷、边界条件与安全隐患）：\n${listed}${moreNote}\n`;
  msgInput.dispatchEvent(new Event('input'));
  msgInput.focus();
}

export function renderGitTab(
  body: HTMLElement,
  changes: WorkspaceGitChange[],
  recentCommits: WorkspaceGitCommit[] = []
): void {
  const allowWrite = isGitWriteEnabled();
  if (!allowWrite) {
    const lockBanner = document.createElement('div');
    lockBanner.className = 'ws-banner locked';
    lockBanner.textContent = '只读视图：远程 Git 写操作默认关闭，请在电脑端开启 REMOTE_GIT_WRITE_ENABLED 后解锁暂存与提交。';
    body.appendChild(lockBanner);

    if (changes.length > 0) {
      const quickBar = document.createElement('div');
      quickBar.className = 'git-toolbar';
      quickBar.innerHTML = `<span style="font-size:12px;color:var(--text-sec)">共 ${changes.length} 项未提交改动</span><button type="button" id="gitAiReviewAllBtn" class="pill-btn is-primary" style="padding:4px 11px;font-size:12px">AI 审阅全部变更</button>`;
      body.appendChild(quickBar);
      const revBtn = quickBar.querySelector('#gitAiReviewAllBtn') as HTMLButtonElement | null;
      if (revBtn) revBtn.onclick = () => triggerAiReviewAllChanges(changes);
      changes.forEach((ch) => appendChangeRowWithActions(body, ch, 'readonly', false));
    } else {
      const empty = document.createElement('div');
      empty.style.cssText = 'text-align:center;color:var(--text-sec);padding:18px;font-size:13px';
      empty.textContent = '✓ 工作区干净，无未提交变更';
      body.appendChild(empty);
    }

    appendRecentCommitsSection(body, recentCommits);
    return;
  }

  const stagedList = changes.filter((c) => Boolean(c.staged));
  const unstagedList = changes.filter((c) => Boolean(c.unstaged) || !c.staged);

  const toolbar = document.createElement('div');
  toolbar.className = 'git-toolbar';
  toolbar.innerHTML = `
    <span style="font-size:12px;color:var(--text-sec)">已禁 Hooks · 已暂存 <strong id="gitStagedCount">${stagedList.length}</strong> 项</span>
    <div style="display:flex;gap:6px;flex-wrap:wrap">
      ${changes.length > 0 ? '<button type="button" id="gitAiReviewAllBtn" class="git-act-btn">AI 审阅变更</button>' : ''}
      <button type="button" id="gitStageAllBtn" class="git-act-btn">全部暂存</button>
      <button type="button" id="gitUnstageAllBtn" class="git-act-btn">全部取消</button>
    </div>
  `;
  body.appendChild(toolbar);
  const revAllBtn = toolbar.querySelector('#gitAiReviewAllBtn') as HTMLButtonElement | null;
  if (revAllBtn) revAllBtn.onclick = () => triggerAiReviewAllChanges(changes);

  const stageAllBtn = toolbar.querySelector('#gitStageAllBtn') as HTMLButtonElement | null;
  if (stageAllBtn) {
    stageAllBtn.disabled = state.gitBusy || unstagedList.length === 0;
    stageAllBtn.onclick = () => {
      state.gitBusy = true;
      actions.renderWsInspector();
      if (
        !sendWs({
          type: 'git_stage',
          all: true,
          slot: state.activeSlot,
          workspace: state.latestWsData?.workspace || '',
        })
      ) {
        state.gitBusy = false;
        actions.renderWsInspector();
      }
    };
  }
  const unstageAllBtn = toolbar.querySelector('#gitUnstageAllBtn') as HTMLButtonElement | null;
  if (unstageAllBtn) {
    unstageAllBtn.disabled = state.gitBusy || stagedList.length === 0;
    unstageAllBtn.onclick = () => {
      state.gitBusy = true;
      actions.renderWsInspector();
      if (
        !sendWs({
          type: 'git_unstage',
          all: true,
          slot: state.activeSlot,
          workspace: state.latestWsData?.workspace || '',
        })
      ) {
        state.gitBusy = false;
        actions.renderWsInspector();
      }
    };
  }

  if (!changes.length) {
    const cleanBox = document.createElement('div');
    cleanBox.style.cssText = 'text-align:center;color:var(--text-sec);padding:18px;font-size:13px';
    cleanBox.textContent = '✓ 工作区干净，无未提交变更';
    body.appendChild(cleanBox);
    appendRecentCommitsSection(body, recentCommits);
    return;
  }

  if (stagedList.length > 0) {
    const hdr = document.createElement('div');
    hdr.className = 'git-sec-hdr';
    hdr.textContent = `已暂存 (${stagedList.length})`;
    body.appendChild(hdr);
    stagedList.forEach((ch) => appendChangeRowWithActions(body, ch, 'staged', true));
  }

  if (unstagedList.length > 0) {
    const hdr = document.createElement('div');
    hdr.className = 'git-sec-hdr';
    hdr.textContent = `未暂存 / 未跟踪 (${unstagedList.length})`;
    body.appendChild(hdr);
    unstagedList.forEach((ch) => appendChangeRowWithActions(body, ch, 'unstaged', true));
  }

  const commitBox = document.createElement('div');
  commitBox.className = 'git-commit-box';
  commitBox.innerHTML = `
    <input id="gitCommitMsgInput" class="token-input" type="text" maxlength="500" placeholder="输入提交说明（例如：feat: 完善任务流）..." />
    <button type="button" id="gitCommitBtn" class="primary-btn">${state.gitBusy ? '正在提交...' : `提交已暂存 (${stagedList.length})`}</button>
  `;
  body.appendChild(commitBox);

  const msgInp = commitBox.querySelector('#gitCommitMsgInput') as HTMLInputElement | null;
  const commitBtn = commitBox.querySelector('#gitCommitBtn') as HTMLButtonElement | null;
  const syncCommitBtn = () => {
    if (!commitBtn) return;
    commitBtn.disabled = state.gitBusy || stagedList.length === 0 || !state.gitCommitMsg.trim();
  };
  if (msgInp) {
    msgInp.value = state.gitCommitMsg;
    msgInp.disabled = state.gitBusy;
    msgInp.oninput = () => {
      state.gitCommitMsg = msgInp.value;
      syncCommitBtn();
    };
  }
  if (commitBtn) {
    syncCommitBtn();
    commitBtn.onclick = () => {
      const cleanMsg = state.gitCommitMsg.trim();
      if (!cleanMsg || stagedList.length === 0) return;
      state.gitBusy = true;
      actions.renderWsInspector();
      if (
        !sendWs({
          type: 'git_commit',
          message: cleanMsg,
          slot: state.activeSlot,
          workspace: state.latestWsData?.workspace || '',
        })
      ) {
        state.gitBusy = false;
        actions.renderWsInspector();
      }
    };
  }
  appendRecentCommitsSection(body, recentCommits);
}

function formatRunStatusBadge(run: TaskRunState): { cls: string; label: string } {
  if (run.status === 'running') return { cls: 'running', label: '运行中' };
  if (run.status === 'succeeded') return { cls: 'succeeded', label: `已完成 (${run.exit_code ?? 0})` };
  if (run.status === 'failed') return { cls: 'failed', label: `失败 (${run.exit_code ?? 1})` };
  if (run.status === 'timeout') return { cls: 'timeout', label: '已超时' };
  if (run.status === 'cancelled') return { cls: 'cancelled', label: '已取消' };
  return { cls: '', label: run.status || '未知' };
}

export function renderTasksTab(body: HTMLElement): void {
  body.innerHTML = '';
  if (!isTaskRunnerEnabled()) {
    const lockBanner = document.createElement('div');
    lockBanner.className = 'ws-banner locked';
    lockBanner.textContent =
      '远程任务运行器默认关闭：请在电脑端开启 REMOTE_TASK_RUNNER_ENABLED，并在服务端配置受信任白名单 tasks.json。';
    body.appendChild(lockBanner);
    return;
  }

  if (state.taskConfigError) {
    const errBanner = document.createElement('div');
    errBanner.className = 'ws-banner error';
    errBanner.textContent = state.taskConfigError;
    body.appendChild(errBanner);
  }

  const catalog: TaskCatalogItem[] = Array.isArray(state.taskCatalog) ? state.taskCatalog : [];
  const hdr = document.createElement('div');
  hdr.className = 'git-sec-hdr';
  hdr.innerHTML = `<span>受信任白名单任务 (${catalog.length})</span><span style="font-weight:400">禁用 shell=True · Job Object 隔离</span>`;
  body.appendChild(hdr);

  if (!catalog.length && !state.taskConfigError) {
    const emptyEl = document.createElement('div');
    emptyEl.className = 'ws-banner';
    emptyEl.textContent = '尚未配置任何白名单任务，可在服务端 config/tasks.json 中定义（参考 config/tasks.example.json）。';
    body.appendChild(emptyEl);
  } else {
    catalog.forEach((task) => {
      const card = document.createElement('div');
      card.className = 'task-card';
      card.innerHTML = `
        <div class="task-card-meta">
          <div class="task-card-title">${escapeHtml(task.label || task.id)}</div>
          ${task.description ? `<div class="task-card-sub">${escapeHtml(task.description)}</div>` : ''}
          ${task.command_preview ? `<div class="task-card-cmd">${escapeHtml(task.command_preview)}</div>` : ''}
        </div>
        <button type="button" class="pill-btn is-primary task-run-btn" data-task-id="${escapeHtml(task.id)}" style="flex-shrink:0">▶ 运行</button>
      `;
      const runBtn = card.querySelector('.task-run-btn') as HTMLButtonElement | null;
      if (runBtn) {
        runBtn.onclick = () => {
          sendWs({ type: 'task_run', task_id: task.id });
        };
      }
      body.appendChild(card);
    });
  }

  const order = state.taskRunOrder.filter((rid) => state.taskRuns.has(rid));
  if (!order.length) return;

  const activeRun =
    (state.activeTaskRunId ? state.taskRuns.get(state.activeTaskRunId) : undefined) ||
    state.taskRuns.get(order[order.length - 1]);
  if (!activeRun) return;
  state.activeTaskRunId = activeRun.run_id;

  const runsHdr = document.createElement('div');
  runsHdr.className = 'git-sec-hdr';
  runsHdr.style.marginTop = '10px';
  runsHdr.textContent = '任务执行输出';
  body.appendChild(runsHdr);

  if (order.length > 1) {
    const chipRow = document.createElement('div');
    chipRow.style.cssText = 'display:flex;gap:6px;overflow-x:auto;padding-bottom:2px';
    order
      .slice()
      .reverse()
      .slice(0, 6)
      .forEach((rid) => {
        const r = state.taskRuns.get(rid);
        if (!r) return;
        const cBtn = document.createElement('button');
        cBtn.type = 'button';
        cBtn.className = 'git-act-btn' + (rid === activeRun.run_id ? ' is-active' : '');
        cBtn.textContent = `${r.label} · ${r.status === 'running' ? '运行中' : r.status}`;
        cBtn.onclick = () => {
          state.activeTaskRunId = rid;
          actions.renderWsInspector();
        };
        chipRow.appendChild(cBtn);
      });
    body.appendChild(chipRow);
  }

  const badgeInfo = formatRunStatusBadge(activeRun);
  const ctrlBar = document.createElement('div');
  ctrlBar.style.cssText = 'display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap';
  ctrlBar.innerHTML = `
    <div style="display:flex;align-items:center;gap:6px;min-width:0">
      <span style="font-size:12.5px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(activeRun.label)}</span>
      <span id="taskStatusBadge" class="task-status-badge ${escapeHtml(badgeInfo.cls)}">${escapeHtml(badgeInfo.label)}</span>
    </div>
    <div style="display:flex;gap:6px;flex-shrink:0">
      ${activeRun.status === 'running' ? '<button type="button" id="stopTaskRunBtn" class="git-act-btn danger-confirm">■ 停止</button>' : ''}
      <button type="button" id="copyTaskLogBtn" class="git-act-btn">复制输出</button>
      <button type="button" id="quoteTaskLogBtn" class="git-act-btn">引用到对话</button>
    </div>
  `;
  body.appendChild(ctrlBar);

  const stopBtn = ctrlBar.querySelector('#stopTaskRunBtn') as HTMLButtonElement | null;
  if (stopBtn) {
    stopBtn.onclick = () => {
      sendWs({ type: 'task_cancel', run_id: activeRun.run_id });
    };
  }
  const copyBtn = ctrlBar.querySelector('#copyTaskLogBtn') as HTMLElement | null;
  if (copyBtn) {
    copyBtn.onclick = (ev) => {
      if (activeRun.output) void copyTextSafe(activeRun.output, ev.currentTarget as HTMLElement, '已复制');
    };
  }
  const quoteBtn = ctrlBar.querySelector('#quoteTaskLogBtn') as HTMLElement | null;
  if (quoteBtn) {
    quoteBtn.onclick = () => {
      $('wsModal')?.classList.remove('show');
      const msgInput = $('msgInput') as HTMLTextAreaElement | null;
      if (msgInput) {
        const snippet = (activeRun.output || '(无输出)').slice(-3000);
        msgInput.value = `白名单任务 \`${activeRun.task_id}\` (${badgeInfo.label}) 输出如下：\n\`\`\`\n${snippet}\n\`\`\`\n`;
        msgInput.dispatchEvent(new Event('input'));
        msgInput.focus();
      }
    };
  }

  const logBox = document.createElement('pre');
  logBox.id = 'taskLogOutput';
  logBox.className = 'task-log-box';
  logBox.dataset.runId = activeRun.run_id;
  logBox.textContent = activeRun.output || (activeRun.status === 'running' ? '正在执行，等待输出...' : '（无文本输出）');
  body.appendChild(logBox);
  logBox.scrollTop = logBox.scrollHeight;
}

export function handleTasksCatalog(data: Record<string, unknown>): void {
  state.taskRunnerEnabled = Boolean(data.enabled);
  state.taskConfigError = String(data.config_error || '');
  state.taskCatalog = Array.isArray(data.tasks) ? (data.tasks as TaskCatalogItem[]) : [];

  const runningArr = Array.isArray(data.running) ? (data.running as Array<Record<string, unknown>>) : [];
  const activeRunIds = new Set<string>();
  runningArr.forEach((raw) => {
    const rid = String(raw.run_id || '');
    if (!rid) return;
    activeRunIds.add(rid);
    const prev = state.taskRuns.get(rid);
    if (!prev) {
      state.taskRuns.set(rid, {
        run_id: rid,
        task_id: String(raw.task_id || ''),
        label: String(raw.label || raw.task_id || ''),
        status: String(raw.status || 'running'),
        exit_code: raw.exit_code !== undefined && raw.exit_code !== null ? Number(raw.exit_code) : null,
        started_ms: Number(raw.started_ms || 0),
        truncated: Boolean(raw.truncated),
        output: '',
      });
      if (!state.taskRunOrder.includes(rid)) state.taskRunOrder.push(rid);
    } else if (raw.status) {
      prev.status = String(raw.status);
    }
  });
  state.taskRuns.forEach((runObj, rid) => {
    if (runObj.status === 'running' && !activeRunIds.has(rid)) {
      runObj.status = 'cancelled';
      runObj.reason = runObj.reason || 'disconnected';
    }
  });
  updateTaskRunBadge();
  if ($('wsModal')?.classList.contains('show') && state.wsTab === 'tasks') {
    actions.renderWsInspector();
  }
}

export function handleTaskStarted(data: Record<string, unknown>): void {
  const rid = String(data.run_id || '');
  if (!rid) return;
  const runObj: TaskRunState = {
    run_id: rid,
    task_id: String(data.task_id || ''),
    label: String(data.label || data.task_id || ''),
    status: 'running',
    exit_code: null,
    started_ms: Number(data.started_ms || Date.now()),
    output: '',
  };
  state.taskRuns.set(rid, runObj);
  if (!state.taskRunOrder.includes(rid)) {
    state.taskRunOrder.push(rid);
  }
  while (state.taskRunOrder.length > 15) {
    const oldId = state.taskRunOrder.shift();
    if (oldId && oldId !== rid) state.taskRuns.delete(oldId);
  }
  state.activeTaskRunId = rid;
  updateTaskRunBadge();
  if ($('wsModal')?.classList.contains('show') && state.wsTab === 'tasks') {
    actions.renderWsInspector();
  }
}

export function handleTaskOutput(data: Record<string, unknown>): void {
  const rid = String(data.run_id || '');
  const chunk = String(data.chunk || '');
  if (!rid || !chunk) return;
  let run = state.taskRuns.get(rid);
  if (!run) {
    run = {
      run_id: rid,
      task_id: '',
      label: rid,
      status: 'running',
      exit_code: null,
      output: '',
    };
    state.taskRuns.set(rid, run);
    if (!state.taskRunOrder.includes(rid)) state.taskRunOrder.push(rid);
  }
  const combined = run.output + chunk;
  run.output = combined.length > MAX_LOG_CHARS ? combined.slice(-MAX_LOG_CHARS) : combined;

  const livePre = $('taskLogOutput');
  if (livePre && livePre.dataset.runId === rid && state.wsTab === 'tasks') {
    livePre.textContent = run.output;
    livePre.scrollTop = livePre.scrollHeight;
  }
}

export function handleTaskFinished(data: Record<string, unknown>): void {
  const rid = String(data.run_id || '');
  if (!rid) return;
  const run = state.taskRuns.get(rid);
  if (run) {
    run.status = String(data.status || 'succeeded');
    run.exit_code = data.exit_code !== undefined && data.exit_code !== null ? Number(data.exit_code) : null;
    run.reason = String(data.reason || '');
    run.truncated = Boolean(data.truncated);
    run.finished_ms = Number(data.finished_ms || Date.now());
  }
  updateTaskRunBadge();
  if ($('wsModal')?.classList.contains('show') && state.wsTab === 'tasks') {
    actions.renderWsInspector();
  }
}

export function handleTaskError(_data: Record<string, unknown>): void {
  updateTaskRunBadge();
  if ($('wsModal')?.classList.contains('show') && state.wsTab === 'tasks') {
    actions.renderWsInspector();
  }
}

export function handleGitActionResult(data: Record<string, unknown>): void {
  state.gitBusy = false;
  clearDiscardTimer();
  state.gitDiscardPendingPath = '';
  if (data.ok && data.action === 'commit') {
    state.gitCommitMsg = '';
  }
  if ($('wsModal')?.classList.contains('show') && state.wsTab === 'git') {
    actions.renderWsInspector();
  }
}
