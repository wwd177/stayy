import { $, actions, state } from '../../state/store';
import type { MissionControlSnapshot } from '../../types/protocol';
import { escapeHtml } from '../../utils/escape';

function sendWs(payload: Record<string, unknown>): boolean {
  if (state.ws && state.ws.readyState === 1) {
    state.ws.send(JSON.stringify(payload));
    return true;
  }
  return false;
}

export function requestMissionControlInspect(): void {
  sendWs({ type: 'mission_control_inspect' });
}

export function handleMissionControlState(data: Record<string, unknown>): void {
  state.latestMissionData = data as unknown as MissionControlSnapshot;
  const hostEl = $('missionControlBox');
  if (hostEl) {
    renderMissionDashboard(hostEl);
  } else if (state.currentMainView === 'assistant') {
    actions.renderAssistantHub();
  }
}

export function renderMissionDashboard(container: HTMLElement): void {
  const snap: MissionControlSnapshot = state.latestMissionData || {
    agents: state.agentCatalog,
    running_chats: state.slotsOverview.running,
    running_tasks: Array.from(state.taskRuns.values()).filter((r) => r.status === 'running'),
    terminal_count: state.termStatus === 'running' ? 1 : 0,
    pending_approvals: state.currentIdeActions,
    unread_items: state.slotsOverview.unread,
    notify_channels: [],
  };

  const runningChats = Array.isArray(snap.running_chats) ? snap.running_chats : [];
  const runningTasks = Array.isArray(snap.running_tasks) ? snap.running_tasks : [];
  const approvals = Array.isArray(snap.pending_approvals) ? snap.pending_approvals : [];
  const unread = Array.isArray(snap.unread_items) ? snap.unread_items : [];
  const notifyChs = Array.isArray(snap.notify_channels) ? snap.notify_channels : [];
  const agents = Array.isArray(snap.agents) ? snap.agents : [];
  const readyAgents = agents.filter((a) => a && (a.configured || a.installed)).length;

  container.className = 'mission-panel';
  container.innerHTML = '';

  const hdr = document.createElement('div');
  hdr.className = 'mission-hdr';
  hdr.innerHTML = `
    <div style="display:flex;align-items:center;gap:7px">
      <span class="mission-title">Mission Control 指挥舱</span>
      <span style="font-size:11px;color:var(--text-muted)">${readyAgents} 个就绪 Agent${notifyChs.length ? ` · 通知: ${escapeHtml(notifyChs.join('/'))}` : ''}</span>
    </div>
    <button type="button" id="missionRefreshBtn" class="pill-btn" style="padding:3px 9px;font-size:11px">↻ 同步状态</button>
  `;
  container.appendChild(hdr);
  const refBtn = hdr.querySelector('#missionRefreshBtn') as HTMLButtonElement | null;
  if (refBtn) refBtn.onclick = requestMissionControlInspect;

  const kpiGrid = document.createElement('div');
  kpiGrid.className = 'mission-kpi-grid';
  kpiGrid.innerHTML = `
    <button type="button" class="mission-kpi mission-kpi-btn" data-kpi="chats"><div class="mission-kpi-num">${runningChats.length}</div><div class="mission-kpi-lbl">运行中对话</div></button>
    <button type="button" class="mission-kpi mission-kpi-btn" data-kpi="tasks"><div class="mission-kpi-num">${runningTasks.length}</div><div class="mission-kpi-lbl">白名单任务</div></button>
    <button type="button" class="mission-kpi mission-kpi-btn" data-kpi="approvals"><div class="mission-kpi-num">${approvals.length}</div><div class="mission-kpi-lbl">待查看确认</div></button>
    <button type="button" class="mission-kpi mission-kpi-btn" data-kpi="unread"><div class="mission-kpi-num">${unread.length}</div><div class="mission-kpi-lbl">未读收件箱</div></button>
  `;
  kpiGrid.querySelectorAll('.mission-kpi-btn').forEach((btn) => {
    const b = btn as HTMLButtonElement;
    b.onclick = () => {
      const k = b.dataset.kpi;
      if (k === 'tasks') actions.openWsModal('tasks');
      else if (k === 'approvals') actions.openDesktopModal();
      else if (k === 'chats' || k === 'unread') actions.openDrawer();
    };
  });
  container.appendChild(kpiGrid);

  const inbox = document.createElement('div');
  inbox.className = 'mission-inbox';

  const stBusyCount = Number(snap.ecosystem?.super_teams?.busy_count || 0);
  const cleanerScanning = Boolean(snap.ecosystem?.ai_cleaner?.scanning);
  const hasActiveEco = stBusyCount > 0 || cleanerScanning;
  const termCount = Number(snap.terminal_count || 0);

  if (!runningChats.length && !approvals.length && !runningTasks.length && !unread.length && termCount === 0 && !hasActiveEco) {
    const empty = document.createElement('div');
    empty.style.cssText = 'font-size:12px;color:var(--text-muted);padding:4px 2px';
    empty.textContent = '✓ 收件箱清空：当前无待人工查看审批或未读完成结果';
    inbox.appendChild(empty);
  } else {
    runningChats.forEach((rc) => {
      const row = document.createElement('div');
      row.className = 'mission-item running-chat';
      const mainBtn = document.createElement('button');
      mainBtn.type = 'button';
      mainBtn.style.cssText = 'background:none;border:none;color:inherit;text-align:left;min-width:0;flex:1;padding:0;cursor:pointer';
      const storeName = actions.storeDisplayName(rc.store || '') || rc.store || '对话';
      mainBtn.innerHTML = `
        <div class="mission-item-title blue">● 运行中 · ${escapeHtml(rc.title || storeName)}</div>
        <div style="font-size:11.5px;color:var(--text-sec);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(storeName)}${rc.status ? ` · ${escapeHtml(rc.status)}` : ''}</div>
      `;
      mainBtn.onclick = () => {
        if (rc.conversation_id) {
          actions.openConversationOrQueue(rc.conversation_id, rc.store || 'auto');
        }
        actions.setMainView('home');
      };
      const stopBtn = document.createElement('button');
      stopBtn.type = 'button';
      stopBtn.className = 'git-act-btn';
      stopBtn.textContent = '停止';
      stopBtn.onclick = () => {
        sendWs({ type: 'cancel', slot: rc.slot || '', msg_id: '' });
      };
      row.appendChild(mainBtn);
      row.appendChild(stopBtn);
      inbox.appendChild(row);
    });

    if (termCount > 0) {
      const termRow = document.createElement('button');
      termRow.type = 'button';
      termRow.className = 'mission-item';
      termRow.innerHTML = `
        <div style="min-width:0;text-align:left">
          <div class="mission-item-title blue">受控交互终端活跃 (${termCount})</div>
          <div style="font-size:11.5px;color:var(--text-sec)">点击回到工作区 PTY 终端继续操作</div>
        </div>
        <span class="mission-item-cta blue">回到终端 ›</span>
      `;
      termRow.onclick = () => actions.openWsModal('term');
      inbox.appendChild(termRow);
    }

    if (hasActiveEco) {
      const ecoRow = document.createElement('button');
      ecoRow.type = 'button';
      ecoRow.className = 'mission-item';
      const parts: string[] = [];
      if (stBusyCount > 0) parts.push(`Super Teams ${stBusyCount} 个群聊讨论中`);
      if (cleanerScanning) parts.push('AI 清理助手体检进行中');
      ecoRow.innerHTML = `
        <div style="min-width:0;text-align:left">
          <div class="mission-item-title">扩展工具运行中</div>
          <div style="font-size:11.5px;color:var(--text-sec);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(parts.join(' · '))}</div>
        </div>
        <span class="mission-item-cta">查看 ›</span>
      `;
      ecoRow.onclick = () => {
        if (stBusyCount > 0) actions.openSuperTeamsModal();
        else actions.openAiCleanerModal();
      };
      inbox.appendChild(ecoRow);
    }
    approvals.forEach((ap) => {
      const card = document.createElement('button');
      card.type = 'button';
      card.className = 'mission-item approval';
      card.innerHTML = `
        <div style="min-width:0;text-align:left">
          <div class="mission-item-title amber">待查看确认：${escapeHtml(ap.label || '操作确认')}</div>
          ${ap.context_summary ? `<div style="font-size:11.5px;color:var(--text-sec);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(ap.context_summary)}</div>` : ''}
        </div>
        <span class="mission-item-cta amber">放大镜确认 ›</span>
      `;
      card.onclick = () => actions.openDesktopModal();
      inbox.appendChild(card);
    });

    runningTasks.forEach((tk) => {
      const card = document.createElement('button');
      card.type = 'button';
      card.className = 'mission-item';
      card.innerHTML = `
        <div style="min-width:0;text-align:left">
          <div class="mission-item-title blue">正在运行：${escapeHtml(tk.label || tk.task_id)}</div>
          <div style="font-size:11.5px;color:var(--text-muted)">${escapeHtml(tk.run_id)}</div>
        </div>
        <span class="mission-item-cta blue">查看日志 ›</span>
      `;
      card.onclick = () => actions.openWsModal('tasks');
      inbox.appendChild(card);
    });

    unread.forEach((un) => {
      const row = document.createElement('div');
      row.className = 'mission-item unread';
      const mainBtn = document.createElement('button');
      mainBtn.type = 'button';
      mainBtn.style.cssText = 'background:none;border:none;color:inherit;text-align:left;min-width:0;flex:1;padding:0;cursor:pointer';
      mainBtn.innerHTML = `
        <div class="mission-item-title green">● ${escapeHtml(un.title || '会话新回复')}</div>
        ${un.preview ? `<div style="font-size:11.5px;color:var(--text-sec);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(un.preview)}</div>` : ''}
      `;
      mainBtn.onclick = () => {
        if (un.conversation_id) {
          actions.openConversationOrQueue(un.conversation_id, un.store || 'auto');
          actions.setMainView('home');
        }
      };
      const disBtn = document.createElement('button');
      disBtn.type = 'button';
      disBtn.className = 'git-act-btn';
      disBtn.dataset.dismissSlot = un.slot;
      disBtn.textContent = '已读';
      disBtn.onclick = () => {
        sendWs({ type: 'mission_control_dismiss_unread', slot: un.slot });
      };
      row.appendChild(mainBtn);
      row.appendChild(disBtn);
      inbox.appendChild(row);
    });
  }
  container.appendChild(inbox);
}
