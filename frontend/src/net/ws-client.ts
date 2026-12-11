import { clearAllUnackedSends, clearUnackedSend, trackUnackedSend } from '../features/chat/composer';
import { trackLiveHistoryRow } from '../features/chat/history';
import { formatLatencyBadgeText, parseBinaryDesktopFrame } from '../features/remote/binary-frame';
import { speakLocalTts } from '../features/voice/voice-controller';
import { mediaUrl, refreshLiveMediaTicketsInDom, rememberMediaTicket, requestFreshMediaTicket } from '../media/tickets';
import {
  clearHostActiveConv,
  clearHostToken,
  getActiveHostProfile,
  getHostProfile,
  listHostProfiles,
  loadHostActiveConv,
  loadHostPinnedConvs,
  loadHostSlotDrafts,
  migrateLegacyStorageToHost,
  saveHostActiveConv,
  saveHostSlotDrafts,
  setActiveHostId,
  upsertHostProfile,
} from '../state/host-store';
import { $, actions, state } from '../state/store';
import type { EndpointKind, HistoryItem, HostEndpoints, InflightState, MediaRef, ServerCapabilities } from '../types/protocol';
import { showToast } from '../utils/escape';
import { resolveRemoteHostEndpoint } from './beacon';
import {
  classifyEndpointKind,
  clearEndpointFailure,
  collectHostCandidates,
  markEndpointFailure,
  resolveTwoPhaseEndpoint,
} from './connector';

const STGZ_MAGIC_BYTES = [0x53, 0x54, 0x47, 0x5a] as const;

export function isStgzFrame(buffer: ArrayBuffer): boolean {
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength <= 4) return false;
  const view = new Uint8Array(buffer, 0, 4);
  return (
    view[0] === STGZ_MAGIC_BYTES[0] &&
    view[1] === STGZ_MAGIC_BYTES[1] &&
    view[2] === STGZ_MAGIC_BYTES[2] &&
    view[3] === STGZ_MAGIC_BYTES[3]
  );
}

export async function decompressStgzFrame(buffer: ArrayBuffer): Promise<string> {
  if (!isStgzFrame(buffer) || typeof DecompressionStream !== 'function') {
    throw new Error('STGZ_UNSUPPORTED');
  }
  const ds = new DecompressionStream('gzip');
  const writer = ds.writable.getWriter();
  const writePromise = writer.write(new Uint8Array(buffer, 4)).then(() => writer.close());
  const reader = ds.readable.getReader();
  const chunks: Uint8Array[] = [];
  let totalLen = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        chunks.push(value);
        totalLen += value.byteLength;
      }
    }
    await writePromise;
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Ignore reader release error
    }
  }
  const merged = new Uint8Array(totalLen);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder('utf-8').decode(merged);
}

export function computeReconnectDelayMs(attempt: number, rng: () => number = Math.random): number {
  const safeRng = Math.min(0.999999, Math.max(0, Number(rng())));
  if (attempt <= 0) {
    return 280 + Math.floor(safeRng * 180);
  }
  const cap = Math.min(8000, Math.round(650 * Math.pow(1.55, Math.min(attempt, 8))));
  return Math.round(cap * 0.45 + safeRng * (cap * 0.55));
}

export function computeAdaptivePongWaitMs(ewmaRttMs: number | null): number {
  if (ewmaRttMs === null || !Number.isFinite(ewmaRttMs) || ewmaRttMs <= 0) {
    return 12000;
  }
  return Math.min(16000, Math.max(9000, Math.round(ewmaRttMs * 6)));
}

function buildEndpointPatchFromServer(rawEndpoints: unknown): Partial<HostEndpoints> {
  if (!rawEndpoints || typeof rawEndpoints !== 'object') return {};
  const src = rawEndpoints as {
    tailscale_url?: unknown;
    named_tunnel_url?: unknown;
    tunnel_url?: unknown;
    backup_tunnel_urls?: unknown;
  };
  const patch: Partial<HostEndpoints> = {};
  if (typeof src.tailscale_url === 'string' && src.tailscale_url.trim()) {
    patch.tailscaleUrl = src.tailscale_url.trim().replace(/\/$/, '');
  }
  if (typeof src.named_tunnel_url === 'string' && src.named_tunnel_url.trim()) {
    patch.namedTunnelUrl = src.named_tunnel_url.trim().replace(/\/$/, '');
  }
  if (typeof src.tunnel_url === 'string' && src.tunnel_url.trim()) {
    patch.tunnelUrl = src.tunnel_url.trim().replace(/\/$/, '');
  }
  if (Array.isArray(src.backup_tunnel_urls)) {
    const cleanBackups = src.backup_tunnel_urls
      .filter((u): u is string => typeof u === 'string' && Boolean(u.trim()))
      .map((u) => u.trim().replace(/\/$/, ''))
      .filter((u, idx, arr) => u !== (patch.tunnelUrl || '') && arr.indexOf(u) === idx)
      .slice(0, 4);
    patch.backupTunnelUrls = cleanBackups;
  }
  return patch;
}

function markActiveEndpointFailed(force = false): void {
  if (!state.isStaticShell && !state.useRemoteHostRouting) return;
  if (
    !force &&
    state.connOpenedAt > 0 &&
    Date.now() - state.connOpenedAt > 6000 &&
    state.inboundSeq > 2 &&
    state.reconnectAttempt === 0
  ) {
    return;
  }
  const failedOrigin = state.apiBase || (typeof location !== 'undefined' ? location.origin : '');
  if (failedOrigin) {
    markEndpointFailure(failedOrigin);
  }
}

function flushPendingControlFrame(wsConn: WebSocket): void {
  if (!state.pendingControlFrame) return;
  const queued = state.pendingControlFrame;
  state.pendingControlFrame = null;
  if (Date.now() - queued.ts >= 20000) return;
  const cf = queued.payload;
  if (!cf || cf.type === 'list_conversations') return;
  if (state.ws === wsConn && wsConn.readyState === 1) {
    try {
      wsConn.send(JSON.stringify(cf));
    } catch {
      // Ignore send error on closing socket
    }
  }
}

export function safeWsSend(payloadObj: Record<string, unknown>, queueControl = false): boolean {
  if (state.ws && state.ws.readyState === 1) {
    try {
      state.ws.send(JSON.stringify(payloadObj));
      return true;
    } catch {
      // Fall through to control frame queue
    }
  }
  if (queueControl && payloadObj && payloadObj.type) {
    state.pendingControlFrame = { payload: payloadObj, ts: Date.now() };
    handleAppWakeup();
  }
  return false;
}

export function setReconnectBanner(visible: boolean, text = '正在自动重连电脑...'): void {
  if (state.netBannerTimer) clearTimeout(state.netBannerTimer);
  const pill = $('netReconnPill');
  const txt = $('netReconnTxt');
  if (!pill) return;
  if (!visible) {
    pill.classList.remove('show');
    return;
  }
  if (txt) txt.textContent = text;
  state.netBannerTimer = setTimeout(() => {
    if (!state.ws || state.ws.readyState !== 1) pill.classList.add('show');
  }, 1100);
}

export function showPairConfirmModal(pairCode: string): void {
  state.pendingPairCode = pairCode;
  const originEl = $('pairConfirmOrigin');
  const descEl = $('authModalDesc');
  const pairBox = $('pairConfirmBox');
  const tokenInp = $('tokenInput');
  const saveBtn = $('saveTokenBtn');
  if (originEl) originEl.textContent = location.host || location.origin;
  if (descEl) descEl.textContent = '已读取一次性配对码，请点击确认完成设备配对：';
  if (pairBox) pairBox.style.display = 'block';
  if (tokenInp) tokenInp.style.display = 'none';
  if (saveBtn) saveBtn.style.display = 'none';
  $('authModal')?.classList.add('show');
}

export function showTokenLoginModal(descText = ''): void {
  state.pendingPairCode = '';
  const pairBox = $('pairConfirmBox');
  const tokenInp = $('tokenInput');
  const saveBtn = $('saveTokenBtn');
  const descEl = $('authModalDesc');
  if (pairBox) pairBox.style.display = 'none';
  if (tokenInp) tokenInp.style.display = '';
  if (saveBtn) saveBtn.style.display = '';
  if (descEl && descText) descEl.textContent = descText;
  $('authModal')?.classList.add('show');
}

export function resetWorkspacePhase2State(): void {
  state.taskCatalog = [];
  state.taskRunnerEnabled = false;
  state.taskConfigError = '';
  state.taskRuns.clear();
  state.taskRunOrder = [];
  state.activeTaskRunId = '';
  state.gitCommitMsg = '';
  state.gitBusy = false;
  state.gitDiscardPendingPath = '';
  state.termId = '';
  state.termStatus = 'idle';
  state.termOutput = '';
  state.termRiskAccepted = false;
  state.latestMissionData = null;
  state.latestWsData = null;
  state.latestPcSysData = null;
  state.currentRelDir = '';
  state.wsSearchQuery = '';
  state.wsSearchLoading = false;
  state.wsSearchResult = null;
  state.sysPortFilter = '';
  state.deskTelemetry = null;
  state.deskWindows = [];
  state.deskWindowsOpen = false;
  state.deskMonitors = [];
  state.deskActiveMonitorId = 'all';
  state.deskActiveMonitorDevice = '';
  state.deskActiveMonitorRectSig = '';
  state.deskTopologySig = '';
  state.deskSnapAttaching = false;
  const deskImg = $('deskImg') as HTMLImageElement | null;
  if (deskImg) {
    deskImg.onload = null;
    deskImg.onerror = null;
    deskImg.removeAttribute('src');
  }
  actions.renderDeskMonitorBar();
  actions.renderDeskWindowsBar();
  if (state.aiCleanerPlan?.planId || state.aiCleanerPlanLoading) {
    safeWsSend({ type: 'ai_cleaner_daily_cancel', plan_id: state.aiCleanerPlan?.planId || '' });
  }
  if (state.aiCleanerPlanExpireTimer) {
    clearTimeout(state.aiCleanerPlanExpireTimer);
    state.aiCleanerPlanExpireTimer = null;
  }
  if (state.aiCleanerLoadTimer) {
    clearTimeout(state.aiCleanerLoadTimer);
    state.aiCleanerLoadTimer = null;
  }
  state.aiCleanerLoadTimedOut = false;
  state.aiCleanerOverview = null;
  state.aiCleanerScanning = false;
  state.aiCleanerScanId = '';
  state.aiCleanerActiveZone = null;
  state.aiCleanerSelectedZoneTab = 'all';
  state.aiCleanerSelectedCandidateIds = [];
  state.aiCleanerPlanLoading = false;
  state.aiCleanerPlan = null;
  state.aiCleanerPlanSelectedIds = [];
  state.aiCleanerPlanConfirming = false;
  state.aiCleanerLargeConfirmPending = false;
  state.aiCleanerLargeConfirmPrompt = '';
  state.aiCleanerApplying = false;
  state.aiCleanerPartialBlocked = null;
  state.aiCleanerLastApplyResult = null;
  actions.syncDrawerCleanerBadge();
  if (state.superTeamsLoadTimer) {
    clearTimeout(state.superTeamsLoadTimer);
    state.superTeamsLoadTimer = null;
  }
  state.superTeamsLoadTimedOut = false;
  state.superTeamsState = null;
  state.superTeamsActiveChatId = '';
  state.superTeamsActiveChat = null;
  state.superTeamsActiveTab = 'chat';
  state.superTeamsForceReadOnly = true;
  state.superTeamsSelectedAgents = [];
  state.superTeamsPipeline = null;
  state.superTeamsSending = false;
  state.superTeamsDrafts = {};
  state.superTeamsPinboardDraft = null;
  state.superTeamsPinboardConflict = null;
  state.superTeamsWorkspaces = [];
  state.superTeamsActiveSubModal = '';
  state.superTeamsEditingAgentId = '';
  state.superTeamsTestingAgentId = '';
  state.superTeamsAgentTestResult = null;
  state.superTeamsSnapshotLoading = false;
  state.superTeamsSnapshotDiff = null;
  state.superTeamsSnapshotReverting = false;
  state.superTeamsRevertConfirming = false;
  state.superTeamsPendingConfirmAction = '';
  actions.closeAiCleanerModal();
  actions.closeSuperTeamsModal();
  $('aiCleanerModal')?.classList.remove('show');
  $('superTeamsModal')?.classList.remove('show');
  const aiBody = $('aiCleanerBody');
  if (aiBody) aiBody.innerHTML = '';
  const stBody = $('superTeamsBody');
  if (stBody) stBody.innerHTML = '';
  const wsBody = $('wsBody');
  if (wsBody) wsBody.innerHTML = '';
  actions.revokeDeskBlobUrl();
  flushAllStaleDeskBlobUrls();
  actions.refreshVoiceUi();
  const badge = $('taskRunBadge');
  if (badge) badge.textContent = '0';
  $('wsTabTasks')?.classList.remove('has-running-task');
}

function reconcileLiveWorkspaceOnDisconnect(): void {
  let changed = false;
  if (state.termStatus === 'running' || state.termStatus === 'opening') {
    state.termStatus = 'closed';
    state.termId = '';
    if (state.termOutput && !state.termOutput.endsWith('[连接已断开，终端会话已自动关闭]\n')) {
      state.termOutput += '\n[连接已断开，终端会话已自动关闭]\n';
    }
    changed = true;
  }
  if (state.gitBusy) {
    state.gitBusy = false;
    changed = true;
  }
  if (state.wsSearchLoading) {
    state.wsSearchLoading = false;
    changed = true;
  }
  state.taskRuns.forEach((r) => {
    if (r.status === 'running') {
      r.status = 'cancelled';
      r.reason = r.reason || 'client_disconnected';
      changed = true;
    }
  });
  if (changed) {
    const badge = $('taskRunBadge');
    if (badge) badge.textContent = '0';
    $('wsTabTasks')?.classList.remove('has-running-task');
    if (
      $('wsModal')?.classList.contains('show') &&
      (state.wsTab === 'term' || state.wsTab === 'tasks' || state.wsTab === 'git' || state.wsTab === 'files')
    ) {
      actions.renderWsInspector();
    }
  }
  // Reset transient ecosystem operation states on disconnect so buttons/plans never stay stuck
  let cleanerChanged = false;
  if (state.aiCleanerPlanExpireTimer) {
    clearTimeout(state.aiCleanerPlanExpireTimer);
    state.aiCleanerPlanExpireTimer = null;
  }
  if (
    state.aiCleanerPlanLoading ||
    state.aiCleanerApplying ||
    state.aiCleanerPlan ||
    state.aiCleanerScanning ||
    state.aiCleanerLargeConfirmPending
  ) {
    state.aiCleanerPlanLoading = false;
    state.aiCleanerApplying = false;
    state.aiCleanerPlan = null;
    state.aiCleanerPlanSelectedIds = [];
    state.aiCleanerPlanConfirming = false;
    state.aiCleanerLargeConfirmPending = false;
    state.aiCleanerLargeConfirmPrompt = '';
    state.aiCleanerScanning = false;
    state.aiCleanerScanId = '';
    state.aiCleanerActiveZone = null;
    cleanerChanged = true;
  }
  actions.syncDrawerCleanerBadge();
  if (cleanerChanged && $('aiCleanerModal')?.classList.contains('show')) {
    actions.renderAiCleanerModal();
  }
  let stChanged = false;
  if (
    state.superTeamsSending ||
    state.superTeamsTestingAgentId ||
    state.superTeamsSnapshotLoading ||
    state.superTeamsSnapshotReverting ||
    state.superTeamsPipeline ||
    state.superTeamsState?.online
  ) {
    state.superTeamsSending = false;
    state.superTeamsTestingAgentId = '';
    state.superTeamsSnapshotLoading = false;
    state.superTeamsSnapshotReverting = false;
    state.superTeamsPipeline = null;
    if (state.superTeamsState) state.superTeamsState.online = false;
    stChanged = true;
  }
  if (stChanged && $('superTeamsModal')?.classList.contains('show')) {
    actions.renderSuperTeamsModal();
  }
}

export function syncCapabilityControls(): void {
  if (!state.serverCapabilities) return;
  const deskOn = Boolean(state.serverCapabilities.remote_desktop && state.serverCapabilities.remote_desktop.enabled);
  const deskModal = $('deskModal');
  if (!deskOn && deskModal && deskModal.classList.contains('show')) {
    actions.closeDesktopModal();
  }
  const prevTaskOn = state.taskRunnerEnabled;
  const taskOn = Boolean(
    state.serverCapabilities.remote_task_runner && state.serverCapabilities.remote_task_runner.enabled
  );
  state.taskRunnerEnabled = taskOn;
  const termOn = Boolean(
    state.serverCapabilities.remote_terminal && state.serverCapabilities.remote_terminal.enabled
  );
  if (!termOn && state.termStatus !== 'idle') {
    state.termId = '';
    state.termStatus = 'idle';
    state.termRiskAccepted = false;
  }
  const gitWriteOn = Boolean(
    state.serverCapabilities.remote_git_write && state.serverCapabilities.remote_git_write.enabled
  );
  if (!gitWriteOn && state.gitBusy) {
    state.gitBusy = false;
  }
  if (!taskOn) {
    state.taskRuns.forEach((r) => {
      if (r.status === 'running') r.status = 'cancelled';
    });
    const badge = $('taskRunBadge');
    if (badge) badge.textContent = '0';
    $('wsTabTasks')?.classList.remove('has-running-task');
  }
  if ($('wsModal')?.classList.contains('show')) {
    if (state.wsTab === 'tasks' && !prevTaskOn && taskOn) {
      actions.requestTasksList();
    }
    actions.renderWsInspector();
  }
  if ($('aiCleanerModal')?.classList.contains('show') && !state.aiCleanerOverview) {
    actions.renderAiCleanerModal();
  }
  if ($('superTeamsModal')?.classList.contains('show') && !state.superTeamsState) {
    actions.renderSuperTeamsModal();
  }
  if (state.currentMainView === 'assistant') {
    actions.renderAssistantHub();
  }
}

export function clearPongWatchdog(): void {
  if (state.pongWatchdog) {
    clearTimeout(state.pongWatchdog);
    state.pongWatchdog = null;
  }
}

export function flushOutboundQueue(wsConn: WebSocket): void {
  const nowTs = Date.now();
  const expiredBySlot = new Map<string, string[]>();
  let expiredCount = 0;
  let restoredCurrentSlot = false;
  const curSlotKey = state.activeSlot || 'default-chat';

  while (state.outboundQueue.length && state.ws === wsConn && wsConn.readyState === 1) {
    const qItem = state.outboundQueue.shift();
    if (!qItem) continue;
    const queuedAt = Number(qItem._queuedAt || 0);
    if (queuedAt && nowTs - queuedAt > 120000) {
      expiredCount++;
      const cid = String(qItem.client_id || '');
      if (cid) {
        state.pendingLocalUserIds.delete(cid);
        const rcpt = document.getElementById('rcpt-' + cid);
        if (rcpt) {
          rcpt.textContent = '⚠️ 离线超过 2 分钟已过期，未发送（已恢复草稿）';
          rcpt.style.color = 'var(--danger-text)';
        }
      }
      const qSlot = String(qItem.slot || curSlotKey || 'default-chat');
      const qText = String(qItem.text || '').trim();
      if (qText) {
        const arr = expiredBySlot.get(qSlot) || [];
        arr.push(qText);
        expiredBySlot.set(qSlot, arr);
      }
      if (Array.isArray(qItem.attachments) && qItem.attachments.length > 0) {
        const attList = qItem.attachments as MediaRef[];
        const prevSlotAtts = Array.isArray(state.slotAttachments[qSlot]) ? state.slotAttachments[qSlot] : [];
        state.slotAttachments[qSlot] = [...prevSlotAtts, ...attList];
        if (qSlot === curSlotKey) {
          state.pendingAttachments = [...state.pendingAttachments, ...attList];
          restoredCurrentSlot = true;
        }
      }
      continue;
    }
    const cleanPayload = Object.assign({}, qItem);
    if (!cleanPayload.slot || cleanPayload.slot === 'default-chat') {
      cleanPayload.slot = state.activeSlot || cleanPayload.slot;
    }
    delete cleanPayload._queuedAt;
    try {
      wsConn.send(JSON.stringify(cleanPayload));
    } catch {
      state.outboundQueue.unshift(qItem);
      break;
    }
    if (cleanPayload.type === 'chat' && cleanPayload.client_id) {
      trackUnackedSend(String(cleanPayload.client_id), cleanPayload);
    }
  }

  if (expiredBySlot.size > 0) {
    const msgInput = $('msgInput') as HTMLTextAreaElement | null;
    expiredBySlot.forEach((texts, targetSlot) => {
      const joinedExpired = texts.join('\n');
      const existingDraft = (state.slotDrafts[targetSlot] || '').trim();
      const combined = existingDraft ? `${joinedExpired}\n${existingDraft}` : joinedExpired;
      state.slotDrafts[targetSlot] = combined;
      if (targetSlot === curSlotKey && msgInput) {
        const curInputVal = msgInput.value.trim();
        msgInput.value = curInputVal ? `${joinedExpired}\n${msgInput.value}` : joinedExpired;
        msgInput.style.height = 'auto';
        msgInput.style.height = Math.min(msgInput.scrollHeight, 136) + 'px';
        restoredCurrentSlot = true;
      }
    });
    if (state.activeHostId) {
      saveHostSlotDrafts(state.activeHostId, state.slotDrafts);
    } else {
      try {
        localStorage.setItem('stayy_slot_drafts_v1', JSON.stringify(state.slotDrafts));
      } catch {
        // Ignore storage error
      }
    }
  }
  if (restoredCurrentSlot) {
    actions.renderPendingAttachments();
    actions.refreshSendBtnVisual();
  }
  if (expiredCount > 0) {
    showToast(`${expiredCount} 条离线待发消息已超过 2 分钟有效期，未自动重发（文本与附件已恢复至输入框/草稿）`, 4200);
  }
}

export function clearConnectWatchdog(): void {
  if (state.connectWatchdog) {
    clearTimeout(state.connectWatchdog);
    state.connectWatchdog = null;
  }
}

export function notifyBackgroundEvent(
  title: string,
  previewText: string,
  tag = 'stayy-event',
  dataExtra: Record<string, unknown> = {}
): void {
  if (typeof navigator !== 'undefined' && navigator.vibrate) {
    try {
      navigator.vibrate(12);
    } catch {
      // Ignore vibration errors
    }
  }
  if (typeof document !== 'undefined' && document.visibilityState === 'hidden') {
    document.title = `● ${title || 'Stayy'}`;
    if (typeof window !== 'undefined' && 'Notification' in window && Notification.permission === 'granted') {
      const body = String(previewText || '任务已完成').slice(0, 80);
      const swReg = state.swRegRef;
      const notifTitle = title || 'Stayy';
      if (swReg && typeof swReg.showNotification === 'function') {
        swReg
          .showNotification(notifTitle, {
            body,
            icon: './icon-192.png',
            tag,
            data: { slot: state.activeSlot, convId: state.activeConvId, ...dataExtra },
          })
          .catch(() => {
            try {
              new Notification(notifTitle, { body, icon: './icon-192.png' });
            } catch {
              // Ignore Notification API fallback errors
            }
          });
      } else {
        try {
          new Notification(notifTitle, { body, icon: './icon-192.png' });
        } catch {
          // Ignore Notification API errors
        }
      }
    }
  }
}

function notifyReplyFinished(previewText: string): void {
  speakLocalTts(previewText);
  notifyBackgroundEvent('新回复 · Stayy', String(previewText || '已完成图片或文件生成'), 'stayy-reply');
}

export function isForActiveSlot(data: { slot?: string } | null | undefined): boolean {
  if (!data || !data.slot) return true;
  if (!state.activeSlot) return false;
  return data.slot === state.activeSlot;
}

function closeActiveSocketCleanly(): void {
  if (!state.ws) return;
  const stale = state.ws;
  state.ws = null;
  stale.onopen = null;
  stale.onmessage = null;
  stale.onerror = null;
  stale.onclose = null;
  try {
    stale.close();
  } catch {
    // Ignore close error
  }
}

function purgeTransientSessionState(): void {
  state.connEpoch++;
  state.connectingBeacon = false;
  state.reconnectAttempt = 0;
  clearConnectWatchdog();
  clearPongWatchdog();
  if (state.reconnectTimer) {
    clearTimeout(state.reconnectTimer);
    state.reconnectTimer = null;
  }
  if (state.pingTimer) {
    clearInterval(state.pingTimer);
    state.pingTimer = null;
  }
  if (state.streamHoldTimer) {
    clearTimeout(state.streamHoldTimer);
    state.streamHoldTimer = null;
  }
  if (state.netBannerTimer) {
    clearTimeout(state.netBannerTimer);
    state.netBannerTimer = null;
  }
  if (state.pendingSelectTimer) {
    clearTimeout(state.pendingSelectTimer);
    state.pendingSelectTimer = null;
  }
  if (state.ideActionPollTimer) {
    clearInterval(state.ideActionPollTimer);
    state.ideActionPollTimer = null;
  }
  if (state.streamRenderTimer) {
    clearTimeout(state.streamRenderTimer);
    state.streamRenderTimer = null;
  }

  closeActiveSocketCleanly();
  setReconnectBanner(false);
  const connDot = $('connDot');
  if (connDot) connDot.className = 'conn-dot offline';

  Array.from(state.mediaTicketPendingReqs.values()).forEach((p) => {
    try {
      p.resolve('');
    } catch {
      // Ignore
    }
  });
  state.mediaTicketPendingReqs.clear();
  state.mediaTicketCache.clear();
  state.mediaTicketIssuedAt.clear();
  state.mediaTicketLastReqAt.clear();

  clearAllUnackedSends();
  state.outboundQueue = [];
  state.pendingControlFrame = null;
  Array.from(state.activeUploads.keys()).forEach((k) => actions.clearActiveUpload(k));
  state.failedUploads.clear();
  state.pendingAttachments = [];
  state.slotAttachments = {};
  actions.renderPendingAttachments();

  actions.clearConversationLoading();
  actions.clearOptimisticPlaceholder();
  actions.setStreamingState(false);
  state.streamRenderPending.clear();
  state.streamBuffers.clear();
  state.streamPrefixCache.clear();
  state.rawMessageTexts.clear();
  state.renderedIds.clear();
  state.slotScrollMap.clear();
  state.pendingLocalUserIds.clear();
  state.pendingSelectConvId = '';
  state.pendingSelectConvStore = '';
  state.pendingReattachCid = '';
  state.branchingInFlight = false;
  state.branchDraftByReq.clear();

  state.allConvItems = [];
  state.activeSlot = '';
  state.activeConvId = '';
  state.activeConvStore = '';
  state.activeConvTitle = '';
  state.currentModelLabel = '';
  state.lastAppliedNavSeq = 0;
  state.lastServerBootId = '';
  state.lastServerSeq = 0;
  state.connOpenedAt = 0;
  state.lastNetTypeSig = '';
  state.lastConvListFetchedAt = 0;
  state.lastConvListRequestedAt = 0;
  state.expiredNewConvReqIds.clear();
  state.ewmaRttMs = null;
  state.hasMoreHistory = false;
  state.historyWindowStart = 0;
  state.oldestRenderedIndex = null;
  state.loadingOlderHistory = false;
  if (state.olderHistoryTimer) {
    clearTimeout(state.olderHistoryTimer);
    state.olderHistoryTimer = null;
  }
  actions.clearPendingNewConversation('', false);
  if (state.superTeamsLoadTimer) {
    clearTimeout(state.superTeamsLoadTimer);
    state.superTeamsLoadTimer = null;
  }
  state.superTeamsLoadTimedOut = false;
  if (state.aiCleanerLoadTimer) {
    clearTimeout(state.aiCleanerLoadTimer);
    state.aiCleanerLoadTimer = null;
  }
  state.aiCleanerLoadTimedOut = false;
  state.totalConvMessages = 0;
  state.serverCapabilities = null;
  state.agentCatalog = [];
  state.backendStatus = null;
  actions.applySlotsOverview({ running: [], unread: [] });
  actions.renderIdeActionButtons([]);
  actions.resetPromptHistoryState();
  actions.abortActiveVoiceRecognition();
  if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
    try {
      window.speechSynthesis.cancel();
    } catch {
      // Ignore speechSynthesis cancel failure
    }
  }
  resetWorkspacePhase2State();

  actions.closeDesktopModal();
  flushAllStaleDeskBlobUrls();
  const deskImgPurge = $('deskImg') as HTMLImageElement | null;
  if (deskImgPurge) {
    deskImgPurge.onload = null;
    deskImgPurge.onerror = null;
  }
  actions.closeVoiceConsentModal();
  actions.closeCommandPalette();
  ['wsModal', 'wsPickerModal', 'canvasModal', 'modelModal', 'authModal', 'settingsModal', 'lightbox'].forEach(
    (mid) => $(mid)?.classList.remove('show')
  );
  const canvasFramePurge = $('canvasFrame') as HTMLIFrameElement | null;
  if (canvasFramePurge) canvasFramePurge.srcdoc = '';

  const chatScroll = $('chatScroll');
  if (chatScroll) chatScroll.innerHTML = '<div id="emptyHero" class="empty-hero"></div>';
  actions.resetRenderedHistoryState();
}

export function disconnectActiveHost(): void {
  const sameOriginFlow =
    !state.isStaticShell &&
    (!state.useRemoteHostRouting || (Boolean(state.apiBase) && typeof location !== 'undefined' && state.apiBase === location.origin));
  state.userDisconnected = true;
  purgeTransientSessionState();
  setActiveHostId('');
  state.activeHostId = '';
  state.expectedHostId = '';
  state.activeHostLabel = '';
  state.activeEndpointKind = '';
  state.token = '';
  state.apiBase = '';
  state.slotDrafts = {};
  state.pinnedConvIds = new Set();
  state.hostProfiles = listHostProfiles();
  try {
    localStorage.removeItem('stayy_token');
  } catch {
    // Ignore
  }
  if (sameOriginFlow && typeof fetch === 'function') {
    fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
  }
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  if (msgInput) {
    msgInput.value = '';
    msgInput.style.height = 'auto';
  }
  actions.refreshSendBtnVisual();
  actions.renderConvList();
  actions.updateConvCounts();
  actions.renderHeroDeck();
  actions.refreshHeaderSubtitle();
  actions.syncAppChromeState();
  actions.renderHostSwitcher();
  actions.syncManifestToken();
  showTokenLoginModal('已移除当前主机并断开连接。请扫码或重新输入访问密钥连接电脑：');
}

export function switchActiveHost(targetHostId: string): void {
  const cleanId = String(targetHostId || '').trim();
  const prof = getHostProfile(cleanId);
  if (!prof) {
    showToast('未找到目标主机档案');
    return;
  }

  // Persist current host drafts before leaving
  if (state.activeHostId) {
    actions.saveCurrentSlotState();
    saveHostSlotDrafts(state.activeHostId, state.slotDrafts);
  }

  state.userDisconnected = false;
  purgeTransientSessionState();

  // Switch active namespace cleanly to target hostId
  setActiveHostId(prof.hostId);
  state.activeHostId = prof.hostId;
  state.expectedHostId = prof.hostId;
  state.activeHostLabel = prof.hostLabel;
  state.token = prof.token || '';
  state.apiBase = '';
  state.activeEndpointKind = '';
  state.hostProfiles = listHostProfiles();
  state.slotDrafts = loadHostSlotDrafts(prof.hostId);
  state.pinnedConvIds = loadHostPinnedConvs(prof.hostId);
  state.useRemoteHostRouting =
    state.isStaticShell ||
    (Boolean(state.token) && collectHostCandidates(prof.endpoints, prof.lastWorkingUrl).length > 0);

  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  if (msgInput) {
    msgInput.value = state.slotDrafts['default-chat'] || '';
    msgInput.style.height = 'auto';
  }
  actions.refreshSendBtnVisual();
  actions.renderConvList();
  actions.updateConvCounts();
  actions.renderHeroDeck();
  actions.refreshHeaderSubtitle();
  actions.syncAppChromeState();
  actions.renderHostSwitcher();
  connect();
}

function teardownSocketAndRequeue(
  sock: WebSocket | null,
  _reason: string,
  opts: {
    allowRequeue?: boolean;
    bumpEpoch?: boolean;
    closeSocket?: boolean;
    scheduleStreamHold?: boolean;
    reconcileWorkspace?: boolean;
  } = {}
): void {
  const {
    allowRequeue = true,
    bumpEpoch = true,
    closeSocket = true,
    scheduleStreamHold = true,
    reconcileWorkspace = true,
  } = opts;
  if (bumpEpoch) state.connEpoch++;
  clearConnectWatchdog();
  if (state.pingTimer) {
    clearInterval(state.pingTimer);
    state.pingTimer = null;
  }
  clearPongWatchdog();
  state.wakeWatchdogActive = false;
  state.missedPongCount = 0;
  if (!sock || state.ws === sock) {
    state.ws = null;
  }
  if (sock && closeSocket) {
    sock.onopen = null;
    sock.onmessage = null;
    sock.onerror = null;
    sock.onclose = null;
    try {
      sock.close();
    } catch {
      // Ignore close error
    }
  }
  state.wsSearchLoading = false;
  state.loadingOlderHistory = false;
  if (state.olderHistoryTimer) {
    clearTimeout(state.olderHistoryTimer);
    state.olderHistoryTimer = null;
  }
  state.deskSnapAttaching = false;
  const snapBtn = $('deskAttachAiBtn') as HTMLButtonElement | null;
  if (snapBtn) {
    snapBtn.disabled = false;
    snapBtn.textContent = '截屏发给 AI';
  }
  Array.from(state.mediaTicketPendingReqs.values()).forEach((p) => {
    try {
      p.resolve('');
    } catch {
      // Ignore
    }
  });
  state.mediaTicketPendingReqs.clear();
  actions.clearConversationLoading();
  actions.clearOptimisticPlaceholder();
  if (allowRequeue && state.unackedSends.size > 0) {
    const nowClose = Date.now();
    const toRequeue: Array<Record<string, unknown>> = [];
    state.unackedSends.forEach((entry, cid) => {
      if (entry.timer) clearTimeout(entry.timer);
      if (nowClose - entry.ts <= 120000 && !state.outboundQueue.some((q) => q.client_id === cid)) {
        toRequeue.push(Object.assign({ _queuedAt: entry.ts }, entry.payload));
        const rcpt = document.getElementById('rcpt-' + cid);
        if (rcpt) {
          rcpt.textContent = '⏳ 连接中断，重连后自动补发';
          rcpt.style.color = '';
        }
      }
    });
    state.unackedSends.clear();
    if (toRequeue.length > 0) {
      const mergedQueue = [...toRequeue, ...state.outboundQueue];
      if (mergedQueue.length > 5) {
        const droppedItems = mergedQueue.slice(0, mergedQueue.length - 5);
        droppedItems.forEach((dropItem) => {
          const dcid = String(dropItem.client_id || '');
          if (dcid) {
            state.pendingLocalUserIds.delete(dcid);
            const rcpt = document.getElementById('rcpt-' + dcid);
            if (rcpt) {
              rcpt.textContent = '⚠️ 离线待发队列已满，该消息未重发';
              rcpt.style.color = 'var(--danger-text)';
            }
          }
        });
      }
      state.outboundQueue = mergedQueue.slice(-5);
    }
  } else {
    clearAllUnackedSends();
  }
  if (state.activeUploads.size > 0) {
    Array.from(state.activeUploads.keys()).forEach((k) => actions.clearActiveUpload(k));
    actions.renderPendingAttachments();
    actions.refreshSendBtnVisual();
  }
  state.branchingInFlight = false;
  state.branchDraftByReq.clear();
  const hasPendingNewConv = Boolean(state.pendingNewConvReqId);
  const hasQueuedNewControl = state.pendingControlFrame?.payload?.type === 'new_conversation';
  if (allowRequeue && (hasPendingNewConv || hasQueuedNewControl)) {
    if (hasPendingNewConv && !hasQueuedNewControl) {
      state.pendingControlFrame = {
        payload: {
          type: 'new_conversation',
          workspace: state.pendingNewConvWorkspace || '',
          target: state.pendingNewConvTarget || state.newChatTarget || 'ide',
          req_id: state.pendingNewConvReqId,
          open_pc_window: Boolean(state.pendingNewConvOpenPc),
        },
        ts: Date.now(),
      };
    }
  } else {
    actions.clearPendingNewConversation('', allowRequeue);
  }
  actions.refreshHeaderSubtitle();
  actions.refreshSendBtnVisual();
  const connDot = $('connDot');
  if (connDot) connDot.className = 'conn-dot offline';
  if (scheduleStreamHold) {
    if (state.isStreaming) {
      if (state.streamHoldTimer) clearTimeout(state.streamHoldTimer);
      state.streamHoldTimer = setTimeout(() => {
        if (!state.ws || state.ws.readyState !== 1) actions.setStreamingState(false);
      }, 4200);
    } else {
      actions.setStreamingState(false);
    }
  }
  if (reconcileWorkspace) {
    reconcileLiveWorkspaceOnDisconnect();
  }
}

export function openSocketWithBase(baseOrigin: string, epochToken: number): void {
  if (epochToken !== state.connEpoch) return;
  clearConnectWatchdog();
  closeActiveSocketCleanly();
  state.apiBase = baseOrigin ? baseOrigin.replace(/\/$/, '') : '';
  const params = new URLSearchParams();
  if (state.token) params.set('token', state.token);
  if (typeof DecompressionStream === 'function') params.set('gz', '1');
  params.set('resume', '1');
  if (state.lastServerBootId && state.lastServerSeq > 0 && state.activeSlot) {
    params.set('resume_boot', state.lastServerBootId);
    params.set('resume_seq', String(state.lastServerSeq));
    params.set('resume_slot', state.activeSlot);
  }
  const qStr = params.toString();
  const qs = qStr ? `?${qStr}` : '';
  let wsUrl = '';
  if (state.apiBase) {
    wsUrl = `${state.apiBase.replace(/^http/i, 'ws')}/ws${qs}`;
  } else {
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    wsUrl = `${proto}//${location.host}/ws${qs}`;
  }
  state.connStartedAt = Date.now();
  const sock = new WebSocket(wsUrl);
  sock.binaryType = 'arraybuffer';
  state.ws = sock;
  bindSocketEvents(sock, epochToken);
  state.connectWatchdog = setTimeout(() => {
    if (epochToken === state.connEpoch && state.ws === sock && sock.readyState === 0) {
      markActiveEndpointFailed(true);
      teardownSocketAndRequeue(sock, 'connect_timeout');
      const delay = computeReconnectDelayMs(state.reconnectAttempt++);
      setReconnectBanner(true, '握手超时，正在切换重连...');
      const subInfo = $('subInfo');
      if (subInfo) subInfo.textContent = '握手超时，正在切换重连...';
      state.reconnectTimer = setTimeout(connect, delay);
    }
  }, 18000);
}

export function connect(): void {
  if (state.userDisconnected) return;
  if (state.reconnectTimer) clearTimeout(state.reconnectTimer);
  clearPongWatchdog();
  state.wakeWatchdogActive = false;
  state.missedPongCount = 0;
  if (!state.isStaticShell && state.pendingPairCode) {
    showPairConfirmModal(state.pendingPairCode);
    return;
  }
  if (state.ws && (state.ws.readyState === 0 || state.ws.readyState === 1)) return;
  if (state.connectingBeacon) return;

  const myEpoch = ++state.connEpoch;
  state.connStartedAt = Date.now();

  const subInfo = $('subInfo');
  if (state.isStaticShell) {
    if (!state.token) {
      if (subInfo) subInfo.textContent = '请扫码配对或输入访问密钥';
      $('authModal')?.classList.add('show');
      return;
    }

    state.connectingBeacon = true;
    if (subInfo) subInfo.textContent = '正在零凭据探测并验证电脑身份...';
    resolveRemoteHostEndpoint(state.reconnectAttempt >= 1)
      .then((res) => {
        if (myEpoch !== state.connEpoch) return;
        state.connectingBeacon = false;
        state.expectedHostId = res.hostId || state.expectedHostId;
        state.activeEndpointKind = res.kind;
        if (res.hostLabel) state.activeHostLabel = res.hostLabel;
        openSocketWithBase(res.origin, myEpoch);
      })
      .catch((err: unknown) => {
        if (myEpoch !== state.connEpoch) return;
        state.connectingBeacon = false;
        const msg = String((err && typeof err === 'object' && 'message' in err ? (err as Error).message : err) || '');
        if (msg === 'BEACON_MAC_MISMATCH') {
          const curProf = state.activeHostId ? getHostProfile(state.activeHostId) : null;
          let pageHost = '';
          try {
            pageHost = (localStorage.getItem('stayy_page_beacon_host_id') || '').trim();
          } catch {
            // Ignore
          }
          const isForeignToPageBeacon = Boolean(pageHost && state.expectedHostId && pageHost !== state.expectedHostId);
          if (isForeignToPageBeacon || (curProf && curProf.endpoints && state.expectedHostId && Object.values(curProf.endpoints).some(Boolean))) {
            const delay = Math.min(8000, 900 * Math.pow(1.4, Math.min(state.reconnectAttempt++, 8)));
            if (subInfo) subInfo.textContent = '目标主机当前离线，正在重连（未修改已存密钥）...';
            state.reconnectTimer = setTimeout(connect, delay);
            return;
          }
          if (subInfo) subInfo.textContent = '访问密钥不匹配，请重新验证';
          if (state.activeHostId) clearHostToken(state.activeHostId);
          try {
            localStorage.removeItem('stayy_token');
          } catch {
            // Ignore
          }
          state.token = '';
          $('authModal')?.classList.add('show');
          return;
        }
        if (msg === 'HOST_ID_MISMATCH') {
          if (subInfo) subInfo.textContent = '发现地址归属另一台主机 (host_id 不匹配)，已阻止发送密钥';
          showToast('目标地址 host_id 校验未通过，已拒绝发送凭据', 3500);
          return;
        }
        if (msg === 'MIXED_CONTENT_BLOCKED') {
          if (subInfo) subInfo.textContent = 'HTTPS 安全策略阻止连接到明文 HTTP 地址，请启用 Tailscale HTTPS 或 Named Tunnel';
          return;
        }
        const delay = Math.min(8000, 900 * Math.pow(1.4, Math.min(state.reconnectAttempt++, 8)));
        if (subInfo) subInfo.textContent = '电脑端离线或网络不可达，正在重试...';
        state.reconnectTimer = setTimeout(connect, delay);
      });
    return;
  }

  if (state.useRemoteHostRouting && state.expectedHostId && Boolean(state.token)) {
    const prof = getHostProfile(state.expectedHostId) || getActiveHostProfile();
    const candidates = collectHostCandidates(prof?.endpoints, prof?.lastWorkingUrl || '');
    if (candidates.length === 0) {
      openSocketWithBase('', myEpoch);
      return;
    }
    state.connectingBeacon = true;
    if (subInfo) subInfo.textContent = '正在零凭据探测最优加密通道...';
    resolveTwoPhaseEndpoint({
      candidates,
      expectedHostId: state.expectedHostId,
      timeoutMs: 4000,
    })
      .then((res) => {
        if (myEpoch !== state.connEpoch) return;
        state.connectingBeacon = false;
        state.activeEndpointKind = res.winner.kind;
        if (res.winner.hostLabel) state.activeHostLabel = res.winner.hostLabel;
        const isSameOriginWinner =
          typeof location !== 'undefined' && res.winner.origin === location.origin;
        if (isSameOriginWinner) {
          state.useRemoteHostRouting = false;
        }
        const targetBase = isSameOriginWinner ? '' : res.winner.origin;
        openSocketWithBase(targetBase, myEpoch);
      })
      .catch((err: unknown) => {
        if (myEpoch !== state.connEpoch) return;
        state.connectingBeacon = false;
        const msg = String((err && typeof err === 'object' && 'message' in err ? (err as Error).message : err) || '');
        if (msg === 'HOST_ID_MISMATCH') {
          if (subInfo) subInfo.textContent = '对端主机 host_id 不匹配，已阻止发送访问凭据';
          showToast('对端主机身份校验未通过（host_id 不匹配）', 3600);
          return;
        }
        if (msg === 'MIXED_CONTENT_BLOCKED') {
          if (subInfo) subInfo.textContent = 'HTTPS 下禁止探测明文 HTTP 地址';
          return;
        }
        const delay = Math.min(8000, 900 * Math.pow(1.4, Math.min(state.reconnectAttempt++, 8)));
        if (subInfo) subInfo.textContent = '目标主机暂不可达，正在重试...';
        state.reconnectTimer = setTimeout(connect, delay);
      });
    return;
  }

  openSocketWithBase('', myEpoch);
}

const pendingStaleBlobUrls = new Set<string>();

export function flushAllStaleDeskBlobUrls(): void {
  pendingStaleBlobUrls.forEach((u) => {
    if (!u) return;
    try {
      URL.revokeObjectURL(u);
    } catch {
      // Ignore revoke error
    }
  });
  pendingStaleBlobUrls.clear();
}

function flushStaleBlobUrls(keepUrl = state.deskBlobUrl): void {
  pendingStaleBlobUrls.forEach((u) => {
    if (!u || u === keepUrl) return;
    try {
      URL.revokeObjectURL(u);
    } catch {
      // Ignore revoke error
    }
    pendingStaleBlobUrls.delete(u);
  });
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function applyInboundDesktopFrame(data: any, wsInstance: WebSocket, epochToken: number, blobUrl: string): void {
  const renderStartMs = typeof performance !== 'undefined' ? performance.now() : 0;
  if (data.media_id && data.media_ticket) rememberMediaTicket(data.media_id, data.media_ticket);
  if (Array.isArray(data.monitors)) state.deskMonitors = data.monitors;
  if (typeof data.topology_sig === 'string') state.deskTopologySig = data.topology_sig;
  if (data.telemetry && typeof data.telemetry === 'object') {
    state.deskTelemetry = data.telemetry;
    if (typeof data.stream_profile === 'string') state.deskStreamProfile = data.stream_profile;
    const badge = $('deskLatencyBadge');
    if (badge) {
      const txt = formatLatencyBadgeText(state.deskTelemetry, state.deskStreamProfile);
      badge.textContent = txt;
      badge.style.display = txt ? 'inline-flex' : 'none';
    }
  }

  const incomingMid = String(data.monitor_id || 'all');
  if (data.fallback_used) {
    state.deskActiveMonitorId = incomingMid;
    state.deskAwaitingSwitch = false;
    showToast('目标显示器已断开，已切回全部屏幕，请核对画面后再点按');
  } else if (state.deskAwaitingSwitch) {
    if (incomingMid !== String(state.deskActiveMonitorId || 'all')) {
      if (blobUrl) {
        try {
          URL.revokeObjectURL(blobUrl);
        } catch {
          // Ignore
        }
      }
      return;
    }
    state.deskAwaitingSwitch = false;
  }
  state.deskActiveMonitorId = incomingMid;
  if (typeof data.monitor_device === 'string') state.deskActiveMonitorDevice = data.monitor_device;
  if (typeof data.monitor_rect_sig === 'string') state.deskActiveMonitorRectSig = data.monitor_rect_sig;
  actions.renderDeskMonitorBar();

  const frameEpoch = state.deskSwitchEpoch;
  state.deskFrameReady = false;

  if (state.deskBlobUrl && state.deskBlobUrl !== blobUrl) {
    pendingStaleBlobUrls.add(state.deskBlobUrl);
  }
  state.deskBlobUrl = blobUrl || '';

  let nextSrc = blobUrl;
  if (!nextSrc && data.media_id) {
    const mUrl = mediaUrl(data.media_id, data.media_ticket || '');
    const sep = mUrl.includes('?') ? '&' : '?';
    nextSrc = mUrl + sep + '_t=' + data.ts;
  }

  const dImg = $('deskImg') as HTMLImageElement | null;
  if (data.cursor && typeof data.cursor === 'object') {
    if (Number.isFinite(data.cursor.screen_w) && data.cursor.screen_w > 0) {
      state.deskScreenW = Number(data.cursor.screen_w);
    }
    if (Number.isFinite(data.cursor.screen_h) && data.cursor.screen_h > 0) {
      state.deskScreenH = Number(data.cursor.screen_h);
    }
    if (
      !state.deskPointerDragging &&
      Number.isFinite(data.cursor.x_ratio) &&
      Number.isFinite(data.cursor.y_ratio)
    ) {
      state.deskCursorRatioX = Math.max(0, Math.min(1, Number(data.cursor.x_ratio)));
      state.deskCursorRatioY = Math.max(0, Math.min(1, Number(data.cursor.y_ratio)));
    }
  }

  const ackFrame = () => {
    const sentMs = Number(data.sent_ms || 0);
    if (
      sentMs > 0 &&
      epochToken === state.connEpoch &&
      state.ws === wsInstance &&
      wsInstance.readyState === 1
    ) {
      const renderMs =
        typeof performance !== 'undefined' ? Math.max(0, Number((performance.now() - renderStartMs).toFixed(1))) : 0;
      try {
        wsInstance.send(JSON.stringify({ type: 'desktop_frame_ack', sent_ms: sentMs, render_ms: renderMs }));
      } catch {
        // Ignore ack send error
      }
    }
  };

  if (dImg && nextSrc) {
    let deskImgRetried = false;
    dImg.onload = () => {
      flushStaleBlobUrls(state.deskBlobUrl);
      if (frameEpoch === state.deskSwitchEpoch && !state.deskAwaitingSwitch) {
        state.deskFrameReady = true;
      }
      actions.syncDeskVisualOverlays();
      if (state.deskActiveLoupeRatio) {
        actions.renderDeskLoupeAt(
          state.deskActiveLoupeRatio.xr,
          state.deskActiveLoupeRatio.yr,
          state.deskActiveLoupeRatio.wx,
          state.deskActiveLoupeRatio.wy,
          state.deskControlMode === 'trackpad'
        );
      }
      actions.updateDeskStatusHint(data.ts);
      ackFrame();
    };
    dImg.onerror = () => {
      flushStaleBlobUrls(state.deskBlobUrl);
      if (blobUrl) {
        if (state.deskBlobUrl === blobUrl) state.deskBlobUrl = '';
        try {
          URL.revokeObjectURL(blobUrl);
        } catch {
          // Ignore
        }
        const deskTs = $('deskTs');
        if (deskTs) deskTs.textContent = '二进制画面解码失败，请点右上角「刷新」重试';
        return;
      }
      if (frameEpoch !== state.deskSwitchEpoch) return;
      if (!deskImgRetried && data.media_id && state.ws && state.ws.readyState === 1) {
        deskImgRetried = true;
        requestFreshMediaTicket(data.media_id, 3500).then((freshTok) => {
          if (!freshTok || frameEpoch !== state.deskSwitchEpoch) return;
          const retryBase = mediaUrl(data.media_id, freshTok);
          const rSep = retryBase.includes('?') ? '&' : '?';
          dImg.src = retryBase + rSep + '_t=' + (data.ts || Date.now());
        });
      } else {
        const deskTs = $('deskTs');
        if (deskTs) deskTs.textContent = '画面加载失败，请点右上角「刷新」重试';
      }
    };
    dImg.src = nextSrc;
  }
  actions.updateDeskStatusHint(data.ts);
}

export function bindSocketEvents(wsInstance: WebSocket, epochToken: number): void {
  const connDot = $('connDot');
  const subInfo = $('subInfo');
  const chatScroll = $('chatScroll');

  wsInstance.onopen = () => {
    if (epochToken !== state.connEpoch || state.ws !== wsInstance) return;
    clearConnectWatchdog();
    if (state.streamHoldTimer) clearTimeout(state.streamHoldTimer);
    setReconnectBanner(false);
    state.reconnectAttempt = 0;
    state.missedPongCount = 0;
    state.wasHidden = false;
    state.connOpenedAt = Date.now();
    state.lastInboundTs = Date.now();
    if (connDot) connDot.className = 'conn-dot online';
    $('authModal')?.classList.remove('show');
    actions.syncAppChromeState();
    if (state.pingTimer) clearInterval(state.pingTimer);

    const sendPing = () => {
      if (epochToken !== state.connEpoch || state.ws !== wsInstance || wsInstance.readyState !== 1) return;
      const nowMs = Date.now();
      if (document.visibilityState === 'hidden') {
        try {
          wsInstance.send(JSON.stringify({ type: 'ping', ts: nowMs }));
        } catch {
          // Ignore background keepalive send error
        }
        return;
      }
      const seqBefore = state.inboundSeq;
      try {
        wsInstance.send(JSON.stringify({ type: 'ping', ts: nowMs }));
      } catch {
        return;
      }
      if (wsInstance.bufferedAmount > 65536 || nowMs - state.lastInboundTs < 12000) return;
      if (!state.wakeWatchdogActive) {
        clearPongWatchdog();
        const firstWaitMs = computeAdaptivePongWaitMs(state.ewmaRttMs);
        const retryWaitMs = Math.min(12000, Math.max(7000, Math.round(firstWaitMs * 0.85)));
        state.pongWatchdog = setTimeout(() => {
          if (epochToken !== state.connEpoch || state.ws !== wsInstance) return;
          if (state.inboundSeq !== seqBefore || document.visibilityState === 'hidden' || wsInstance.bufferedAmount > 65536) {
            return;
          }
          state.missedPongCount++;
          if (state.missedPongCount < 2) {
            const retrySeq = state.inboundSeq;
            try {
              wsInstance.send(JSON.stringify({ type: 'ping', ts: Date.now() }));
            } catch {
              // Ignore
            }
            state.pongWatchdog = setTimeout(() => {
              if (epochToken !== state.connEpoch || state.ws !== wsInstance) return;
              if (state.inboundSeq === retrySeq && document.visibilityState !== 'hidden' && wsInstance.bufferedAmount <= 65536) {
                markActiveEndpointFailed();
                teardownSocketAndRequeue(wsInstance, 'pong_retry_timeout');
                setReconnectBanner(true, '检测到网络切换，正在无缝重连...');
                connect();
              }
            }, retryWaitMs);
            return;
          }
          markActiveEndpointFailed();
          teardownSocketAndRequeue(wsInstance, 'pong_timeout');
          setReconnectBanner(true, '检测到网络切换，正在无缝重连...');
          connect();
        }, firstWaitMs);
      }
    };

    try {
      wsInstance.send(JSON.stringify({ type: 'ping', ts: Date.now() }));
    } catch {
      // Ignore initial RTT ping error
    }
    state.pingTimer = setInterval(sendPing, 20000);
    state.lastConvListRequestedAt = Date.now();
    safeWsSend({ type: 'list_conversations' });
    const deskModal = $('deskModal');
    if (state.liveScreenOn && deskModal && deskModal.classList.contains('show')) {
      safeWsSend({
        type: 'live_screen',
        enable: true,
        interval_ms: 600,
        transport: 'binary',
        monitor_id: state.deskActiveMonitorId || 'all',
      });
    }
    const stModalOpen = Boolean($('superTeamsModal')?.classList.contains('show'));
    const drawerTeamsOpen = Boolean($('sidebarDrawer')?.classList.contains('show') && state.drawerMode === 'teams');
    if (
      (stModalOpen || drawerTeamsOpen) &&
      (!state.serverCapabilities || state.serverCapabilities.super_teams?.enabled)
    ) {
      actions.syncSuperTeamsSubscription();
      safeWsSend({ type: 'st_state' });
      if (stModalOpen) safeWsSend({ type: 'st_workspaces' });
    }
    if (
      $('aiCleanerModal')?.classList.contains('show') &&
      (!state.serverCapabilities || state.serverCapabilities.ai_cleaner?.enabled)
    ) {
      safeWsSend({ type: 'ai_cleaner_overview', refresh_zones: true });
    }
  };

  let pendingAsyncFrames = 0;
  let asyncInboundChain: Promise<void> = Promise.resolve();

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const processParsedMessage = (data: any): void => {
    if (epochToken !== state.connEpoch || state.ws !== wsInstance) return;
    if (!data || typeof data !== 'object') return;
    if (Number.isInteger(data._seq) && Number(data._seq) > 0) {
      state.lastServerSeq = Number(data._seq);
    }

    if (data.type === 'pong' && data.ts) {
      const rtt = Math.max(1, Date.now() - Number(data.ts));
      state.lastRttMs = rtt;
      state.ewmaRttMs = state.ewmaRttMs === null ? rtt : Math.round(state.ewmaRttMs * 0.7 + rtt * 0.3);
      actions.refreshHeaderSubtitle();
      return;
    }

    if (data.type === 'endpoints_update') {
      const epPatch = buildEndpointPatchFromServer(data.endpoints);
      if (state.activeHostId && Object.keys(epPatch).length > 0) {
        upsertHostProfile({ hostId: state.activeHostId, endpoints: epPatch }, false);
        state.hostProfiles = listHostProfiles();
      }
      return;
    }

    if (data.type === 'hello') {
      const serverHostId = typeof data.host_id === 'string' ? data.host_id.trim() : '';
      const serverHostLabel = typeof data.host_label === 'string' ? data.host_label.trim() : '';

      if (state.expectedHostId && serverHostId && serverHostId !== state.expectedHostId) {
        state.connEpoch++;
        state.outboundQueue = [];
        closeActiveSocketCleanly();
        showTokenLoginModal('对端主机身份校验未通过（host_id 不匹配），已阻止会话并断开连接。');
        return;
      }

      if (serverHostId) {
        const prevHostId = state.activeHostId;
        const didMigrate = migrateLegacyStorageToHost(serverHostId, {
          token: state.token || undefined,
          hostLabel: serverHostLabel,
        });
        const epPatch: Partial<HostEndpoints> = buildEndpointPatchFromServer(data.endpoints);
        const connOrigin = state.apiBase || (typeof location !== 'undefined' ? location.origin : '');
        const connKind: EndpointKind =
          state.activeEndpointKind || (connOrigin ? classifyEndpointKind(connOrigin) : 'direct');
        if (connOrigin) {
          clearEndpointFailure(connOrigin);
          if (connKind === 'tailscale') epPatch.tailscaleUrl = epPatch.tailscaleUrl || connOrigin;
          else if (connKind === 'named_tunnel') epPatch.namedTunnelUrl = epPatch.namedTunnelUrl || connOrigin;
          else if (connKind === 'tunnel') {
            if (!epPatch.tunnelUrl) {
              epPatch.tunnelUrl = connOrigin;
            } else if (
              epPatch.tunnelUrl !== connOrigin &&
              !(epPatch.backupTunnelUrls || []).includes(connOrigin)
            ) {
              epPatch.backupTunnelUrls = [connOrigin, ...(epPatch.backupTunnelUrls || [])].slice(0, 4);
            }
          } else if (connKind === 'lan') epPatch.lanUrl = connOrigin;
          else epPatch.directUrl = connOrigin;
        }
        const savedProf = upsertHostProfile(
          {
            hostId: serverHostId,
            hostLabel: serverHostLabel || undefined,
            ...(state.token ? { token: state.token } : {}),
            endpoints: epPatch,
            lastWorkingUrl: connOrigin,
            lastEndpointKind: connKind,
            lastConnectedAt: Date.now(),
          },
          true
        );
        state.activeHostId = serverHostId;
        state.expectedHostId = serverHostId;
        state.activeHostLabel = savedProf.hostLabel;
        state.activeEndpointKind = connKind;
        state.hostProfiles = listHostProfiles();
        if (prevHostId !== serverHostId || didMigrate) {
          const storedDrafts = loadHostSlotDrafts(serverHostId);
          state.slotDrafts = Object.assign(storedDrafts, prevHostId ? {} : state.slotDrafts);
          state.pinnedConvIds = loadHostPinnedConvs(serverHostId);
          if (prevHostId && prevHostId !== serverHostId) {
            actions.resetPromptHistoryState();
            actions.abortActiveVoiceRecognition();
            state.slotAttachments = {};
            state.pendingAttachments = [];
            actions.renderPendingAttachments();
          }
        }
        actions.renderHostSwitcher();
      }

      if (Number.isInteger(data.resume_seq) && Number(data.resume_seq) >= 0) {
        state.lastServerSeq = Number(data.resume_seq);
      } else {
        state.lastServerSeq = 0;
      }

      if (data.resumed === true) {
        state.serverCapabilities = (data.capabilities as ServerCapabilities) || state.serverCapabilities;
        syncCapabilityControls();
        state.backendStatus = data.backend_status || state.backendStatus;
        if (Array.isArray(data.agents)) {
          state.agentCatalog = data.agents;
          actions.renderWsPickerTargets();
        }
        if (Number.isFinite(Number(data.nav_seq))) {
          state.lastAppliedNavSeq = Number(data.nav_seq);
        }
        if (typeof data.server_boot_id === 'string' && data.server_boot_id) {
          state.lastServerBootId = data.server_boot_id;
        }
        if (data.slot) state.activeSlot = data.slot;
        if (data.model) state.currentModelLabel = data.model;
        if (typeof data.active_conversation_id === 'string') state.activeConvId = data.active_conversation_id;
        if (typeof data.active_store === 'string') state.activeConvStore = data.active_store;
        if (typeof data.active_title === 'string') state.activeConvTitle = data.active_title;
        if (data.workspace && subInfo) subInfo.dataset.wsName = data.workspace.split(/[\\/]/).pop() || '';
        if (data.slots_overview) actions.applySlotsOverview(data.slots_overview);
        if (typeof data.busy === 'boolean' && (data.busy || !state.activeStreamMsgId)) {
          actions.setStreamingState(data.busy);
        }
        actions.refreshHeaderSubtitle();
        actions.renderAssistantHub();
        actions.renderActiveSlotsBanner();
        actions.syncAppChromeState();
        flushPendingControlFrame(wsInstance);
        flushOutboundQueue(wsInstance);
        return;
      }

      reconcileLiveWorkspaceOnDisconnect();
      state.serverCapabilities = (data.capabilities as ServerCapabilities) || null;
      syncCapabilityControls();
      state.backendStatus = data.backend_status || null;
      state.agentCatalog = Array.isArray(data.agents) ? data.agents : [];
      actions.renderWsPickerTargets();
      if (Number.isFinite(Number(data.nav_seq))) {
        state.lastAppliedNavSeq = Number(data.nav_seq);
      } else {
        state.lastAppliedNavSeq = 0;
      }
      state.lastServerBootId = String(data.server_boot_id || '');
      const prevSlot = state.activeSlot;
      const prevCid = state.activeConvId;
      const prevStore = state.activeConvStore;
      const queuedSelectCid = state.pendingSelectConvId;
      const queuedSelectStore = state.pendingSelectConvStore || 'auto';
      const remembered = serverHostId ? loadHostActiveConv(serverHostId) : null;
      const hasQueuedNewConv = Boolean(
        state.pendingNewConvReqId || state.pendingControlFrame?.payload?.type === 'new_conversation'
      );
      const serverIsExplicitNewSlot = typeof data.slot === 'string' && data.slot.startsWith('new:');
      const targetReattachCid = hasQueuedNewConv
        ? ''
        : queuedSelectCid ||
          (!serverIsExplicitNewSlot && !data.active_conversation_id && (!data.history || !data.history.length)
            ? prevCid || (remembered && remembered.cid) || ''
            : '');
      const targetReattachStore = queuedSelectCid
        ? queuedSelectStore
        : prevStore || (remembered && remembered.store) || 'auto';
      if (serverIsExplicitNewSlot && !queuedSelectCid && serverHostId) {
        clearHostActiveConv(serverHostId);
      }

      if (targetReattachCid) {
        state.activeSlot = data.slot || state.activeSlot;
        state.currentModelLabel = data.model || state.currentModelLabel;
        if (subInfo) subInfo.dataset.wsName = (data.workspace || '').split(/[\\/]/).pop() || subInfo.dataset.wsName || '';
        if (data.slots_overview) actions.applySlotsOverview(data.slots_overview);
        state.pendingReattachCid = targetReattachCid;
        wsInstance.send(
          JSON.stringify({
            type: 'select_conversation',
            conversation_id: targetReattachCid,
            store: targetReattachStore,
            max_messages: 80,
          })
        );
        return;
      }
      state.pendingReattachCid = '';

      const sameSlotReconnect = Boolean(
        prevSlot && data.slot && data.slot === prevSlot && prevCid && data.active_conversation_id === prevCid
      );
      const incomingWinStart = Number.isFinite(Number(data.window_start)) ? Number(data.window_start) : 0;
      const keepOlderExpanded = Boolean(
        sameSlotReconnect && state.oldestRenderedIndex !== null && state.oldestRenderedIndex < incomingWinStart
      );
      if (!keepOlderExpanded) {
        state.historyWindowStart = incomingWinStart;
        state.hasMoreHistory = Boolean(data.has_more);
        if (!sameSlotReconnect) state.oldestRenderedIndex = null;
      }
      state.totalConvMessages = Number(data.total_messages || (Array.isArray(data.history) ? data.history.length : 0));

      state.activeSlot = data.slot || '';
      state.currentModelLabel = data.model || '';
      state.activeConvId = data.active_conversation_id || '';
      state.activeConvStore = data.active_store || '';
      state.activeConvTitle = data.active_title || '';
      if (subInfo) subInfo.dataset.wsName = (data.workspace || '').split(/[\\/]/).pop() || '';
      actions.clearOptimisticPlaceholder();
      actions.setStreamingState(Boolean(data.busy));
      if (data.slots_overview) actions.applySlotsOverview(data.slots_overview);
      actions.restoreSlotDraft(state.activeSlot, !sameSlotReconnect);
      const savedAnchor = state.slotScrollMap.get(state.activeSlot);
      if (Array.isArray(data.history) && data.history.length) {
        actions.renderHistoryBatch(
          data.history as HistoryItem[],
          sameSlotReconnect || Boolean(savedAnchor && !savedAnchor.nearBottom),
          true,
          incomingWinStart,
          Boolean(data.has_more)
        );
        if (!sameSlotReconnect && savedAnchor && !savedAnchor.nearBottom && chatScroll) {
          chatScroll.scrollTop = savedAnchor.top;
          actions.updateJumpButton();
        }
      } else if (!data.inflight) {
        if (chatScroll) chatScroll.innerHTML = '<div id="emptyHero" class="empty-hero"></div>';
        actions.resetRenderedHistoryState();
        actions.renderHeroDeck();
      }
      if (data.inflight) {
        actions.restoreInflightStream(data.inflight as InflightState);
      }
      actions.refreshHeaderSubtitle();
      actions.renderAssistantHub();
      actions.renderActiveSlotsBanner();
      actions.syncAppChromeState();
      flushPendingControlFrame(wsInstance);
      flushOutboundQueue(wsInstance);
    } else if (data.type === 'agents_catalog') {
      state.agentCatalog = Array.isArray(data.agents) ? data.agents : [];
      actions.renderWsPickerTargets();
      actions.renderAssistantHub();
      actions.refreshHeaderSubtitle();
    } else if (data.type === 'desktop_app_launched') {
      showToast(data.note || (data.ok ? '已唤醒电脑端 AI 应用' : '启动失败'), 3200);
      if (data.ok) {
        actions.openDesktopModal();
        actions.setDeskControlMode('loupe');
      }
    } else if (data.type === 'slots_overview') {
      actions.applySlotsOverview(data);
    } else if (data.type === 'media_ticket_refreshed') {
      const rMid = String(data.media_id || '').trim();
      const rTok = String(data.media_ticket || '').trim();
      if (data.ok && rMid && rTok) {
        rememberMediaTicket(rMid, rTok);
        refreshLiveMediaTicketsInDom(rMid);
      }
      const pend = state.mediaTicketPendingReqs.get(rMid);
      if (pend && (!data.req_id || pend.reqId === data.req_id)) {
        pend.resolve(data.ok ? rTok : '');
      }
    } else if (data.type === 'chat_ack') {
      const ackCid = data.client_id ? String(data.client_id) : '';
      if (ackCid) {
        clearUnackedSend(ackCid);
      }
      const isFail =
        data.stage === 'delivery_failed' || data.stage === 'steer_failed' || data.stage === 'rejected_full';
      const isRejectedOrDup = isFail || data.stage === 'duplicate_ignored';
      if (isRejectedOrDup && ackCid) {
        state.pendingLocalUserIds.delete(ackCid);
        if (ackCid === state.optimisticWaitClientId) {
          actions.clearOptimisticPlaceholder();
          if (!state.activeStreamMsgId) actions.setStreamingState(false);
        }
      }
      const rcptEl = ackCid ? document.getElementById('rcpt-' + ackCid) : null;
      if (rcptEl && data.label) {
        rcptEl.textContent = data.label;
        rcptEl.classList.toggle('done', data.stage === 'delivered_pc');
        rcptEl.style.color = isFail ? 'var(--danger-text)' : '';
      }
    } else if (data.type === 'ide_actions') {
      actions.renderIdeActionButtons(data.actions || []);
    } else if (data.type === 'ide_action_result') {
      showToast(data.note || (data.ok ? '已触发电脑端确认按钮' : '未触发按钮'));
    } else if (data.type === 'pc_system_state') {
      state.latestPcSysData = data;
      if (state.wsTab === 'sys') actions.renderWsInspector();
    } else if (data.type === 'pc_clipboard') {
      if (!state.latestPcSysData) state.latestPcSysData = { system: {}, clipboard: data };
      else state.latestPcSysData.clipboard = data;
      if (state.wsTab === 'sys') actions.renderWsInspector();
      if (data.ok && data.text) showToast(`已读取电脑剪贴板（${data.length || data.text.length} 字）`);
    } else if (data.type === 'meta_update') {
      if (!isForActiveSlot(data)) return;
      const metaCid = typeof data.conversation_id === 'string' ? data.conversation_id : '';
      if (metaCid && state.activeConvId && metaCid !== state.activeConvId) return;
      if (data.slot) state.activeSlot = data.slot;
      if (data.model) state.currentModelLabel = data.model;
      if (typeof data.active_conversation_id === 'string') state.activeConvId = data.active_conversation_id;
      if (typeof data.active_store === 'string') state.activeConvStore = data.active_store;
      if (typeof data.active_title === 'string') state.activeConvTitle = data.active_title;
      if (data.workspace && subInfo) subInfo.dataset.wsName = data.workspace.split(/[\\/]/).pop() || '';
      if (typeof data.busy === 'boolean') {
        if (data.busy || !state.optimisticWaitRowId) {
          actions.setStreamingState(data.busy);
        }
      }
      actions.refreshHeaderSubtitle();
    } else if (data.type === 'conversations_list') {
      state.lastConvListFetchedAt = Date.now();
      if (
        (state.renderedIds.size > 0 || state.isStreaming || Boolean(state.optimisticWaitRowId)) &&
        !state.activeConvId &&
        typeof data.active_id === 'string' &&
        data.active_id
      ) {
        state.activeConvId = data.active_id;
      }
      state.allConvItems = data.items || [];
      actions.updateConvCounts();
      actions.renderConvList();
      actions.renderWorkspaceChips(data.workspaces || [], data.current_workspace || '');
      actions.renderHeroDeck();
      actions.renderAssistantHub();
      actions.renderMoreBentoGrid();
      actions.syncAppChromeState();
    } else if (data.type === 'conversation_loaded') {
      actions.clearConversationLoading();
      state.pendingReattachCid = '';
      const msgNav = Number(data.nav_seq);
      if (Number.isFinite(msgNav) && msgNav < state.lastAppliedNavSeq) return;
      if (Number.isFinite(msgNav) && msgNav > state.lastAppliedNavSeq) state.lastAppliedNavSeq = msgNav;
      if (typeof data.server_boot_id === 'string' && data.server_boot_id) {
        state.lastServerBootId = data.server_boot_id;
      }
      if (!data.silent) {
        actions.clearPendingNewConversation('', false);
        actions.setMainView('home');
      }
      const switchingSlot = !data.silent && data.slot && data.slot !== state.activeSlot;
      state.activeSlot = data.slot || state.activeSlot;
      state.activeConvId = data.conversation_id || '';
      state.activeConvStore = data.store || '';
      if (state.activeConvId && state.activeHostId) {
        saveHostActiveConv(state.activeHostId, {
          cid: state.activeConvId,
          store: state.activeConvStore,
        });
      }
      const incomingWinStart = Number.isFinite(Number(data.window_start)) ? Number(data.window_start) : 0;
      const keepOlderExpanded = Boolean(
        data.silent &&
          !switchingSlot &&
          state.oldestRenderedIndex !== null &&
          state.oldestRenderedIndex < incomingWinStart
      );
      if (!keepOlderExpanded) {
        state.historyWindowStart = incomingWinStart;
        state.hasMoreHistory = Boolean(data.has_more);
      }
      state.totalConvMessages = Number(data.total_messages || 0);
      state.activeConvTitle = data.title || '';
      if (data.workspace && subInfo) subInfo.dataset.wsName = data.workspace.split(/[\\/]/).pop() || '';
      const hist = (data.history || []) as HistoryItem[];
      const savedScroll = state.slotScrollMap.get(state.activeSlot);
      const hasLocalUnsettled = Boolean(
        state.optimisticWaitRowId ||
          state.isStreaming ||
          state.activeStreamMsgId ||
          state.outboundQueue.length > 0 ||
          state.pendingLocalUserIds.size > 0
      );
      const histIds = new Set(hist.map((h) => String((h && h.id) || '')).filter(Boolean));
      const allPendingInHist =
        state.pendingLocalUserIds.size > 0 &&
        Array.from(state.pendingLocalUserIds).every((pid) => histIds.has(pid));
      const canSettleLocal = Boolean(
        !state.optimisticWaitRowId &&
          !state.isStreaming &&
          !state.activeStreamMsgId &&
          !data.busy &&
          !data.inflight &&
          state.outboundQueue.length === 0 &&
          state.pendingLocalUserIds.size > 0 &&
          Array.isArray(hist) &&
          (allPendingInHist || hist.length >= state.renderedHistoryOrder.length + state.pendingLocalUserIds.size)
      );
      const preserveUnsettled = Boolean(data.silent && hasLocalUnsettled && !canSettleLocal);
      if (!data.silent || canSettleLocal) {
        state.pendingLocalUserIds.clear();
      }
      actions.setStreamingState(
        preserveUnsettled ? Boolean(data.busy || state.isStreaming || state.optimisticWaitRowId) : Boolean(data.busy)
      );
      if (data.slots_overview) actions.applySlotsOverview(data.slots_overview);
      if (switchingSlot) actions.restoreSlotDraft(state.activeSlot, true);
      if (preserveUnsettled) {
        if (hist.length) {
          actions.renderHistoryBatch(hist, true, false, incomingWinStart, Boolean(data.has_more));
        }
      } else if (!hist.length && !data.inflight) {
        if (chatScroll) chatScroll.innerHTML = '<div id="emptyHero" class="empty-hero"></div>';
        actions.resetRenderedHistoryState();
        actions.renderHeroDeck();
      } else {
        actions.renderHistoryBatch(
          hist,
          Boolean(data.silent) || Boolean(savedScroll && !savedScroll.nearBottom),
          true,
          incomingWinStart,
          Boolean(data.has_more)
        );
        if (!data.silent && savedScroll && !savedScroll.nearBottom && chatScroll) {
          chatScroll.scrollTop = savedScroll.top;
          actions.updateJumpButton();
        }
      }
      if (data.inflight) {
        actions.restoreInflightStream(data.inflight as InflightState);
      }
      actions.refreshHeaderSubtitle();
      actions.renderAssistantHub();
      actions.renderActiveSlotsBanner();
      actions.syncAppChromeState();
      flushPendingControlFrame(wsInstance);
      flushOutboundQueue(wsInstance);
      if (!data.silent) {
        actions.closeDrawer();
        const searchBar = $('inChatSearchBar');
        const searchInp = $('inChatSearchInput') as HTMLInputElement | null;
        if (searchBar && searchBar.classList.contains('show') && searchInp) {
          actions.runInChatSearch(searchInp.value);
        }
        if (state.activeConvStore === 'ide' && state.ws && state.ws.readyState === 1) {
          state.ws.send(JSON.stringify({ type: 'ide_actions_inspect', conversation_id: state.activeConvId }));
        }
      }
    } else if (data.type === 'older_history_loaded') {
      if (state.activeConvId && data.conversation_id === state.activeConvId) {
        actions.prependOlderHistoryBatch(
          (data.history || []) as HistoryItem[],
          Number(data.window_start || 0),
          Boolean(data.has_more),
          Number(data.total_messages || 0)
        );
      }
    } else if (data.type === 'clear_history') {
      if (data.req_id && state.expiredNewConvReqIds.has(String(data.req_id))) {
        state.expiredNewConvReqIds.delete(String(data.req_id));
        return;
      }
      const clearNavSeq = Number(data.nav_seq);
      if (Number.isFinite(clearNavSeq) && clearNavSeq < state.lastAppliedNavSeq) {
        return;
      }
      if (state.pendingNewConvReqId && data.req_id && data.req_id !== state.pendingNewConvReqId) {
        return;
      }
      if (Number.isFinite(clearNavSeq) && clearNavSeq > state.lastAppliedNavSeq) {
        state.lastAppliedNavSeq = clearNavSeq;
      }
      if (typeof data.server_boot_id === 'string' && data.server_boot_id) {
        state.lastServerBootId = data.server_boot_id;
      }
      const wasPendingReq = state.pendingNewConvReqId;
      const pendingDraftKey = state.pendingSwitchDraftSlot;
      const pendingDispatch = state.pendingSwitchDispatch;
      const wasModeSwitch = state.pendingNewConvFromModeSwitch;
      const msgInputBefore = $('msgInput') as HTMLTextAreaElement | null;
      const typedDraftDuringSwitch = wasPendingReq && msgInputBefore ? msgInputBefore.value : '';
      const typedAttsDuringSwitch = wasPendingReq ? [...state.pendingAttachments] : [];
      const bgSlotAtts =
        pendingDraftKey && Array.isArray(state.slotAttachments[pendingDraftKey])
          ? [...state.slotAttachments[pendingDraftKey]]
          : [];
      actions.clearPendingNewConversation('', false);

      actions.clearConversationLoading();
      const keepAsst = Boolean(data.keep_view && state.currentMainView === 'assistant');
      if (!keepAsst) actions.setMainView('home');
      if (data.slot) state.activeSlot = data.slot;
      actions.clearOptimisticPlaceholder();
      actions.setStreamingState(false);
      state.hasMoreHistory = false;
      state.historyWindowStart = 0;
      state.oldestRenderedIndex = null;
      state.loadingOlderHistory = false;
      if (state.olderHistoryTimer) {
        clearTimeout(state.olderHistoryTimer);
        state.olderHistoryTimer = null;
      }
      state.totalConvMessages = 0;
      state.activeConvId = '';
      state.activeConvTitle = '';
      if (typeof data.target_store === 'string') state.activeConvStore = data.target_store;
      else if (!keepAsst) state.activeConvStore = '';
      if (state.activeHostId) {
        clearHostActiveConv(state.activeHostId);
      }
      state.branchingInFlight = false;
      const matchedBranchDraft = data.req_id ? state.branchDraftByReq.get(data.req_id) : '';
      if (data.req_id) state.branchDraftByReq.delete(data.req_id);
      const msgInput = $('msgInput') as HTMLTextAreaElement | null;
      if (matchedBranchDraft && msgInput) {
        const sk = state.activeSlot || 'default-chat';
        state.slotDrafts[sk] = matchedBranchDraft;
        msgInput.value = matchedBranchDraft;
        msgInput.dispatchEvent(new Event('input'));
        msgInput.focus();
      } else if (wasPendingReq) {
        const sk = state.activeSlot || 'default-chat';
        const mergedAtts: MediaRef[] = [];
        const seenAttKeys = new Set<string>();
        for (const a of [...typedAttsDuringSwitch, ...bgSlotAtts]) {
          if (!a || typeof a !== 'object') continue;
          const k = a.media_id ? `id:${a.media_id}` : `meta:${a.name || ''}:${a.size || 0}`;
          if (seenAttKeys.has(k)) continue;
          seenAttKeys.add(k);
          mergedAtts.push(a);
        }
        if (typedDraftDuringSwitch) {
          state.slotDrafts[sk] = typedDraftDuringSwitch;
        }
        if (mergedAtts.length > 0) {
          state.slotAttachments[sk] = mergedAtts;
        }
        actions.restoreSlotDraft(state.activeSlot, true);
      } else {
        actions.restoreSlotDraft(state.activeSlot, true);
      }
      const searchBar = $('inChatSearchBar');
      const searchInp = $('inChatSearchInput') as HTMLInputElement | null;
      if (searchBar && searchBar.classList.contains('show')) {
        searchBar.classList.remove('show');
        if (searchInp) searchInp.value = '';
        actions.clearInChatSearchHighlights();
      }
      if (chatScroll) chatScroll.innerHTML = '<div id="emptyHero" class="empty-hero"></div>';
      actions.resetRenderedHistoryState();
      actions.renderHeroDeck();
      if (keepAsst) actions.renderAssistantHub();
      actions.refreshHeaderSubtitle();
      actions.closeDrawer();
      if (wasModeSwitch) {
        showToast(`✦ 已切换至 ${actions.storeDisplayName(state.activeConvStore || state.newChatTarget || 'ide')}`);
      }
      if (pendingDispatch && (!data.req_id || pendingDispatch.reqId === data.req_id)) {
        actions.sendChat(pendingDispatch.overrideText, pendingDispatch.opts);
      }
    } else if (data.type === 'workspace_state') {
      state.latestWsData = data;
      actions.renderWsInspector();
      actions.renderMoreBentoGrid();
    } else if (data.type === 'workspace_diff') {
      actions.renderDiffDetail(data);
    } else if (data.type === 'workspace_file') {
      actions.renderFilePreview(data);
    } else if (data.type === 'workspace_search_result') {
      actions.renderWsSearchResult(data);
    } else if (data.type === 'workspace_git_commit_detail') {
      actions.renderGitCommitDetail(data);
    } else if (data.type === 'tasks_catalog') {
      actions.handleTasksCatalog(data);
    } else if (data.type === 'task_started') {
      actions.handleTaskStarted(data);
    } else if (data.type === 'task_output') {
      actions.handleTaskOutput(data);
    } else if (data.type === 'task_finished') {
      actions.handleTaskFinished(data);
    } else if (data.type === 'task_error') {
      actions.handleTaskError(data);
    } else if (data.type === 'git_action_result') {
      actions.handleGitActionResult(data);
    } else if (data.type === 'term_started') {
      actions.handleTermStarted(data);
    } else if (data.type === 'term_output') {
      actions.handleTermOutput(data);
    } else if (data.type === 'term_closed') {
      actions.handleTermClosed(data);
    } else if (data.type === 'term_error') {
      actions.handleTermError(data);
    } else if (data.type === 'mission_control_state') {
      actions.handleMissionControlState(data);
    } else if (
      data.type === 'ai_cleaner_overview' ||
      data.type === 'ai_cleaner_scan_started' ||
      data.type === 'ai_cleaner_scan_result' ||
      data.type === 'ai_cleaner_daily_plan_result' ||
      data.type === 'ai_cleaner_daily_apply_result' ||
      data.type === 'ai_cleaner_daily_cancel_result'
    ) {
      actions.handleAiCleanerMessage(data);
    } else if (typeof data.type === 'string' && data.type.startsWith('st_')) {
      actions.handleSuperTeamsMessage(data);
    } else if (data.type === 'user_msg') {
      if (data.item?.id) clearUnackedSend(String(data.item.id));
      if (!isForActiveSlot(data)) return;
      actions.appendUserBubble(data.item);
      trackLiveHistoryRow(data.item);
    } else if (data.type === 'stream_start') {
      if (data.slots_overview) actions.applySlotsOverview(data.slots_overview);
      if (!isForActiveSlot(data)) return;
      if (state.optimisticWaitClientId) clearUnackedSend(state.optimisticWaitClientId);
      actions.clearOptimisticPlaceholder();
      actions.setStreamingState(true);
      state.activeStreamMsgId = data.msg_id || '';
      state.streamBuffers.set(data.msg_id, '');
      state.streamPrefixCache.delete(data.msg_id);
      actions.ensureAssistantRow(data.msg_id);
      actions.scrollToBottom(true);
    } else if (data.type === 'stream_status') {
      if (!isForActiveSlot(data)) return;
      actions.ensureAssistantRow(data.msg_id);
      actions.updateThoughtAccordion(data.msg_id, data.steps || [], data.status || '');
    } else if (data.type === 'stream_reset') {
      if (!isForActiveSlot(data)) return;
      state.streamRenderPending.delete(data.msg_id);
      state.streamBuffers.set(data.msg_id, '');
      state.streamPrefixCache.delete(data.msg_id);
      const bub = document.getElementById('bub-' + data.msg_id);
      if (bub) bub.innerHTML = '<span class="gpt-dot"></span>';
    } else if (data.type === 'stream_abandon') {
      if (!isForActiveSlot(data)) return;
      state.streamRenderPending.delete(data.msg_id);
      const abRow = document.getElementById('row-' + data.msg_id);
      if (abRow) abRow.remove();
      state.renderedIds.delete(data.msg_id);
      state.streamBuffers.delete(data.msg_id);
      state.streamPrefixCache.delete(data.msg_id);
      state.rawMessageTexts.delete(data.msg_id);
      if (state.activeStreamMsgId === data.msg_id) {
        actions.setStreamingState(false);
      }
      if (!(state.renderedIds.size > 0 || state.isStreaming || Boolean(state.optimisticWaitRowId))) {
        actions.renderHeroDeck();
      }
      actions.syncAppChromeState();
    } else if (data.type === 'stream_delta') {
      if (!isForActiveSlot(data)) return;
      actions.clearOptimisticPlaceholder();
      const cur = (state.streamBuffers.get(data.msg_id) || '') + data.delta;
      state.streamBuffers.set(data.msg_id, cur);
      state.rawMessageTexts.set(data.msg_id, cur);
      actions.ensureAssistantRow(data.msg_id);
      actions.scheduleStreamRender(data.msg_id);
    } else if (data.type === 'stream_end') {
      if (data.slots_overview) actions.applySlotsOverview(data.slots_overview);
      if (!isForActiveSlot(data)) return;
      actions.clearOptimisticPlaceholder();
      const finishesActiveStream =
        !data.keep_busy && (!state.activeStreamMsgId || data.item?.id === state.activeStreamMsgId);
      if (finishesActiveStream) {
        actions.setStreamingState(false);
      }
      state.streamRenderPending.delete(data.item.id);
      state.streamBuffers.delete(data.item.id);
      state.streamPrefixCache.delete(data.item.id);
      actions.finalizeAssistantBubble(data.item, false);
      trackLiveHistoryRow(data.item);
      actions.scrollToBottom(false, true);
      if (!data.keep_busy) {
        notifyReplyFinished(data.item.text || '');
      }
    } else if (data.type === 'desktop_monitors') {
      if (Array.isArray(data.monitors)) state.deskMonitors = data.monitors;
      if (typeof data.topology_sig === 'string') state.deskTopologySig = data.topology_sig;
      actions.renderDeskMonitorBar();
    } else if (data.type === 'desktop_windows_list') {
      state.deskWindows = Array.isArray(data.windows) ? data.windows : [];
      actions.renderDeskWindowsBar();
    } else if (data.type === 'desktop_window_focused') {
      showToast(String(data.note || (data.ok ? '已切换窗口' : '切换窗口失败')), 2200);
      if (data.ok && state.deskWindowsOpen && state.ws && state.ws.readyState === 1) {
        state.ws.send(JSON.stringify({ type: 'desktop_windows' }));
      }
    } else if (data.type === 'desktop_snapshot_attached') {
      actions.handleDesktopSnapshotAttached(data);
    } else if (data.type === 'desktop_frame') {
      applyInboundDesktopFrame(data, wsInstance, epochToken, '');
    } else if (data.type === 'capabilities_update') {
      state.serverCapabilities = data.capabilities || state.serverCapabilities;
      syncCapabilityControls();
    } else if (data.type === 'capability_disabled') {
      if (!state.serverCapabilities) state.serverCapabilities = {};
      if (data.capability) {
        state.serverCapabilities[data.capability] = Object.assign(
          {},
          state.serverCapabilities[data.capability] || {},
          { enabled: false }
        );
      }
      syncCapabilityControls();
      if (data.capability === 'remote_desktop' && $('deskModal')?.classList.contains('show')) {
        actions.closeDesktopModal();
      }
    } else if (data.type === 'upload_progress') {
      const up = state.activeUploads.get(data.upload_id);
      if (up) {
        const pct = Math.min(
          99,
          Math.max(1, Math.round((Number(data.written || 0) / Math.max(1, Number(data.total || 1))) * 100))
        );
        up.pct = pct;
        actions.updateUploadProgressDom(data.upload_id, pct);
      }
    } else if (data.type === 'upload_error') {
      if (data.upload_id) {
        actions.clearActiveUpload(data.upload_id);
        actions.renderPendingAttachments();
        actions.refreshSendBtnVisual();
      }
    } else if (data.type === 'upload_done') {
      const upMeta = data.upload_id ? state.activeUploads.get(data.upload_id) : undefined;
      if (data.upload_id) actions.clearActiveUpload(data.upload_id);
      if (data.media_id && data.media_ticket) rememberMediaTicket(data.media_id, data.media_ticket);
      const curSlotKey =
        state.pendingNewConvReqId && state.pendingSwitchDraftSlot
          ? state.pendingSwitchDraftSlot
          : state.activeSlot || 'default-chat';
      if (upMeta?.hostId && state.activeHostId && upMeta.hostId !== state.activeHostId) {
        return;
      }
      const targetAttSlot = upMeta?.slot || curSlotKey;
      if (targetAttSlot !== curSlotKey) {
        const list = Array.isArray(state.slotAttachments[targetAttSlot]) ? state.slotAttachments[targetAttSlot] : [];
        list.push(data);
        state.slotAttachments[targetAttSlot] = list;
        showToast(`已添加至原会话：${data.name}`);
      } else {
        state.pendingAttachments.push(data);
        state.slotAttachments[curSlotKey] = [...state.pendingAttachments];
        actions.renderPendingAttachments();
        actions.refreshSendBtnVisual();
        showToast(`已添加：${data.name}`);
      }
    } else if (data.type === 'toast') {
      if (String(data.text || '').includes('未找到该对话记录')) {
        actions.clearConversationLoading();
      }
      if (data.req_id && state.branchDraftByReq.has(data.req_id)) {
        state.branchingInFlight = false;
        state.branchDraftByReq.delete(data.req_id);
      }
      if (data.req_id && data.req_id === state.pendingNewConvReqId && data.level === 'err') {
        actions.clearPendingNewConversation(data.req_id, true);
        actions.refreshHeaderSubtitle();
        actions.refreshSendBtnVisual();
      }
      if (String(data.text || '').includes('未找到该对话记录') && (state.pendingReattachCid || !state.activeConvId)) {
        const missedCid = state.pendingReattachCid;
        state.pendingReattachCid = '';
        if (state.activeHostId) {
          clearHostActiveConv(state.activeHostId);
        }
        if (missedCid && state.outboundQueue.length) {
          const beforeLen = state.outboundQueue.length;
          for (let qi = state.outboundQueue.length - 1; qi >= 0; qi--) {
            const qSlot = String(state.outboundQueue[qi].slot || '');
            if (qSlot === missedCid || qSlot.endsWith(':' + missedCid)) {
              const droppedItem = state.outboundQueue.splice(qi, 1)[0];
              if (droppedItem?.client_id) state.pendingLocalUserIds.delete(String(droppedItem.client_id));
            }
          }
          if (state.outboundQueue.length < beforeLen) {
            showToast('原对话已失效，已取消待发往旧对话的消息以免错投', 3600);
          }
        }
        actions.renderHeroDeck();
        actions.syncAppChromeState();
        if (state.ws && state.ws.readyState === 1) flushOutboundQueue(state.ws);
      }
      showToast(data.text);
    }
  };

  wsInstance.onmessage = (ev) => {
    if (epochToken !== state.connEpoch || state.ws !== wsInstance) return;
    state.inboundSeq++;
    state.lastInboundTs = Date.now();
    state.missedPongCount = 0;
    const wasWakeChecking = state.wakeWatchdogActive;
    state.wakeWatchdogActive = false;
    clearPongWatchdog();
    if (wasWakeChecking && state.outboundQueue.length > 0 && wsInstance.readyState === 1 && !state.pendingReattachCid) {
      flushOutboundQueue(wsInstance);
    }

    const handleRawTextSync = (rawText: string): void => {
      if (epochToken !== state.connEpoch || state.ws !== wsInstance) return;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      let data: any = null;
      try {
        data = JSON.parse(rawText);
      } catch {
        return;
      }
      processParsedMessage(data);
    };

    const handleDesktopBinarySync = (buf: ArrayBuffer): void => {
      if (epochToken !== state.connEpoch || state.ws !== wsInstance) return;
      const parsed = parseBinaryDesktopFrame(buf);
      if (!parsed) return;
      const blobUrl = URL.createObjectURL(parsed.jpegBlob);
      applyInboundDesktopFrame(parsed.header, wsInstance, epochToken, blobUrl);
    };

    if (ev.data instanceof ArrayBuffer) {
      const buf = ev.data;
      if (isStgzFrame(buf)) {
        pendingAsyncFrames++;
        asyncInboundChain = asyncInboundChain
          .then(async () => {
            if (epochToken !== state.connEpoch || state.ws !== wsInstance) return;
            try {
              const jsonText = await decompressStgzFrame(buf);
              handleRawTextSync(jsonText);
            } catch {
              // Ignore malformed compressed frame
            }
          })
          .finally(() => {
            pendingAsyncFrames = Math.max(0, pendingAsyncFrames - 1);
          });
        return;
      }
      if (pendingAsyncFrames > 0) {
        asyncInboundChain = asyncInboundChain.then(() => handleDesktopBinarySync(buf));
      } else {
        handleDesktopBinarySync(buf);
      }
      return;
    }

    const rawText = String(ev.data || '');
    if (pendingAsyncFrames > 0) {
      asyncInboundChain = asyncInboundChain.then(() => handleRawTextSync(rawText));
    } else {
      handleRawTextSync(rawText);
    }
  };

  wsInstance.onerror = () => {
    if (epochToken !== state.connEpoch || state.ws !== wsInstance) return;
    try {
      wsInstance.close();
    } catch {
      // Ignore
    }
  };

  wsInstance.onclose = (ev) => {
    if (epochToken !== state.connEpoch || state.ws !== wsInstance) return;
    const isAuthClose = ev.code === 4001 || ev.code === 4003;
    teardownSocketAndRequeue(wsInstance, isAuthClose ? 'auth_close' : 'onclose', {
      allowRequeue: !isAuthClose,
      bumpEpoch: false,
      closeSocket: false,
      scheduleStreamHold: !isAuthClose,
      reconcileWorkspace: !isAuthClose,
    });

    if (isAuthClose) {
      setReconnectBanner(false);
      actions.setStreamingState(false);
      actions.closeDesktopModal();
      resetWorkspacePhase2State();
      ['modelModal', 'wsModal', 'wsPickerModal', 'canvasModal', 'settingsModal'].forEach((mid) => {
        $(mid)?.classList.remove('show');
      });
      const canvasFrameAuth = $('canvasFrame') as HTMLIFrameElement | null;
      if (canvasFrameAuth) canvasFrameAuth.srcdoc = '';
      const revokeMsg = ev.code === 4001 ? '配对已撤销或密钥失效，请重新扫码' : '非法来源域名拦截 (4003)';
      if (subInfo) subInfo.textContent = revokeMsg;
      state.mediaTicketCache.clear();
      state.mediaTicketIssuedAt.clear();
      state.mediaTicketLastReqAt.clear();
      if (state.activeHostId) {
        clearHostToken(state.activeHostId);
      }
      try {
        localStorage.removeItem('stayy_token');
      } catch {
        // Ignore
      }
      state.token = '';
      state.lastServerSeq = 0;
      state.ewmaRttMs = null;
      state.hostProfiles = listHostProfiles();
      actions.renderHostSwitcher();
      actions.syncManifestToken();
      showTokenLoginModal(
        ev.code === 4001
          ? '配对已撤销或会话已过期（4001）。请回到电脑端「Stayy」重新扫码配对，或输入访问密钥：'
          : '当前访问来源已被安全策略拦截（4003），请使用合法入口重新进入。'
      );
      return;
    }

    if (state.userDisconnected) return;
    markActiveEndpointFailed();
    setReconnectBanner(true, '连接中断，正在自动恢复...');
    const delay = computeReconnectDelayMs(state.reconnectAttempt++);
    if (subInfo) subInfo.textContent = '正在重连...';
    state.reconnectTimer = setTimeout(connect, delay);
  };
}

export function handleAppWakeup(ev?: Event): void {
  if (document.visibilityState === 'hidden') {
    state.wasHidden = true;
    clearPongWatchdog();
    state.wakeWatchdogActive = false;
    return;
  }
  if (state.userDisconnected || $('authModal')?.classList.contains('show')) return;
  actions.scheduleViewportSync();

  if (ev && ev.type === 'online') {
    state.reconnectAttempt = 0;
  }

  const now = Date.now();
  if (state.connectingBeacon && now - state.connStartedAt > 22000) {
    state.connEpoch++;
    state.connectingBeacon = false;
    connect();
    return;
  }
  if (state.ws && state.ws.readyState === 0) {
    if (now - state.connStartedAt > 18000) {
      teardownSocketAndRequeue(state.ws, 'wakeup_connect_hung');
      connect();
    }
    return;
  }
  if (!state.ws || state.ws.readyState === 2 || state.ws.readyState === 3) {
    if (!state.connectingBeacon) connect();
    return;
  }
  if (state.ws.readyState === 1) {
    const returnedFromHide = state.wasHidden;
    state.wasHidden = false;
    if (ev && ev.type === 'focus' && !returnedFromHide && now - state.lastInboundTs < 45000) {
      return;
    }
    if (state.wakeWatchdogActive || state.ws.bufferedAmount > 65536) return;
    const targetWs = state.ws;
    const targetEpoch = state.connEpoch;
    const seqBeforeWake = state.inboundSeq;
    clearPongWatchdog();
    state.wakeWatchdogActive = true;
    try {
      targetWs.send(JSON.stringify({ type: 'ping', ts: now }));
      if (returnedFromHide && !state.isStreaming && state.activeConvStore && state.activeConvId) {
        targetWs.send(
          JSON.stringify({
            type: 'refresh_conversation',
            conversation_id: state.activeConvId,
            store: state.activeConvStore,
          })
        );
      }
    } catch {
      // Ignore send error
    }
    state.pongWatchdog = setTimeout(() => {
      if (
        targetEpoch !== state.connEpoch ||
        state.ws !== targetWs ||
        state.inboundSeq !== seqBeforeWake ||
        document.visibilityState === 'hidden' ||
        targetWs.bufferedAmount > 65536
      ) {
        state.wakeWatchdogActive = false;
        return;
      }
      const retryWakeSeq = state.inboundSeq;
      try {
        targetWs.send(JSON.stringify({ type: 'ping', ts: Date.now() }));
      } catch {
        // Ignore retry ping error
      }
      state.pongWatchdog = setTimeout(() => {
        state.wakeWatchdogActive = false;
        if (
          targetEpoch === state.connEpoch &&
          state.ws === targetWs &&
          state.inboundSeq === retryWakeSeq &&
          document.visibilityState !== 'hidden' &&
          targetWs.bufferedAmount <= 65536
        ) {
          markActiveEndpointFailed();
          teardownSocketAndRequeue(targetWs, 'wakeup_pong_timeout');
          setReconnectBanner(true, '唤醒重连电脑中...');
          connect();
        }
      }, 6000);
    }, 6000);
  }
}

export function handleNetworkOffline(): void {
  if (state.userDisconnected) return;
  if (state.reconnectTimer) {
    clearTimeout(state.reconnectTimer);
    state.reconnectTimer = null;
  }
  if (!state.ws || state.ws.readyState !== 1) {
    setReconnectBanner(true, '手机网络已断开，恢复联网后自动重连...');
    const subInfo = $('subInfo');
    if (subInfo) subInfo.textContent = '网络已断开，等待恢复...';
  }
}

export function handleNetworkChange(): void {
  if (state.userDisconnected || $('authModal')?.classList.contains('show')) return;
  if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
  if (typeof navigator !== 'undefined' && navigator.onLine === false) {
    handleNetworkOffline();
    return;
  }
  const now = Date.now();
  if (now - state.lastNetChangeProbeTs < 1500) return;
  state.lastNetChangeProbeTs = now;

  const netSig =
    typeof navigator !== 'undefined' && navigator.connection
      ? `${navigator.connection.type || ''}|${navigator.connection.effectiveType || ''}`
      : '';
  const netTypeChanged = Boolean(netSig && state.lastNetTypeSig && netSig !== state.lastNetTypeSig);
  if (netSig) state.lastNetTypeSig = netSig;

  if (!state.ws || state.ws.readyState === 2 || state.ws.readyState === 3) {
    if (state.reconnectTimer) {
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }
    state.reconnectAttempt = 0;
    if (!state.connectingBeacon) connect();
    return;
  }
  if (state.ws.readyState === 1) {
    if (state.wakeWatchdogActive || state.ws.bufferedAmount > 65536) return;
    const targetWs = state.ws;
    const targetEpoch = state.connEpoch;
    const seqBefore = state.inboundSeq;
    const baseAdaptiveMs = computeAdaptivePongWaitMs(state.ewmaRttMs);
    const probeWaitMs = netTypeChanged
      ? Math.max(6500, Math.round(baseAdaptiveMs * 0.6))
      : Math.max(9000, baseAdaptiveMs);
    clearPongWatchdog();
    state.wakeWatchdogActive = true;
    try {
      targetWs.send(JSON.stringify({ type: 'ping', ts: now }));
    } catch {
      // Ignore probe send error
    }
    state.pongWatchdog = setTimeout(() => {
      if (
        targetEpoch !== state.connEpoch ||
        state.ws !== targetWs ||
        state.inboundSeq !== seqBefore ||
        document.visibilityState === 'hidden' ||
        targetWs.bufferedAmount > 65536
      ) {
        state.wakeWatchdogActive = false;
        return;
      }
      const retrySeq = state.inboundSeq;
      try {
        targetWs.send(JSON.stringify({ type: 'ping', ts: Date.now() }));
      } catch {
        // Ignore retry probe send error
      }
      state.pongWatchdog = setTimeout(() => {
        state.wakeWatchdogActive = false;
        if (
          targetEpoch === state.connEpoch &&
          state.ws === targetWs &&
          state.inboundSeq === retrySeq &&
          document.visibilityState !== 'hidden' &&
          targetWs.bufferedAmount <= 65536
        ) {
          markActiveEndpointFailed();
          teardownSocketAndRequeue(targetWs, 'net_change_pong_timeout');
          setReconnectBanner(true, '网络已切换，正在无缝重连...');
          connect();
        }
      }, probeWaitMs);
    }, probeWaitMs);
  }
}

export function initAuthBindings(): void {
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') document.title = 'Stayy';
    handleAppWakeup();
  });
  window.addEventListener('pageshow', handleAppWakeup);
  window.addEventListener('online', handleAppWakeup);
  window.addEventListener('offline', handleNetworkOffline);
  window.addEventListener('focus', handleAppWakeup);
  if (
    typeof navigator !== 'undefined' &&
    navigator.connection &&
    typeof navigator.connection.addEventListener === 'function'
  ) {
    navigator.connection.addEventListener('change', handleNetworkChange);
  }

  const pairCancel = $('pairCancelBtn');
  if (pairCancel) {
    pairCancel.onclick = () => {
      showTokenLoginModal('请输入电脑端 .env 中的访问密钥（WEB_ACCESS_TOKEN）：');
    };
  }

  const pairConfirm = $('pairConfirmBtn') as HTMLButtonElement | null;
  if (pairConfirm) {
    pairConfirm.onclick = async () => {
      if (!state.pendingPairCode) return;
      const code = state.pendingPairCode;
      pairConfirm.disabled = true;
      const prevTxt = pairConfirm.textContent;
      pairConfirm.textContent = '正在配对...';
      try {
        const res = await fetch('/api/pair', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'X-Pair-Code': code },
        });
        if (res.ok) {
          state.pendingPairCode = '';
          state.token = '';
          try {
            localStorage.removeItem('stayy_token');
          } catch {
            // Ignore
          }
          if ($('pairConfirmBox')) $('pairConfirmBox')!.style.display = 'none';
          if ($('tokenInput')) $('tokenInput')!.style.display = '';
          if ($('saveTokenBtn')) $('saveTokenBtn')!.style.display = '';
          $('authModal')?.classList.remove('show');
          state.userDisconnected = false;
          state.reconnectAttempt = 0;
          connect();
        } else if (res.status === 401) {
          showTokenLoginModal('配对码无效或已过期，请回到电脑端点击「刷码」或改用访问密钥登录：');
        } else if (res.status === 403) {
          showTokenLoginModal('安全来源校验未通过 (403)，请直接在扫码页面操作或改用访问密钥登录：');
        } else {
          showTokenLoginModal(`网关或隧道响应异常 (HTTP ${res.status})，请重试或改用访问密钥登录：`);
        }
      } catch {
        showTokenLoginModal('配对请求失败，请检查网络或改用访问密钥登录：');
      } finally {
        pairConfirm.disabled = false;
        pairConfirm.textContent = prevTxt;
      }
    };
  }

  const saveTokenBtn = $('saveTokenBtn') as HTMLButtonElement | null;
  if (saveTokenBtn) {
    saveTokenBtn.onclick = async () => {
      const tokenInp = $('tokenInput') as HTMLInputElement | null;
      const v = tokenInp ? tokenInp.value.trim() : '';
      if (!v) return;
      const isSameOriginCookieFlow =
        !state.isStaticShell &&
        (!state.useRemoteHostRouting || (Boolean(state.apiBase) && typeof location !== 'undefined' && state.apiBase === location.origin));
      if (isSameOriginCookieFlow) {
        saveTokenBtn.disabled = true;
        const prevTxt = saveTokenBtn.textContent;
        saveTokenBtn.textContent = '正在验证...';
        try {
          const res = await fetch('/api/auth/login', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { Authorization: `Bearer ${v}` },
          });
          if (!res.ok) {
            const desc = $('authModalDesc');
            if (desc) {
              desc.textContent =
                res.status === 401
                  ? '访问密钥无效或请求过于频繁，请核对 .env 中的 WEB_ACCESS_TOKEN：'
                  : res.status === 403
                    ? '安全来源校验未通过 (403)，请刷新页面后重试：'
                    : `网关或隧道响应异常 (HTTP ${res.status})，请稍后重试：`;
            }
            return;
          }
          if (tokenInp) tokenInp.value = '';
          state.token = '';
          try {
            localStorage.removeItem('stayy_token');
          } catch {
            // Ignore
          }
          $('authModal')?.classList.remove('show');
        } catch {
          const desc = $('authModalDesc');
          if (desc) desc.textContent = '无法连接电脑端网关进行鉴权，请稍后重试：';
          return;
        } finally {
          saveTokenBtn.disabled = false;
          saveTokenBtn.textContent = prevTxt;
        }
      } else {
        state.token = v;
        if (state.activeHostId) {
          upsertHostProfile({ hostId: state.activeHostId, token: v }, true);
          state.hostProfiles = listHostProfiles();
        } else {
          try {
            localStorage.setItem('stayy_token', state.token);
          } catch {
            // Ignore
          }
        }
        if (tokenInp) tokenInp.value = '';
        $('authModal')?.classList.remove('show');
      }
      actions.syncManifestToken();
      state.userDisconnected = false;
      state.connEpoch++;
      state.connectingBeacon = false;
      if (state.reconnectTimer) clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
      clearConnectWatchdog();
      clearPongWatchdog();
      closeActiveSocketCleanly();
      state.reconnectAttempt = 0;
      connect();
    };
  }
}
