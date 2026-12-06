import { attachImgTicketRetry, mediaUrl, openLightbox } from '../../media/tickets';
import { handleAppWakeup } from '../../net/ws-client';
import { saveHostSlotDrafts } from '../../state/host-store';
import { $, actions, state } from '../../state/store';
import { showToast } from '../../utils/escape';
import { cycleThemePreference } from '../../utils/theme';
import { initVoiceBindings } from '../voice/voice-controller';
import { appendUserBubble, isNearBottom, scrollToBottom, trackLiveHistoryRow } from './history';

let slashActiveIdx = 0;
let promptHistoryCursor = -1;
let promptHistoryDraftBackup = '';
let draftPersistTimer: ReturnType<typeof setTimeout> | null = null;

export function persistSlotDraftsNow(): void {
  if (draftPersistTimer) {
    clearTimeout(draftPersistTimer);
    draftPersistTimer = null;
  }
  if (state.pendingNewConvReqId) return;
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

function schedulePersistSlotDrafts(): void {
  if (state.pendingNewConvReqId) return;
  if (draftPersistTimer) clearTimeout(draftPersistTimer);
  draftPersistTimer = setTimeout(() => {
    draftPersistTimer = null;
    persistSlotDraftsNow();
  }, 300);
}

function setSlotDraftValue(slotKey: string, val: string): void {
  if (val && val.length > 0) {
    state.slotDrafts[slotKey] = val;
  } else {
    delete state.slotDrafts[slotKey];
  }
}

export function clearUnackedSend(clientId: string): void {
  if (!clientId) return;
  const entry = state.unackedSends.get(clientId);
  if (entry) {
    if (entry.timer) clearTimeout(entry.timer);
    state.unackedSends.delete(clientId);
  }
}

export function clearAllUnackedSends(): void {
  state.unackedSends.forEach((entry) => {
    if (entry.timer) clearTimeout(entry.timer);
  });
  state.unackedSends.clear();
}

export function trackUnackedSend(clientId: string, payload: Record<string, unknown>): void {
  if (!clientId) return;
  clearUnackedSend(clientId);
  const timer = setTimeout(() => {
    const cur = state.unackedSends.get(clientId);
    if (!cur) return;
    cur.timer = null;
    const rcptEl = document.getElementById('rcpt-' + clientId);
    if (rcptEl) {
      rcptEl.innerHTML = '';
      const retryBtn = document.createElement('button');
      retryBtn.type = 'button';
      retryBtn.className = 'rcpt-retry-btn';
      retryBtn.textContent = '未确认送达 · 点按重发';
      retryBtn.onclick = () => {
        const retryPayload = Object.assign({}, cur.payload);
        rcptEl.textContent = '重新发送中...';
        rcptEl.style.color = '';
        if (state.ws && state.ws.readyState === 1 && !state.wakeWatchdogActive) {
          try {
            state.ws.send(JSON.stringify(retryPayload));
            trackUnackedSend(clientId, retryPayload);
            return;
          } catch {
            // Fall through to queue
          }
        }
        clearUnackedSend(clientId);
        if (!state.outboundQueue.some((q) => q.client_id === clientId)) {
          state.outboundQueue.push(Object.assign({ _queuedAt: Date.now() }, retryPayload));
        }
        rcptEl.textContent = '⏳ 重连中，恢复后自动投递';
        handleAppWakeup();
      };
      rcptEl.appendChild(retryBtn);
    }
  }, 15000);
  state.unackedSends.set(clientId, { payload: Object.assign({}, payload), ts: Date.now(), timer });
}

function recordSentPrompt(text: string): void {
  const clean = String(text || '').trim();
  if (!clean) return;
  state.recentSentPrompts = [clean, ...state.recentSentPrompts.filter((x) => x !== clean)].slice(0, 20);
  promptHistoryCursor = -1;
  promptHistoryDraftBackup = '';
}

export function resetPromptHistoryState(): void {
  state.recentSentPrompts = [];
  promptHistoryCursor = -1;
  promptHistoryDraftBackup = '';
}

function getVisibleSlashItems(): HTMLElement[] {
  return Array.from(document.querySelectorAll('#slashMenu .slash-item')).filter(
    (el) => (el as HTMLElement).style.display !== 'none'
  ) as HTMLElement[];
}

function syncSlashMenuFilter(rawVal: string): void {
  const slashMenu = $('slashMenu');
  if (!slashMenu) return;
  const vTrim = rawVal.trim();
  if (!vTrim.startsWith('/') || vTrim.includes(' ') || vTrim.length > 14) {
    slashMenu.classList.remove('show');
    return;
  }
  const q = vTrim.toLowerCase();
  const allItems = Array.from(slashMenu.querySelectorAll('.slash-item')) as HTMLElement[];
  let matchCount = 0;
  allItems.forEach((item) => {
    const cmd = (item.dataset.scmd || item.dataset.sfill || '').trim().toLowerCase();
    const desc = (item.querySelector('.slash-desc')?.textContent || '').toLowerCase();
    const matches = cmd.startsWith(q) || desc.includes(q.slice(1));
    item.style.display = matches ? 'flex' : 'none';
    item.classList.remove('active');
    if (matches) matchCount++;
  });
  if (matchCount === 0) {
    slashMenu.classList.remove('show');
    return;
  }
  const vis = getVisibleSlashItems();
  slashActiveIdx = 0;
  if (vis[0]) vis[0].classList.add('active');
  slashMenu.classList.add('show');
}

function moveSlashSelection(delta: number): void {
  const vis = getVisibleSlashItems();
  if (!vis.length) return;
  slashActiveIdx = (slashActiveIdx + delta + vis.length) % vis.length;
  vis.forEach((el, i) => el.classList.toggle('active', i === slashActiveIdx));
  vis[slashActiveIdx]?.scrollIntoView({ block: 'nearest' });
}

function runClientSlashShortcut(cmdText: string): boolean {
  const clean = cmdText.trim().toLowerCase();
  if (clean === '/desk') {
    actions.openDesktopModal();
    return true;
  }
  if (clean === '/git') {
    actions.openWsModal('git');
    return true;
  }
  if (clean === '/files') {
    actions.openWsModal('files');
    requestAnimationFrame(() => ($('wsSearchInput') as HTMLInputElement | null)?.focus());
    return true;
  }
  if (clean === '/export') {
    actions.exportCurrentChatMarkdown(false);
    return true;
  }
  if (clean === '/tasks') {
    actions.openWsModal('tasks');
    return true;
  }
  if (clean === '/term') {
    actions.openWsModal('term');
    return true;
  }
  if (clean === '/teams') {
    actions.openSuperTeamsModal();
    return true;
  }
  if (clean === '/cleaner') {
    actions.openAiCleanerModal();
    return true;
  }
  if (clean === '/theme') {
    const res = cycleThemePreference();
    showToast(`已切换至「${res.label}」主题`);
    return true;
  }
  return false;
}

export function hasComposerPayload(): boolean {
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  return Boolean(msgInput && msgInput.value.trim()) || state.pendingAttachments.length > 0;
}

function getActiveDraftSlotKey(): string {
  if (state.pendingNewConvReqId && state.pendingSwitchDraftSlot) {
    return state.pendingSwitchDraftSlot;
  }
  return state.activeSlot || 'default-chat';
}

export function refreshSendBtnVisual(): void {
  const sendBtn = $('sendBtn');
  if (!sendBtn) return;
  const hasPayload = hasComposerPayload();
  const stopEl = $('stopBtn');
  const showStopOnSendBtn = state.isStreaming && !hasPayload;
  if (stopEl) {
    stopEl.style.display = state.isStreaming && hasPayload ? 'inline-flex' : 'none';
  }
  const sendUp = $('sendIconUp');
  const sendStop = $('sendIconStop');
  if (sendUp) sendUp.style.display = showStopOnSendBtn ? 'none' : 'block';
  if (sendStop) sendStop.style.display = showStopOnSendBtn ? 'block' : 'none';
  if (showStopOnSendBtn) {
    sendBtn.classList.add('stop');
    sendBtn.classList.remove('empty');
    sendBtn.title = '停止生成';
    sendBtn.setAttribute('aria-label', '停止生成');
  } else if (state.pendingNewConvReqId) {
    sendBtn.classList.remove('stop');
    sendBtn.classList.toggle('empty', !hasPayload);
    sendBtn.title = '目标会话确认中，发送将等待就绪后自动投递';
    sendBtn.setAttribute('aria-label', '发送');
  } else if (state.isStreaming && hasPayload) {
    sendBtn.classList.remove('stop', 'empty');
    sendBtn.title = '发送引导指令（无需中断直接继续）';
    sendBtn.setAttribute('aria-label', '发送引导指令');
  } else {
    sendBtn.classList.remove('stop');
    sendBtn.classList.toggle('empty', !hasPayload);
    sendBtn.title = '发送';
    sendBtn.setAttribute('aria-label', '发送');
  }
  actions.syncAppChromeState();
}

export function saveCurrentSlotState(): void {
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  const chatScroll = $('chatScroll');
  const key = getActiveDraftSlotKey();
  setSlotDraftValue(key, (msgInput && msgInput.value) || '');
  state.slotAttachments[key] = [...state.pendingAttachments];
  persistSlotDraftsNow();
  if (chatScroll && !state.pendingNewConvReqId) {
    state.slotScrollMap.set(key, {
      top: chatScroll.scrollTop,
      nearBottom: isNearBottom(160),
    });
  }
}

export function restoreSlotDraft(slotKey?: string, force = false): void {
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  const key = slotKey || getActiveDraftSlotKey();
  state.pendingAttachments = Array.isArray(state.slotAttachments[key]) ? [...state.slotAttachments[key]] : [];
  renderPendingAttachments();
  if (!msgInput) return;
  const saved = Object.prototype.hasOwnProperty.call(state.slotDrafts, key) ? state.slotDrafts[key] : '';
  if (force || document.activeElement !== msgInput || !msgInput.value) {
    msgInput.value = saved;
    msgInput.style.height = 'auto';
    if (saved) msgInput.style.height = Math.min(msgInput.scrollHeight, 136) + 'px';
  }
  refreshSendBtnVisual();
}

export function setStreamingState(active: boolean): void {
  state.isStreaming = active;
  if (state.ideActionPollTimer) {
    clearInterval(state.ideActionPollTimer);
    state.ideActionPollTimer = null;
  }
  if (!active) {
    state.activeStreamMsgId = '';
    actions.renderIdeActionButtons([]);
  } else if (state.activeConvStore === 'ide' || !state.activeConvStore) {
    state.ideActionPollTimer = setInterval(() => {
      if (state.ws && state.ws.readyState === 1 && state.isStreaming) {
        state.ws.send(JSON.stringify({ type: 'ide_actions_inspect', conversation_id: state.activeConvId || '' }));
      }
    }, 4200);
  }
  refreshSendBtnVisual();
}

export function clearActiveUpload(uid: string): void {
  const up = state.activeUploads.get(uid);
  if (!up) return;
  if (up.previewUrl) {
    try {
      URL.revokeObjectURL(up.previewUrl);
    } catch {
      // Ignore
    }
  }
  state.activeUploads.delete(uid);
}

export function updateUploadProgressDom(uid: string, pct: number): void {
  const strip = $('attStrip');
  if (!strip) return;
  const badge = strip.querySelector(`[data-upload-id="${uid}"]`);
  if (!badge) {
    renderPendingAttachments();
    return;
  }
  const pctEl = badge.querySelector('.att-pct');
  const fillEl = badge.querySelector('.att-prog-fill') as HTMLElement | null;
  if (pctEl) pctEl.textContent = `${pct}%`;
  if (fillEl) fillEl.style.width = `${pct}%`;
}

export function renderPendingAttachments(): void {
  const strip = $('attStrip');
  if (!strip) return;
  const curSlot = getActiveDraftSlotKey();
  const slotActiveUploads = Array.from(state.activeUploads.entries()).filter(
    ([, up]) => !up.slot || up.slot === curSlot
  );
  const slotFailed = Array.from(state.failedUploads.entries()).filter(([, item]) => item.slot === curSlot);
  if (!state.pendingAttachments.length && slotActiveUploads.length === 0 && slotFailed.length === 0) {
    strip.style.display = 'none';
    strip.innerHTML = '';
    return;
  }
  strip.style.display = 'flex';
  strip.innerHTML = '';
  slotActiveUploads.forEach(([uid, up]) => {
    const b = document.createElement('span');
    b.className = 'att-badge uploading';
    b.dataset.uploadId = uid;
    if (up.previewUrl) {
      const img = document.createElement('img');
      img.className = 'att-thumb';
      img.src = up.previewUrl;
      img.alt = up.name || '上传中';
      b.appendChild(img);
    } else {
      const ico = document.createElement('span');
      ico.textContent = '↑';
      b.appendChild(ico);
    }
    const nm = document.createElement('span');
    nm.style.cssText = 'max-width:110px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap';
    nm.textContent = up.name || '文件';
    b.appendChild(nm);
    const pctEl = document.createElement('span');
    pctEl.className = 'att-pct';
    pctEl.style.cssText = 'font-size:11px;color:var(--accent-blue)';
    pctEl.textContent = `${up.pct || 1}%`;
    b.appendChild(pctEl);
    const bar = document.createElement('span');
    bar.className = 'att-prog-bar';
    const fill = document.createElement('span');
    fill.className = 'att-prog-fill';
    fill.style.width = `${up.pct || 1}%`;
    bar.appendChild(fill);
    b.appendChild(bar);
    strip.appendChild(b);
  });
  slotFailed.forEach(([fid, failed]) => {
    const b = document.createElement('span');
    b.className = 'att-badge is-failed';
    b.title = failed.error;
    const nm = document.createElement('span');
    nm.style.cssText = 'max-width:110px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap';
    nm.textContent = failed.name;
    b.appendChild(nm);
    const retryBtn = document.createElement('button');
    retryBtn.type = 'button';
    retryBtn.className = 'att-retry-btn';
    retryBtn.textContent = '重试';
    retryBtn.onclick = () => {
      state.failedUploads.delete(fid);
      void uploadFile(failed.file);
    };
    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.textContent = '✕';
    delBtn.onclick = () => {
      state.failedUploads.delete(fid);
      renderPendingAttachments();
      refreshSendBtnVisual();
    };
    b.appendChild(retryBtn);
    b.appendChild(delBtn);
    strip.appendChild(b);
  });
  state.pendingAttachments.forEach((a, idx) => {
    const b = document.createElement('span');
    b.className = 'att-badge';
    if (a.is_image && a.media_id) {
      const thumb = document.createElement('img');
      thumb.className = 'att-thumb';
      const thumbSrc = mediaUrl(a.media_id, a.media_ticket || '');
      thumb.src = thumbSrc;
      thumb.alt = a.name || '图片';
      attachImgTicketRetry(thumb, a.media_id);
      thumb.onclick = (ev) => {
        ev.stopPropagation();
        openLightbox(thumb.src || thumbSrc, a.media_id || '');
      };
      b.appendChild(thumb);
    } else {
      const ico = document.createElement('span');
      ico.textContent = a.is_image ? '🖼' : '📄';
      b.appendChild(ico);
    }
    const nm = document.createElement('span');
    nm.textContent = a.name || '附件';
    b.appendChild(nm);
    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.textContent = '✕';
    delBtn.onclick = () => {
      state.pendingAttachments.splice(idx, 1);
      const curKey = getActiveDraftSlotKey();
      state.slotAttachments[curKey] = [...state.pendingAttachments];
      renderPendingAttachments();
      refreshSendBtnVisual();
    };
    b.appendChild(delBtn);
    strip.appendChild(b);
  });
}

export async function uploadFile(file: File): Promise<void> {
  const sock = state.ws;
  if (!sock || sock.readyState !== 1) {
    showToast('尚未连接服务器');
    return;
  }
  if (!file || file.size <= 0) {
    showToast('无法上传空文件');
    return;
  }
  if (file.size > 100 * 1024 * 1024) {
    showToast('文件超过 100MB 上限');
    return;
  }
  const uid = Math.random().toString(36).slice(2, 10);
  const startEpoch = state.connEpoch;
  const startHostId = state.activeHostId;
  const targetSlot = getActiveDraftSlotKey();
  const isHostOrSessionReset = () => state.connEpoch !== startEpoch || state.activeHostId !== startHostId;
  const isImgFile = /^image\//i.test(file.type || '') || /\.(png|jpe?g|gif|webp|bmp|svg)$/i.test(file.name || '');
  let previewUrl = '';
  if (isImgFile) {
    try {
      previewUrl = URL.createObjectURL(file);
    } catch {
      previewUrl = '';
    }
  }
  const failUpload = (msg: string) => {
    clearActiveUpload(uid);
    if (isHostOrSessionReset()) {
      renderPendingAttachments();
      refreshSendBtnVisual();
      return;
    }
    state.failedUploads.set(uid, {
      name: file.name || '未命名文件',
      file,
      slot: targetSlot,
      error: msg,
    });
    renderPendingAttachments();
    refreshSendBtnVisual();
    showToast(msg, 3000);
  };
  const sendOnBoundSocket = (frame: Record<string, unknown>): boolean => {
    if (isHostOrSessionReset() || state.ws !== sock || sock.readyState !== 1 || !state.activeUploads.has(uid)) {
      return false;
    }
    try {
      sock.send(JSON.stringify(frame));
      return true;
    } catch {
      return false;
    }
  };
  state.activeUploads.set(uid, {
    name: file.name || '未命名文件',
    size: file.size,
    pct: 1,
    previewUrl,
    hostId: state.activeHostId,
    slot: targetSlot,
  });
  renderPendingAttachments();
  refreshSendBtnVisual();
  try {
    if (!sendOnBoundSocket({ type: 'upload_init', upload_id: uid, name: file.name, size: file.size })) {
      failUpload('网络波动，点击附件「重试」即可重传');
      return;
    }

    const chunkSize = 384 * 1024;
    for (let offset = 0; offset < file.size; offset += chunkSize) {
      if (isHostOrSessionReset()) {
        clearActiveUpload(uid);
        return;
      }
      if (state.ws !== sock || sock.readyState !== 1 || !state.activeUploads.has(uid)) {
        failUpload('连接中断，上传已暂停（点击「重试」续传）');
        return;
      }
      let lastBuffered = sock.bufferedAmount;
      let stallSince = Date.now();
      while (
        !isHostOrSessionReset() &&
        state.ws === sock &&
        sock.readyState === 1 &&
        state.activeUploads.has(uid) &&
        sock.bufferedAmount > 1536 * 1024
      ) {
        await new Promise((r) => setTimeout(r, 50));
        if (sock.bufferedAmount < lastBuffered) {
          lastBuffered = sock.bufferedAmount;
          stallSince = Date.now();
        } else if (Date.now() - stallSince > 60000) {
          failUpload('上传通道拥塞超时，请点击「重试」');
          return;
        }
      }
      if (isHostOrSessionReset()) {
        clearActiveUpload(uid);
        return;
      }
      if (state.ws !== sock || sock.readyState !== 1 || !state.activeUploads.has(uid)) {
        failUpload('连接中断，上传已暂停（点击「重试」续传）');
        return;
      }
      const slice = file.slice(offset, offset + chunkSize);
      const buf = await slice.arrayBuffer();
      if (isHostOrSessionReset()) {
        clearActiveUpload(uid);
        return;
      }
      const bytes = new Uint8Array(buf);
      const parts: string[] = [];
      for (let i = 0; i < bytes.length; i += 0x8000) {
        parts.push(String.fromCharCode.apply(null, Array.from(bytes.subarray(i, i + 0x8000))));
      }
      if (!sendOnBoundSocket({ type: 'upload_chunk', upload_id: uid, data: btoa(parts.join('')) })) {
        failUpload('上传中断，点击「重试」可重新上传');
        return;
      }
      const upObj = state.activeUploads.get(uid);
      if (upObj) {
        const estPct = Math.min(95, Math.max(upObj.pct || 1, Math.round(((offset + bytes.length) / file.size) * 95)));
        upObj.pct = estPct;
        updateUploadProgressDom(uid, estPct);
      }
    }
    if (!sendOnBoundSocket({ type: 'upload_complete', upload_id: uid })) {
      failUpload('上传完成确认失败，请点击「重试」');
    }
  } catch {
    failUpload('读取或发送文件失败，请点击「重试」');
  }
}

export function clearOptimisticPlaceholder(): void {
  state.optimisticWaitClientId = '';
  if (state.optimisticWaitRowId) {
    const el = document.getElementById(state.optimisticWaitRowId);
    if (el) el.remove();
    state.optimisticWaitRowId = null;
  }
}

export function showOptimisticPlaceholder(): void {
  const chatScroll = $('chatScroll');
  if (!chatScroll) return;
  clearOptimisticPlaceholder();
  state.optimisticWaitRowId = 'opt-wait-' + Date.now();
  const row = document.createElement('div');
  row.className = 'msg-row assistant';
  row.id = state.optimisticWaitRowId;
  row.innerHTML = '<div class="asst-body"><span class="gpt-dot"></span></div>';
  chatScroll.appendChild(row);
  scrollToBottom(true);
}

export function cancelCurrentStream(): void {
  if (!state.isStreaming) return;
  if (state.ws && state.ws.readyState === 1) {
    state.ws.send(JSON.stringify({ type: 'cancel', slot: state.activeSlot, msg_id: state.activeStreamMsgId }));
  }
}

export function sendChat(
  overrideText: string | null = null,
  opts?: { includeAttachments?: boolean; recordHistory?: boolean }
): void {
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  actions.setPlusOpen(false);
  $('slashMenu')?.classList.remove('show');
  if (state.isStreaming && overrideText === null && !hasComposerPayload()) {
    cancelCurrentStream();
    return;
  }
  const curSlot = getActiveDraftSlotKey();
  const curSlotActiveUploads = Array.from(state.activeUploads.values()).filter(
    (up) => !up.slot || up.slot === curSlot
  );
  if (overrideText === null && curSlotActiveUploads.length > 0) {
    showToast(`还有 ${curSlotActiveUploads.length} 个附件正在上传，请等待完成再发送`, 2400);
    return;
  }
  const text = overrideText !== null ? overrideText : msgInput ? msgInput.value.trim() : '';
  const isSystemSlashOverride = overrideText !== null && text.startsWith('/');
  const allowAttachments = opts?.includeAttachments ?? !isSystemSlashOverride;
  if (!text && (!allowAttachments || !state.pendingAttachments.length)) return;
  if (text && (!allowAttachments || !state.pendingAttachments.length) && runClientSlashShortcut(text)) {
    if (overrideText === null && msgInput) {
      msgInput.value = '';
      msgInput.style.height = 'auto';
      setSlotDraftValue(curSlot, '');
      persistSlotDraftsNow();
      refreshSendBtnVisual();
    }
    return;
  }
  const allowRecordHistory = opts?.recordHistory ?? !isSystemSlashOverride;
  if (state.pendingNewConvReqId) {
    if (!state.pendingSwitchDispatch || state.pendingSwitchDispatch.reqId !== state.pendingNewConvReqId) {
      state.pendingSwitchDispatch = {
        reqId: state.pendingNewConvReqId,
        overrideText,
        opts,
      };
      showToast('目标会话正在确认，已保留草稿，就绪后自动发送', 2200);
    } else {
      showToast('目标会话正在切换中，请稍候...', 1600);
    }
    return;
  }
  if (text && allowRecordHistory) recordSentPrompt(text);
  if ('Notification' in window && Notification.permission === 'default') {
    Notification.requestPermission().catch(() => {});
  }
  if (state.currentMainView !== 'home') {
    actions.setMainView('home');
  }
  const steeringMidTurn = Boolean(state.isStreaming);
  const clientId = 'u-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
  const atts = allowAttachments ? state.pendingAttachments.splice(0, state.pendingAttachments.length) : [];
  if (allowAttachments) {
    const skAtt = state.activeSlot || 'default-chat';
    state.slotAttachments[skAtt] = [];
  }
  const payload: Record<string, unknown> = {
    type: 'chat',
    slot: state.activeSlot,
    client_id: clientId,
    text,
    attachments: atts,
    steer: steeringMidTurn,
  };

  const isConnected = Boolean(state.ws && state.ws.readyState === 1 && !state.wakeWatchdogActive);
  state.pendingLocalUserIds.add(clientId);
  const localUserItem = { id: clientId, role: 'user', text, attachments: atts };
  appendUserBubble(
    localUserItem,
    true,
    isConnected
      ? steeringMidTurn
        ? '⚡ 正在发送引导指令...'
        : '发送中...'
      : state.wakeWatchdogActive
        ? '⏳ 正在确认连接，就绪后自动投递'
        : '⏳ 重连中，恢复后自动投递'
  );
  trackLiveHistoryRow(localUserItem);

  if (isConnected && state.ws) {
    if (!steeringMidTurn) {
      showOptimisticPlaceholder();
      state.optimisticWaitClientId = clientId;
      setStreamingState(true);
    }
    try {
      state.ws.send(JSON.stringify(payload));
      trackUnackedSend(clientId, payload);
    } catch {
      clearOptimisticPlaceholder();
      if (!steeringMidTurn) setStreamingState(false);
      state.outboundQueue.push(Object.assign({ _queuedAt: Date.now() }, payload));
      handleAppWakeup();
    }
  } else {
    if (state.outboundQueue.length >= 5) {
      const dropped = state.outboundQueue.shift();
      if (dropped && dropped.client_id) {
        const dropCid = String(dropped.client_id);
        state.pendingLocalUserIds.delete(dropCid);
        const dropRcpt = document.getElementById('rcpt-' + dropCid);
        if (dropRcpt) {
          dropRcpt.textContent = '离线队列已满，该消息未投递';
          dropRcpt.style.color = 'var(--danger-text)';
        }
      }
      showToast('离线待发消息超过 5 条上限，最早一条未投递', 3200);
    }
    state.outboundQueue.push(Object.assign({ _queuedAt: Date.now() }, payload));
    if (!state.wakeWatchdogActive) handleAppWakeup();
  }

  renderPendingAttachments();
  if (overrideText === null && msgInput) {
    msgInput.value = '';
    msgInput.style.height = 'auto';
    const sk = state.activeSlot || 'default-chat';
    setSlotDraftValue(sk, '');
    persistSlotDraftsNow();
    if (!state.activeHostId) {
      try {
        localStorage.removeItem('stayy_draft');
      } catch {
        // Ignore
      }
    }
    refreshSendBtnVisual();
  }
}

export function clearInChatSearchHighlights(): void {
  const chatScroll = $('chatScroll');
  if (!chatScroll) return;
  chatScroll.querySelectorAll('.msg-row.search-hit').forEach((el) => el.classList.remove('search-hit'));
}

export function jumpToInChatMatch(delta: number): void {
  if (!state.inChatMatches.length) return;
  clearInChatSearchHighlights();
  state.inChatIdx = (state.inChatIdx + delta + state.inChatMatches.length) % state.inChatMatches.length;
  const target = state.inChatMatches[state.inChatIdx];
  target.classList.add('search-hit');
  target.scrollIntoView({ behavior: 'smooth', block: 'center' });
  const cnt = $('inChatSearchCount');
  if (cnt) cnt.textContent = `${state.inChatIdx + 1}/${state.inChatMatches.length}`;
}

export function runInChatSearch(queryStr: string): void {
  clearInChatSearchHighlights();
  const chatScroll = $('chatScroll');
  const cnt = $('inChatSearchCount');
  const q = (queryStr || '').trim().toLowerCase();
  if (!q || !chatScroll) {
    state.inChatMatches = [];
    state.inChatIdx = -1;
    if (cnt) cnt.textContent = '0/0';
    return;
  }
  state.inChatMatches = (Array.from(chatScroll.querySelectorAll('.msg-row')) as HTMLElement[]).filter((r) =>
    (r.innerText || r.textContent || '').toLowerCase().includes(q)
  );
  if (!state.inChatMatches.length) {
    state.inChatIdx = -1;
    if (cnt) cnt.textContent = '0/0';
    return;
  }
  state.inChatIdx = state.inChatMatches.length - 1;
  jumpToInChatMatch(0);
}

export function initComposerBindings(): void {
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  const sendBtn = $('sendBtn');
  const plusPopover = $('plusPopover');

  const stopBtn = $('stopBtn');
  if (stopBtn) stopBtn.onclick = () => cancelCurrentStream();
  if (sendBtn) sendBtn.onclick = () => sendChat();

  if (msgInput) {
    msgInput.addEventListener('keydown', (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      const slashOpen = Boolean($('slashMenu')?.classList.contains('show'));
      if (slashOpen) {
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          moveSlashSelection(1);
          return;
        }
        if (e.key === 'ArrowUp') {
          e.preventDefault();
          moveSlashSelection(-1);
          return;
        }
        if (e.key === 'Enter' || e.key === 'Tab') {
          const vis = getVisibleSlashItems();
          const chosen = vis[slashActiveIdx] || vis[0];
          if (chosen) {
            e.preventDefault();
            chosen.click();
            return;
          }
        }
      }
      if (e.key === 'ArrowUp' && !e.shiftKey && !slashOpen && state.recentSentPrompts.length > 0) {
        const atEmptyOrHistory = msgInput.value === '' || promptHistoryCursor >= 0;
        if (atEmptyOrHistory && (msgInput.selectionStart ?? 0) === 0) {
          e.preventDefault();
          if (promptHistoryCursor === -1) promptHistoryDraftBackup = msgInput.value;
          promptHistoryCursor = Math.min(state.recentSentPrompts.length - 1, promptHistoryCursor + 1);
          msgInput.value = state.recentSentPrompts[promptHistoryCursor] || '';
          msgInput.dispatchEvent(new Event('input'));
          return;
        }
      }
      if (e.key === 'ArrowDown' && promptHistoryCursor >= 0 && !slashOpen) {
        e.preventDefault();
        promptHistoryCursor--;
        msgInput.value = promptHistoryCursor < 0 ? promptHistoryDraftBackup : state.recentSentPrompts[promptHistoryCursor] || '';
        msgInput.dispatchEvent(new Event('input'));
        return;
      }
      if (e.key === 'Enter' && !e.shiftKey && window.innerWidth > 700) {
        e.preventDefault();
        if (hasComposerPayload()) sendChat();
      }
    });
    msgInput.addEventListener('paste', async (e) => {
      const cd = e.clipboardData;
      if (!cd || !cd.items) return;
      const files: File[] = [];
      for (const item of Array.from(cd.items)) {
        if (item && item.kind === 'file') {
          const f = item.getAsFile();
          if (f && f.size > 0) files.push(f);
        }
      }
      if (!files.length) return;
      const hasPlainText = Boolean(cd.getData('text/plain'));
      if (!hasPlainText) e.preventDefault();
      for (const f of files) await uploadFile(f);
    });
    msgInput.addEventListener('input', () => {
      msgInput.style.height = 'auto';
      msgInput.style.height = Math.min(msgInput.scrollHeight, 136) + 'px';
      const sk = getActiveDraftSlotKey();
      setSlotDraftValue(sk, msgInput.value);
      schedulePersistSlotDrafts();
      syncSlashMenuFilter(msgInput.value);
      refreshSendBtnVisual();
    });
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') persistSlotDraftsNow();
    });
    window.addEventListener('pagehide', persistSlotDraftsNow);
    msgInput.addEventListener('focus', () => {
      state.isInputFocused = true;
      actions.setPlusOpen(false);
      actions.syncAppChromeState();
    });
    msgInput.addEventListener('blur', () => {
      state.isInputFocused = false;
      actions.syncAppChromeState();
    });
  }

  const composerCardEl = $('composerCard');
  if (composerCardEl) {
    composerCardEl.addEventListener('dragover', (e) => {
      if (e.dataTransfer && Array.from(e.dataTransfer.types || []).includes('Files')) {
        e.preventDefault();
        composerCardEl.classList.add('drag-over');
      }
    });
    composerCardEl.addEventListener('dragleave', (e) => {
      if (!composerCardEl.contains(e.relatedTarget as Node | null)) {
        composerCardEl.classList.remove('drag-over');
      }
    });
    composerCardEl.addEventListener('drop', async (e) => {
      composerCardEl.classList.remove('drag-over');
      const files = Array.from((e.dataTransfer && e.dataTransfer.files) || []);
      if (!files.length) return;
      e.preventDefault();
      for (const f of files) await uploadFile(f);
    });
  }

  initVoiceBindings(msgInput);

  document.querySelectorAll('.slash-item').forEach((it) => {
    const el = it as HTMLElement;
    el.onclick = () => {
      $('slashMenu')?.classList.remove('show');
      if (el.dataset.scmd) {
        if (msgInput) {
          msgInput.value = '';
          msgInput.style.height = 'auto';
        }
        setSlotDraftValue(getActiveDraftSlotKey(), '');
        persistSlotDraftsNow();
        refreshSendBtnVisual();
        sendChat(el.dataset.scmd);
      } else if (el.dataset.sfill && msgInput) {
        msgInput.value = el.dataset.sfill;
        msgInput.dispatchEvent(new Event('input'));
        msgInput.focus();
      }
    };
  });

  document.querySelectorAll('[data-qprompt]').forEach((ch) => {
    const el = ch as HTMLElement;
    el.onclick = () => {
      actions.setPlusOpen(false);
      sendChat(el.dataset.qprompt || '');
    };
  });

  $('composerTargetBtn')?.addEventListener('click', () => {
    actions.closeConflictingMainSheets('wsPickerModal');
    if (state.ws && state.ws.readyState === 1) state.ws.send(JSON.stringify({ type: 'list_conversations' }));
    $('wsPickerModal')?.classList.add('show');
  });
  $('qCheckIdeBtn')?.addEventListener('click', () => {
    if (!state.ws || state.ws.readyState !== 1) {
      showToast('正在连接服务器...');
      return;
    }
    showToast('正在扫描电脑窗口待确认按钮...');
    state.ws.send(JSON.stringify({ type: 'ide_actions_inspect', conversation_id: state.activeConvId || '' }));
  });
  $('qClipSysBtn')?.addEventListener('click', () => actions.openWsModal('git'));

  $('chatSearchToggleBtn')?.addEventListener('click', () => {
    const bar = $('inChatSearchBar');
    if (!bar) return;
    const open = !bar.classList.contains('show');
    bar.classList.toggle('show', open);
    if (open) ($('inChatSearchInput') as HTMLInputElement | null)?.focus();
    else clearInChatSearchHighlights();
  });
  $('inChatSearchInput')?.addEventListener('input', (e) => runInChatSearch((e.target as HTMLInputElement).value));
  $('inChatSearchInput')?.addEventListener('keydown', (e) => {
    const ke = e as KeyboardEvent;
    if (ke.isComposing || ke.keyCode === 229) return;
    if (ke.key === 'Enter') {
      ke.preventDefault();
      jumpToInChatMatch(ke.shiftKey ? -1 : 1);
    } else if (ke.key === 'Escape') {
      ke.preventDefault();
      ke.stopPropagation();
      $('inChatCloseBtn')?.click();
    }
  });
  $('inChatPrevBtn')?.addEventListener('click', () => jumpToInChatMatch(-1));
  $('inChatNextBtn')?.addEventListener('click', () => jumpToInChatMatch(1));
  $('inChatCloseBtn')?.addEventListener('click', () => {
    $('inChatSearchBar')?.classList.remove('show');
    const inp = $('inChatSearchInput') as HTMLInputElement | null;
    if (inp) inp.value = '';
    clearInChatSearchHighlights();
  });

  $('plusBtn')?.addEventListener('click', (e) => {
    e.stopPropagation();
    actions.setPlusOpen(!Boolean(plusPopover && plusPopover.classList.contains('show')));
  });
  document.addEventListener('click', (e) => {
    const target = e.target as HTMLElement | null;
    if (!target) return;
    if (plusPopover && !plusPopover.contains(target) && !target.closest('#plusBtn')) {
      actions.setPlusOpen(false);
    }
    if (!target.closest('#slashMenu') && target !== msgInput) {
      $('slashMenu')?.classList.remove('show');
    }
  });

  $('popUploadBtn')?.addEventListener('click', () => {
    actions.setPlusOpen(false);
    $('filePicker')?.click();
  });
  $('popShotBtn')?.addEventListener('click', () => {
    actions.setPlusOpen(false);
    sendChat('/screen');
  });
  $('popLiveDeskBtn')?.addEventListener('click', () => {
    actions.setPlusOpen(false);
    actions.openDesktopModal();
  });
  $('popDiffBtn')?.addEventListener('click', () => {
    actions.setPlusOpen(false);
    actions.openWsModal('git');
  });
  $('popClipSysBtn')?.addEventListener('click', () => {
    actions.setPlusOpen(false);
    actions.openWsModal('sys');
  });
  $('popWsSwitchBtn')?.addEventListener('click', () => {
    actions.setPlusOpen(false);
    if (state.ws && state.ws.readyState === 1) state.ws.send(JSON.stringify({ type: 'list_conversations' }));
    $('wsPickerModal')?.classList.add('show');
  });

  const filePicker = $('filePicker') as HTMLInputElement | null;
  if (filePicker) {
    filePicker.onchange = async (e) => {
      const inp = e.target as HTMLInputElement;
      const files = Array.from(inp.files || []);
      inp.value = '';
      for (const f of files) await uploadFile(f);
    };
  }

  $('syncPcBtn')?.addEventListener('click', () => {
    if (state.ws && state.ws.readyState === 1 && state.activeConvId) {
      showToast('已同步最新对话');
      state.ws.send(
        JSON.stringify({
          type: 'refresh_conversation',
          conversation_id: state.activeConvId,
          store: state.activeConvStore || 'auto',
        })
      );
    }
  });
}
