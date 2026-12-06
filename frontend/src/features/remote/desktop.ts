import { openLightbox, rememberMediaTicket } from '../../media/tickets';
import { flushAllStaleDeskBlobUrls } from '../../net/ws-client';
import { $, actions, state } from '../../state/store';
import { escapeHtml, hapticTick, showToast } from '../../utils/escape';

interface DeskFitMetrics {
  rect: DOMRect;
  W: number;
  H: number;
  natW: number;
  natH: number;
  fitScale: number;
  imgW: number;
  imgH: number;
  padX: number;
  padY: number;
}

export function deskTopoPayload(): Record<string, string> {
  return {
    monitor_id: state.deskActiveMonitorId || 'all',
    expected_device: state.deskActiveMonitorDevice || '',
    expected_rect_sig: state.deskActiveMonitorRectSig || '',
    expected_topology_sig: state.deskTopologySig || '',
  };
}

export function renderDeskWindowsBar(): void {
  const bar = $('deskWindowsBar');
  if (!bar) return;
  if (!state.deskWindowsOpen) {
    bar.style.display = 'none';
    bar.innerHTML = '';
    return;
  }
  bar.style.display = 'flex';
  const wins = Array.isArray(state.deskWindows) ? state.deskWindows : [];
  if (!wins.length) {
    bar.innerHTML = '<span style="font-size:11.5px;color:var(--text-muted);padding:3px 6px">未检测到可切换的可见桌面窗口</span>';
    return;
  }
  bar.innerHTML = wins
    .map((w) => {
      const label = w.process ? `${w.process} · ${w.title}` : w.title;
      const shortLbl = label.length > 26 ? label.slice(0, 25) + '…' : label;
      const actCls = w.active ? ' active' : '';
      return `<button type="button" class="desk-mon-chip${actCls}" data-hwnd="${Number(w.hwnd)}" title="${escapeHtml(label)}">${escapeHtml(shortLbl)}</button>`;
    })
    .join('');
  bar.querySelectorAll('.desk-mon-chip[data-hwnd]').forEach((btn) => {
    const b = btn as HTMLElement;
    b.onclick = () => {
      const hwnd = Number(b.dataset.hwnd || 0);
      if (hwnd > 0 && state.ws && state.ws.readyState === 1) {
        hapticTick(8);
        state.ws.send(JSON.stringify({ type: 'desktop_focus_window', hwnd }));
      }
    };
  });
}

export function handleDesktopSnapshotAttached(data: Record<string, unknown>): void {
  state.deskSnapAttaching = false;
  const attachBtn = $('deskAttachAiBtn') as HTMLButtonElement | null;
  if (attachBtn) {
    attachBtn.disabled = false;
    attachBtn.textContent = '截屏发给 AI';
  }
  if (!data.ok || !data.media_id) {
    showToast(String(data.error || '截屏挂载失败，请稍后重试'), 2800);
    return;
  }
  const mediaId = String(data.media_id);
  const mediaTicket = String(data.media_ticket || '');
  if (mediaTicket) rememberMediaTicket(mediaId, mediaTicket);
  const attItem = {
    media_id: mediaId,
    media_ticket: mediaTicket,
    name: String(data.name || 'desktop.jpg'),
    path: String(data.path || ''),
    is_image: true,
  };
  state.pendingAttachments.push(attItem);
  const sk = state.activeSlot || 'default-chat';
  state.slotAttachments[sk] = state.pendingAttachments.slice();
  actions.renderPendingAttachments();
  actions.refreshSendBtnVisual();
  closeDesktopModal();
  actions.setMainView('home');
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  if (msgInput) {
    if (!msgInput.value.trim()) {
      msgInput.value = '请帮我分析这张电脑截屏中的问题或状态：';
      msgInput.dispatchEvent(new Event('input'));
    }
    msgInput.focus();
  }
  showToast('已将电脑截屏带入当前对话，可直接提问');
}

export function renderDeskMonitorBar(): void {
  const bar = $('deskMonitorBar');
  if (!bar) return;
  if (!Array.isArray(state.deskMonitors) || state.deskMonitors.length <= 1) {
    bar.style.display = 'none';
    bar.innerHTML = '';
    return;
  }
  bar.style.display = 'flex';
  bar.innerHTML = state.deskMonitors
    .map((m) => {
      const mid = String(m.id ?? 'all');
      const act = mid === String(state.deskActiveMonitorId || 'all') ? ' active' : '';
      return `<button type="button" class="desk-mon-chip${act}" data-mid="${escapeHtml(mid)}">${escapeHtml(m.label || mid)}</button>`;
    })
    .join('');
  bar.querySelectorAll('.desk-mon-chip').forEach((btn) => {
    const b = btn as HTMLElement;
    b.onclick = () => selectDeskMonitor(b.dataset.mid || 'all');
  });
}

export function revokeDeskBlobUrl(): void {
  if (state.deskBlobUrl) {
    try {
      URL.revokeObjectURL(state.deskBlobUrl);
    } catch {
      // Ignore revoke errors
    }
    state.deskBlobUrl = '';
  }
  flushAllStaleDeskBlobUrls();
}

export function selectDeskMonitor(mid: string): void {
  const targetId = String(mid || 'all');
  if (targetId === String(state.deskActiveMonitorId || 'all') && state.deskFrameReady) return;
  state.deskActiveMonitorId = targetId;
  state.deskActiveMonitorDevice = '';
  state.deskActiveMonitorRectSig = '';
  state.deskFrameReady = false;
  state.deskSwitchEpoch += 1;
  state.deskAwaitingSwitch = true;
  hideDeskLoupe();
  renderDeskMonitorBar();
  updateDeskStatusHint();
  if (state.ws && state.ws.readyState === 1) {
    state.ws.send(JSON.stringify({ type: 'desktop_frame', monitor_id: targetId }));
    if (state.liveScreenOn) {
      state.ws.send(
        JSON.stringify({
          type: 'live_screen',
          enable: true,
          interval_ms: 600,
          transport: 'binary',
          monitor_id: targetId,
        })
      );
    }
  }
}

export function updateDeskStatusHint(frameTs = 0): void {
  if (frameTs) state.deskLastFrameTs = frameTs;
  const tPart = state.deskLastFrameTs ? '更新于 ' + new Date(state.deskLastFrameTs).toLocaleTimeString() + ' · ' : '';
  const monObj = Array.isArray(state.deskMonitors)
    ? state.deskMonitors.find((m) => String(m.id) === String(state.deskActiveMonitorId))
    : null;
  const monPart =
    Array.isArray(state.deskMonitors) && state.deskMonitors.length > 1 && monObj ? `[${monObj.label}] ` : '';
  const deskTs = $('deskTs');
  if (!deskTs) return;
  if (!state.deskFrameReady || state.deskAwaitingSwitch) {
    deskTs.textContent = `${monPart}正在同步目标屏幕画面，请稍候...`;
    return;
  }
  let hint = '按住画面微调放大镜准星，松手精准点击（拖出边界取消）';
  if (state.deskControlMode === 'trackpad') {
    hint = '单指滑动移指针 · 轻点左键 · 双指轻点右键 · 双指上下滚轮';
  } else if (state.deskControlMode === 'view') {
    hint = '纯预览缩放：单指平移 · 双指捏合放大 · 双击切换 2.5×';
  }
  deskTs.textContent = tPart + monPart + hint;
}

function getDeskFitMetrics(): DeskFitMetrics | null {
  const wrap = $('screenWrap');
  const img = $('deskImg') as HTMLImageElement | null;
  if (!wrap || !img) return null;
  const rect = wrap.getBoundingClientRect();
  const W = rect.width;
  const H = rect.height;
  const natW = img.naturalWidth || 0;
  const natH = img.naturalHeight || 0;
  if (!W || !H || !natW || !natH) return null;
  const fitScale = Math.min(W / natW, H / natH);
  const imgW = natW * fitScale;
  const imgH = natH * fitScale;
  const padX = (W - imgW) / 2;
  const padY = (H - imgH) / 2;
  return { rect, W, H, natW, natH, fitScale, imgW, imgH, padX, padY };
}

function clampDeskPan(): void {
  const wrap = $('screenWrap');
  if (!wrap || state.deskZoom <= 1.001) {
    state.deskZoom = 1;
    state.deskPanX = 0;
    state.deskPanY = 0;
    return;
  }
  const W = wrap.clientWidth || 1;
  const H = wrap.clientHeight || 1;
  const minX = W - W * state.deskZoom;
  const minY = H - H * state.deskZoom;
  state.deskPanX = Math.max(minX, Math.min(0, state.deskPanX));
  state.deskPanY = Math.max(minY, Math.min(0, state.deskPanY));
}

export function applyDeskStageTransform(): void {
  clampDeskPan();
  const stg = $('deskCanvasStage');
  if (stg) {
    stg.style.transform =
      state.deskZoom > 1.001
        ? `translate3d(${state.deskPanX.toFixed(1)}px, ${state.deskPanY.toFixed(1)}px, 0) scale(${state.deskZoom.toFixed(4)})`
        : '';
  }
  $('deskZoom1xBtn')?.classList.toggle('active', state.deskZoom <= 1.05);
  $('deskZoom2xBtn')?.classList.toggle('active', state.deskZoom > 1.05);
  syncDeskVisualOverlays();
}

function setDeskZoomAt(targetZoom: number, focalWrapX: number | null = null, focalWrapY: number | null = null): void {
  const wrap = $('screenWrap');
  if (!wrap) return;
  const nextZ = Math.max(1, Math.min(5, targetZoom));
  const W = wrap.clientWidth || 1;
  const H = wrap.clientHeight || 1;
  const fx = focalWrapX !== null ? focalWrapX : W / 2;
  const fy = focalWrapY !== null ? focalWrapY : H / 2;
  const sx = (fx - state.deskPanX) / state.deskZoom;
  const sy = (fy - state.deskPanY) / state.deskZoom;
  state.deskZoom = nextZ;
  state.deskPanX = fx - sx * state.deskZoom;
  state.deskPanY = fy - sy * state.deskZoom;
  applyDeskStageTransform();
}

function clientToDeskRatio(clientX: number, clientY: number) {
  const m = getDeskFitMetrics();
  if (!m) return null;
  const wx = clientX - m.rect.left;
  const wy = clientY - m.rect.top;
  const insideWrap = wx >= 0 && wx <= m.W && wy >= 0 && wy <= m.H;
  const sx = (wx - state.deskPanX) / state.deskZoom;
  const sy = (wy - state.deskPanY) / state.deskZoom;
  const rawXr = (sx - m.padX) / m.imgW;
  const rawYr = (sy - m.padY) / m.imgH;
  const insideImage = insideWrap && rawXr >= 0 && rawXr <= 1 && rawYr >= 0 && rawYr <= 1;
  return {
    wx,
    wy,
    xr: Math.max(0, Math.min(1, rawXr)),
    yr: Math.max(0, Math.min(1, rawYr)),
    inside: insideImage,
  };
}

function deskRatioToWrapPos(xr: number, yr: number) {
  const m = getDeskFitMetrics();
  if (!m) return null;
  const sx = m.padX + xr * m.imgW;
  const sy = m.padY + yr * m.imgH;
  return {
    wx: state.deskPanX + sx * state.deskZoom,
    wy: state.deskPanY + sy * state.deskZoom,
    W: m.W,
    H: m.H,
  };
}

export function syncDeskVisualOverlays(): void {
  const vcur = $('deskVCursor');
  if (!vcur) return;
  if (state.deskControlMode !== 'trackpad') {
    vcur.classList.remove('show');
    return;
  }
  const pos = deskRatioToWrapPos(state.deskCursorRatioX, state.deskCursorRatioY);
  if (!pos) {
    vcur.classList.remove('show');
    return;
  }
  vcur.classList.add('show');
  vcur.style.transform = `translate3d(${pos.wx.toFixed(1)}px, ${pos.wy.toFixed(1)}px, 0)`;
}

export function renderDeskLoupeAt(
  xr: number,
  yr: number,
  anchorWx: number,
  anchorWy: number,
  isPip = false,
  isCancelZone = false
): void {
  const m = getDeskFitMetrics();
  const loupe = $('deskLoupe');
  const canvas = $('deskLoupeCanvas') as HTMLCanvasElement | null;
  const reticle = $('deskReticle');
  const img = $('deskImg') as HTMLImageElement | null;
  if (!m || !loupe || !canvas || !img || !img.naturalWidth) return;

  state.deskActiveLoupeRatio = { xr, yr, wx: anchorWx, wy: anchorWy };
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const cw = canvas.width;
  const ch = canvas.height;
  ctx.fillStyle = '#050507';
  ctx.fillRect(0, 0, cw, ch);

  const loupeCssSize = isPip ? 112 : 136;
  const opticalFactor = 3.2;
  const spanNatW = Math.max(48, loupeCssSize / (m.fitScale * Math.max(1, state.deskZoom) * opticalFactor));
  const spanNatH = spanNatW;
  const centerNatX = xr * m.natW;
  const centerNatY = yr * m.natH;
  const reqX0 = centerNatX - spanNatW / 2;
  const reqY0 = centerNatY - spanNatH / 2;
  const reqX1 = centerNatX + spanNatW / 2;
  const reqY1 = centerNatY + spanNatH / 2;

  const sx0 = Math.max(0, reqX0);
  const sy0 = Math.max(0, reqY0);
  const sx1 = Math.min(m.natW, reqX1);
  const sy1 = Math.min(m.natH, reqY1);
  const sw = sx1 - sx0;
  const sh = sy1 - sy0;

  if (sw > 0.5 && sh > 0.5) {
    const dx0 = ((sx0 - reqX0) / spanNatW) * cw;
    const dy0 = ((sy0 - reqY0) / spanNatH) * ch;
    const dw = (sw / spanNatW) * cw;
    const dh = (sh / spanNatH) * ch;
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(img, sx0, sy0, sw, sh, dx0, dy0, dw, dh);
  }

  const mid = cw / 2;
  ctx.strokeStyle = 'rgba(0, 0, 0, 0.72)';
  ctx.lineWidth = 4;
  ctx.beginPath();
  ctx.moveTo(mid - 34, mid); ctx.lineTo(mid - 7, mid);
  ctx.moveTo(mid + 7, mid); ctx.lineTo(mid + 34, mid);
  ctx.moveTo(mid, mid - 34); ctx.lineTo(mid, mid - 7);
  ctx.moveTo(mid, mid + 7); ctx.lineTo(mid, mid + 34);
  ctx.stroke();

  ctx.strokeStyle = isCancelZone ? '#f87171' : isPip ? '#93c5fd' : '#34d399';
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.moveTo(mid - 32, mid); ctx.lineTo(mid - 7, mid);
  ctx.moveTo(mid + 7, mid); ctx.lineTo(mid + 32, mid);
  ctx.moveTo(mid, mid - 32); ctx.lineTo(mid, mid - 7);
  ctx.moveTo(mid, mid + 7); ctx.lineTo(mid, mid + 32);
  ctx.stroke();

  const pxCoord = Math.round(xr * (state.deskScreenW - 1));
  const pyCoord = Math.round(yr * (state.deskScreenH - 1));
  const actTag =
    state.deskClickAction === 'right_click'
      ? '右键'
      : state.deskClickAction === 'double_click'
        ? '双击'
        : state.deskClickAction === 'move'
          ? '悬停'
          : '左键';
  const badge = $('deskLoupeBadge');
  if (badge) {
    badge.textContent = isCancelZone ? '松手取消点击' : `${pxCoord},${pyCoord} · ${actTag}`;
  }

  loupe.classList.toggle('pip-mode', Boolean(isPip));
  loupe.classList.toggle('cancel-zone', Boolean(isCancelZone));
  loupe.classList.add('show');

  let lx = 8;
  let ly = 8;
  if (isPip) {
    lx = anchorWx < m.W * 0.5 ? Math.max(8, m.W - loupeCssSize - 8) : 8;
    ly = anchorWy < m.H * 0.45 ? Math.max(8, m.H - loupeCssSize - 8) : 8;
  } else {
    lx = Math.max(8, Math.min(m.W - loupeCssSize - 8, anchorWx - loupeCssSize / 2));
    ly =
      anchorWy > loupeCssSize + 24
        ? anchorWy - loupeCssSize - 22
        : Math.min(m.H - loupeCssSize - 8, anchorWy + 30);
  }
  loupe.style.transform = `translate3d(${Math.round(lx)}px, ${Math.round(ly)}px, 0)`;

  if (reticle) {
    if (!isPip && !isCancelZone) {
      const rPos = deskRatioToWrapPos(xr, yr);
      if (rPos) {
        reticle.classList.add('show');
        reticle.style.transform = `translate3d(${rPos.wx.toFixed(1)}px, ${rPos.wy.toFixed(1)}px, 0)`;
      }
    } else {
      reticle.classList.remove('show');
    }
  }
}

export function hideDeskLoupe(): void {
  state.deskActiveLoupeRatio = null;
  $('deskLoupe')?.classList.remove('show', 'cancel-zone');
  $('deskReticle')?.classList.remove('show');
}

function spawnDeskRipple(wx: number, wy: number, actKind: string): void {
  const wrap = $('screenWrap');
  if (!wrap) return;
  const rip = document.createElement('span');
  rip.className =
    'tap-ripple' + (actKind === 'right_click' ? ' right-btn' : actKind === 'double_click' ? ' dbl-btn' : '');
  rip.style.left = `${wx.toFixed(1)}px`;
  rip.style.top = `${wy.toFixed(1)}px`;
  wrap.appendChild(rip);
  setTimeout(() => rip.remove(), 550);
}

function dispatchDeskActionAt(xr: number, yr: number, explicitAct: string | null = null, quiet = false): void {
  if (!state.ws || state.ws.readyState !== 1) {
    showToast('尚未连接电脑网关');
    return;
  }
  if (!state.deskFrameReady || state.deskAwaitingSwitch) {
    showToast('屏幕正在切换或等待新画面就绪，请稍候再操作');
    return;
  }
  const act = explicitAct || state.deskClickAction || 'click';
  const clampedX = Math.max(0, Math.min(1, xr));
  const clampedY = Math.max(0, Math.min(1, yr));
  state.deskCursorRatioX = clampedX;
  state.deskCursorRatioY = clampedY;
  syncDeskVisualOverlays();

  const pos = deskRatioToWrapPos(clampedX, clampedY);
  if (pos && act !== 'move') {
    spawnDeskRipple(pos.wx, pos.wy, act);
    hapticTick(10);
  }

  state.ws.send(
    JSON.stringify({
      type: 'desktop_input',
      action: act,
      x_ratio: Number(clampedX.toFixed(5)),
      y_ratio: Number(clampedY.toFixed(5)),
      quiet: Boolean(quiet),
      ...deskTopoPayload(),
    })
  );

  if (!explicitAct && (state.deskClickAction === 'right_click' || state.deskClickAction === 'double_click')) {
    setDeskClickAction('click');
  }
}

export function setDeskClickAction(act: string): void {
  state.deskClickAction = (act === 'right_click' || act === 'double_click' || act === 'move' ? act : 'click');
  document.querySelectorAll('.desk-cact').forEach((b) => {
    b.classList.toggle('active-act', (b as HTMLElement).dataset.cact === state.deskClickAction);
  });
}

export function setDeskControlMode(mode: string): void {
  state.deskControlMode = mode === 'trackpad' || mode === 'view' ? mode : 'loupe';
  state.deskTouchMode = state.deskControlMode !== 'view';
  document.querySelectorAll('.desk-mode-seg').forEach((b) => {
    b.classList.toggle('active', (b as HTMLElement).dataset.dmode === state.deskControlMode);
  });
  const wrap = $('screenWrap');
  if (wrap) {
    wrap.classList.toggle('touch-active', state.deskControlMode === 'loupe');
    wrap.classList.toggle('trackpad-active', state.deskControlMode === 'trackpad');
  }
  hideDeskLoupe();
  syncDeskVisualOverlays();
  updateDeskStatusHint();
}

export function submitDeskDirectText(withEnter = false): void {
  const inp = $('deskTypeInput') as HTMLInputElement | null;
  const val = inp ? inp.value : '';
  if (!val) {
    showToast('请先输入要敲入电脑的文字');
    return;
  }
  if (!state.ws || state.ws.readyState !== 1) {
    showToast('尚未连接电脑网关');
    return;
  }
  state.ws.send(
    JSON.stringify({
      type: 'desktop_input',
      action: 'type_text',
      key: withEnter ? 'enter' : '',
      text: val,
    })
  );
  if (inp) inp.value = '';
  hapticTick(10);
}

export function openDesktopModal(): void {
  actions.closeConflictingMainSheets('deskModal');
  $('deskModal')?.classList.add('show');
  state.deskFrameReady = false;
  if ($('deskTs')) $('deskTs')!.textContent = '正在抓取电脑高清画面...';
  requestAnimationFrame(() => applyDeskStageTransform());
  if (state.ws && state.ws.readyState === 1) {
    state.ws.send(JSON.stringify({ type: 'desktop_monitors' }));
    state.ws.send(JSON.stringify({ type: 'desktop_frame', monitor_id: state.deskActiveMonitorId || 'all' }));
    state.ws.send(JSON.stringify({ type: 'ide_actions_inspect', conversation_id: state.activeConvId || '' }));
  }
}

export function closeDesktopModal(): void {
  state.deskFrameReady = false;
  state.deskAwaitingSwitch = false;
  state.deskTelemetry = null;
  state.deskSnapAttaching = false;
  state.deskWindowsOpen = false;
  $('deskWindowsBtn')?.classList.remove('active-act');
  renderDeskWindowsBar();
  const snapBtn = $('deskAttachAiBtn') as HTMLButtonElement | null;
  if (snapBtn) {
    snapBtn.disabled = false;
    snapBtn.textContent = '截屏发给 AI';
  }
  const deskImg = $('deskImg') as HTMLImageElement | null;
  if (deskImg) {
    deskImg.onload = null;
    deskImg.onerror = null;
    if ((deskImg.getAttribute('src') || '').startsWith('blob:')) {
      deskImg.removeAttribute('src');
    }
  }
  revokeDeskBlobUrl();
  flushAllStaleDeskBlobUrls();
  const latBadge = $('deskLatencyBadge');
  if (latBadge) {
    latBadge.style.display = 'none';
    latBadge.textContent = '';
  }
  hideDeskLoupe();
  $('deskModal')?.classList.remove('show', 'immersive');
  if ($('toggleImmersiveBtn')) $('toggleImmersiveBtn')!.textContent = '全屏';
  if (state.liveScreenOn) {
    state.liveScreenOn = false;
    const liveBtn = $('toggleLiveBtn');
    if (liveBtn) {
      liveBtn.textContent = '实时跟随';
      liveBtn.classList.remove('active-act');
    }
    if (state.ws && state.ws.readyState === 1) {
      state.ws.send(JSON.stringify({ type: 'live_screen', enable: false }));
    }
  }
}

export function initRemoteDesktopBindings(): void {
  document.querySelectorAll('.desk-mode-seg').forEach((btn) => {
    const b = btn as HTMLElement;
    b.onclick = () => setDeskControlMode(b.dataset.dmode || 'loupe');
  });
  document.querySelectorAll('.desk-cact').forEach((btn) => {
    const b = btn as HTMLElement;
    b.onclick = () => setDeskClickAction(b.dataset.cact || 'click');
  });
  $('toggleTouchBtn')?.addEventListener('click', () => {
    setDeskControlMode(state.deskControlMode === 'view' ? 'loupe' : 'view');
  });
  $('toggleImmersiveBtn')?.addEventListener('click', () => {
    const modal = $('deskModal');
    const imm = modal ? modal.classList.toggle('immersive') : false;
    if ($('toggleImmersiveBtn')) $('toggleImmersiveBtn')!.textContent = imm ? '退出全屏' : '全屏';
    requestAnimationFrame(() => applyDeskStageTransform());
  });
  $('deskZoom1xBtn')?.addEventListener('click', () => setDeskZoomAt(1));
  $('deskZoom2xBtn')?.addEventListener('click', () => setDeskZoomAt(state.deskZoom > 1.8 ? 1 : 2.5));

  $('deskToggleTypeBtn')?.addEventListener('click', () => {
    const bar = $('deskTypeBar');
    if (!bar) return;
    const open = !bar.classList.contains('show');
    bar.classList.toggle('show', open);
    $('deskToggleTypeBtn')?.classList.toggle('active-act', open);
    if (open) {
      ($('deskTypeInput') as HTMLInputElement | null)?.focus();
      actions.scheduleKeyboardSyncFrames();
    } else {
      actions.scheduleViewportSync();
    }
    requestAnimationFrame(() => applyDeskStageTransform());
  });

  $('deskSendTextBtn')?.addEventListener('click', () => submitDeskDirectText(false));
  $('deskSendTextEnterBtn')?.addEventListener('click', () => submitDeskDirectText(true));
  $('deskTypeInput')?.addEventListener('keydown', (e) => {
    const ke = e as KeyboardEvent;
    if (ke.isComposing || ke.keyCode === 229) return;
    if (ke.key === 'Enter') {
      ke.preventDefault();
      submitDeskDirectText(true);
    }
  });

  $('closeDeskBtn')?.addEventListener('click', closeDesktopModal);
  $('refreshDeskBtn')?.addEventListener('click', () => {
    state.deskFrameReady = false;
    if (state.ws && state.ws.readyState === 1) {
      state.ws.send(JSON.stringify({ type: 'desktop_frame', monitor_id: state.deskActiveMonitorId || 'all' }));
    }
  });
  $('toggleLiveBtn')?.addEventListener('click', () => {
    state.liveScreenOn = !state.liveScreenOn;
    const liveBtn = $('toggleLiveBtn');
    if (liveBtn) {
      liveBtn.textContent = state.liveScreenOn ? '暂停跟随' : '实时跟随';
      liveBtn.classList.toggle('active-act', state.liveScreenOn);
    }
    if (state.ws && state.ws.readyState === 1) {
      state.ws.send(
        JSON.stringify({
          type: 'live_screen',
          enable: state.liveScreenOn,
          interval_ms: 600,
          transport: 'binary',
          monitor_id: state.deskActiveMonitorId || 'all',
        })
      );
    }
  });
  $('deskWindowsBtn')?.addEventListener('click', () => {
    state.deskWindowsOpen = !state.deskWindowsOpen;
    $('deskWindowsBtn')?.classList.toggle('active-act', state.deskWindowsOpen);
    if (state.deskWindowsOpen) {
      if (state.ws && state.ws.readyState === 1) {
        state.ws.send(JSON.stringify({ type: 'desktop_windows' }));
      }
      renderDeskWindowsBar();
    } else {
      renderDeskWindowsBar();
    }
    requestAnimationFrame(() => applyDeskStageTransform());
  });
  $('deskAttachAiBtn')?.addEventListener('click', () => {
    if (state.deskSnapAttaching) return;
    if (!state.ws || state.ws.readyState !== 1) {
      showToast('当前未连接电脑网关');
      return;
    }
    state.deskSnapAttaching = true;
    const btn = $('deskAttachAiBtn') as HTMLButtonElement | null;
    if (btn) {
      btn.disabled = true;
      btn.textContent = '截取中...';
    }
    state.ws.send(
      JSON.stringify({
        type: 'desktop_attach_snapshot',
        monitor_id: state.deskActiveMonitorId || 'all',
      })
    );
  });
  $('deskDetectBtn')?.addEventListener('click', () => {
    if (state.ws && state.ws.readyState === 1) {
      showToast('正在扫描电脑窗口待确认按钮...');
      state.ws.send(JSON.stringify({ type: 'ide_actions_inspect', conversation_id: state.activeConvId || '' }));
    }
  });
  document.querySelectorAll('.desk-kbtn').forEach((kb) => {
    const el = kb as HTMLElement;
    el.onclick = () => {
      if (!state.ws || state.ws.readyState !== 1) return;
      hapticTick(6);
      state.ws.send(JSON.stringify({ type: 'desktop_input', action: 'key', key: el.dataset.dkey }));
    };
  });
  document.querySelectorAll('.desk-hkbtn').forEach((hb) => {
    const el = hb as HTMLElement;
    el.onclick = () => {
      if (!state.ws || state.ws.readyState !== 1) return;
      hapticTick(8);
      state.ws.send(JSON.stringify({ type: 'desktop_input', action: 'hotkey', key: el.dataset.dhk }));
    };
  });
  document.querySelectorAll('.desk-sbtn').forEach((sb) => {
    const el = sb as HTMLElement;
    el.onclick = () => {
      if (!state.ws || state.ws.readyState !== 1) return;
      if (!state.deskFrameReady || state.deskAwaitingSwitch) {
        showToast('屏幕正在切换或等待新画面就绪，请稍候再操作');
        return;
      }
      hapticTick(6);
      state.ws.send(
        JSON.stringify({
          type: 'desktop_input',
          action: el.dataset.dact,
          x_ratio: Number(state.deskCursorRatioX.toFixed(5)),
          y_ratio: Number(state.deskCursorRatioY.toFixed(5)),
          quiet: true,
          ...deskTopoPayload(),
        })
      );
    };
  });

  const wrap = $('screenWrap');
  if (!wrap) return;

  let gestureKind = '';
  let pinchSubMode = '';
  let pinchHadExtraTouch = false;
  let startClientX = 0;
  let startClientY = 0;
  let lastClientX = 0;
  let lastClientY = 0;
  let startPanX = 0;
  let startPanY = 0;
  let startTs = 0;
  let maxTravel = 0;
  let lastTapTs = 0;
  let pinchStartDist = 0;
  let pinchStartZoom = 1;
  let pinchStartMidX = 0;
  let pinchStartMidY = 0;
  let pinchLastMidX = 0;
  let pinchLastMidY = 0;
  let twoFingerScrollAccum = 0;
  let twoFingerMoved = false;
  let suppressSyntheticMouseUntil = 0;
  let loupeHoldTimer: ReturnType<typeof setTimeout> | undefined;

  const touchDist = (t0: Touch, t1: Touch) => Math.hypot(t1.clientX - t0.clientX, t1.clientY - t0.clientY);
  const isZoomHudTarget = (ev: Event): boolean =>
    Boolean((ev.target as HTMLElement | null)?.closest('.desk-zoom-hud'));

  wrap.addEventListener(
    'touchstart',
    (ev) => {
      if (isZoomHudTarget(ev)) return;
      suppressSyntheticMouseUntil = Date.now() + 900;
      clearTimeout(loupeHoldTimer);

      if (ev.touches.length >= 3) {
        ev.preventDefault();
        gestureKind = 'pinch_cooldown';
        pinchHadExtraTouch = true;
        state.deskPointerDragging = false;
        hideDeskLoupe();
        return;
      }

      if (ev.touches.length === 2) {
        ev.preventDefault();
        pinchHadExtraTouch = gestureKind === 'pinch_cooldown';
        gestureKind = 'pinch';
        pinchSubMode = '';
        state.deskPointerDragging = false;
        hideDeskLoupe();
        const t0 = ev.touches[0];
        const t1 = ev.touches[1];
        pinchStartDist = Math.max(12, touchDist(t0, t1));
        pinchStartZoom = state.deskZoom;
        const rect = wrap.getBoundingClientRect();
        pinchStartMidX = pinchLastMidX = (t0.clientX + t1.clientX) / 2 - rect.left;
        pinchStartMidY = pinchLastMidY = (t0.clientY + t1.clientY) / 2 - rect.top;
        twoFingerScrollAccum = 0;
        twoFingerMoved = false;
        startTs = Date.now();
        return;
      }

      if (ev.touches.length === 1) {
        ev.preventDefault();
        if (gestureKind === 'pinch_cooldown') return;
        gestureKind = 'single';
        state.deskPointerDragging = true;
        const t = ev.touches[0];
        startClientX = lastClientX = t.clientX;
        startClientY = lastClientY = t.clientY;
        startPanX = state.deskPanX;
        startPanY = state.deskPanY;
        startTs = Date.now();
        maxTravel = 0;

        if (state.deskControlMode === 'loupe') {
          const hit = clientToDeskRatio(t.clientX, t.clientY);
          if (hit) {
            state.deskCursorRatioX = hit.xr;
            state.deskCursorRatioY = hit.yr;
            renderDeskLoupeAt(hit.xr, hit.yr, hit.wx, hit.wy, false, !hit.inside);
          }
        } else if (state.deskControlMode === 'trackpad') {
          const pos = deskRatioToWrapPos(state.deskCursorRatioX, state.deskCursorRatioY);
          if (pos) {
            loupeHoldTimer = setTimeout(() => {
              if (gestureKind === 'single' && state.deskControlMode === 'trackpad') {
                renderDeskLoupeAt(state.deskCursorRatioX, state.deskCursorRatioY, pos.wx, pos.wy, true, false);
              }
            }, 90);
          }
        }
      }
    },
    { passive: false }
  );

  wrap.addEventListener(
    'touchmove',
    (ev) => {
      if (isZoomHudTarget(ev)) return;
      if (gestureKind === 'pinch_cooldown') {
        ev.preventDefault();
        return;
      }
      if (ev.touches.length === 2 && gestureKind === 'pinch') {
        ev.preventDefault();
        const t0 = ev.touches[0];
        const t1 = ev.touches[1];
        const rect = wrap.getBoundingClientRect();
        const midX = (t0.clientX + t1.clientX) / 2 - rect.left;
        const midY = (t0.clientY + t1.clientY) / 2 - rect.top;
        const dist = Math.max(12, touchDist(t0, t1));
        const deltaDist = Math.abs(dist - pinchStartDist);
        const deltaMid = Math.hypot(midX - pinchStartMidX, midY - pinchStartMidY);

        if (!pinchSubMode && (deltaDist > 9 || deltaMid > 9)) {
          twoFingerMoved = true;
          if (state.deskControlMode === 'trackpad' && state.deskZoom <= 1.02 && deltaMid > deltaDist * 1.25) {
            pinchSubMode = 'scroll';
          } else {
            pinchSubMode = 'zoom';
          }
        }

        if (pinchSubMode === 'scroll') {
          const dyMid = midY - pinchLastMidY;
          twoFingerScrollAccum += dyMid;
          if (Math.abs(twoFingerScrollAccum) >= 34) {
            const scrollAct = twoFingerScrollAccum > 0 ? 'scroll_up' : 'scroll_down';
            twoFingerScrollAccum = 0;
            dispatchDeskActionAt(state.deskCursorRatioX, state.deskCursorRatioY, scrollAct, true);
          }
          pinchLastMidX = midX;
          pinchLastMidY = midY;
          return;
        }

        if (pinchSubMode === 'zoom') {
          const distRatio = dist / pinchStartDist;
          const sx = (pinchLastMidX - state.deskPanX) / state.deskZoom;
          const sy = (pinchLastMidY - state.deskPanY) / state.deskZoom;
          state.deskZoom = Math.max(1, Math.min(5, pinchStartZoom * distRatio));
          state.deskPanX = midX - sx * state.deskZoom;
          state.deskPanY = midY - sy * state.deskZoom;
          pinchLastMidX = midX;
          pinchLastMidY = midY;
          applyDeskStageTransform();
        }
        return;
      }

      if (ev.touches.length === 1 && gestureKind === 'single') {
        ev.preventDefault();
        const t = ev.touches[0];
        const dx = t.clientX - lastClientX;
        const dy = t.clientY - lastClientY;
        lastClientX = t.clientX;
        lastClientY = t.clientY;
        maxTravel = Math.max(maxTravel, Math.hypot(t.clientX - startClientX, t.clientY - startClientY));

        if (state.deskControlMode === 'loupe') {
          const hit = clientToDeskRatio(t.clientX, t.clientY);
          if (hit) {
            state.deskCursorRatioX = hit.xr;
            state.deskCursorRatioY = hit.yr;
            renderDeskLoupeAt(hit.xr, hit.yr, hit.wx, hit.wy, false, !hit.inside);
          }
        } else if (state.deskControlMode === 'trackpad') {
          const m = getDeskFitMetrics();
          if (!m) return;
          const speed = Math.hypot(dx, dy);
          const accel = Math.min(2.1, 0.58 + speed * 0.048);
          const scaleDiv = Math.max(1, state.deskZoom);
          state.deskCursorRatioX = Math.max(0, Math.min(1, state.deskCursorRatioX + (dx * accel) / (m.imgW * scaleDiv)));
          state.deskCursorRatioY = Math.max(0, Math.min(1, state.deskCursorRatioY + (dy * accel) / (m.imgH * scaleDiv)));
          syncDeskVisualOverlays();
          const pos = deskRatioToWrapPos(state.deskCursorRatioX, state.deskCursorRatioY);
          if (pos) {
            renderDeskLoupeAt(state.deskCursorRatioX, state.deskCursorRatioY, pos.wx, pos.wy, true, false);
          }
          const now = Date.now();
          if (
            state.liveScreenOn &&
            state.deskFrameReady &&
            !state.deskAwaitingSwitch &&
            now - state.deskMoveThrottleTs > 180 &&
            state.ws &&
            state.ws.readyState === 1
          ) {
            state.deskMoveThrottleTs = now;
            state.ws.send(
              JSON.stringify({
                type: 'desktop_input',
                action: 'move',
                x_ratio: Number(state.deskCursorRatioX.toFixed(5)),
                y_ratio: Number(state.deskCursorRatioY.toFixed(5)),
                quiet: true,
                ...deskTopoPayload(),
              })
            );
          }
        } else if (state.deskControlMode === 'view' && state.deskZoom > 1.001) {
          state.deskPanX = startPanX + (t.clientX - startClientX);
          state.deskPanY = startPanY + (t.clientY - startClientY);
          applyDeskStageTransform();
        }
      }
    },
    { passive: false }
  );

  wrap.addEventListener(
    'touchend',
    (ev) => {
      if (isZoomHudTarget(ev)) return;
      clearTimeout(loupeHoldTimer);
      if (gestureKind === 'pinch' || gestureKind === 'pinch_cooldown') {
        if (ev.touches.length === 0) {
          if (
            gestureKind === 'pinch' &&
            !pinchHadExtraTouch &&
            state.deskControlMode === 'trackpad' &&
            !twoFingerMoved &&
            Date.now() - startTs < 280
          ) {
            dispatchDeskActionAt(state.deskCursorRatioX, state.deskCursorRatioY, 'right_click');
          }
          gestureKind = '';
          pinchSubMode = '';
          pinchHadExtraTouch = false;
        } else {
          gestureKind = 'pinch_cooldown';
        }
        return;
      }

      if (gestureKind === 'single' && ev.touches.length === 0) {
        gestureKind = '';
        state.deskPointerDragging = false;
        const elapsed = Date.now() - startTs;

        if (state.deskControlMode === 'loupe') {
          const hit = clientToDeskRatio(lastClientX, lastClientY);
          hideDeskLoupe();
          if (hit && hit.inside) {
            dispatchDeskActionAt(hit.xr, hit.yr);
          } else {
            showToast('已移出画面，取消点击');
          }
        } else if (state.deskControlMode === 'trackpad') {
          hideDeskLoupe();
          if (maxTravel < 9 && elapsed < 290) {
            dispatchDeskActionAt(state.deskCursorRatioX, state.deskCursorRatioY);
          } else if (maxTravel >= 9) {
            dispatchDeskActionAt(state.deskCursorRatioX, state.deskCursorRatioY, 'move', true);
          }
        } else if (state.deskControlMode === 'view') {
          if (maxTravel < 10 && elapsed < 280) {
            const now = Date.now();
            const rect = wrap.getBoundingClientRect();
            if (now - lastTapTs < 320) {
              setDeskZoomAt(state.deskZoom > 1.4 ? 1 : 2.5, lastClientX - rect.left, lastClientY - rect.top);
              lastTapTs = 0;
            } else {
              lastTapTs = now;
            }
          }
        }
      }
    },
    { passive: false }
  );

  wrap.addEventListener('touchcancel', (ev) => {
    if (isZoomHudTarget(ev)) return;
    clearTimeout(loupeHoldTimer);
    gestureKind = '';
    state.deskPointerDragging = false;
    hideDeskLoupe();
  });

  let mouseDown = false;
  wrap.addEventListener('mousedown', (ev) => {
    if (isZoomHudTarget(ev)) return;
    if (Date.now() < suppressSyntheticMouseUntil || ev.button !== 0) return;
    mouseDown = true;
    state.deskPointerDragging = true;
    startClientX = lastClientX = ev.clientX;
    startClientY = lastClientY = ev.clientY;
    maxTravel = 0;
    if (state.deskControlMode === 'loupe') {
      const hit = clientToDeskRatio(ev.clientX, ev.clientY);
      if (hit) renderDeskLoupeAt(hit.xr, hit.yr, hit.wx, hit.wy, false, !hit.inside);
    }
  });
  window.addEventListener('mousemove', (ev) => {
    if (!mouseDown || Date.now() < suppressSyntheticMouseUntil) return;
    lastClientX = ev.clientX;
    lastClientY = ev.clientY;
    maxTravel = Math.max(maxTravel, Math.hypot(ev.clientX - startClientX, ev.clientY - startClientY));
    if (state.deskControlMode === 'loupe') {
      const hit = clientToDeskRatio(ev.clientX, ev.clientY);
      if (hit) renderDeskLoupeAt(hit.xr, hit.yr, hit.wx, hit.wy, false, !hit.inside);
    }
  });
  window.addEventListener('mouseup', (ev) => {
    if (isZoomHudTarget(ev)) {
      if (mouseDown) {
        mouseDown = false;
        state.deskPointerDragging = false;
        hideDeskLoupe();
      }
      return;
    }
    if (!mouseDown) return;
    mouseDown = false;
    state.deskPointerDragging = false;
    if (Date.now() < suppressSyntheticMouseUntil) return;
    if (state.deskControlMode === 'loupe') {
      const hit = clientToDeskRatio(ev.clientX, ev.clientY);
      hideDeskLoupe();
      if (hit && hit.inside) dispatchDeskActionAt(hit.xr, hit.yr);
    } else if (state.deskControlMode === 'trackpad' && maxTravel < 8) {
      dispatchDeskActionAt(state.deskCursorRatioX, state.deskCursorRatioY);
    } else if (state.deskControlMode === 'view' && maxTravel < 8) {
      const img = $('deskImg') as HTMLImageElement | null;
      const rawSrc = img ? img.getAttribute('src') || '' : '';
      if (img && rawSrc) openLightbox(img.src);
    }
  });
}
