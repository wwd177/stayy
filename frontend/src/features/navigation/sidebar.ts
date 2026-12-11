import {
  classifyEndpointKind,
  collectHostCandidates,
  normalizeEndpointOrigin,
  resolveTwoPhaseEndpoint,
} from '../../net/connector';
import { safeWsSend } from '../../net/ws-client';
import {
  clearHostActiveConv,
  listHostProfiles,
  removeHostProfile,
  saveHostPinnedConvs,
  upsertHostProfile,
} from '../../state/host-store';
import { $, actions, state } from '../../state/store';
import { renderMissionDashboard } from '../mission/dashboard';
import type {
  AgentSpec,
  ConnectionCandidate,
  ConvItem,
  HostEndpoints,
  IdeAction,
  MediaRef,
  SlotsOverview,
} from '../../types/protocol';
import { escapeHtml, hapticTick, showToast } from '../../utils/escape';
import { svgIcon } from '../../utils/icons';
import {
  getDensityPreference,
  getThemePreference,
  setDensityPreference,
  setThemePreference,
  type DensityMode,
  type ThemeMode,
} from '../../utils/theme';

export function findAgentSpec(storeKey: string): AgentSpec | null {
  return state.agentCatalog.find((a) => a && (a.store === storeKey || a.id === storeKey)) || null;
}

export function storeDisplayName(storeKey: string): string {
  const spec = findAgentSpec(storeKey);
  if (spec && spec.name) return spec.name;
  const map: Record<string, string> = {
    ide: 'Antigravity 电脑端',
    codex: 'Codex 电脑端',
    cli: '独立随身助手',
    dsh: 'DeepSeek Harness',
    workbuddy: 'WorkBuddy',
    copilot: 'GitHub Copilot CLI',
    doubao_api: '豆包 Ark',
    deepseek_api: 'DeepSeek API',
    ollama: '本机 Ollama',
  };
  return map[storeKey] || storeKey || 'Antigravity';
}

export function renderWsPickerTargets(): void {
  const box = $('wsPickerTargetTabs');
  if (!box) return;
  box.innerHTML = '';
  const items: Array<{ store: string; label: string; configured?: boolean }> = [
    { store: 'ide', label: 'Antigravity 电脑窗口' },
    { store: 'codex', label: 'Codex 电脑会话' },
    { store: 'cli', label: '远程后台' },
  ];
  state.agentCatalog.forEach((ag) => {
    if (!ag || (ag.kind !== 'native_cli' && ag.kind !== 'openai_api')) return;
    if (['ide', 'codex', 'cli'].includes(ag.store)) return;
    if (!ag.installed && !ag.configured) return;
    const suffix = ag.configured ? (ag.read_only_enforced ? ' · 只读' : '') : ' · 待配';
    items.push({ store: ag.store, label: `${ag.name}${suffix}`, configured: ag.configured });
  });
  items.forEach((it) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'drawer-tab new-target-tab' + (state.newChatTarget === it.store ? ' active' : '');
    btn.dataset.t = it.store;
    btn.textContent = it.label;
    btn.onclick = () => {
      state.newChatTarget = it.store;
      document.querySelectorAll('.new-target-tab').forEach((x) => x.classList.toggle('active', x === btn));
    };
    box.appendChild(btn);
  });
}

export function getEffectiveTargetEngine(): string {
  if (state.activeConvStore) return state.activeConvStore;
  return state.newChatTarget || 'ide';
}

export function shortModelName(m: string): string {
  if (!m) return 'Sonnet 5.5';
  if (m.includes('电脑端')) return m;
  if (m.includes('sonnet') && m.includes('low')) return 'Sonnet 极速';
  if (m.includes('sonnet')) return 'Sonnet 5.5';
  if (m.includes('opus')) return 'Opus 5.5';
  if (m.includes('gemini-4')) return 'Gemini 4';
  if (m.includes('flash')) return 'Flash';
  return m.split('-').slice(0, 2).join(' ');
}

export function syncAppChromeState(): void {
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  const inConv = state.renderedIds.size > 0 || state.isStreaming || Boolean(state.optimisticWaitRowId);
  const isMore = state.currentMainView === 'more';
  const isAssistant = state.currentMainView === 'assistant';
  const isOnline = Boolean(state.ws && state.ws.readyState === 1);

  document.body.classList.toggle('view-more', isMore);
  document.body.classList.toggle('view-assistant', isAssistant);
  document.body.classList.toggle('in-conversation', inConv);
  document.body.classList.toggle('is-home-empty', !inConv && !isMore && !isAssistant);
  document.body.classList.toggle('conn-ready', isOnline);
  document.body.classList.toggle('has-ide-actions', state.currentIdeActions.length > 0);

  if ($('topSettingsBtn')) $('topSettingsBtn')!.style.display = isMore || isAssistant ? 'inline-flex' : 'none';
  if ($('topWaveBtn')) $('topWaveBtn')!.style.display = !isMore && !isAssistant && !inConv ? 'inline-flex' : 'none';
  if ($('chatSearchToggleBtn')) $('chatSearchToggleBtn')!.style.display = !isMore && !isAssistant && inConv ? 'inline-flex' : 'none';
  if ($('newChatTopBtn')) $('newChatTopBtn')!.style.display = !isMore && !isAssistant && inConv ? 'inline-flex' : 'none';
  if ($('syncPcBtn')) {
    $('syncPcBtn')!.style.display =
      !isMore && !isAssistant && inConv && (state.activeConvStore === 'ide' || state.activeConvStore === 'codex')
        ? 'inline-flex'
        : 'none';
  }

  const shouldCompact =
    !state.isInputFocused &&
    !(msgInput && msgInput.value) &&
    state.pendingAttachments.length === 0 &&
    state.currentIdeActions.length === 0 &&
    !state.isStreaming &&
    !inConv &&
    !isAssistant;
  const card = $('composerCard');
  if (card) card.classList.toggle('compact-pill', shouldCompact);
}

export function refreshHeaderSubtitle(): void {
  const subInfo = $('subInfo');
  if (!subInfo) return;
  if (state.pendingNewConvReqId) {
    subInfo.textContent = `正在切换至 ${storeDisplayName(state.pendingNewConvTarget || getEffectiveTargetEngine())}...`;
    syncAppChromeState();
    return;
  }
  const wsName = subInfo.dataset.wsName || '';
  const mShort = shortModelName(state.currentModelLabel);
  const rttTag = state.lastRttMs ? ` · ${state.lastRttMs}ms` : '';
  const effTarget = getEffectiveTargetEngine();
  const inConv = state.renderedIds.size > 0 || state.isStreaming || Boolean(state.optimisticWaitRowId);
  const spec = findAgentSpec(effTarget);

  let engineLabel = mShort;
  if (effTarget === 'ide') {
    engineLabel = state.backendStatus && state.backendStatus.ide_available === false ? 'Antigravity (未打开)' : 'Antigravity 电脑端';
  } else if (effTarget === 'codex') {
    engineLabel = state.backendStatus && state.backendStatus.codex_available === false ? 'Codex (未检测到)' : 'Codex 电脑端';
  } else if (effTarget === 'cli') {
    engineLabel = inConv ? mShort : '独立随身助手';
  } else {
    engineLabel = storeDisplayName(effTarget) + (spec && spec.read_only_enforced ? ' (只读沙箱)' : '');
  }

  subInfo.textContent = `${engineLabel}${wsName ? ' · ' + wsName : ''}${rttTag}`;

  const topName = effTarget === 'ide' ? 'Antigravity' : storeDisplayName(effTarget);
  const hdrTitle = $('headerTitle');
  if (hdrTitle) {
    if (state.currentMainView === 'assistant') {
      hdrTitle.textContent = `AI 生态 · ${topName}`;
    } else if (inConv) {
      const cleanT = state.activeConvTitle && !['反重力助手', 'Stayy'].includes(state.activeConvTitle) ? state.activeConvTitle : topName;
      hdrTitle.textContent = cleanT;
    } else {
      hdrTitle.textContent = topName;
    }
  }

  const tgtLbl = $('composerTargetLbl');
  if (tgtLbl) {
    if (effTarget === 'ide') tgtLbl.textContent = 'Antigravity';
    else if (effTarget === 'codex') tgtLbl.textContent = 'Codex';
    else if (effTarget === 'cli') tgtLbl.textContent = inConv ? mShort : '随身助手';
    else tgtLbl.textContent = storeDisplayName(effTarget).slice(0, 12);
  }
  syncAppChromeState();
}

export function renderIdeActionButtons(acts: IdeAction[]): void {
  const inlineBox = $('ideApproveInline');
  const deskBox = $('deskApproveBar');
  if (!inlineBox || !deskBox) return;
  inlineBox.innerHTML = '';
  deskBox.innerHTML = '';
  const arr = Array.isArray(acts) ? acts : [];
  state.currentIdeActions = arr;
  if (!arr.length) {
    inlineBox.style.display = 'none';
    deskBox.style.display = 'none';
    syncAppChromeState();
    if (!state.renderedIds.size) renderHeroDeck();
    return;
  }
  inlineBox.style.display = 'flex';
  deskBox.style.display = 'flex';
  arr.forEach((act) => {
    const preview = act.context_summary
      ? `：${String(act.context_summary).slice(0, 26)}${act.truncated || String(act.context_summary).length > 26 ? '…' : ''}`
      : '';
    const badge = act.verified === false ? ' [未验证窗口]' : '';

    const bInline = document.createElement('button');
    bInline.type = 'button';
    bInline.className = 'q-chip approve';
    bInline.textContent = `🔍 待确认「${act.label}」${badge}${preview} → 打开放大镜`;
    bInline.title = act.context_summary || `请打开 3.2× 放大镜看屏手动点击「${act.label}」`;
    bInline.onclick = () => {
      actions.openDesktopModal();
      actions.setDeskControlMode('loupe');
      showToast('Branch B 安全策略：请使用 3.2× 放大镜看屏亲自点击确认');
    };
    inlineBox.appendChild(bInline);

    const bDesk = document.createElement('button');
    bDesk.type = 'button';
    bDesk.className = 'q-chip approve';
    bDesk.textContent = `Branch B · 请用 3.2× 放大镜手动点击「${act.label}」${badge}${preview}`;
    bDesk.title = act.context_summary || `请用下方 3.2× 放大镜看屏手动点击「${act.label}」`;
    bDesk.onclick = () => {
      actions.setDeskControlMode('loupe');
      showToast('已切换放大直触，请瞄准画面中按钮松手精准点击');
    };
    deskBox.appendChild(bDesk);
  });
  syncAppChromeState();
  if (!state.renderedIds.size) renderHeroDeck();
}

export function setPlusOpen(open: boolean): void {
  $('plusPopover')?.classList.toggle('show', Boolean(open));
  $('plusBtn')?.classList.toggle('open', Boolean(open));
}

function clearDrawerDragInline(): void {
  document.body.classList.remove('drawer-dragging');
  const sidebarDrawer = $('sidebarDrawer');
  const drawerBackdrop = $('drawerBackdrop');
  if (sidebarDrawer) {
    sidebarDrawer.style.transform = '';
    sidebarDrawer.style.visibility = '';
  }
  if (drawerBackdrop) drawerBackdrop.style.opacity = '';
  const stg = $('appStage');
  if (stg) {
    stg.style.transform = '';
    stg.style.borderRadius = '';
  }
}

export function syncDrawerNavHighlight(): void {
  const isMore = state.currentMainView === 'more';
  const isAsst = state.currentMainView === 'assistant';
  const isTeamsMode = state.drawerMode === 'teams';
  const agyActive = !isMore && !isAsst && !isTeamsMode && state.convFilter === 'ide';
  const cdxActive = !isMore && !isAsst && !isTeamsMode && state.convFilter === 'codex';
  const homeActive = !isMore && !isAsst && !isTeamsMode && !agyActive && !cdxActive;
  $('drawerNavHome')?.classList.toggle('active', homeActive);
  $('drawerNavAgy')?.classList.toggle('active', agyActive);
  $('drawerNavCodex')?.classList.toggle('active', cdxActive);
  $('drawerNavAssistant')?.classList.toggle('active', isAsst);
  $('drawerNavTeams')?.classList.toggle('active', isTeamsMode);
  $('drawerNavMore')?.classList.toggle('active', isMore);
  $('drawerModeSingleBtn')?.classList.toggle('active', !isTeamsMode);
  $('drawerModeSingleBtn')?.setAttribute('aria-selected', String(!isTeamsMode));
  $('drawerModeTeamsBtn')?.classList.toggle('active', isTeamsMode);
  $('drawerModeTeamsBtn')?.setAttribute('aria-selected', String(isTeamsMode));
  const newBtnSpan = $('drawerNewChatBtn')?.querySelector('span');
  if (newBtnSpan) {
    newBtnSpan.textContent = isTeamsMode ? '新建群聊' : '新建';
  }
  const searchInp = $('convSearchInput') as HTMLInputElement | null;
  if (searchInp) {
    searchInp.placeholder = isTeamsMode ? '搜索内置团队群聊与成员...' : '搜索全部电脑与手机会话...';
  }
  const filterTabs = $('drawerFilterTabs');
  if (filterTabs) {
    filterTabs.style.display = isTeamsMode ? 'none' : '';
  }
}

export function setDrawerMode(mode: 'single' | 'teams'): void {
  state.drawerMode = mode === 'teams' ? 'teams' : 'single';
  syncDrawerNavHighlight();
  actions.syncSuperTeamsSubscription();
  if (state.drawerMode === 'teams' && !state.superTeamsState) {
    safeWsSend({ type: 'st_state' }, true);
  }
  renderConvList();
}

export function requestConversationsListIfStale(force = false): boolean {
  const now = Date.now();
  if (
    !force &&
    state.allConvItems.length > 0 &&
    (now - state.lastConvListFetchedAt < 2500 || now - state.lastConvListRequestedAt < 1500)
  ) {
    return false;
  }
  state.lastConvListRequestedAt = now;
  return safeWsSend({ type: 'list_conversations' }, true);
}

export function openDrawer(): void {
  clearDrawerDragInline();
  setPlusOpen(false);
  ($('msgInput') as HTMLTextAreaElement | null)?.blur();
  const toast = $('toast');
  if (toast) toast.style.display = 'none';
  const chatScroll = $('chatScroll');
  if (chatScroll) chatScroll.style.overflowY = 'hidden';
  document.body.classList.add('drawer-open');
  $('sidebarDrawer')?.classList.add('show');
  $('drawerBackdrop')?.classList.add('show');
  syncDrawerNavHighlight();
  actions.syncSuperTeamsSubscription();
  hapticTick(8);
  requestConversationsListIfStale(false);
  if (!state.serverCapabilities || Boolean(state.serverCapabilities.super_teams?.enabled)) {
    safeWsSend({ type: 'st_state' }, true);
  }
}

export function closeDrawer(): void {
  clearDrawerDragInline();
  document.body.classList.remove('drawer-open');
  $('sidebarDrawer')?.classList.remove('show');
  $('drawerBackdrop')?.classList.remove('show');
  const chatScroll = $('chatScroll');
  if (chatScroll) chatScroll.style.overflowY = 'auto';
  actions.syncSuperTeamsSubscription();
}

export function initDrawerSwipeGestures(): void {
  const sidebarDrawer = $('sidebarDrawer');
  const drawerBackdrop = $('drawerBackdrop');
  if (!sidebarDrawer || !drawerBackdrop) return;

  let panStartX = 0;
  let panStartY = 0;
  let panLastX = 0;
  let panLastTs = 0;
  let panVelocityX = 0;
  let panActive = false;
  let panLockedAxis = '';
  let panStartOpen = false;
  let panDrawerW = 300;

  document.addEventListener(
    'touchstart',
    (e) => {
      if (!e.touches || e.touches.length !== 1) {
        panActive = false;
        return;
      }
      const x = e.touches[0].clientX;
      const y = e.touches[0].clientY;
      const isOpen = sidebarDrawer.classList.contains('show');
      if (!isOpen && x > 32) {
        panActive = false;
        return;
      }
      if (document.querySelector('.overlay.show')) {
        panActive = false;
        return;
      }
      const el = e.target as HTMLElement | null;
      const tgt =
        el && el.closest
          ? el.closest('.cont-card, .code-card pre, .table-wrap, .composer-tools-left, .desk-key-bar, .drawer-tabs, [data-no-drawer-pan]')
          : null;
      if (tgt && (!isOpen || sidebarDrawer.contains(tgt))) {
        panActive = false;
        return;
      }
      panStartX = x;
      panStartY = y;
      panLastX = x;
      panLastTs = performance.now();
      panVelocityX = 0;
      panStartOpen = isOpen;
      panLockedAxis = '';
      panActive = true;
      panDrawerW = sidebarDrawer.getBoundingClientRect().width || Math.min(window.innerWidth * 0.84, 316);
    },
    { passive: true }
  );

  document.addEventListener(
    'touchmove',
    (e) => {
      if (!panActive) return;
      if (!e.touches || e.touches.length !== 1) {
        panActive = false;
        if (panLockedAxis === 'x') {
          if (panStartOpen) openDrawer();
          else closeDrawer();
        }
        return;
      }
      const x = e.touches[0].clientX;
      const y = e.touches[0].clientY;
      const dx = x - panStartX;
      const dy = y - panStartY;

      if (!panLockedAxis) {
        if (Math.abs(dx) < 8 && Math.abs(dy) < 8) return;
        panLockedAxis = Math.abs(dx) > Math.abs(dy) * 1.15 ? 'x' : 'y';
        if (panLockedAxis !== 'x' || (!panStartOpen && dx < 0)) {
          panActive = false;
          return;
        }
        document.body.classList.add('drawer-dragging');
        sidebarDrawer.style.visibility = 'visible';
      }

      const now = performance.now();
      const dt = Math.max(1, now - panLastTs);
      panVelocityX = (x - panLastX) / dt;
      panLastX = x;
      panLastTs = now;

      const baseOffset = panStartOpen ? 0 : -panDrawerW;
      const curOffset = Math.max(-panDrawerW, Math.min(0, baseOffset + dx));
      const prog = Math.max(0, Math.min(1, (curOffset + panDrawerW) / panDrawerW));

      sidebarDrawer.style.transform = `translate3d(${curOffset.toFixed(1)}px, 0, 0)`;
      drawerBackdrop.style.opacity = String((prog * 0.98).toFixed(3));
      const stg = $('appStage');
      if (stg) {
        const sc = (1 - 0.032 * prog).toFixed(4);
        const rad = Math.round(22 * prog);
        stg.style.transform = `scale(${sc})`;
        stg.style.borderRadius = `${rad}px`;
      }
    },
    { passive: true }
  );

  const finishDrawerPan = () => {
    if (!panActive) return;
    const wasDragging = panLockedAxis === 'x';
    panActive = false;
    if (!wasDragging) return;
    const dx = panLastX - panStartX;
    const baseOffset = panStartOpen ? 0 : -panDrawerW;
    const curOffset = Math.max(-panDrawerW, Math.min(0, baseOffset + dx));
    const prog = (curOffset + panDrawerW) / panDrawerW;
    const shouldOpen = panVelocityX > 0.38 || (panVelocityX > -0.32 && prog > 0.36);
    if (shouldOpen) openDrawer();
    else closeDrawer();
  };
  document.addEventListener('touchend', finishDrawerPan, { passive: true });
  document.addEventListener('touchcancel', finishDrawerPan, { passive: true });
}

let lastHeroRenderSig = '';
let viewEnterTimer: ReturnType<typeof setTimeout> | null = null;

export function openConversationOrQueue(cid: string, store: string): void {
  if (!cid) return;
  if (!state.ws || state.ws.readyState !== 1) {
    state.pendingSelectConvId = cid;
    state.pendingSelectConvStore = store || 'auto';
    showToast('连接恢复后将自动打开该会话', 2200);
    actions.handleAppWakeup();
    return;
  }
  state.pendingSelectConvStore = '';
  actions.markConversationLoading(cid);
  actions.saveCurrentSlotState();
  state.ws.send(
    JSON.stringify({
      type: 'select_conversation',
      conversation_id: cid,
      store: store || 'auto',
      max_messages: 80,
    })
  );
}

function buildContinuationCandidates() {
  const out: Array<{ kind: string; action?: IdeAction; conv?: ConvItem; title: string; sub: string; icoSvg: string }> = [];
  if (state.currentIdeActions.length > 0) {
    const act = state.currentIdeActions[0];
    out.push({
      kind: 'approve',
      action: act,
      title: `电脑窗口等待确认：「${act.label}」`,
      sub: 'Antigravity 电脑端 · 点击打开 3.2× 放大镜看屏确认',
      icoSvg: `<span style="color:var(--accent-green-text);display:inline-flex">${svgIcon('zap', 20)}</span>`,
    });
  }
  const recentPc = state.allConvItems.slice(0, 4);
  recentPc.forEach((it) => {
    if (out.length >= 3) return;
    const wsShort = it.workspace ? it.workspace.split(/[\\/]/).pop() || '' : '';
    const src = it.store === 'codex' ? 'Codex 电脑端' : it.store === 'ide' ? 'Antigravity 电脑端' : '远程会话';
    const subParts = [src, wsShort, it.updated_human || '可无缝接力'].filter(Boolean);
    const ico =
      it.store === 'codex'
        ? `<span style="color:var(--brand-codex);display:inline-flex">${svgIcon('terminal', 20)}</span>`
        : `<span style="color:var(--brand-agy);display:inline-flex">${svgIcon('sparkles', 20)}</span>`;
    out.push({
      kind: 'conv',
      conv: it,
      title: it.title || '未命名电脑会话',
      sub: subParts.join(' · '),
      icoSvg: ico,
    });
  });
  if (!out.length) {
    out.push({
      kind: 'git',
      title: '审阅当前工作区代码改动与运行状态',
      sub: '实时同步电脑端 Antigravity IDE 与 Codex 编程进展',
      icoSvg: `<span style="color:var(--brand-agy);display:inline-flex">${svgIcon('git-branch', 20)}</span>`,
    });
  }
  return out;
}

function getTimeGreeting(): string {
  const h = new Date().getHours();
  if (h >= 5 && h < 11) return '早上好';
  if (h >= 11 && h < 14) return '中午好';
  if (h >= 14 && h < 18) return '下午好';
  return '晚上好';
}

export function renderHeroDeck(): void {
  const hero = $('emptyHero');
  if (!hero) return;
  hero.style.display = '';
  const cards = buildContinuationCandidates();
  if (state.heroDeckIdx >= cards.length) state.heroDeckIdx = 0;
  const cur = cards[state.heroDeckIdx] || cards[0];

  const effTarget = getEffectiveTargetEngine();
  const engText =
    effTarget === 'codex'
      ? 'Codex 电脑端已就绪'
      : effTarget === 'cli'
        ? '独立随身助手已就绪'
        : 'Antigravity 电脑端已就绪';
  const showSlowRtt = Boolean(state.lastRttMs && state.lastRttMs > 300);
  const rttChipPart = showSlowRtt ? ` · ${state.lastRttMs}ms` : '';
  const greeting = getTimeGreeting();
  const heroSig = JSON.stringify([
    effTarget,
    state.activeHostLabel,
    rttChipPart,
    greeting,
    state.heroDeckIdx,
    cards.map((c) => `${c.kind}|${c.title}|${c.sub}`),
  ]);
  if (hero.childElementCount > 0 && heroSig === lastHeroRenderSig) {
    return;
  }
  lastHeroRenderSig = heroSig;

  hero.innerHTML = '';

  const badge = document.createElement('button');
  badge.type = 'button';
  badge.className = 'hero-status-pill';
  const hostMeta = [
    state.activeHostLabel || '当前电脑',
    state.lastRttMs ? `延迟 ${state.lastRttMs}ms` : '',
    '点击查看连接与设置',
  ]
    .filter(Boolean)
    .join(' · ');
  badge.title = hostMeta;
  const bDot = document.createElement('span');
  bDot.className = 'hero-status-dot';
  const bTxt = document.createElement('span');
  bTxt.textContent = `${engText}${rttChipPart}`;
  badge.appendChild(bDot);
  badge.appendChild(bTxt);
  badge.onclick = () => actions.openSettingsModal();
  hero.appendChild(badge);

  const g1 = document.createElement('p');
  g1.className = 'hero-greet-1';
  g1.textContent = greeting;
  const g2 = document.createElement('p');
  g2.className = 'hero-greet-2';
  g2.textContent = '我们从哪里继续呢？';
  hero.appendChild(g1);
  hero.appendChild(g2);

  if (cur) {
    const deck = document.createElement('div');
    deck.className = 'cont-deck' + (cards.length > 1 ? ' has-stack' : '');
    const cardBtn = document.createElement('button');
    cardBtn.type = 'button';
    cardBtn.className = 'cont-card';

    const icoBox = document.createElement('span');
    icoBox.className = 'cont-ico-box';
    icoBox.innerHTML = cur.icoSvg;

    const body = document.createElement('div');
    body.className = 'cont-body';
    const tEl = document.createElement('div');
    tEl.className = 'cont-title';
    tEl.textContent = cur.title;
    const sEl = document.createElement('div');
    sEl.className = 'cont-sub';
    sEl.textContent = cur.sub;
    body.appendChild(tEl);
    body.appendChild(sEl);

    const arrow = document.createElement('span');
    arrow.className = 'cont-arrow';
    arrow.textContent = '›';

    cardBtn.appendChild(icoBox);
    cardBtn.appendChild(body);
    cardBtn.appendChild(arrow);

    let swipeX = 0;
    let swipeY = 0;
    let draggingCard = false;
    cardBtn.addEventListener(
      'touchstart',
      (ev) => {
        if (ev.touches && ev.touches.length === 1) {
          swipeX = ev.touches[0].clientX;
          swipeY = ev.touches[0].clientY;
          draggingCard = cards.length > 1;
          cardBtn.style.transition = 'none';
        }
      },
      { passive: true }
    );
    cardBtn.addEventListener(
      'touchmove',
      (ev) => {
        if (!draggingCard || !ev.touches || !ev.touches.length) return;
        const dx = ev.touches[0].clientX - swipeX;
        const dy = Math.abs(ev.touches[0].clientY - swipeY);
        if (dy > Math.abs(dx) && dy > 16) {
          draggingCard = false;
          cardBtn.style.transition = '';
          cardBtn.style.transform = '';
          return;
        }
        const damped = Math.max(-72, Math.min(72, dx * 0.52));
        const rot = (damped * 0.025).toFixed(2);
        cardBtn.style.transform = `translate3d(${damped.toFixed(1)}px, 0, 0) rotate(${rot}deg)`;
      },
      { passive: true }
    );
    cardBtn.addEventListener('touchend', (ev) => {
      cardBtn.style.transition = '';
      cardBtn.style.transform = '';
      if (!ev.changedTouches || !ev.changedTouches.length || cards.length <= 1) return;
      const dx = ev.changedTouches[0].clientX - swipeX;
      if (Math.abs(dx) > 42) {
        ev.preventDefault();
        hapticTick(8);
        state.heroDeckIdx = (state.heroDeckIdx + (dx < 0 ? 1 : -1) + cards.length) % cards.length;
        renderHeroDeck();
      }
    });

    cardBtn.onclick = () => {
      if (cur.kind === 'approve' && cur.action) {
        actions.openDesktopModal();
        actions.setDeskControlMode('loupe');
        showToast('请通过 3.2× 放大镜看屏确认「' + (cur.action.label || '待审批操作') + '」');
      } else if (cur.kind === 'conv' && cur.conv) {
        openConversationOrQueue(cur.conv.conversation_id, cur.conv.store);
      } else {
        actions.openWsModal('git');
      }
    };

    deck.appendChild(cardBtn);
    hero.appendChild(deck);

    if (cards.length > 1) {
      const dots = document.createElement('div');
      dots.className = 'cont-dots';
      cards.forEach((_, idx) => {
        const d = document.createElement('button');
        d.type = 'button';
        d.className = 'cont-dot' + (idx === state.heroDeckIdx ? ' active' : '');
        d.ariaLabel = `切换推荐项 ${idx + 1}`;
        d.onclick = () => {
          state.heroDeckIdx = idx;
          renderHeroDeck();
        };
        dots.appendChild(d);
      });
      hero.appendChild(dots);
    }
  }

  // Three core single-row main-project shortcuts (zero wrapping on 390px)
  const qRow = document.createElement('div');
  qRow.className = 'hero-quick-row';
  [
    {
      svg: svgIcon('monitor', 14),
      label: '实时桌面',
      act: () => actions.openDesktopModal(),
    },
    {
      svg: svgIcon('git-branch', 14),
      label: 'Git 变更',
      act: () => actions.openWsModal('git'),
    },
    {
      svg: svgIcon('folder', 14),
      label: '切换项目',
      act: () => {
        actions.closeConflictingMainSheets('wsPickerModal');
        requestConversationsListIfStale(false);
        $('wsPickerModal')?.classList.add('show');
      },
    },
  ].forEach((item) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'hero-quick-chip';
    const ic = document.createElement('span');
    ic.style.cssText = 'display:inline-flex;align-items:center';
    ic.innerHTML = item.svg;
    const tx = document.createElement('span');
    tx.textContent = item.label;
    b.appendChild(ic);
    b.appendChild(tx);
    b.onclick = item.act;
    qRow.appendChild(b);
  });
  hero.appendChild(qRow);
}

function mergeUniqueAttachments(primary: MediaRef[], secondary: MediaRef[]): MediaRef[] {
  const merged: MediaRef[] = [];
  const seen = new Set<string>();
  for (const att of [...primary, ...secondary]) {
    if (!att || typeof att !== 'object') continue;
    const key = att.media_id ? `id:${att.media_id}` : `meta:${att.name || ''}:${att.size || 0}`;
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(att);
  }
  return merged;
}

export function clearPendingNewConversation(expectedReqId = '', rollback = false): void {
  if (expectedReqId && state.pendingNewConvReqId && expectedReqId !== state.pendingNewConvReqId) {
    return;
  }
  if (state.pendingNewConvTimer) {
    clearTimeout(state.pendingNewConvTimer);
    state.pendingNewConvTimer = null;
  }
  const prevSnap = state.pendingNewConvPrev;
  const draftKey = state.pendingSwitchDraftSlot;
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  const pendingDraftText = rollback
    ? (msgInput && msgInput.value) || (draftKey ? state.slotDrafts[draftKey] || '' : '')
    : '';
  const pendingAtts: MediaRef[] = rollback
    ? mergeUniqueAttachments(
        state.pendingAttachments,
        draftKey && Array.isArray(state.slotAttachments[draftKey]) ? state.slotAttachments[draftKey] : []
      )
    : [];

  if (draftKey) {
    delete state.slotDrafts[draftKey];
    delete state.slotAttachments[draftKey];
  }
  state.pendingNewConvReqId = '';
  state.pendingNewConvTarget = '';
  state.pendingNewConvWorkspace = '';
  state.pendingNewConvOpenPc = false;
  state.pendingNewConvFromModeSwitch = false;
  state.pendingSwitchDraftSlot = '';
  state.pendingSwitchDispatch = null;
  state.pendingNewConvPrev = null;

  if (rollback && prevSnap) {
    state.activeConvId = prevSnap.prevConvId;
    state.activeConvStore = prevSnap.prevConvStore;
    const targetSlot = prevSnap.prevSlot || state.activeSlot || 'default-chat';
    const origDraft = state.slotDrafts[targetSlot] || '';
    if (pendingDraftText && pendingDraftText !== origDraft) {
      state.slotDrafts[targetSlot] = origDraft.trim() ? `${origDraft}\n${pendingDraftText}` : pendingDraftText;
    }
    const origAtts = Array.isArray(state.slotAttachments[targetSlot]) ? state.slotAttachments[targetSlot] : [];
    const mergedAtts = mergeUniqueAttachments(origAtts, pendingAtts);
    if (mergedAtts.length > 0) {
      state.slotAttachments[targetSlot] = mergedAtts;
    }
    actions.restoreSlotDraft(targetSlot, true);
  }
}

function beginPendingNewConversation(targetStore: string, fromModeSwitch = false): string {
  const wasPending = Boolean(state.pendingNewConvReqId);
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  let carriedDraft = '';
  let carriedAtts = [...state.pendingAttachments];
  let prevSnapshot = state.pendingNewConvPrev;
  if (wasPending) {
    const prevKey = state.pendingSwitchDraftSlot;
    carriedDraft = (msgInput && msgInput.value) || (prevKey ? state.slotDrafts[prevKey] || '' : '');
    if (prevKey && Array.isArray(state.slotAttachments[prevKey])) {
      carriedAtts = mergeUniqueAttachments(carriedAtts, state.slotAttachments[prevKey]);
    }
  } else {
    prevSnapshot = {
      prevConvId: state.activeConvId,
      prevConvStore: state.activeConvStore,
      prevSlot: state.activeSlot || 'default-chat',
    };
    actions.saveCurrentSlotState();
  }

  clearPendingNewConversation('', false);
  const reqId = 'nc-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 6);
  const draftKey = 'pending:' + reqId;
  state.pendingNewConvReqId = reqId;
  state.pendingNewConvTarget = targetStore;
  state.pendingNewConvFromModeSwitch = fromModeSwitch;
  state.pendingSwitchDraftSlot = draftKey;
  state.pendingSwitchDispatch = null;
  state.pendingNewConvPrev = prevSnapshot;
  state.activeConvId = '';
  state.activeConvStore = targetStore;

  if (wasPending) {
    state.slotDrafts[draftKey] = carriedDraft;
    state.slotAttachments[draftKey] = carriedAtts;
    state.pendingAttachments = carriedAtts;
  } else {
    if (msgInput) {
      msgInput.value = '';
      msgInput.style.height = 'auto';
    }
    state.pendingAttachments = [];
    state.slotDrafts[draftKey] = '';
    state.slotAttachments[draftKey] = [];
  }
  actions.renderPendingAttachments();

  state.pendingNewConvTimer = setTimeout(() => {
    if (state.pendingNewConvReqId !== reqId) return;
    state.expiredNewConvReqIds.add(reqId);
    if (state.expiredNewConvReqIds.size > 16) {
      const oldest = state.expiredNewConvReqIds.values().next().value;
      if (oldest) state.expiredNewConvReqIds.delete(oldest);
    }
    const prevCidBeforeRollback = state.pendingNewConvPrev?.prevConvId || '';
    const prevStoreBeforeRollback = state.pendingNewConvPrev?.prevConvStore || 'auto';
    clearPendingNewConversation(reqId, true);
    refreshHeaderSubtitle();
    actions.refreshSendBtnVisual();
    if (prevCidBeforeRollback && state.renderedIds.size === 0 && state.ws && state.ws.readyState === 1) {
      openConversationOrQueue(prevCidBeforeRollback, prevStoreBeforeRollback);
    }
    showToast('切换会话超时，草稿已保留，请重试', 3200);
  }, 8000);

  refreshHeaderSubtitle();
  actions.refreshSendBtnVisual();
  return reqId;
}

export function startNewConversation(workspacePath = '', targetEngine: string | null = null, openPcWindow = true): void {
  if (state.userDisconnected || (state.isStaticShell && !state.token)) {
    showToast('尚未连接服务器');
    return;
  }
  const target = targetEngine || state.newChatTarget || 'ide';
  const reqId = beginPendingNewConversation(target, false);
  state.pendingNewConvWorkspace = workspacePath;
  state.pendingNewConvOpenPc = Boolean(openPcWindow);
  closeDrawer();
  setMainView('home');
  $('wsPickerModal')?.classList.remove('show');
  if (state.renderedIds.size > 0 || Boolean(state.optimisticWaitRowId)) {
    const chatScroll = $('chatScroll');
    if (chatScroll) chatScroll.innerHTML = '<div id="emptyHero" class="empty-hero"></div>';
    actions.resetRenderedHistoryState();
    renderHeroDeck();
    syncAppChromeState();
  }
  safeWsSend(
    {
      type: 'new_conversation',
      workspace: workspacePath,
      target,
      req_id: reqId,
      open_pc_window: Boolean(openPcWindow),
    },
    true
  );
}

export function enterHomeView(): void {
  closeDrawer();
  state.convFilter = 'all';
  state.activeProjectFilter = '';
  document.querySelectorAll('.drawer-tab[data-f]').forEach((x) => {
    x.classList.toggle('active', (x as HTMLElement).dataset.f === 'all');
  });
  setMainView('home');
  const searchBar = $('inChatSearchBar');
  const searchInp = $('inChatSearchInput') as HTMLInputElement | null;
  if (searchBar && searchBar.classList.contains('show')) {
    searchBar.classList.remove('show');
    if (searchInp) searchInp.value = '';
    actions.clearInChatSearchHighlights();
  }
  if (state.activeHostId) {
    clearHostActiveConv(state.activeHostId);
  } else {
    try {
      sessionStorage.removeItem('stayy_active_conv_v1');
    } catch {
      // Ignore
    }
  }
  if (state.activeConvId || state.renderedIds.size > 0 || state.isStreaming) {
    if (state.ws && state.ws.readyState === 1) {
      startNewConversation('', state.activeConvStore || state.newChatTarget || 'ide', false);
    } else {
      state.activeConvId = '';
      state.activeConvStore = '';
      const chatScroll = $('chatScroll');
      if (chatScroll) chatScroll.innerHTML = '<div id="emptyHero" class="empty-hero"></div>';
      actions.resetRenderedHistoryState();
      renderHeroDeck();
      syncAppChromeState();
    }
  } else {
    renderHeroDeck();
    syncAppChromeState();
  }
  syncDrawerNavHighlight();
  renderConvList();
}

export function activateEngineEntry(engineKey: string, fromSidebarTap = false): void {
  const targetStore = engineKey === 'codex' ? 'codex' : 'ide';
  state.newChatTarget = targetStore;
  document.querySelectorAll('.new-target-tab').forEach((x) => {
    x.classList.toggle('active', (x as HTMLElement).dataset.t === targetStore);
  });
  if (!state.activeConvId && $('composerTargetLbl')) {
    $('composerTargetLbl')!.textContent = targetStore === 'codex' ? 'Codex' : 'Antigravity';
  }

  const engineItems = state.allConvItems.filter((x) => x.store === targetStore);
  state.convFilter = targetStore;
  state.activeProjectFilter = '';
  document.querySelectorAll('.drawer-tab[data-f]').forEach((x) => {
    x.classList.toggle('active', (x as HTMLElement).dataset.f === targetStore);
  });
  $('drawerFilterBox')?.classList.add('show');
  $('sidebarDrawer')?.classList.add('has-filter');
  $('drawerSearchToggleBtn')?.classList.add('active');
  renderConvList();
  const convList = $('convList');
  if (convList) convList.scrollTop = 0;
  syncDrawerNavHighlight();

  if (fromSidebarTap) return;

  setMainView('home');
  if (engineItems.length > 0) {
    openDrawer();
    syncDrawerNavHighlight();
  } else {
    actions.closeConflictingMainSheets('wsPickerModal');
    requestConversationsListIfStale(false);
    $('wsPickerModal')?.classList.add('show');
  }
}

function formatEndpointKindLabel(kind: string): string {
  const map: Record<string, string> = {
    tailscale: 'Tailscale HTTPS (零信任私网)',
    named_tunnel: 'Named Tunnel (固定域名)',
    tunnel: 'Quick Tunnel',
    direct: 'HTTPS 直连',
    lan: '局域网直连',
  };
  return map[kind] || '直连网关';
}

export function renderHostSwitcher(): void {
  const listEl = $('hostList');
  if (!listEl) return;
  const profiles = listHostProfiles();
  state.hostProfiles = profiles;
  listEl.textContent = '';

  if (!profiles.length) {
    const empty = document.createElement('div');
    empty.className = 'host-card-sub';
    empty.textContent = '完成首次配对或添加新主机后将自动隔离保存每台主机身份与草稿';
    listEl.appendChild(empty);
    return;
  }

  for (const prof of profiles) {
    const card = document.createElement('div');
    const isCurrent = prof.hostId === state.activeHostId;
    card.className = 'host-card' + (isCurrent ? ' active' : '');
    card.dataset.hostId = prof.hostId;

    const meta = document.createElement('div');
    meta.className = 'host-card-meta';

    const title = document.createElement('div');
    title.className = 'host-card-title';
    const nameSpan = document.createElement('span');
    nameSpan.textContent = prof.hostLabel || `Host (${prof.hostId.slice(0, 6)})`;
    title.appendChild(nameSpan);
    if (isCurrent) {
      const badge = document.createElement('span');
      badge.className = 'host-badge';
      badge.textContent = '当前';
      title.appendChild(badge);
    }

    const epHint =
      prof.endpoints.tailscaleUrl ||
      prof.endpoints.namedTunnelUrl ||
      prof.endpoints.tunnelUrl ||
      prof.endpoints.directUrl ||
      prof.endpoints.lanUrl ||
      prof.lastWorkingUrl ||
      '同源网关';
    const sub = document.createElement('div');
    sub.className = 'host-card-sub';
    sub.textContent = `ID ${prof.hostId.slice(0, 8)} · ${epHint}`;

    meta.appendChild(title);
    meta.appendChild(sub);

    const actBox = document.createElement('div');
    actBox.className = 'host-card-actions';

    if (!isCurrent) {
      const switchBtn = document.createElement('button');
      switchBtn.type = 'button';
      switchBtn.className = 'pill-btn host-switch-btn';
      switchBtn.style.cssText = 'padding:4px 10px;font-size:11.5px;font-weight:600';
      switchBtn.textContent = '切换连接';
      switchBtn.onclick = () => actions.switchActiveHost(prof.hostId);
      actBox.appendChild(switchBtn);
    }

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'pill-btn host-del-btn';
    delBtn.style.cssText = 'padding:4px 8px;font-size:11.5px;color:var(--danger-text)';
    delBtn.title = '移除该主机配置与本地草稿缓存';
    delBtn.textContent = '移除';
    delBtn.onclick = () => {
      const wasCurrent = state.activeHostId === prof.hostId;
      removeHostProfile(prof.hostId);
      const remaining = listHostProfiles();
      state.hostProfiles = remaining;
      if (wasCurrent) {
        if (remaining.length > 0) {
          actions.switchActiveHost(remaining[0].hostId);
        } else {
          actions.disconnectActiveHost();
        }
      } else {
        renderHostSwitcher();
      }
      showToast('已清除该主机档案与命名空间缓存');
    };
    actBox.appendChild(delBtn);

    card.appendChild(meta);
    card.appendChild(actBox);
    listEl.appendChild(card);
  }
}

export function syncThemeControls(): void {
  const curTheme = getThemePreference();
  const curDensity = getDensityPreference();
  document.querySelectorAll('#themeSegGroup .seg-opt[data-theme-opt]').forEach((el) => {
    const btn = el as HTMLElement;
    btn.classList.toggle('active', btn.dataset.themeOpt === curTheme);
  });
  document.querySelectorAll('#densitySegGroup .seg-opt[data-density-opt]').forEach((el) => {
    const btn = el as HTMLElement;
    btn.classList.toggle('active', btn.dataset.densityOpt === curDensity);
  });
}

export function openSettingsModal(): void {
  actions.closeConflictingMainSheets('settingsModal');
  closeDrawer();
  const subInfo = $('subInfo');
  const isOnline = Boolean(state.ws && state.ws.readyState === 1);
  const wsName = (subInfo && subInfo.dataset.wsName) || '默认工作区';
  const rtt = state.lastRttMs ? `${state.lastRttMs} ms` : '测速中';
  const statusEl = $('settingsStatusCard');
  if (statusEl) {
    statusEl.textContent = '';
    const l1 = document.createElement('div');
    l1.className = 'settings-status-title';
    const hostTag = state.activeHostLabel
      ? `${state.activeHostLabel}${state.activeHostId ? ` (${state.activeHostId.slice(0, 6)})` : ''}`
      : state.activeHostId
        ? `Host (${state.activeHostId.slice(0, 6)})`
        : '电脑网关';
    l1.textContent = isOnline ? `● 已连接 ${hostTag} (${rtt})` : `○ 正在连接 ${hostTag}...`;
    const l2 = document.createElement('div');
    const chanText = formatEndpointKindLabel(state.activeEndpointKind);
    l2.textContent = `通道：${chanText} · 目录：${wsName} · 会话：${state.allConvItems.length}`;
    const l3 = document.createElement('div');
    l3.style.cssText = 'margin-top:6px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap';
    const appBadge = document.createElement('span');
    appBadge.className = state.isStandalone ? 'settings-standalone-badge active' : 'settings-standalone-badge';
    appBadge.textContent = state.isStandalone ? '独立手机 App 模式已激活' : '浏览器访问模式（可安装为独立 App）';
    l3.appendChild(appBadge);
    if (!state.isStandalone) {
      const instBtn = document.createElement('button');
      instBtn.type = 'button';
      instBtn.className = 'pill-btn settings-install-btn';
      instBtn.textContent = state.deferredInstallPrompt ? '一键安装 Stayy App' : '添加到桌面指引';
      instBtn.onclick = () => void actions.triggerPwaInstall();
      l3.appendChild(instBtn);
    }
    statusEl.appendChild(l1);
    statusEl.appendChild(l2);
    statusEl.appendChild(l3);
  }
  syncThemeControls();
  renderHostSwitcher();
  actions.refreshVoiceUi();
  $('settingsModal')?.classList.add('show');
}

const BENTO_MODULES = [
  {
    key: 'antigravity',
    title: 'Antigravity',
    sub: '电脑端 IDE 主窗口',
    icoSvg:
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><rect x="2.5" y="2.5" width="19" height="19" rx="6" fill="#1d4ed8"/><path d="M12 5.2l2.2 4.8 4.8 2.2-4.8 2.2-2.2 4.8-2.2-4.8-4.8-2.2 4.8-2.2z" fill="#93c5fd"/><circle cx="17.5" cy="6.8" r="1.2" fill="#fff"/></svg>',
    countFn: () => {
      const c = state.allConvItems.filter((x) => x.store === 'ide').length;
      return c > 0 ? `${c}` : '';
    },
    run: () => activateEngineEntry('ide', false),
  },
  {
    key: 'codex',
    title: 'Codex',
    sub: '电脑端编程与红队',
    icoSvg:
      '<svg width="25" height="25" viewBox="0 0 24 24" fill="none"><path d="M12 2.5c2.2 0 4 1.3 4.7 3.2 1.9.6 3.3 2.4 3.3 4.5 0 1.4-.6 2.7-1.6 3.6.3 2.2-1 4.4-3.1 5.2-1.1.4-2.2.4-3.3 0-1.1.4-2.2.4-3.3 0-2.1-.8-3.4-3-3.1-5.2-1-.9-1.6-2.2-1.6-3.6 0-2.1 1.4-3.9 3.3-4.5C8 3.8 9.8 2.5 12 2.5z" fill="#6366f1"/><polyline points="9 10 11.5 12.2 9 14.4" stroke="#fff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/><line x1="13" y1="14.4" x2="15.8" y2="14.4" stroke="#fff" stroke-width="1.8" stroke-linecap="round"/></svg>',
    countFn: () => {
      const c = state.allConvItems.filter((x) => x.store === 'codex').length;
      return c > 0 ? `${c}` : '';
    },
    run: () => activateEngineEntry('codex', false),
  },
  {
    key: 'projects',
    title: '项目',
    sub: '切换目录与新建会话',
    icoSvg:
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="#2aabee"><path d="M3 6a2 2 0 0 1 2-2h4.5l2 2.2H19a2 2 0 0 1 2 2v9.8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6z"/></svg>',
    countFn: () => {
      const s = new Set(state.allConvItems.map((x) => x.workspace).filter(Boolean));
      return s.size ? `${s.size}` : '';
    },
    run: () => {
      setMainView('home');
      actions.closeConflictingMainSheets('wsPickerModal');
      requestConversationsListIfStale(false);
      $('wsPickerModal')?.classList.add('show');
    },
  },
  {
    key: 'files',
    title: '资料空间',
    sub: '浏览源码与下载文件',
    icoSvg:
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="#f5b82e"><path d="M5 4a2 2 0 0 1 2-2h7l5 5v11a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V4z" opacity="0.55"/><rect x="3" y="6" width="14" height="16" rx="2.5" fill="#fbbf24"/></svg>',
    countFn: () => '',
    run: () => {
      setMainView('home');
      actions.openWsModal('files');
    },
  },
  {
    key: 'desktop',
    title: '图像与桌面',
    sub: '实时截屏与触控远控',
    icoSvg:
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><rect x="6" y="3" width="15" height="13" rx="3" fill="#0284c7" opacity="0.6"/><rect x="3" y="7" width="15" height="13" rx="3" fill="#38bdf8"/><circle cx="7.5" cy="11.5" r="1.5" fill="#fff"/><path d="m4.5 18 4.2-4.2 3.2 3 2.3-2 3.3 3.2" stroke="#fef08a" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    countFn: () => '',
    run: () => {
      setMainView('home');
      actions.openDesktopModal();
    },
  },
  {
    key: 'git',
    title: 'Git 变更',
    sub: '查看 Diff 与代码引用',
    icoSvg:
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="9.5" fill="#9333ea"/><polyline points="12 7 12 12.2 15.2 14.2" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    countFn: () => {
      const n =
        state.latestWsData && state.latestWsData.git && Array.isArray(state.latestWsData.git.changes)
          ? state.latestWsData.git.changes.length
          : 0;
      return n > 0 ? `${n}` : '';
    },
    run: () => {
      setMainView('home');
      actions.openWsModal('git');
    },
  },
  {
    key: 'approve',
    title: '待办审批',
    sub: '远程放行电脑确认框',
    icoSvg:
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="9" stroke="#2dd4bf" stroke-width="2.2"/><path d="M9 12.2l2.1 2.2L15.5 10" stroke="#2dd4bf" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    countFn: () => (state.currentIdeActions.length ? `${state.currentIdeActions.length}` : ''),
    run: () => {
      setMainView('home');
      $('qCheckIdeBtn')?.click();
    },
  },
  {
    key: 'sys',
    title: '电脑与端口',
    sub: '性能负载与剪贴板互通',
    icoSvg:
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="#22d3ee"><rect x="4" y="4" width="6.8" height="6.8" rx="1.8"/><circle cx="16.6" cy="7.4" r="3.4"/><circle cx="7.4" cy="16.6" r="3.4"/><rect x="13.2" y="13.2" width="6.8" height="6.8" rx="1.8"/></svg>',
    countFn: () => '',
    run: () => {
      setMainView('home');
      actions.openWsModal('sys');
    },
  },
];

function buildSecondaryToolRows(idPrefix: 'hub' | 'more'): HTMLElement {
  const list = document.createElement('div');
  list.className = 'ai-tool-list';
  const stMeta = state.latestMissionData?.ecosystem?.super_teams;
  const acMeta = state.latestMissionData?.ecosystem?.ai_cleaner;
  const stSupported = !state.serverCapabilities || Boolean(state.serverCapabilities.super_teams?.enabled);
  const acSupported = !state.serverCapabilities || Boolean(state.serverCapabilities.ai_cleaner?.enabled);
  const freedGb = acMeta?.cumulative_freed_bytes
    ? `${(acMeta.cumulative_freed_bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`
    : '';

  const rows = [
    {
      id: idPrefix === 'hub' ? 'hubOpenSuperTeamsBtn' : 'moreOpenSuperTeamsBtn',
      icon: svgIcon('users', 16),
      title: '团队群聊',
      sub: stMeta?.busy_count ? `多智能体协同讨论 · ${stMeta.busy_count} 个进行中` : '多智能体群聊、共享黑板与待办',
      statusText: !stSupported ? '需升级网关' : stMeta?.online ? '在线' : '就绪',
      statusCls: !stSupported ? 'warn' : stMeta?.online ? 'online' : '',
      run: () => actions.openSuperTeamsModal(),
    },
    {
      id: idPrefix === 'hub' ? 'hubOpenAiCleanerBtn' : 'moreOpenAiCleanerBtn',
      icon: svgIcon('broom', 16),
      title: '空间清理',
      sub: acMeta?.scanning ? '空间体检扫描中...' : '8 大 AI 专区体检与安全回收',
      statusText: !acSupported ? '需升级网关' : freedGb ? `已释放 ${freedGb}` : '已就绪',
      statusCls: !acSupported ? 'warn' : freedGb ? 'online' : '',
      run: () => actions.openAiCleanerModal(),
    },
  ];

  rows.forEach((r) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'ai-tool-row';
    btn.id = r.id;
    const ico = document.createElement('span');
    ico.className = 'ai-tool-ico';
    ico.innerHTML = r.icon;
    const meta = document.createElement('span');
    meta.className = 'ai-tool-meta';
    const ttl = document.createElement('span');
    ttl.className = 'ai-tool-title';
    ttl.textContent = r.title;
    const sub = document.createElement('span');
    sub.className = 'ai-tool-sub';
    sub.textContent = r.sub;
    meta.appendChild(ttl);
    meta.appendChild(sub);
    const st = document.createElement('span');
    st.className = 'ai-tool-status' + (r.statusCls ? ' ' + r.statusCls : '');
    st.textContent = r.statusText;
    const chev = document.createElement('span');
    chev.className = 'ai-tool-chev';
    chev.textContent = '›';
    btn.appendChild(ico);
    btn.appendChild(meta);
    btn.appendChild(st);
    btn.appendChild(chev);
    btn.onclick = r.run;
    list.appendChild(btn);
  });

  return list;
}

const AI_SPECIALIST_SKILLS = [
  {
    icoSvg:
      '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><line x1="20" y1="20" x2="16.2" y2="16.2"/><path d="m9 11 1.5 1.5L13.5 9.5"/></svg>',
    bg: 'rgba(56, 189, 248, 0.14)',
    title: '深度自查修错',
    desc: '全面排查边界 Bug、布局溢出与遗漏并直接修复验证',
    run: () => actions.sendChat('请仔细自查当前改动的边界 Bug、交互细节与潜在遗漏，发现问题直接修复并验证'),
  },
  {
    icoSvg:
      '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#c084fc" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
    bg: 'rgba(168, 85, 247, 0.16)',
    title: '双核红队盲评',
    desc: '调度 Gemini × GPT-6.2 跨模型防拍马屁严审方案',
    run: () => actions.sendChat('/neon-astra-collab 请对当前代码与架构做一次严格防拍马屁红队审查，指出隐患并直接落实优化'),
  },
  {
    icoSvg:
      '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#34d399" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2.5"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>',
    bg: 'rgba(16, 185, 129, 0.14)',
    title: '电脑画面诊断',
    desc: '即时截取电脑实时屏幕画面并检查运行窗口状态',
    run: () => actions.sendChat('/screen'),
  },
  {
    icoSvg:
      '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#fbbf24" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><polyline points="3.3 7 12 12 20.7 7"/><line x1="12" y1="22" x2="12" y2="12"/></svg>',
    bg: 'rgba(245, 158, 11, 0.15)',
    title: '验证并推送仓库',
    desc: '运行单元测试确认全绿后提交并推送到 GitHub',
    run: () => actions.sendChat('请运行全量单元测试验证无误后，规范提交并推送到 GitHub 远程仓库，回报验证结果与提交号'),
  },
];

const BUILTIN_QUICK_PROMPTS = [
  { label: '▶ 继续推进剩余步骤', prompt: '继续推进并完成剩余全部步骤' },
  { label: '✦ 汇报当前进展摘要', prompt: '请用精炼要点汇报当前任务进度、已完成项与下一步计划' },
  { label: '◈ 优化界面高级感', prompt: '请进一步审视当前 UI 细节与排版层次，提升视觉质感与交互顺滑度' },
  { label: '⟳ 清理临时缓存', prompt: '/clean' },
];

function saveCustomQuickPrompts(): void {
  try {
    localStorage.setItem('stayy_custom_prompts_v1', JSON.stringify(state.customQuickPrompts));
  } catch {
    // Ignore
  }
}

export function switchAssistantEngineMode(targetMode: string): void {
  state.newChatTarget = targetMode;
  document.querySelectorAll('.new-target-tab').forEach((x) => {
    x.classList.toggle('active', (x as HTMLElement).dataset.t === targetMode);
  });
  if (state.ws && state.ws.readyState === 1) {
    const reqId = beginPendingNewConversation(targetMode, true);
    state.ws.send(
      JSON.stringify({
        type: 'new_conversation',
        workspace: '',
        target: targetMode,
        req_id: reqId,
        open_pc_window: false,
        silent_keep_view: true,
      })
    );
    showToast(`正在切换至 ${storeDisplayName(targetMode)}...`, 1800);
  } else {
    clearPendingNewConversation('', true);
    showToast('尚未连接电脑网关，请连接后再切换');
  }
  refreshHeaderSubtitle();
  renderAssistantHub();
  renderHeroDeck();
}

function launchDesktopAiApp(appSpec: AgentSpec): void {
  if (!appSpec || !appSpec.id) return;
  if (!state.ws || state.ws.readyState !== 1) {
    showToast('正在连接电脑网关...');
    return;
  }
  showToast(`正在唤起「${appSpec.name}」并切换 3.2× 放大镜...`);
  state.ws.send(JSON.stringify({ type: 'desktop_app_launch', app_id: appSpec.id }));
}

export function renderAssistantHub(): void {
  const root = $('aiHubRoot');
  if (!root) return;
  const pageEl = $('assistantPage');
  const prevScrollTop = pageEl ? pageEl.scrollTop : 0;
  const prevCustomInp = $('aiCustomPromptInput') as HTMLInputElement | null;
  const prevCustomVal = prevCustomInp ? prevCustomInp.value : '';
  const prevCustomFocused = Boolean(prevCustomInp && document.activeElement === prevCustomInp);
  root.innerHTML = '';
  const missionEl = document.createElement('div');
  missionEl.id = 'missionControlBox';
  renderMissionDashboard(missionEl);
  root.appendChild(missionEl);
  const effTarget = getEffectiveTargetEngine();

  const banner = document.createElement('div');
  banner.className = 'ai-hero-banner';

  const top = document.createElement('div');
  top.className = 'ai-hero-top';
  const title = document.createElement('div');
  title.className = 'ai-hero-title';
  title.textContent = 'Stayy 全生态 AI 中枢';
  top.appendChild(title);
  const refBtn = document.createElement('button');
  refBtn.type = 'button';
  refBtn.className = 'pill-btn';
  refBtn.style.cssText = 'padding:3px 9px;font-size:11px';
  refBtn.textContent = '↻ 刷新生态';
  refBtn.onclick = () => {
    if (state.ws && state.ws.readyState === 1) {
      state.ws.send(JSON.stringify({ type: 'agents_refresh' }));
      requestConversationsListIfStale(true);
      showToast('正在扫描电脑端 AI Agent...');
    }
  };
  top.appendChild(refBtn);
  banner.appendChild(top);

  const activeSpec = findAgentSpec(effTarget);
  const sub = document.createElement('div');
  sub.className = 'ai-hero-sub';
  sub.textContent =
    activeSpec && activeSpec.description
      ? `当前「${activeSpec.name}」：${activeSpec.description}`
      : '自由切换电脑端所有本地 CLI / 云端 API / 桌面 AI 客户端';
  banner.appendChild(sub);

  const seg = document.createElement('div');
  seg.className = 'ai-mode-seg';
  seg.style.flexWrap = 'wrap';

  const nativeModes = [
    { key: 'ide', name: '✦ Antigravity', desc: '操控电脑窗口', ok: true },
    {
      key: 'codex',
      name: '>_ Codex',
      desc: '电脑编程线程',
      ok: !state.backendStatus || state.backendStatus.codex_available !== false,
    },
    { key: 'cli', name: '☁ 随身问答', desc: '手机独立对话', ok: true },
  ];
  state.agentCatalog.forEach((ag) => {
    if (!ag || (ag.kind !== 'native_cli' && ag.kind !== 'openai_api')) return;
    if (['ide', 'codex', 'cli'].includes(ag.store)) return;
    if (!ag.installed && !ag.configured) return;
    const descTxt = ag.configured
      ? ag.read_only_enforced
        ? `${ag.vendor} · 只读安全`
        : ag.vendor || ''
      : ag.store === 'ollama'
        ? '需在主机运行 Ollama'
        : '需在主机 .env 配 Key';
    nativeModes.push({
      key: ag.store,
      name: `${ag.badge ? `[${ag.badge}] ` : ''}${ag.name}`,
      desc: descTxt,
      ok: Boolean(ag.configured),
    });
  });

  nativeModes.forEach((m) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'ai-mode-btn' + (effTarget === m.key ? ' active' : '');
    b.style.minWidth = '30%';
    b.style.flex = '1 1 104px';
    b.dataset.aimode = m.key;
    const nSpan = document.createElement('span');
    nSpan.textContent = m.name;
    const sSpan = document.createElement('span');
    sSpan.className = 'sub';
    sSpan.textContent = m.desc;
    b.appendChild(nSpan);
    b.appendChild(sSpan);
    b.onclick = () => {
      switchAssistantEngineMode(m.key);
      setMainView('home');
    };
    seg.appendChild(b);
  });
  banner.appendChild(seg);
  root.appendChild(banner);

  if (!state.isStandalone) {
    const appCard = document.createElement('div');
    appCard.className = 'ai-install-card';
    const appLeft = document.createElement('div');
    appLeft.style.minWidth = '0';
    const appT = document.createElement('div');
    appT.className = 'ai-install-title';
    appT.textContent = '安装 Stayy 到手机桌面 App';
    const appS = document.createElement('div');
    appS.className = 'ai-install-sub';
    appS.textContent = state.isIOS
      ? 'Safari 点底部「分享 → 添加到主屏幕」生成独立图标'
      : '一键添加到手机桌面，像原生 App 一样全屏启动';
    appLeft.appendChild(appT);
    appLeft.appendChild(appS);
    appCard.appendChild(appLeft);
    const instBtn = document.createElement('button');
    instBtn.type = 'button';
    instBtn.id = 'hubInstallAppBtn';
    instBtn.className = 'pill-btn ai-install-btn';
    instBtn.textContent = state.deferredInstallPrompt ? '立即安装' : '安装指引';
    instBtn.onclick = () => void actions.triggerPwaInstall();
    appCard.appendChild(instBtn);
    root.appendChild(appCard);
  }

  const desktopApps = state.agentCatalog.filter(
    (a) => a && a.kind === 'desktop_app' && a.id !== 'ai_cleaner' && a.id !== 'super_teams'
  );
  if (desktopApps.length > 0) {
    const lblDesk = document.createElement('div');
    lblDesk.className = 'ai-sec-label';
    lblDesk.textContent = `电脑桌面 AI 客户端直控（${desktopApps.length} 款 · 点击唤起并进放大镜）`;
    root.appendChild(lblDesk);

    const dGrid = document.createElement('div');
    dGrid.className = 'ai-skills-grid';
    desktopApps.forEach((app, idx) => {
      const card = document.createElement('button');
      card.type = 'button';
      card.className = 'ai-skill-card';
      card.dataset.appid = app.id;
      card.style.setProperty('--stagger', String(idx));

      const topR = document.createElement('div');
      topR.style.cssText = 'display:flex;align-items:center;justify-content:space-between;width:100%;margin-bottom:4px';
      const b = document.createElement('span');
      const safeAccent = /^#[0-9a-fA-F]{3,8}$/.test(String(app.accent || '').trim())
        ? String(app.accent).trim()
        : '#3b82f6';
      b.style.cssText =
        'display:inline-flex;align-items:center;justify-content:center;width:30px;height:30px;border-radius:9px;font-size:11px;font-weight:800;color:#fff';
      b.style.background = safeAccent;
      b.textContent = app.badge || 'AI';
      const stLbl = document.createElement('span');
      stLbl.style.cssText = app.running
        ? 'font-size:10.5px;color:var(--accent-green-text);font-weight:600'
        : 'font-size:10.5px;color:var(--text-muted)';
      stLbl.textContent = app.running ? '● 运行中' : '点击启动';
      topR.appendChild(b);
      topR.appendChild(stLbl);

      const t = document.createElement('div');
      t.className = 'ai-skill-title';
      t.textContent = app.name;
      const d = document.createElement('div');
      d.className = 'ai-skill-desc';
      d.textContent = `${app.vendor} · ${app.description}`;

      card.appendChild(topR);
      card.appendChild(t);
      card.appendChild(d);
      card.onclick = () => launchDesktopAiApp(app);
      dGrid.appendChild(card);
    });
    root.appendChild(dGrid);
  }

  const lblSkills = document.createElement('div');
  lblSkills.className = 'ai-sec-label';
  lblSkills.textContent = '专职 AI 智能体技能（一键执行）';
  root.appendChild(lblSkills);

  const sGrid = document.createElement('div');
  sGrid.className = 'ai-skills-grid';
  AI_SPECIALIST_SKILLS.forEach((sk, idx) => {
    const card = document.createElement('button');
    card.type = 'button';
    card.className = 'ai-skill-card';
    card.style.setProperty('--stagger', String(idx));
    const ico = document.createElement('span');
    ico.className = 'ai-skill-ico';
    ico.style.background = sk.bg;
    ico.innerHTML = sk.icoSvg;
    const t = document.createElement('div');
    t.className = 'ai-skill-title';
    t.textContent = sk.title;
    const d = document.createElement('div');
    d.className = 'ai-skill-desc';
    d.textContent = sk.desc;
    card.appendChild(ico);
    card.appendChild(t);
    card.appendChild(d);
    card.onclick = sk.run;
    sGrid.appendChild(card);
  });
  root.appendChild(sGrid);

  const lblPrompts = document.createElement('div');
  lblPrompts.className = 'ai-sec-label';
  const lpLeft = document.createElement('span');
  lpLeft.textContent = '随手指令库';
  const addToggle = document.createElement('button');
  addToggle.type = 'button';
  addToggle.id = 'aiAddPromptToggleBtn';
  addToggle.className = 'ai-add-toggle-btn';
  addToggle.textContent = state.addingCustomPrompt ? '收起' : '+ 自定义指令';
  addToggle.onclick = () => {
    state.addingCustomPrompt = !state.addingCustomPrompt;
    renderAssistantHub();
    if (state.addingCustomPrompt) {
      ($('aiCustomPromptInput') as HTMLInputElement | null)?.focus();
    }
  };
  lblPrompts.appendChild(lpLeft);
  lblPrompts.appendChild(addToggle);
  root.appendChild(lblPrompts);

  const addRow = document.createElement('div');
  addRow.className = 'ai-add-row' + (state.addingCustomPrompt ? ' show' : '');
  const addInp = document.createElement('input');
  addInp.type = 'text';
  addInp.id = 'aiCustomPromptInput';
  addInp.className = 'ai-add-input';
  addInp.placeholder = '输入常用指令保存为专属胶囊...';
  if (prevCustomVal) addInp.value = prevCustomVal;
  if (prevCustomFocused && state.addingCustomPrompt) {
    queueMicrotask(() => addInp.focus());
  }
  const saveBtn = document.createElement('button');
  saveBtn.type = 'button';
  saveBtn.id = 'aiSaveCustomPromptBtn';
  saveBtn.className = 'pill-btn ai-save-prompt-btn';
  saveBtn.textContent = '保存';
  const commitAdd = () => {
    const val = addInp.value.trim();
    if (!val) return;
    if (!state.customQuickPrompts.includes(val)) {
      state.customQuickPrompts.unshift(val);
      if (state.customQuickPrompts.length > 16) state.customQuickPrompts.pop();
      saveCustomQuickPrompts();
    }
    state.addingCustomPrompt = false;
    renderAssistantHub();
    showToast('已加入随手指令库');
  };
  saveBtn.onclick = commitAdd;
  addInp.addEventListener('keydown', (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === 'Enter') {
      e.preventDefault();
      commitAdd();
    }
  });
  addRow.appendChild(addInp);
  addRow.appendChild(saveBtn);
  root.appendChild(addRow);

  const pWrap = document.createElement('div');
  pWrap.className = 'ai-prompt-wrap';
  state.customQuickPrompts.forEach((cp, idx) => {
    const chip = document.createElement('button');
    chip.type = 'button';
    chip.className = 'ai-prompt-chip';
    const tx = document.createElement('span');
    tx.className = 'txt';
    tx.textContent = `★ ${cp}`;
    const del = document.createElement('span');
    del.className = 'ai-prompt-del';
    del.textContent = '×';
    del.title = '删除该指令';
    del.onclick = (ev) => {
      ev.stopPropagation();
      state.customQuickPrompts.splice(idx, 1);
      saveCustomQuickPrompts();
      renderAssistantHub();
    };
    chip.appendChild(tx);
    chip.appendChild(del);
    chip.onclick = () => actions.sendChat(cp);
    pWrap.appendChild(chip);
  });
  BUILTIN_QUICK_PROMPTS.forEach((bp) => {
    const chip = document.createElement('button');
    chip.type = 'button';
    chip.className = 'ai-prompt-chip';
    const tx = document.createElement('span');
    tx.className = 'txt';
    tx.textContent = bp.label;
    chip.appendChild(tx);
    chip.onclick = () => actions.sendChat(bp.prompt);
    pWrap.appendChild(chip);
  });
  root.appendChild(pWrap);

  // Native built-in collaboration & space tools grouped cleanly at the bottom of AI Hub
  const ecoLbl = document.createElement('div');
  ecoLbl.className = 'ai-sec-label';
  ecoLbl.textContent = '协同与空间';
  root.appendChild(ecoLbl);
  root.appendChild(buildSecondaryToolRows('hub'));

  if (pageEl && prevScrollTop > 0) {
    pageEl.scrollTop = prevScrollTop;
  }
}

export function updateTabGlider(animate = true): void {
  const glider = $('tabGlider');
  if (!glider) return;
  const targetBtn =
    state.currentMainView === 'assistant'
      ? $('tabAssistant')
      : state.currentMainView === 'more'
        ? $('tabMore')
        : $('tabHome');
  if (!targetBtn) return;
  const x = targetBtn.offsetLeft;
  const w = targetBtn.offsetWidth;
  if (!w) return;
  if (!animate) glider.style.transition = 'none';
  glider.classList.toggle('assistant-tint', state.currentMainView === 'assistant');
  glider.style.width = `${w}px`;
  glider.style.transform = `translate3d(${x}px, 0, 0)`;
  if (!animate) {
    void glider.offsetWidth;
    glider.style.transition = '';
  }
}

export function setMainView(viewName: string): void {
  const nextView = viewName === 'more' || viewName === 'assistant' ? viewName : 'home';
  const changed = nextView !== state.currentMainView;
  state.currentMainView = nextView;
  const tabPairs: Array<[string, 'home' | 'assistant' | 'more']> = [
    ['tabHome', 'home'],
    ['tabAssistant', 'assistant'],
    ['tabMore', 'more'],
  ];
  tabPairs.forEach(([id, v]) => {
    const el = $(id);
    if (!el) return;
    const isAct = state.currentMainView === v;
    el.classList.toggle('active', isAct);
    if (isAct) el.setAttribute('aria-current', 'page');
    else el.removeAttribute('aria-current');
  });
  updateTabGlider(changed);
  if (changed) {
    hapticTick(8);
    if (viewEnterTimer) clearTimeout(viewEnterTimer);
    $('assistantPage')?.classList.toggle('is-entering', state.currentMainView === 'assistant');
    $('morePage')?.classList.toggle('is-entering', state.currentMainView === 'more');
    viewEnterTimer = setTimeout(() => {
      viewEnterTimer = null;
      $('assistantPage')?.classList.remove('is-entering');
      $('morePage')?.classList.remove('is-entering');
    }, 340);
  }

  if (state.currentMainView === 'more' || state.currentMainView === 'assistant') {
    const searchBar = $('inChatSearchBar');
    const searchInp = $('inChatSearchInput') as HTMLInputElement | null;
    if (searchBar && searchBar.classList.contains('show')) {
      searchBar.classList.remove('show');
      if (searchInp) searchInp.value = '';
      actions.clearInChatSearchHighlights();
    }
  }
  if (state.currentMainView === 'assistant') {
    renderAssistantHub();
    actions.requestMissionControlInspect();
  } else if (state.currentMainView === 'more') {
    const moreInp = $('moreSearchInput') as HTMLInputElement | null;
    renderMoreBentoGrid(moreInp ? moreInp.value : '');
    if (!state.latestWsData) {
      safeWsSend({ type: 'workspace_inspect', rel_dir: '' });
    }
  }
  refreshHeaderSubtitle();
  syncDrawerNavHighlight();
  syncAppChromeState();
  const tb = $('topbar');
  if (tb) {
    let scTop = 0;
    if (state.currentMainView === 'assistant' && $('assistantPage')) scTop = $('assistantPage')!.scrollTop;
    else if (state.currentMainView === 'more' && $('morePage')) scTop = $('morePage')!.scrollTop;
    else if ($('chatScroll')) scTop = $('chatScroll')!.scrollTop;
    tb.classList.toggle('is-scrolled', scTop > 12);
  }
}

export function renderMoreBentoGrid(filterText = ''): void {
  const grid = $('moreGrid');
  const resBox = $('moreSearchResults');
  if (!grid) return;
  const q = String(filterText || '').trim().toLowerCase();
  grid.innerHTML = '';

  const matchedMods = BENTO_MODULES.filter(
    (m) => !q || m.title.toLowerCase().includes(q) || (m.sub || '').toLowerCase().includes(q) || m.key.includes(q)
  );
  matchedMods.forEach((mod, idx) => {
    const card = document.createElement('button');
    card.type = 'button';
    card.className = 'more-card';
    card.style.setProperty('--stagger', String(idx));

    const topWrap = document.createElement('div');
    topWrap.style.width = '100%';
    const topRow = document.createElement('div');
    topRow.className = 'more-card-top';
    const tSpan = document.createElement('span');
    tSpan.textContent = mod.title;
    topRow.appendChild(tSpan);

    const cnt = mod.countFn ? mod.countFn() : '';
    if (cnt) {
      const cTag = document.createElement('span');
      cTag.className = 'more-count-tag';
      cTag.textContent = cnt;
      topRow.appendChild(cTag);
    }
    topWrap.appendChild(topRow);
    if (mod.sub) {
      const subEl = document.createElement('div');
      subEl.className = 'more-card-sub';
      subEl.textContent = mod.sub;
      topWrap.appendChild(subEl);
    }

    const ico = document.createElement('span');
    ico.className = 'mc-ico';
    ico.innerHTML = mod.icoSvg;

    card.appendChild(topWrap);
    card.appendChild(ico);
    card.addEventListener('click', () => mod.run());
    grid.appendChild(card);
  });

  const ecoSec = $('moreEcoSection');
  if (ecoSec) {
    ecoSec.innerHTML = '';
    const toolList = buildSecondaryToolRows('more');
    const keptRows = Array.from(toolList.children).filter((rowEl) => {
      if (!q) return true;
      return (rowEl.textContent || '').toLowerCase().includes(q) || 'super teams cleaner 清理 群聊'.includes(q);
    });
    if (keptRows.length > 0) {
      const lbl = document.createElement('div');
      lbl.className = 'more-eco-label';
      lbl.textContent = '协同与空间';
      const filteredList = document.createElement('div');
      filteredList.className = 'ai-tool-list';
      keptRows.forEach((r) => filteredList.appendChild(r));
      ecoSec.appendChild(lbl);
      ecoSec.appendChild(filteredList);
    }
  }

  if (resBox) {
    resBox.innerHTML = '';
    if (q) {
      const hitConvs = state.allConvItems
        .filter((it) => `${it.title || ''} ${it.preview || ''} ${it.workspace || ''}`.toLowerCase().includes(q))
        .slice(0, 8);
      if (hitConvs.length) {
        resBox.classList.add('show');
        const lbl = document.createElement('div');
        lbl.className = 'conv-group-label';
        lbl.textContent = `匹配的会话 (${hitConvs.length})`;
        resBox.appendChild(lbl);
        hitConvs.forEach((it) => {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = 'file-row';
          const left = document.createElement('span');
          left.style.cssText = 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap';
          left.textContent = it.title || '未命名会话';
          const right = document.createElement('span');
          right.className = it.store === 'codex' ? 'conv-tag codex' : 'conv-tag ide';
          right.textContent = storeDisplayName(it.store);
          b.appendChild(left);
          b.appendChild(right);
          b.onclick = () => {
            setMainView('home');
            openConversationOrQueue(it.conversation_id, it.store);
          };
          resBox.appendChild(b);
        });
      } else {
        resBox.classList.remove('show');
      }
    } else {
      resBox.classList.remove('show');
    }
  }
}

export function isConvAttention(it: ConvItem | null | undefined): boolean {
  if (!it) return false;
  if (it.running) return true;
  const slotCand = `${it.store}:${it.conversation_id}`;
  if (state.slotsOverview.running.some((r) => r.slot === slotCand || r.conversation_id === it.conversation_id)) return true;
  if (state.slotsOverview.unread.some((u) => u.slot === slotCand || u.conversation_id === it.conversation_id)) return true;
  return false;
}

export function updateConvCounts(): void {
  const nAll = state.allConvItems.length;
  const nAct = state.allConvItems.filter((x) => isConvAttention(x) || state.pinnedConvIds.has(x.conversation_id)).length;
  const nIde = state.allConvItems.filter((x) => x.store === 'ide').length;
  const nCodex = state.allConvItems.filter((x) => x.store === 'codex').length;
  const nDsh = state.allConvItems.filter((x) => x.store === 'dsh').length;
  const nWb = state.allConvItems.filter((x) => x.store === 'workbuddy').length;
  const nEco = state.allConvItems.filter((x) => !['ide', 'codex', 'cli', 'dsh', 'workbuddy'].includes(x.store)).length;
  const nCli = state.allConvItems.filter((x) => x.store === 'cli').length;

  if ($('cntAll')) $('cntAll')!.textContent = nAll ? `(${nAll})` : '';
  if ($('cntActive')) $('cntActive')!.textContent = nAct ? `(${nAct})` : '';
  if ($('cntIde')) $('cntIde')!.textContent = nIde ? `(${nIde})` : '';
  if ($('cntCodex')) $('cntCodex')!.textContent = nCodex ? `(${nCodex})` : '';
  if ($('cntDsh')) $('cntDsh')!.textContent = nDsh ? `(${nDsh})` : '';
  if ($('cntWb')) $('cntWb')!.textContent = nWb ? `(${nWb})` : '';
  if ($('cntEco')) $('cntEco')!.textContent = nEco ? `(${nEco})` : '';
  if ($('cntCli')) $('cntCli')!.textContent = nCli ? `(${nCli})` : '';
  if ($('fltCodexBtn')) $('fltCodexBtn')!.style.display = 'inline-block';
  if ($('fltDshBtn')) $('fltDshBtn')!.style.display = nDsh > 0 || findAgentSpec('dsh')?.configured ? 'inline-block' : 'none';
  if ($('fltWbBtn')) $('fltWbBtn')!.style.display = nWb > 0 || findAgentSpec('workbuddy')?.configured ? 'inline-block' : 'none';
  if ($('fltEcoBtn')) $('fltEcoBtn')!.style.display = nEco > 0 ? 'inline-block' : 'none';
  if ($('drawerAgyCnt')) {
    $('drawerAgyCnt')!.textContent = nIde > 0 ? String(nIde) : '';
    $('drawerAgyCnt')!.style.display = nIde > 0 ? 'inline-block' : 'none';
  }
  if ($('drawerCodexCnt')) {
    $('drawerCodexCnt')!.textContent = nCodex > 0 ? String(nCodex) : '';
    $('drawerCodexCnt')!.style.display = nCodex > 0 ? 'inline-block' : 'none';
  }
}

export function renderActiveSlotsBanner(): void {
  const banner = $('activeSlotsBanner');
  if (!banner) return;
  const otherRunning = (state.slotsOverview.running || []).filter((r) => r && r.slot !== state.activeSlot);
  const otherUnread = (state.slotsOverview.unread || []).filter(
    (u) => u && u.slot !== state.activeSlot && !otherRunning.some((r) => r.slot === u.slot)
  );
  if (!otherRunning.length && !otherUnread.length) {
    banner.hidden = true;
    banner.innerHTML = '';
    return;
  }
  banner.hidden = false;
  banner.innerHTML = '';
  const frag = document.createDocumentFragment();
  otherRunning.slice(0, 3).forEach((r) => {
    const chip = document.createElement('button');
    chip.type = 'button';
    chip.className = 'active-slot-chip is-running';
    const label = r.title || storeDisplayName(r.store || '') || '后台会话';
    chip.innerHTML = `<span class="active-slot-dot running"></span><span class="active-slot-lbl">${escapeHtml(label)}</span><span class="active-slot-tag">运行中 ›</span>`;
    chip.onclick = () => {
      if (r.conversation_id) {
        openConversationOrQueue(r.conversation_id, r.store || 'auto');
      } else {
        openDrawer();
      }
    };
    frag.appendChild(chip);
  });
  otherUnread.slice(0, 2).forEach((u) => {
    const chip = document.createElement('button');
    chip.type = 'button';
    chip.className = 'active-slot-chip is-unread';
    const label = u.title || storeDisplayName(u.store || '') || '新回复';
    chip.innerHTML = `<span class="active-slot-dot unread"></span><span class="active-slot-lbl">${escapeHtml(label)}</span><span class="active-slot-tag">新回复 ›</span>`;
    chip.onclick = () => {
      if (u.conversation_id) {
        openConversationOrQueue(u.conversation_id, u.store || 'auto');
      } else {
        openDrawer();
      }
    };
    frag.appendChild(chip);
  });
  banner.appendChild(frag);
}

export function applySlotsOverview(ov: SlotsOverview): void {
  if (!ov || typeof ov !== 'object') return;
  state.slotsOverview = {
    running: Array.isArray(ov.running) ? ov.running : [],
    unread: Array.isArray(ov.unread) ? ov.unread : [],
  };
  const bgRunning = state.slotsOverview.running.filter((r) => r.slot !== state.activeSlot).length;
  const unreadCnt = state.slotsOverview.unread.length;
  const totalAttn = bgRunning + unreadCnt;
  const badge = $('activityBadge');
  if (badge) {
    if (totalAttn > 0) {
      badge.textContent = String(totalAttn);
      badge.style.display = 'inline-flex';
    } else {
      badge.style.display = 'none';
    }
  }
  renderActiveSlotsBanner();
  updateConvCounts();
  if ($('sidebarDrawer')?.classList.contains('show')) renderConvList();
}

export function renderWorkspaceChips(workspaces: string[], currentWs: string): void {
  const box = $('wsChips');
  if (!box) return;
  box.innerHTML = '';
  workspaces.forEach((w) => {
    const name = w.split(/[\\/]/).pop() || w;
    const b = document.createElement('button');
    b.className = 'pill-btn' + (w === currentWs ? ' is-active' : '');
    b.textContent = name;
    b.title = w;
    b.onclick = () => startNewConversation(w);
    box.appendChild(b);
  });
}

function togglePinConv(cid: string): void {
  if (!cid) return;
  if (state.pinnedConvIds.has(cid)) state.pinnedConvIds.delete(cid);
  else state.pinnedConvIds.add(cid);
  if (state.activeHostId) {
    saveHostPinnedConvs(state.activeHostId, state.pinnedConvIds);
  } else {
    try {
      localStorage.setItem('stayy_pinned_convs_v1', JSON.stringify(Array.from(state.pinnedConvIds)));
    } catch {
      // Ignore
    }
  }
  renderConvList();
}

export function renderDrawerProjects(): void {
  const box = $('drawerProjectsBox');
  if (!box) return;
  const wsCounts = new Map<string, number>();
  state.allConvItems.forEach((it) => {
    const w = (it.workspace || '').trim();
    if (!w) return;
    wsCounts.set(w, (wsCounts.get(w) || 0) + 1);
  });
  const topProjects = Array.from(wsCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4);
  if (!topProjects.length) {
    box.style.display = 'none';
    return;
  }
  box.style.display = 'flex';
  box.innerHTML = '<div class="conv-group-label" style="padding-top:2px">项目工作区</div>';
  topProjects.forEach(([wsFull, cnt]) => {
    const shortName = wsFull.split(/[\\/]/).pop() || wsFull;
    const row = document.createElement('div');
    row.className = 'proj-folder-row' + (state.activeProjectFilter === wsFull ? ' active' : '');
    const left = document.createElement('span');
    left.style.cssText = 'display:inline-flex;align-items:center;gap:6px;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap';
    const icoSpan = document.createElement('span');
    icoSpan.innerHTML = svgIcon('folder', 13);
    const nameSpan = document.createElement('span');
    nameSpan.textContent = shortName;
    left.appendChild(icoSpan);
    left.appendChild(nameSpan);
    const right = document.createElement('span');
    right.style.cssText = 'font-size:11.5px;color:var(--text-muted);flex-shrink:0';
    right.textContent = state.activeProjectFilter === wsFull ? '✕ 取消筛选' : String(cnt);
    row.appendChild(left);
    row.appendChild(right);
    row.onclick = () => {
      state.activeProjectFilter = state.activeProjectFilter === wsFull ? '' : wsFull;
      renderDrawerProjects();
      renderConvList();
    };
    box.appendChild(row);
  });
}

export function updateDrawerFadeMask(): void {
  const listEl = $('convList');
  const fade = $('drawerBottomFade');
  if (!listEl || !fade) return;
  const atEnd = listEl.scrollHeight - listEl.scrollTop - listEl.clientHeight < 16;
  fade.classList.toggle('at-end', atEnd);
}

export function renderConvList(): void {
  const listEl = $('convList');
  if (!listEl) return;
  const q = state.convQuery.trim().toLowerCase();

  if (state.drawerMode === 'teams') {
    const projBox = $('drawerProjectsBox');
    if (projBox) projBox.style.display = 'none';
    const stState = state.superTeamsState;
    const rawChats = Array.isArray(stState?.chats) ? stState!.chats : [];
    const filteredTeams = rawChats
      .filter((c) => {
        if (!q) return true;
        const hay = `${c.name || ''} ${c.lastPreview || ''} ${c.workspaceLabel || ''}`.toLowerCase();
        return hay.includes(q);
      })
      .sort((a, b) => {
        const pa = a.pinned ? 1 : 0;
        const pb = b.pinned ? 1 : 0;
        if (pa !== pb) return pb - pa;
        return (Number(b.updatedAt) || 0) - (Number(a.updatedAt) || 0);
      });

    listEl.innerHTML = '';
    if (!filteredTeams.length) {
      const emptyBox = document.createElement('div');
      emptyBox.style.cssText =
        'text-align:center;color:var(--text-muted);padding:24px 12px;font-size:13px;display:flex;flex-direction:column;align-items:center;gap:12px';
      const emptyMsg = document.createElement('span');
      const wsOnline = Boolean(state.ws && state.ws.readyState === 1);
      const stSupported = !state.serverCapabilities || Boolean(state.serverCapabilities.super_teams?.enabled);
      if (!stSupported) {
        emptyMsg.textContent = '当前电脑端网关暂不支持内置团队群聊';
      } else if (!stState && !wsOnline) {
        emptyMsg.textContent = '尚未连接电脑端网关，连接后自动同步团队群聊';
      } else if (stState && stState.ok === false) {
        emptyMsg.textContent = stState.message || '内置团队群聊引擎暂不可用';
      } else if (stState) {
        emptyMsg.textContent = q ? '暂无匹配的团队群聊' : '暂无团队群聊会话';
      } else {
        emptyMsg.textContent = '正在加载内置团队群聊...';
      }
      emptyBox.appendChild(emptyMsg);
      if (stSupported && (stState?.online || wsOnline)) {
        const createBtn = document.createElement('button');
        createBtn.type = 'button';
        createBtn.className = 'pill-btn is-primary';
        createBtn.style.cssText = 'padding:7px 14px';
        createBtn.textContent = '+ 新建团队群聊';
        createBtn.onclick = () => {
          closeDrawer();
          actions.openSuperTeamsChat('', true);
        };
        emptyBox.appendChild(createBtn);
      }
      listEl.appendChild(emptyBox);
      updateDrawerFadeMask();
      return;
    }

    let lastGrp = '';
    filteredTeams.forEach((chat) => {
      const grp = chat.type === 'group' ? '协同群聊' : '成员私聊';
      if (grp !== lastGrp) {
        lastGrp = grp;
        const gEl = document.createElement('div');
        gEl.className = 'conv-group-label';
        gEl.textContent = grp;
        listEl.appendChild(gEl);
      }
      const item = document.createElement('div');
      item.className = 'conv-item is-team-conv' + (chat.id === state.superTeamsActiveChatId ? ' active' : '');
      item.dataset.stChatId = chat.id;
      item.tabIndex = 0;
      item.setAttribute('role', 'button');

      const topDiv = document.createElement('div');
      topDiv.className = 'conv-item-top';
      const leftWrap = document.createElement('div');
      leftWrap.style.cssText = 'display:flex;align-items:center;gap:7px;min-width:0;flex:1';
      if (chat.busy) {
        const dot = document.createElement('span');
        dot.className = 'unread-dot';
        dot.title = '讨论进行中';
        leftWrap.appendChild(dot);
      }
      const titleDiv = document.createElement('div');
      titleDiv.className = 'conv-item-title';
      titleDiv.textContent = chat.name || '未命名群聊';
      leftWrap.appendChild(titleDiv);

      const rightWrap = document.createElement('div');
      rightWrap.style.cssText = 'display:flex;align-items:center;gap:5px;flex-shrink:0';
      const unreadNum = Number(chat.unread || 0);
      if (unreadNum > 0) {
        const uBadge = document.createElement('span');
        uBadge.className = 'drawer-team-unread';
        uBadge.textContent = unreadNum > 99 ? '99+' : String(unreadNum);
        uBadge.title = `${unreadNum} 条未读消息`;
        rightWrap.appendChild(uBadge);
      }
      if (chat.busy) {
        const rTag = document.createElement('span');
        rTag.className = 'conv-tag run';
        rTag.textContent = '讨论中';
        rightWrap.appendChild(rTag);
      } else {
        const sTag = document.createElement('span');
        sTag.className = chat.type === 'group' ? 'conv-tag codex' : 'conv-tag';
        sTag.textContent = chat.type === 'group' ? `${(chat.memberIds || []).length} 成员` : '私聊';
        rightWrap.appendChild(sTag);
      }
      topDiv.appendChild(leftWrap);
      topDiv.appendChild(rightWrap);
      item.appendChild(topDiv);

      if (chat.lastPreview) {
        const prev = document.createElement('div');
        prev.className = 'drawer-team-preview';
        prev.textContent = chat.lastPreview;
        item.appendChild(prev);
      }
      const openTeamChat = () => {
        closeDrawer();
        actions.openSuperTeamsChat(chat.id, false);
      };
      item.onclick = openTeamChat;
      item.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          openTeamChat();
        }
      });
      listEl.appendChild(item);
    });
    requestAnimationFrame(updateDrawerFadeMask);
    return;
  }

  renderDrawerProjects();
  const filtered = state.allConvItems.filter((it) => {
    if (state.activeProjectFilter && it.workspace !== state.activeProjectFilter) return false;
    if (state.convFilter === 'active') {
      if (!isConvAttention(it) && !state.pinnedConvIds.has(it.conversation_id)) return false;
    } else if (state.convFilter === 'eco_other') {
      if (['ide', 'codex', 'cli', 'dsh', 'workbuddy'].includes(it.store)) return false;
    } else if (state.convFilter !== 'all' && it.store !== state.convFilter) {
      return false;
    }
    if (!q) return true;
    const hay = `${it.title || ''} ${it.preview || ''} ${it.workspace || ''}`.toLowerCase();
    return hay.includes(q);
  });
  filtered.sort((a, b) => {
    const pa = state.pinnedConvIds.has(a.conversation_id) ? 1 : 0;
    const pb = state.pinnedConvIds.has(b.conversation_id) ? 1 : 0;
    if (pa !== pb) return pb - pa;
    return (Number(b.updated_ms) || 0) - (Number(a.updated_ms) || 0);
  });

  if (!filtered.length) {
    listEl.innerHTML = '';
    const emptyBox = document.createElement('div');
    emptyBox.style.cssText =
      'text-align:center;color:var(--text-muted);padding:24px 12px;font-size:13px;display:flex;flex-direction:column;align-items:center;gap:12px';
    const emptyMsg = document.createElement('span');
    emptyMsg.textContent =
      state.convFilter === 'ide'
        ? '暂无 Antigravity 电脑端会话'
        : state.convFilter === 'codex'
          ? '暂无 Codex 电脑端会话'
          : '暂无匹配的聊天记录';
    emptyBox.appendChild(emptyMsg);
    if (state.convFilter === 'ide' || state.convFilter === 'codex') {
      const ctaBtn = document.createElement('button');
      ctaBtn.type = 'button';
      ctaBtn.className = 'pill-btn is-primary';
      ctaBtn.style.cssText = 'padding:7px 14px';
      ctaBtn.textContent = state.convFilter === 'codex' ? '+ 新建 Codex 会话' : '+ 新建 Antigravity 会话';
      ctaBtn.onclick = () => startNewConversation('', state.convFilter, true);
      emptyBox.appendChild(ctaBtn);
    }
    listEl.appendChild(emptyBox);
    updateDrawerFadeMask();
    return;
  }

  listEl.innerHTML = '';
  const showFilterBadges = Boolean($('drawerFilterBox')?.classList.contains('show'));
  const defaultGrpLabel =
    state.convFilter === 'ide'
      ? `Antigravity 电脑端 (${filtered.length})`
      : state.convFilter === 'codex'
        ? `Codex 电脑端 (${filtered.length})`
        : '聊天';
  let lastGroup = '';
  filtered.forEach((it) => {
    const isPinned = state.pinnedConvIds.has(it.conversation_id);
    const grp = isPinned ? '置顶' : defaultGrpLabel;
    if (grp !== lastGroup) {
      lastGroup = grp;
      const gEl = document.createElement('div');
      gEl.className = 'conv-group-label';
      gEl.textContent = grp;
      listEl.appendChild(gEl);
    }

    const btn = document.createElement('div');
    btn.className = 'conv-item' + (it.conversation_id === state.activeConvId ? ' active' : '');
    btn.dataset.cid = it.conversation_id || '';
    btn.tabIndex = 0;
    btn.setAttribute('role', 'button');

    const slotCand = `${it.store}:${it.conversation_id}`;
    const isUnread = state.slotsOverview.unread.some(
      (u) => u.slot === slotCand || u.conversation_id === it.conversation_id
    );
    const isRun =
      it.running ||
      state.slotsOverview.running.some((r) => r.slot === slotCand || r.conversation_id === it.conversation_id);

    const topDiv = document.createElement('div');
    topDiv.className = 'conv-item-top';

    const leftWrap = document.createElement('div');
    leftWrap.style.cssText = 'display:flex;align-items:center;gap:7px;min-width:0;flex:1';
    if (isRun || isUnread) {
      const dot = document.createElement('span');
      dot.className = 'unread-dot';
      dot.title = isRun ? '运行中' : '有新完成回复';
      leftWrap.appendChild(dot);
    }
    const titleDiv = document.createElement('div');
    titleDiv.className = 'conv-item-title';
    titleDiv.textContent = it.title || '未命名对话';
    leftWrap.appendChild(titleDiv);

    const rightWrap = document.createElement('div');
    rightWrap.style.cssText = 'display:flex;align-items:center;gap:5px;flex-shrink:0';
    if (isRun) {
      const rTag = document.createElement('span');
      rTag.className = 'conv-tag run';
      rTag.textContent = '运行中';
      rightWrap.appendChild(rTag);
    } else if (showFilterBadges || it.store !== 'ide') {
      const sTag = document.createElement('span');
      sTag.className = it.store === 'codex' ? 'conv-tag codex' : 'conv-tag';
      const tagMap: Record<string, string> = {
        ide: 'PC',
        codex: 'Codex',
        cli: '远程',
        dsh: 'DSH',
        workbuddy: 'WB',
        copilot: 'Copilot',
        doubao_api: '豆包',
        deepseek_api: 'DS API',
        ollama: 'Ollama',
      };
      sTag.textContent = tagMap[it.store] || it.source_label || it.store;
      rightWrap.appendChild(sTag);
    }

    const starBtn = document.createElement('button');
    starBtn.type = 'button';
    starBtn.className = 'pin-star-btn' + (isPinned ? ' pinned' : '');
    starBtn.style.opacity = isPinned ? '0.95' : '0.32';
    starBtn.title = isPinned ? '取消置顶' : '置顶会话';
    starBtn.textContent = isPinned ? '★' : '☆';
    starBtn.onclick = (ev) => {
      ev.stopPropagation();
      togglePinConv(it.conversation_id);
    };
    rightWrap.appendChild(starBtn);

    topDiv.appendChild(leftWrap);
    topDiv.appendChild(rightWrap);
    btn.appendChild(topDiv);

    btn.onclick = () => {
      openConversationOrQueue(it.conversation_id, it.store);
    };
    btn.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        openConversationOrQueue(it.conversation_id, it.store);
      }
    });
    listEl.appendChild(btn);
  });
  requestAnimationFrame(updateDrawerFadeMask);
}

export function initNavigationBindings(): void {
  $('menuBtn')?.addEventListener('click', openDrawer);
  $('drawerBackdrop')?.addEventListener('click', closeDrawer);
  $('cmdPaletteBtn')?.addEventListener('click', () => actions.openCommandPalette());

  document.querySelectorAll('#themeSegGroup .seg-opt[data-theme-opt]').forEach((el) => {
    const btn = el as HTMLElement;
    btn.onclick = () => {
      const val = (btn.dataset.themeOpt || 'obsidian') as ThemeMode;
      setThemePreference(val);
    };
  });
  document.querySelectorAll('#densitySegGroup .seg-opt[data-density-opt]').forEach((el) => {
    const btn = el as HTMLElement;
    btn.onclick = () => {
      const val = (btn.dataset.densityOpt || 'standard') as DensityMode;
      setDensityPreference(val);
    };
  });

  $('topSettingsBtn')?.addEventListener('click', openSettingsModal);
  $('drawerSettingsBtn')?.addEventListener('click', openSettingsModal);
  $('closeSettingsBtn')?.addEventListener('click', () => $('settingsModal')?.classList.remove('show'));
  $('setOpenModelBtn')?.addEventListener('click', () => {
    actions.closeConflictingMainSheets('modelModal');
    $('modelModal')?.classList.add('show');
  });
  $('setOpenNewWsBtn')?.addEventListener('click', () => {
    actions.closeConflictingMainSheets('wsPickerModal');
    requestConversationsListIfStale(false);
    $('wsPickerModal')?.classList.add('show');
  });
  $('setOpenSysBtn')?.addEventListener('click', () => {
    $('settingsModal')?.classList.remove('show');
    actions.openWsModal('sys');
  });
  $('setCleanCacheBtn')?.addEventListener('click', () => {
    $('settingsModal')?.classList.remove('show');
    setMainView('home');
    actions.sendChat('/clean');
  });
  $('setOpenAiCleanerBtn')?.addEventListener('click', () => {
    $('settingsModal')?.classList.remove('show');
    actions.openAiCleanerModal();
  });
  $('setResetTokenBtn')?.addEventListener('click', () => {
    $('settingsModal')?.classList.remove('show');
    const tokInp = $('tokenInput') as HTMLInputElement | null;
    if (tokInp) tokInp.value = '';
    actions.showTokenLoginModal('重新输入或更换访问密钥（WEB_ACCESS_TOKEN）：');
  });

  let pendingProbedHost: { hostId: string; hostLabel: string; endpoints: HostEndpoints } | null = null;
  const resetPendingProbe = () => {
    pendingProbedHost = null;
  };
  const collectFormEndpoints = (): { candidates: ConnectionCandidate[]; endpoints: HostEndpoints } => {
    const tsRaw = (($('hostTailscaleInput') as HTMLInputElement | null)?.value || '').trim();
    const namedRaw = (($('hostNamedInput') as HTMLInputElement | null)?.value || '').trim();
    const ep: HostEndpoints = {};
    const cands: ConnectionCandidate[] = [];
    for (const [raw, defaultHint] of [
      [tsRaw, 'tailscale'] as const,
      [namedRaw, 'named_tunnel'] as const,
    ]) {
      if (!raw) continue;
      const norm = normalizeEndpointOrigin(raw);
      if (!norm) continue;
      const kind = classifyEndpointKind(norm, defaultHint);
      cands.push({ origin: norm, kind });
      if (kind === 'tailscale') ep.tailscaleUrl = norm;
      else if (kind === 'named_tunnel') ep.namedTunnelUrl = norm;
      else if (kind === 'tunnel') ep.tunnelUrl = norm;
      else if (kind === 'lan') ep.lanUrl = norm;
      else ep.directUrl = norm;
    }
    return { candidates: cands.length ? cands : collectHostCandidates(ep), endpoints: ep };
  };

  const runZeroCredHostProbe = async () => {
    const resBox = $('hostProbeResult');
    const { candidates, endpoints } = collectFormEndpoints();
    if (!candidates.length) {
      if (resBox) {
        resBox.style.display = 'block';
        resBox.className = 'host-probe-result err';
        resBox.textContent = '请至少填写一个有效的 Tailscale HTTPS 或域名/局域网地址';
      }
      return null;
    }
    if (resBox) {
      resBox.style.display = 'block';
      resBox.className = 'host-probe-result';
      resBox.textContent = '正在零凭据探测对端主机身份...';
    }
    try {
      const resolution = await resolveTwoPhaseEndpoint({ candidates, timeoutMs: 4000 });
      const label = resolution.winner.hostLabel || `Host (${resolution.winner.hostId.slice(0, 6)})`;
      pendingProbedHost = {
        hostId: resolution.winner.hostId,
        hostLabel: label,
        endpoints,
      };
      if (resBox) {
        resBox.className = 'host-probe-result ok';
        resBox.textContent = `✓ 已验明主机：${label} (ID: ${resolution.winner.hostId.slice(0, 8)} · ${resolution.winner.rttMs}ms)`;
      }
      return pendingProbedHost;
    } catch (err: unknown) {
      const msg = String((err && typeof err === 'object' && 'message' in err ? (err as Error).message : err) || '');
      pendingProbedHost = null;
      if (resBox) {
        resBox.className = 'host-probe-result err';
        resBox.textContent =
          msg === 'MIXED_CONTENT_BLOCKED'
            ? 'HTTPS 页面下禁止探测明文 HTTP 地址'
            : '零凭据探测未连通，请检查地址与跨域 ALLOWED_ORIGINS 配置';
      }
      return null;
    }
  };

  $('addHostToggleBtn')?.addEventListener('click', () => {
    $('addHostForm')?.classList.toggle('show');
  });
  $('hostTailscaleInput')?.addEventListener('input', resetPendingProbe);
  $('hostNamedInput')?.addEventListener('input', resetPendingProbe);
  $('hostProbeBtn')?.addEventListener('click', () => {
    void runZeroCredHostProbe();
  });
  let hostSaveBusy = false;
  $('hostSaveBtn')?.addEventListener('click', async () => {
    if (hostSaveBusy) return;
    hostSaveBusy = true;
    const saveBtn = $('hostSaveBtn') as HTMLButtonElement | null;
    const probeBtn = $('hostProbeBtn') as HTMLButtonElement | null;
    if (saveBtn) saveBtn.disabled = true;
    if (probeBtn) probeBtn.disabled = true;
    try {
      const probed = pendingProbedHost || (await runZeroCredHostProbe());
      if (!probed) return;
      const labelInp = $('hostLabelInput') as HTMLInputElement | null;
      const tokInp = $('hostTokenInput') as HTMLInputElement | null;
      const tsInp = $('hostTailscaleInput') as HTMLInputElement | null;
      const namedInp = $('hostNamedInput') as HTMLInputElement | null;
      const resBox = $('hostProbeResult');
      const chosenLabel = (labelInp?.value || '').trim() || probed.hostLabel;
      const tokVal = (tokInp?.value || '').trim();
      upsertHostProfile(
        {
          hostId: probed.hostId,
          hostLabel: chosenLabel,
          ...(tokVal ? { token: tokVal } : {}),
          endpoints: probed.endpoints,
        },
        false
      );
      if (tokInp) tokInp.value = '';
      if (labelInp) labelInp.value = '';
      if (tsInp) tsInp.value = '';
      if (namedInp) namedInp.value = '';
      if (resBox) {
        resBox.style.display = 'none';
        resBox.textContent = '';
      }
      pendingProbedHost = null;
      $('addHostForm')?.classList.remove('show');
      renderHostSwitcher();
      actions.switchActiveHost(probed.hostId);
    } finally {
      hostSaveBusy = false;
      if (saveBtn) saveBtn.disabled = false;
      if (probeBtn) probeBtn.disabled = false;
    }
  });
  $('topWaveBtn')?.addEventListener('click', () => actions.openDesktopModal());

  document.querySelectorAll('.new-target-tab').forEach((btn) => {
    const b = btn as HTMLElement;
    b.onclick = () => {
      state.newChatTarget = b.dataset.t || 'ide';
      document.querySelectorAll('.new-target-tab').forEach((x) => x.classList.toggle('active', x === b));
    };
  });

  $('newChatTopBtn')?.addEventListener('click', () => {
    startNewConversation('', state.activeConvStore || state.newChatTarget || 'ide', true);
  });
  $('drawerNewChatBtn')?.addEventListener('click', () => {
    if (state.drawerMode === 'teams') {
      closeDrawer();
      actions.openSuperTeamsChat('', true);
      return;
    }
    const preferred =
      state.convFilter === 'codex'
        ? 'codex'
        : state.convFilter === 'ide'
          ? 'ide'
          : state.newChatTarget || 'ide';
    startNewConversation('', preferred, true);
  });

  $('tabHome')?.addEventListener('click', () => {
    const inConv = state.renderedIds.size > 0 || state.isStreaming || Boolean(state.optimisticWaitRowId);
    if (state.currentMainView !== 'home' && inConv) {
      closeDrawer();
      setMainView('home');
    } else {
      enterHomeView();
    }
  });
  $('tabAssistant')?.addEventListener('click', () => {
    closeDrawer();
    setMainView(state.currentMainView === 'assistant' ? 'home' : 'assistant');
  });
  $('tabMore')?.addEventListener('click', () => {
    closeDrawer();
    setMainView(state.currentMainView === 'more' ? 'home' : 'more');
  });

  $('drawerNavHome')?.addEventListener('click', () => {
    state.drawerMode = 'single';
    enterHomeView();
  });
  $('drawerNavAgy')?.addEventListener('click', () => {
    state.drawerMode = 'single';
    activateEngineEntry('ide', true);
  });
  $('drawerNavCodex')?.addEventListener('click', () => {
    state.drawerMode = 'single';
    activateEngineEntry('codex', true);
  });
  $('drawerNavAssistant')?.addEventListener('click', () => {
    closeDrawer();
    setMainView('assistant');
  });
  $('drawerNavTeams')?.addEventListener('click', () => {
    closeDrawer();
    actions.openSuperTeamsModal();
  });
  $('drawerNavCleaner')?.addEventListener('click', () => {
    closeDrawer();
    actions.openAiCleanerModal();
  });
  $('drawerNavMore')?.addEventListener('click', () => {
    closeDrawer();
    setMainView('more');
  });
  $('drawerModeSingleBtn')?.addEventListener('click', () => setDrawerMode('single'));
  $('drawerModeTeamsBtn')?.addEventListener('click', () => setDrawerMode('teams'));
  $('drawerModeSeg')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowRight' || ev.key === 'ArrowLeft') {
      ev.preventDefault();
      const nextMode = state.drawerMode === 'teams' ? 'single' : 'teams';
      setDrawerMode(nextMode);
      $(nextMode === 'teams' ? 'drawerModeTeamsBtn' : 'drawerModeSingleBtn')?.focus();
    }
  });

  $('drawerSearchToggleBtn')?.addEventListener('click', () => {
    const box = $('drawerFilterBox');
    if (!box) return;
    const open = !box.classList.contains('show');
    box.classList.toggle('show', open);
    $('sidebarDrawer')?.classList.toggle('has-filter', open);
    $('drawerSearchToggleBtn')?.classList.toggle('active', open);
    if (open) ($('convSearchInput') as HTMLInputElement | null)?.focus();
  });

  $('moreSearchInput')?.addEventListener('input', (e) => {
    renderMoreBentoGrid((e.target as HTMLInputElement).value);
  });
  $('moreClearOrVoiceBtn')?.addEventListener('click', () => {
    const inp = $('moreSearchInput') as HTMLInputElement | null;
    if (!inp) return;
    if (inp.value) {
      inp.value = '';
      renderMoreBentoGrid('');
    } else {
      inp.focus();
    }
  });

  $('closeWsPickerBtn')?.addEventListener('click', () => $('wsPickerModal')?.classList.remove('show'));
  $('confirmNewChatBtn')?.addEventListener('click', () => {
    const inp = $('customWsInput') as HTMLInputElement | null;
    startNewConversation(inp ? inp.value.trim() : '', state.newChatTarget);
  });

  $('convList')?.addEventListener('scroll', updateDrawerFadeMask, { passive: true });
  $('convSearchInput')?.addEventListener('input', (e) => {
    state.convQuery = (e.target as HTMLInputElement).value || '';
    renderConvList();
  });

  // Strictly scope `.drawer-tab[data-f]` so `.new-target-tab` onclick handlers are never overwritten!
  document.querySelectorAll('.drawer-tab[data-f]').forEach((tb) => {
    const el = tb as HTMLElement;
    el.onclick = () => {
      state.convFilter = el.dataset.f || 'all';
      if (state.convFilter === 'ide' || state.convFilter === 'codex') {
        state.newChatTarget = state.convFilter;
        document.querySelectorAll('.new-target-tab').forEach((x) => {
          x.classList.toggle('active', (x as HTMLElement).dataset.t === state.convFilter);
        });
      }
      document.querySelectorAll('.drawer-tab[data-f]').forEach((x) => x.classList.toggle('active', x === el));
      syncDrawerNavHighlight();
      renderConvList();
    };
  });
}
