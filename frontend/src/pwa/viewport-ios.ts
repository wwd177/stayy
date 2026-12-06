import {
  getActiveHostProfile,
  listHostProfiles,
  loadHostPinnedConvs,
  loadHostSlotDrafts,
} from '../state/host-store';
import { $, actions, state } from '../state/store';

const baselineVvH = { portrait: 0, landscape: 0 };
let wasKbOpen = 0;
let vpRafId = 0;
const blurResetTimers: Array<ReturnType<typeof setTimeout>> = [];

export function initEnvironmentFlags(): void {
  const explicitBeaconRepo = document.documentElement.getAttribute('data-beacon-repo') || '';
  const ghParts = location.hostname.endsWith('.github.io')
    ? [location.hostname.replace(/\.github\.io$/i, ''), location.pathname.split('/').filter(Boolean)[0] || '']
    : ['', ''];
  state.beaconRepo = explicitBeaconRepo || (ghParts[0] && ghParts[1] ? `${ghParts[0]}/${ghParts[1]}` : '');
  state.isStaticShell = Boolean(state.beaconRepo) || location.hostname.endsWith('.github.io');
  state.isIOS =
    /iPad|iPhone|iPod/.test(navigator.userAgent) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  state.isStandalone =
    Boolean(window.navigator.standalone) || window.matchMedia('(display-mode: standalone)').matches;
  if (state.isIOS && state.isStandalone) {
    document.documentElement.classList.add('ios-standalone');
    const maxScreenDim = Math.max(window.screen?.height || 0, window.screen?.width || 0);
    // Dynamic Island iPhones (14 Pro / 15 / 16 / 17 series) have logical portrait height >= 852 and 59-62px top inset;
    // Notch iPhones (X/11/12/13/14) use 47px. Setting --ios-min-safe-top guards against WebKit Bug 301994 (0px inset).
    const minSafeTop = maxScreenDim >= 852 ? '59px' : '47px';
    document.documentElement.style.setProperty('--ios-min-safe-top', minSafeTop);
  }

  const urlParams = new URLSearchParams(location.search);
  const hashParams = new URLSearchParams((location.hash || '').replace(/^#/, ''));
  const incomingPair = (hashParams.get('pair') || urlParams.get('pair') || '').trim();
  const incomingQueryKey = (urlParams.get('key') || urlParams.get('token') || '').trim();
  const incomingHashKey = (hashParams.get('key') || hashParams.get('token') || '').trim();
  const incomingToken = incomingHashKey || incomingQueryKey;

  const activeProf = getActiveHostProfile();
  state.hostProfiles = listHostProfiles();

  if (incomingPair && !state.isStaticShell) {
    state.pendingPairCode = incomingPair;
    history.replaceState({}, '', location.pathname);
  } else if (incomingToken) {
    try {
      localStorage.setItem('stayy_token', incomingToken);
    } catch {
      // Ignore storage quota errors
    }
    if (state.isStaticShell && state.isIOS && !state.isStandalone) {
      const cleanPath =
        location.pathname.endsWith('/') || /\.html?$/i.test(location.pathname)
          ? location.pathname
          : `${location.pathname}/`;
      history.replaceState({}, '', `${cleanPath}#key=${encodeURIComponent(incomingToken)}`);
    } else {
      history.replaceState({}, '', location.pathname);
    }
  } else if (incomingPair || urlParams.toString()) {
    history.replaceState({}, '', location.pathname);
  }

  if (state.isStaticShell) {
    state.useRemoteHostRouting = true;
    const isFreshIncomingToken = Boolean(
      incomingToken && (!activeProf || (activeProf.token && activeProf.token !== incomingToken))
    );
    if (activeProf && !isFreshIncomingToken) {
      state.activeHostId = activeProf.hostId;
      state.activeHostLabel = activeProf.hostLabel;
      state.expectedHostId = activeProf.hostId;
    } else if (isFreshIncomingToken) {
      state.activeHostId = '';
      state.activeHostLabel = '';
      state.expectedHostId = '';
    }
    try {
      state.token = incomingToken || (activeProf ? activeProf.token : '') || localStorage.getItem('stayy_token') || '';
    } catch {
      state.token = incomingToken || (activeProf ? activeProf.token : '');
    }
  } else {
    state.useRemoteHostRouting = false;
    try {
      state.token = localStorage.getItem('stayy_token') || incomingToken || '';
    } catch {
      state.token = incomingToken;
    }
  }

  const preloadHostId = state.activeHostId || (activeProf ? activeProf.hostId : '');
  if (preloadHostId) {
    state.slotDrafts = loadHostSlotDrafts(preloadHostId);
    state.pinnedConvIds = loadHostPinnedConvs(preloadHostId);
    const activeSlotDraft = state.slotDrafts['default-chat'] || '';
    const msgInput = $('msgInput') as HTMLTextAreaElement | null;
    if (activeSlotDraft && msgInput) msgInput.value = activeSlotDraft;
  } else {
    try {
      const savedDraft = localStorage.getItem('stayy_draft');
      const msgInput = $('msgInput') as HTMLTextAreaElement | null;
      if (savedDraft && msgInput) msgInput.value = savedDraft;
    } catch {
      // Ignore storage error
    }
    try {
      state.slotDrafts = JSON.parse(localStorage.getItem('stayy_slot_drafts_v1') || '{}') || {};
    } catch {
      state.slotDrafts = {};
    }
    try {
      const rawPins = JSON.parse(localStorage.getItem('stayy_pinned_convs_v1') || '[]');
      if (Array.isArray(rawPins)) state.pinnedConvIds = new Set(rawPins);
    } catch {
      // Ignore storage error
    }
  }
  try {
    const rawCp = JSON.parse(localStorage.getItem('stayy_custom_prompts_v1') || '[]');
    if (Array.isArray(rawCp)) {
      state.customQuickPrompts = rawCp
        .filter((x): x is string => typeof x === 'string' && Boolean(x.trim()))
        .slice(0, 16);
    }
  } catch {
    // Ignore storage error
  }
}

export function isEditableElement(el: Element | null): boolean {
  if (!el || el === document.body || el === document.documentElement) return false;
  const tag = el.tagName;
  if (tag === 'TEXTAREA') {
    const ta = el as HTMLTextAreaElement;
    return !ta.readOnly && !ta.disabled;
  }
  if (tag === 'INPUT') {
    const inp = el as HTMLInputElement;
    const tp = String(inp.type || 'text').toLowerCase();
    return (
      !['button', 'checkbox', 'radio', 'file', 'submit', 'reset', 'range', 'hidden'].includes(tp) &&
      !inp.readOnly &&
      !inp.disabled
    );
  }
  return Boolean((el as HTMLElement).isContentEditable);
}

export function updateVisualViewport(): void {
  vpRafId = 0;
  const vv = window.visualViewport;
  if (vv && Math.abs((vv.scale || 1) - 1) > 0.04) return;
  const vvH = Math.round(vv ? vv.height : window.innerHeight);
  if (vvH <= 0) return;

  const isPortrait = window.innerHeight >= window.innerWidth;
  const orientKey = isPortrait ? 'portrait' : 'landscape';
  const editableFocused = isEditableElement(document.activeElement);

  if (!editableFocused && vvH > baselineVvH[orientKey]) {
    baselineVvH[orientKey] = vvH;
  }
  const refH = Math.max(window.innerHeight, baselineVvH[orientKey] || 0);
  const kbOpen = window.innerHeight - vvH > 110 || (editableFocused && refH - vvH > 110) ? 1 : 0;

  const vvWithPageTop = vv as (VisualViewport & { pageTop?: number }) | null;
  const rawPageTop =
    vvWithPageTop && typeof vvWithPageTop.pageTop === 'number'
      ? vvWithPageTop.pageTop
      : window.scrollY + (vv ? vv.offsetTop : 0);
  let vvY = Math.max(0, Math.round(rawPageTop));

  if (!kbOpen && !editableFocused) {
    if (window.scrollY !== 0) window.scrollTo(0, 0);
    vvY = 0;
  }

  const docEl = document.documentElement;
  const docStyle = docEl.style;
  docStyle.setProperty('--app-h', vvH + 'px');
  docStyle.setProperty('--app-y', vvY + 'px');
  docStyle.setProperty('--kb-open', String(kbOpen));

  const activeViewportLock = Boolean(kbOpen || vvY > 0);
  docEl.classList.toggle('kb-open', activeViewportLock);
  document.body.classList.toggle('kb-open', Boolean(kbOpen));
  document.body.style.height = activeViewportLock ? Math.max(window.innerHeight, vvY + vvH) + 'px' : '';

  const stg = $('appStage');
  if (stg && stg.style.top) stg.style.top = '';

  if (state.isIOS && state.isStandalone && !kbOpen) {
    const physH = isPortrait
      ? Math.max(window.screen.height || 0, window.screen.width || 0)
      : Math.min(window.screen.height || 0, window.screen.width || 0);
    const padPx = physH > 0 && physH - vvH >= 20 ? '8px' : '22px';
    docStyle.setProperty('--bot-pad', padPx);
    if (isPortrait) {
      const maxDim = Math.max(window.screen.height || 0, window.screen.width || 0);
      docStyle.setProperty('--ios-min-safe-top', maxDim >= 852 ? '59px' : '47px');
    } else {
      docStyle.setProperty('--ios-min-safe-top', '12px');
    }
  } else if (kbOpen) {
    docStyle.setProperty('--bot-pad', '0px');
  } else {
    docStyle.removeProperty('--bot-pad');
  }

  if (!wasKbOpen && kbOpen && state.currentMainView === 'home') {
    actions.scrollToBottom(false);
  }
  const deskModal = $('deskModal');
  if (wasKbOpen !== kbOpen && deskModal && deskModal.classList.contains('show')) {
    requestAnimationFrame(() => actions.applyDeskStageTransform());
  }
  wasKbOpen = kbOpen;
  actions.updateTabGlider(false);
}

export function scheduleViewportSync(): void {
  if (!vpRafId) {
    vpRafId = requestAnimationFrame(updateVisualViewport);
  }
}

export function scheduleKeyboardSyncFrames(): void {
  while (blurResetTimers.length) {
    const t = blurResetTimers.pop();
    if (t !== undefined) clearTimeout(t);
  }
  scheduleViewportSync();
  [60, 180, 360].forEach((ms) => {
    blurResetTimers.push(setTimeout(updateVisualViewport, ms));
  });
}

export function initViewportSync(): void {
  if (window.visualViewport) {
    window.visualViewport.addEventListener('resize', scheduleViewportSync);
    window.visualViewport.addEventListener('scroll', scheduleViewportSync);
  }
  window.addEventListener('resize', scheduleViewportSync);
  window.addEventListener('scroll', scheduleViewportSync, { passive: true });
  window.addEventListener('pageshow', scheduleViewportSync);
  requestAnimationFrame(updateVisualViewport);

  document.addEventListener('focusin', (e) => {
    if (isEditableElement(e.target as Element | null)) {
      scheduleKeyboardSyncFrames();
    }
  });
  document.addEventListener('focusout', (e) => {
    if (!isEditableElement(e.target as Element | null)) return;
    while (blurResetTimers.length) {
      const t = blurResetTimers.pop();
      if (t !== undefined) clearTimeout(t);
    }
    [85, 260].forEach((ms) => {
      blurResetTimers.push(
        setTimeout(() => {
          if (!isEditableElement(document.activeElement)) {
            if (window.scrollY !== 0) window.scrollTo(0, 0);
            updateVisualViewport();
          }
        }, ms)
      );
    });
  });
}
