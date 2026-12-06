import { $, state } from '../state/store';
import type { BeforeInstallPromptEvent } from '../types/protocol';
import { showToast } from '../utils/escape';

export function canAutoReloadForSw(): boolean {
  try {
    const inp = $('msgInput') as HTMLTextAreaElement | null;
    const hasDraft = Boolean(inp && inp.value && inp.value.trim());
    const busyStreaming = state.isStreaming;
    const hasWait = Boolean(state.optimisticWaitRowId);
    const hasLocal = state.pendingLocalUserIds.size > 0;
    const hasAtt = state.pendingAttachments.length > 0;
    const hasUp = state.activeUploads.size > 0;
    const hasOut = state.outboundQueue.length > 0;
    const hasActiveTask = Array.from(state.taskRuns.values()).some((r) => r && r.status === 'running');
    const hasActiveTerm = state.termStatus === 'running' || state.termStatus === 'opening';
    const hasActiveCleaner = Boolean(
      state.aiCleanerScanning || state.aiCleanerApplying || state.aiCleanerPlanLoading || state.aiCleanerPlan
    );
    const hasActiveTeams = Boolean(state.superTeamsSending || state.superTeamsSnapshotReverting);
    const openModal = [
      'deskModal',
      'canvasModal',
      'wsModal',
      'wsPickerModal',
      'authModal',
      'lightbox',
      'superTeamsModal',
      'aiCleanerModal',
      'settingsModal',
      'cmdPaletteModal',
      'voiceConsentModal',
      'modelModal',
    ].some((id) => {
      const el = $(id);
      return Boolean(el && el.classList && el.classList.contains('show'));
    });
    return (
      !hasDraft &&
      (!inp || document.activeElement !== inp) &&
      !busyStreaming &&
      !hasWait &&
      !hasLocal &&
      !hasAtt &&
      !hasUp &&
      !hasOut &&
      !hasActiveTask &&
      !hasActiveTerm &&
      !hasActiveCleaner &&
      !hasActiveTeams &&
      !openModal
    );
  } catch {
    return false;
  }
}

export function initServiceWorkerLifecycle(): void {
  if (!('serviceWorker' in navigator)) return;
  const hadController = Boolean(navigator.serviceWorker.controller);
  let reloadedForSw = false;
  const swUpdatePill = $('swUpdatePill');

  if (swUpdatePill) {
    swUpdatePill.onclick = () => {
      reloadedForSw = true;
      state.pendingSwReload = false;
      location.reload();
    };
  }

  const tryApplySwReload = () => {
    if (!state.pendingSwReload || reloadedForSw) return;
    if (canAutoReloadForSw()) {
      reloadedForSw = true;
      state.pendingSwReload = false;
      if (swUpdatePill) swUpdatePill.classList.remove('show');
      location.reload();
    } else if (swUpdatePill) {
      swUpdatePill.classList.add('show');
    }
  };

  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (!hadController || reloadedForSw) return;
    state.pendingSwReload = true;
    tryApplySwReload();
  });

  navigator.serviceWorker
    .register('./sw.js', { updateViaCache: 'none' })
    .then((reg) => {
      state.swRegRef = reg;
      try {
        const p = reg.update();
        if (p && typeof p.catch === 'function') p.catch(() => {});
      } catch {
        // Ignore SW update check failure
      }
    })
    .catch(() => {});

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && state.swRegRef) {
      try {
        const p = state.swRegRef.update();
        if (p && typeof p.catch === 'function') p.catch(() => {});
      } catch {
        // Ignore SW update error
      }
      tryApplySwReload();
    }
  });
}

export function syncInstallBannerUi(): void {
  const banner = $('iosInstallBanner');
  const txtEl = $('iosInstallBannerText');
  const actBtn = $('pwaInstallNowBtn');
  if (!banner || !txtEl || !actBtn) return;

  if (state.isStandalone) {
    banner.style.display = 'none';
    return;
  }
  let hiddenByUser = false;
  try {
    hiddenByUser = sessionStorage.getItem('stayy_hide_install_banner') === '1';
  } catch {
    hiddenByUser = false;
  }

  if (state.deferredInstallPrompt) {
    txtEl.innerHTML = '将 <b>Stayy</b> 安装到手机桌面，享全屏独立 App 与消息直达';
    actBtn.style.display = 'inline-flex';
    if (!hiddenByUser) banner.style.display = 'flex';
    return;
  }
  actBtn.style.display = 'none';
  if (state.isIOS) {
    txtEl.innerHTML = state.isStaticShell
      ? '点底部 <b>分享 → 添加到主屏幕</b>，生成永久独立 iPhone App'
      : '点底部 <b>分享 → 添加到主屏幕</b>，以独立全屏 Stayy App 运行';
    if (!hiddenByUser) banner.style.display = 'flex';
  } else if (/Android|Mobile|HarmonyOS/i.test(navigator.userAgent)) {
    txtEl.innerHTML = '在浏览器菜单选择 <b>添加到主屏幕 / 安装应用</b>，即刻启用独立 Stayy App';
    if (!hiddenByUser) banner.style.display = 'flex';
  }
}

export async function triggerPwaInstall(): Promise<void> {
  if (state.deferredInstallPrompt) {
    try {
      await state.deferredInstallPrompt.prompt();
      const choice = await state.deferredInstallPrompt.userChoice;
      if (choice && choice.outcome === 'accepted') {
        showToast('正在安装 Stayy 手机 App...');
        const banner = $('iosInstallBanner');
        if (banner) banner.style.display = 'none';
      }
    } catch {
      // Ignore install prompt failure
    }
    state.deferredInstallPrompt = null;
    syncInstallBannerUi();
    return;
  }
  if (state.isIOS) {
    showToast('请点击 Safari 底部「分享」按钮，选择「添加到主屏幕」');
  } else {
    showToast('请点击浏览器右上角菜单「⋮」→「添加到主屏幕 / 安装应用」');
  }
}

export function syncManifestToken(): void {
  // Manifest start_url is strictly `./` and never embeds master tokens
  if (state.isStaticShell && state.isIOS) return;
  let link = $('manifestLink') as HTMLLinkElement | null;
  if (!link) {
    link = document.createElement('link');
    link.id = 'manifestLink';
    link.rel = 'manifest';
    document.head.appendChild(link);
  }
  link.href = state.isStaticShell ? './manifest.json' : '/manifest.json';
}

export function initPwaInstallBindings(): void {
  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    state.deferredInstallPrompt = e as BeforeInstallPromptEvent;
    syncInstallBannerUi();
  });
  window.addEventListener('appinstalled', () => {
    state.deferredInstallPrompt = null;
    const banner = $('iosInstallBanner');
    if (banner) banner.style.display = 'none';
    showToast('✓ Stayy 已安装到桌面，可独立 App 启动');
  });

  const nowBtn = $('pwaInstallNowBtn');
  if (nowBtn) nowBtn.onclick = () => void triggerPwaInstall();

  const closeBannerBtn = $('closeIosBannerBtn');
  if (closeBannerBtn) {
    closeBannerBtn.onclick = () => {
      const banner = $('iosInstallBanner');
      if (banner) banner.style.display = 'none';
      try {
        sessionStorage.setItem('stayy_hide_install_banner', '1');
      } catch {
        // Ignore storage error
      }
    };
  }
  syncInstallBannerUi();
  syncManifestToken();
}
