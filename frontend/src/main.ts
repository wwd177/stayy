import './styles/tokens.css';
import './styles/layout.css';
import './styles/chat.css';
import './styles/navigation.css';
import './styles/modals.css';
import './styles/remote-desktop.css';

import {
  closeAiCleanerModal,
  handleAiCleanerEscape,
  handleAiCleanerMessage,
  openAiCleanerModal,
  renderAiCleanerModal,
  syncDrawerCleanerBadge,
} from './features/ecosystem/ai-cleaner-ui';
import {
  closeSuperTeamsModal,
  handleSuperTeamsEscape,
  handleSuperTeamsMessage,
  initEcosystemBindings,
  openSuperTeamsChat,
  openSuperTeamsModal,
  openSuperTeamsWithDraft,
  renderSuperTeamsModal,
  syncSuperTeamsSubscription,
} from './features/ecosystem/super-teams-ui';
import { $, actions, state } from './state/store';
import { initEnvironmentFlags, initViewportSync, scheduleKeyboardSyncFrames, scheduleViewportSync } from './pwa/viewport-ios';
import { initSheetSwipeGestures } from './pwa/sheet-gestures';
import { initPwaInstallBindings, initServiceWorkerLifecycle, syncInstallBannerUi, syncManifestToken, triggerPwaInstall } from './pwa/sw-lifecycle';
import { initThemePreference } from './utils/theme';
import {
  closeCommandPalette,
  initCommandPaletteBindings,
  isCommandPaletteOpen,
  openCommandPalette,
} from './features/command/palette';
import {
  connect,
  disconnectActiveHost,
  handleAppWakeup,
  initAuthBindings,
  showPairConfirmModal,
  showTokenLoginModal,
  switchActiveHost,
  syncCapabilityControls,
} from './net/ws-client';
import {
  appendUserBubble,
  clearConversationLoading,
  ensureAssistantRow,
  exportCurrentChatMarkdown,
  finalizeAssistantBubble,
  initChatHistoryBindings,
  markConversationLoading,
  prependOlderHistoryBatch,
  renderHistoryBatch,
  resetRenderedHistoryState,
  restoreInflightStream,
  scheduleStreamRender,
  scrollToBottom,
  updateJumpButton,
  updateThoughtAccordion,
} from './features/chat/history';
import {
  cancelCurrentStream,
  clearActiveUpload,
  clearInChatSearchHighlights,
  clearOptimisticPlaceholder,
  initComposerBindings,
  refreshSendBtnVisual,
  renderPendingAttachments,
  resetPromptHistoryState,
  restoreSlotDraft,
  runInChatSearch,
  saveCurrentSlotState,
  sendChat,
  setStreamingState,
  updateUploadProgressDom,
} from './features/chat/composer';
import {
  applySlotsOverview,
  clearPendingNewConversation,
  closeDrawer,
  initDrawerSwipeGestures,
  initNavigationBindings,
  openConversationOrQueue,
  openDrawer,
  openSettingsModal,
  refreshHeaderSubtitle,
  renderActiveSlotsBanner,
  renderAssistantHub,
  renderConvList,
  renderHeroDeck,
  renderHostSwitcher,
  renderIdeActionButtons,
  renderMoreBentoGrid,
  renderWorkspaceChips,
  renderWsPickerTargets,
  setMainView,
  setPlusOpen,
  startNewConversation,
  storeDisplayName,
  syncAppChromeState,
  syncDrawerNavHighlight,
  syncThemeControls,
  updateConvCounts,
  updateTabGlider,
} from './features/navigation/sidebar';
import {
  initWorkspaceBindings,
  openWsModal,
  renderDiffDetail,
  renderFilePreview,
  renderGitCommitDetail,
  renderWsInspector,
  renderWsSearchResult,
} from './features/workspace/inspector';
import {
  handleGitActionResult,
  handleTaskError,
  handleTaskFinished,
  handleTaskOutput,
  handleTaskStarted,
  handleTasksCatalog,
  requestTasksList,
} from './features/workspace/tasks-git';
import {
  handleTermClosed,
  handleTermError,
  handleTermOutput,
  handleTermStarted,
} from './features/workspace/terminal-ui';
import {
  handleMissionControlState,
  requestMissionControlInspect,
} from './features/mission/dashboard';
import {
  abortActiveVoiceRecognition,
  closeVoiceConsentModal,
  refreshVoiceUi,
} from './features/voice/voice-controller';
import {
  applyDeskStageTransform,
  closeDesktopModal,
  handleDesktopSnapshotAttached,
  initRemoteDesktopBindings,
  openDesktopModal,
  renderDeskLoupeAt,
  renderDeskMonitorBar,
  renderDeskWindowsBar,
  revokeDeskBlobUrl,
  setDeskControlMode,
  syncDeskVisualOverlays,
  updateDeskStatusHint,
} from './features/remote/desktop';

function registerAllActions(): void {
  actions.connect = connect;
  actions.switchActiveHost = switchActiveHost;
  actions.disconnectActiveHost = disconnectActiveHost;
  actions.renderHostSwitcher = renderHostSwitcher;
  actions.handleAppWakeup = handleAppWakeup;
  actions.sendChat = sendChat;
  actions.resetPromptHistoryState = resetPromptHistoryState;
  actions.cancelCurrentStream = cancelCurrentStream;
  actions.scheduleViewportSync = scheduleViewportSync;
  actions.scheduleKeyboardSyncFrames = scheduleKeyboardSyncFrames;
  actions.syncManifestToken = syncManifestToken;
  actions.syncInstallBannerUi = syncInstallBannerUi;
  actions.triggerPwaInstall = triggerPwaInstall;
  actions.renderHeroDeck = renderHeroDeck;
  actions.renderAssistantHub = renderAssistantHub;
  actions.renderMoreBentoGrid = renderMoreBentoGrid;
  actions.refreshHeaderSubtitle = refreshHeaderSubtitle;
  actions.syncAppChromeState = syncAppChromeState;
  actions.syncDrawerNavHighlight = syncDrawerNavHighlight;
  actions.updateTabGlider = updateTabGlider;
  actions.setMainView = setMainView;
  actions.openDrawer = openDrawer;
  actions.closeDrawer = closeDrawer;
  actions.setPlusOpen = setPlusOpen;
  actions.renderConvList = renderConvList;
  actions.updateConvCounts = updateConvCounts;
  actions.renderWorkspaceChips = renderWorkspaceChips;
  actions.renderWsPickerTargets = renderWsPickerTargets;
  actions.applySlotsOverview = applySlotsOverview;
  actions.renderIdeActionButtons = renderIdeActionButtons;
  actions.openSettingsModal = openSettingsModal;
  actions.openCommandPalette = openCommandPalette;
  actions.closeCommandPalette = closeCommandPalette;
  actions.closeVoiceConsentModal = closeVoiceConsentModal;
  actions.openConversationOrQueue = openConversationOrQueue;
  actions.syncThemeControls = syncThemeControls;
  actions.startNewConversation = startNewConversation;
  actions.clearPendingNewConversation = clearPendingNewConversation;
  actions.storeDisplayName = storeDisplayName;
  actions.showPairConfirmModal = showPairConfirmModal;
  actions.showTokenLoginModal = showTokenLoginModal;
  actions.syncCapabilityControls = syncCapabilityControls;
  actions.scrollToBottom = scrollToBottom;
  actions.updateJumpButton = updateJumpButton;
  actions.resetRenderedHistoryState = resetRenderedHistoryState;
  actions.appendUserBubble = appendUserBubble;
  actions.updateThoughtAccordion = updateThoughtAccordion;
  actions.ensureAssistantRow = ensureAssistantRow;
  actions.finalizeAssistantBubble = finalizeAssistantBubble;
  actions.renderHistoryBatch = renderHistoryBatch;
  actions.prependOlderHistoryBatch = prependOlderHistoryBatch;
  actions.clearConversationLoading = clearConversationLoading;
  actions.markConversationLoading = markConversationLoading;
  actions.restoreInflightStream = restoreInflightStream;
  actions.scheduleStreamRender = scheduleStreamRender;
  actions.clearOptimisticPlaceholder = clearOptimisticPlaceholder;
  actions.clearActiveUpload = clearActiveUpload;
  actions.updateUploadProgressDom = updateUploadProgressDom;
  actions.renderPendingAttachments = renderPendingAttachments;
  actions.saveCurrentSlotState = saveCurrentSlotState;
  actions.restoreSlotDraft = restoreSlotDraft;
  actions.refreshSendBtnVisual = refreshSendBtnVisual;
  actions.setStreamingState = setStreamingState;
  actions.clearInChatSearchHighlights = clearInChatSearchHighlights;
  actions.runInChatSearch = runInChatSearch;
  actions.openWsModal = openWsModal;
  actions.renderWsInspector = renderWsInspector;
  actions.renderDiffDetail = renderDiffDetail;
  actions.renderGitCommitDetail = renderGitCommitDetail;
  actions.renderWsSearchResult = renderWsSearchResult;
  actions.renderFilePreview = renderFilePreview;
  actions.exportCurrentChatMarkdown = exportCurrentChatMarkdown;
  actions.renderActiveSlotsBanner = renderActiveSlotsBanner;
  actions.requestTasksList = requestTasksList;
  actions.handleTasksCatalog = handleTasksCatalog;
  actions.handleTaskStarted = handleTaskStarted;
  actions.handleTaskOutput = handleTaskOutput;
  actions.handleTaskFinished = handleTaskFinished;
  actions.handleTaskError = handleTaskError;
  actions.handleGitActionResult = handleGitActionResult;
  actions.handleTermStarted = handleTermStarted;
  actions.handleTermOutput = handleTermOutput;
  actions.handleTermClosed = handleTermClosed;
  actions.handleTermError = handleTermError;
  actions.requestMissionControlInspect = requestMissionControlInspect;
  actions.handleMissionControlState = handleMissionControlState;
  actions.refreshVoiceUi = refreshVoiceUi;
  actions.abortActiveVoiceRecognition = abortActiveVoiceRecognition;
  actions.openDesktopModal = openDesktopModal;
  actions.closeDesktopModal = closeDesktopModal;
  actions.revokeDeskBlobUrl = revokeDeskBlobUrl;
  actions.setDeskControlMode = setDeskControlMode;
  actions.applyDeskStageTransform = applyDeskStageTransform;
  actions.syncDeskVisualOverlays = syncDeskVisualOverlays;
  actions.renderDeskLoupeAt = renderDeskLoupeAt;
  actions.updateDeskStatusHint = updateDeskStatusHint;
  actions.renderDeskMonitorBar = renderDeskMonitorBar;
  actions.renderDeskWindowsBar = renderDeskWindowsBar;
  actions.handleDesktopSnapshotAttached = handleDesktopSnapshotAttached;
  actions.openAiCleanerModal = openAiCleanerModal;
  actions.closeAiCleanerModal = closeAiCleanerModal;
  actions.renderAiCleanerModal = renderAiCleanerModal;
  actions.handleAiCleanerMessage = handleAiCleanerMessage;
  actions.syncDrawerCleanerBadge = syncDrawerCleanerBadge;
  actions.openSuperTeamsModal = openSuperTeamsModal;
  actions.openSuperTeamsChat = openSuperTeamsChat;
  actions.openSuperTeamsWithDraft = openSuperTeamsWithDraft;
  actions.closeSuperTeamsModal = closeSuperTeamsModal;
  actions.renderSuperTeamsModal = renderSuperTeamsModal;
  actions.handleSuperTeamsMessage = handleSuperTeamsMessage;
  actions.syncSuperTeamsSubscription = syncSuperTeamsSubscription;
}

function initGlobalModalAndEscapeBindings(): void {
  const lightbox = $('lightbox');
  if (lightbox) lightbox.onclick = () => lightbox.classList.remove('show');

  ['deskModal', 'modelModal', 'wsModal', 'wsPickerModal', 'canvasModal', 'settingsModal', 'voiceConsentModal', 'aiCleanerModal', 'superTeamsModal'].forEach((mid) => {
    const el = $(mid);
    if (!el) return;
    el.addEventListener('click', (e) => {
      if (e.target === el) {
        if (mid === 'deskModal') closeDesktopModal();
        else if (mid === 'voiceConsentModal') closeVoiceConsentModal();
        else if (mid === 'superTeamsModal') closeSuperTeamsModal();
        else if (mid === 'aiCleanerModal') closeAiCleanerModal();
        else if (mid === 'canvasModal') {
          el.classList.remove('show');
          const frame = $('canvasFrame') as HTMLIFrameElement | null;
          if (frame) frame.srcdoc = '';
        } else el.classList.remove('show');
      }
    });
  });

  $('closeCanvasBtn')?.addEventListener('click', () => {
    $('canvasModal')?.classList.remove('show');
    const frame = $('canvasFrame') as HTMLIFrameElement | null;
    if (frame) frame.srcdoc = '';
  });
  $('canvasTabPrev')?.addEventListener('click', () => {
    const frame = $('canvasFrame');
    const srcView = $('canvasSrcView');
    const prevBtn = $('canvasTabPrev');
    const srcBtn = $('canvasTabSrc');
    if (frame) frame.style.display = 'block';
    if (srcView) srcView.style.display = 'none';
    prevBtn?.classList.add('is-active');
    if (prevBtn) prevBtn.style.cssText = '';
    srcBtn?.classList.remove('is-active');
    if (srcBtn) srcBtn.style.cssText = '';
  });
  $('canvasTabSrc')?.addEventListener('click', () => {
    const frame = $('canvasFrame');
    const srcView = $('canvasSrcView');
    const prevBtn = $('canvasTabPrev');
    const srcBtn = $('canvasTabSrc');
    if (frame) frame.style.display = 'none';
    if (srcView) srcView.style.display = 'block';
    srcBtn?.classList.add('is-active');
    if (srcBtn) srcBtn.style.cssText = '';
    prevBtn?.classList.remove('is-active');
    if (prevBtn) prevBtn.style.cssText = '';
  });

  $('modelBtn')?.addEventListener('click', () => {
    actions.closeConflictingMainSheets('modelModal');
    $('modelModal')?.classList.add('show');
  });
  $('closeModelBtn')?.addEventListener('click', () => $('modelModal')?.classList.remove('show'));
  document.querySelectorAll('.model-opt[data-m]').forEach((opt) => {
    const el = opt as HTMLElement;
    el.onclick = () => {
      $('modelModal')?.classList.remove('show');
      sendChat('/model ' + (el.dataset.m || ''), { includeAttachments: false, recordHistory: false });
    };
  });

  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || e.isComposing || e.keyCode === 229) return;
    if ($('voiceConsentModal')?.classList.contains('show')) {
      closeVoiceConsentModal();
      return;
    }
    if ($('lightbox')?.classList.contains('show')) {
      $('lightbox')?.classList.remove('show');
      return;
    }
    if (isCommandPaletteOpen()) {
      closeCommandPalette();
      return;
    }
    if ($('canvasModal')?.classList.contains('show')) {
      $('canvasModal')?.classList.remove('show');
      const frame = $('canvasFrame') as HTMLIFrameElement | null;
      if (frame) frame.srcdoc = '';
      return;
    }
    if ($('deskModal')?.classList.contains('show')) {
      closeDesktopModal();
      return;
    }
    if ($('superTeamsModal')?.classList.contains('show')) {
      handleSuperTeamsEscape();
      return;
    }
    if ($('aiCleanerModal')?.classList.contains('show')) {
      handleAiCleanerEscape();
      return;
    }
    for (const mid of ['settingsModal', 'modelModal', 'wsModal', 'wsPickerModal']) {
      const mEl = $(mid);
      if (mEl && mEl.classList.contains('show')) {
        mEl.classList.remove('show');
        return;
      }
    }
    if ($('inChatSearchBar')?.classList.contains('show')) {
      $('inChatCloseBtn')?.click();
      return;
    }
    if ($('sidebarDrawer')?.classList.contains('show')) {
      closeDrawer();
      return;
    }
    if ($('plusPopover')?.classList.contains('show')) {
      setPlusOpen(false);
      return;
    }
    if ($('slashMenu')?.classList.contains('show')) {
      $('slashMenu')?.classList.remove('show');
    }
  });
}

function bootstrap(): void {
  initThemePreference();
  registerAllActions();
  initEnvironmentFlags();
  initServiceWorkerLifecycle();
  initPwaInstallBindings();
  initViewportSync();
  initAuthBindings();
  initChatHistoryBindings();
  initComposerBindings();
  initCommandPaletteBindings();
  initDrawerSwipeGestures();
  initNavigationBindings();
  initWorkspaceBindings();
  initRemoteDesktopBindings();
  initEcosystemBindings();
  initSheetSwipeGestures();
  initGlobalModalAndEscapeBindings();

  renderAssistantHub();
  renderMoreBentoGrid();
  renderHeroDeck();
  refreshHeaderSubtitle();
  requestAnimationFrame(() => updateTabGlider(false));

  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  if (msgInput && msgInput.value) {
    msgInput.style.height = Math.min(msgInput.scrollHeight, 136) + 'px';
  }
  refreshSendBtnVisual();

  if (!state.isStaticShell && state.pendingPairCode) {
    showPairConfirmModal(state.pendingPairCode);
  } else {
    connect();
  }
}

bootstrap();
