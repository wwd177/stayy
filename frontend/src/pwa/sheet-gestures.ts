import { actions } from '../state/store';
import { hapticTick } from '../utils/escape';

function closeOverlayById(overlayEl: HTMLElement): void {
  const sheet = overlayEl.querySelector('.sheet') as HTMLElement | null;
  if (sheet) {
    sheet.classList.remove('sheet-dragging');
    sheet.style.transform = '';
  }
  overlayEl.style.opacity = '';
  const id = overlayEl.id;
  if (id === 'deskModal') {
    actions.closeDesktopModal();
  } else if (id === 'superTeamsModal') {
    actions.closeSuperTeamsModal();
  } else if (id === 'aiCleanerModal') {
    actions.closeAiCleanerModal();
  } else if (id === 'voiceConsentModal') {
    overlayEl.classList.remove('show');
  } else if (id === 'canvasModal') {
    overlayEl.classList.remove('show');
    const frame = document.getElementById('canvasFrame') as HTMLIFrameElement | null;
    if (frame) frame.srcdoc = '';
  } else {
    overlayEl.classList.remove('show');
  }
}

export function initSheetSwipeGestures(): void {
  const sheetIds = [
    'settingsModal',
    'modelModal',
    'wsModal',
    'wsPickerModal',
    'canvasModal',
    'deskModal',
    'aiCleanerModal',
    'superTeamsModal',
  ];

  sheetIds.forEach((oid) => {
    const overlay = document.getElementById(oid);
    const sheet = overlay?.querySelector('.sheet') as HTMLElement | null;
    if (!overlay || !sheet) return;

    let dragging = false;
    let lockedDown = false;
    let startY = 0;
    let startX = 0;
    let lastDy = 0;
    let startTs = 0;
    let sheetHeight = 360;
    let snapBackTimer: ReturnType<typeof setTimeout> | null = null;

    const resetSheetDragState = (): void => {
      if (snapBackTimer) {
        clearTimeout(snapBackTimer);
        snapBackTimer = null;
      }
      dragging = false;
      lockedDown = false;
      lastDy = 0;
      sheet.classList.remove('sheet-dragging');
      sheet.style.transform = '';
      overlay.style.opacity = '';
    };

    if (typeof MutationObserver === 'function') {
      const mo = new MutationObserver(() => {
        if (!overlay.classList.contains('show')) {
          resetSheetDragState();
        }
      });
      mo.observe(overlay, { attributes: true, attributeFilter: ['class'] });
    }

    sheet.addEventListener(
      'touchstart',
      (ev) => {
        if (!overlay.classList.contains('show') || ev.touches.length !== 1) {
          resetSheetDragState();
          return;
        }
        if (overlay.classList.contains('immersive')) {
          resetSheetDragState();
          return;
        }
        const target = ev.target as HTMLElement | null;
        if (!target) return;
        // Never interfere with desktop touch canvas, toolbars, code cards, diff viewers, or editable inputs
        if (target.closest('#screenWrap, [data-no-drawer-pan], input, textarea, select, iframe, .diff-viewer, .task-log-box, .st-diff-pre')) {
          dragging = false;
          return;
        }
        const inHeaderOrHandle = Boolean(target.closest('.sheet-handle, .sheet-hdr'));
        const scrollBody = target.closest('.insp-body, .st-msg-list, .st-subpanel, .st-drawer-body, .eco-plan-rows, .st-check-list') as HTMLElement | null;
        const containerScroll = scrollBody ? scrollBody.scrollTop : sheet.scrollTop;
        if (!inHeaderOrHandle && containerScroll > 2) {
          dragging = false;
          return;
        }

        const t = ev.touches[0];
        dragging = true;
        lockedDown = false;
        startY = t.clientY;
        startX = t.clientX;
        lastDy = 0;
        startTs = performance.now();
        sheetHeight = sheet.getBoundingClientRect().height || 360;
      },
      { passive: true }
    );

    sheet.addEventListener(
      'touchmove',
      (ev) => {
        if (!dragging || ev.touches.length !== 1) return;
        const t = ev.touches[0];
        const dy = t.clientY - startY;
        const dx = t.clientX - startX;

        if (!lockedDown) {
          if (Math.abs(dy) < 10 && Math.abs(dx) < 10) return;
          if (dy <= 0 || Math.abs(dx) > dy * 0.9) {
            dragging = false;
            return;
          }
          lockedDown = true;
          sheet.classList.add('sheet-dragging');
        }

        lastDy = Math.max(0, dy);
        if (ev.cancelable) ev.preventDefault();
        sheet.style.transform = `translate3d(0, ${lastDy.toFixed(1)}px, 0)`;
        const fade = Math.max(0.2, 1 - lastDy / Math.max(200, sheetHeight));
        overlay.style.opacity = fade.toFixed(3);
      },
      { passive: false }
    );

    const finishDrag = () => {
      if (!dragging) {
        if (sheet.classList.contains('sheet-dragging') || sheet.style.transform || overlay.style.opacity) {
          resetSheetDragState();
        }
        return;
      }
      dragging = false;
      if (!lockedDown) {
        resetSheetDragState();
        return;
      }
      lockedDown = false;

      sheet.classList.remove('sheet-dragging');
      const elapsed = Math.max(1, performance.now() - startTs);
      const velocity = lastDy / elapsed;
      const shouldDismiss = velocity > 0.42 || lastDy > Math.max(96, sheetHeight * 0.28);

      overlay.style.opacity = '';
      if (shouldDismiss) {
        resetSheetDragState();
        hapticTick(8);
        closeOverlayById(overlay);
      } else {
        if (snapBackTimer) clearTimeout(snapBackTimer);
        sheet.style.transform = 'translate3d(0, 0, 0)';
        snapBackTimer = setTimeout(() => {
          snapBackTimer = null;
          if (!lockedDown) {
            sheet.classList.remove('sheet-dragging');
            sheet.style.transform = '';
            overlay.style.opacity = '';
          }
        }, 260);
      }
      lastDy = 0;
    };

    sheet.addEventListener('touchend', finishDrag, { passive: true });
    sheet.addEventListener('touchcancel', resetSheetDragState, { passive: true });
  });
}
