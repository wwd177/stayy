import { $ } from '../state/store';
import { svgIcon } from './icons';

let toastTimer: ReturnType<typeof setTimeout> | undefined;
const activeCopyTimers = new WeakMap<HTMLElement, ReturnType<typeof setTimeout>>();
const originalCopyState = new WeakMap<HTMLElement, { nodes: Node[]; hadText: boolean }>();

export function escapeHtml(s: unknown): string {
  const map: Record<string, string> = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  };
  return String(s || '').replace(/[&<>"']/g, (c) => map[c]);
}

export function hapticTick(ms = 8): void {
  if (navigator.vibrate) {
    try {
      navigator.vibrate(ms);
    } catch {
      // Ignore vibration permission errors
    }
  }
}

export function showToast(text: string, ms = 2400): void {
  const el = $('toast');
  if (!el) return;
  el.textContent = text;
  el.style.display = 'inline-flex';
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.classList.remove('show');
    el.style.display = 'none';
  }, ms);
}

export async function copyTextSafe(
  text: string,
  btnEl: HTMLElement | null,
  okLabel = '已复制'
): Promise<void> {
  let copied = false;
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch {
      // Fallback to execCommand below
    }
  }
  if (!copied) {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      ta.setSelectionRange(0, text.length);
      copied = document.execCommand('copy');
      document.body.removeChild(ta);
    } catch {
      copied = false;
    }
  }
  if (copied && btnEl) {
    const prevTimer = activeCopyTimers.get(btnEl);
    if (prevTimer) clearTimeout(prevTimer);

    // Snapshot original child nodes ONLY on first click so rapid double-taps never capture the checkmark state
    let orig = originalCopyState.get(btnEl);
    if (!orig) {
      orig = {
        nodes: Array.from(btnEl.childNodes).map((n) => n.cloneNode(true)),
        hadText: Boolean((btnEl.textContent || '').trim()),
      };
      originalCopyState.set(btnEl, orig);
    }

    btnEl.classList.add('copied');
    if (orig.hadText) {
      btnEl.innerHTML = `${svgIcon('check', 12)}<span>${escapeHtml(okLabel)}</span>`;
    } else {
      btnEl.innerHTML = svgIcon('check', 13);
    }
    hapticTick(6);

    const t = setTimeout(() => {
      activeCopyTimers.delete(btnEl);
      const saved = originalCopyState.get(btnEl);
      originalCopyState.delete(btnEl);
      btnEl.classList.remove('copied');
      if (saved) {
        btnEl.replaceChildren(...saved.nodes.map((n) => n.cloneNode(true)));
      }
    }, 1600);
    activeCopyTimers.set(btnEl, t);
  } else if (copied) {
    hapticTick(6);
    showToast(okLabel);
  } else if (!copied) {
    showToast('复制失败，请长按文本复制');
  }
}
