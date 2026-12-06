import { $, state } from '../state/store';
import type { HistoryItem } from '../types/protocol';
import { showToast } from '../utils/escape';

export function rememberMediaTicket(mediaId: unknown, mediaTicket: unknown): void {
  const mid = String(mediaId || '').trim();
  const t = String(mediaTicket || '').trim();
  if (!mid || !t) return;
  if (state.mediaTicketCache.has(mid)) state.mediaTicketCache.delete(mid);
  state.mediaTicketCache.set(mid, t);
  state.mediaTicketIssuedAt.set(mid, Date.now());
  if (state.mediaTicketCache.size > 500) {
    const firstKey = state.mediaTicketCache.keys().next().value;
    if (firstKey !== undefined) {
      state.mediaTicketCache.delete(firstKey);
      state.mediaTicketIssuedAt.delete(firstKey);
    }
  }
}

export function collectMessageMediaTickets(item: HistoryItem | null | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (!item || typeof item !== 'object') return map;
  (['images', 'files', 'attachments'] as const).forEach((k) => {
    const arr = item[k];
    if (!Array.isArray(arr)) return;
    arr.forEach((sub) => {
      if (sub && typeof sub === 'object' && sub.media_id && sub.media_ticket) {
        const mid = String(sub.media_id).trim();
        const mt = String(sub.media_ticket).trim();
        if (mid && mt) {
          map.set(mid, mt);
          rememberMediaTicket(mid, mt);
        }
      }
    });
  });
  return map;
}

export function mediaUrl(mediaId: string, mediaTicket = ''): string {
  const base = `${state.apiBase}/dl/${encodeURIComponent(mediaId)}`;
  const t = String(mediaTicket || '').trim() || state.mediaTicketCache.get(String(mediaId || '').trim()) || '';
  return t ? `${base}?ticket=${encodeURIComponent(t)}` : base;
}

export function refreshLiveMediaTicketsInDom(onlyMediaId = ''): void {
  const filterId = String(onlyMediaId || '').trim();
  const chatScroll = $('chatScroll');
  const updateLink = (aEl: Element) => {
    const anchor = aEl as HTMLAnchorElement;
    const mid = String((anchor && anchor.dataset && anchor.dataset.mediaId) || '').trim();
    if (!mid || (filterId && mid !== filterId)) return;
    const nextHref = mediaUrl(mid, '');
    if (nextHref && anchor.getAttribute('href') !== nextHref) {
      anchor.setAttribute('href', nextHref);
    }
  };
  if (chatScroll) {
    chatScroll.querySelectorAll('a.file-card[data-media-id]').forEach(updateLink);
  }
  document.querySelectorAll('a.file-dl-link[data-media-id]').forEach(updateLink);

  const wakeImg = (imgEl: Element | null) => {
    const img = imgEl as HTMLImageElement | null;
    if (!img) return;
    const mid = String((img.dataset && img.dataset.mediaId) || '').trim();
    if (!mid || (filterId && mid !== filterId)) return;
    const isBroken = img.dataset.ticketFailed === '1' || (img.complete && img.naturalWidth === 0);
    if (!isBroken) return;
    const nextSrc = mediaUrl(mid, '');
    if (!nextSrc || img.dataset.lastTriedSrc === nextSrc) return;
    if (nextSrc === img.getAttribute('src') && nextSrc === img.src) return;
    img.dataset.ticketFailed = '0';
    img.dataset.lastTriedSrc = nextSrc;
    img.src = nextSrc;
  };
  if (chatScroll) {
    chatScroll.querySelectorAll('img.chat-img[data-media-id]').forEach(wakeImg);
  }
  wakeImg($('lightboxImg'));
}

export function requestFreshMediaTicket(mediaId: string, timeoutMs = 4000): Promise<string> {
  const mid = String(mediaId || '').trim();
  if (!mid || !state.ws || state.ws.readyState !== 1) return Promise.resolve('');
  const existing = state.mediaTicketPendingReqs.get(mid);
  if (existing) return existing.promise;
  const reqId = 'mt-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 6);
  let resolveFn: ((val: string) => void) | null = null;
  let timerId: ReturnType<typeof setTimeout> | null = null;
  const promise = new Promise<string>((resolve) => {
    resolveFn = (val) => {
      if (timerId) {
        clearTimeout(timerId);
        timerId = null;
      }
      state.mediaTicketPendingReqs.delete(mid);
      resolve(String(val || ''));
    };
    timerId = setTimeout(() => {
      const cur = state.mediaTicketPendingReqs.get(mid);
      if (cur && cur.resolve === resolveFn) {
        state.mediaTicketPendingReqs.delete(mid);
        resolve('');
      }
    }, Math.max(500, timeoutMs));
  });
  state.mediaTicketPendingReqs.set(mid, { reqId, resolve: resolveFn!, promise });
  state.mediaTicketLastReqAt.set(mid, Date.now());
  try {
    state.ws.send(JSON.stringify({ type: 'request_media_ticket', media_id: mid, req_id: reqId }));
  } catch {
    if (resolveFn) resolveFn('');
  }
  return promise;
}

export function attachImgTicketRetry(img: HTMLImageElement | null, mediaId: unknown): void {
  const mid = String(mediaId || '').trim();
  if (!img || !mid) return;
  img.dataset.mediaId = mid;
  if (img.dataset.ticketRetryBound === '1') return;
  img.dataset.ticketRetryBound = '1';
  img.addEventListener('load', () => {
    img.dataset.ticketFailed = '0';
  });
  img.addEventListener('error', () => {
    const curMid = String(img.dataset.mediaId || '').trim();
    if (!curMid) return;
    img.dataset.ticketFailed = '1';
    const curAttr = img.getAttribute('src') || '';
    const nextSrc = mediaUrl(curMid, '');
    if (
      nextSrc &&
      nextSrc !== img.dataset.lastTriedSrc &&
      nextSrc !== curAttr &&
      nextSrc !== img.src
    ) {
      img.dataset.ticketFailed = '0';
      img.dataset.lastTriedSrc = nextSrc;
      img.src = nextSrc;
      return;
    }
    const lastReq = state.mediaTicketLastReqAt.get(curMid) || 0;
    if (state.ws && state.ws.readyState === 1 && Date.now() - lastReq >= 8000) {
      requestFreshMediaTicket(curMid).then((freshTok) => {
        if (!freshTok || String(img.dataset.mediaId || '').trim() !== curMid) return;
        const freshSrc = mediaUrl(curMid, freshTok);
        if (freshSrc && freshSrc !== img.dataset.lastTriedSrc && freshSrc !== img.getAttribute('src')) {
          img.dataset.ticketFailed = '0';
          img.dataset.lastTriedSrc = freshSrc;
          img.src = freshSrc;
        }
      });
    }
  });
}

export function handleMediaLinkClick(linkEl: HTMLAnchorElement, ev: Event): boolean {
  const fMid = String((linkEl && linkEl.dataset && linkEl.dataset.mediaId) || '').trim();
  if (!fMid) return false;
  const issuedAt = state.mediaTicketIssuedAt.get(fMid) || 0;
  const hasTicket = Boolean(state.mediaTicketCache.get(fMid));
  const staleOrMissing = !hasTicket || !issuedAt || Date.now() - issuedAt > 180000;
  if (staleOrMissing && state.ws && state.ws.readyState === 1 && linkEl.dataset.refreshBypass !== '1') {
    ev.preventDefault();
    requestFreshMediaTicket(fMid).then((freshTok) => {
      const nextHref = mediaUrl(fMid, freshTok);
      if (nextHref) linkEl.setAttribute('href', nextHref);
      linkEl.dataset.refreshBypass = '1';
      try {
        linkEl.click();
      } finally {
        setTimeout(() => {
          delete linkEl.dataset.refreshBypass;
        }, 0);
      }
      showToast(freshTok ? '票据已刷新，若未自动下载请再次轻点' : '票据刷新失败，请稍后重试下载', 2800);
    });
    return true;
  }
  const curHref = mediaUrl(fMid, '');
  if (curHref) linkEl.setAttribute('href', curHref);
  return false;
}

export function openLightbox(src: string, mediaId = ''): void {
  const lbImg = $('lightboxImg') as HTMLImageElement | null;
  const lbModal = $('lightbox');
  const mid = String(mediaId || '').trim();
  const effSrc = mid ? mediaUrl(mid, '') || src : src;
  if (!effSrc || !lbImg || !lbModal) return;
  delete lbImg.dataset.ticketFailed;
  delete lbImg.dataset.lastTriedSrc;
  if (mid) {
    attachImgTicketRetry(lbImg, mid);
    const issuedAt = state.mediaTicketIssuedAt.get(mid) || 0;
    const staleOrMissing = !state.mediaTicketCache.get(mid) || !issuedAt || Date.now() - issuedAt > 180000;
    if (staleOrMissing && state.ws && state.ws.readyState === 1) {
      requestFreshMediaTicket(mid).then((freshTok) => {
        if (!freshTok || !lbModal.classList.contains('show')) return;
        if (lbImg.dataset.mediaId !== mid) return;
        const nextUrl = mediaUrl(mid, freshTok);
        if (nextUrl && nextUrl !== lbImg.getAttribute('src')) {
          lbImg.dataset.ticketFailed = '0';
          lbImg.dataset.lastTriedSrc = nextUrl;
          lbImg.src = nextUrl;
        }
      });
    }
  } else {
    delete lbImg.dataset.mediaId;
  }
  lbImg.src = effSrc;
  lbModal.classList.add('show');
}
