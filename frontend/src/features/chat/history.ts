import {
  attachImgTicketRetry,
  collectMessageMediaTickets,
  handleMediaLinkClick,
  mediaUrl,
  openLightbox,
  refreshLiveMediaTicketsInDom,
  rememberMediaTicket,
} from '../../media/tickets';
import { $, actions, state } from '../../state/store';
import type { HistoryItem, InflightState } from '../../types/protocol';
import { copyTextSafe, showToast } from '../../utils/escape';
import { svgIcon } from '../../utils/icons';
import { handleCodeCardClick, renderRichText } from '../../utils/markdown';

function formatMessageTime(ts?: number): string {
  if (!ts || !Number.isFinite(ts) || ts <= 0) return '';
  const ms = ts > 1e12 ? ts : ts * 1000;
  const d = new Date(ms);
  if (Number.isNaN(d.getTime())) return '';
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const now = new Date();
  if (
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate()
  ) {
    return `${hh}:${mm}`;
  }
  const yest = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  if (
    d.getFullYear() === yest.getFullYear() &&
    d.getMonth() === yest.getMonth() &&
    d.getDate() === yest.getDate()
  ) {
    return `昨天 ${hh}:${mm}`;
  }
  return `${d.getMonth() + 1}/${d.getDate()} ${hh}:${mm}`;
}

function syncLatestUserRowClass(): void {
  const chatScroll = $('chatScroll');
  if (!chatScroll) return;
  const userRows = chatScroll.querySelectorAll('.msg-row.user');
  userRows.forEach((r, idx) => r.classList.toggle('is-latest', idx === userRows.length - 1));
}

export function trackLiveHistoryRow(item: HistoryItem | null | undefined): void {
  if (!item || !item.id) return;
  const uid = String(item.id);
  const sig = computeHistoryItemSig(item);
  state.renderedMsgSigs.set(uid, sig);
  if (!state.renderedHistoryOrder.includes(uid)) {
    state.renderedHistoryOrder.push(uid);
  }
  if (!state.renderedHistoryConvKey && state.activeConvId) {
    state.renderedHistoryConvKey = `${state.activeSlot || ''}|${state.activeConvStore || ''}|${state.activeConvId || ''}`;
  }
}

export function hasVisibleMessages(): boolean {
  return state.renderedIds.size > 0 || state.isStreaming || Boolean(state.optimisticWaitRowId);
}

export function isNearBottom(threshold = 150): boolean {
  const chatScroll = $('chatScroll');
  if (!chatScroll) return true;
  return chatScroll.scrollHeight - chatScroll.scrollTop - chatScroll.clientHeight < threshold;
}

export function updateJumpButton(): void {
  const jumpBottomBtn = $('jumpBottomBtn');
  const jumpBtnTxt = $('jumpBtnTxt');
  if (!jumpBottomBtn) return;
  if (isNearBottom(200)) {
    state.hasUnreadBelow = false;
    jumpBottomBtn.classList.remove('show', 'has-new');
    if (jumpBtnTxt) jumpBtnTxt.style.display = 'none';
  } else {
    jumpBottomBtn.classList.add('show');
    jumpBottomBtn.classList.toggle('has-new', state.hasUnreadBelow);
    if (jumpBtnTxt) jumpBtnTxt.style.display = state.hasUnreadBelow ? 'inline' : 'none';
  }
}

export function syncTopbarScrollShade(): void {
  const tb = $('topbar');
  if (!tb) return;
  let scTop = 0;
  if (state.currentMainView === 'assistant' && $('assistantPage')) {
    scTop = $('assistantPage')!.scrollTop;
  } else if (state.currentMainView === 'more' && $('morePage')) {
    scTop = $('morePage')!.scrollTop;
  } else if ($('chatScroll')) {
    scTop = $('chatScroll')!.scrollTop;
  }
  tb.classList.toggle('is-scrolled', scTop > 12);
}

export function scrollToBottom(force = false, markNew = false): void {
  const chatScroll = $('chatScroll');
  const jumpBottomBtn = $('jumpBottomBtn');
  const jumpBtnTxt = $('jumpBtnTxt');
  if (!chatScroll) return;
  if (force || isNearBottom(165)) {
    state.hasUnreadBelow = false;
    chatScroll.scrollTop = chatScroll.scrollHeight;
    if (jumpBottomBtn) jumpBottomBtn.classList.remove('show', 'has-new');
    if (jumpBtnTxt) jumpBtnTxt.style.display = 'none';
  } else {
    if (markNew) state.hasUnreadBelow = true;
    updateJumpButton();
  }
}

export function hideHero(): void {
  const hero = $('emptyHero');
  if (hero) hero.style.display = 'none';
  actions.syncAppChromeState();
}

export function buildHeroHtml(): string {
  return '<div id="emptyHero" class="empty-hero"></div>';
}

export function resetRenderedHistoryState(): void {
  if (state.olderHistoryTimer) {
    clearTimeout(state.olderHistoryTimer);
    state.olderHistoryTimer = null;
  }
  state.renderedIds.clear();
  state.streamBuffers.clear();
  state.streamPrefixCache.clear();
  state.rawMessageTexts.clear();
  state.pendingLocalUserIds.clear();
  state.renderedHistoryOrder = [];
  state.renderedMsgSigs.clear();
  state.renderedHistoryConvKey = '';
  state.renderedHistoryHasMore = false;
  state.oldestRenderedIndex = null;
  state.loadingOlderHistory = false;
}

export function canPaginateHistory(): boolean {
  return !state.serverCapabilities || Boolean(state.serverCapabilities.history_pagination?.enabled);
}

export function cacheHistoryMediaTickets(item: HistoryItem | null | undefined): void {
  if (!item || typeof item !== 'object') return;
  (['attachments', 'images', 'files'] as const).forEach((k) => {
    const arr = item[k];
    if (!Array.isArray(arr)) return;
    arr.forEach((sub) => {
      if (sub && typeof sub === 'object' && sub.media_id && sub.media_ticket) {
        rememberMediaTicket(sub.media_id, sub.media_ticket);
      }
    });
  });
}

export function computeHistoryItemSig(item: HistoryItem | null | undefined): string {
  if (!item || typeof item !== 'object') return '';
  const normMediaList = (arr: HistoryItem['attachments']) =>
    (Array.isArray(arr) ? arr : []).map((sub) =>
      sub && typeof sub === 'object'
        ? [String(sub.media_id || ''), String(sub.name || ''), Number(sub.size || 0), Boolean(sub.is_image)]
        : String(sub || '')
    );
  return JSON.stringify([
    String(item.id || ''),
    String(item.role || ''),
    String(item.text || ''),
    String(item.model || ''),
    Number(item.duration_sec || 0),
    Array.isArray(item.steps) ? item.steps.map((s) => String(s || '')) : [],
    normMediaList(item.attachments),
    normMediaList(item.images),
    normMediaList(item.files),
  ]);
}

export function appendUserBubble(item: HistoryItem, autoScroll = true, initialReceipt = ''): void {
  const chatScroll = $('chatScroll');
  if (!chatScroll) return;
  const uid = String(item.id || 'u-hist-' + Math.random().toString(36).slice(2, 8));
  if (state.renderedIds.has(uid)) return;
  state.renderedIds.add(uid);
  if (item.text) state.rawMessageTexts.set(uid, item.text);
  hideHero();
  const row = document.createElement('div');
  row.className = 'msg-row user';
  row.id = 'row-' + uid;
  if (item.attachments && item.attachments.length) {
    const grid = document.createElement('div');
    grid.className = 'media-grid';
    grid.style.marginBottom = item.text ? '8px' : '0';
    item.attachments.forEach((a) => {
      if (a.media_id && a.media_ticket) rememberMediaTicket(a.media_id, a.media_ticket);
      if (a.is_image && a.media_id) {
        const img = document.createElement('img');
        img.className = 'chat-img';
        img.src = mediaUrl(a.media_id, a.media_ticket || '');
        attachImgTicketRetry(img, a.media_id);
        grid.appendChild(img);
    } else if (a.media_id) {
        const link = document.createElement('a');
        link.className = 'file-card';
        link.dataset.mediaId = String(a.media_id);
        link.href = mediaUrl(a.media_id, a.media_ticket || '');
        const icoSpan = document.createElement('span');
        icoSpan.innerHTML = svgIcon('file', 14);
        const nameSpan = document.createElement('span');
        nameSpan.textContent = a.name || '附件';
        link.appendChild(icoSpan);
        link.appendChild(nameSpan);
        grid.appendChild(link);
      }
    });
    row.appendChild(grid);
  }
  if (item.text) {
    const pill = document.createElement('div');
    const isLongUser = item.text.length > 600 || item.text.split('\n').length > 8;
    pill.className = 'user-pill' + (isLongUser ? ' is-collapsed' : '');
    const txtSpan = document.createElement('div');
    txtSpan.className = 'user-pill-text';
    txtSpan.textContent = item.text;
    pill.appendChild(txtSpan);
    if (isLongUser) {
      const exp = document.createElement('button');
      exp.type = 'button';
      exp.className = 'user-expand-btn';
      exp.textContent = '展开全文 ▾';
      pill.appendChild(exp);
    }
    row.appendChild(pill);
  }
  const meta = document.createElement('div');
  meta.className = 'user-meta-row';
  const rcpt = document.createElement('span');
  rcpt.className = 'user-rcpt';
  rcpt.id = 'rcpt-' + uid;
  rcpt.textContent = initialReceipt;
  meta.appendChild(rcpt);
  if (item.text) {
    const cp = document.createElement('button');
    cp.type = 'button';
    cp.className = 'user-act-btn copy-user-btn';
    cp.dataset.uid = uid;
    cp.textContent = '复制';
    const ed = document.createElement('button');
    ed.type = 'button';
    ed.className = 'user-act-btn reedit-user-btn';
    ed.dataset.uid = uid;
    ed.textContent = '重填';
    meta.appendChild(cp);
    meta.appendChild(ed);
  }
  row.appendChild(meta);
  chatScroll.appendChild(row);
  syncLatestUserRowClass();
  if (autoScroll) scrollToBottom(true);
}

export function updateThoughtAccordion(
  id: string,
  steps: string[],
  liveStatus = '',
  durationSec = 0
): void {
  const acc = document.getElementById('th-' + id);
  const lbl = document.getElementById('thlbl-' + id);
  const list = document.getElementById('thlist-' + id);
  if (!acc || !lbl || !list) return;
  const arr = Array.isArray(steps) ? steps.filter(Boolean) : [];
  if (!arr.length && !liveStatus) {
    acc.classList.remove('has-steps');
    return;
  }
  acc.classList.add('has-steps');
  if (liveStatus) {
    const sp = document.createElement('span');
    sp.className = 'status-shimmer';
    sp.textContent = liveStatus;
    lbl.replaceChildren(sp);
  } else {
    const durPart = durationSec > 0 ? ` · ${durationSec} 秒` : '';
    lbl.textContent = `已完成 ${arr.length} 步操作${durPart}`;
  }
  list.innerHTML = '';
  arr.forEach((st) => {
    const d = document.createElement('div');
    d.className = 'thought-step-item';
    const dot = document.createElement('span');
    dot.className = 'thought-step-dot';
    const tx = document.createElement('span');
    tx.textContent = st;
    d.appendChild(dot);
    d.appendChild(tx);
    list.appendChild(d);
  });
}

export function ensureAssistantRow(id: string): HTMLElement | null {
  const chatScroll = $('chatScroll');
  if (!chatScroll) return null;
  const safeId = String(id || '');
  let row = document.getElementById('row-' + safeId);
  if (!row) {
    hideHero();
    row = document.createElement('div');
    row.className = 'msg-row assistant';
    row.id = 'row-' + safeId;

    const thAcc = document.createElement('div');
    thAcc.className = 'thought-accordion';
    thAcc.id = 'th-' + safeId;
    const thBtn = document.createElement('button');
    thBtn.type = 'button';
    thBtn.className = 'thought-toggle';
    const thLbl = document.createElement('span');
    thLbl.id = 'thlbl-' + safeId;
    const thChev = document.createElement('span');
    thChev.className = 'thought-chev';
    thChev.textContent = '›';
    thBtn.appendChild(thLbl);
    thBtn.appendChild(thChev);
    const thList = document.createElement('div');
    thList.className = 'thought-steps-list';
    thList.id = 'thlist-' + safeId;
    thAcc.appendChild(thBtn);
    thAcc.appendChild(thList);

    const bub = document.createElement('div');
    bub.className = 'asst-body';
    bub.id = 'bub-' + safeId;
    bub.innerHTML = '<span class="gpt-dot"></span>';

    const act = document.createElement('div');
    act.className = 'msg-actions';
    act.id = 'act-' + safeId;
    act.style.display = 'none';

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'msg-act-btn copy-msg-btn';
    copyBtn.dataset.mid = safeId;
    copyBtn.innerHTML =
      '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>';
    copyBtn.title = '复制回复';

    const retryBtn = document.createElement('button');
    retryBtn.type = 'button';
    retryBtn.className = 'msg-act-btn retry-msg-btn';
    retryBtn.dataset.mid = safeId;
    retryBtn.innerHTML =
      '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"></polyline><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path></svg>';
    retryBtn.title = '重新生成';

    const branchBtn = document.createElement('button');
    branchBtn.type = 'button';
    branchBtn.className = 'msg-act-btn branch-msg-btn';
    branchBtn.dataset.mid = safeId;
    branchBtn.innerHTML =
      '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="3" x2="6" y2="15"></line><circle cx="18" cy="6" r="3"></circle><circle cx="6" cy="18" r="3"></circle><path d="M18 9a9 9 0 0 1-9 9"></path></svg>';
    branchBtn.title = '从此处分支新会话';

    const speakBtn = document.createElement('button');
    speakBtn.type = 'button';
    speakBtn.className = 'msg-act-btn speak-msg-btn';
    speakBtn.dataset.mid = safeId;
    speakBtn.innerHTML = svgIcon('volume-2', 13);
    speakBtn.title = '本机朗读此条回复';

    const teamBtn = document.createElement('button');
    teamBtn.type = 'button';
    teamBtn.className = 'msg-act-btn team-review-msg-btn';
    teamBtn.dataset.mid = safeId;
    teamBtn.innerHTML = svgIcon('users', 13);
    teamBtn.title = '交给 Super Teams 多智能体复核';

    const orig = document.createElement('span');
    orig.className = 'msg-origin-tag';
    orig.id = 'orig-' + safeId;

    act.appendChild(copyBtn);
    act.appendChild(retryBtn);
    act.appendChild(branchBtn);
    act.appendChild(speakBtn);
    act.appendChild(teamBtn);
    act.appendChild(orig);
    row.appendChild(thAcc);
    row.appendChild(bub);
    row.appendChild(act);
    chatScroll.appendChild(row);
  }
  return row;
}

export function shortModelLabelForOrigin(m: string): string {
  if (!m) return 'Sonnet 5.5';
  if (m.includes('电脑端')) return m;
  if (m.includes('sonnet') && m.includes('low')) return 'Sonnet 极速';
  if (m.includes('sonnet')) return 'Sonnet 5.5';
  if (m.includes('opus')) return 'Opus 5.5';
  if (m.includes('gemini-4')) return 'Gemini 4';
  if (m.includes('flash')) return 'Flash';
  return m.split('-').slice(0, 2).join(' ');
}

export function finalizeAssistantBubble(item: HistoryItem, autoScroll = true): void {
  const itemId = String(item.id || '');
  state.renderedIds.add(itemId);
  state.streamPrefixCache.delete(itemId);
  state.rawMessageTexts.set(itemId, item.text || '');
  ensureAssistantRow(itemId);
  updateThoughtAccordion(itemId, item.steps || [], '', Number(item.duration_sec || 0));
  const bub = document.getElementById('bub-' + itemId);
  const act = document.getElementById('act-' + itemId);
  const orig = document.getElementById('orig-' + itemId);
  if (!bub) return;
  const ticketMap = collectMessageMediaTickets(item);
  bub.innerHTML = renderRichText(item.text || '', ticketMap);
  bub.querySelectorAll('img.chat-img[data-media-id]').forEach((imEl) => {
    const img = imEl as HTMLImageElement;
    attachImgTicketRetry(img, img.dataset.mediaId);
  });
  if (orig) {
    const modelPart = item.model ? shortModelLabelForOrigin(item.model) : '';
    const timePart = formatMessageTime(item.ts);
    orig.textContent = modelPart && timePart ? `${modelPart} · ${timePart}` : modelPart || timePart;
  }

  if (item.images && item.images.length) {
    const grid = document.createElement('div');
    grid.className = 'media-grid';
    item.images.forEach((im) => {
      if (!im.media_id) return;
      const img = document.createElement('img');
      img.className = 'chat-img';
      img.src = mediaUrl(im.media_id, im.media_ticket || ticketMap.get(im.media_id) || '');
      img.alt = im.name || '截图';
      attachImgTicketRetry(img, im.media_id);
      grid.appendChild(img);
    });
    bub.appendChild(grid);
  }
  if (item.files && item.files.length) {
    item.files.forEach((f) => {
      const a = document.createElement('a');
      a.className = 'file-card';
      if (f.media_id) a.dataset.mediaId = String(f.media_id);
      a.href = mediaUrl(f.media_id || '', f.media_ticket || (f.media_id ? ticketMap.get(f.media_id) : '') || '');
      a.download = f.name || '';
      const kb = f.size ? ` (${(f.size / 1024).toFixed(1)} KB)` : '';
      const icoSpan = document.createElement('span');
      icoSpan.innerHTML = svgIcon('download', 14);
      const nameSpan = document.createElement('span');
      nameSpan.textContent = `下载 ${f.name || '文件'}${kb}`;
      a.appendChild(icoSpan);
      a.appendChild(nameSpan);
      bub.appendChild(a);
    });
  }
  if (act) act.style.display = item.text ? 'flex' : 'none';
  if (autoScroll) scrollToBottom();
}

export function renderHistoryBatch(
  hist: HistoryItem[],
  preserveScroll = false,
  allowDestructiveRebuild = true,
  incomingWindowStart?: number,
  incomingHasMore?: boolean
): void {
  const chatScroll = $('chatScroll');
  if (!chatScroll) return;
  const wasNearBottom = isNearBottom(180);
  const prevScrollHeight = chatScroll.scrollHeight;
  const prevScrollTop = chatScroll.scrollTop;
  if (!hist || !hist.length) {
    if (!allowDestructiveRebuild) return;
    chatScroll.innerHTML = '';
    resetRenderedHistoryState();
    return;
  }

  const effectiveWinStart = Number.isFinite(Number(incomingWindowStart))
    ? Math.max(0, Number(incomingWindowStart))
    : Math.max(0, Number(state.historyWindowStart || 0));

  const seenIds = new Set<string>();
  const normItems = hist.map((h, idx) => {
    cacheHistoryMediaTickets(h);
    const rawId =
      h && h.id
        ? String(h.id)
        : `hist-abs-${effectiveWinStart + idx}-${String((h && h.role) || 'msg')}`;
    let nid = rawId;
    if (seenIds.has(nid)) {
      nid = `${rawId}#${idx}`;
      let dupSeq = 2;
      while (seenIds.has(nid)) {
        nid = `${rawId}#${idx}_${dupSeq++}`;
      }
    }
    seenIds.add(nid);
    const obj: HistoryItem = h && h.id === nid ? h : Object.assign({}, h || { role: 'user' }, { id: nid });
    return { id: nid, obj, sig: computeHistoryItemSig(obj) };
  });
  refreshLiveMediaTicketsInDom();

  const convKey = `${state.activeSlot || ''}|${state.activeConvStore || ''}|${state.activeConvId || ''}`;
  const wantMore = Boolean(state.hasMoreHistory && state.activeConvId);
  const prevLen = state.renderedHistoryOrder.length;
  const domRows = Array.from(chatScroll.children).filter(
    (el) => el && el.classList && el.classList.contains('msg-row')
  ) as HTMLElement[];

  // Preserve prepended older history during background silent tail syncs
  let tailStartOffset = 0;
  let canIncremental = Boolean(
    preserveScroll &&
      state.activeConvId &&
      convKey === state.renderedHistoryConvKey &&
      prevLen > 0 &&
      domRows.length === prevLen &&
      !state.optimisticWaitRowId
  );
  const isExpandedTailRefresh = Boolean(
    state.oldestRenderedIndex !== null &&
      effectiveWinStart > state.oldestRenderedIndex &&
      normItems.length > 0
  );
  if (canIncremental) {
    if (isExpandedTailRefresh) {
      const anchorIdx = state.renderedHistoryOrder.indexOf(normItems[0].id);
      if (anchorIdx >= 0 && anchorIdx <= prevLen && anchorIdx + normItems.length >= prevLen) {
        tailStartOffset = anchorIdx;
      } else if (
        state.oldestRenderedIndex !== null &&
        effectiveWinStart - state.oldestRenderedIndex === prevLen
      ) {
        tailStartOffset = prevLen;
      } else {
        canIncremental = false;
      }
    } else if (wantMore === state.renderedHistoryHasMore && normItems.length >= prevLen) {
      tailStartOffset = 0;
    } else {
      canIncremental = false;
    }
  }
  if (canIncremental) {
    for (let i = 0; i < prevLen; i++) {
      const expId = state.renderedHistoryOrder[i];
      const rowEl = domRows[i];
      if (!rowEl || rowEl.id !== 'row-' + expId) {
        canIncremental = false;
        break;
      }
      if (i >= tailStartOffset) {
        const tailItem = normItems[i - tailStartOffset];
        if (!tailItem || tailItem.id !== expId) {
          canIncremental = false;
          break;
        }
      }
    }
  }
  if (canIncremental) {
    const lastPrevRow = domRows[prevLen - 1];
    if (!lastPrevRow || chatScroll.lastElementChild !== lastPrevRow) {
      canIncremental = false;
    }
  }

  if (canIncremental) {
    let anchorRowId = '';
    let anchorOffset = 0;
    if (!wasNearBottom) {
      for (const r of domRows) {
        if (r && r.offsetTop + r.offsetHeight >= prevScrollTop) {
          anchorRowId = r.id;
          anchorOffset = prevScrollTop - r.offsetTop;
          break;
        }
      }
    }
    const moreBtn = chatScroll.querySelector('.load-more-btn');
    if (moreBtn) {
      moreBtn.textContent = `加载更早消息（共约 ${state.totalConvMessages} 条）`;
    }
    let anyChanged = false;
    for (let ti = 0; ti < normItems.length; ti++) {
      const domIdx = tailStartOffset + ti;
      const entry = normItems[ti];
      if (domIdx < prevLen) {
        if (state.renderedMsgSigs.get(entry.id) === entry.sig) continue;
        anyChanged = true;
        if (entry.obj.role === 'user') {
          const oldRow = document.getElementById('row-' + entry.id);
          const nextSib = oldRow ? oldRow.nextSibling : null;
          if (oldRow) oldRow.remove();
          state.renderedIds.delete(entry.id);
          appendUserBubble(entry.obj, false);
          const newRow = document.getElementById('row-' + entry.id);
          if (nextSib && newRow && newRow.parentNode === chatScroll) {
            chatScroll.insertBefore(newRow, nextSib);
          }
        } else {
          finalizeAssistantBubble(entry.obj, false);
        }
        state.renderedMsgSigs.set(entry.id, entry.sig);
      } else {
        anyChanged = true;
        if (entry.obj.role === 'user') appendUserBubble(entry.obj, false);
        else finalizeAssistantBubble(entry.obj, false);
        state.renderedHistoryOrder.push(entry.id);
        state.renderedMsgSigs.set(entry.id, entry.sig);
      }
    }
    if (anyChanged && wasNearBottom) {
      scrollToBottom(true);
    } else if (anyChanged && anchorRowId) {
      const aEl = document.getElementById(anchorRowId);
      if (aEl && aEl.parentNode === chatScroll) {
        chatScroll.scrollTop = Math.max(0, aEl.offsetTop + anchorOffset);
      } else {
        chatScroll.scrollTop = prevScrollTop;
      }
      updateJumpButton();
    } else {
      chatScroll.scrollTop = prevScrollTop;
      updateJumpButton();
    }
    return;
  }

  if (!allowDestructiveRebuild) {
    return;
  }

  chatScroll.innerHTML = '';
  resetRenderedHistoryState();
  state.renderedHistoryConvKey = state.activeConvId ? convKey : '';
  state.historyWindowStart = effectiveWinStart;
  const resolvedHasMore =
    typeof incomingHasMore === 'boolean'
      ? incomingHasMore || effectiveWinStart > 0
      : effectiveWinStart > 0 || Boolean(state.hasMoreHistory);
  state.hasMoreHistory = resolvedHasMore;
  const rebuildWantMore = Boolean(state.hasMoreHistory && state.activeConvId);
  state.renderedHistoryHasMore = rebuildWantMore;

  if (rebuildWantMore) {
    const bar = document.createElement('div');
    bar.className = 'load-more-bar';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'load-more-btn';
    if (!canPaginateHistory()) {
      btn.disabled = true;
      btn.classList.add('is-unsupported');
      btn.textContent = `当前主机网关版本不支持分页加载更早消息（共约 ${state.totalConvMessages} 条，请升级电脑端 Stayy）`;
    } else {
      btn.textContent = `加载更早消息（共约 ${state.totalConvMessages} 条）`;
      btn.onclick = () => {
        if (!canPaginateHistory()) {
          showToast('当前电脑端网关版本不支持分页加载更早消息，请升级桌面端 Stayy');
          return;
        }
        if (state.loadingOlderHistory || !state.ws || state.ws.readyState !== 1) return;
        state.loadingOlderHistory = true;
        btn.disabled = true;
        btn.textContent = '正在加载...';
        if (state.olderHistoryTimer) clearTimeout(state.olderHistoryTimer);
        state.olderHistoryTimer = setTimeout(() => {
          state.olderHistoryTimer = null;
          if (!state.loadingOlderHistory) return;
          state.loadingOlderHistory = false;
          btn.disabled = false;
          btn.textContent = `加载更早消息（共约 ${state.totalConvMessages} 条 · 点击重试）`;
          showToast('加载更早消息超时，当前主机网关可能不支持分页加载', 3000);
        }, 8000);
        state.ws.send(
          JSON.stringify({
            type: 'load_older_history',
            conversation_id: state.activeConvId,
            store: state.activeConvStore || 'auto',
            before_index: state.historyWindowStart,
            max_messages: 200,
          })
        );
      };
    }
    bar.appendChild(btn);
    chatScroll.appendChild(bar);
  }

  normItems.forEach((entry) => {
    if (entry.obj.role === 'user') appendUserBubble(entry.obj, false);
    else finalizeAssistantBubble(entry.obj, false);
    state.renderedHistoryOrder.push(entry.id);
    state.renderedMsgSigs.set(entry.id, entry.sig);
  });
  state.oldestRenderedIndex = effectiveWinStart;

  if (!preserveScroll || wasNearBottom) {
    scrollToBottom(true);
  } else {
    const deltaH = chatScroll.scrollHeight - prevScrollHeight;
    chatScroll.scrollTop = Math.max(0, prevScrollTop + (deltaH > 0 ? deltaH : 0));
    updateJumpButton();
  }
}

export function prependOlderHistoryBatch(
  hist: HistoryItem[],
  windowStart: number,
  hasMore: boolean,
  totalMessages: number
): void {
  const chatScroll = $('chatScroll');
  if (state.olderHistoryTimer) {
    clearTimeout(state.olderHistoryTimer);
    state.olderHistoryTimer = null;
  }
  state.loadingOlderHistory = false;
  state.historyWindowStart = Math.max(0, Number(windowStart || 0));
  state.oldestRenderedIndex =
    state.oldestRenderedIndex === null
      ? state.historyWindowStart
      : Math.min(state.oldestRenderedIndex, state.historyWindowStart);
  state.hasMoreHistory = Boolean(hasMore);
  state.totalConvMessages = Math.max(state.totalConvMessages, Number(totalMessages || 0));
  state.renderedHistoryHasMore = Boolean(hasMore);

  if (!chatScroll) return;
  const prevScrollHeight = chatScroll.scrollHeight;
  const prevScrollTop = chatScroll.scrollTop;

  const loadBar = chatScroll.querySelector('.load-more-bar');
  if (!hasMore && loadBar) {
    loadBar.remove();
  } else if (loadBar) {
    const btn = loadBar.querySelector('.load-more-btn') as HTMLButtonElement | null;
    if (btn) {
      btn.disabled = false;
      btn.textContent = `加载更早消息（共约 ${state.totalConvMessages} 条）`;
    }
  }

  const anchorNode = (loadBar && loadBar.parentNode === chatScroll ? loadBar.nextSibling : chatScroll.firstChild) as Node | null;
  const seenExisting = new Set<string>(state.renderedHistoryOrder);
  const prependedIds: string[] = [];

  (hist || []).forEach((h, idx) => {
    cacheHistoryMediaTickets(h);
    const rawId = h && h.id ? String(h.id) : `hist-abs-${state.historyWindowStart + idx}-${String((h && h.role) || 'msg')}`;
    let nid = rawId;
    if (seenExisting.has(nid)) {
      const absIdx = state.historyWindowStart + idx;
      nid = `${rawId}#${absIdx}`;
      let dupSeq = 2;
      while (seenExisting.has(nid)) {
        nid = `${rawId}#${absIdx}_${dupSeq++}`;
      }
    }
    seenExisting.add(nid);
    const obj: HistoryItem = h && h.id === nid ? h : Object.assign({}, h || { role: 'user' }, { id: nid });
    const sig = computeHistoryItemSig(obj);
    if (obj.role === 'user') appendUserBubble(obj, false);
    else finalizeAssistantBubble(obj, false);
    const rowEl = document.getElementById('row-' + nid);
    if (rowEl && rowEl.parentNode === chatScroll && anchorNode && rowEl !== anchorNode) {
      chatScroll.insertBefore(rowEl, anchorNode);
    }
    prependedIds.push(nid);
    state.renderedMsgSigs.set(nid, sig);
  });

  if (prependedIds.length > 0) {
    state.renderedHistoryOrder = [...prependedIds, ...state.renderedHistoryOrder];
  }
  syncLatestUserRowClass();
  refreshLiveMediaTicketsInDom();

  const addedHeight = chatScroll.scrollHeight - prevScrollHeight;
  chatScroll.scrollTop = Math.max(0, prevScrollTop + (addedHeight > 0 ? addedHeight : 0));
  updateJumpButton();
}

export function clearConversationLoading(): void {
  state.pendingSelectConvId = '';
  if (state.pendingSelectTimer) {
    clearTimeout(state.pendingSelectTimer);
    state.pendingSelectTimer = null;
  }
  document.querySelectorAll('.conv-item.is-loading').forEach((el) => el.classList.remove('is-loading'));
}

export function markConversationLoading(cid: string): void {
  clearConversationLoading();
  const targetCid = String(cid || '');
  state.pendingSelectConvId = targetCid;
  if (targetCid) {
    document.querySelectorAll('.conv-item').forEach((el) => {
      const htmlEl = el as HTMLElement;
      if (htmlEl.dataset && htmlEl.dataset.cid === targetCid) htmlEl.classList.add('is-loading');
    });
  }
  const subInfo = $('subInfo');
  if (subInfo) subInfo.textContent = '正在加载对话...';
  state.pendingSelectTimer = setTimeout(() => {
    clearConversationLoading();
    actions.refreshHeaderSubtitle();
  }, 8000);
}

export function restoreInflightStream(inf: InflightState): void {
  if (!inf || !inf.msg_id) return;
  actions.clearOptimisticPlaceholder();
  actions.setStreamingState(true);
  state.activeStreamMsgId = inf.msg_id;
  const curText = inf.text || '';
  state.streamBuffers.set(inf.msg_id, curText);
  state.rawMessageTexts.set(inf.msg_id, curText);
  ensureAssistantRow(inf.msg_id);
  updateThoughtAccordion(inf.msg_id, inf.steps || [], inf.status || '');
  const bub = document.getElementById('bub-' + inf.msg_id);
  if (bub) {
    if (curText) {
      bub.innerHTML = renderRichText(curText) + '<span class="gpt-dot"></span>';
      bub.querySelectorAll('img.chat-img[data-media-id]').forEach((imEl) => {
        const img = imEl as HTMLImageElement;
        attachImgTicketRetry(img, img.dataset.mediaId);
      });
    } else {
      bub.innerHTML = '<span class="gpt-dot"></span>';
    }
  }
  scrollToBottom(true);
}

function renderStreamingMarkdownCached(msgId: string, fullText: string): string {
  // Split at the last double-newline where all prior fenced code blocks are closed
  const lastBreak = fullText.lastIndexOf('\n\n');
  if (lastBreak > 120) {
    const candPrefix = fullText.slice(0, lastBreak);
    const fenceMatches = candPrefix.match(/```/g);
    if (!fenceMatches || fenceMatches.length % 2 === 0) {
      const tail = fullText.slice(lastBreak + 2);
      const cached = state.streamPrefixCache.get(msgId);
      let stableHtml = '';
      if (cached && cached.stableText === candPrefix) {
        stableHtml = cached.stableHtml;
      } else {
        stableHtml = renderRichText(candPrefix);
        state.streamPrefixCache.set(msgId, { stableText: candPrefix, stableHtml });
      }
      return stableHtml + (tail ? renderRichText(tail) : '');
    }
  }
  return renderRichText(fullText);
}

export function flushStreamRender(msgId: string): void {
  state.streamRenderPending.delete(msgId);
  const cur = state.streamBuffers.get(msgId);
  if (typeof cur !== 'string') return;
  const bub = document.getElementById('bub-' + msgId);
  if (!bub) return;
  // Avoid destroying user's active text selection mid-stream
  if (typeof window !== 'undefined' && typeof window.getSelection === 'function') {
    const sel = window.getSelection();
    if (sel && !sel.isCollapsed && sel.anchorNode && bub.contains(sel.anchorNode)) {
      return;
    }
  }
  const expandedIdxs = new Set<number>();
  bub.querySelectorAll('.code-card').forEach((card, idx) => {
    if (card.querySelector('.code-expand-bar') && !card.classList.contains('collapsed')) {
      expandedIdxs.add(idx);
    }
  });
  bub.innerHTML = renderStreamingMarkdownCached(msgId, cur) + '<span class="gpt-dot"></span>';
  if (expandedIdxs.size > 0) {
    const nextCards = bub.querySelectorAll('.code-card');
    expandedIdxs.forEach((idx) => {
      const c = nextCards[idx];
      if (!c) return;
      c.classList.remove('collapsed');
      const eb = c.querySelector('.code-expand-bar');
      if (eb) eb.textContent = '收起长代码 ▴';
    });
  }
  bub.querySelectorAll('img.chat-img[data-media-id]').forEach((imEl) => {
    const img = imEl as HTMLImageElement;
    attachImgTicketRetry(img, img.dataset.mediaId);
  });
  scrollToBottom(false, true);
}

export function scheduleStreamRender(msgId: string): void {
  if (!msgId) return;
  state.streamRenderPending.add(msgId);
  if (state.streamRenderTimer) return;
  state.streamRenderTimer = setTimeout(() => {
    state.streamRenderTimer = null;
    requestAnimationFrame(() => {
      const ids = Array.from(state.streamRenderPending);
      ids.forEach((id) => flushStreamRender(id));
    });
  }, 42);
}

export function initChatHistoryBindings(): void {
  const chatScroll = $('chatScroll');
  const jumpBottomBtn = $('jumpBottomBtn');
  if (!chatScroll) return;

  chatScroll.addEventListener('click', (e) => {
    const target = e.target as HTMLElement | null;
    if (!target) return;
    const thToggle = target.closest('.thought-toggle');
    if (thToggle) {
      const acc = thToggle.closest('.thought-accordion');
      if (acc) acc.classList.toggle('open');
      return;
    }
    if (handleCodeCardClick(target)) {
      return;
    }
    const userExpBtn = target.closest('.user-expand-btn') as HTMLElement | null;
    if (userExpBtn) {
      const pill = userExpBtn.closest('.user-pill');
      if (pill) {
        const collapsed = pill.classList.toggle('is-collapsed');
        userExpBtn.textContent = collapsed ? '展开全文 ▾' : '收起 ▴';
      }
      return;
    }
    const userPill = target.closest('.user-pill');
    if (userPill) {
      const uRow = userPill.closest('.msg-row.user');
      if (uRow) uRow.classList.toggle('show-meta');
      return;
    }
    const sug = target.closest('.suggest-pill') as HTMLElement | null;
    if (sug) {
      if (sug.dataset.cmd) actions.sendChat(sug.dataset.cmd);
      else if (sug.dataset.act === 'chats') actions.openDrawer();
      else if (sug.dataset.act === 'files') actions.openWsModal();
      else if (sug.dataset.act === 'desktop') actions.openDesktopModal();
      return;
    }
    const fileCard = target.closest('a.file-card[data-media-id]') as HTMLAnchorElement | null;
    if (fileCard && handleMediaLinkClick(fileCard, e)) {
      return;
    }
    const zoomImg = target.closest('.chat-img') as HTMLImageElement | null;
    if (zoomImg && zoomImg.src) {
      const zMid = String((zoomImg.dataset && zoomImg.dataset.mediaId) || '').trim();
      openLightbox(zMid ? mediaUrl(zMid, '') : zoomImg.src, zMid);
      return;
    }
    const userCopyBtn = target.closest('.copy-user-btn') as HTMLElement | null;
    if (userCopyBtn && userCopyBtn.dataset.uid) {
      const uTxt = state.rawMessageTexts.get(userCopyBtn.dataset.uid) || '';
      if (uTxt) void copyTextSafe(uTxt, userCopyBtn, '已复制');
      return;
    }
    const userEditBtn = target.closest('.reedit-user-btn') as HTMLElement | null;
    if (userEditBtn && userEditBtn.dataset.uid) {
      const uTxt = state.rawMessageTexts.get(userEditBtn.dataset.uid) || '';
      const msgInput = $('msgInput') as HTMLTextAreaElement | null;
      if (uTxt && msgInput) {
        msgInput.value = uTxt;
        msgInput.dispatchEvent(new Event('input'));
        msgInput.focus();
      }
      return;
    }
    const retryBtn = target.closest('.retry-msg-btn') as HTMLElement | null;
    if (retryBtn && retryBtn.dataset.mid) {
      if (state.isStreaming) {
        showToast('请先等待或停止当前生成');
        return;
      }
      const row = document.getElementById('row-' + retryBtn.dataset.mid);
      let prev = row ? row.previousElementSibling : null;
      while (prev && !prev.classList.contains('user')) prev = prev.previousElementSibling;
      const uCopy = prev && (prev.querySelector('.copy-user-btn') as HTMLElement | null);
      const rawPrev = uCopy && uCopy.dataset.uid ? state.rawMessageTexts.get(uCopy.dataset.uid) || '' : '';
      const pill = prev && prev.querySelector('.user-pill');
      const retryPrompt = (rawPrev || (pill && pill.textContent) || '').trim();
      if (retryPrompt) actions.sendChat(retryPrompt);
      return;
    }
    const branchBtn = target.closest('.branch-msg-btn') as HTMLElement | null;
    if (branchBtn && branchBtn.dataset.mid) {
      if (!state.ws || state.ws.readyState !== 1) {
        showToast('尚未连接服务器');
        return;
      }
      if (state.branchingInFlight) {
        showToast('正在创建分支新会话，请稍候...');
        return;
      }
      const fullTxt = (state.rawMessageTexts.get(branchBtn.dataset.mid) || '').trim();
      if (!fullTxt) {
        showToast('当前消息暂无可分支正文');
        return;
      }
      const codePoints = Array.from(fullTxt);
      const snippet = codePoints.slice(0, 600).join('') + (codePoints.length > 600 ? '…' : '');
      const reqId = 'br-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 6);
      actions.saveCurrentSlotState();
      state.branchingInFlight = true;
      state.branchDraftByReq.set(
        reqId,
        `基于上一条会话结论摘录继续探索新方案：\n> ${snippet.replace(/\n/g, '\n> ')}\n\n我的新想法：`
      );
      setTimeout(() => {
        if (!state.branchDraftByReq.has(reqId)) return;
        state.branchDraftByReq.delete(reqId);
        if (state.branchDraftByReq.size === 0) {
          state.branchingInFlight = false;
        }
      }, 6000);
      state.ws.send(
        JSON.stringify({ type: 'new_conversation', workspace: '', target: state.activeConvStore || 'ide', req_id: reqId })
      );
      return;
    }
    const speakBtn = target.closest('.speak-msg-btn') as HTMLElement | null;
    if (speakBtn && speakBtn.dataset.mid) {
      const rawTxt = (state.rawMessageTexts.get(speakBtn.dataset.mid) || '').trim();
      if (!rawTxt || typeof window === 'undefined' || !('speechSynthesis' in window)) {
        showToast('当前浏览器不支持本机朗读');
        return;
      }
      if (speakBtn.classList.contains('speaking')) {
        try {
          window.speechSynthesis.cancel();
        } catch {
          // Ignore
        }
        speakBtn.classList.remove('speaking');
        return;
      }
      try {
        document.querySelectorAll('.speak-msg-btn.speaking').forEach((b) => b.classList.remove('speaking'));
        window.speechSynthesis.cancel();
        const utt = new SpeechSynthesisUtterance(rawTxt.slice(0, 1200));
        utt.lang = 'zh-CN';
        speakBtn.classList.add('speaking');
        utt.onend = () => speakBtn.classList.remove('speaking');
        utt.onerror = () => speakBtn.classList.remove('speaking');
        window.speechSynthesis.speak(utt);
      } catch {
        speakBtn.classList.remove('speaking');
      }
      return;
    }
    const teamBtn = target.closest('.team-review-msg-btn') as HTMLElement | null;
    if (teamBtn && teamBtn.dataset.mid) {
      const rawTxt = (state.rawMessageTexts.get(teamBtn.dataset.mid) || '').trim();
      if (!rawTxt) {
        showToast('当前回复暂无可供复核的文本');
        return;
      }
      if (state.serverCapabilities && !state.serverCapabilities.super_teams?.enabled) {
        showToast('当前电脑端网关版本不支持 Super Teams 联动');
        return;
      }
      const snippet = rawTxt.length > 1800 ? rawTxt.slice(0, 1800) + '…' : rawTxt;
      actions.openSuperTeamsWithDraft(`请帮我独立复核以下 Stayy 主会话回复的方案与边界风险：\n\n${snippet}`);
      return;
    }
    const msgBtn = target.closest('.copy-msg-btn') as HTMLElement | null;
    if (msgBtn && msgBtn.dataset.mid) {
      const rawTxt = state.rawMessageTexts.get(msgBtn.dataset.mid) || '';
      if (rawTxt) void copyTextSafe(rawTxt, msgBtn, '已复制');
    }
  });

  chatScroll.addEventListener(
    'scroll',
    () => {
      updateJumpButton();
      syncTopbarScrollShade();
    },
    { passive: true }
  );
  $('assistantPage')?.addEventListener('scroll', syncTopbarScrollShade, { passive: true });
  $('morePage')?.addEventListener('scroll', syncTopbarScrollShade, { passive: true });
  if (jumpBottomBtn) {
    jumpBottomBtn.onclick = () => {
      state.hasUnreadBelow = false;
      chatScroll.scrollTo({ top: chatScroll.scrollHeight, behavior: 'smooth' });
      updateJumpButton();
    };
  }
}

export function buildCurrentChatMarkdown(): { filename: string; markdown: string; count: number } {
  const chatScroll = $('chatScroll');
  const title = (state.activeConvTitle || 'Stayy 对话记录').trim();
  const engine = actions.storeDisplayName(state.activeConvStore || '') || state.currentModelLabel || 'Stayy';
  const wsName = $('subInfo')?.dataset.wsName || '';
  const nowStr = new Date().toLocaleString('zh-CN', { hour12: false });
  const lines: string[] = [
    `# ${title}`,
    '',
    `- 引擎：${engine}`,
    ...(wsName ? [`- 工作区：${wsName}`] : []),
    `- 导出时间：${nowStr}`,
    '',
    '---',
    '',
  ];
  let count = 0;
  if (chatScroll) {
    const rows = Array.from(chatScroll.querySelectorAll('.msg-row')) as HTMLElement[];
    rows.forEach((row) => {
      const id = String(row.id || '').replace(/^row-/, '');
      const isUser = row.classList.contains('user');
      const raw =
        (id && state.rawMessageTexts.get(id)) ||
        (isUser
          ? (row.querySelector('.user-pill-text') as HTMLElement | null)?.textContent || ''
          : (row.querySelector('.asst-body') as HTMLElement | null)?.textContent || '');
      const text = String(raw || '').trim();
      if (!text) return;
      count += 1;
      lines.push(isUser ? '## 用户' : '## 助手', '', text, '', '---', '');
    });
  }
  const safeBase = title.replace(/[\\/:*?"<>|\r\n]+/g, '-').replace(/\s+/g, '-').slice(0, 48) || 'stayy-chat';
  const stamp = new Date().toISOString().slice(0, 10);
  return {
    filename: `${safeBase}-${stamp}.md`,
    markdown: lines.join('\n'),
    count,
  };
}

export function exportCurrentChatMarkdown(copyOnly = false): void {
  const { filename, markdown, count } = buildCurrentChatMarkdown();
  if (count === 0) {
    showToast('当前对话暂无可导出的消息');
    return;
  }
  if (copyOnly) {
    void copyTextSafe(markdown, null, `已复制 ${count} 条对话记录 (Markdown)`);
    return;
  }
  try {
    const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
    showToast(`已导出 ${count} 条消息至 ${filename}`);
  } catch {
    void copyTextSafe(markdown, null, '已降级复制对话 Markdown 全文');
  }
}
