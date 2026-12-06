import { mediaUrl } from '../media/tickets';
import { $, state } from '../state/store';
import { copyTextSafe, escapeHtml } from './escape';
import { highlightCode } from './highlight';
import { svgIcon } from './icons';

export function formatInlineMarkdown(escapedLine: string, ticketMap: Map<string, string> | null = null): string {
  const codeSlots: string[] = [];
  let s = String(escapedLine || '')
    .replace(/\x00/g, '')
    .replace(/`([^`\n]+)`/g, (_, code: string) => {
      const idx = codeSlots.push(`<code>${code}</code>`) - 1;
      return `\x00C${idx}\x00`;
    });
  // Markdown images: /dl/ local media loads automatically; external https?:// renders a click-to-load gate
  // to block prompt-injection data exfiltration and passive IP/Referer leaks.
  s = s.replace(/!\[([^\]]*)\]\(((?:https?:\/\/|\/dl\/)[^\s)]+)\)/g, (_, alt: string, url: string) => {
    if (url.startsWith('/dl/')) {
      const rawTail = url.slice(4);
      const qPos = rawTail.indexOf('?');
      const rawId = qPos >= 0 ? rawTail.slice(0, qPos) : rawTail;
      let decId = rawId;
      try {
        decId = decodeURIComponent(rawId);
      } catch {
        decId = rawId;
      }
      let qTicket = '';
      if (qPos >= 0) {
        try {
          qTicket = new URLSearchParams(rawTail.slice(qPos + 1).replace(/&amp;/g, '&')).get('ticket') || '';
        } catch {
          qTicket = '';
        }
      }
      const ticket = (ticketMap && ticketMap.get(decId)) || state.mediaTicketCache.get(decId) || qTicket || '';
      const finalUrl = escapeHtml(mediaUrl(decId, ticket));
      const dataMediaAttr = decId ? ` data-media-id="${escapeHtml(decId)}"` : '';
      const idx = codeSlots.push(`<img class="chat-img"${dataMediaAttr} src="${finalUrl}" alt="${alt}" />`) - 1;
      return `\x00C${idx}\x00`;
    }
    let hostLabel = '外链';
    try {
      hostLabel = new URL(url.replace(/&amp;/g, '&')).hostname || '外链';
    } catch {
      hostLabel = '外链';
    }
    const altPart = alt ? ` · ${alt}` : '';
    const idx =
      codeSlots.push(
        `<button type="button" class="ext-img-gate" data-ext-src="${url}" data-ext-alt="${alt}">${svgIcon('image', 13)}<span>外部图片${altPart}（${escapeHtml(hostLabel)} · 点按加载）</span></button>`
      ) - 1;
    return `\x00C${idx}\x00`;
  });
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, (_, label: string, url: string) => {
    const idx = codeSlots.push(`<a href="${url}" target="_blank" rel="noopener">${label}</a>`) - 1;
    return `\x00C${idx}\x00`;
  });
  s = s.replace(/(^|[\s(])(https?:\/\/[^\s<)]+)/g, (_, prefix: string, url: string) => {
    const idx = codeSlots.push(`<a href="${url}" target="_blank" rel="noopener">${url}</a>`) - 1;
    return `${prefix}\x00C${idx}\x00`;
  });
  s = s.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/~~([^~\n]+?)~~/g, '<del>$1</del>');
  s = s.replace(/(^|[^\w*])\*([^\s*](?:[^*\n]*?[^\s*])?)\*(?=[^\w*]|$)/g, '$1<em>$2</em>');
  s = s.replace(/\x00C(\d+)\x00/g, (_, idx: string) => codeSlots[Number(idx)] || '');
  return s;
}

export function isTableStartAt(lines: string[], idx: number): boolean {
  return (
    idx >= 0 &&
    idx + 1 < lines.length &&
    lines[idx].trim().includes('|') &&
    /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[idx + 1])
  );
}

export function renderMarkdownBlocks(textBlock: string, ticketMap: Map<string, string> | null = null): string {
  const lines = textBlock.split('\n');
  const out: string[] = [];
  let i = 0;

  while (i < lines.length) {
    const loopStart = i;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed) {
      i++;
      continue;
    }

    if (/^(-{3,}|\*{3,})$/.test(trimmed)) {
      out.push('<hr/>');
      i++;
      continue;
    }

    const hm = trimmed.match(/^(#{1,6})\s+(.+)$/);
    if (hm) {
      const lvl = hm[1].length;
      out.push(`<h${lvl}>${formatInlineMarkdown(escapeHtml(hm[2]), ticketMap)}</h${lvl}>`);
      i++;
      continue;
    }

    if (isTableStartAt(lines, i)) {
      const parseCells = (rowStr: string) =>
        rowStr
          .trim()
          .replace(/^\||\|$/g, '')
          .split('|')
          .map((c) => formatInlineMarkdown(escapeHtml(c.trim()), ticketMap));
      const headers = parseCells(rawLine);
      i += 2;
      const bodyRows: string[][] = [];
      while (i < lines.length && lines[i].trim().includes('|')) {
        bodyRows.push(parseCells(lines[i]));
        i++;
      }
      const thHtml = headers.map((h) => `<th>${h}</th>`).join('');
      const tbHtml = bodyRows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('');
      out.push(`<div class="table-wrap"><table><thead><tr>${thHtml}</tr></thead><tbody>${tbHtml}</tbody></table></div>`);
      continue;
    }

    if (/^\s*(?:>|&gt;)/.test(rawLine)) {
      const qLines: string[] = [];
      while (i < lines.length && /^\s*(?:>|&gt;)/.test(lines[i])) {
        qLines.push(formatInlineMarkdown(escapeHtml(lines[i].replace(/^\s*(?:>|&gt;)\s?/, '')), ticketMap));
        i++;
      }
      if (i === loopStart) i++;
      out.push(`<blockquote>${qLines.join('<br/>')}</blockquote>`);
      continue;
    }

    if (/^\s*[-*•]\s+/.test(rawLine)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) {
        const itemRaw = lines[i].replace(/^\s*[-*•]\s+/, '');
        const tm = itemRaw.match(/^\[([ xX])\]\s+(.*)$/);
        if (tm) {
          const done = tm[1].toLowerCase() === 'x';
          const box = `<span class="md-task${done ? ' checked' : ''}">${done ? '✓' : ''}</span>`;
          items.push(`<li class="md-task-item">${box}<span>${formatInlineMarkdown(escapeHtml(tm[2]), ticketMap)}</span></li>`);
        } else {
          items.push(`<li>${formatInlineMarkdown(escapeHtml(itemRaw), ticketMap)}</li>`);
        }
        i++;
      }
      out.push(`<ul>${items.join('')}</ul>`);
      continue;
    }

    if (/^\s*\d+\.\s+/.test(rawLine)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(`<li>${formatInlineMarkdown(escapeHtml(lines[i].replace(/^\s*\d+\.\s+/, '')), ticketMap)}</li>`);
        i++;
      }
      out.push(`<ol>${items.join('')}</ol>`);
      continue;
    }

    const pLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^(#{1,6}\s+|-{3,}$|\*{3,}$|\s*[-*•]\s+|\s*\d+\.\s+|\s*(?:>|&gt;))/.test(lines[i]) &&
      !isTableStartAt(lines, i)
    ) {
      pLines.push(formatInlineMarkdown(escapeHtml(lines[i]), ticketMap));
      i++;
    }
    if (pLines.length) out.push(`<p>${pLines.join('<br/>')}</p>`);
    else if (i === loopStart) i++;
  }
  return out.join('');
}

export function isPreviewableMarkup(lang: string, codeText: string): boolean {
  const l = String(lang || '').toLowerCase();
  if (l === 'html' || l === 'htm' || l === 'svg') return true;
  const head = String(codeText || '').trim().slice(0, 120).toLowerCase();
  return head.startsWith('<!doctype html') || head.startsWith('<html') || head.startsWith('<svg');
}

export function buildSandboxedCanvasDoc(rawCode: string): string {
  // Static sandbox policy with `script-src 'none'` keeps preview isolated & strict CSP compliant
  const cspPolicy =
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; img-src data: blob:; font-src data:; media-src data: blob:; connect-src 'none'; form-action 'none'; base-uri 'none';";
  const trimmed = String(rawCode || '').trim();
  const isSvg = trimmed.slice(0, 200).toLowerCase().startsWith('<svg');
  const sourceHtml = isSvg
    ? `<!DOCTYPE html><html><head><style>body{margin:0;display:flex;align-items:center;justify-content:center;min-height:100vh;background:#111;color:#fff}</style></head><body>${trimmed}</body></html>`
    : trimmed;

  const parser = new DOMParser();
  const doc = parser.parseFromString(sourceHtml, 'text/html');
  doc.querySelectorAll('base, meta[http-equiv], script').forEach((el) => el.remove());

  if (!doc.head) {
    const h = doc.createElement('head');
    doc.documentElement.insertBefore(h, doc.documentElement.firstChild);
  }
  if (!doc.querySelector('meta[name="viewport"]')) {
    const vp = doc.createElement('meta');
    vp.setAttribute('name', 'viewport');
    vp.setAttribute('content', 'width=device-width,initial-scale=1');
    doc.head.prepend(vp);
  }
  const cs = doc.createElement('meta');
  cs.setAttribute('charset', 'utf-8');
  const cspEl = doc.createElement('meta');
  cspEl.setAttribute('http-equiv', 'Content-Security-Policy');
  cspEl.setAttribute('content', cspPolicy);
  doc.head.prepend(cs);
  doc.head.prepend(cspEl);

  return '<!DOCTYPE html>\n' + doc.documentElement.outerHTML;
}

export function openCanvasPreview(rawCode: string, title = 'Canvas 实时预览'): void {
  const titleEl = $('canvasTitle');
  const frame = $('canvasFrame') as HTMLIFrameElement | null;
  const srcView = $('canvasSrcView');
  const tabPrev = $('canvasTabPrev');
  const tabSrc = $('canvasTabSrc');
  const modal = $('canvasModal');
  if (!titleEl || !frame || !srcView || !tabPrev || !tabSrc || !modal) return;

  titleEl.textContent = title;
  const trimmed = String(rawCode || '').trim();
  frame.setAttribute('sandbox', '');
  frame.setAttribute('referrerpolicy', 'no-referrer');
  frame.srcdoc = buildSandboxedCanvasDoc(trimmed);
  srcView.textContent = trimmed;
  frame.style.display = 'block';
  srcView.style.display = 'none';
  tabPrev.classList.add('is-active');
  tabPrev.style.cssText = '';
  tabSrc.classList.remove('is-active');
  tabSrc.style.cssText = '';
  modal.classList.add('show');
}

export function buildCodeCardHtml(innerRaw: string, isStreamingOpen = false): string {
  const lines = String(innerRaw || '').split('\n');
  let lang = 'code';
  if (lines.length > 1 && /^[a-zA-Z0-9_.+#-]+$/.test(lines[0].trim())) {
    lang = lines.shift()!.trim();
  } else if (lines.length > 1 && !lines[0].trim()) {
    lines.shift();
  } else if (isStreamingOpen && lines.length === 1 && /^[a-zA-Z0-9_.+#-]+$/.test(lines[0].trim())) {
    lang = lines.shift()!.trim();
  }
  const trimmedCode = isStreamingOpen ? lines.join('\n').replace(/^\n+/, '') : lines.join('\n').trim();
  const lineCount = trimmedCode ? trimmedCode.split('\n').length : 0;
  // Streaming unclosed fences keep plain escaped text for speed and partial-token contract compatibility
  const code = isStreamingOpen ? escapeHtml(trimmedCode) : highlightCode(trimmedCode, lang);
  const isLong = !isStreamingOpen && lineCount > 24;
  const canPrev = !isStreamingOpen && isPreviewableMarkup(lang, trimmedCode);
  const prevBtnHtml = canPrev
    ? `<button type="button" class="copy-code-btn preview-canvas-btn">${svgIcon('eye', 12)}<span>预览</span></button>`
    : '';
  const expandHtml = isLong
    ? `<button type="button" class="code-expand-bar" data-lines="${lineCount}">展开全部代码（共 ${lineCount} 行）▾</button>`
    : '';
  const hdrSub = isStreamingOpen ? ' · 生成中...' : lineCount > 4 ? ' · ' + lineCount + ' 行' : '';
  return `<div class="code-card${isLong ? ' collapsed' : ''}${isStreamingOpen ? ' is-streaming' : ''}"><div class="code-hdr"><span class="code-lang-lbl"><span class="code-lang-dot${isStreamingOpen ? ' streaming' : ''}" aria-hidden="true"></span><span>${escapeHtml(lang)}${hdrSub}</span></span><div class="code-hdr-actions">${prevBtnHtml}<button type="button" class="copy-code-btn">${svgIcon('copy', 12)}<span>复制</span></button></div></div><pre><code>${code}</code></pre>${expandHtml}</div>`;
}

export function handleCodeCardClick(target: HTMLElement | null): boolean {
  if (!target) return false;
  const extGate = target.closest('.ext-img-gate') as HTMLElement | null;
  if (extGate) {
    const rawUrl = String(extGate.dataset.extSrc || '').trim();
    if (/^https?:\/\//i.test(rawUrl)) {
      const img = document.createElement('img');
      img.className = 'chat-img';
      img.setAttribute('referrerpolicy', 'no-referrer');
      img.referrerPolicy = 'no-referrer';
      img.loading = 'lazy';
      img.src = rawUrl;
      img.alt = extGate.dataset.extAlt || '';
      extGate.replaceWith(img);
    }
    return true;
  }
  const prevCanvasBtn = target.closest('.preview-canvas-btn');
  if (prevCanvasBtn) {
    const card = prevCanvasBtn.closest('.code-card');
    const codeEl = card && card.querySelector('code');
    if (codeEl) openCanvasPreview(codeEl.textContent || '', 'Canvas 沙盒预览');
    return true;
  }
  const expBtn = target.closest('.code-expand-bar') as HTMLElement | null;
  if (expBtn) {
    const card = expBtn.closest('.code-card');
    if (card) {
      const collapsed = card.classList.toggle('collapsed');
      const n = expBtn.dataset.lines || '';
      expBtn.textContent = collapsed ? `展开全部代码（共 ${n} 行）▾` : '收起长代码 ▴';
    }
    return true;
  }
  const codeBtn = target.closest('.copy-code-btn:not(.preview-canvas-btn)') as HTMLElement | null;
  if (codeBtn) {
    const card = codeBtn.closest('.code-card');
    const codeEl = card && card.querySelector('code');
    if (codeEl) void copyTextSafe(codeEl.textContent || '', codeBtn, '已复制');
    return true;
  }
  return false;
}

export function renderRichText(raw: string, ticketMap: Map<string, string> | null = null): string {
  if (!raw) return '';
  const parts = String(raw).split(/(```[\s\S]*?```)/g);
  const htmlParts: string[] = [];
  for (let idx = 0; idx < parts.length; idx++) {
    const part = parts[idx];
    if (part.startsWith('```') && part.endsWith('```') && part.length >= 6) {
      htmlParts.push(buildCodeCardHtml(part.slice(3, -3), false));
      continue;
    }
    if (idx === parts.length - 1) {
      const openIdx = part.indexOf('```');
      if (openIdx >= 0) {
        const prefix = part.slice(0, openIdx);
        if (prefix) htmlParts.push(renderMarkdownBlocks(prefix, ticketMap));
        htmlParts.push(buildCodeCardHtml(part.slice(openIdx + 3), true));
        continue;
      }
    }
    htmlParts.push(renderMarkdownBlocks(part, ticketMap));
  }
  return htmlParts.join('');
}
