import { attachImgTicketRetry, handleMediaLinkClick, mediaUrl, openLightbox, rememberMediaTicket } from '../../media/tickets';
import { $, actions, state } from '../../state/store';
import type { WorkspaceSearchResult } from '../../types/protocol';
import { copyTextSafe, escapeHtml, showToast } from '../../utils/escape';
import { highlightCode } from '../../utils/highlight';
import { svgIcon } from '../../utils/icons';
import { isPreviewableMarkup, openCanvasPreview } from '../../utils/markdown';
import { renderGitTab, renderTasksTab, requestTasksList } from './tasks-git';
import { renderTerminalTab } from './terminal-ui';

export function requestWsSearch(query: string, mode: 'all' | 'files' | 'content' = 'all'): void {
  const clean = String(query || '').trim();
  state.wsSearchQuery = clean;
  if (!clean) {
    state.wsSearchLoading = false;
    state.wsSearchResult = null;
    renderWsInspector();
    return;
  }
  state.wsSearchLoading = true;
  renderWsInspector();
  if (state.ws && state.ws.readyState === 1) {
    state.ws.send(JSON.stringify({ type: 'workspace_search', query: clean, mode }));
  } else {
    state.wsSearchLoading = false;
    renderWsInspector();
    showToast('当前未连接电脑网关，无法搜索工作区');
  }
}

export function renderWsSearchResult(data: WorkspaceSearchResult): void {
  const respQ = String(data?.query || '').trim();
  if (state.wsSearchQuery && respQ && respQ !== state.wsSearchQuery) {
    return;
  }
  state.wsSearchLoading = false;
  state.wsSearchResult = data;
  if (state.wsTab === 'files') {
    renderWsInspector();
  }
}

export function setWsTabActive(tabName: 'git' | 'files' | 'tasks' | 'term' | 'sys'): void {
  state.wsTab = tabName;
  const map: Array<[string, 'git' | 'files' | 'tasks' | 'term' | 'sys']> = [
    ['wsTabGit', 'git'],
    ['wsTabFiles', 'files'],
    ['wsTabTasks', 'tasks'],
    ['wsTabTerm', 'term'],
    ['wsTabSys', 'sys'],
  ];
  for (const [elId, name] of map) {
    const el = $(elId);
    if (!el) continue;
    el.classList.toggle('is-active', tabName === name);
    el.style.cssText = '';
  }
}

export function requestWsInspect(relDir = ''): void {
  state.currentRelDir = relDir;
  if (state.ws && state.ws.readyState === 1) {
    state.ws.send(JSON.stringify({ type: 'workspace_inspect', rel_dir: relDir }));
  }
}

export function requestPcSysInspect(): void {
  if (state.ws && state.ws.readyState === 1) {
    state.ws.send(JSON.stringify({ type: 'pc_system_inspect' }));
  }
}

export function openWsModal(initialTab: 'git' | 'files' | 'tasks' | 'term' | 'sys' | null = null): void {
  actions.closeConflictingMainSheets('wsModal');
  if (initialTab) setWsTabActive(initialTab);
  $('wsModal')?.classList.add('show');
  if (state.wsTab === 'sys') {
    renderWsInspector();
    requestPcSysInspect();
  } else if (state.wsTab === 'tasks') {
    requestTasksList();
    renderWsInspector();
  } else if (state.wsTab === 'term') {
    renderWsInspector();
  } else {
    requestWsInspect(state.currentRelDir);
  }
}

export function renderWsInspector(): void {
  const body = $('wsBody');
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  if (!body) return;

  if (state.wsTab === 'sys') {
    const prevClipArea = $('pcClipArea') as HTMLTextAreaElement | null;
    const prevClipVal = prevClipArea ? prevClipArea.value : '';
    const prevClipFocused = Boolean(prevClipArea && document.activeElement === prevClipArea);
    const prevClipStart = prevClipArea ? prevClipArea.selectionStart : null;
    const prevClipEnd = prevClipArea ? prevClipArea.selectionEnd : null;
    body.innerHTML = '';
    if (!state.latestPcSysData) {
      body.innerHTML = '<div style="text-align:center;color:var(--text-muted);padding:24px;font-size:13px">正在读取电脑状态与剪贴板...</div>';
      return;
    }
    const sys = state.latestPcSysData.system || {};
    const clip = state.latestPcSysData.clipboard || {};
    const grid = document.createElement('div');
    grid.className = 'sys-grid';
    const batTxt =
      sys.battery_pct !== null && sys.battery_pct !== undefined
        ? `${Number(sys.battery_pct)}%${sys.charging ? ' ⚡' : ''}`
        : `${Number(sys.disk_free_gb || 0)} GB`;
    const batLbl = sys.battery_pct !== null && sys.battery_pct !== undefined ? '电脑电量' : '工作区可用磁盘';
    grid.innerHTML = `
      <div class="sys-card"><div class="sys-lbl">CPU 负载</div><div class="sys-val">${Number(sys.cpu_pct || 0)}%</div></div>
      <div class="sys-card"><div class="sys-lbl">内存 (${Number(sys.ram_used_gb || 0)}/${Number(sys.ram_total_gb || 0)}G)</div><div class="sys-val">${Number(sys.ram_pct || 0)}%</div></div>
      <div class="sys-card"><div class="sys-lbl">${escapeHtml(batLbl)}</div><div class="sys-val">${escapeHtml(batTxt)}</div></div>
    `;
    body.appendChild(grid);

    const clipBox = document.createElement('div');
    clipBox.className = 'ws-clip-box';
    clipBox.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
        <span style="display:inline-flex;align-items:center;gap:6px;font-size:13px;font-weight:600">${svgIcon('clipboard', 14)}<span>电脑 ↔ 手机剪贴板互通</span></span>
        <div style="display:flex;gap:6px">
          <button type="button" id="pullPcClipBtn" class="pill-btn">刷新读取</button>
          <button type="button" id="copyPcClipToPhoneBtn" class="pill-btn">复制到手机</button>
        </div>
      </div>
      <textarea id="pcClipArea" class="token-input" rows="3" style="font-family:Consolas,monospace;font-size:16px;resize:vertical;margin-bottom:8px" placeholder="此处显示电脑剪贴板文本，也可直接输入文字推送到电脑剪贴板..."></textarea>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button type="button" id="quoteClipToChatBtn" class="pill-btn">带入当前对话</button>
        <button type="button" id="pushPcClipBtn" class="pill-btn is-primary">写入电脑剪贴板</button>
      </div>
    `;
    body.appendChild(clipBox);
    const area = clipBox.querySelector('#pcClipArea') as HTMLTextAreaElement | null;
    const clipDisabled = Boolean(clip.disabled);
    if (area) {
      area.value = !clipDisabled && prevClipFocused ? prevClipVal : clip.text || '';
      area.disabled = clipDisabled;
      if (clipDisabled) {
        area.placeholder = '当前主机已关闭远程剪贴板读写权限';
      } else if (prevClipFocused) {
        area.focus();
        if (prevClipStart !== null && prevClipEnd !== null) {
          try {
            area.setSelectionRange(prevClipStart, prevClipEnd);
          } catch {
            // Ignore selection range error
          }
        }
      }
    }
    const pullBtn = clipBox.querySelector('#pullPcClipBtn') as HTMLButtonElement | null;
    if (pullBtn) {
      pullBtn.disabled = clipDisabled;
      pullBtn.onclick = () => {
        area?.blur();
        if (state.ws && state.ws.readyState === 1) state.ws.send(JSON.stringify({ type: 'pc_clipboard_get' }));
      };
    }
    const copyPhoneBtn = clipBox.querySelector('#copyPcClipToPhoneBtn') as HTMLButtonElement | null;
    if (copyPhoneBtn && area) {
      copyPhoneBtn.disabled = clipDisabled;
      copyPhoneBtn.onclick = (ev) => {
        if (area.value) void copyTextSafe(area.value, ev.currentTarget as HTMLElement, '已复制');
      };
    }
    const quoteClipBtn = clipBox.querySelector('#quoteClipToChatBtn') as HTMLButtonElement | null;
    if (quoteClipBtn && area) {
      quoteClipBtn.disabled = clipDisabled;
      quoteClipBtn.onclick = () => {
        if (!area.value.trim()) return;
        $('wsModal')?.classList.remove('show');
        if (msgInput) {
          msgInput.value = (msgInput.value ? msgInput.value + '\n' : '') + area.value.trim();
          msgInput.dispatchEvent(new Event('input'));
          msgInput.focus();
        }
      };
    }
    const pushClipBtn = clipBox.querySelector('#pushPcClipBtn') as HTMLButtonElement | null;
    if (pushClipBtn && area) {
      pushClipBtn.disabled = clipDisabled;
      pushClipBtn.onclick = () => {
        if (clipDisabled) return;
        if (!area.value) {
          showToast('请先输入要发送到电脑的文本');
          return;
        }
        if (state.ws && state.ws.readyState === 1) {
          state.ws.send(JSON.stringify({ type: 'pc_clipboard_set', text: area.value }));
        }
      };
    }

    const ports = Array.isArray(sys.ports) ? sys.ports : [];
    const portHdr = document.createElement('div');
    portHdr.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:8px;margin:8px 0 6px;flex-wrap:wrap';
    portHdr.innerHTML = `
      <span style="font-size:12px;color:var(--text-muted)">本机活跃监听端口 (<span id="sysPortCount">${ports.length}</span>)</span>
      <input id="sysPortFilterInput" class="token-input sys-port-filter" type="search" style="max-width:170px;padding:4px 9px" placeholder="过滤端口或进程..." />
    `;
    body.appendChild(portHdr);

    const portListEl = document.createElement('div');
    portListEl.id = 'sysPortList';
    body.appendChild(portListEl);

    const renderPortRows = (filterText: string) => {
      const q = filterText.trim().toLowerCase();
      const filtered = q
        ? ports.filter(
            (pt) => String(pt.port).includes(q) || String(pt.process || '').toLowerCase().includes(q) || String(pt.pid || '').includes(q)
          )
        : ports;
      const cntEl = portHdr.querySelector('#sysPortCount');
      if (cntEl) cntEl.textContent = q ? `${filtered.length}/${ports.length}` : String(ports.length);
      portListEl.innerHTML = '';
      if (!filtered.length) {
        portListEl.innerHTML = '<div style="font-size:12px;color:var(--text-muted);padding:8px 2px">无匹配的监听端口</div>';
        return;
      }
      filtered.forEach((pt) => {
        const pr = document.createElement('div');
        pr.className = 'file-row port-row';
        pr.style.cursor = 'default';
        const portNum = Number(pt.port);
        const procName = String(pt.process || 'unknown');
        const pidNum = Number(pt.pid || 0);
        pr.innerHTML = `
          <span style="font-family:Consolas,monospace;font-weight:600;color:var(--accent-blue-text);min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">:${portNum} <span style="color:var(--text-sec);font-weight:400">· ${escapeHtml(procName)}</span> <span style="font-size:11px;color:var(--text-muted);font-weight:400">PID ${pidNum}</span></span>
          <span class="port-row-actions">
            <button type="button" class="git-act-btn port-copy-btn">复制地址</button>
            <button type="button" class="git-act-btn port-diag-btn">诊断</button>
          </span>
        `;
        const cpBtn = pr.querySelector('.port-copy-btn') as HTMLElement | null;
        if (cpBtn) {
          cpBtn.onclick = (ev) => {
            void copyTextSafe(`http://127.0.0.1:${portNum}`, ev.currentTarget as HTMLElement, '已复制');
          };
        }
        const diagBtn = pr.querySelector('.port-diag-btn') as HTMLElement | null;
        if (diagBtn) {
          diagBtn.onclick = () => {
            $('wsModal')?.classList.remove('show');
            if (msgInput) {
              msgInput.value = `请帮我检查电脑端口 :${portNum}（进程 ${procName}，PID ${pidNum}）的运行状态、服务健康度或占用原因：`;
              msgInput.dispatchEvent(new Event('input'));
              msgInput.focus();
            }
          };
        }
        portListEl.appendChild(pr);
      });
    };

    const filterInp = portHdr.querySelector('#sysPortFilterInput') as HTMLInputElement | null;
    if (filterInp) {
      filterInp.value = state.sysPortFilter || '';
      filterInp.oninput = () => {
        state.sysPortFilter = filterInp.value;
        renderPortRows(state.sysPortFilter);
      };
    }
    renderPortRows(state.sysPortFilter || '');
    return;
  }

  if (state.wsTab === 'tasks') {
    renderTasksTab(body);
    return;
  }

  if (state.wsTab === 'term') {
    renderTerminalTab(body);
    return;
  }

  if (!state.latestWsData) {
    body.innerHTML = '<div style="text-align:center;color:var(--text-muted);padding:24px;font-size:13px">正在读取工作区...</div>';
    return;
  }
  const git = state.latestWsData.git || {};
  const dir = state.latestWsData.dir || {};
  const changes = git.changes || [];
  const recentCommits = Array.isArray(git.recent_commits) ? git.recent_commits : [];
  if ($('gitCntBadge')) $('gitCntBadge')!.textContent = String(changes.length);
  if ($('gitBranchLbl')) {
    if (git.is_git) {
      const ahead = Number(git.ahead || 0);
      const behind = Number(git.behind || 0);
      const syncTag = ahead > 0 || behind > 0 ? ` · ↑${ahead} ↓${behind}` : '';
      $('gitBranchLbl')!.textContent = `⎇ ${git.branch || 'HEAD'}${syncTag}`;
    } else {
      $('gitBranchLbl')!.textContent = '';
    }
  }
  const wsShort = (state.latestWsData.workspace || '').split(/[\\/]/).pop() || state.latestWsData.workspace || '';
  if ($('wsModalTitle')) $('wsModalTitle')!.textContent = wsShort || '工作区';

  body.innerHTML = '';
  if (state.wsTab === 'git') {
    if (!git.is_git) {
      body.innerHTML = '<div style="text-align:center;color:var(--text-muted);padding:26px;font-size:13px">当前目录非 Git 仓库，可切到「目录文件」浏览。</div>';
      return;
    }
    renderGitTab(body, changes, recentCommits);
  } else {
    // Full-workspace safe filename + content search bar
    const searchBar = document.createElement('div');
    searchBar.className = 'ws-search-bar';
    searchBar.innerHTML = `
      <input id="wsSearchInput" class="token-input" type="search" placeholder="全仓搜索文件名或源码关键词..." />
      <button type="button" id="wsSearchBtn" class="pill-btn is-primary" style="flex-shrink:0">${state.wsSearchLoading ? '搜索中...' : '搜索'}</button>
      ${state.wsSearchQuery || state.wsSearchResult ? '<button type="button" id="wsSearchClearBtn" class="pill-btn" style="flex-shrink:0">清除</button>' : ''}
    `;
    body.appendChild(searchBar);
    const sInp = searchBar.querySelector('#wsSearchInput') as HTMLInputElement | null;
    const sBtn = searchBar.querySelector('#wsSearchBtn') as HTMLButtonElement | null;
    const cBtn = searchBar.querySelector('#wsSearchClearBtn') as HTMLButtonElement | null;
    if (sInp) {
      sInp.value = state.wsSearchQuery || '';
      sInp.onkeydown = (ev) => {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          requestWsSearch(sInp.value);
        }
      };
    }
    if (sBtn && sInp) {
      sBtn.disabled = state.wsSearchLoading;
      sBtn.onclick = () => requestWsSearch(sInp.value);
    }
    if (cBtn) {
      cBtn.onclick = () => {
        state.wsSearchQuery = '';
        state.wsSearchResult = null;
        state.wsSearchLoading = false;
        renderWsInspector();
      };
    }

    if (state.wsSearchResult && state.wsSearchQuery) {
      const sr = state.wsSearchResult;
      if (!sr.ok) {
        const err = document.createElement('div');
        err.style.cssText = 'color:var(--danger-text);font-size:12.5px;padding:10px 4px';
        err.textContent = sr.error || '搜索失败';
        body.appendChild(err);
      } else {
        const matchedFiles = Array.isArray(sr.files) ? sr.files : [];
        const matches = Array.isArray(sr.matches) ? sr.matches : [];
        const meta = document.createElement('div');
        meta.style.cssText = 'font-size:11.5px;color:var(--text-muted);margin:2px 0 8px';
        meta.textContent = `已扫描 ${Number(sr.scanned_files || 0)} 个文件 · ${matchedFiles.length} 个匹配文件名 · ${matches.length} 处源码命中${sr.truncated ? '（已达上限）' : ''}`;
        body.appendChild(meta);

        if (matchedFiles.length > 0) {
          const fh = document.createElement('div');
          fh.className = 'git-sec-hdr';
          fh.textContent = `匹配文件 (${matchedFiles.length})`;
          body.appendChild(fh);
          matchedFiles.forEach((f) => {
            const row = document.createElement('button');
            row.type = 'button';
            row.className = 'file-row';
            row.innerHTML = `
              <span style="display:inline-flex;align-items:center;gap:8px;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${svgIcon('file', 14)}<span>${escapeHtml(f.path)}</span></span>
              <span style="color:var(--text-muted);font-size:11px;flex-shrink:0">${(Number(f.size || 0) / 1024).toFixed(1)} KB</span>
            `;
            row.onclick = () => {
              if (state.ws && state.ws.readyState === 1) {
                state.ws.send(JSON.stringify({ type: 'workspace_file', path: f.path }));
              }
            };
            body.appendChild(row);
          });
        }

        if (matches.length > 0) {
          const mh = document.createElement('div');
          mh.className = 'git-sec-hdr';
          mh.style.marginTop = '8px';
          mh.textContent = `源码命中 (${matches.length})`;
          body.appendChild(mh);
          matches.forEach((m) => {
            const row = document.createElement('button');
            row.type = 'button';
            row.className = 'ws-search-hit';
            row.innerHTML = `
              <div class="ws-search-hit-loc">${escapeHtml(m.path)}<span class="ws-search-hit-ln">:L${Number(m.line)}</span></div>
              <div class="ws-search-hit-code">${escapeHtml(m.preview)}</div>
            `;
            row.onclick = () => {
              if (state.ws && state.ws.readyState === 1) {
                const startLine = Math.max(1, Number(m.line) - 25);
                state.ws.send(
                  JSON.stringify({
                    type: 'workspace_file',
                    path: m.path,
                    start_line: startLine,
                    line_count: 140,
                    highlight_line: Number(m.line),
                  })
                );
              }
            };
            body.appendChild(row);
          });
        }

        if (!matchedFiles.length && !matches.length) {
          const empty = document.createElement('div');
          empty.style.cssText = 'text-align:center;color:var(--text-muted);padding:22px;font-size:13px';
          empty.textContent = `未找到包含「${sr.query}」的文件或代码行`;
          body.appendChild(empty);
        }
      }
      return;
    }

    const rel = dir.rel_dir || '';
    if (rel) {
      const upBtn = document.createElement('button');
      upBtn.className = 'file-row';
      const parentRel = rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '';
      upBtn.innerHTML = `<span>← 返回上级 (${escapeHtml(rel)})</span><span style="color:var(--text-muted);font-size:11px">上级</span>`;
      upBtn.onclick = () => requestWsInspect(parentRel);
      body.appendChild(upBtn);
    }
    const entries = dir.entries || [];
    entries.forEach((ent) => {
      const row = document.createElement('button');
      row.className = 'file-row';
      const iconHtml = ent.is_dir ? svgIcon('folder', 15) : svgIcon('file', 15);
      const szTxt = ent.is_dir ? '打开' : `${(Number(ent.size || 0) / 1024).toFixed(1)} KB`;
      row.innerHTML = `
        <span style="display:inline-flex;align-items:center;gap:8px;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${iconHtml}<span>${escapeHtml(ent.name)}</span></span>
        <span style="color:var(--text-muted);font-size:11.5px;flex-shrink:0">${escapeHtml(szTxt)}</span>
      `;
      row.onclick = () => {
        if (ent.is_dir) requestWsInspect(ent.rel_path);
        else if (state.ws && state.ws.readyState === 1) {
          state.ws.send(JSON.stringify({ type: 'workspace_file', path: ent.rel_path }));
        }
      };
      body.appendChild(row);
    });
  }
}

export function formatDiffHtml(rawDiff: string): string {
  return String(rawDiff || '')
    .split('\n')
    .map((ln) => {
      const esc = escapeHtml(ln);
      if (ln.startsWith('+++') || ln.startsWith('---') || ln.startsWith('@@')) return `<span class="diff-hunk">${esc}</span>`;
      if (ln.startsWith('+')) return `<span class="diff-add">${esc}</span>`;
      if (ln.startsWith('-')) return `<span class="diff-del">${esc}</span>`;
      return esc + '\n';
    })
    .join('');
}

export function renderDiffDetail(data: { path?: string; diff?: string }): void {
  const body = $('wsBody');
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  if (!body) return;
  body.innerHTML = '';
  const bar = document.createElement('div');
  bar.style.cssText = 'display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;flex-wrap:wrap';
  bar.innerHTML =
    '<button id="backFromDiff" class="pill-btn">← 返回</button><div style="display:flex;gap:6px;flex-wrap:wrap"><button id="teamReviewDiffBtn" type="button" class="pill-btn">团队复核</button><button id="askReviewBtn" class="pill-btn is-primary">审阅整个文件改动</button></div>';
  body.appendChild(bar);

  const raw = String(data.diff || '');
  const lines = raw.split('\n');
  const hunks: Array<{ header: string; body: string[] }> = [];
  let curHunk: { header: string; body: string[] } | null = null;
  lines.forEach((ln) => {
    if (ln.startsWith('@@')) {
      if (curHunk) hunks.push(curHunk);
      curHunk = { header: ln, body: [] };
    } else if (curHunk) {
      curHunk.body.push(ln);
    }
  });
  if (curHunk) hunks.push(curHunk);

  if (hunks.length > 0) {
    hunks.forEach((hk) => {
      const card = document.createElement('div');
      card.className = 'diff-hunk-card';
      const hbar = document.createElement('div');
      hbar.className = 'diff-hunk-bar';
      const hSpan = document.createElement('span');
      hSpan.style.cssText = 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap';
      hSpan.textContent = hk.header;
      const qBtn = document.createElement('button');
      qBtn.type = 'button';
      qBtn.className = 'pill-btn';
      qBtn.style.cssText = 'padding:3px 9px;font-size:11px;flex-shrink:0';
      qBtn.textContent = '引用此段';
      qBtn.onclick = () => {
        const snippet = [hk.header, ...hk.body].join('\n').slice(0, 1800);
        $('wsModal')?.classList.remove('show');
        if (msgInput) {
          msgInput.value = `请查看 \`${data.path}\` 的这段改动：\n\`\`\`diff\n${snippet}\n\`\`\`\n`;
          msgInput.dispatchEvent(new Event('input'));
          msgInput.focus();
        }
      };
      hbar.appendChild(hSpan);
      hbar.appendChild(qBtn);
      const pre = document.createElement('div');
      pre.className = 'diff-viewer';
      pre.style.border = 'none';
      pre.style.borderRadius = '0';
      pre.innerHTML = formatDiffHtml(hk.body.join('\n'));
      card.appendChild(hbar);
      card.appendChild(pre);
      body.appendChild(card);
    });
  } else {
    const viewer = document.createElement('div');
    viewer.className = 'diff-viewer';
    viewer.innerHTML = formatDiffHtml(raw);
    body.appendChild(viewer);
  }

  const backBtn = $('backFromDiff');
  if (backBtn) backBtn.onclick = renderWsInspector;
  const teamDiffBtn = $('teamReviewDiffBtn');
  if (teamDiffBtn) {
    teamDiffBtn.onclick = () => {
      const snippet = raw.slice(0, 1800);
      $('wsModal')?.classList.remove('show');
      actions.openSuperTeamsWithDraft(
        `请多智能体独立审查 \`${data.path || '变更文件'}\` 的代码 Diff 是否存在安全、并发或边界问题：\n\`\`\`diff\n${snippet}\n\`\`\``
      );
    };
  }
  const reviewBtn = $('askReviewBtn');
  if (reviewBtn) {
    reviewBtn.onclick = () => {
      $('wsModal')?.classList.remove('show');
      if (msgInput) {
        msgInput.value = `请帮我审阅 \`${data.path}\` 的最新代码改动是否有潜在问题：`;
        msgInput.dispatchEvent(new Event('input'));
        msgInput.focus();
      }
    };
  }
}

export function renderGitCommitDetail(data: Record<string, unknown>): void {
  const body = $('wsBody');
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  if (!body) return;
  body.innerHTML = '';
  if (!data.ok) {
    body.innerHTML = `<div style="color:var(--danger-text);padding:18px">${escapeHtml(String(data.error || '无法读取提交详情'))}</div>`;
    return;
  }
  const shortSha = String(data.short_sha || String(data.sha || '').slice(0, 8));
  const subject = String(data.subject || '');
  const author = String(data.author || '');
  const relTime = String(data.rel_time || '');

  const bar = document.createElement('div');
  bar.style.cssText = 'display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;flex-wrap:wrap';
  bar.innerHTML =
    '<button id="backFromCommit" class="pill-btn">← 返回 Git</button><button id="askCommitBtn" class="pill-btn is-primary">让 AI 分析此提交</button>';
  body.appendChild(bar);

  const hdr = document.createElement('div');
  hdr.className = 'ws-commit-banner';
  hdr.innerHTML = `
    <div style="font-size:13px;font-weight:600;color:var(--text-pri)">${escapeHtml(subject)}</div>
    <div style="font-size:11.5px;color:var(--text-muted);margin-top:3px"><span class="git-commit-sha">${escapeHtml(shortSha)}</span> · ${escapeHtml(author)}${relTime ? ` · ${escapeHtml(relTime)}` : ''}</div>
  `;
  body.appendChild(hdr);

  const viewer = document.createElement('div');
  viewer.className = 'diff-viewer';
  viewer.innerHTML = formatDiffHtml(String(data.diff || ''));
  body.appendChild(viewer);

  const backBtn = $('backFromCommit');
  if (backBtn) backBtn.onclick = renderWsInspector;
  const askBtn = $('askCommitBtn');
  if (askBtn) {
    askBtn.onclick = () => {
      $('wsModal')?.classList.remove('show');
      if (msgInput) {
        const snippet = String(data.diff || '').slice(0, 2600);
        msgInput.value = `请帮我分析提交 \`${shortSha}\`（${subject}）的改动影响与潜在风险：\n\`\`\`diff\n${snippet}\n\`\`\`\n`;
        msgInput.dispatchEvent(new Event('input'));
        msgInput.focus();
      }
    };
  }
}

export function renderFilePreview(data: Record<string, unknown>): void {
  const body = $('wsBody');
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  if (!body) return;
  body.innerHTML = '';
  if (!data.ok) {
    body.innerHTML = `<div style="color:var(--danger);padding:18px">${escapeHtml(data.error || '无法读取文件')}</div>`;
    return;
  }
  const fName = String(data.name || '');
  const fPath = String(data.path || '');
  const ext = fName.includes('.') ? fName.split('.').pop() || '' : '';
  const contentStr = String(data.content || '');
  const startLine = Math.max(1, Number(data.start_line || 1));
  const totalLines = Number(data.total_lines || 0);
  const highlightLine = Number(data.highlight_line || 0);
  const canCanvas = !data.is_image && !data.is_binary && isPreviewableMarkup(ext, contentStr);
  const canvasBtnHtml = canCanvas
    ? `<button type="button" id="previewWsCanvasBtn" class="pill-btn" style="color:var(--accent-green-text);border-color:var(--accent-green)">Canvas 预览</button>`
    : '';
  const bar = document.createElement('div');
  bar.style.cssText = 'display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;flex-wrap:wrap';
  const mediaId = String(data.media_id || '');
  const mediaTicket = String(data.media_ticket || '');
  if (mediaId && mediaTicket) rememberMediaTicket(mediaId, mediaTicket);
  const dlUrl = mediaId ? mediaUrl(mediaId, mediaTicket) : '';
  const dlHtml = dlUrl
    ? `<a class="pill-btn file-dl-link" data-media-id="${escapeHtml(mediaId)}" href="${escapeHtml(dlUrl)}" download="${escapeHtml(fName)}" style="text-decoration:none">下载</a>`
    : '';
  const copyFileHtml =
    !data.is_image && !data.is_binary && contentStr
      ? '<button type="button" id="copyWsFileBtn" class="pill-btn">复制</button>'
      : '';
  bar.innerHTML = `<button id="backFromFile" class="pill-btn">← 返回</button><div style="display:flex;gap:6px;flex-wrap:wrap">${canvasBtnHtml}${copyFileHtml}${dlHtml}<button id="quoteFileBtn" class="pill-btn is-primary">引用到对话</button></div>`;
  body.appendChild(bar);
  const dlEl = bar.querySelector('.file-dl-link[data-media-id]') as HTMLAnchorElement | null;
  if (dlEl) dlEl.addEventListener('click', (ev) => handleMediaLinkClick(dlEl, ev));

  let selStart: number | null = null;
  let selEnd: number | null = null;
  const rawLines = contentStr ? contentStr.split('\n') : [];

  const quoteBtn = $('quoteFileBtn') as HTMLButtonElement | null;
  const syncQuoteLabel = () => {
    if (!quoteBtn) return;
    if (selStart !== null && selEnd !== null) {
      const lo = Math.min(selStart, selEnd);
      const hi = Math.max(selStart, selEnd);
      quoteBtn.textContent = lo === hi ? `引用 L${lo}` : `引用 L${lo}-L${hi}`;
    } else {
      quoteBtn.textContent = '引用到对话';
    }
  };

  if (data.is_image && mediaId) {
    const img = document.createElement('img');
    img.className = 'screen-frame';
    img.src = mediaUrl(mediaId, mediaTicket);
    attachImgTicketRetry(img, mediaId);
    img.onclick = () => openLightbox(mediaUrl(mediaId, ''), mediaId);
    body.appendChild(img);
  } else if (data.is_binary) {
    const viewer = document.createElement('div');
    viewer.className = 'diff-viewer';
    viewer.textContent = '（二进制文件，请点右上角下载查看）';
    body.appendChild(viewer);
  } else {
    const metaHint = document.createElement('div');
    metaHint.className = 'ws-file-meta-hint';
    const rangeInfo =
      totalLines > 0
        ? `第 ${startLine}–${startLine + Math.max(0, rawLines.length - 1)} 行 / 共 ${totalLines} 行`
        : `${rawLines.length} 行`;
    metaHint.textContent = `${fPath} · ${rangeInfo} · 点选行号可精准引用代码区间`;
    body.appendChild(metaHint);

    const codeWrap = document.createElement('div');
    codeWrap.className = 'ws-code-reader';
    const frag = document.createDocumentFragment();
    rawLines.forEach((lnText, idx) => {
      const lineNo = startLine + idx;
      const row = document.createElement('div');
      row.className = 'ws-code-line' + (highlightLine === lineNo ? ' is-hit' : '');
      row.dataset.line = String(lineNo);
      const numEl = document.createElement('span');
      numEl.className = 'ws-code-ln';
      numEl.textContent = String(lineNo);
      const txtEl = document.createElement('span');
      txtEl.className = 'ws-code-txt';
      txtEl.innerHTML = lnText ? highlightCode(lnText, ext) : ' ';
      row.appendChild(numEl);
      row.appendChild(txtEl);
      row.onclick = () => {
        if (selStart === null || (selStart !== null && selEnd !== null && selStart !== selEnd)) {
          selStart = lineNo;
          selEnd = lineNo;
        } else if (selStart === lineNo && selEnd === lineNo) {
          selStart = null;
          selEnd = null;
        } else {
          selEnd = lineNo;
        }
        const lo = selStart !== null && selEnd !== null ? Math.min(selStart, selEnd) : -1;
        const hi = selStart !== null && selEnd !== null ? Math.max(selStart, selEnd) : -1;
        codeWrap.querySelectorAll('.ws-code-line').forEach((el) => {
          const n = Number((el as HTMLElement).dataset.line || 0);
          el.classList.toggle('is-selected', lo > 0 && n >= lo && n <= hi);
        });
        syncQuoteLabel();
      };
      frag.appendChild(row);
    });
    codeWrap.appendChild(frag);
    body.appendChild(codeWrap);

    if (highlightLine > 0) {
      const hitEl = codeWrap.querySelector(`.ws-code-line[data-line="${highlightLine}"]`) as HTMLElement | null;
      if (hitEl && typeof hitEl.scrollIntoView === 'function') {
        requestAnimationFrame(() => hitEl.scrollIntoView?.({ block: 'center' }));
      }
    }
  }

  const copyFileBtn = $('copyWsFileBtn');
  if (copyFileBtn) {
    copyFileBtn.onclick = (ev) => {
      if (contentStr) void copyTextSafe(contentStr, ev.currentTarget as HTMLElement, '已复制');
    };
  }
  const prevWsBtn = $('previewWsCanvasBtn');
  if (prevWsBtn) {
    prevWsBtn.onclick = () => openCanvasPreview(contentStr, fName || 'Canvas 预览');
  }
  const backBtn = $('backFromFile');
  if (backBtn) backBtn.onclick = renderWsInspector;
  if (quoteBtn) {
    quoteBtn.onclick = () => {
      $('wsModal')?.classList.remove('show');
      if (!msgInput) return;
      if (selStart !== null && selEnd !== null && rawLines.length > 0) {
        const lo = Math.min(selStart, selEnd);
        const hi = Math.max(selStart, selEnd);
        const slice = rawLines.slice(Math.max(0, lo - startLine), Math.max(0, hi - startLine + 1)).join('\n').slice(0, 2400);
        const locRef = lo === hi ? `${fPath}:L${lo}` : `${fPath}:L${lo}-L${hi}`;
        const lang = ext || '';
        const quoted = `请查看 \`${locRef}\`：\n\`\`\`${lang}\n${slice}\n\`\`\`\n`;
        msgInput.value = (msgInput.value ? msgInput.value + '\n' : '') + quoted;
      } else {
        msgInput.value = (msgInput.value ? msgInput.value + '\n' : '') + `请查看工作区文件 \`${fPath}\`：`;
      }
      msgInput.dispatchEvent(new Event('input'));
      msgInput.focus();
    };
  }
}

export function initWorkspaceBindings(): void {
  const closeWsBtn = $('closeWsBtn');
  if (closeWsBtn) closeWsBtn.onclick = () => $('wsModal')?.classList.remove('show');
  const refreshWsBtn = $('refreshWsBtn');
  if (refreshWsBtn) {
    refreshWsBtn.onclick = () => {
      if (state.wsTab === 'sys') requestPcSysInspect();
      else if (state.wsTab === 'tasks') requestTasksList();
      else requestWsInspect(state.currentRelDir);
    };
  }
  const tabGit = $('wsTabGit');
  if (tabGit) {
    tabGit.onclick = () => {
      setWsTabActive('git');
      renderWsInspector();
    };
  }
  const tabFiles = $('wsTabFiles');
  if (tabFiles) {
    tabFiles.onclick = () => {
      setWsTabActive('files');
      renderWsInspector();
    };
  }
  const tabTasks = $('wsTabTasks');
  if (tabTasks) {
    tabTasks.onclick = () => {
      setWsTabActive('tasks');
      requestTasksList();
      renderWsInspector();
    };
  }
  const tabTerm = $('wsTabTerm');
  if (tabTerm) {
    tabTerm.onclick = () => {
      setWsTabActive('term');
      renderWsInspector();
    };
  }
  const tabSys = $('wsTabSys');
  if (tabSys) {
    tabSys.onclick = () => {
      setWsTabActive('sys');
      requestPcSysInspect();
      renderWsInspector();
    };
  }
}
