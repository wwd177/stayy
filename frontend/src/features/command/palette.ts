import { safeWsSend } from '../../net/ws-client';
import { listHostProfiles } from '../../state/host-store';
import { $, actions, state } from '../../state/store';
import { escapeHtml, hapticTick, showToast } from '../../utils/escape';
import { svgIcon, type IconName } from '../../utils/icons';
import { setThemePreference } from '../../utils/theme';

export const CMD_RECENTS_STORAGE_KEY = 'stayy_cmd_recents_v1';

export interface CommandPaletteItem {
  id: string;
  group: '最近使用' | '快捷指令' | '协同与空间' | '切换主机' | '会话跳转';
  title: string;
  subtitle: string;
  shortcut?: string;
  icon: IconName;
  keywords: string;
  run: () => void;
}

let activeIdx = 0;
let currentFiltered: CommandPaletteItem[] = [];

export function getRecentCommandIds(): string[] {
  try {
    const raw = JSON.parse(localStorage.getItem(CMD_RECENTS_STORAGE_KEY) || '[]');
    return Array.isArray(raw) ? raw.filter((x): x is string => typeof x === 'string').slice(0, 6) : [];
  } catch {
    return [];
  }
}

export function recordRecentCommandId(id: string): string[] {
  const clean = String(id || '').trim();
  if (!clean) return getRecentCommandIds();
  const next = [clean, ...getRecentCommandIds().filter((x) => x !== clean)].slice(0, 6);
  try {
    localStorage.setItem(CMD_RECENTS_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // Ignore storage quota errors
  }
  return next;
}

export function buildPaletteCatalog(): CommandPaletteItem[] {
  const items: CommandPaletteItem[] = [
    {
      id: 'act:desktop',
      group: '快捷指令',
      title: '触控远程桌面',
      subtitle: '实时查看电脑屏幕、放大直触与触控板',
      shortcut: '/desk',
      icon: 'monitor',
      keywords: 'desktop remote screen 桌面 远程 放大镜 触控',
      run: () => actions.openDesktopModal(),
    },
    {
      id: 'act:git',
      group: '快捷指令',
      title: '工作区与 Git 变更',
      subtitle: '查看 Diff 改动、暂存与受控提交',
      shortcut: '/git',
      icon: 'git-branch',
      keywords: 'git diff workspace stage commit 改动 提交 工作区',
      run: () => actions.openWsModal('git'),
    },
    {
      id: 'act:files',
      group: '快捷指令',
      title: '全仓搜索工作区文件与源码',
      subtitle: '按文件名或源码关键词秒搜，支持选行精准引用',
      shortcut: '/files',
      icon: 'folder',
      keywords: 'files search grep directory tree browser 文件 目录 源码 搜索',
      run: () => {
        actions.openWsModal('files');
        requestAnimationFrame(() => ($('wsSearchInput') as HTMLInputElement | null)?.focus());
      },
    },
    {
      id: 'act:export-md',
      group: '快捷指令',
      title: '导出当前对话为 Markdown (.md)',
      subtitle: '将当前会话完整记录下载保存为标准 Markdown 文件',
      shortcut: '/export',
      icon: 'download',
      keywords: 'export markdown download save 导出 对话 记录 备份 md',
      run: () => actions.exportCurrentChatMarkdown(false),
    },
    {
      id: 'act:copy-md',
      group: '快捷指令',
      title: '复制当前对话 Markdown 全文',
      subtitle: '一键复制整段对话（含代码块）到剪贴板',
      icon: 'copy',
      keywords: 'copy markdown transcript 复制 对话 全文',
      run: () => actions.exportCurrentChatMarkdown(true),
    },
    {
      id: 'act:tasks',
      group: '快捷指令',
      title: '受控白名单任务运行器',
      subtitle: '触发服务端配置的测试与构建任务',
      shortcut: '/tasks',
      icon: 'play',
      keywords: 'task runner test build 任务 测试 构建',
      run: () => actions.openWsModal('tasks'),
    },
    {
      id: 'act:term',
      group: '快捷指令',
      title: '受控交互终端 (PTY)',
      subtitle: '进入工作区隔离交互式终端',
      shortcut: '/term',
      icon: 'terminal',
      keywords: 'terminal pty conpty shell 终端 命令行',
      run: () => actions.openWsModal('term'),
    },
    {
      id: 'act:sys',
      group: '快捷指令',
      title: '电脑状态与剪贴板互通',
      subtitle: '查看 CPU / 内存 / 端口与双向剪贴板',
      icon: 'cpu',
      keywords: 'system clipboard cpu port 电脑 剪贴板 端口 性能',
      run: () => actions.openWsModal('sys'),
    },
    {
      id: 'act:new-chat',
      group: '快捷指令',
      title: '新建 AI Agent 会话',
      subtitle: '选择工作目录或引擎开启全新对话',
      shortcut: '/new',
      icon: 'plus',
      keywords: 'new chat conversation workspace 新建 会话 对话',
      run: () => {
        if (state.ws && state.ws.readyState === 1) state.ws.send(JSON.stringify({ type: 'list_conversations' }));
        $('wsPickerModal')?.classList.add('show');
      },
    },
    {
      id: 'act:model',
      group: '快捷指令',
      title: '切换 AI 模型',
      subtitle: '在 Sonnet / Opus / Gemini 之间切换',
      shortcut: '/model',
      icon: 'sparkles',
      keywords: 'model claude sonnet opus gemini 模型 切换',
      run: () => $('modelModal')?.classList.add('show'),
    },
    {
      id: 'act:ide-check',
      group: '快捷指令',
      title: '扫描电脑端待确认弹窗',
      subtitle: '检查 Antigravity IDE 待批准动作',
      icon: 'zap',
      keywords: 'approve ide scan inspect 确认 审批 扫描',
      run: () => $('qCheckIdeBtn')?.click(),
    },
    {
      id: 'act:settings',
      group: '快捷指令',
      title: '设置与连接中心',
      subtitle: '外观主题、多主机切换、语音隐私与密钥管理',
      icon: 'sliders',
      keywords: 'settings host voice token theme 设置 连接 多主机',
      run: () => actions.openSettingsModal(),
    },
    {
      id: 'theme:obsidian',
      group: '快捷指令',
      title: '切换主题：曜石暗夜 (Precision Dark)',
      subtitle: '低眩光深空灰黑层次与细腻顶部高光（推荐）',
      icon: 'moon',
      keywords: 'theme obsidian dark 主题 曜石 暗夜 深色',
      run: () => {
        setThemePreference('obsidian');
        showToast('已切换至「曜石暗夜」主题');
      },
    },
    {
      id: 'theme:oled',
      group: '快捷指令',
      title: '切换主题：极夜纯黑 (OLED)',
      subtitle: '纯粹 #000000 零背光对比，极致省电',
      icon: 'contrast',
      keywords: 'theme oled black pure 主题 纯黑 极夜',
      run: () => {
        setThemePreference('oled');
        showToast('已切换至「极夜纯黑」主题');
      },
    },
    {
      id: 'theme:light',
      group: '快捷指令',
      title: '切换主题：瓷白浅色 (Light)',
      subtitle: '高对比度日光阅读模式',
      icon: 'sun',
      keywords: 'theme light white day 主题 浅色 日间 白色',
      run: () => {
        setThemePreference('light');
        showToast('已切换至「瓷白浅色」主题');
      },
    },
    {
      id: 'act:super-teams',
      group: '协同与空间',
      title: '团队群聊（多智能体协作）',
      subtitle: '多智能体群聊讨论、共享黑板与协同待办',
      shortcut: '/teams',
      icon: 'users',
      keywords: 'super teams agent wechat group pinboard 群聊 协同 黑板 团队',
      run: () => actions.openSuperTeamsModal(),
    },
    {
      id: 'act:ai-cleaner',
      group: '协同与空间',
      title: '空间清理与只读体检',
      subtitle: '8 大 AI 专区体检与两阶段安全回收',
      shortcut: '/cleaner',
      icon: 'broom',
      keywords: 'ai cleaner clean disk space radar 清理 空间 雷达 回收站',
      run: () => actions.openAiCleanerModal(),
    },
  ];

  // Contextual bridge: forward latest assistant conclusion to built-in group chat for review
  const lastAsstEntry = Array.from(state.rawMessageTexts.entries())
    .reverse()
    .find(([id, txt]) => !id.startsWith('u-') && txt.trim().length > 20);
  if (lastAsstEntry) {
    const excerpt = lastAsstEntry[1].trim().slice(0, 1000);
    items.push({
      id: 'act:super-teams-review',
      group: '协同与空间',
      title: '把当前回复带到团队群聊复核',
      subtitle: '将主会话最新回复填入团队群聊输入框',
      icon: 'users',
      keywords: 'super teams review redteam 复核 评审 群聊 团队',
      run: () => actions.openSuperTeamsWithDraft(`请对以下主会话结论进行跨模型复核与查漏：\n\n${excerpt}`),
    });
  }

  // Multi-host profiles
  const profiles = listHostProfiles();
  for (const prof of profiles) {
    if (!prof || !prof.hostId || prof.hostId === state.activeHostId) continue;
    items.push({
      id: `host:${prof.hostId}`,
      group: '切换主机',
      title: `切换主机：${prof.hostLabel || prof.hostId.slice(0, 8)}`,
      subtitle: prof.endpoints.tailscaleUrl || prof.endpoints.namedTunnelUrl || prof.lastWorkingUrl || '直连主机',
      icon: 'server',
      keywords: `host switch ${prof.hostLabel || ''} ${prof.hostId} 主机 切换`,
      run: () => actions.switchActiveHost(prof.hostId),
    });
  }

  // Recent conversations
  state.allConvItems.slice(0, 12).forEach((conv) => {
    const wsShort = conv.workspace ? conv.workspace.split(/[\\/]/).pop() || '' : '';
    items.push({
      id: `conv:${conv.store}:${conv.conversation_id}`,
      group: '会话跳转',
      title: conv.title || '未命名会话',
      subtitle: [conv.store.toUpperCase(), wsShort, conv.updated_human].filter(Boolean).join(' · ') || '历史会话',
      icon: conv.store === 'codex' ? 'terminal' : 'sparkles',
      keywords: `conv ${conv.title || ''} ${conv.workspace || ''} ${conv.store} 会话`,
      run: () => {
        if (!state.ws || state.ws.readyState !== 1) {
          state.pendingSelectConvId = conv.conversation_id;
          state.pendingSelectConvStore = conv.store || 'auto';
          showToast('连接恢复后将自动打开该会话', 2200);
          actions.handleAppWakeup();
          return;
        }
        actions.markConversationLoading(conv.conversation_id);
        actions.saveCurrentSlotState();
        actions.setMainView('home');
        state.ws.send(
          JSON.stringify({
            type: 'select_conversation',
            conversation_id: conv.conversation_id,
            store: conv.store,
            max_messages: 80,
          })
        );
      },
    });
  });

  return items;
}

export function filterPaletteItems(
  query: string,
  catalog: CommandPaletteItem[],
  recentIds: string[] = []
): CommandPaletteItem[] {
  const q = String(query || '').trim().toLowerCase();
  if (!q) {
    const recentRank = new Map<string, number>();
    recentIds.forEach((id, i) => recentRank.set(id, i));
    const recents: CommandPaletteItem[] = [];
    const rest: CommandPaletteItem[] = [];

    for (const item of catalog) {
      if (recentRank.has(item.id) && recents.length < 4) {
        recents.push(Object.assign({}, item, { group: '最近使用' as const }));
      } else {
        rest.push(item);
      }
    }
    recents.sort((a, b) => (recentRank.get(a.id) ?? 99) - (recentRank.get(b.id) ?? 99));
    return [...recents, ...rest.slice(0, 18)];
  }

  const tokens = q.split(/\s+/).filter(Boolean);
  const scored: Array<{ item: CommandPaletteItem; score: number }> = [];
  for (const item of catalog) {
    const tLow = item.title.toLowerCase();
    const sLow = item.subtitle.toLowerCase();
    const kLow = `${tLow} ${sLow} ${item.keywords.toLowerCase()} ${(item.shortcut || '').toLowerCase()}`;
    if (!tokens.every((tk) => kLow.includes(tk))) continue;
    let score = 1;
    if (tLow.startsWith(q)) score += 6;
    else if (tLow.includes(q)) score += 3;
    if (item.shortcut && item.shortcut.toLowerCase().includes(q)) score += 4;
    scored.push({ item, score });
  }
  scored.sort((a, b) => b.score - a.score);
  return scored.map((x) => x.item).slice(0, 16);
}

function executePaletteItem(item: CommandPaletteItem | undefined): void {
  if (!item) return;
  recordRecentCommandId(item.id);
  closeCommandPalette();
  actions.closeConflictingMainSheets();
  hapticTick(8);
  item.run();
}

export function renderCommandPaletteList(query = ''): void {
  const listEl = $('cmdPaletteList');
  if (!listEl) return;
  const catalog = buildPaletteCatalog();
  const recents = getRecentCommandIds();
  currentFiltered = filterPaletteItems(query, catalog, recents);
  if (activeIdx >= currentFiltered.length) activeIdx = 0;

  listEl.innerHTML = '';
  if (!currentFiltered.length) {
    const empty = document.createElement('div');
    empty.className = 'cmd-palette-empty';
    empty.textContent = '未找到匹配的命令或会话';
    listEl.appendChild(empty);
    return;
  }

  let lastGroup = '';
  currentFiltered.forEach((item, idx) => {
    if (item.group !== lastGroup) {
      lastGroup = item.group;
      const gEl = document.createElement('div');
      gEl.className = 'cmd-palette-group';
      gEl.textContent = item.group;
      listEl.appendChild(gEl);
    }

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'cmd-palette-item' + (idx === activeIdx ? ' active' : '');
    btn.dataset.cmdIdx = String(idx);
    btn.dataset.cmdId = item.id;
    btn.innerHTML = `
      <span class="cmd-palette-ico">${svgIcon(item.icon, 16)}</span>
      <span class="cmd-palette-meta">
        <span class="cmd-palette-title">${escapeHtml(item.title)}</span>
        <span class="cmd-palette-sub">${escapeHtml(item.subtitle)}</span>
      </span>
      ${item.shortcut ? `<kbd class="cmd-palette-kbd">${escapeHtml(item.shortcut)}</kbd>` : ''}
    `;
    btn.onmouseenter = () => {
      activeIdx = idx;
      listEl.querySelectorAll('.cmd-palette-item').forEach((n, i) => n.classList.toggle('active', i === idx));
    };
    btn.onclick = () => executePaletteItem(item);
    listEl.appendChild(btn);
  });
}

export function isCommandPaletteOpen(): boolean {
  return Boolean($('cmdPaletteModal')?.classList.contains('show'));
}

export function openCommandPalette(): void {
  const modal = $('cmdPaletteModal');
  const inp = $('cmdPaletteInput') as HTMLInputElement | null;
  if (!modal) return;
  actions.setPlusOpen(false);
  actions.closeDrawer();
  activeIdx = 0;
  if (inp) inp.value = '';
  renderCommandPaletteList('');
  modal.classList.add('show');
  hapticTick(6);
  requestAnimationFrame(() => inp?.focus());
}

export function closeCommandPalette(): void {
  $('cmdPaletteModal')?.classList.remove('show');
}

export function initCommandPaletteBindings(): void {
  const modal = $('cmdPaletteModal');
  const inp = $('cmdPaletteInput') as HTMLInputElement | null;
  const closeBtn = $('cmdPaletteCloseBtn');

  closeBtn?.addEventListener('click', closeCommandPalette);
  modal?.addEventListener('click', (e) => {
    if (e.target === modal) closeCommandPalette();
  });

  inp?.addEventListener('input', () => {
    activeIdx = 0;
    renderCommandPaletteList(inp.value);
  });

  inp?.addEventListener('keydown', (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (currentFiltered.length) {
        activeIdx = (activeIdx + 1) % currentFiltered.length;
        renderCommandPaletteList(inp.value);
        $('cmdPaletteList')?.querySelector('.cmd-palette-item.active')?.scrollIntoView({ block: 'nearest' });
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (currentFiltered.length) {
        activeIdx = (activeIdx - 1 + currentFiltered.length) % currentFiltered.length;
        renderCommandPaletteList(inp.value);
        $('cmdPaletteList')?.querySelector('.cmd-palette-item.active')?.scrollIntoView({ block: 'nearest' });
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      executePaletteItem(currentFiltered[activeIdx] || currentFiltered[0]);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeCommandPalette();
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      if ($('authModal')?.classList.contains('show')) return;
      if ($('voiceConsentModal')?.classList.contains('show')) return;
      e.preventDefault();
      if (isCommandPaletteOpen()) closeCommandPalette();
      else openCommandPalette();
    }
  });
}
