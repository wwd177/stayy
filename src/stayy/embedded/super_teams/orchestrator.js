const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const {
  invokeAgentAdapter,
  isStatefulCliAdapter,
  requireValidWorkspaceDir,
  supportsEnforcedReadOnly,
  resolveRuntimeApiKey,
  isLoopbackBaseUrl,
  freezeAttachmentForHistory
} = require('./adapters');
const { resolveSafeWorkspacePath, isBlockedSensitiveRelPath } = require('./workspace_tools');
const { scanWorkspaceState, finalizeTurnSnapshot, formatSnapshotDiffForPrompt } = require('./snapshot_diff');

const BINARY_EXT_RE = /\.(png|jpe?g|gif|webp|ico|bmp|pdf|zip|7z|rar|tar|gz|exe|dll|node|wasm|mp3|mp4|wav|woff2?|ttf|otf|sqlite|db|bin)$/i;
const IGNORED_UNTRACKED_RE = /(^|[\\/])(node_modules|\.venv|\.git|dist|build|__pycache__)([\\/]|$)/i;

function unquoteGitPath(raw) {
  let s = String(raw || '').trim();
  if (s.startsWith('"') && s.endsWith('"')) {
    s = s.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }
  return s.replace(/\\/g, '/');
}

/**
 * 安全采集工作区 Git 状态、未提交 Diff 与新建未跟踪文本文件摘要（仅只读查询，永不修改仓库）
 * 对每个纳入 status / diff / untracked 的路径严格复用工作区的敏感文件策略 isBlockedSensitiveRelPath (#10)。
 */
function collectWorkspaceGitContext(workspaceDir, maxDiffChars = 12000, maxUntrackedTotalChars = 6000) {
  if (!workspaceDir || !fs.existsSync(workspaceDir)) {
    return { isGit: false, hasChanges: false, summary: '', coverageNote: '' };
  }
  const opts = { cwd: workspaceDir, encoding: 'utf8', timeout: 5000, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] };
  try {
    const inside = execFileSync('git', ['rev-parse', '--is-inside-work-tree'], opts).trim();
    if (inside.toLowerCase() !== 'true') {
      return { isGit: false, hasChanges: false, summary: '', coverageNote: '' };
    }
    const rawStatus = execFileSync('git', ['status', '--short'], opts);
    const statusLines = rawStatus
      .split(/\r?\n/)
      .map(l => l.replace(/\s+$/, ''))
      .filter(Boolean);

    const safeStatusLines = [];
    const untrackedPaths = [];
    const skippedSensitiveStatus = [];

    for (const line of statusLines) {
      const code = line.slice(0, 2);
      const rest = line.slice(3).trim();
      const arrowIdx = rest.indexOf(' -> ');
      const candidatePaths =
        arrowIdx >= 0
          ? [unquoteGitPath(rest.slice(0, arrowIdx)), unquoteGitPath(rest.slice(arrowIdx + 4))]
          : [unquoteGitPath(rest)];

      if (candidatePaths.some(p => isBlockedSensitiveRelPath(p))) {
        skippedSensitiveStatus.push(candidatePaths[candidatePaths.length - 1]);
        continue;
      }
      safeStatusLines.push(line);
      if (code === '??' && candidatePaths[0]) {
        untrackedPaths.push(candidatePaths[0]);
      }
    }

    // Enumerate tracked changed file paths first and filter EVERY path through isBlockedSensitiveRelPath (#10)
    let trackedChangedRaw = '';
    let useHeadBase = true;
    try {
      trackedChangedRaw = execFileSync('git', ['diff', '--name-only', 'HEAD'], opts).trim();
    } catch (_) {
      useHeadBase = false;
      try {
        const unstaged = execFileSync('git', ['diff', '--name-only'], opts).trim();
        const staged = execFileSync('git', ['diff', '--cached', '--name-only'], opts).trim();
        trackedChangedRaw = [unstaged, staged].filter(Boolean).join('\n');
      } catch (_2) {}
    }

    const trackedCandidates = Array.from(
      new Set(
        trackedChangedRaw
          .split(/\r?\n/)
          .map(unquoteGitPath)
          .filter(Boolean)
      )
    );

    const safeTrackedPaths = [];
    const skippedSensitiveTracked = [];
    for (const rel of trackedCandidates) {
      if (isBlockedSensitiveRelPath(rel)) {
        skippedSensitiveTracked.push(rel);
      } else if (!BINARY_EXT_RE.test(rel)) {
        safeTrackedPaths.push(rel);
      }
    }

    let diff = '';
    if (safeTrackedPaths.length > 0) {
      const batch = safeTrackedPaths.slice(0, 120);
      try {
        diff = useHeadBase
          ? execFileSync('git', ['diff', 'HEAD', '--', ...batch], opts).trim()
          : [
              execFileSync('git', ['diff', '--', ...batch], opts).trim(),
              execFileSync('git', ['diff', '--cached', '--', ...batch], opts).trim()
            ]
              .filter(Boolean)
              .join('\n');
      } catch (_) {
        diff = '';
      }
    }

    const status = safeStatusLines.join('\n').trim();
    const blockedProtectedSet = Array.from(new Set([...skippedSensitiveStatus, ...skippedSensitiveTracked]));
    const hasChanges = Boolean(status || diff || blockedProtectedSet.length);
    if (!hasChanges) {
      return { isGit: true, hasChanges: false, summary: '', coverageNote: '工作区无未提交变更。' };
    }

    const coverageItems = [];
    const parts = [];
    if (blockedProtectedSet.length > 0) {
      coverageItems.push(
        `安全沙箱已过滤 ${blockedProtectedSet.length} 个受保护敏感配置文件的变更内容 (${blockedProtectedSet.join(', ')})`
      );
    }
    if (status) parts.push(`### 工作区 Git 变更文件\n\`\`\`\n${status}\n\`\`\``);

    if (diff) {
      if (diff.length > maxDiffChars) {
        coverageItems.push(`git diff 共 ${diff.length} 字符，已截断至前 ${maxDiffChars} 字符（后续变更需按需只读核验）`);
        parts.push(
          `### 工作区 Git Diff\n\`\`\`diff\n${diff.slice(0, maxDiffChars)}\n... [diff 已截断，原长 ${diff.length} 字符]\n\`\`\``
        );
      } else {
        coverageItems.push(`git diff 已完整附带（${diff.length} 字符）`);
        parts.push(`### 工作区 Git Diff\n\`\`\`diff\n${diff}\n\`\`\``);
      }
    }

    if (untrackedPaths.length) {
      let usedBudget = 0;
      const includedUntracked = [];
      const skippedUntracked = [];

      for (const relPath of untrackedPaths) {
        if (IGNORED_UNTRACKED_RE.test(relPath) || BINARY_EXT_RE.test(relPath) || isBlockedSensitiveRelPath(relPath)) {
          skippedUntracked.push(`${relPath}（忽略目录、敏感凭据或二进制文件）`);
          continue;
        }
        let absPath = '';
        try {
          const safe = resolveSafeWorkspacePath(workspaceDir, relPath, { allowRoot: false });
          absPath = safe.fullPath;
        } catch (_) {
          skippedUntracked.push(`${relPath}（安全沙箱拦截：符号链接、越界或敏感路径）`);
          continue;
        }
        try {
          const st = fs.statSync(absPath);
          if (!st.isFile()) {
            skippedUntracked.push(`${relPath}（目录）`);
            continue;
          }
          if (st.size > 4096) {
            skippedUntracked.push(`${relPath}（${st.size}B 超过单文件 4KB 摘要上限）`);
            continue;
          }
          const raw = fs.readFileSync(absPath, 'utf8');
          if (raw.includes('\u0000')) {
            skippedUntracked.push(`${relPath}（疑似二进制）`);
            continue;
          }
          if (usedBudget + raw.length > maxUntrackedTotalChars) {
            skippedUntracked.push(`${relPath}（超出未跟踪文件总摘要配额）`);
            continue;
          }
          usedBudget += raw.length;
          includedUntracked.push(relPath);
          parts.push(`### 新建未跟踪文件：${relPath}\n\`\`\`\n${raw}\n\`\`\``);
        } catch (_) {
          skippedUntracked.push(`${relPath}（无法读取）`);
        }
      }

      if (includedUntracked.length) {
        coverageItems.push(`已附带新建未跟踪文件正文：${includedUntracked.join(', ')}`);
      }
      if (skippedUntracked.length) {
        coverageItems.push(`未附带正文的新建文件：${skippedUntracked.join('；')}`);
      }
    }

    const coverageNote = coverageItems.join('；');
    if (coverageNote) {
      parts.push(`### 本次变更摘要覆盖范围\n${coverageNote}`);
    }
    return { isGit: true, hasChanges: true, summary: parts.join('\n\n'), coverageNote };
  } catch (_) {
    return { isGit: false, hasChanges: false, summary: '', coverageNote: '' };
  }
}

/**
 * 严格解析红队审查输出中的唯一正式裁决行（封死引用误放行、同值重复误放行与正文关键词覆盖）。
 * 规则：
 * 1. 仅认可「第一个非空原始行」作为裁决归属行，且严禁剥离行首引用符 `>`、列表符号（-、*、+）或标题 `#`；
 * 2. 仅允许剥离成对加粗 `**` 与行内代码反引号 `` ` ``；
 * 3. 若首行不合法，或后续任何行再次声明裁决字段（无论同值还是异值），一律返回 INVALID。
 */
function parseRedteamVerdict(reviewText) {
  const txt = String(reviewText || '').trim();
  if (!txt) {
    return { verdict: 'INVALID', reason: '审查回复为空，无法确认裁决' };
  }

  const nonEmptyLines = txt
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(Boolean);

  if (!nonEmptyLines.length) {
    return { verdict: 'INVALID', reason: '审查回复为空，无法确认裁决' };
  }

  const verdictLineRe = /^(?:VERDICT|裁决结论)\s*[:：]\s*(LGTM|NEEDS_FIX|DEADLOCK)(?:\s*[（(][^）)\r\n]*[）)])?\s*[。.!]?$/i;

  // 严格检查原始首行：不剥离 > / - / * / + / # 等 Markdown 结构前缀，避免引用或列表项误放行
  const firstRaw = nonEmptyLines[0];
  if (/^[>\-+#]/.test(firstRaw) || /^\*\s+/.test(firstRaw)) {
    return { verdict: 'INVALID', reason: '首行包含引用、列表或标题前缀，不符合正式裁决归属规范' };
  }
  const firstNormalized = firstRaw.replace(/\*\*/g, '').replace(/`/g, '').trim();
  const firstMatch = firstNormalized.match(verdictLineRe);
  if (!firstMatch) {
    return { verdict: 'INVALID', reason: '首个非空行不是合法的唯一裁决行（需为 VERDICT: LGTM / NEEDS_FIX / DEADLOCK）' };
  }

  const primaryVerdict = firstMatch[1].toUpperCase();

  // 严检后续行：不允许重复声明任何裁决行（无论同值还是异值）
  for (let i = 1; i < nonEmptyLines.length; i++) {
    const stripped = nonEmptyLines[i].replace(/\*\*/g, '').replace(/`/g, '').trim();
    if (verdictLineRe.test(stripped)) {
      return { verdict: 'INVALID', reason: `检测到重复裁决声明（第 ${i + 1} 行重复出现裁决字段）` };
    }
  }

  return { verdict: primaryVerdict, reason: '' };
}

function makeId(prefix = 'msg') {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
}

/**
 * Extract @mentions from text against candidate agents.
 * Supports names with spaces (e.g. "@DeepSeek Harness") by matching longest names first.
 */
function parseMentions(text, groupAgents, excludeAgentId = null) {
  if (!text) return { all: false, mentionedAgents: [] };

  // Strict boundary check so emails (dev@all.com) or decorators (@Allocate / @AllowNull) never trigger broadcast!
  const isAll = /(?:^|[^A-Za-z0-9._%+-])[@＠](?:所有人(?![\u4e00-\u9fa5])|全体成员(?![\u4e00-\u9fa5])|(?:all|everyone)(?![A-Za-z0-9_-]))/i.test(
    text
  );

  const sorted = [...groupAgents].sort((a, b) => b.name.length - a.name.length);
  const found = [];
  const foundIds = new Set();

  for (let i = 0; i < text.length; i++) {
    if (text[i] !== '@' && text[i] !== '＠') continue;
    // Skip email addresses and mid-word @ characters (e.g. user@chatgpt.com)
    if (i > 0 && /[A-Za-z0-9._%+-]/.test(text[i - 1])) continue;
    const slice = text.slice(i + 1);
    const sliceLower = slice.toLowerCase();

    let matched = null;
    for (const agent of sorted) {
      const nameLower = agent.name.toLowerCase();
      if (sliceLower.startsWith(nameLower)) {
        const nextChar = slice[agent.name.length];
        if (!nextChar || /[\s,，.。!！?？:：;；)\]\n\r\u4e00-\u9fa5]/.test(nextChar)) {
          matched = agent;
          break;
        }
      }
    }

    if (!matched) {
      const tokenMatch = slice.match(/^([A-Za-z0-9_-]{2,})/);
      if (tokenMatch) {
        const tok = tokenMatch[1].toLowerCase();
        const prefixHits = sorted.filter(a => a.name.toLowerCase().startsWith(tok) || a.id.toLowerCase() === tok);
        if (prefixHits.length === 1) {
          matched = prefixHits[0];
        }
      }
    }

    if (matched && matched.id !== excludeAgentId && !foundIds.has(matched.id)) {
      foundIds.add(matched.id);
      found.push(matched);
    }
  }

  return { all: isAll, mentionedAgents: found };
}

function isLikelyConfigured(agent, allAgents = []) {
  if (!agent || !agent.enabled) return false;
  const ownOrEnvKey = resolveRuntimeApiKey(agent);
  const hasAnySharedKey = Array.isArray(allAgents) && allAgents.some(a => Boolean(resolveRuntimeApiKey(a)));
  switch (agent.adapter) {
    case 'codex_cli':
    case 'dsh_cli':
    case 'workbuddy_cli':
    case 'gemini_cli':
    case 'custom_cli':
      return Boolean(agent.cliPath || agent.adapter === 'gemini_cli');
    case 'antigravity_sdk':
    case 'antigravity_gemini': {
      const isLocalOpenAi = isLoopbackBaseUrl(agent.baseUrl);
      return Boolean(agent.cliPath && (ownOrEnvKey || isLocalOpenAi || hasAnySharedKey));
    }
    case 'openai_api': {
      const isLocal = isLoopbackBaseUrl(agent.baseUrl);
      return Boolean(ownOrEnvKey || isLocal);
    }
    case 'gemini_api':
      return Boolean(ownOrEnvKey);
    default:
      return true;
  }
}

function formatMessageTextWithExtras(m, includeAttachmentPaths = true) {
  let parts = [];
  if (m.role === 'assistant' && m.interrupted) {
    parts.push('[⚠️ 注意：以下历史回复因上次会话意外中断而未完整生成，仅作未完成残稿参考]');
  }
  if (m.quote && m.quote.content) {
    parts.push(`> 引用 [${m.quote.senderName || '消息'}]: ${m.quote.content.replace(/\n+/g, ' ').slice(0, 260)}`);
  }
  if (Array.isArray(m.contextRefs) && m.contextRefs.length > 0) {
    parts.push(`[📎 引用工作区文件: ${m.contextRefs.join(', ')}]`);
  }
  if (m.content) {
    parts.push(m.content);
  }
  if (includeAttachmentPaths && Array.isArray(m.attachments) && m.attachments.length > 0) {
    const attLines = m.attachments.map(a => {
      const usablePath = a.frozenPath && fs.existsSync(a.frozenPath) ? a.frozenPath : a.path;
      return `[附加${a.type === 'image' ? '图片' : '文件'}: ${usablePath}]`;
    });
    parts.push(attLines.join('\n'));
  }
  return parts.join('\n\n');
}

function sanitizeContextRefList(rawList, maxItems = 6) {
  if (!Array.isArray(rawList)) return [];
  const out = [];
  for (const item of rawList) {
    if (typeof item !== 'string') continue;
    const norm = item.trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (!norm || norm.includes('..') || /^[A-Za-z]:/.test(norm) || isBlockedSensitiveRelPath(norm)) continue;
    if (!out.includes(norm)) out.push(norm);
    if (out.length >= maxItems) break;
  }
  return out;
}

function formatWorkspaceContextFilesBlock(
  workspaceDir,
  relPaths = [],
  headerTitle = '工作区关联文件上下文',
  { maxFiles = 8, maxTotalChars = 26000 } = {}
) {
  const requestedList = sanitizeContextRefList(relPaths, 24);
  if (!workspaceDir || !requestedList.length || !fs.existsSync(workspaceDir)) return '';
  const blocks = [];
  const omittedEntries = [];
  let includedCount = 0;
  let totalChars = 0;
  const maxPerFileChars = 8500;

  for (const rel of requestedList) {
    if (includedCount >= maxFiles) {
      omittedEntries.push(`${rel}（超出单轮最多内联 ${maxFiles} 个文件上限）`);
      continue;
    }
    if (totalChars >= maxTotalChars) {
      omittedEntries.push(`${rel}（超出单轮 ${maxTotalChars} 字符上下文预算）`);
      continue;
    }
    try {
      const { fullPath, relPath } = resolveSafeWorkspacePath(workspaceDir, rel, { allowRoot: false });
      if (!fs.existsSync(fullPath)) {
        omittedEntries.push(`${relPath}（文件不存在）`);
        continue;
      }
      const stat = fs.statSync(fullPath);
      if (!stat.isFile()) {
        omittedEntries.push(`${relPath}（目标为目录）`);
        continue;
      }
      includedCount += 1;
      if (BINARY_EXT_RE.test(relPath) || stat.size > 1.5 * 1024 * 1024) {
        blocks.push(`<file path="${relPath}" note="binary_or_large_file (${stat.size} bytes)" />`);
        continue;
      }
      const buf = fs.readFileSync(fullPath);
      const probeLen = Math.min(buf.length, 2048);
      let hasNull = false;
      for (let i = 0; i < probeLen; i++) {
        if (buf[i] === 0) {
          hasNull = true;
          break;
        }
      }
      if (hasNull) {
        blocks.push(`<file path="${relPath}" note="binary_file" />`);
        continue;
      }
      let txt = buf.toString('utf8');
      const remain = maxTotalChars - totalChars;
      const cap = Math.min(maxPerFileChars, remain);
      let truncated = false;
      if (txt.length > cap) {
        txt = txt.slice(0, cap);
        truncated = true;
      }
      totalChars += txt.length;
      blocks.push(
        `<file path="${relPath}"${truncated ? ' truncated="true"' : ''}>\n${txt}\n</file>`
      );
    } catch (_) {
      omittedEntries.push(`${rel}（无法安全读取）`);
    }
  }

  if (!blocks.length && !omittedEntries.length) return '';
  const omittedNote = omittedEntries.length
    ? `\n<omitted_context_files note="以下文件未内联全文，如需核对可调用 read_workspace_file 按需读取">\n${omittedEntries.join(
        '\n'
      )}\n</omitted_context_files>`
    : '';
  return `【📎 ${headerTitle}（只读快照，供本轮分析与协作直接参考）】\n<workspace_context_files>\n${blocks.join(
    '\n\n'
  )}${omittedNote}\n</workspace_context_files>`;
}

function hasExplicitNoWriteIntent(text) {
  return /(只读|不改|不要改|不用改|别改|无需修改|不修改|不用动手|不要动手|别动手|只检查|仅检查|只排查|仅排查|只分析|仅分析|只看|仅看|先别改|不动代码|禁止修改|read[\s-]?only)/i.test(
    String(text || '')
  );
}

function buildLocalStructuredPrompt(rawDraft, chat = null, { forceReadOnlyOnce = false } = {}) {
  const src = String(rawDraft || '').trim();
  if (!src) return '';
  const preservedTokens = [];
  const mentionMatches = src.match(/(?:^|[\s\n])([@＠][A-Za-z0-9_\u4e00-\u9fa5]+(?:\s+(?:Harness|API|api))?)/g) || [];
  for (const m of mentionMatches) {
    const clean = m.trim();
    if (clean && !preservedTokens.includes(clean)) preservedTokens.push(clean);
  }
  const prefixMentions = preservedTokens.length ? `${preservedTokens.join(' ')} ` : '';
  const bodyWithoutLeadingMentions =
    src.replace(/^(?:[@＠][A-Za-z0-9_\u4e00-\u9fa5]+(?:\s+(?:Harness|API|api))?\s*)+/, '').trim() || src;

  const explicitNoWrite = hasExplicitNoWriteIntent(src);
  const isReadOnlyMode = Boolean(chat?.readOnly || forceReadOnlyOnce || explicitNoWrite);
  const isBugFix = /(bug|报错|异常|修复|崩溃|失败|不生效|卡死|error|fix|exception)/i.test(src);
  const isReview = /(审查|review|红队|挑刺|漏洞|优化|重构|对比)/i.test(src);
  const isUiOrProto = /(ui|界面|样式|原型|前端|页面|交互|设计|组件|美观|质感)/i.test(src);

  // #27: Explicit read-only intent or read-only mode MUST take strict precedence over bug-fix write wording!
  if (isReadOnlyMode) {
    return (
      `${prefixMentions}请在【严格只读 · 禁止修改任何代码或文件】的前提下，对以下问题开展深度分析与审查：\n` +
      `【检查目标】\n${bodyWithoutLeadingMentions}\n\n` +
      `【只读分析与交付要求】\n` +
      `1. 定位触发路径、根本原因（Root Cause）与代码证据链，严禁执行任何写文件或改动操作；\n` +
      `2. 按优先级列出发现的缺陷、边界漏洞或潜在风险；\n` +
      `3. 给出清晰的修复思路或建议补丁方案，供人工确认决策。`
    );
  }

  if (isBugFix) {
    return (
      `${prefixMentions}请针对以下问题进行系统化排障与稳健修复：\n` +
      `【问题描述】\n${bodyWithoutLeadingMentions}\n\n` +
      `【执行与交付要求】\n` +
      `1. 先定位触发路径与根本原因（Root Cause），排查同模块是否存在同类边界隐患；\n` +
      `2. 采用最小侵入且向后兼容的方式落地代码修复；\n` +
      `3. 说明验证方法、关键边界用例与回归风险点。`
    );
  }
  if (isReview) {
    return (
      `${prefixMentions}请以严苛架构与安全专家视角，对以下内容开展深度审查（拒绝客套附和）：\n` +
      `【审查目标】\n${bodyWithoutLeadingMentions}\n\n` +
      `【输出结构】\n` +
      `1. 核心结论与整体健康度判断；\n` +
      `2. 按 P0（阻断）/ P1（高危边界）/ P2（性能与可维护性）分级列出具体问题与代码证据；\n` +
      `3. 给出可直接落地的重构/优化改进方案。`
    );
  }
  if (isUiOrProto) {
    return (
      `${prefixMentions}请围绕以下需求完成高质感界面与交互方案设计及代码实现：\n` +
      `【核心诉求】\n${bodyWithoutLeadingMentions}\n\n` +
      `【质感与工程标准】\n` +
      `1. 兼顾视觉层次感（色彩对比度、留白节奏、微交互反馈）与高频操作顺手度；\n` +
      `2. 完整覆盖空状态、加载态、异常提示与响应式边界；\n` +
      `3. 确保代码结构清晰、无外部脆弱依赖且通过语法与交互自检。`
    );
  }
  return (
    `${prefixMentions}请围绕以下目标给出结构化专业方案并高效推进：\n` +
    `【核心任务】\n${bodyWithoutLeadingMentions}\n\n` +
    `【期望产出】\n` +
    `1. 关键思路拆解、核心技术/逻辑取舍与边界假设；\n` +
    `2. 具体可执行的代码落地与验证闭环；\n` +
    `3. 潜在风险提示与下一步行动建议。`
  );
}

/**
 * Build alternating user/assistant messages for stateless API adapters
 */
function buildStatelessMessages(chat, agent, userName) {
  const relevant = chat.messages.filter(
    m => (m.role === 'user' || m.role === 'assistant') && (m.content || (m.attachments && m.attachments.length)) && !m.isError
  );
  const recent = relevant.slice(-28);
  const raw = [];

  for (const m of recent) {
    if (chat.type === 'dm') {
      raw.push({
        role: m.role === 'assistant' ? 'assistant' : 'user',
        content: formatMessageTextWithExtras(m, false),
        attachments: m.role === 'user' ? m.attachments : undefined
      });
    } else {
      if (m.role === 'assistant' && m.agentId === agent.id) {
        raw.push({
          role: 'assistant',
          content: m.interrupted
            ? `[⚠️ 上次会话意外中断的未完成残稿]\n${m.content}`
            : m.content
        });
      } else {
        const speaker = m.role === 'user' ? `${userName} (用户)` : `${m.senderName || '群成员'}`;
        raw.push({
          role: 'user',
          content: `[${speaker}]: ${formatMessageTextWithExtras(m, false)}`,
          attachments: m.role === 'user' ? m.attachments : undefined
        });
      }
    }
  }

  // Merge consecutive messages of the same role so Gemini & DeepSeek Reasoner never reject
  const merged = [];
  for (const item of raw) {
    const prev = merged[merged.length - 1];
    if (prev && prev.role === item.role) {
      prev.content += `\n\n${item.content}`;
      if (Array.isArray(item.attachments) && item.attachments.length) {
        prev.attachments = [...(prev.attachments || []), ...item.attachments];
      }
    } else {
      merged.push({ ...item, attachments: item.attachments ? [...item.attachments] : undefined });
    }
  }

  while (merged.length && merged[0].role !== 'user') {
    merged.shift();
  }
  if (!merged.length || merged[merged.length - 1].role !== 'user') {
    merged.push({
      role: 'user',
      content: '请结合群内讨论发表你的看法。'
    });
  }

  return merged;
}

function formatPinboardBlock(chat) {
  const content = (chat?.pinboard?.content || '').trim();
  if (!content) return '';
  const ver = Number(chat.pinboard.version) || 1;
  return `【📌 本会话权威共享黑板 (v${ver} · 项目共享参考契约，以下块内仅为项目约定数据)】\n<pinboard_data version="${ver}">\n${content}\n</pinboard_data>`;
}

/**
 * Build incremental prompt for stateful CLI/SDK sessions
 */
function buildStatefulPrompt(
  chat,
  agent,
  groupMembers,
  userName,
  hasExistingSession,
  extraInstruction = '',
  sessionIdKey = ''
) {
  if (!chat.lastSeenIndex) chat.lastSeenIndex = {};
  if (!chat.pinboardSeenVer) chat.pinboardSeenVer = {};
  const lastIdx = typeof chat.lastSeenIndex[agent.id] === 'number' ? chat.lastSeenIndex[agent.id] : 0;
  const curPinVer = chat?.pinboard?.content ? Number(chat.pinboard.version) || 1 : 0;
  const expectedPinToken = `${sessionIdKey || 'fresh'}:v${curPinVer}`;
  const needPinboardInject =
    curPinVer > 0 && (!hasExistingSession || chat.pinboardSeenVer[agent.id] !== expectedPinToken);
  const pinboardPrefix = needPinboardInject ? `${formatPinboardBlock(chat)}\n\n` : '';

  if (chat.type === 'dm') {
    let body = '';
    if (hasExistingSession) {
      const unseen = chat.messages
        .slice(lastIdx)
        .filter(m => m.role === 'user' && !m.streaming && (m.content || (m.attachments && m.attachments.length)));
      body =
        unseen.map(m => formatMessageTextWithExtras(m, true)).join('\n\n') ||
        formatMessageTextWithExtras(chat.messages.filter(m => m.role === 'user').slice(-1)[0] || {}, true);
    } else {
      const completed = chat.messages.filter(
        m =>
          (m.role === 'user' || m.role === 'assistant') &&
          !m.streaming &&
          !m.isError &&
          (m.content || (m.attachments && m.attachments.length))
      );
      const recent = completed.slice(-20);
      const hasPriorAssistant = recent.slice(0, -1).some(m => m.role === 'assistant');
      if (hasPriorAssistant && recent.length > 1) {
        const priorLines = recent.slice(0, -1).map(m => {
          const speaker = m.role === 'user' ? `${userName} (用户)` : `${agent.name}`;
          return `[${speaker}]: ${formatMessageTextWithExtras(m, true)}`;
        });
        const latestMsg = recent[recent.length - 1];
        body = `【前序对话上下文】\n${priorLines.join('\n\n')}\n\n【当前用户消息】\n${formatMessageTextWithExtras(
          latestMsg,
          true
        )}`;
      } else {
        body =
          recent
            .filter(m => m.role === 'user')
            .map(m => formatMessageTextWithExtras(m, true))
            .join('\n\n') ||
          formatMessageTextWithExtras(chat.messages.filter(m => m.role === 'user').slice(-1)[0] || {}, true);
      }
    }
    if (!hasExistingSession && agent.systemPrompt && agent.adapter !== 'antigravity_sdk') {
      return `${pinboardPrefix}【角色设定】\n${agent.systemPrompt}\n\n${body}`;
    }
    return `${pinboardPrefix}${body}`;
  }

  const sliceStart = hasExistingSession ? lastIdx : Math.max(0, chat.messages.length - 20);
  const unseen = chat.messages
    .slice(sliceStart)
    .filter(
      m =>
        // On a fresh / forked / read-only stateless CLI session (!hasExistingSession), MUST include agent's own prior messages so it doesn't suffer amnesia!
        (m.role === 'user' || (m.role === 'assistant' && (!hasExistingSession || m.agentId !== agent.id))) &&
        !m.streaming &&
        (m.content || (m.attachments && m.attachments.length)) &&
        !m.isError
    );

  const lines = unseen.map(m => {
    const speaker =
      m.role === 'user'
        ? `${userName} (用户)`
        : m.agentId === agent.id
        ? `${agent.name} (你此前的发言)`
        : `${m.senderName || '群友'}`;
    return `[${speaker}]: ${formatMessageTextWithExtras(m, true)}`;
  });

  const memberList = groupMembers.map(a => `${a.name} (${a.role || a.adapter})`).join('、');
  const intro = !hasExistingSession
    ? `【群聊协作背景】\n你正在多 Agent 协作群「${chat.name}」中。你的名字是「${agent.name}」（${agent.role || ''}）。\n${
        agent.systemPrompt ? `你的设定：${agent.systemPrompt}\n` : ''
      }群内成员包括：用户（${userName}），以及 AI 同事：${memberList}。\n发言规则：请直接以「${agent.name}」本人身份回复（开头不要带 "[${agent.name}]:" 标签，也不要替其他成员写回复）。先阅读群友发言，补充增量见解、方案或直接操作当前工作区文件；如果需要某位 AI 同事继续回应或配合，可在回复中 @同事名字。\n\n`
    : '';

  const tailInstruction = extraInstruction || `现在轮到你（${agent.name}）在群里发言：`;
  return `${pinboardPrefix}${intro}【群聊最新动态】\n${lines.join('\n\n')}\n\n---\n${tailInstruction}`;
}

class ChatOrchestrator {
  constructor(store, appRoot, emitToRenderer = () => {}) {
    this.store = store;
    this.appRoot = appRoot;
    this.dataDir = store.dataDir;
    this.emit = typeof emitToRenderer === 'function' ? emitToRenderer : () => {};
    this.activeControllers = new Map(); // chatId -> { controller: AbortController, token: string, kind: string }
    this.activeQueues = new Map(); // chatId -> Array<{ agent, forceReadOnlyOnce, thinkingEffort }>
    this.activeSpeakCounts = new Map(); // chatId -> Map<agentId, count>
    this.pendingInterjections = new Map(); // chatId -> Array<{ content, targetAgentIds, attachments, thinkingEffort, forceReadOnlyOnce, dispatched }>
    this.activeWorkspaceWriteRuns = new Map(); // normWsPath -> Set<wsRunRecord> (#06)
    this.activeClientView = { activeTab: 'chats', activeChatId: '' }; // (#37)
    this.snapshotScanOptions = {};
  }

  setActiveView({ activeTab, activeChatId } = {}) {
    if (typeof activeTab === 'string') this.activeClientView.activeTab = activeTab;
    if (typeof activeChatId === 'string') this.activeClientView.activeChatId = activeChatId;
  }

  isChatActivelyViewed(chatId) {
    if (!this.activeClientView.activeChatId) return false;
    return this.activeClientView.activeTab === 'chats' && this.activeClientView.activeChatId === chatId;
  }

  isBusy(chatId) {
    return this.activeControllers.has(chatId);
  }

  getActiveRunInfo(chatId) {
    const entry = this.activeControllers.get(chatId);
    if (!entry) return { busy: false, runToken: '', kind: '' };
    return { busy: true, runToken: entry.token || '', kind: entry.kind || '' };
  }

  getBusyChatIds() {
    return Array.from(this.activeControllers.keys());
  }

  stopChatChecked(chatId, expectedRunToken = '') {
    const entry = this.activeControllers.get(chatId);
    if (!entry) {
      return { ok: true, stopped: false, reason: 'not_running' };
    }
    if (expectedRunToken && entry.token !== expectedRunToken) {
      return { ok: false, stopped: false, reason: 'run_changed', currentRunToken: entry.token };
    }
    const stopped = this.stopChat(chatId);
    return { ok: true, stopped };
  }

  emitPipeline(chatId, payload) {
    this.emit('chat:pipeline', { chatId, ...(payload || {}) });
  }

  acquireChatRun(chatId, kind = 'chat') {
    const entry = {
      controller: new AbortController(),
      token: makeId('sess'),
      kind
    };
    this.activeControllers.set(chatId, entry);
    return entry;
  }

  /**
   * Release session state ONLY if this run still owns the active controller token (#11).
   * Prevents a stopped task's late finally block from wiping out an immediately resent new task!
   */
  releaseChatRun(chatId, token, { emitIdlePipeline = false, wasAborted = false, runStartedAt = 0 } = {}) {
    const current = this.activeControllers.get(chatId);
    if (!current || current.token !== token) {
      return false;
    }
    this.activeControllers.delete(chatId);
    this.activeQueues.delete(chatId);
    this.activeSpeakCounts.delete(chatId);
    this.pendingInterjections.delete(chatId);
    this.emit('chat:status', { chatId, busy: false, activeAgentName: null });
    if (emitIdlePipeline) {
      this.emitPipeline(chatId, {
        active: false,
        aborted: wasAborted,
        totalDurationMs: runStartedAt ? Math.max(100, Date.now() - runStartedAt) : undefined
      });
    }
    return true;
  }

  stopChat(chatId) {
    const entry = this.activeControllers.get(chatId);
    if (entry) {
      entry.controller.abort();
      this.activeControllers.delete(chatId);
      this.activeQueues.delete(chatId);
      this.activeSpeakCounts.delete(chatId);
      this.pendingInterjections.delete(chatId);
      this.emit('chat:status', { chatId, busy: false, activeAgentName: null });
      this.emitPipeline(chatId, { active: false, aborted: true, stages: [] });
      return true;
    }
    return false;
  }

  async drainPendingInterjections(chat, abortSignal, fallbackEffort = 'auto') {
    if (!chat || chat.type !== 'group') return;
    while (!abortSignal.aborted) {
      const inbox = this.pendingInterjections.get(chat.id) || [];
      const unhandled = inbox.filter(it => !it.dispatched);
      if (!unhandled.length) break;

      // Group adjacent interjections ONLY if they share identical forceReadOnlyOnce; otherwise dispatch individually so strict read-only is never diluted (#04, #17)!
      const first = unhandled[0];
      const batch = [first];
      first.dispatched = true;
      for (let i = 1; i < unhandled.length; i++) {
        if (Boolean(unhandled[i].forceReadOnlyOnce) === Boolean(first.forceReadOnlyOnce)) {
          batch.push(unhandled[i]);
          unhandled[i].dispatched = true;
        } else {
          break;
        }
      }

      const mergedText = batch.map(it => it.content).filter(Boolean).join('\n');
      const mergedTargets = Array.from(new Set(batch.flatMap(it => it.targetAgentIds || [])));
      const mergedAtts = batch.flatMap(it => it.attachments || []);
      const lastIt = batch[batch.length - 1];
      const strictForceReadOnly = batch.some(it => Boolean(it.forceReadOnlyOnce));

      await this.runGroupDiscussion({
        chat,
        triggerText: mergedText,
        latestAttachments: mergedAtts,
        abortSignal,
        thinkingEffort: lastIt.thinkingEffort || fallbackEffort,
        targetAgentIds: mergedTargets,
        forceReadOnlyOnce: strictForceReadOnly
      });
    }
  }

  async sendUserMessage({
    chatId,
    content,
    quote = null,
    attachments = [],
    contextRefs = [],
    extraRoundOnly = false,
    summarizeOnly = false,
    thinkingEffort = 'auto',
    targetAgentIds = [],
    forceReadOnlyOnce = false
  }) {
    const chat = this.store.getChat(chatId);
    if (!chat) throw new Error('会话不存在');

    // #01: Abort dispatch BEFORE mutating history if the bound workspace directory was moved or deleted!
    const effectiveWs = chat.workspaceDir || this.store.getState().settings.defaultWorkspace;
    requireValidWorkspaceDir(effectiveWs);

    // #16: Check busy state BEFORE pushing user message into DM history so retries never create duplicate messages!
    const isCurrentlyBusy = this.activeControllers.has(chatId);
    if (isCurrentlyBusy && (chat.type === 'dm' || extraRoundOnly || summarizeOnly)) {
      throw new Error('当前会话正在回复中，请稍候或点击「停止」后再操作。');
    }

    // Fail-closed DM read-only check BEFORE mutating history when adapter cannot enforce read-only isolation
    if (chat.type === 'dm' && !summarizeOnly) {
      const dmAgent = this.store.getAgent(chat.agentId);
      if (!dmAgent) throw new Error('找不到对应的 Agent');
      if ((chat.readOnly || forceReadOnlyOnce) && !supportsEnforcedReadOnly(dmAgent.adapter, dmAgent)) {
        throw new Error(
          `安全策略拦截：当前为只读隔离模式，但「${dmAgent.name}」(${dmAgent.adapter}) 不支持强制只读隔离，已拒绝启动。`
        );
      }
    }

    const userName = this.store.getState().userProfile?.name || '我';
    const cleanContextRefs = sanitizeContextRefList(contextRefs, 6);
    let userMsg = null;

    if (!extraRoundOnly && !summarizeOnly) {
      const trimmed = (content || '').trim();
      if (!trimmed && (!attachments || !attachments.length) && !cleanContextRefs.length) return null;

      // #12: Freeze confirmed attachment versions at send time!
      const frozenAtts = Array.isArray(attachments)
        ? attachments.map(att => freezeAttachmentForHistory(att, this.dataDir))
        : [];

      userMsg = {
        id: makeId('msg'),
        role: 'user',
        senderName: userName,
        content: trimmed,
        quote: quote || null,
        attachments: frozenAtts,
        contextRefs: cleanContextRefs,
        timestamp: Date.now()
      };
      chat.messages.push(userMsg);
      chat.updatedAt = userMsg.timestamp;
      this.store.scheduleSave();
      this.emit('chat:message-added', { chatId, message: userMsg });

      // Mid-discussion interjection! Inject into liveQueue if active, AND record in pendingInterjections so all group tasks drain it (#04, #17)!
      if (this.activeControllers.has(chatId) && chat.type === 'group') {
        const liveQueue = this.activeQueues.get(chatId);
        let dispatchedImmediately = false;
        if (liveQueue && liveQueue.length > 0) {
          const allAgents = this.store.getState().agents;
          const groupMembers = (chat.memberIds || [])
            .map(id => allAgents.find(a => a.id === id))
            .filter(a => a && a.enabled);
          const parsedInterject = parseMentions(trimmed, groupMembers);
          const interjectAll =
            parsedInterject.all || (Array.isArray(targetAgentIds) && targetAgentIds.includes('__all__'));
          const chipTargets = Array.isArray(targetAgentIds)
            ? targetAgentIds.map(id => groupMembers.find(a => a.id === id)).filter(Boolean)
            : [];
          const combinedTargetMap = new Map();
          if (interjectAll) {
            for (const gm of groupMembers) combinedTargetMap.set(gm.id, gm);
          } else {
            for (const ag of [...chipTargets, ...parsedInterject.mentionedAgents]) {
              if (ag && !combinedTargetMap.has(ag.id)) combinedTargetMap.set(ag.id, ag);
            }
          }
          const combinedTargets = Array.from(combinedTargetMap.values());
          const speakMap = this.activeSpeakCounts.get(chatId);
          const maxRounds = Math.max(1, Math.min(4, Number(chat.maxRounds) || 2));

          // #04: When a read-only interjection (/review) merges into an active queue, enforce the stricter read-only constraint across all remaining queued items!
          const effectiveInterjectRo = Boolean(chat.readOnly || forceReadOnlyOnce);
          if (effectiveInterjectRo) {
            for (const qItem of liveQueue) {
              qItem.forceReadOnlyOnce = true;
            }
          }

          let enqueuedExplicit = 0;
          for (const target of combinedTargets) {
            if (effectiveInterjectRo && !supportsEnforcedReadOnly(target.adapter, target)) {
              continue;
            }
            if (speakMap) speakMap.delete(target.id);
            const existingItem = liveQueue.find(q => q.agent.id === target.id);
            if (existingItem) {
              if (forceReadOnlyOnce) existingItem.forceReadOnlyOnce = true;
              if (thinkingEffort && thinkingEffort !== 'auto') existingItem.thinkingEffort = thinkingEffort;
            } else {
              liveQueue.unshift({
                agent: target,
                forceReadOnlyOnce: Boolean(forceReadOnlyOnce),
                thinkingEffort
              });
            }
            enqueuedExplicit += 1;
          }
          const hasRunnableQueuedSpeaker = liveQueue.some(q => {
            if ((chat.readOnly || forceReadOnlyOnce) && !supportsEnforcedReadOnly(q.agent.adapter, q.agent)) return false;
            return ((speakMap && speakMap.get(q.agent.id)) || 0) < maxRounds;
          });
          const hasTurnBudget =
            !Number.isFinite(liveQueue._maxTotalTurns) ||
            (Number(liveQueue._totalTurns) || 0) + 1 < liveQueue._maxTotalTurns;
          dispatchedImmediately = hasTurnBudget && (enqueuedExplicit > 0 || hasRunnableQueuedSpeaker);
        }
        if (!this.pendingInterjections.has(chatId)) {
          this.pendingInterjections.set(chatId, []);
        }
        this.pendingInterjections.get(chatId).push({
          content: trimmed,
          targetAgentIds: Array.isArray(targetAgentIds) ? [...targetAgentIds] : [],
          attachments: userMsg.attachments || [],
          thinkingEffort,
          forceReadOnlyOnce: Boolean(forceReadOnlyOnce),
          dispatched: dispatchedImmediately
        });
        return { interjected: true };
      }
    }

    if (this.activeControllers.has(chatId)) {
      throw new Error('当前会话正在回复中，请稍候或点击「停止」后再操作。');
    }

    const { controller: abortController, token: runToken } = this.acquireChatRun(
      chatId,
      summarizeOnly ? 'summary' : 'discussion'
    );
    if (chat.type === 'group') {
      this.pendingInterjections.set(chatId, []);
    }
    this.emit('chat:status', { chatId, busy: true, activeAgentName: null });

    const runStartedAt = Date.now();
    try {
      if (chat.type === 'dm') {
        const agent = this.store.getAgent(chat.agentId);
        if (!agent) throw new Error('找不到对应的 Agent');
        this.emitPipeline(chatId, {
          active: true,
          modeLabel: '💬 专属私聊直连',
          stages: [
            {
              key: agent.id,
              name: agent.name,
              avatarText: agent.avatarText,
              avatarBg: agent.avatarBg,
              roleLabel: '思考与响应',
              status: 'active'
            }
          ]
        });
        await this.runSingleAgentTurn({
          chat,
          agent,
          groupMembers: [agent],
          abortSignal: abortController.signal,
          explicitlyMentioned: true,
          latestAttachments: userMsg?.attachments || [],
          thinkingEffort,
          forceReadOnlyOnce
        });
      } else if (summarizeOnly) {
        await this.runGroupSummary({
          chat,
          abortSignal: abortController.signal,
          thinkingEffort
        });
        await this.drainPendingInterjections(chat, abortController.signal, thinkingEffort);
      } else {
        await this.runGroupDiscussion({
          chat,
          triggerText: extraRoundOnly
            ? '@所有人 请基于刚才群里的讨论，进一步互相点评、补充细节或达成共识结论。'
            : userMsg.content || (cleanContextRefs.length ? `请阅读并分析引用的工作区文件：${cleanContextRefs.join(', ')}` : ''),
          latestAttachments: userMsg?.attachments || [],
          abortSignal: abortController.signal,
          thinkingEffort,
          targetAgentIds,
          forceReadOnlyOnce
        });

        await this.drainPendingInterjections(chat, abortController.signal, thinkingEffort);
      }
    } finally {
      const wasAborted = abortController.signal.aborted;
      this.releaseChatRun(chatId, runToken, {
        emitIdlePipeline: true,
        wasAborted,
        runStartedAt
      });
      this.store.scheduleSave();
    }

    return { ok: true };
  }

  async enhanceUserPrompt({ chatId, draftText, thinkingEffort = 'minimal', forceReadOnlyOnce = false } = {}) {
    const raw = String(draftText || '').trim();
    if (!raw) throw new Error('请先在输入框输入需要润色的草稿想法');
    const chat = chatId ? this.store.getChat(chatId) : null;
    const allAgents = this.store.getState().agents || [];
    const strictNoWrite = Boolean(chat?.readOnly || forceReadOnlyOnce || hasExplicitNoWriteIntent(raw));

    let candidate = null;
    if (chat) {
      if (chat.type === 'group') {
        const { groupMembers, readyMembers } = this.getGroupMembersAndReady(chat);
        if (readyMembers.length) {
          candidate = this.pickLeadAgent(chat, groupMembers, readyMembers);
        }
      } else {
        const ag = this.store.getAgent(chat.agentId);
        if (ag && isLikelyConfigured(ag, allAgents)) candidate = ag;
      }
    }
    if (!candidate) {
      candidate = allAgents.find(a => a.enabled && isLikelyConfigured(a, allAgents)) || null;
    }

    // Prefer fast API adapters for sub-second enhancement; if none or timeout/error, fall back seamlessly to local structured enhancer!
    if (candidate && (candidate.adapter === 'openai_api' || candidate.adapter === 'gemini_api')) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 14000);
      let out = '';
      try {
        const roGuardLine = strictNoWrite
          ? '\n4. 【最高优先级铁律】当前请求为严格只读/仅检查模式：必须在优化后的提示词中明确强调“仅做只读分析与方案输出，严禁修改任何代码或文件”，绝对不能扩写成“落地修改代码”！'
          : '';
        const enhancePromptText =
          `你是顶级的 AI 协作提示词架构师（Prompt Engineer）。请将下方用户的原始口语草稿优化扩写为一条清晰、高信息密度、可直接发送给多智能体研发/分析团队的结构化指令。\n` +
          `严格遵守以下规则：\n` +
          `1. 必须原样保留草稿中出现的所有 @点名标记（如 @ChatGPT、@所有人）与 #文件引用标记（如 #src/app.js）；\n` +
          `2. 只输出优化后的提示词正文，不要输出任何解释、引号外框或“优化后如下：”等废话；\n` +
          `3. 控制在 120～280 字以内，明确核心目标、关键边界约束与期望输出结构。${roGuardLine}\n\n` +
          `【用户原始草稿】\n${raw}`;
        await invokeAgentAdapter({
          agent: candidate,
          allAgents,
          appRoot: this.appRoot,
          envInfo: this.store.getEnvInfo(),
          prompt: enhancePromptText,
          messages: [{ role: 'user', content: enhancePromptText }],
          systemPrompt: '只输出精炼高质的结构化提示词正文，保留原语言及所有 @ / # 引用标记。',
          workspaceDir: chat?.workspaceDir || this.store.getState().settings.defaultWorkspace,
          sessionId: null,
          thinkingEffort,
          readOnly: true,
          disableTools: true,
          cliTimeoutSec: Number(this.store.getState().settings?.cliTimeoutSec) || 240,
          abortSignal: ctrl.signal,
          callbacks: {
            onDelta: d => {
              out += d;
            }
          }
        });
        const cleaned = out
          .replace(/<think>[\s\S]*?<\/think>\s*/gi, '')
          .replace(/^```(?:markdown|text)?\s*/i, '')
          .replace(/\s*```$/, '')
          .trim();
        if (cleaned && cleaned.length >= 12) {
          return { enhancedText: cleaned, engine: candidate.name };
        }
      } catch (_) {
        // Fall through to deterministic local structured prompt enhancer
      } finally {
        clearTimeout(timer);
      }
    }

    return {
      enhancedText: buildLocalStructuredPrompt(raw, chat, { forceReadOnlyOnce }),
      engine: '本地结构化模板引擎'
    };
  }

  async refreshPinboardByLead({ chatId, thinkingEffort = 'auto' }) {
    const chat = this.store.getChat(chatId);
    if (!chat) throw new Error('会话不存在');
    if (this.activeControllers.has(chatId)) {
      throw new Error('当前会话正在生成中，请稍候再提炼共享黑板。');
    }

    let lead = null;
    if (chat.type === 'group') {
      const { groupMembers, readyMembers } = this.getGroupMembersAndReady(chat);
      const roCapableReady = readyMembers.filter(m => supportsEnforcedReadOnly(m.adapter, m));
      const roCapableAll = groupMembers.filter(m => supportsEnforcedReadOnly(m.adapter, m));
      lead = this.pickLeadAgent(chat, roCapableAll, roCapableReady);
    } else {
      const ag = this.store.getAgent(chat.agentId);
      if (ag && supportsEnforcedReadOnly(ag.adapter, ag)) lead = ag;
    }
    if (!lead) throw new Error('未找到支持强制只读隔离的主持人或 Agent 来提炼共享黑板');

    const recentMessages = (chat.messages || [])
      .filter(m => (m.role === 'user' || m.role === 'assistant') && !m.isError && (m.content || '').trim())
      .slice(-24);
    if (!recentMessages.length && !(chat.pinboard?.content || '').trim()) {
      throw new Error('当前会话暂无可提炼的讨论内容');
    }

    const userName = this.store.getState().userProfile?.name || '用户';
    const transcript = recentMessages
      .map(m => {
        const who = m.role === 'user' ? `${userName} (用户)` : m.senderName || 'Agent';
        return `[${who}]: ${(m.content || '').slice(0, 900)}`;
      })
      .join('\n\n');

    const prevPin = (chat.pinboard?.content || '').trim();
    const synthPrompt =
      `请你作为本会话主持人「${lead.name}」，综合下方的【旧版共享黑板】与【近期关键讨论】，提炼一份最新、精炼、权威的《会话共享契约黑板》。\n` +
      `输出要求：\n` +
      `1. 直接输出黑板正文（不要任何开场白、客套话或代码块外框，总字数控制在 350 字以内）。\n` +
      `2. 使用简洁 Markdown 要点，按 **目标与范围**、**已确认架构/接口契约**、**硬性约束与分工** 三小节组织（无对应内容可合并精简）。\n` +
      `3. 若近期讨论修改了旧规定，以用户最新拍板为准。\n\n` +
      (prevPin ? `【旧版共享黑板 (v${chat.pinboard?.version || 1})】\n${prevPin}\n\n` : '') +
      `【近期关键讨论】\n${transcript}`;

    const { controller: abortController, token: runToken } = this.acquireChatRun(chatId, 'pinboard');
    if (chat.type === 'group') {
      this.pendingInterjections.set(chatId, []);
    }
    this.emit('chat:status', { chatId, busy: true, activeAgentName: `${lead.name} 正在提炼共享黑板...` });

    let drafted = '';
    try {
      const res = await invokeAgentAdapter({
        agent: lead,
        allAgents: this.store.getState().agents,
        appRoot: this.appRoot,
        envInfo: this.store.getEnvInfo(),
        prompt: synthPrompt,
        messages: [{ role: 'user', content: synthPrompt }],
        systemPrompt: '你是严谨的项目技术秘书与主持人，只输出结构化、高密度的权威共识契约正文。',
        workspaceDir: chat.workspaceDir || this.store.getState().settings.defaultWorkspace,
        sessionId: null,
        thinkingEffort,
        readOnly: true,
        disableTools: true,
        cliTimeoutSec: Number(this.store.getState().settings?.cliTimeoutSec) || 240,
        abortSignal: abortController.signal,
        callbacks: {
          onDelta: d => {
            drafted += d;
          }
        }
      });

      if (res?.aborted || abortController.signal.aborted) {
        return chat.pinboard || null;
      }

      const cleaned = drafted
        .replace(/(```[\s\S]*?```|`[^`\r\n]+`)|<think>[\s\S]*?<\/think>\s*/gi, (f, c) => (c ? c : ''))
        .trim();
      if (!cleaned) {
        throw new Error('未能生成有效的黑板摘要内容');
      }

      const nextVer = (Number(chat.pinboard?.version) || 0) + 1;
      chat.pinboard = {
        version: nextVer,
        content: cleaned,
        updatedAt: Date.now(),
        updatedBy: lead.name
      };

      const sysNotice = {
        id: makeId('sys'),
        role: 'system',
        content: `📌 ${lead.name} 已提炼并更新共享黑板至 v${nextVer}`,
        timestamp: Date.now()
      };
      chat.messages.push(sysNotice);
      chat.updatedAt = sysNotice.timestamp;
      this.emit('chat:message-added', { chatId, message: sysNotice });
      this.store.scheduleSave();

      // #17: Drain any group interjections queued while pinboard synthesis held the session!
      await this.drainPendingInterjections(chat, abortController.signal, thinkingEffort);
      return chat.pinboard;
    } finally {
      this.releaseChatRun(chatId, runToken);
    }
  }

  async extractTasksByLead({ chatId, thinkingEffort = 'auto' }) {
    const chat = this.store.getChat(chatId);
    if (!chat) throw new Error('会话不存在');
    if (this.activeControllers.has(chatId)) {
      throw new Error('当前会话正在生成中，请稍候再提取待办。');
    }

    let lead = null;
    let memberPool = [];
    if (chat.type === 'group') {
      const { groupMembers, readyMembers } = this.getGroupMembersAndReady(chat);
      memberPool = groupMembers;
      const roCapableReady = readyMembers.filter(m => supportsEnforcedReadOnly(m.adapter, m));
      const roCapableAll = groupMembers.filter(m => supportsEnforcedReadOnly(m.adapter, m));
      lead = this.pickLeadAgent(chat, roCapableAll, roCapableReady);
    } else {
      const ag = this.store.getAgent(chat.agentId);
      if (ag) {
        memberPool = [ag];
        if (supportsEnforcedReadOnly(ag.adapter, ag)) lead = ag;
      }
    }
    if (!lead) throw new Error('未找到支持强制只读隔离的主持人或 Agent 来提炼待办');

    const recentMessages = (chat.messages || [])
      .filter(m => (m.role === 'user' || m.role === 'assistant') && !m.isError && (m.content || '').trim())
      .slice(-24);
    if (!recentMessages.length && !(chat.pinboard?.content || '').trim()) {
      throw new Error('当前会话暂无可提炼待办的讨论内容');
    }

    const userName = this.store.getState().userProfile?.name || '用户';
    const transcript = recentMessages
      .map(m => {
        const who = m.role === 'user' ? `${userName} (用户)` : m.senderName || 'Agent';
        return `[msgId=${m.id}] [${who}]: ${(m.content || '').slice(0, 700)}`;
      })
      .join('\n\n');

    const existingTitles = (chat.tasks || []).map(t => `- [${t.status}] ${t.title}`).join('\n');
    const memberNames = memberPool.map(m => m.name).join('、') || lead.name;
    const extractPrompt =
      `请你作为本会话主持人「${lead.name}」，从下方近期讨论与共享黑板中提炼尚未完成的具体可执行行动项（Action Items）。\n` +
      `输出要求：\n` +
      `1. 只输出一个合法的 JSON 数组，不要任何解释文字或额外前缀，单次最多提炼 5 条高价值待办。\n` +
      `2. 数组每项格式为：{"title": "简明可执行的动作与验收目标（45字内）", "assignee": "推荐负责成员名称（可选自：${memberNames}，不确定填 空字符串）", "sourceMsgId": "对应来源消息的 msgId（不确定填空字符串）"}\n` +
      `3. 严禁重复提炼下方【已有待办列表】中已经存在的事项；若无新增待办则返回 []。\n\n` +
      (existingTitles ? `【已有待办列表（切勿重复）】\n${existingTitles}\n\n` : '') +
      (chat.pinboard?.content ? `【共享黑板契约】\n${chat.pinboard.content}\n\n` : '') +
      `【近期关键讨论】\n${transcript}`;

    const { controller: abortController, token: runToken } = this.acquireChatRun(chatId, 'tasks');
    if (chat.type === 'group') {
      this.pendingInterjections.set(chatId, []);
    }
    this.emit('chat:status', { chatId, busy: true, activeAgentName: `${lead.name} 正在提炼协同待办...` });

    let rawOut = '';
    try {
      const res = await invokeAgentAdapter({
        agent: lead,
        allAgents: this.store.getState().agents,
        appRoot: this.appRoot,
        envInfo: this.store.getEnvInfo(),
        prompt: extractPrompt,
        messages: [{ role: 'user', content: extractPrompt }],
        systemPrompt: '你是精准的项目管理助手，严格仅输出合法 JSON 数组。',
        workspaceDir: chat.workspaceDir || this.store.getState().settings.defaultWorkspace,
        sessionId: null,
        thinkingEffort,
        readOnly: true,
        disableTools: true,
        cliTimeoutSec: Number(this.store.getState().settings?.cliTimeoutSec) || 240,
        abortSignal: abortController.signal,
        callbacks: {
          onDelta: d => {
            rawOut += d;
          }
        }
      });

      if (res?.aborted || abortController.signal.aborted) {
        return { addedCount: 0, aborted: true, tasks: chat.tasks || [] };
      }

      const parsedItems = parseExtractedTasksJson(rawOut);
      const { addedCount } = this.store.appendExtractedTasksBatch(chatId, parsedItems, memberPool);

      if (addedCount > 0) {
        const sysNotice = {
          id: makeId('sys'),
          role: 'system',
          content: `📋 ${lead.name} 已从讨论中提炼新增 ${addedCount} 项协同待办`,
          timestamp: Date.now()
        };
        chat.messages.push(sysNotice);
        chat.updatedAt = sysNotice.timestamp;
        this.emit('chat:message-added', { chatId, message: sysNotice });
        this.store.scheduleSave();
      }
      // #17: Drain any group interjections queued while task extraction held the session!
      await this.drainPendingInterjections(chat, abortController.signal, thinkingEffort);
      return { addedCount, tasks: chat.tasks };
    } finally {
      this.releaseChatRun(chatId, runToken);
    }
  }

  async regenerateMessage({ chatId, messageId, thinkingEffort = 'auto', forceReadOnlyOnce = false }) {
    const chat = this.store.getChat(chatId);
    if (!chat) throw new Error('会话不存在');
    if (this.activeControllers.has(chatId)) {
      throw new Error('当前会话正在生成中，请先停止后再重答。');
    }

    const effectiveWs = chat.workspaceDir || this.store.getState().settings.defaultWorkspace;
    requireValidWorkspaceDir(effectiveWs);

    const targetIdx = (chat.messages || []).findIndex(m => m.id === messageId && m.role === 'assistant');
    if (targetIdx < 0) throw new Error('找不到要重答的消息');

    const targetMsg = chat.messages[targetIdx];
    const agent = this.store.getAgent(targetMsg.agentId || chat.agentId);
    if (!agent) throw new Error('找不到对应的 Agent');

    // #03: Preserve original turn's read-only constraint (or stricter current constraint)!
    const preservedReadOnly = Boolean(forceReadOnlyOnce || chat.readOnly || targetMsg.readOnlyUsed);

    const historySlice = chat.messages.slice(0, targetIdx);
    const prevUserMsg = [...historySlice].reverse().find(m => m.role === 'user');
    const groupMembers =
      chat.type === 'group' ? this.getGroupMembersAndReady(chat).groupMembers : [agent];

    const { controller: abortController, token: runToken } = this.acquireChatRun(chatId, 'regenerate');
    if (chat.type === 'group') {
      this.pendingInterjections.set(chatId, []);
    }
    this.emit('chat:status', { chatId, busy: true, activeAgentName: agent.name, activeAgentId: agent.id });

    try {
      // #09: Always create a separate execution record on regenerate so previous turn's fileChanges & revert entry stay intact!
      targetMsg.regeneratedAt = Date.now();
      const newReply = await this.runSingleAgentTurn({
        chat,
        agent,
        groupMembers: groupMembers.length ? groupMembers : [agent],
        abortSignal: abortController.signal,
        explicitlyMentioned: true,
        latestAttachments: prevUserMsg?.attachments || [],
        thinkingEffort,
        forceReadOnlyOnce: preservedReadOnly,
        reuseMessage: null,
        regeneratedFromId: targetMsg.id,
        customHistoryMessages: historySlice,
        overrideSessionId: null
      });
      await this.drainPendingInterjections(chat, abortController.signal, thinkingEffort);
      return { ok: true, messageId: newReply?.id || null };
    } finally {
      this.releaseChatRun(chatId, runToken);
      this.store.scheduleSave();
    }
  }

  getGroupMembersAndReady(chat) {
    const allAgents = this.store.getState().agents;
    const groupMembers = (chat.memberIds || [])
      .map(id => allAgents.find(a => a.id === id))
      .filter(a => a && a.enabled);
    const readyMembers = groupMembers.filter(m => isLikelyConfigured(m, allAgents));
    return { allAgents, groupMembers, readyMembers };
  }

  pickLeadAgent(chat, groupMembers, readyMembers) {
    const pool = readyMembers.length > 0 ? readyMembers : groupMembers;
    if (chat.leadAgentId) {
      const explicitLead = pool.find(a => a.id === chat.leadAgentId);
      if (explicitLead) return explicitLead;
    }
    return pool.find(a => a.id === 'antigravity') || pool.find(a => a.id === 'chatgpt') || pool[0] || null;
  }

  pickReviewerAgent(chat, groupMembers, readyMembers, builderId) {
    const pool = readyMembers.length > 0 ? readyMembers : groupMembers;
    const others = pool.filter(a => a.id !== builderId && supportsEnforcedReadOnly(a.adapter, a));
    if (!others.length) return null;
    if (chat.reviewerAgentId) {
      const explicitRev = others.find(a => a.id === chat.reviewerAgentId);
      if (explicitRev) return explicitRev;
    }
    return (
      others.find(a => a.adapter === 'codex_cli') ||
      others.find(a => a.id === 'chatgpt') ||
      others.find(a => /astra|gpt-6/i.test(a.model || '')) ||
      others[0]
    );
  }

  async runGroupSummary({ chat, abortSignal, thinkingEffort = 'auto' }) {
    const { groupMembers, readyMembers } = this.getGroupMembersAndReady(chat);
    const roReady = readyMembers.filter(m => supportsEnforcedReadOnly(m.adapter, m));
    const roAll = groupMembers.filter(m => supportsEnforcedReadOnly(m.adapter, m));
    const lead = this.pickLeadAgent(chat, roAll, roReady);
    if (!lead) return;

    const summaryInstruction =
      `【主持人总结任务】请你作为本群主持人（${lead.name}），综合上面群内所有成员的观点与执行结果，输出一份结构清晰的阶段性纪要：\n` +
      `1. **核心共识与结论**\n2. **关键方案对比 / 潜在风险**\n3. **下一步明确行动项（Action Items）**`;

    await this.runSingleAgentTurn({
      chat,
      agent: lead,
      groupMembers,
      abortSignal,
      explicitlyMentioned: true,
      extraInstruction: summaryInstruction,
      thinkingEffort,
      forceReadOnlyOnce: true
    });
  }

  async runGroupDiscussion({
    chat,
    triggerText,
    latestAttachments = [],
    abortSignal,
    thinkingEffort = 'auto',
    targetAgentIds = [],
    forceReadOnlyOnce = false
  }) {
    const { groupMembers, readyMembers } = this.getGroupMembersAndReady(chat);

    if (!groupMembers.length) {
      const sysMsg = {
        id: makeId('sys'),
        role: 'system',
        content: '当前群聊暂无启用的 Agent 成员，请在右侧群设置中添加或启用成员。',
        timestamp: Date.now()
      };
      chat.messages.push(sysMsg);
      this.emit('chat:message-added', { chatId: chat.id, message: sysMsg });
      return;
    }

    const parsed = parseMentions(triggerText, groupMembers);
    const mentionAll = parsed.all || (Array.isArray(targetAgentIds) && targetAgentIds.includes('__all__'));
    const mergedMap = new Map();
    for (const a of parsed.mentionedAgents) mergedMap.set(a.id, a);
    if (Array.isArray(targetAgentIds)) {
      for (const id of targetAgentIds) {
        const ag = groupMembers.find(m => m.id === id);
        if (ag && !mergedMap.has(ag.id)) mergedMap.set(ag.id, ag);
      }
    }
    const mentionedAgents = Array.from(mergedMap.values());

    const mode = chat.groupMode || 'roundtable';
    const maxRounds = Math.max(1, Math.min(4, Number(chat.maxRounds) || 2));
    const effectivePool = readyMembers.length > 0 ? readyMembers : groupMembers;

    // 0A. DUAL-CORE BUILD + RED-TEAM REVIEW LOOP (🛡️ 双核构建 + 红队审计闭环)
    if (mode === 'dual_core' && (mentionAll || mentionedAgents.length !== 1)) {
      const candidates = mentionedAgents.length >= 2 ? mentionedAgents : effectivePool;
      const builder =
        mentionedAgents.length >= 2
          ? mentionedAgents[0]
          : this.pickLeadAgent(chat, groupMembers, candidates);
      const reviewer =
        mentionedAgents.length >= 2
          ? mentionedAgents[1]
          : this.pickReviewerAgent(chat, groupMembers, candidates, builder?.id);

      const appendSystemNotice = content => {
        const sysMsg = {
          id: makeId('sys'),
          role: 'system',
          content,
          timestamp: Date.now()
        };
        chat.messages.push(sysMsg);
        chat.updatedAt = sysMsg.timestamp;
        this.emit('chat:message-added', { chatId: chat.id, message: sysMsg });
        this.store.scheduleSave();
      };

      const buildRedteamPrompt = (stageTitle, wsDir, snapIds = []) => {
        const gitCtx = collectWorkspaceGitContext(wsDir);
        const snapBlocks = [];
        const validSnapIds = (Array.isArray(snapIds) ? snapIds : [snapIds]).filter(Boolean);
        for (const sid of validSnapIds) {
          const snapDiff = formatSnapshotDiffForPrompt(this.dataDir, sid, {
            expectedChatId: chat.id,
            expectedWorkspaceDir: wsDir
          });
          if (snapDiff) snapBlocks.push(snapDiff);
        }
        const evidenceParts = [];
        if (snapBlocks.length) {
          evidenceParts.push(snapBlocks.join('\n\n'));
        }
        if (gitCtx.hasChanges) {
          evidenceParts.push(gitCtx.summary);
        }
        const diffBlock = evidenceParts.length ? `\n\n${evidenceParts.join('\n\n')}\n` : '';
        return (
          `【双核协同 · ${stageTitle}（${reviewer.name} · 严格只读）】\n` +
          `你是独立于构建方「${builder.name}」的红队首席审查员，必须遵守反拍马屁（Anti-Sycophancy）铁律：\n` +
          `1. 禁止客套赞美或盲目附和；每条批判必须基于代码/事实证据或可证伪反例。\n` +
          `2. 第一行必须严格以独立裁决行输出（且全文只出现一次该字段，只能三选一）：\n` +
          `   \`VERDICT: LGTM\` 或 \`VERDICT: NEEDS_FIX\` 或 \`VERDICT: DEADLOCK\`\n` +
          `3. 随后按固定结构补充：\n` +
          `   - **P0 阻断缺陷**（无则写“无”）\n` +
          `   - **P1 重要风险与边界遗漏**\n` +
          `   - **P2 精简与优化建议**\n` +
          `   - **关键反例 / 替代方案**` +
          diffBlock
        );
      };

      if (builder) {
        const wsDir = chat.workspaceDir || this.store.getState().settings.defaultWorkspace;
        const dcStages = [
          {
            key: 'build-1',
            name: builder.name,
            avatarText: builder.avatarText,
            avatarBg: builder.avatarBg,
            roleLabel: '主构建落地',
            status: 'active'
          }
        ];
        if (reviewer) {
          dcStages.push({
            key: 'review-2',
            name: reviewer.name,
            avatarText: reviewer.avatarText,
            avatarBg: reviewer.avatarBg,
            roleLabel: '🛡️ 红队只读审计',
            status: 'queued'
          });
        }
        const pushDcPipeline = () =>
          this.emitPipeline(chat.id, {
            active: true,
            modeLabel: '🛡️ 双核构建 + 红队闭环',
            stages: dcStages.map(s => ({ ...s }))
          });
        pushDcPipeline();

        const buildPrompt = reviewer
          ? `【双核协同 · 阶段 1 主构建方（${builder.name}）】\n` +
            `你是本次任务的唯一主构建/执行方（写操作由你独占，避免双写冲突）。\n` +
            `请先清晰给出实现方案或直接落地验证；完成后，红队审查员「${reviewer.name}」将在严格只读沙箱中对你的方案与真实代码变更进行严苛审计。`
          : `现在请作为「${builder.name}」回复：`;

        const buildReply = await this.runSingleAgentTurn({
          chat,
          agent: builder,
          groupMembers,
          abortSignal,
          explicitlyMentioned: true,
          extraInstruction: buildPrompt,
          latestAttachments,
          thinkingEffort,
          forceReadOnlyOnce
        });

        dcStages[0].status = buildReply?.isError ? 'error' : 'done';
        dcStages[0].durationMs = buildReply?.durationMs || 0;
        if (abortSignal.aborted || !buildReply || buildReply.isError || !reviewer) return;

        dcStages[1].status = 'active';
        pushDcPipeline();

        // 阶段 2：强制只读红队审计 + 自动注入真实工作区 Git Diff 或无感快照 Snapshot Diff（支持非 Git 工作区！）
        const reviewReply = await this.runSingleAgentTurn({
          chat,
          agent: reviewer,
          groupMembers,
          abortSignal,
          explicitlyMentioned: true,
          extraInstruction: buildRedteamPrompt(
            '阶段 2 红队独立审查',
            wsDir,
            buildReply.fileChanges?.snapshotId || ''
          ),
          thinkingEffort,
          forceReadOnlyOnce: true,
          overrideSessionId: null,
          preserveSessionState: true
        });

        dcStages[1].status = reviewReply?.isError ? 'error' : 'done';
        dcStages[1].durationMs = reviewReply?.durationMs || 0;
        pushDcPipeline();
        if (abortSignal.aborted || !reviewReply || reviewReply.isError) return;

        const firstVerdict = parseRedteamVerdict(reviewReply.content);
        if (firstVerdict.verdict === 'DEADLOCK') {
          appendSystemNotice(
            `⚖️ 红队审查员「${reviewer.name}」给出正式裁决：DEADLOCK（需人工拍板）。已暂停自动改码，请查看上述分歧并给出决策。`
          );
          return;
        }
        if (firstVerdict.verdict === 'INVALID') {
          appendSystemNotice(
            `⚠️ 红队审查结果无效（${firstVerdict.reason}）。为确保安全，已保留原文且不自动启动改码，请人工确认。`
          );
          return;
        }
        if (firstVerdict.verdict !== 'NEEDS_FIX' || maxRounds < 2) {
          return;
        }

        dcStages.push({
          key: 'fix-3',
          name: builder.name,
          avatarText: builder.avatarText,
          avatarBg: builder.avatarBg,
          roleLabel: '🛠️ 核验整改',
          status: 'active'
        });
        if (maxRounds >= 3) {
          dcStages.push({
            key: 'recheck-4',
            name: reviewer.name,
            avatarText: reviewer.avatarText,
            avatarBg: reviewer.avatarBg,
            roleLabel: '🔍 最终复审',
            status: 'queued'
          });
        }
        pushDcPipeline();

        // 阶段 3：仅当唯一正式裁决为 NEEDS_FIX 且 maxRounds >= 2 时，交回主构建方核验整改
        const fixPrompt =
          `【双核协同 · 阶段 3 核验与定点整改（${builder.name}）】\n` +
          `红队审查员「${reviewer.name}」给出了正式裁决 NEEDS_FIX。请你逐条对照真实代码核验：\n` +
          `- 经核实成立的 P0/P1 问题：立即按最小侵入原则完成修复（若当前处于只读锁则输出精确修复补丁与方案）；\n` +
          `- 若认为某条审查意见存在误判或属于取舍权衡：请给出代码证据并明确标注「需用户拍板」，不要盲从。`;
        const fixReply = await this.runSingleAgentTurn({
          chat,
          agent: builder,
          groupMembers,
          abortSignal,
          explicitlyMentioned: true,
          extraInstruction: fixPrompt,
          thinkingEffort,
          forceReadOnlyOnce
        });

        dcStages[2].status = fixReply?.isError ? 'error' : 'done';
        dcStages[2].durationMs = fixReply?.durationMs || 0;
        if (abortSignal.aborted || !fixReply || fixReply.isError) return;

        // 阶段 4（硬上限 1 次复审）：当 maxRounds >= 3 时，绑定整改后的最新变更做一次最终复审
        if (maxRounds >= 3) {
          dcStages[3].status = 'active';
          pushDcPipeline();
          const recheckReply = await this.runSingleAgentTurn({
            chat,
            agent: reviewer,
            groupMembers,
            abortSignal,
            explicitlyMentioned: true,
            extraInstruction: buildRedteamPrompt(
              '阶段 4 整改后最终复审（硬上限 1 次）',
              wsDir,
              [buildReply.fileChanges?.snapshotId, fixReply.fileChanges?.snapshotId]
            ),
            thinkingEffort,
            forceReadOnlyOnce: true,
            overrideSessionId: null,
            preserveSessionState: true
          });
          if (abortSignal.aborted || !recheckReply || recheckReply.isError) return;
          const finalVerdict = parseRedteamVerdict(recheckReply.content);
          if (finalVerdict.verdict === 'NEEDS_FIX') {
            appendSystemNotice(
              `🛑 整改复审仍为 NEEDS_FIX：已触达自动整改硬上限（1 次），已停止自动改码，请用户审查剩余问题后决定下一步。`
            );
          } else if (finalVerdict.verdict === 'DEADLOCK') {
            appendSystemNotice(`⚖️ 整改复审裁决为 DEADLOCK：请用户裁决未决分歧。`);
          } else if (finalVerdict.verdict === 'INVALID') {
            appendSystemNotice(`⚠️ 整改复审输出格式无效（${finalVerdict.reason}），请人工查看最终复审原文。`);
          }
        }
        return;
      }
    }

    // 0B. BLIND ANTI-SYCOPHANCY DEBATE MODE (🥊 盲审防拍马屁辩论)
    if (mode === 'blind_debate' && (mentionAll || mentionedAgents.length !== 1)) {
      const rawTargets = mentionedAgents.length >= 2 ? mentionedAgents : effectivePool;
      const targets = rawTargets.filter(a => supportsEnforcedReadOnly(a.adapter, a));
      if (targets.length >= 2) {
        // 阶段 1：严格盲评并发（全员共享同一历史快照，互不可见首轮回答，不污染正常会话游标/SID）
        const preBlindSnapshot = [...chat.messages];
        this.emit('chat:status', {
          chatId: chat.id,
          busy: true,
          activeAgentName: `盲审首轮：${targets.length} 位专家独立作答中`
        });

        const blindInstruction =
          '【防拍马屁盲评 · 第 1 轮独立作答（严格只读）】\n' +
          '当前处于双盲评估阶段：你看不到其他专家的观点。请完全独立地给出你的真实判断、最优方案、关键假设与潜在风险，不要迎合猜测他人立场。';

        const round1Results = await Promise.allSettled(
          targets.map(agent =>
            this.runSingleAgentTurn({
              chat,
              agent,
              groupMembers,
              abortSignal,
              explicitlyMentioned: true,
              extraInstruction: blindInstruction,
              latestAttachments,
              thinkingEffort,
              forceReadOnlyOnce: true,
              customHistoryMessages: preBlindSnapshot,
              overrideSessionId: null,
              preserveSessionState: true
            })
          )
        );

        if (abortSignal.aborted) return;

        // 按固定成员顺序冻结第 1 轮答卷集（彻底消除完成顺序差异和只读丢 SID 导致的上下文丢失）
        const buildFrozenRoundPacket = (roundLabel, settledList) => {
          const sections = targets.map((agent, idx) => {
            const r = settledList[idx];
            if (!r || r.status !== 'fulfilled' || !r.value) {
              return `### [${agent.name}]（缺席/执行异常）\n（未返回内容）`;
            }
            const msg = r.value;
            if (msg.isError) {
              return `### [${agent.name}]（执行失败）\n${msg.content || '（错误无详情）'}`;
            }
            return `### [${agent.name}]（正常提交）\n${(msg.content || '').trim() || '（空回复）'}`;
          });
          return `【冻结的${roundLabel}答卷集（按固定成员顺序，与完成先后无关）】\n\n${sections.join('\n\n---\n\n')}`;
        };

        const frozenRound1Packet = buildFrozenRoundPacket('第 1 轮独立盲评', round1Results);
        let frozenRound2Packet = '';

        // 阶段 2：基于冻结第 1 轮答卷集做对称交叉质证（全员看到完全相同的首轮答卷，且互不偷看对方第 2 轮质证）
        if (maxRounds >= 2) {
          this.emit('chat:status', {
            chatId: chat.id,
            busy: true,
            activeAgentName: `盲审次轮：${targets.length} 位专家交叉质证中`
          });

          const round2Results = await Promise.allSettled(
            targets.map(agent => {
              const crossInstruction =
                `【防拍马屁盲评 · 第 2 轮交叉质证（${agent.name} · 严格只读）】\n` +
                `以下是所有参与专家在第 1 轮互不可见条件下提交的完整答卷（冻结快照，不含任何第 2 轮发言）：\n\n` +
                `${frozenRound1Packet}\n\n` +
                `---\n请遵守反从众铁律展开质证：\n` +
                `1. 禁止客套附和或无原则妥协；直指其他专家方案中被忽略的漏洞、反例或更劣取舍，并用事实/代码证据支撑；\n` +
                `2. 如果他人确实指出了你的盲区，坦诚承认并修正；\n` +
                `3. 若分歧源于产品/架构取舍而无法仅凭客观证据分出胜负，请显式标注 \`DEADLOCK（需用户拍板）\`。`;

              return this.runSingleAgentTurn({
                chat,
                agent,
                groupMembers,
                abortSignal,
                explicitlyMentioned: true,
                extraInstruction: crossInstruction,
                thinkingEffort,
                forceReadOnlyOnce: true,
                customHistoryMessages: preBlindSnapshot,
                overrideSessionId: null,
                preserveSessionState: true
              });
            })
          );

          if (abortSignal.aborted) return;
          frozenRound2Packet = buildFrozenRoundPacket('第 2 轮交叉质证', round2Results);
        }

        // 阶段 3：群主只读收敛总结（显式接收完整冻结的第 1 轮 + 第 2 轮答卷，确保无任何上下文丢失）
        const lead = this.pickLeadAgent(chat, groupMembers, targets);
        if (lead && !abortSignal.aborted) {
          const synthContext = [frozenRound1Packet, frozenRound2Packet].filter(Boolean).join('\n\n====================\n\n');
          await this.runSingleAgentTurn({
            chat,
            agent: lead,
            groupMembers,
            abortSignal,
            explicitlyMentioned: true,
            extraInstruction:
              `【盲审辩论收敛纪要（${lead.name} · 严格只读）】\n` +
              `以下是本场双盲评估全部冻结答卷：\n\n${synthContext}\n\n` +
              `---\n请综合上述全部证据与交锋，清晰输出：\n` +
              `1. **经实证达成的共识**\n` +
              `2. **未决分歧与 DEADLOCK 选项对比**（如有，供用户直接拍板）\n` +
              `3. **推荐的下一步明确落地动作**`,
            thinkingEffort,
            forceReadOnlyOnce: true,
            customHistoryMessages: preBlindSnapshot,
            overrideSessionId: null,
            preserveSessionState: true
          });
        }

        // #19: Blind debate runs strictly inside isolated temporary sessions (overrideSessionId: null, preserveSessionState: true).
        // NEVER advance lastSeenIndex on persisted stateful CLI sessions that did NOT consume these blind-debate messages,
        // so when the original CLI session resumes later, it receives the full blind-debate discussion & synthesis!
        this.store.scheduleSave();
        return;
      }
    }

    // 1. PARALLEL ARENA MODE (并发竞速齐答)
    if (mode === 'parallel' && (mentionAll || mentionedAgents.length !== 1)) {
      const targets = mentionedAgents.length > 1 ? mentionedAgents : effectivePool;
      const parStages = targets.map(ag => ({
        key: ag.id,
        name: ag.name,
        avatarText: ag.avatarText,
        avatarBg: ag.avatarBg,
        roleLabel: '⚡ 并发竞速',
        status: 'active'
      }));
      const pushParPipeline = () =>
        this.emitPipeline(chat.id, {
          active: true,
          modeLabel: `⚡ 并发竞速齐答 (${targets.length} 路并行)`,
          stages: parStages.map(s => ({ ...s }))
        });
      pushParPipeline();
      this.emit('chat:status', {
        chatId: chat.id,
        busy: true,
        activeAgentName: `${targets.length} 位 Agent 并发思考中`
      });
      const safetyNote =
        '【并发竞速模式说明】当前群内多位 Agent 正在同时并行回复用户，请独立给出你最专业、深入的解答或分析；若涉及写文件，请避免覆盖他人正在修改的同名文件。';
      await Promise.allSettled(
        targets.map((agent, idx) =>
          this.runSingleAgentTurn({
            chat,
            agent,
            groupMembers,
            abortSignal,
            explicitlyMentioned: mentionedAgents.some(m => m.id === agent.id) || mentionAll,
            extraInstruction: `${safetyNote}\n现在请以「${agent.name}」身份直接回复：`,
            latestAttachments,
            thinkingEffort,
            forceReadOnlyOnce
          }).then(msg => {
            if (abortSignal.aborted) return msg;
            parStages[idx].status = msg?.isError ? 'error' : 'done';
            parStages[idx].durationMs = msg?.durationMs || 0;
            pushParPipeline();
            return msg;
          })
        )
      );
      return;
    }

    // 2. MODERATOR / LEAD-AGENT DISPATCH & SYNTHESIS MODE (群主智能拆解 + 汇总)
    if (mode === 'moderator' && mentionedAgents.length === 0 && !mentionAll) {
      const lead = this.pickLeadAgent(chat, groupMembers, readyMembers);
      if (lead) {
        const otherSpecialists = effectivePool.filter(a => a.id !== lead.id);
        const specialistDesc = otherSpecialists.map(a => `@${a.name}（${a.role || a.adapter}）`).join('、');

        const dispatchPrompt = otherSpecialists.length
          ? `【群主智能调度职责】你是本群群主/主持人「${lead.name}」。群内可调度的专家同事有：${specialistDesc}。\n` +
            `- 如果用户的消息只是日常寒暄（如“你好/在吗”）或非常简单明确的单点小问题，请直接简洁作答，**不要** @任何同事，避免浪费大家时间。\n` +
            `- 如果用户的任务适合多视角分析、方案评审或分工协作，请先给出你的总体拆解思路，并在回复中明确用 \`@同事名字\` 点名 1～${otherSpecialists.length} 位最合适的专家分配具体子问题（例如：@DeepSeek Harness 请分析…）。被你 @ 的专家将在你发言后自动接力执行，最后你还会负责汇总。`
          : `现在请作为群主「${lead.name}」直接回复：`;

        const leadReply = await this.runSingleAgentTurn({
          chat,
          agent: lead,
          groupMembers,
          abortSignal,
          explicitlyMentioned: true,
          extraInstruction: dispatchPrompt,
          latestAttachments,
          thinkingEffort,
          forceReadOnlyOnce
        });

        if (abortSignal.aborted || !leadReply || leadReply.isError) return;

        const dispatched = parseMentions(leadReply.content, otherSpecialists, lead.id);
        const specialistsToRun = dispatched.all ? otherSpecialists : dispatched.mentionedAgents;

        if (specialistsToRun.length > 0) {
          const queue = specialistsToRun.map(spec => ({
            agent: spec,
            forceReadOnlyOnce: Boolean(forceReadOnlyOnce),
            thinkingEffort
          }));
          this.activeQueues.set(chat.id, queue);
          let ranCount = 0;
          let latchedForceRo = Boolean(forceReadOnlyOnce);
          try {
            while (queue.length > 0 && !abortSignal.aborted) {
              const qItem = queue.shift();
              const spec = qItem.agent || qItem;
              const itemRo = Boolean(latchedForceRo || qItem.forceReadOnlyOnce);
              if (itemRo) latchedForceRo = true;
              await this.runSingleAgentTurn({
                chat,
                agent: spec,
                groupMembers,
                abortSignal,
                explicitlyMentioned: true,
                latestAttachments,
                thinkingEffort: qItem.thinkingEffort || thinkingEffort,
                forceReadOnlyOnce: itemRo
              });
              ranCount += 1;
            }
          } finally {
            this.activeQueues.delete(chat.id);
          }

          // Final synthesis by Lead Agent if at least 1 specialist contributed (and maxRounds >= 2)
          if (!abortSignal.aborted && ranCount >= 1 && maxRounds >= 2) {
            const pendList = this.pendingInterjections.get(chat.id);
            if (Array.isArray(pendList)) {
              const undispatched = pendList.filter(it => !it.dispatched);
              // Tighten synthesis read-only whenever any undispatched interjection demands read-only isolation
              if (undispatched.some(it => Boolean(it.forceReadOnlyOnce))) {
                latchedForceRo = true;
              }
              for (const item of undispatched) {
                const hasExplicitTargets = Array.isArray(item.targetAgentIds) && item.targetAgentIds.length > 0;
                const parsedIt = parseMentions(item.content || '', groupMembers);
                const hasMentionTargets = parsedIt.all || parsedIt.mentionedAgents.length > 0;
                const requiresReadOnlySwitch = Boolean(item.forceReadOnlyOnce) && !Boolean(forceReadOnlyOnce) && !chat.readOnly;
                // Only absorb plain non-targeted, non-mode-switching interjections into synthesis;
                // targeted or read-only-isolated interjections stay undispatched for drainPendingInterjections().
                if (!hasExplicitTargets && !hasMentionTargets && !requiresReadOnlySwitch) {
                  item.dispatched = true;
                }
              }
            }
            await this.runSingleAgentTurn({
              chat,
              agent: lead,
              groupMembers,
              abortSignal,
              explicitlyMentioned: true,
              extraInstruction:
                `【群主收尾汇总】各位专家已发言完毕。请你作为群主「${lead.name}」综合以上专家的产出，向用户给出简明扼要的最终结论、整合方案或执行结果确认（不要再 @ 其他专家以免循环）。`,
              thinkingEffort,
              forceReadOnlyOnce: latchedForceRo
            });
          }
        }
        return;
      }
    }

    // 3. MENTION-ONLY / ROUNDTABLE / SEQUENTIAL BROADCAST
    let rawAgentsQueue = [];
    let isExplicitTarget = false;

    if (mentionedAgents.length > 0 && !mentionAll) {
      rawAgentsQueue = [...mentionedAgents];
      isExplicitTarget = true;
    } else if (mentionAll) {
      rawAgentsQueue = [...effectivePool];
      isExplicitTarget = true;
    } else {
      if (mode === 'mention_only') {
        const hintMsg = {
          id: makeId('sys'),
          role: 'system',
          content:
            '当前群为「仅 @ 点名回复」模式。可点击输入框上方成员胶囊点名、输入 @ 选择发言人，或切换顶部模式为「✦ 群主智能拆解+汇总 / ⟳ 圆桌接力」。',
          timestamp: Date.now()
        };
        chat.messages.push(hintMsg);
        this.emit('chat:message-added', { chatId: chat.id, message: hintMsg });
        return;
      }
      rawAgentsQueue = [...effectivePool];
    }

    if ((chat.readOnly || forceReadOnlyOnce) && !isExplicitTarget) {
      const roCapable = rawAgentsQueue.filter(a => supportsEnforcedReadOnly(a.adapter, a));
      if (roCapable.length > 0) rawAgentsQueue = roCapable;
    }

    const queue = rawAgentsQueue.map(ag => ({
      agent: ag,
      forceReadOnlyOnce: Boolean(forceReadOnlyOnce),
      thinkingEffort
    }));
    const maxTotalTurns = Math.max(queue.length, groupMembers.length * maxRounds + 4);
    queue._maxTotalTurns = maxTotalTurns;
    queue._totalTurns = 0;
    this.activeQueues.set(chat.id, queue);
    const speakCounts = new Map();
    this.activeSpeakCounts.set(chat.id, speakCounts);
    let totalTurns = 0;
    let latchedReadOnly = Boolean(forceReadOnlyOnce);
    const rtCompletedStages = [];

    const pushRtPipeline = currentAgent => {
      const upcoming = queue.slice(0, 5).map((qItem, qi) => {
        const q = qItem.agent || qItem;
        return {
          key: `q-${q.id}-${qi}`,
          name: q.name,
          avatarText: q.avatarText,
          avatarBg: q.avatarBg,
          roleLabel: '待接力',
          status: 'queued'
        };
      });
      const curNode = currentAgent
        ? [
            {
              key: `active-${currentAgent.id}-${totalTurns}`,
              name: currentAgent.name,
              avatarText: currentAgent.avatarText,
              avatarBg: currentAgent.avatarBg,
              roleLabel: '正在发言',
              status: 'active'
            }
          ]
        : [];
      this.emitPipeline(chat.id, {
        active: true,
        modeLabel: isExplicitTarget ? '🎯 定向点名响应' : '⟳ 圆桌接力讨论',
        stages: [...rtCompletedStages.slice(-4), ...curNode, ...upcoming]
      });
    };

    try {
      while (queue.length > 0 && totalTurns < maxTotalTurns) {
        if (abortSignal.aborted) break;
        const qItem = queue.shift();
        const agent = qItem.agent || qItem;
        const itemForceRo = Boolean(latchedReadOnly || qItem.forceReadOnlyOnce);
        if (itemForceRo) latchedReadOnly = true;

        const spokenSoFar = speakCounts.get(agent.id) || 0;
        if (spokenSoFar >= maxRounds) continue;

        pushRtPipeline(agent);

        const replyMsg = await this.runSingleAgentTurn({
          chat,
          agent,
          groupMembers,
          abortSignal,
          explicitlyMentioned: isExplicitTarget && totalTurns < (mentionedAgents.length || groupMembers.length),
          latestAttachments: totalTurns === 0 ? latestAttachments : [],
          thinkingEffort: qItem.thinkingEffort || thinkingEffort,
          forceReadOnlyOnce: itemForceRo
        });

        rtCompletedStages.push({
          key: `done-${agent.id}-${totalTurns}`,
          name: agent.name,
          avatarText: agent.avatarText,
          avatarBg: agent.avatarBg,
          roleLabel: `第 ${spokenSoFar + 1} 轮`,
          status: replyMsg?.isError ? 'error' : 'done',
          durationMs: replyMsg?.durationMs || 0
        });
        totalTurns += 1;
        queue._totalTurns = totalTurns;
        speakCounts.set(agent.id, spokenSoFar + 1);

        if (abortSignal.aborted) break;

        if (mode === 'roundtable' && maxRounds > 1 && replyMsg && replyMsg.content && !replyMsg.isError) {
          const followUp = parseMentions(replyMsg.content, groupMembers, agent.id);
          for (const target of followUp.mentionedAgents) {
            if ((chat.readOnly || latchedReadOnly) && !supportsEnforcedReadOnly(target.adapter, target)) {
              continue;
            }
            const targetSpoken = speakCounts.get(target.id) || 0;
            const alreadyQueued = queue.some(q => (q.agent || q).id === target.id);
            if (targetSpoken < maxRounds && !alreadyQueued) {
              queue.push({
                agent: target,
                forceReadOnlyOnce: latchedReadOnly,
                thinkingEffort
              });
            }
          }
        }
      }
    } finally {
      this.activeQueues.delete(chat.id);
      this.activeSpeakCounts.delete(chat.id);
    }
  }

  async runSingleAgentTurn({
    chat,
    agent,
    groupMembers,
    abortSignal,
    explicitlyMentioned,
    extraInstruction = '',
    latestAttachments = [],
    thinkingEffort = 'auto',
    forceReadOnlyOnce = false,
    useNativeDiffReview = false,
    reuseMessage = null,
    regeneratedFromId = null,
    customHistoryMessages = null,
    overrideSessionId = undefined,
    preserveSessionState = false
  }) {
    const userName = this.store.getState().userProfile?.name || '我';
    if (!chat.agentSessions) chat.agentSessions = {};
    if (!chat.lastSeenIndex) chat.lastSeenIndex = {};

    const globalDefaultEffort = this.store.getState().settings?.thinkingEffort || 'auto';
    const resolvedEffort =
      thinkingEffort && thinkingEffort !== 'auto'
        ? thinkingEffort
        : globalDefaultEffort !== 'auto'
        ? globalDefaultEffort
        : agent.thinkingEffort || 'auto';
    const effectiveReadOnly = Boolean(chat.readOnly || forceReadOnlyOnce);
    if (effectiveReadOnly && !supportsEnforcedReadOnly(agent.adapter, agent)) {
      const errContent = `⚠️ 安全策略拦截：当前处于只读隔离模式，但「${agent.name}」(${agent.adapter}) 不支持强制只读隔离，已在启动前拒绝执行。`;
      const blockedMsg = {
        id: makeId('msg'),
        _runId: makeId('run'),
        role: 'assistant',
        agentId: agent.id,
        senderName: agent.name,
        avatarText: agent.avatarText,
        avatarBg: agent.avatarBg,
        adapter: agent.adapter,
        content: errContent,
        thought: '',
        tools: [],
        streaming: false,
        isError: true,
        effortUsed: resolvedEffort,
        readOnlyUsed: true,
        durationMs: 0,
        timestamp: Date.now()
      };
      chat.messages.push(blockedMsg);
      chat.updatedAt = blockedMsg.timestamp;
      this.store.scheduleSave();
      this.emit('chat:message-added', { chatId: chat.id, message: blockedMsg });
      return blockedMsg;
    }
    const allowSaveSession = !(effectiveReadOnly && agent.adapter === 'codex_cli');
    const startedAt = Date.now();

    // #18: Whenever effectiveReadOnly is true (persistent OR ephemeral), Codex CLI starts a fresh read-only sandbox session,
    // so orchestrator MUST agree existingSessionId === null and assemble full context & pinboard!
    const existingSessionId =
      overrideSessionId !== undefined
        ? overrideSessionId
        : effectiveReadOnly && agent.adapter === 'codex_cli'
        ? null
        : chat.agentSessions[agent.id] || null;

    // Snapshot messages BEFORE pushing placeholder so parallel turns don't see empty placeholders
    const historySnapshotMessages = Array.isArray(customHistoryMessages)
      ? [...customHistoryMessages]
      : [...chat.messages];

    const rawEffectiveWsDir = chat.workspaceDir || this.store.getState().settings.defaultWorkspace;
    const effectiveWsDir = requireValidWorkspaceDir(rawEffectiveWsDir);

    const turnRunId = makeId('run');
    let assistantMsg;
    let msgId;

    if (reuseMessage) {
      assistantMsg = reuseMessage;
      msgId = reuseMessage.id;
      assistantMsg._runId = turnRunId;
      assistantMsg.content = '';
      assistantMsg.thought = '';
      assistantMsg.tools = [];
      assistantMsg.streaming = true;
      assistantMsg.isError = false;
      assistantMsg.interrupted = false;
      assistantMsg.effortUsed = resolvedEffort;
      assistantMsg.readOnlyUsed = effectiveReadOnly;
      assistantMsg.durationMs = 0;
      assistantMsg.timestamp = Date.now();
      chat.updatedAt = assistantMsg.timestamp;
      this.emit('chat:status', { chatId: chat.id, busy: true, activeAgentName: agent.name, activeAgentId: agent.id });
      this.emit('chat:message-updated', {
        chatId: chat.id,
        messageId: msgId,
        patch: {
          content: '',
          thought: '',
          tools: [],
          streaming: true,
          isError: false,
          interrupted: false,
          effortUsed: resolvedEffort,
          readOnlyUsed: effectiveReadOnly,
          durationMs: 0
        }
      });
    } else {
      msgId = makeId('msg');
      assistantMsg = {
        id: msgId,
        _runId: turnRunId,
        role: 'assistant',
        agentId: agent.id,
        senderName: agent.name,
        avatarText: agent.avatarText,
        avatarBg: agent.avatarBg,
        adapter: agent.adapter,
        content: '',
        thought: '',
        tools: [],
        streaming: true,
        isError: false,
        effortUsed: resolvedEffort,
        readOnlyUsed: effectiveReadOnly,
        ...(regeneratedFromId ? { regeneratedFromId } : {}),
        durationMs: 0,
        timestamp: Date.now()
      };
      chat.messages.push(assistantMsg);
      chat.updatedAt = assistantMsg.timestamp;
      // #37: Persist background unread count on authoritative store state so settings sync or restart never loses it!
      if (!this.isChatActivelyViewed(chat.id)) {
        chat.unread = (Number(chat.unread) || 0) + 1;
      }
      this.store.scheduleSave();
      this.emit('chat:status', { chatId: chat.id, busy: true, activeAgentName: agent.name, activeAgentId: agent.id });
      this.emit('chat:message-added', { chatId: chat.id, message: assistantMsg, unread: chat.unread || 0 });
    }

    const historyViewChat = {
      ...chat,
      lastSeenIndex: overrideSessionId === null || !existingSessionId ? {} : chat.lastSeenIndex,
      messages: historySnapshotMessages
    };

    const latestUserWithRefs = [...historySnapshotMessages].reverse().find(m => m.role === 'user');
    const turnRefFiles = Array.isArray(latestUserWithRefs?.contextRefs) ? latestUserWithRefs.contextRefs : [];
    const pinnedFilesList = Array.isArray(chat.pinnedFiles) ? chat.pinnedFiles : [];
    // #33: Prioritize current turn's explicit #file references FIRST, then pinned files, and report any omitted items!
    const combinedContextFiles = Array.from(new Set([...turnRefFiles, ...pinnedFilesList]));
    const wsFilesContextBlock = combinedContextFiles.length
      ? formatWorkspaceContextFilesBlock(
          effectiveWsDir,
          combinedContextFiles,
          pinnedFilesList.length && turnRefFiles.length
            ? '本轮 #引用与常驻必读文件上下文'
            : pinnedFilesList.length
            ? '会话常驻必读工作区文件'
            : '本轮用户 #引用工作区文件',
          { maxFiles: 10, maxTotalChars: 26000 }
        )
      : '';

    const stateful = isStatefulCliAdapter(agent.adapter);
    const basePrompt = stateful
      ? buildStatefulPrompt(
          historyViewChat,
          agent,
          groupMembers,
          userName,
          Boolean(existingSessionId),
          extraInstruction,
          existingSessionId || ''
        )
      : '';
    const prompt = stateful && wsFilesContextBlock ? `${wsFilesContextBlock}\n\n${basePrompt}` : basePrompt;
    const statelessMsgs = !stateful ? buildStatelessMessages(historyViewChat, agent, userName) : [];
    if (!stateful && extraInstruction && statelessMsgs.length > 0) {
      statelessMsgs[statelessMsgs.length - 1].content += `\n\n${extraInstruction}`;
    }

    const memberNames = groupMembers.map(a => `${a.name} (${a.role || ''})`).join('、');
    const pinboardSysBlock = formatPinboardBlock(chat);
    const baseSysPrompt =
      chat.type === 'group'
        ? `${agent.systemPrompt || ''}\n\n【群聊协作规则】你正在多 Agent 协作群「${chat.name}」中。群成员包括用户（${userName}）与 AI 同事：${memberNames}。你的名字是「${agent.name}」。请只代表「${agent.name}」本人直接回复，不要在开头加 "[${agent.name}]:" 标签，也不要伪造其他成员的发言。请先阅读上文其他人的观点，给出有价值的补充、改进或执行结果；如需点名队友继续回应，可在文中使用 @队友名字。`
        : agent.systemPrompt || '';
    const groupSysPrompt = [pinboardSysBlock, !stateful ? wsFilesContextBlock : '', baseSysPrompt]
      .filter(Boolean)
      .join('\n\n');

    // #06: Register active writable run per workspace to attribute concurrent changes accurately!
    const normWsKey =
      process.platform === 'win32' ? path.resolve(effectiveWsDir).toLowerCase() : path.resolve(effectiveWsDir);
    let wsWriteRecord = null;
    if (!effectiveReadOnly) {
      let wsSet = this.activeWorkspaceWriteRuns.get(normWsKey);
      if (!wsSet) {
        wsSet = new Set();
        this.activeWorkspaceWriteRuns.set(normWsKey, wsSet);
      }
      wsWriteRecord = {
        runId: turnRunId,
        agentId: agent.id,
        stateful,
        claimedPaths: new Set(),
        peerClaimedPaths: new Set(),
        hadConcurrentPeers: wsSet.size > 0
      };
      for (const peer of wsSet) {
        peer.hadConcurrentPeers = true;
        for (const p of peer.claimedPaths) {
          wsWriteRecord.peerClaimedPaths.add(p);
        }
      }
      wsSet.add(wsWriteRecord);
    }

    const preTurnBaseline = !effectiveReadOnly ? scanWorkspaceState(effectiveWsDir, this.snapshotScanOptions) : null;
    const apiWrittenPaths = !stateful ? new Set() : null;

    let snapshotSettled = false;
    const settleTurnSnapshotOnce = () => {
      if (snapshotSettled || !preTurnBaseline) return;
      snapshotSettled = true;
      try {
        const snapSummary = finalizeTurnSnapshot({
          workspaceDir: effectiveWsDir,
          dataDir: this.dataDir,
          baseline: preTurnBaseline,
          allowedRelPaths: apiWrittenPaths,
          claimedRelPaths: wsWriteRecord ? wsWriteRecord.claimedPaths : null,
          excludedRelPaths: wsWriteRecord ? wsWriteRecord.peerClaimedPaths : null,
          concurrentSharedWs: Boolean(stateful && wsWriteRecord?.hadConcurrentPeers),
          scanOptions: this.snapshotScanOptions,
          chatId: chat.id,
          messageId: msgId,
          agentName: agent.name
        });
        if (snapSummary) {
          assistantMsg.fileChanges = snapSummary;
          // Broadcast attributed files to any still-running concurrent peers on the same workspace!
          const wsSet = this.activeWorkspaceWriteRuns.get(normWsKey);
          if (wsSet && wsWriteRecord) {
            for (const f of snapSummary.files || []) {
              if (f.reversible && f.relPath) {
                for (const peer of wsSet) {
                  if (peer !== wsWriteRecord) peer.peerClaimedPaths.add(f.relPath);
                }
              }
            }
          }
        }
      } catch (snapErr) {
        console.warn('Snapshot diff skipped:', snapErr.message);
      }
    };

    let lastEmitAt = 0;
    const isCurrentRun = () =>
      assistantMsg._runId === turnRunId && Array.isArray(chat.messages) && chat.messages.some(m => m.id === msgId);
    const flushUpdate = (force = false) => {
      if (!isCurrentRun()) return;
      const now = Date.now();
      if (force || now - lastEmitAt >= 100) {
        lastEmitAt = now;
        this.emit('chat:message-updated', {
          chatId: chat.id,
          messageId: msgId,
          patch: {
            content: assistantMsg.content,
            thought: assistantMsg.thought,
            tools: assistantMsg.tools,
            streaming: assistantMsg.streaming,
            isError: assistantMsg.isError,
            effortUsed: assistantMsg.effortUsed,
            readOnlyUsed: assistantMsg.readOnlyUsed,
            durationMs: assistantMsg.durationMs,
            fileChanges: assistantMsg.fileChanges || null
          }
        });
      }
    };

    try {
      const res = await invokeAgentAdapter({
        agent,
        allAgents: this.store.getState().agents,
        appRoot: this.appRoot,
        envInfo: this.store.getEnvInfo(),
        prompt,
        attachments: latestAttachments,
        messages: statelessMsgs,
        systemPrompt: groupSysPrompt,
        workspaceDir: effectiveWsDir,
        sessionId: existingSessionId,
        thinkingEffort: resolvedEffort,
        readOnly: effectiveReadOnly,
        useNativeDiffReview: Boolean(useNativeDiffReview),
        cliTimeoutSec: Number(this.store.getState().settings?.cliTimeoutSec) || 240,
        abortSignal,
        callbacks: {
          onSession: sid => {
            if (isCurrentRun() && sid && !preserveSessionState && allowSaveSession) {
              chat.agentSessions[agent.id] = sid;
            }
          },
          onDelta: delta => {
            if (!isCurrentRun()) return;
            assistantMsg.content += delta;
            // Case-insensitive strip of completed <think>...</think> blocks outside fenced and inline code
            if (/<\/think>/i.test(assistantMsg.content)) {
              assistantMsg.content = assistantMsg.content.replace(
                /(```[\s\S]*?```|`[^`\r\n]+`)|<think>([\s\S]*?)<\/think>\s*/gi,
                (full, codeSpan, innerThought) => {
                  if (codeSpan) return codeSpan;
                  if (innerThought && innerThought.trim()) {
                    assistantMsg.thought += (assistantMsg.thought ? '\n' : '') + innerThought.trim() + '\n';
                  }
                  return '';
                }
              );
            }
            flushUpdate(false);
          },
          onThought: delta => {
            if (!isCurrentRun()) return;
            assistantMsg.thought += delta;
            flushUpdate(false);
          },
          onDemoteToThought: () => {
            if (!isCurrentRun()) return;
            if (assistantMsg.content.trim()) {
              assistantMsg.thought +=
                (assistantMsg.thought ? '\n\n' : '') + `[执行步骤] ${assistantMsg.content.trim()}\n`;
              assistantMsg.content = '';
              flushUpdate(true);
            }
          },
          onTool: tool => {
            if (!isCurrentRun()) return;
            assistantMsg.tools.push({
              name: tool.name,
              detail: (tool.detail || '').slice(0, 160),
              time: Date.now()
            });
            flushUpdate(true);
          },
          onWriteFile: relPath => {
            if (!isCurrentRun() || !relPath) return;
            if (apiWrittenPaths) apiWrittenPaths.add(relPath);
            if (wsWriteRecord) {
              wsWriteRecord.claimedPaths.add(relPath);
              const wsSet = this.activeWorkspaceWriteRuns.get(normWsKey);
              if (wsSet) {
                for (const peer of wsSet) {
                  if (peer !== wsWriteRecord) peer.peerClaimedPaths.add(relPath);
                }
              }
            }
          }
        }
      });

      if (!isCurrentRun()) {
        settleTurnSnapshotOnce();
        return assistantMsg;
      }

      assistantMsg.streaming = false;
      assistantMsg.durationMs = Math.max(100, Date.now() - startedAt);
      settleTurnSnapshotOnce();

      if (res?.aborted || abortSignal.aborted) {
        if (!assistantMsg.content) {
          assistantMsg.content = '（已停止生成）';
        } else {
          assistantMsg.content += '\n\n*(已手动停止)*';
        }
      } else {
        if (!assistantMsg.content.trim()) {
          assistantMsg.content = '（已完成执行，无文本输出）';
        }
        if (!preserveSessionState && allowSaveSession) {
          if (!chat.pinboardSeenVer) chat.pinboardSeenVer = {};
          if (chat.pinboard?.content) {
            const latestSid = chat.agentSessions[agent.id] || existingSessionId || 'fresh';
            chat.pinboardSeenVer[agent.id] = `${latestSid}:v${Number(chat.pinboard.version) || 1}`;
          }
          if (regeneratedFromId || (reuseMessage && overrideSessionId === null)) {
            chat.lastSeenIndex[agent.id] = historySnapshotMessages.length;
          } else if (!reuseMessage) {
            const prevIdx = typeof chat.lastSeenIndex[agent.id] === 'number' ? chat.lastSeenIndex[agent.id] : 0;
            chat.lastSeenIndex[agent.id] = Math.max(prevIdx, historySnapshotMessages.length);
          }
        }
      }
      flushUpdate(true);
      this.store.scheduleSave();
      return assistantMsg;
    } catch (err) {
      // #08: Always finalize turn snapshot even on adapter failure/error so already-written files still get a reversible diff card!
      settleTurnSnapshotOnce();
      if (!isCurrentRun()) {
        return assistantMsg;
      }
      assistantMsg.streaming = false;
      assistantMsg.isError = true;
      assistantMsg.durationMs = Math.max(100, Date.now() - startedAt);
      const errMsg = err?.message || String(err);
      const partialText = (assistantMsg.content || '').trim();

      // #21: Preserve any partial streamed output while marking the turn as failed with explicit error details!
      if (partialText) {
        assistantMsg.content = `${partialText}\n\n---\n⚠️ **执行异常中断**：${errMsg}`;
      } else if (chat.type === 'group' && !explicitlyMentioned && (errMsg.includes('API Key') || errMsg.includes('登录'))) {
        assistantMsg.content = `⚠️ 暂未发言：${errMsg}`;
      } else {
        assistantMsg.content = `⚠️ ${errMsg}`;
      }
      flushUpdate(true);
      this.store.scheduleSave();
      return assistantMsg;
    } finally {
      if (wsWriteRecord) {
        const wsSet = this.activeWorkspaceWriteRuns.get(normWsKey);
        if (wsSet) {
          wsSet.delete(wsWriteRecord);
          if (wsSet.size === 0) this.activeWorkspaceWriteRuns.delete(normWsKey);
        }
      }
    }
  }
}

function parseExtractedTasksJson(rawText) {
  const stripped = String(rawText || '')
    .replace(/<think>[\s\S]*?<\/think>/gi, '')
    .trim();
  if (!stripped) return [];

  const fenceMatch = stripped.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenceMatch ? fenceMatch[1].trim() : stripped;

  const tryParse = str => {
    try {
      const val = JSON.parse(str);
      if (Array.isArray(val)) return val;
      if (val && Array.isArray(val.tasks)) return val.tasks;
    } catch (_) {}
    return null;
  };

  const direct = tryParse(candidate);
  if (direct) return direct;

  const startBracket = candidate.indexOf('[');
  const endBracket = candidate.lastIndexOf(']');
  if (startBracket >= 0 && endBracket > startBracket) {
    const sliced = tryParse(candidate.slice(startBracket, endBracket + 1));
    if (sliced) return sliced;
  }
  return [];
}

module.exports = {
  ChatOrchestrator,
  buildStatefulPrompt,
  buildLocalStructuredPrompt,
  formatWorkspaceContextFilesBlock,
  parseMentions,
  isLikelyConfigured,
  parseRedteamVerdict,
  parseExtractedTasksJson,
  collectWorkspaceGitContext
};
