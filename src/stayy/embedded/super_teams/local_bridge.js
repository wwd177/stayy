const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const {
  resolveRuntimeApiKey,
  invokeAgentAdapter,
  validateAndResolveApiUrl,
  assertValidModelName
} = require('./adapters');
const { isLikelyConfigured } = require('./orchestrator');
const { readSnapshotDetail, revertTurnSnapshot } = require('./snapshot_diff');

const PROTOCOL_VERSION = 1;
const MAX_BODY_BYTES = 256 * 1024;
const MAX_CHAT_LIMIT = 200;
const DEFAULT_CHAT_LIMIT = 80;
const MAX_SSE_CLIENTS = 8;
const MAX_SSE_BUFFER_BYTES = 512 * 1024;
const IDEMPOTENCY_TTL_MS = 5 * 60 * 1000;
const MAX_IDEMPOTENCY_ENTRIES = 128;
const VALID_EFFORTS = new Set(['auto', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max']);

function extractWorkspaceLabel(workspaceDir) {
  const raw = String(workspaceDir || '').trim().replace(/[\\/]+$/, '');
  if (!raw) return '';
  return path.basename(raw) || raw;
}

function resolveWorkspaceIdForDir(workspaceDir, trustedWorkspaces = null) {
  if (!trustedWorkspaces || !trustedWorkspaces.map) return '';
  const raw = String(workspaceDir || '').trim().replace(/[\\/]+$/, '');
  if (!raw) return '';
  let resolved = raw;
  try {
    resolved = fs.realpathSync(raw);
  } catch (_) {
    resolved = path.resolve(raw);
  }
  const norm = process.platform === 'win32' ? resolved.toLowerCase() : resolved;
  for (const [id, entry] of trustedWorkspaces.map.entries()) {
    if (entry && entry.norm === norm) return id;
  }
  return '';
}

function projectAgentForBridge(agent, allAgents = []) {
  if (!agent || typeof agent !== 'object') return null;
  const ownKey = String(agent.apiKey || '').trim();
  let envKey = '';
  try {
    envKey = !ownKey ? String(resolveRuntimeApiKey(agent) || '').trim() : '';
  } catch (_) {
    envKey = '';
  }
  let ready = false;
  try {
    ready = Boolean(isLikelyConfigured(agent, allAgents));
  } catch (_) {
    ready = false;
  }
  let safeBaseUrl = '';
  if (typeof agent.baseUrl === 'string' && agent.baseUrl.trim()) {
    try {
      const u = new URL(agent.baseUrl.trim());
      safeBaseUrl = `${u.origin}${u.pathname.replace(/\/+$/, '')}`;
    } catch (_) {
      safeBaseUrl = '';
    }
  }
  const builtinIds = new Set([
    'antigravity',
    'antigravity-sdk',
    'chatgpt',
    'gpt-codex',
    'deepseek-harness',
    'workbuddy',
    'workbuddy-cli',
    'gemini',
    'gemini-cli',
    'deepseek-api',
    'openai-api',
    'gemini-api'
  ]);
  const apiAdapters = new Set(['openai_api', 'gemini_api']);
  const safeAvatarBg = /^#[0-9a-fA-F]{3,8}$/.test(String(agent.avatarBg || '').trim())
    ? String(agent.avatarBg).trim()
    : '#6366f1';
  return {
    id: String(agent.id || ''),
    name: String(agent.name || ''),
    role: String(agent.role || ''),
    avatarText: String(agent.avatarText || ''),
    avatarBg: safeAvatarBg,
    adapter: String(agent.adapter || ''),
    enabled: Boolean(agent.enabled),
    model: String(agent.model || ''),
    thinkingEffort: String(agent.thinkingEffort || 'auto'),
    readOnlySafe: Boolean(agent.readOnlySafe),
    baseUrl: safeBaseUrl,
    systemPrompt: typeof agent.systemPrompt === 'string' ? agent.systemPrompt.slice(0, 1200) : '',
    isApiAdapter: apiAdapters.has(String(agent.adapter || '')),
    isBuiltin: builtinIds.has(String(agent.id || '')),
    hasApiKey: Boolean(ownKey || envKey),
    ready
  };
}

function projectAttachmentForBridge(att) {
  if (!att || typeof att !== 'object') return null;
  return {
    type: att.type === 'image' ? 'image' : 'file',
    mimeType: typeof att.mimeType === 'string' ? att.mimeType : '',
    name: String(att.name || '附件'),
    size: Number(att.size) || 0
  };
}

function projectFileChangesForBridge(fc) {
  if (!fc || typeof fc !== 'object') return null;
  const rawFiles = Array.isArray(fc.files) ? fc.files : [];
  return {
    snapshotId: typeof fc.snapshotId === 'string' ? fc.snapshotId : '',
    totalAdded: Number(fc.totalAdded) || 0,
    totalRemoved: Number(fc.totalRemoved) || 0,
    reverted: Boolean(fc.reverted),
    partiallyReverted: Boolean(fc.partiallyReverted),
    files: rawFiles.slice(0, 60).map(f => ({
      relPath: String(f?.relPath || ''),
      status: String(f?.status || ''),
      added: Number(f?.added) || 0,
      removed: Number(f?.removed) || 0,
      itemReverted: Boolean(f?.itemReverted),
      irreversibleReason: typeof f?.irreversibleReason === 'string' ? f.irreversibleReason : ''
    }))
  };
}

function projectPinboardForBridge(pb) {
  if (!pb || typeof pb !== 'object' || !String(pb.content || '').trim()) return null;
  return {
    version: Math.max(1, Number(pb.version) || 1),
    content: String(pb.content || '').slice(0, 8000),
    updatedAt: Number(pb.updatedAt) || 0,
    updatedBy: String(pb.updatedBy || '')
  };
}

function projectTaskForBridge(task) {
  if (!task || typeof task !== 'object') return null;
  return {
    id: String(task.id || ''),
    title: String(task.title || ''),
    status: String(task.status || 'todo'),
    assigneeId: String(task.assigneeId || ''),
    sourceMsgId: String(task.sourceMsgId || ''),
    createdAt: Number(task.createdAt) || 0,
    updatedAt: Number(task.updatedAt) || 0
  };
}

function projectMessageForBridge(msg) {
  if (!msg || typeof msg !== 'object') return null;
  const tools = Array.isArray(msg.tools)
    ? msg.tools.slice(0, 40).map(t => ({
        name: String(t?.name || ''),
        detail: String(t?.detail || '').slice(0, 160),
        time: Number(t?.time) || 0
      }))
    : [];
  const attachments = Array.isArray(msg.attachments)
    ? msg.attachments.map(projectAttachmentForBridge).filter(Boolean)
    : [];
  const contextRefs = Array.isArray(msg.contextRefs)
    ? msg.contextRefs.filter(x => typeof x === 'string').slice(0, 10).map(s => s.slice(0, 180))
    : [];
  const quote =
    msg.quote && typeof msg.quote === 'object'
      ? {
          messageId: String(msg.quote.messageId || ''),
          senderName: String(msg.quote.senderName || ''),
          content: String(msg.quote.content || '').slice(0, 400)
        }
      : null;

  const safeMsgAvatarBg = /^#[0-9a-fA-F]{3,8}$/.test(String(msg.avatarBg || '').trim())
    ? String(msg.avatarBg).trim()
    : '';
  return {
    id: String(msg.id || ''),
    role: String(msg.role || 'assistant'),
    senderName: String(msg.senderName || ''),
    agentId: String(msg.agentId || ''),
    avatarText: String(msg.avatarText || ''),
    avatarBg: safeMsgAvatarBg,
    adapter: String(msg.adapter || ''),
    content: String(msg.content || ''),
    thought: typeof msg.thought === 'string' ? msg.thought : '',
    tools,
    streaming: Boolean(msg.streaming),
    isError: Boolean(msg.isError),
    interrupted: Boolean(msg.interrupted),
    effortUsed: typeof msg.effortUsed === 'string' ? msg.effortUsed : '',
    readOnlyUsed: Boolean(msg.readOnlyUsed),
    durationMs: Number(msg.durationMs) || 0,
    timestamp: Number(msg.timestamp) || 0,
    starred: Boolean(msg.starred),
    regeneratedAt: Number(msg.regeneratedAt) || 0,
    regeneratedFromId: typeof msg.regeneratedFromId === 'string' ? msg.regeneratedFromId : '',
    quote,
    attachments,
    contextRefs,
    fileChanges: projectFileChangesForBridge(msg.fileChanges)
  };
}

function projectChatSummaryForBridge(chat, rawState, orchestrator, trustedWorkspaces = null) {
  if (!chat || typeof chat !== 'object') return null;
  const msgs = Array.isArray(chat.messages) ? chat.messages : [];
  const lastMsg = [...msgs].reverse().find(m => m && (m.content || (m.attachments && m.attachments.length))) || msgs[msgs.length - 1];
  const lastPreview = lastMsg
    ? String(lastMsg.content || (lastMsg.attachments?.length ? '[附件]' : ''))
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 140)
    : '';
  const runInfo =
    orchestrator && typeof orchestrator.getActiveRunInfo === 'function'
      ? orchestrator.getActiveRunInfo(chat.id)
      : { busy: Boolean(orchestrator?.isBusy?.(chat.id)), runToken: '' };
  const tasks = Array.isArray(chat.tasks) ? chat.tasks : [];

  return {
    id: String(chat.id || ''),
    type: chat.type === 'group' ? 'group' : 'dm',
    name: String(chat.name || ''),
    pinned: Boolean(chat.pinned),
    readOnly: Boolean(chat.readOnly),
    unread: Math.max(0, Number(chat.unread) || 0),
    updatedAt: Number(chat.updatedAt) || 0,
    scenarioId: typeof chat.scenarioId === 'string' ? chat.scenarioId : '',
    announcement: typeof chat.announcement === 'string' ? chat.announcement.slice(0, 400) : '',
    memberIds: Array.isArray(chat.memberIds) ? chat.memberIds.map(String) : [],
    groupMode: typeof chat.groupMode === 'string' ? chat.groupMode : 'roundtable',
    leadAgentId: typeof chat.leadAgentId === 'string' ? chat.leadAgentId : '',
    reviewerAgentId: typeof chat.reviewerAgentId === 'string' ? chat.reviewerAgentId : '',
    maxRounds: Math.max(1, Math.min(4, Number(chat.maxRounds) || 2)),
    agentId: typeof chat.agentId === 'string' ? chat.agentId : '',
    workspaceId: resolveWorkspaceIdForDir(chat.workspaceDir || rawState?.settings?.defaultWorkspace || '', trustedWorkspaces),
    workspaceLabel: extractWorkspaceLabel(chat.workspaceDir || rawState?.settings?.defaultWorkspace || ''),
    messageCount: msgs.length,
    lastPreview,
    pinboardVersion: chat.pinboard?.content ? Math.max(1, Number(chat.pinboard.version) || 1) : 0,
    taskCount: tasks.length,
    openTaskCount: tasks.filter(t => t && t.status !== 'done').length,
    busy: Boolean(runInfo.busy),
    activeRunToken: String(runInfo.runToken || '')
  };
}

function projectStateSummary(rawState, orchestrator, trustedWorkspaces = null) {
  const agentsList = Array.isArray(rawState?.agents) ? rawState.agents : [];
  const chatsList = Array.isArray(rawState?.chats) ? rawState.chats : [];
  return {
    userName: String(rawState?.userProfile?.name || '我'),
    agents: agentsList.map(a => projectAgentForBridge(a, agentsList)).filter(Boolean),
    chats: chatsList.map(c => projectChatSummaryForBridge(c, rawState, orchestrator, trustedWorkspaces)).filter(Boolean)
  };
}

function projectChatDetail(
  chat,
  rawState,
  orchestrator,
  { limit = DEFAULT_CHAT_LIMIT, before = '', trustedWorkspaces = null } = {}
) {
  if (!chat || typeof chat !== 'object') return null;
  const summary = projectChatSummaryForBridge(chat, rawState, orchestrator, trustedWorkspaces);
  const allMsgs = Array.isArray(chat.messages) ? chat.messages : [];
  const safeLimit = Math.max(1, Math.min(MAX_CHAT_LIMIT, Math.floor(Number(limit) || DEFAULT_CHAT_LIMIT)));

  let sliceEnd = allMsgs.length;
  const beforeStr = String(before || '').trim();
  if (beforeStr) {
    const byId = allMsgs.findIndex(m => m && m.id === beforeStr);
    if (byId >= 0) {
      sliceEnd = byId;
    } else if (/^\d+$/.test(beforeStr)) {
      sliceEnd = Math.min(allMsgs.length, Math.max(0, Number(beforeStr)));
    } else {
      sliceEnd = 0;
    }
  }
  const sliceStart = Math.max(0, sliceEnd - safeLimit);
  const sliced = allMsgs.slice(sliceStart, sliceEnd).map(projectMessageForBridge).filter(Boolean);
  const tasks = Array.isArray(chat.tasks) ? chat.tasks.map(projectTaskForBridge).filter(Boolean) : [];

  return {
    ...summary,
    pinboard: projectPinboardForBridge(chat.pinboard),
    tasks,
    messages: sliced,
    totalMessages: allMsgs.length,
    hasMore: sliceStart > 0,
    oldestMessageId: sliced.length ? sliced[0].id : ''
  };
}

function projectPipelineForBridge(payload) {
  if (!payload || typeof payload !== 'object') return null;
  const stages = Array.isArray(payload.stages)
    ? payload.stages.slice(0, 20).map(s => ({
        key: String(s?.key || ''),
        name: String(s?.name || ''),
        avatarText: String(s?.avatarText || ''),
        avatarBg: /^#[0-9a-fA-F]{3,8}$/.test(String(s?.avatarBg || '').trim()) ? String(s.avatarBg).trim() : '',
        roleLabel: String(s?.roleLabel || ''),
        status: String(s?.status || 'queued'),
        durationMs: Number(s?.durationMs) || 0
      }))
    : [];
  return {
    chatId: String(payload.chatId || ''),
    active: Boolean(payload.active),
    aborted: Boolean(payload.aborted),
    modeLabel: typeof payload.modeLabel === 'string' ? payload.modeLabel : '',
    totalDurationMs: payload.totalDurationMs !== undefined ? Number(payload.totalDurationMs) || 0 : undefined,
    stages
  };
}

const MAX_PATCH_TOTAL_UTF8_BYTES = 320 * 1024;
const MAX_SSE_FRAME_UTF8_BYTES = 450 * 1024;

function truncateUtf8Bytes(rawText, maxBytes, suffix = '') {
  const text = String(rawText || '');
  if (maxBytes <= 0) return '';
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;
  const suffixBytes = suffix ? Buffer.byteLength(suffix, 'utf8') : 0;
  const budget = Math.max(0, maxBytes - suffixBytes);
  if (budget <= 0) return suffix.slice(0, maxBytes);
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (Buffer.byteLength(text.slice(0, mid), 'utf8') <= budget) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  // Avoid splitting a UTF-16 surrogate pair
  if (lo > 0 && lo < text.length) {
    const code = text.charCodeAt(lo - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      lo -= 1;
    }
  }
  return text.slice(0, lo) + suffix;
}

function projectMessagePatchForBridge(patch) {
  if (!patch || typeof patch !== 'object') return {};
  const out = {};
  const hasContent = typeof patch.content === 'string';
  const hasThought = typeof patch.thought === 'string';
  const contentBytes = hasContent ? Buffer.byteLength(patch.content, 'utf8') : 0;
  const thoughtBytes = hasThought ? Buffer.byteLength(patch.thought, 'utf8') : 0;
  const truncSuffix = '\n…（流式帧过长，完成后自动同步全文）';

  if (contentBytes + thoughtBytes <= MAX_PATCH_TOTAL_UTF8_BYTES) {
    if (hasContent) out.content = patch.content;
    if (hasThought) out.thought = patch.thought;
  } else {
    let contentBudget = 0;
    let thoughtBudget = 0;
    if (hasContent && hasThought) {
      contentBudget = Math.min(contentBytes, Math.max(220 * 1024, MAX_PATCH_TOTAL_UTF8_BYTES - thoughtBytes));
      thoughtBudget = Math.max(0, MAX_PATCH_TOTAL_UTF8_BYTES - contentBudget);
    } else if (hasContent) {
      contentBudget = MAX_PATCH_TOTAL_UTF8_BYTES;
    } else if (hasThought) {
      thoughtBudget = MAX_PATCH_TOTAL_UTF8_BYTES;
    }
    if (hasContent) {
      out.content =
        contentBytes > contentBudget
          ? truncateUtf8Bytes(patch.content, contentBudget, truncSuffix)
          : patch.content;
    }
    if (hasThought) {
      out.thought =
        thoughtBytes > thoughtBudget
          ? truncateUtf8Bytes(patch.thought, thoughtBudget)
          : patch.thought;
    }
  }
  if (Array.isArray(patch.tools)) {
    out.tools = patch.tools.slice(0, 40).map(t => ({
      name: String(t?.name || ''),
      detail: String(t?.detail || '').slice(0, 160),
      time: Number(t?.time) || 0
    }));
  }
  if (patch.streaming !== undefined) out.streaming = Boolean(patch.streaming);
  if (patch.isError !== undefined) out.isError = Boolean(patch.isError);
  if (patch.interrupted !== undefined) out.interrupted = Boolean(patch.interrupted);
  if (typeof patch.effortUsed === 'string') out.effortUsed = patch.effortUsed;
  if (patch.readOnlyUsed !== undefined) out.readOnlyUsed = Boolean(patch.readOnlyUsed);
  if (patch.durationMs !== undefined) out.durationMs = Number(patch.durationMs) || 0;
  if (patch.timestamp !== undefined) out.timestamp = Number(patch.timestamp) || 0;
  if (patch.regeneratedAt !== undefined) out.regeneratedAt = Number(patch.regeneratedAt) || 0;
  if (patch.fileChanges !== undefined) out.fileChanges = projectFileChangesForBridge(patch.fileChanges);
  return out;
}

function projectEventForBridge(channel, payload, orchestrator) {
  if (!payload || typeof payload !== 'object') return null;
  if (channel === 'chat:message-added') {
    return {
      event: 'chat_message_added',
      chatId: String(payload.chatId || ''),
      message: projectMessageForBridge(payload.message),
      unread: payload.unread !== undefined ? Math.max(0, Number(payload.unread) || 0) : undefined
    };
  }
  if (channel === 'chat:message-updated') {
    return {
      event: 'chat_message_updated',
      chatId: String(payload.chatId || ''),
      messageId: String(payload.messageId || ''),
      patch: projectMessagePatchForBridge(payload.patch)
    };
  }
  if (channel === 'chat:status') {
    const cid = String(payload.chatId || '');
    const runInfo =
      orchestrator && typeof orchestrator.getActiveRunInfo === 'function'
        ? orchestrator.getActiveRunInfo(cid)
        : { runToken: '' };
    return {
      event: 'chat_status',
      chatId: cid,
      busy: Boolean(payload.busy),
      activeAgentName: payload.activeAgentName ? String(payload.activeAgentName) : null,
      activeAgentId: payload.activeAgentId ? String(payload.activeAgentId) : undefined,
      runToken: Boolean(payload.busy) ? String(runInfo.runToken || '') : ''
    };
  }
  if (channel === 'chat:pipeline') {
    return {
      event: 'chat_pipeline',
      ...projectPipelineForBridge(payload)
    };
  }
  return null;
}

function timingSafeBearerMatch(authHeader, expectedToken) {
  if (typeof authHeader !== 'string' || !expectedToken) return false;
  if (!authHeader.startsWith('Bearer ')) return false;
  const supplied = authHeader.slice(7).trim();
  const a = Buffer.from(supplied, 'utf8');
  const b = Buffer.from(expectedToken, 'utf8');
  if (a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}

function isLoopbackRemote(addr) {
  if (!addr) return false;
  return addr === '127.0.0.1' || addr === '::ffff:127.0.0.1' || addr === '::1';
}

function sendJson(res, statusCode, body, { closeConnection = false } = {}) {
  if (res.writableEnded || res.destroyed) return;
  const raw = JSON.stringify(body);
  const shouldClose = Boolean(closeConnection || statusCode === 408 || statusCode === 413);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Length': Buffer.byteLength(raw, 'utf8')
  };
  if (shouldClose) {
    headers.Connection = 'close';
    res.once('finish', () => {
      try {
        if (res.socket && !res.socket.destroyed) res.socket.destroy();
      } catch (_) {}
    });
  }
  res.writeHead(statusCode, headers);
  res.end(raw);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const finish = (isErr, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(bodyTimer);
      if (isErr) reject(val);
      else resolve(val);
    };
    const bodyTimer = setTimeout(() => {
      const err = new Error('读取请求体超时');
      err.statusCode = 408;
      finish(true, err);
    }, 15000);
    req.on('data', chunk => {
      if (settled) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('请求体超过 256KB 安全限制');
        err.statusCode = 413;
        req.pause();
        finish(true, err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('aborted', () => {
      const err = new Error('请求连接已提前中断');
      err.statusCode = 400;
      finish(true, err);
    });
    req.on('close', () => {
      if (!settled) {
        const err = new Error('请求连接已关闭');
        err.statusCode = 400;
        finish(true, err);
      }
    });
    req.on('end', () => {
      if (settled) return;
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (!text) {
        finish(false, {});
        return;
      }
      try {
        const parsed = JSON.parse(text);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const err = new Error('请求体必须为 JSON 对象');
          err.statusCode = 400;
          finish(true, err);
          return;
        }
        finish(false, parsed);
      } catch (_) {
        const err = new Error('无效的 JSON 请求体');
        err.statusCode = 400;
        finish(true, err);
      }
    });
    req.on('error', err => {
      finish(true, err);
    });
  });
}

function atomicWriteJsonSync(targetPath, obj) {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(obj, null, 2), 'utf8');
  fs.renameSync(tmpPath, targetPath);
}

function isSafeDirectoryNoReparse(dirPath) {
  try {
    const raw = String(dirPath || '').trim();
    if (!raw || /^(\\\\|\/\/)/.test(raw)) return null;
    const abs = path.resolve(raw);
    const parsed = path.parse(abs);
    let cur = parsed.root;
    const rest = abs.slice(parsed.root.length).split(path.sep).filter(Boolean);
    for (const part of rest) {
      cur = path.join(cur, part);
      const lst = fs.lstatSync(cur);
      if (lst.isSymbolicLink()) return null;
    }
    const stat = fs.lstatSync(abs);
    if (!stat.isDirectory() || stat.isSymbolicLink()) return null;
    const resolved = fs.realpathSync(abs);
    const normAbs = process.platform === 'win32' ? abs.toLowerCase() : abs;
    const normReal = process.platform === 'win32' ? resolved.toLowerCase() : resolved;
    if (normAbs !== normReal) return null;
    return resolved;
  } catch (_) {
    return null;
  }
}

function buildTrustedWorkspacesMap(rawRoots = []) {
  const out = new Map();
  const list = [];
  for (const r of Array.isArray(rawRoots) ? rawRoots : []) {
    const safeReal = isSafeDirectoryNoReparse(r);
    if (!safeReal) continue;
    const norm = process.platform === 'win32' ? safeReal.toLowerCase() : safeReal;
    if (Array.from(out.values()).some(v => v.norm === norm)) continue;
    const id = `ws-${crypto.createHash('sha256').update(norm).digest('hex').slice(0, 12)}`;
    const entry = {
      id,
      label: extractWorkspaceLabel(safeReal),
      path: safeReal,
      norm
    };
    out.set(id, entry);
    list.push({ id, label: entry.label });
  }
  return { map: out, list };
}

function createLocalBridge({
  store,
  orchestrator,
  dataDir,
  appVersion = '1.0.0',
  onFocusWindow = null,
  onSyncRendererState = null,
  writeRuntimeFile = true,
  fixedToken = '',
  allowedWorkspaceRoots = [],
  allowedLocalLlmPorts = null
}) {
  const instanceId = crypto.randomUUID();
  const token =
    typeof fixedToken === 'string' && fixedToken.trim().length >= 16
      ? fixedToken.trim()
      : crypto.randomBytes(32).toString('hex');
  const runtimeFilePath = path.join(dataDir, 'bridge.runtime.json');
  const hasExplicitWorkspaceRoots = Array.isArray(allowedWorkspaceRoots) && allowedWorkspaceRoots.length > 0;
  const initialRoots = hasExplicitWorkspaceRoots
    ? allowedWorkspaceRoots
    : [store?.getState?.()?.settings?.defaultWorkspace].filter(Boolean);
  const trustedWorkspaces = buildTrustedWorkspacesMap(initialRoots);

  function isChatCurrentlyBusy(cid) {
    if (!orchestrator) return false;
    if (typeof orchestrator.isBusy === 'function') return Boolean(orchestrator.isBusy(cid));
    if (typeof orchestrator.getActiveRunInfo === 'function') return Boolean(orchestrator.getActiveRunInfo(cid)?.busy);
    return false;
  }

  function isChatWorkspaceTrusted(chatObj) {
    if (!hasExplicitWorkspaceRoots && trustedWorkspaces.map.size === 0) {
      return true;
    }
    const rawWs = String(chatObj?.workspaceDir || store?.getState?.()?.settings?.defaultWorkspace || '').trim();
    const safeWs = isSafeDirectoryNoReparse(rawWs);
    if (!safeWs) return false;
    const normWs = process.platform === 'win32' ? safeWs.toLowerCase() : safeWs;
    for (const entry of trustedWorkspaces.map.values()) {
      if (!entry || !entry.norm) continue;
      if (normWs === entry.norm || normWs.startsWith(entry.norm + path.sep)) {
        return true;
      }
    }
    return false;
  }
  let rev = 0;
  let boundPort = 0;
  let closed = false;
  let stateCoalesceTimer = null;
  let heartbeatTimer = null;
  const sseClients = new Set();
  const idempotencyCache = new Map(); // `${chatId}:${clientId}` -> { createdAt, promise }

  function pruneIdempotency() {
    const now = Date.now();
    for (const [k, entry] of idempotencyCache.entries()) {
      if (now - entry.createdAt > IDEMPOTENCY_TTL_MS) {
        idempotencyCache.delete(k);
      }
    }
    while (idempotencyCache.size >= MAX_IDEMPOTENCY_ENTRIES) {
      const oldest = idempotencyCache.keys().next().value;
      if (!oldest) break;
      idempotencyCache.delete(oldest);
    }
  }

  function writeSseEvent(eventName, payloadObj) {
    if (closed || sseClients.size === 0) return;
    let safePayload = payloadObj;
    let line = `event: ${eventName}\ndata: ${JSON.stringify(safePayload)}\n\n`;
    if (Buffer.byteLength(line, 'utf8') > MAX_SSE_FRAME_UTF8_BYTES && safePayload && typeof safePayload === 'object') {
      const cloned = { ...safePayload };
      const trimHolder = target => {
        if (!target || typeof target !== 'object') return;
        const copy = { ...target };
        if (typeof copy.thought === 'string') {
          copy.thought = truncateUtf8Bytes(copy.thought, 80 * 1024);
        }
        if (typeof copy.content === 'string') {
          copy.content = truncateUtf8Bytes(copy.content, 160 * 1024, '\n…（流式帧过长，完成后自动同步全文）');
        }
        return copy;
      };
      if (cloned.patch && typeof cloned.patch === 'object') {
        cloned.patch = trimHolder(cloned.patch);
      }
      if (cloned.message && typeof cloned.message === 'object') {
        cloned.message = trimHolder(cloned.message);
      }
      safePayload = cloned;
      line = `event: ${eventName}\ndata: ${JSON.stringify(safePayload)}\n\n`;
      if (Buffer.byteLength(line, 'utf8') > MAX_SSE_FRAME_UTF8_BYTES) {
        line = `event: state_changed\ndata: ${JSON.stringify({ event: 'state_changed', instanceId, rev })}\n\n`;
      }
    }
    for (const clientRes of Array.from(sseClients)) {
      if (clientRes.writableEnded || clientRes.destroyed || clientRes.writableLength > MAX_SSE_BUFFER_BYTES) {
        sseClients.delete(clientRes);
        try {
          clientRes.destroy();
        } catch (_) {}
        continue;
      }
      try {
        clientRes.write(line);
      } catch (_) {
        sseClients.delete(clientRes);
        try {
          clientRes.destroy();
        } catch (_2) {}
      }
    }
  }

  function broadcast(channel, payload) {
    if (closed) return;
    if (channel === 'app:state-changed') {
      if (stateCoalesceTimer) return;
      stateCoalesceTimer = setTimeout(() => {
        stateCoalesceTimer = null;
        if (closed) return;
        rev += 1;
        writeSseEvent('state_changed', {
          event: 'state_changed',
          instanceId,
          rev
        });
      }, 250);
      if (typeof stateCoalesceTimer.unref === 'function') stateCoalesceTimer.unref();
      return;
    }

    const projected = projectEventForBridge(channel, payload, orchestrator);
    if (!projected) return;
    rev += 1;
    writeSseEvent(projected.event, {
      ...projected,
      instanceId,
      rev
    });
  }

  function notifyDesktopStateSynced() {
    if (typeof onSyncRendererState === 'function') {
      try {
        onSyncRendererState();
      } catch (_) {}
    } else {
      broadcast('app:state-changed', {});
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      if (closed) {
        sendJson(res, 503, { ok: false, error: 'bridge_closing' });
        return;
      }
      if (!isLoopbackRemote(req.socket?.remoteAddress)) {
        sendJson(res, 403, { ok: false, error: 'forbidden_remote' });
        return;
      }
      if (req.headers.origin !== undefined) {
        sendJson(res, 403, { ok: false, error: 'origin_not_allowed' });
        return;
      }
      const hostHdr = String(req.headers.host || '').trim().toLowerCase();
      const allowedHosts = new Set([`127.0.0.1:${boundPort}`, `localhost:${boundPort}`]);
      if (!boundPort || !allowedHosts.has(hostHdr)) {
        sendJson(res, 403, { ok: false, error: 'invalid_host' });
        return;
      }
      if (!timingSafeBearerMatch(req.headers.authorization, token)) {
        sendJson(res, 401, { ok: false, error: 'unauthorized' });
        return;
      }

      const parsedUrl = new URL(req.url || '/', `http://127.0.0.1:${boundPort}`);
      const pathname = parsedUrl.pathname;
      const method = (req.method || 'GET').toUpperCase();

      if (method === 'GET' && pathname === '/api/v1/health') {
        const busyChatIds =
          typeof orchestrator.getBusyChatIds === 'function' ? orchestrator.getBusyChatIds() : [];
        sendJson(res, 200, {
          ok: true,
          pid: process.pid,
          instanceId,
          rev,
          protocolVersion: PROTOCOL_VERSION,
          version: appVersion,
          busyChatIds
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/state') {
        const rawState = store.getState();
        sendJson(res, 200, {
          ok: true,
          instanceId,
          rev,
          ...projectStateSummary(rawState, orchestrator, trustedWorkspaces)
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/events') {
        if (sseClients.size >= MAX_SSE_CLIENTS) {
          const oldest = sseClients.values().next().value;
          if (oldest) {
            sseClients.delete(oldest);
            try {
              oldest.destroy();
            } catch (_) {}
          }
        }
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-store',
          Connection: 'keep-alive',
          'X-Content-Type-Options': 'nosniff'
        });
        sseClients.add(res);
        req.on('close', () => {
          sseClients.delete(res);
        });
        res.write(
          `event: ready\ndata: ${JSON.stringify({ event: 'ready', instanceId, rev })}\n\n`
        );
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/window/focus') {
        await readJsonBody(req);
        if (typeof onFocusWindow === 'function') {
          onFocusWindow();
        }
        sendJson(res, 200, { ok: true, focused: true });
        return;
      }

      if (method === 'GET' && pathname === '/api/v1/workspaces') {
        sendJson(res, 200, { ok: true, workspaces: trustedWorkspaces.list });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/chats') {
        const body = await readJsonBody(req);
        const name = typeof body.name === 'string' ? body.name.trim().slice(0, 80) : '';
        if (!name) {
          sendJson(res, 400, { ok: false, error: 'invalid_name', message: '群聊名称不能为空' });
          return;
        }
        const validModes = new Set(['dual_core', 'blind_debate', 'moderator', 'roundtable', 'parallel', 'mention_only']);
        const groupMode = typeof body.groupMode === 'string' && validModes.has(body.groupMode) ? body.groupMode : 'roundtable';
        const maxRounds = Math.max(1, Math.min(4, Math.round(Number(body.maxRounds) || 2)));
        const knownAgentIds = new Set((store.getState()?.agents || []).map(a => a.id));
        const memberIds = Array.isArray(body.memberIds)
          ? Array.from(new Set(body.memberIds.filter(id => typeof id === 'string' && knownAgentIds.has(id))))
          : [];
        if (memberIds.length === 0) {
          sendJson(res, 400, { ok: false, error: 'empty_members', message: '请至少选择 1 名群聊 Agent 成员' });
          return;
        }
        let targetWorkspace = trustedWorkspaces.list.length > 0 ? trustedWorkspaces.map.get(trustedWorkspaces.list[0].id)?.path || '' : '';
        if (typeof body.workspaceId === 'string' && body.workspaceId.trim()) {
          const matched = trustedWorkspaces.map.get(body.workspaceId.trim());
          if (!matched) {
            sendJson(res, 403, { ok: false, error: 'untrusted_workspace', message: '所选工作区不在宿主允许白名单内' });
            return;
          }
          targetWorkspace = matched.path;
        }
        if (!targetWorkspace) {
          sendJson(res, 403, { ok: false, error: 'untrusted_workspace', message: '当前没有可用的宿主受信工作区目录，已禁止创建越界群聊' });
          return;
        }
        const created = store.createGroup({
          name,
          memberIds,
          groupMode,
          maxRounds,
          workspaceDir: targetWorkspace,
          announcement: typeof body.announcement === 'string' ? body.announcement.slice(0, 1200) : '',
          readOnly: body.readOnly !== undefined ? Boolean(body.readOnly) : true
        });
        notifyDesktopStateSynced();
        sendJson(res, 201, {
          ok: true,
          chat: projectChatSummaryForBridge(created, store.getState(), orchestrator, trustedWorkspaces)
        });
        return;
      }

      if (method === 'POST' && pathname === '/api/v1/agents') {
        const body = await readJsonBody(req);
        if (body.cliPath !== undefined || body.nodePath !== undefined || body.customArgs !== undefined) {
          sendJson(res, 403, {
            ok: false,
            error: 'forbidden_agent_fields',
            message: '安全策略禁止通过远程管理接口设置或修改可执行路径与自定义命令参数'
          });
          return;
        }
        if (body.id !== undefined && body.id !== null && typeof body.id !== 'string') {
          sendJson(res, 400, { ok: false, error: 'invalid_agent_id', message: 'Agent ID 格式非法' });
          return;
        }
        const rawId = typeof body.id === 'string' ? body.id.trim() : '';
        const existing = rawId ? store.getAgent(rawId) : null;
        if (!existing && rawId && !/^[a-zA-Z0-9_-]{2,48}$/.test(rawId)) {
          sendJson(res, 400, { ok: false, error: 'invalid_agent_id', message: 'Agent ID 格式非法' });
          return;
        }
        if (existing) {
          if (body.adapter !== undefined && String(body.adapter) !== String(existing.adapter)) {
            sendJson(res, 403, { ok: false, error: 'adapter_immutable', message: '禁止修改已有成员的底层适配器类型' });
            return;
          }
        } else {
          const adapter = String(body.adapter || 'openai_api');
          if (adapter !== 'openai_api' && adapter !== 'gemini_api') {
            sendJson(res, 403, {
              ok: false,
              error: 'forbidden_adapter',
              message: '远程新增成员仅允许接入 OpenAI 兼容 API 或 Gemini API，禁止远程新建 CLI 适配器'
            });
            return;
          }
        }

        const effectiveAdapter = existing ? existing.adapter : String(body.adapter || 'openai_api');
        if (body.model !== undefined) {
          try {
            assertValidModelName(body.model);
          } catch (mErr) {
            sendJson(res, 400, { ok: false, error: 'invalid_model', message: mErr?.message || '非法模型名称' });
            return;
          }
        }
        if (typeof body.baseUrl === 'string' && body.baseUrl.trim()) {
          if (effectiveAdapter === 'openai_api' || effectiveAdapter === 'gemini_api') {
            try {
              await validateAndResolveApiUrl(body.baseUrl.trim(), allowedLocalLlmPorts);
            } catch (uErr) {
              sendJson(res, 400, { ok: false, error: 'invalid_base_url', message: uErr?.message || 'Base URL 安全校验未通过' });
              return;
            }
          } else {
            sendJson(res, 403, { ok: false, error: 'invalid_field', message: '非 API 适配器不支持自定义 Base URL' });
            return;
          }
        }

        const safePatch = {};
        if (existing) {
          safePatch.id = existing.id;
        } else {
          safePatch.id = rawId || `agent-${crypto.randomUUID().slice(0, 8)}`;
          safePatch.adapter = effectiveAdapter;
        }
        if (typeof body.name === 'string' && body.name.trim()) safePatch.name = body.name.trim().slice(0, 60);
        if (typeof body.role === 'string') safePatch.role = body.role.trim().slice(0, 80);
        if (typeof body.avatarText === 'string' && body.avatarText.trim()) safePatch.avatarText = body.avatarText.trim().slice(0, 4);
        if (typeof body.avatarBg === 'string' && /^#[0-9a-fA-F]{3,8}$/.test(body.avatarBg.trim())) safePatch.avatarBg = body.avatarBg.trim();
        if (body.enabled !== undefined) safePatch.enabled = Boolean(body.enabled);
        if (typeof body.model === 'string') safePatch.model = body.model.trim().slice(0, 120);
        if (typeof body.thinkingEffort === 'string') {
          const eff = body.thinkingEffort.trim();
          if (VALID_EFFORTS.has(eff)) safePatch.thinkingEffort = eff;
        }
        if (typeof body.systemPrompt === 'string') safePatch.systemPrompt = body.systemPrompt.slice(0, 4000);
        if (typeof body.baseUrl === 'string') safePatch.baseUrl = body.baseUrl.trim().slice(0, 400);
        if (body.clearApiKey === true) safePatch.clearApiKey = true;
        else if (typeof body.apiKey === 'string' && body.apiKey.trim()) safePatch.apiKey = body.apiKey.trim().slice(0, 512);

        store.upsertAgent(safePatch);
        const saved = store.getAgent(safePatch.id);
        notifyDesktopStateSynced();
        sendJson(res, existing ? 200 : 201, {
          ok: true,
          agent: projectAgentForBridge(saved, store.getState()?.agents || [])
        });
        return;
      }

      const agentActionMatch = /^\/api\/v1\/agents\/([^/]+)(?:\/(.*))?$/.exec(pathname);
      if (agentActionMatch) {
        const agentId = decodeURIComponent(agentActionMatch[1] || '');
        const sub = agentActionMatch[2] || '';
        const targetAgent = store.getAgent(agentId);
        if (!targetAgent) {
          sendJson(res, 404, { ok: false, error: 'agent_not_found', message: '成员不存在' });
          return;
        }
        if (method === 'DELETE' && sub === '') {
          const protectedBuiltins = new Set([
            'antigravity',
            'antigravity-sdk',
            'chatgpt',
            'gpt-codex',
            'deepseek-harness',
            'workbuddy',
            'workbuddy-cli',
            'gemini',
            'gemini-cli',
            'deepseek-api',
            'openai-api',
            'gemini-api'
          ]);
          const isApiAdapter = targetAgent.adapter === 'openai_api' || targetAgent.adapter === 'gemini_api';
          if (protectedBuiltins.has(agentId) || !isApiAdapter) {
            sendJson(res, 403, { ok: false, error: 'protected_builtin', message: '系统内置成员或本地 CLI 引擎不可删除，可点击停用' });
            return;
          }
          store.deleteAgent(agentId);
          notifyDesktopStateSynced();
          sendJson(res, 200, { ok: true, deletedId: agentId });
          return;
        }
        if (method === 'POST' && sub === 'test') {
          const body = await readJsonBody(req);
          if (typeof body.baseUrl === 'string' && body.baseUrl.trim()) {
            sendJson(res, 400, {
              ok: false,
              error: 'save_before_test',
              message: '请先保存成员配置再测试，禁止携带未保存目标地址测试旧凭据'
            });
            return;
          }
          if (targetAgent.adapter === 'custom_cli') {
            sendJson(res, 403, { ok: false, error: 'forbidden_adapter', message: '禁止测试自定义 CLI 适配器' });
            return;
          }
          if (targetAgent.adapter === 'openai_api' || targetAgent.adapter === 'gemini_api') {
            const effUrl =
              (targetAgent.baseUrl || '').trim() ||
              (targetAgent.adapter === 'gemini_api'
                ? 'https://generativelanguage.googleapis.com/v1beta'
                : 'https://api.openai.com/v1');
            try {
              await validateAndResolveApiUrl(effUrl, allowedLocalLlmPorts);
            } catch (uErr) {
              sendJson(res, 400, { ok: false, error: 'invalid_base_url', message: uErr?.message || 'Base URL 安全校验未通过' });
              return;
            }
          }
          const t0 = Date.now();
          const ac = new AbortController();
          const timer = setTimeout(() => ac.abort(), 20000);
          const onClientClose = () => {
            if (!res.writableEnded) ac.abort();
          };
          res.on('close', onClientClose);
          let out = '';
          try {
            const testRes = await invokeAgentAdapter({
              agent: targetAgent,
              allAgents: store.getState()?.agents || [],
              appRoot: store.appRoot,
              messages: [{ role: 'user', content: '请只回复 OK 二字，不要调用任何工具。' }],
              prompt: '请只回复 OK 二字，不要调用任何工具。',
              workspaceDir: '',
              thinkingEffort: 'minimal',
              readOnly: true,
              disableTools: true,
              abortSignal: ac.signal,
              callbacks: {
                onDelta: chunk => {
                  if (out.length < 400) out += String(chunk || '');
                }
              }
            });
            if (testRes?.aborted || ac.signal.aborted) {
              sendJson(res, 408, {
                ok: false,
                error: 'agent_test_timeout',
                latencyMs: Date.now() - t0,
                message: '成员连通性测试超时（>20s）或连接已中断'
              });
              return;
            }
            sendJson(res, 200, {
              ok: true,
              agentId,
              latencyMs: Date.now() - t0,
              sample: out.trim().slice(0, 120) || 'OK'
            });
          } catch (testErr) {
            sendJson(res, 400, {
              ok: false,
              error: 'agent_test_failed',
              latencyMs: Date.now() - t0,
              message: testErr?.message || String(testErr)
            });
          } finally {
            clearTimeout(timer);
            res.off('close', onClientClose);
          }
          return;
        }
        sendJson(res, 404, { ok: false, error: 'not_found' });
        return;
      }

      const chatMatch = /^\/api\/v1\/chats\/([^/]+)(?:\/(.*))?$/.exec(pathname);
      if (!chatMatch) {
        sendJson(res, 404, { ok: false, error: 'not_found' });
        return;
      }

      const chatId = decodeURIComponent(chatMatch[1] || '');
      const subPath = chatMatch[2] || '';
      const rawState = store.getState();
      const chat = store.getChat(chatId);
      if (!chat) {
        sendJson(res, 404, { ok: false, error: 'chat_not_found', message: '会话不存在' });
        return;
      }

      if (method === 'GET' && subPath === '') {
        const limit = parsedUrl.searchParams.get('limit') || String(DEFAULT_CHAT_LIMIT);
        const before = parsedUrl.searchParams.get('before') || '';
        sendJson(res, 200, {
          ok: true,
          instanceId,
          rev,
          chat: projectChatDetail(chat, rawState, orchestrator, { limit, before, trustedWorkspaces })
        });
        return;
      }

      if (method === 'POST' && subPath === 'messages') {
        const body = await readJsonBody(req);
        if (!isChatWorkspaceTrusted(chat)) {
          sendJson(res, 403, {
            ok: false,
            error: 'untrusted_workspace',
            message: '当前会话工作区不在宿主允许白名单内，已拒绝派发消息'
          });
          return;
        }
        if (
          (Array.isArray(body.attachments) && body.attachments.length > 0) ||
          (Array.isArray(body.contextRefs) && body.contextRefs.length > 0)
        ) {
          sendJson(res, 400, {
            ok: false,
            error: 'forbidden_fields',
            message: '移动端桥接接口禁止提交本机文件或上下文路径列表'
          });
          return;
        }
        if (body.forceReadOnlyOnce !== undefined && typeof body.forceReadOnlyOnce !== 'boolean') {
          sendJson(res, 400, { ok: false, error: 'invalid_param', message: 'forceReadOnlyOnce 必须为布尔值' });
          return;
        }
        if (body.targetAgentIds !== undefined && !Array.isArray(body.targetAgentIds)) {
          sendJson(res, 400, { ok: false, error: 'invalid_param', message: 'targetAgentIds 必须为数组' });
          return;
        }

        const content = typeof body.content === 'string' ? body.content.slice(0, 16000) : '';
        const targetAgentIds = Array.isArray(body.targetAgentIds)
          ? body.targetAgentIds.filter(x => typeof x === 'string').slice(0, 20)
          : [];
        const rawEffort = typeof body.thinkingEffort === 'string' ? body.thinkingEffort.trim() : 'auto';
        const thinkingEffort = VALID_EFFORTS.has(rawEffort) ? rawEffort : 'auto';
        const forceReadOnlyOnce = body.forceReadOnlyOnce === true;
        const extraRoundOnly = body.extraRoundOnly === true;
        const summarizeOnly = body.summarizeOnly === true;
        const clientId = typeof body.clientId === 'string' ? body.clientId.trim().slice(0, 80) : '';

        if (!extraRoundOnly && !summarizeOnly && !content.trim()) {
          sendJson(res, 400, { ok: false, error: 'empty_content', message: '消息内容不能为空' });
          return;
        }

        const execSend = async () => {
          const sendPromise = orchestrator.sendUserMessage({
            chatId,
            content,
            targetAgentIds,
            thinkingEffort,
            forceReadOnlyOnce,
            extraRoundOnly,
            summarizeOnly,
            attachments: [],
            contextRefs: []
          });
          let settled = false;
          let immediateErr = null;
          let immediateRes = null;
          const wrapped = sendPromise.then(
            r => {
              settled = true;
              immediateRes = r;
              return { status: 'resolved', value: r };
            },
            err => {
              settled = true;
              immediateErr = err;
              return { status: 'rejected', error: err };
            }
          );
          const raceWinner = await Promise.race([
            wrapped,
            new Promise(resolve => setTimeout(() => resolve({ status: 'pending' }), 90))
          ]);
          if (settled && immediateErr) {
            const msg = immediateErr.message || String(immediateErr);
            const code = msg.includes('安全策略拦截') ? 403 : msg.includes('正在回复中') ? 409 : 400;
            return {
              statusCode: code,
              body: {
                ok: false,
                error: code === 403 ? 'read_only_rejected' : 'send_failed',
                message: msg
              }
            };
          }
          if (settled && immediateRes && immediateRes.interjected) {
            const runInfo = orchestrator.getActiveRunInfo?.(chatId) || { runToken: '' };
            return {
              statusCode: 202,
              body: {
                ok: true,
                accepted: true,
                interjected: true,
                runToken: String(runInfo.runToken || ''),
                effectiveReadOnly: Boolean(chat.readOnly || forceReadOnlyOnce)
              }
            };
          }
          // Still running asynchronously; attach catch handler so background errors never go unhandled
          void raceWinner;
          sendPromise.catch(() => {});
          const runInfo = orchestrator.getActiveRunInfo?.(chatId) || { runToken: '' };
          return {
            statusCode: 202,
            body: {
              ok: true,
              accepted: true,
              interjected: false,
              runToken: String(runInfo.runToken || ''),
              effectiveReadOnly: Boolean(chat.readOnly || forceReadOnlyOnce)
            }
          };
        };

        if (clientId) {
          pruneIdempotency();
          const cacheKey = `${chatId}:${clientId}`;
          const cached = idempotencyCache.get(cacheKey);
          if (cached) {
            const prev = await cached.promise;
            sendJson(res, prev.statusCode, { ...prev.body, deduplicated: true });
            return;
          }
          const inflightPromise = execSend();
          idempotencyCache.set(cacheKey, { createdAt: Date.now(), promise: inflightPromise });
          const result = await inflightPromise;
          if (!result.body.ok) {
            idempotencyCache.delete(cacheKey);
          }
          sendJson(res, result.statusCode, result.body);
          return;
        }

        const result = await execSend();
        sendJson(res, result.statusCode, result.body);
        return;
      }

      if (method === 'POST' && subPath === 'stop') {
        const body = await readJsonBody(req);
        const expectedRunToken = typeof body.runToken === 'string' ? body.runToken.trim() : '';
        const resStop =
          typeof orchestrator.stopChatChecked === 'function'
            ? orchestrator.stopChatChecked(chatId, expectedRunToken)
            : { ok: true, stopped: Boolean(orchestrator.stopChat(chatId)) };
        if (!resStop.ok) {
          sendJson(res, 409, {
            ok: false,
            stopped: false,
            reason: resStop.reason || 'run_changed',
            currentRunToken: resStop.currentRunToken || '',
            message: '当前讨论轮次已切换，未停止新的轮次'
          });
          return;
        }
        sendJson(res, 200, { ok: true, stopped: Boolean(resStop.stopped) });
        return;
      }

      if (method === 'PUT' && subPath === 'pinboard') {
        const body = await readJsonBody(req);
        if (isChatCurrentlyBusy(chatId)) {
          sendJson(res, 409, { ok: false, error: 'chat_busy', message: '当前会话正在运行或提炼黑板，请稍后再保存' });
          return;
        }
        if (typeof body.content !== 'string') {
          sendJson(res, 400, { ok: false, error: 'invalid_param', message: 'pinboard content 必须为字符串' });
          return;
        }
        const currentVer = chat.pinboard?.content ? Math.max(1, Number(chat.pinboard.version) || 1) : 0;
        if (body.expectedVersion !== undefined && body.expectedVersion !== null) {
          const expVer = Number(body.expectedVersion);
          if (!Number.isFinite(expVer) || expVer !== currentVer) {
            sendJson(res, 409, {
              ok: false,
              error: 'version_conflict',
              message: `共享黑板已被其他端更新至 v${currentVer}，请先查看最新内容后再合并保存`,
              pinboard: projectPinboardForBridge(chat.pinboard)
            });
            return;
          }
        }
        const trimmed = body.content.trim().slice(0, 8000);
        const nextPb = trimmed
          ? {
              version: currentVer + 1,
              content: trimmed,
              updatedAt: Date.now(),
              updatedBy: 'Stayy 手机端'
            }
          : null;
        store.updateChat(chatId, { pinboard: nextPb });
        notifyDesktopStateSynced();
        sendJson(res, 200, { ok: true, pinboard: projectPinboardForBridge(chat.pinboard) });
        return;
      }

      if (method === 'POST' && subPath === 'pinboard/refresh') {
        await readJsonBody(req);
        if (!isChatWorkspaceTrusted(chat)) {
          sendJson(res, 403, {
            ok: false,
            error: 'untrusted_workspace',
            message: '当前会话工作区不在宿主允许白名单内，已拒绝提炼共享黑板'
          });
          return;
        }
        try {
          const pinboard = await orchestrator.refreshPinboardByLead({ chatId });
          notifyDesktopStateSynced();
          sendJson(res, 200, { ok: true, pinboard: projectPinboardForBridge(pinboard) });
        } catch (err) {
          sendJson(res, 409, { ok: false, error: 'pinboard_refresh_failed', message: err?.message || String(err) });
        }
        return;
      }

      if (method === 'POST' && subPath === 'tasks') {
        const body = await readJsonBody(req);
        const taskPatch = {};
        if (typeof body.id === 'string') taskPatch.id = body.id;
        if (body.title !== undefined) taskPatch.title = String(body.title);
        if (body.status !== undefined) taskPatch.status = String(body.status);
        if (body.assigneeId !== undefined) taskPatch.assigneeId = String(body.assigneeId);
        const updatedChat = store.upsertChatTask(chatId, taskPatch);
        notifyDesktopStateSynced();
        sendJson(res, 200, {
          ok: true,
          tasks: (updatedChat.tasks || []).map(projectTaskForBridge).filter(Boolean)
        });
        return;
      }

      if (method === 'POST' && subPath === 'tasks/clear-done') {
        await readJsonBody(req);
        const updatedChat = store.clearCompletedTasks(chatId);
        notifyDesktopStateSynced();
        sendJson(res, 200, {
          ok: true,
          tasks: (updatedChat.tasks || []).map(projectTaskForBridge).filter(Boolean)
        });
        return;
      }

      if (method === 'POST' && subPath === 'tasks/extract') {
        await readJsonBody(req);
        if (!isChatWorkspaceTrusted(chat)) {
          sendJson(res, 403, {
            ok: false,
            error: 'untrusted_workspace',
            message: '当前会话工作区不在宿主允许白名单内，已拒绝提取协同待办'
          });
          return;
        }
        try {
          const resEx = await orchestrator.extractTasksByLead({ chatId });
          notifyDesktopStateSynced();
          sendJson(res, 200, {
            ok: true,
            addedCount: Number(resEx?.addedCount) || 0,
            tasks: (resEx?.tasks || []).map(projectTaskForBridge).filter(Boolean)
          });
        } catch (err) {
          sendJson(res, 409, { ok: false, error: 'tasks_extract_failed', message: err?.message || String(err) });
        }
        return;
      }

      if (method === 'PATCH' && subPath === '') {
        const body = await readJsonBody(req);
        const hasRuntimeSensitivePatch =
          body.readOnly !== undefined ||
          body.workspaceId !== undefined ||
          body.memberIds !== undefined ||
          body.groupMode !== undefined ||
          body.maxRounds !== undefined ||
          body.leadAgentId !== undefined ||
          body.reviewerAgentId !== undefined;
        if (hasRuntimeSensitivePatch && isChatCurrentlyBusy(chatId)) {
          sendJson(res, 409, {
            ok: false,
            error: 'chat_busy',
            message: '当前会话正在运行中，禁止修改只读锁、工作区或调度策略，请先停止后再调整'
          });
          return;
        }
        const safePatch = {};
        const knownAgentIds = new Set((store.getState()?.agents || []).map(a => a.id));
        const validModes = new Set(['dual_core', 'blind_debate', 'moderator', 'roundtable', 'parallel', 'mention_only']);
        if (body.name !== undefined) {
          const cleanName = typeof body.name === 'string' ? body.name.trim().slice(0, 80) : '';
          if (!cleanName) {
            sendJson(res, 400, { ok: false, error: 'invalid_name', message: '会话名称不能为空' });
            return;
          }
          safePatch.name = cleanName;
        }
        if (body.pinned !== undefined) {
          if (typeof body.pinned !== 'boolean') {
            sendJson(res, 400, { ok: false, error: 'invalid_param', message: 'pinned 必须为布尔值' });
            return;
          }
          safePatch.pinned = body.pinned;
        }
        if (body.readOnly !== undefined) {
          if (typeof body.readOnly !== 'boolean') {
            sendJson(res, 400, { ok: false, error: 'invalid_param', message: 'readOnly 必须为布尔值' });
            return;
          }
          safePatch.readOnly = body.readOnly;
        }
        if (body.memberIds !== undefined) {
          if (!Array.isArray(body.memberIds)) {
            sendJson(res, 400, { ok: false, error: 'invalid_param', message: 'memberIds 必须为数组' });
            return;
          }
          const cleanMembers = Array.from(
            new Set(body.memberIds.filter(id => typeof id === 'string' && knownAgentIds.has(id)))
          );
          if (chat.type === 'group' && cleanMembers.length === 0) {
            sendJson(res, 400, { ok: false, error: 'empty_members', message: '群聊至少需要保留 1 名 Agent 成员' });
            return;
          }
          safePatch.memberIds = cleanMembers;
        }
        if (body.groupMode !== undefined) {
          const gm = typeof body.groupMode === 'string' ? body.groupMode.trim() : '';
          if (!validModes.has(gm)) {
            sendJson(res, 400, { ok: false, error: 'invalid_group_mode', message: '非法的群聊调度模式' });
            return;
          }
          safePatch.groupMode = gm;
        }
        if (body.maxRounds !== undefined) {
          safePatch.maxRounds = Math.max(1, Math.min(4, Math.round(Number(body.maxRounds) || 2)));
        }
        if (body.leadAgentId !== undefined) {
          const lid = typeof body.leadAgentId === 'string' ? body.leadAgentId.trim() : '';
          if (lid && !knownAgentIds.has(lid)) {
            sendJson(res, 400, { ok: false, error: 'invalid_agent_id', message: '主控成员不存在' });
            return;
          }
          safePatch.leadAgentId = lid;
        }
        if (body.reviewerAgentId !== undefined) {
          const rid = typeof body.reviewerAgentId === 'string' ? body.reviewerAgentId.trim() : '';
          if (rid && !knownAgentIds.has(rid)) {
            sendJson(res, 400, { ok: false, error: 'invalid_agent_id', message: '审校成员不存在' });
            return;
          }
          safePatch.reviewerAgentId = rid;
        }
        if (body.announcement !== undefined) {
          safePatch.announcement = typeof body.announcement === 'string' ? body.announcement.slice(0, 1200) : '';
        }
        if (typeof body.workspaceId === 'string' && body.workspaceId.trim()) {
          const matched = trustedWorkspaces.map.get(body.workspaceId.trim());
          if (!matched) {
            sendJson(res, 403, { ok: false, error: 'untrusted_workspace', message: '目标工作区不在宿主允许白名单内' });
            return;
          }
          safePatch.workspaceDir = matched.path;
        }
        let updated;
        try {
          updated = store.updateChat(chatId, safePatch);
        } catch (upErr) {
          sendJson(res, 400, { ok: false, error: 'invalid_chat_patch', message: upErr?.message || String(upErr) });
          return;
        }
        notifyDesktopStateSynced();
        sendJson(res, 200, {
          ok: true,
          chat: projectChatSummaryForBridge(updated, store.getState(), orchestrator, trustedWorkspaces)
        });
        return;
      }

      if (method === 'DELETE' && subPath === '') {
        if (chatId === 'group-all' || chat.type === 'dm') {
          sendJson(res, 403, { ok: false, error: 'protected_chat', message: '主协作群或成员私聊会话受保护不可删除' });
          return;
        }
        const runInfo = orchestrator.getActiveRunInfo?.(chatId);
        if (runInfo?.busy) {
          sendJson(res, 409, { ok: false, error: 'chat_busy', message: '会话正在讨论中，请先停止再删除' });
          return;
        }
        store.deleteChat(chatId);
        notifyDesktopStateSynced();
        sendJson(res, 200, { ok: true, deletedId: chatId });
        return;
      }

      if (method === 'POST' && subPath === 'clear') {
        await readJsonBody(req);
        const runInfo = orchestrator.getActiveRunInfo?.(chatId);
        if (runInfo?.busy) {
          sendJson(res, 409, { ok: false, error: 'chat_busy', message: '会话正在讨论中，请先停止后再清空' });
          return;
        }
        const updated = store.clearChatMessages(chatId);
        notifyDesktopStateSynced();
        sendJson(res, 200, {
          ok: true,
          chat: projectChatDetail(updated, store.getState(), orchestrator, { trustedWorkspaces })
        });
        return;
      }

      const msgDelMatch = /^messages\/([^/]+)$/.exec(subPath);
      if (method === 'DELETE' && msgDelMatch) {
        const messageId = decodeURIComponent(msgDelMatch[1] || '');
        const updated = store.deleteMessage(chatId, messageId);
        notifyDesktopStateSynced();
        sendJson(res, 200, { ok: true, deletedMessageId: messageId, totalMessages: (updated?.messages || []).length });
        return;
      }

      const snapMatch = /^snapshots\/([^/]+)(?:\/(revert))?$/.exec(subPath);
      if (snapMatch) {
        const snapshotId = decodeURIComponent(snapMatch[1] || '');
        const isRevert = snapMatch[2] === 'revert';
        if (method === 'GET' && !isRevert) {
          const { data } = readSnapshotDetail(dataDir, snapshotId);
          if (data.chatId && data.chatId !== chatId) {
            sendJson(res, 403, { ok: false, error: 'snapshot_chat_mismatch', message: '该快照不属于当前会话' });
            return;
          }
          const formatHunksToDiffText = f => {
            if (typeof f?.diffText === 'string' && f.diffText) return f.diffText.slice(0, 24000);
            if (!Array.isArray(f?.hunks) || !f.hunks.length) return '';
            const rel = String(f.relPath || '');
            const lines = [`--- a/${rel}`, `+++ b/${rel}`];
            for (const h of f.hunks) {
              lines.push('@@');
              for (const ln of h?.lines || []) {
                const sign = ln?.t === 'add' ? '+' : ln?.t === 'del' ? '-' : ' ';
                lines.push(`${sign}${ln?.v ?? ''}`);
              }
            }
            return lines.join('\n').slice(0, 24000);
          };
          const files = Array.isArray(data.files)
            ? data.files.slice(0, 60).map(f => ({
                relPath: String(f?.relPath || ''),
                status: String(f?.status || ''),
                added: Number(f?.added) || 0,
                removed: Number(f?.removed) || 0,
                reversible: Boolean(f?.reversible),
                itemReverted: Boolean(f?.itemReverted),
                irreversibleReason: String(f?.irreversibleReason || ''),
                diffText: formatHunksToDiffText(f)
              }))
            : [];
          sendJson(res, 200, {
            ok: true,
            snapshot: {
              id: snapshotId,
              chatId: String(data.chatId || chatId),
              totalAdded: Number(data.totalAdded) || 0,
              totalRemoved: Number(data.totalRemoved) || 0,
              reverted: Boolean(data.reverted),
              partiallyReverted: Boolean(data.partiallyReverted),
              files
            }
          });
          return;
        }
        if (method === 'POST' && isRevert) {
          const body = await readJsonBody(req);
          if (body.allowWrite !== true) {
            sendJson(res, 403, { ok: false, error: 'write_disabled', message: '宿主当前未开放写权限（STAYY_ALLOW_AGENT_WRITE=false），已拒绝代码回滚' });
            return;
          }
          if (isChatCurrentlyBusy(chatId)) {
            sendJson(res, 409, { ok: false, error: 'chat_busy', message: '当前会话正在运行中，请先停止本轮任务再执行代码回滚' });
            return;
          }
          const safeWs = isSafeDirectoryNoReparse(chat.workspaceDir);
          const normWs = safeWs ? (process.platform === 'win32' ? safeWs.toLowerCase() : safeWs) : '';
          const inAllowed = normWs && Array.from(trustedWorkspaces.map.values()).some(w => w.norm === normWs);
          if (!inAllowed) {
            sendJson(res, 403, { ok: false, error: 'untrusted_workspace', message: '该会话工作区不在受信工作区白名单内，禁止回滚' });
            return;
          }
          const targetMsg = (chat.messages || []).find(m => m?.fileChanges?.snapshotId === snapshotId) || null;
          const rv = revertTurnSnapshot({
            dataDir,
            snapshotId,
            expectedWorkspaceDir: safeWs,
            expectedChatId: chatId,
            expectedMessageId: targetMsg ? targetMsg.id : undefined,
            force: false
          });
          if (!rv.ok && rv.conflict) {
            sendJson(res, 409, {
              ok: false,
              conflict: true,
              error: 'revert_conflict',
              conflictFiles: rv.conflictFiles || [],
              message: `检测到文件在 AI 写入后被人工修改（${(rv.conflictFiles || []).join(', ')}），已停止回滚以防覆盖新改动`
            });
            return;
          }
          if (!rv.ok) {
            sendJson(res, 400, {
              ok: false,
              error: rv.error || 'revert_failed',
              message: rv.message || '快照回滚失败'
            });
            return;
          }
          if (targetMsg?.fileChanges) {
            targetMsg.fileChanges.reverted = Boolean(rv.fullyReverted);
            targetMsg.fileChanges.partiallyReverted = Boolean(rv.partiallyReverted);
            const restoredSet = new Set(rv.restoredFiles || []);
            if (Array.isArray(targetMsg.fileChanges.files)) {
              for (const f of targetMsg.fileChanges.files) {
                if (f && restoredSet.has(f.relPath)) f.itemReverted = true;
              }
            }
            store.scheduleSave();
          }
          notifyDesktopStateSynced();
          sendJson(res, 200, { ...rv, snapshotId });
          return;
        }
      }

      const taskDelMatch = /^tasks\/([^/]+)$/.exec(subPath);
      if (method === 'DELETE' && taskDelMatch) {
        const taskId = decodeURIComponent(taskDelMatch[1] || '');
        const updatedChat = store.deleteChatTask(chatId, taskId);
        notifyDesktopStateSynced();
        sendJson(res, 200, {
          ok: true,
          tasks: (updatedChat.tasks || []).map(projectTaskForBridge).filter(Boolean)
        });
        return;
      }

      sendJson(res, 404, { ok: false, error: 'not_found' });
    } catch (err) {
      const code = Number(err?.statusCode) || 500;
      sendJson(res, code, { ok: false, error: 'bridge_error', message: err?.message || String(err) });
    }
  });
  server.headersTimeout = 10000;

  async function start() {
    if (closed) throw new Error('Bridge already closed');
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        server.removeListener('error', reject);
        resolve();
      });
    });
    const addr = server.address();
    boundPort = addr && typeof addr === 'object' ? addr.port : 0;

    if (writeRuntimeFile) {
      atomicWriteJsonSync(runtimeFilePath, {
        pid: process.pid,
        instanceId,
        port: boundPort,
        token,
        protocolVersion: PROTOCOL_VERSION,
        startedAt: Date.now()
      });
    }

    heartbeatTimer = setInterval(() => {
      for (const clientRes of Array.from(sseClients)) {
        if (clientRes.writableEnded || clientRes.destroyed) {
          sseClients.delete(clientRes);
          continue;
        }
        try {
          clientRes.write(': heartbeat\n\n');
        } catch (_) {
          sseClients.delete(clientRes);
        }
      }
    }, 20000);
    if (typeof heartbeatTimer.unref === 'function') heartbeatTimer.unref();

    return { port: boundPort, token, instanceId, runtimeFilePath };
  }

  function close() {
    if (closed) return;
    closed = true;
    if (stateCoalesceTimer) {
      clearTimeout(stateCoalesceTimer);
      stateCoalesceTimer = null;
    }
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
    for (const clientRes of Array.from(sseClients)) {
      try {
        clientRes.end();
      } catch (_) {}
      sseClients.delete(clientRes);
    }
    try {
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      server.close();
    } catch (_) {}

    if (writeRuntimeFile && fs.existsSync(runtimeFilePath)) {
      try {
        const cur = JSON.parse(fs.readFileSync(runtimeFilePath, 'utf8'));
        if (cur && cur.pid === process.pid && cur.instanceId === instanceId) {
          fs.unlinkSync(runtimeFilePath);
        }
      } catch (_) {}
    }
  }

  return {
    instanceId,
    token,
    get port() {
      return boundPort;
    },
    get rev() {
      return rev;
    },
    start,
    close,
    broadcast
  };
}

module.exports = {
  createLocalBridge,
  projectAgentForBridge,
  projectAttachmentForBridge,
  projectMessageForBridge,
  projectChatSummaryForBridge,
  projectStateSummary,
  projectChatDetail,
  projectEventForBridge,
  extractWorkspaceLabel,
  isSafeDirectoryNoReparse
};
