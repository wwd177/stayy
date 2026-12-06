const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const dns = require('dns');
const http = require('http');
const https = require('https');
const net = require('net');
const { Readable } = require('stream');
const { spawn } = require('child_process');
const { getWorkspaceToolSchemas, executeWorkspaceToolCall, resolveSafeWorkspacePath } = require('./workspace_tools');

function isForbiddenIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function expandIpv6Words(ip) {
  let clean = String(ip || '').trim().toLowerCase();
  if (clean.startsWith('[') && clean.endsWith(']')) clean = clean.slice(1, -1);
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx >= 0) clean = clean.slice(0, zoneIdx);
  // Convert embedded IPv4 tail (e.g. ::ffff:127.0.0.1 or 64:ff9b::127.0.0.1) into two 16-bit hex groups
  const lastColon = clean.lastIndexOf(':');
  if (lastColon >= 0 && clean.slice(lastColon + 1).includes('.')) {
    const v4 = clean.slice(lastColon + 1);
    if (!net.isIPv4(v4)) return null;
    const oct = v4.split('.').map(Number);
    const w1 = ((oct[0] << 8) | oct[1]).toString(16);
    const w2 = ((oct[2] << 8) | oct[3]).toString(16);
    clean = `${clean.slice(0, lastColon + 1)}${w1}:${w2}`;
  }
  const halves = clean.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const full = halves.length === 2 ? [...left, ...Array(missing).fill('0'), ...right] : left;
  if (full.length !== 8) return null;
  const words = [];
  for (const part of full) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    words.push(parseInt(part, 16));
  }
  return words;
}

function isForbiddenIp(rawIp) {
  let ip = String(rawIp || '').trim().toLowerCase();
  if (!ip) return true;
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx >= 0) ip = ip.slice(0, zoneIdx);
  if (net.isIPv4(ip)) return isForbiddenIpv4(ip);
  if (!net.isIPv6(ip)) return true;
  const w = expandIpv6Words(ip);
  if (!w) return true;
  // ::/128 unspecified & ::1/128 loopback
  if (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0 && w[6] === 0 && (w[7] === 0 || w[7] === 1)) {
    return true;
  }
  // ::ffff:0:0/96 IPv4-mapped & 64:ff9b::/96 NAT64
  const isV4Mapped = w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0xffff;
  const isNat64 = w[0] === 0x0064 && w[1] === 0xff9b && w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0;
  if (isV4Mapped || isNat64) {
    const v4 = `${(w[6] >> 8) & 0xff}.${w[6] & 0xff}.${(w[7] >> 8) & 0xff}.${w[7] & 0xff}`;
    return isForbiddenIpv4(v4);
  }
  if ((w[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
  if ((w[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((w[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 deprecated site-local
  if ((w[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  return false;
}

function getAllowedLocalLlmPorts(explicitPorts) {
  if (Array.isArray(explicitPorts) && explicitPorts.length > 0) {
    return new Set(explicitPorts.map(Number).filter(n => Number.isInteger(n) && n >= 1 && n <= 65535));
  }
  const raw = globalThis.__stayyAllowedLocalLlmPorts;
  if (Array.isArray(raw)) {
    return new Set(raw.map(Number).filter(n => Number.isInteger(n) && n >= 1 && n <= 65535));
  }
  return new Set([11434, 1234]);
}

async function validateAndResolveApiUrl(rawUrl, allowedLocalPorts = null) {
  let u;
  try {
    u = new URL(String(rawUrl || '').trim());
  } catch (_) {
    throw new Error('接口 Base URL 格式无效');
  }
  if (u.username || u.password) {
    throw new Error('Base URL 禁止包含内嵌用户名或密码');
  }
  const rawHost = (u.hostname || '').toLowerCase();
  const host = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
  if (!host) throw new Error('Base URL 缺少主机名');

  if (u.protocol === 'http:') {
    const port = Number(u.port || 80);
    const allowedPorts = getAllowedLocalLlmPorts(allowedLocalPorts);
    if ((host === '127.0.0.1' || host === 'localhost' || host === '::1') && allowedPorts.has(port)) {
      return {
        url: u,
        isHttpLocal: true,
        connectHost: host === '::1' ? '::1' : '127.0.0.1',
        connectPort: port,
        connectFamily: host === '::1' ? 6 : 4
      };
    }
    throw new Error(`安全策略禁止明文 HTTP 或未授权本地端口 (${host}:${port})，请使用 HTTPS 接口`);
  }

  if (u.protocol !== 'https:') {
    throw new Error(`不支持的协议 ${u.protocol}，仅允许 HTTPS`);
  }

  const port = Number(u.port || 443);
  if (net.isIP(host)) {
    if (isForbiddenIp(host)) {
      throw new Error(`安全策略拦截了私有或环回 IP 地址: ${host}`);
    }
    return {
      url: u,
      isHttpLocal: false,
      connectHost: host,
      connectPort: port,
      connectFamily: net.isIPv6(host) ? 6 : 4,
      servername: undefined
    };
  }

  let addrs;
  try {
    addrs = await dns.promises.lookup(host, { all: true, verbatim: true });
  } catch (err) {
    throw new Error(`域名解析失败 (${host}): ${err?.message || String(err)}`);
  }
  if (!Array.isArray(addrs) || addrs.length === 0) {
    throw new Error(`域名未解析出可用地址: ${host}`);
  }
  for (const entry of addrs) {
    if (!entry?.address || isForbiddenIp(entry.address)) {
      throw new Error(`安全策略拦截了解析到内网/环回/受限地址的目标主机 (${host} -> ${entry?.address || ''})`);
    }
  }
  const chosen = addrs.find(a => a.family === 4) || addrs[0];
  return {
    url: u,
    isHttpLocal: false,
    connectHost: chosen.address,
    connectPort: port,
    connectFamily: chosen.family === 6 ? 6 : 4,
    servername: host
  };
}

async function safeFetch(rawUrl, options = {}, allowedLocalPorts = null) {
  const target = await validateAndResolveApiUrl(rawUrl, allowedLocalPorts);
  const method = String(options.method || 'GET').toUpperCase();
  const hdrs = { ...(options.headers || {}), Host: target.url.host };
  const bodyData = options.body !== undefined && options.body !== null ? String(options.body) : '';
  if (bodyData && hdrs['Content-Length'] === undefined && hdrs['content-length'] === undefined) {
    hdrs['Content-Length'] = Buffer.byteLength(bodyData, 'utf8');
  }

  return new Promise((resolve, reject) => {
    if (options.signal?.aborted) {
      const abErr = new Error('The operation was aborted');
      abErr.name = 'AbortError';
      reject(abErr);
      return;
    }

    const reqOpts = {
      host: target.connectHost,
      port: target.connectPort,
      family: target.connectFamily,
      path: `${target.url.pathname}${target.url.search}`,
      method,
      headers: hdrs,
      timeout: Number(options.timeoutMs) || 60000
    };
    if (!target.isHttpLocal) {
      reqOpts.rejectUnauthorized = true;
      if (target.servername) reqOpts.servername = target.servername;
    }

    const mod = target.isHttpLocal ? http : https;
    let settled = false;
    let activeRes = null;
    let abortCleaned = false;
    const onAbort = () => {
      const abErr = Object.assign(new Error('The operation was aborted'), { name: 'AbortError' });
      if (activeRes && !activeRes.destroyed) {
        try {
          activeRes.destroy(abErr);
        } catch (_) {}
      }
      req.destroy(abErr);
    };
    const cleanupAbort = () => {
      if (abortCleaned) return;
      abortCleaned = true;
      if (options.signal) {
        options.signal.removeEventListener('abort', onAbort);
      }
    };

    const req = mod.request(reqOpts, res => {
      activeRes = res;
      res.once('close', cleanupAbort);
      res.once('end', cleanupAbort);
      if (res.statusCode >= 300 && res.statusCode < 400) {
        res.destroy();
        cleanupAbort();
        if (!settled) {
          settled = true;
          reject(new Error(`安全策略禁止 API 请求跟随 HTTP 重定向 (${res.statusCode})`));
        }
        return;
      }
      const webStream = Readable.toWeb(res);
      settled = true;
      resolve({
        ok: res.statusCode >= 200 && res.statusCode < 300,
        status: res.statusCode || 0,
        statusText: res.statusMessage || '',
        body: webStream,
        async text() {
          const chunks = [];
          const reader = webStream.getReader();
          let total = 0;
          try {
            while (true) {
              const { done, value } = await reader.read();
              if (done) break;
              total += value.byteLength;
              if (total > 2 * 1024 * 1024) {
                try {
                  await reader.cancel();
                } catch (_) {}
                try {
                  if (!res.destroyed) res.destroy();
                } catch (_) {}
                break;
              }
              chunks.push(Buffer.from(value));
            }
          } finally {
            try {
              reader.releaseLock();
            } catch (_) {}
          }
          return Buffer.concat(chunks).toString('utf8');
        }
      });
    });

    if (options.signal) {
      options.signal.addEventListener('abort', onAbort, { once: true });
      req.once('close', () => {
        if (!activeRes) cleanupAbort();
      });
    }
    req.on('timeout', () => {
      const timeoutErr = new Error('API 请求超时');
      if (activeRes && !activeRes.destroyed) {
        try {
          activeRes.destroy(timeoutErr);
        } catch (_) {}
      }
      req.destroy(timeoutErr);
    });
    req.on('error', err => {
      if (!activeRes) cleanupAbort();
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
    if (bodyData) req.write(bodyData, 'utf8');
    req.end();
  });
}

function assertValidModelName(rawModel) {
  const m = String(rawModel || '').trim();
  if (!m) return '';
  if (m.startsWith('-') || !/^[A-Za-z0-9._:/@-]{1,120}$/.test(m)) {
    throw new Error(`非法的模型名称格式（禁止以 - 开头或含非法字符）: ${m.slice(0, 40)}`);
  }
  return m;
}

function killProcessTree(child) {
  if (!child || !child.pid) return;
  try {
    if (process.platform === 'win32') {
      const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
        windowsHide: true,
        stdio: 'ignore'
      });
      killer.on('error', () => {});
      if (typeof killer.unref === 'function') killer.unref();
    } else {
      try {
        process.kill(-child.pid, 'SIGTERM');
      } catch (_) {
        child.kill('SIGTERM');
      }
    }
  } catch (_) {
    try {
      child.kill();
    } catch (_) {}
  }
}

function writeStdinSafely(child, text) {
  if (!child || !child.stdin || child.stdin.destroyed) return;
  try {
    child.stdin.end(String(text || ''), 'utf8');
  } catch (_) {}
}

/**
 * Unified, deadlock-free subprocess lifecycle manager for all CLI/SDK adapters.
 * Guarantees Promise settles at most once even on pre-aborted signals or hung grandchildren.
 */
function bindManagedChild(child, abortSignal, { resolve, reject, onClose }) {
  let settled = false;
  let aborted = false;
  let forceTimer = null;

  const cleanup = () => {
    if (forceTimer) {
      clearTimeout(forceTimer);
      forceTimer = null;
    }
    if (abortSignal) {
      abortSignal.removeEventListener('abort', onAbort);
    }
  };

  const settleResolve = val => {
    if (settled) return;
    settled = true;
    cleanup();
    resolve(val);
  };

  const settleReject = err => {
    if (settled) return;
    settled = true;
    cleanup();
    reject(err);
  };

  const onAbort = () => {
    if (aborted) return;
    aborted = true;
    killProcessTree(child);
    forceTimer = setTimeout(() => {
      settleResolve({ aborted: true });
    }, 1500);
    if (typeof forceTimer.unref === 'function') forceTimer.unref();
  };

  if (child.stdin) {
    // Prevent unhandled EPIPE / EOF crashes on Electron main process if CLI exits before stdin finishes writing
    child.stdin.on('error', () => {});
  }

  child.on('error', err => {
    if (aborted) return settleResolve({ aborted: true });
    settleReject(err);
  });

  child.on('close', code => {
    if (aborted) return settleResolve({ aborted: true });
    onClose(code, settleResolve, settleReject);
  });

  if (abortSignal) {
    if (abortSignal.aborted) {
      onAbort();
    } else {
      abortSignal.addEventListener('abort', onAbort, { once: true });
    }
  }

  return { isAborted: () => aborted };
}

function createLineReader(stream, onLine) {
  let buffer = '';
  stream.setEncoding('utf8');
  stream.on('data', chunk => {
    buffer += chunk;
    let idx;
    while ((idx = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, idx).replace(/\r$/, '');
      buffer = buffer.slice(idx + 1);
      if (line.trim()) onLine(line);
    }
  });
  stream.on('end', () => {
    const rest = buffer.replace(/\r$/, '').trim();
    if (rest) onLine(rest);
  });
}

/**
 * Strictly validate bound workspace directory (#01).
 * NEVER falls back to os.homedir()! If a bound directory was moved/deleted, abort dispatch immediately.
 * Only pure tool-disabled helper requests (e.g. connectivity test when no workspace exists) may use an empty isolated temp dir.
 */
function requireValidWorkspaceDir(workspaceDir, { allowStatelessTemp = false } = {}) {
  const trimmed = typeof workspaceDir === 'string' ? workspaceDir.trim() : '';
  if (trimmed) {
    if (/^[\\/]{2}/.test(trimmed)) {
      throw new Error(`安全策略拦截：不支持绑定远程 UNC 网络共享路径作为工作区 (${trimmed})。请重新选择本地目录。`);
    }
    let st = null;
    try {
      st = fs.statSync(trimmed);
    } catch (_) {
      st = null;
    }
    if (!st || !st.isDirectory()) {
      throw new Error(
        `当前会话绑定的工作区目录不存在或已被移走（${trimmed}）。为保护您的个人主目录安全，已中止执行；请点击顶部「更换目录」重新选择有效工作区后再试。`
      );
    }
    return path.resolve(trimmed);
  }
  if (allowStatelessTemp) {
    const sandboxDir = path.join(os.tmpdir(), 'super-teams-stateless-sandbox');
    fs.mkdirSync(sandboxDir, { recursive: true });
    return sandboxDir;
  }
  throw new Error('当前会话尚未绑定有效的工作区目录，请先选择工作区后再试。');
}

function supportsEnforcedReadOnly(adapter, agent = null) {
  if (!adapter) return false;
  if (adapter === 'gemini_cli') return Boolean(agent?.readOnlySafe);
  if (adapter === 'custom_cli') return Boolean(agent?.readOnlySafe);
  return true;
}

const OFFICIAL_OPENAI_HOSTS = new Set(['api.openai.com']);
const OFFICIAL_DEEPSEEK_HOSTS = new Set(['api.deepseek.com']);
const OFFICIAL_GEMINI_HOSTS = new Set(['generativelanguage.googleapis.com']);

function extractNormalizedHostname(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return '';
  try {
    const u = new URL(trimmed);
    const h = (u.hostname || '').toLowerCase();
    return h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h;
  } catch (_) {
    return null;
  }
}

function isLoopbackBaseUrl(rawUrl) {
  const host = extractNormalizedHostname(rawUrl);
  if (!host) return false;
  return host === '127.0.0.1' || host === 'localhost' || host === '::1';
}

/**
 * Resolve API Key at runtime without copying environment secrets into persisted chat state (#26).
 * Only falls back to host process.env keys when baseUrl is empty (official default) or its strict
 * URL hostname belongs to the official trusted vendor host allowlist — NEVER leaks env keys to third-party hosts!
 */
function resolveRuntimeApiKey(agent) {
  if (!agent) return '';
  const explicit = String(agent.apiKey || '').trim();
  if (explicit) return explicit;
  const adapter = String(agent.adapter || '');
  const id = String(agent.id || '').toLowerCase();
  const rawBase = String(agent.baseUrl || '').trim();

  if (rawBase) {
    const host = extractNormalizedHostname(rawBase);
    if (!host) return '';
    if (OFFICIAL_DEEPSEEK_HOSTS.has(host)) {
      return String(process.env.DEEPSEEK_API_KEY || '').trim();
    }
    if (OFFICIAL_OPENAI_HOSTS.has(host)) {
      return String(process.env.OPENAI_API_KEY || '').trim();
    }
    if (OFFICIAL_GEMINI_HOSTS.has(host)) {
      return String(process.env.GEMINI_API_KEY || '').trim();
    }
    // Any non-official third-party domain must NEVER receive host env API keys!
    return '';
  }

  if (adapter === 'gemini_api' || adapter === 'gemini_cli' || adapter === 'antigravity_sdk' || adapter === 'antigravity_gemini') {
    return String(process.env.GEMINI_API_KEY || '').trim();
  }
  if (adapter === 'dsh_cli' || id.includes('deepseek')) {
    return String(process.env.DEEPSEEK_API_KEY || '').trim();
  }
  if (adapter === 'codex_cli' || id === 'chatgpt') {
    return String(process.env.OPENAI_API_KEY || '').trim();
  }
  return '';
}

function findSharedApiDonor(allAgents, excludeId) {
  if (!Array.isArray(allAgents)) return null;
  const withResolved = allAgents
    .filter(a => a && a.id !== excludeId)
    .map(a => ({ agent: a, key: resolveRuntimeApiKey(a) }))
    .filter(x => Boolean(x.key));
  const preferred =
    withResolved.find(x => x.agent.adapter === 'openai_api' || x.agent.adapter === 'dsh_cli') || withResolved[0];
  if (!preferred) return null;
  return { ...preferred.agent, apiKey: preferred.key };
}

function extractSafeRelWritePath(workspaceDir, rawCandidate) {
  if (!workspaceDir || !rawCandidate || typeof rawCandidate !== 'string') return '';
  try {
    const { relPath } = resolveSafeWorkspacePath(workspaceDir, rawCandidate.trim(), {
      allowRoot: false,
      forWrite: true
    });
    return relPath && relPath !== '.' ? relPath : '';
  } catch (_) {
    return '';
  }
}

/**
 * Freeze confirmed attachment content at send time under dataDir/frozen-attachments (#12)
 * so subsequent cloud dialogue turns never silently re-read mutated or deleted external files.
 */
function freezeAttachmentForHistory(att, dataDir) {
  if (!att || typeof att !== 'object' || !att.path) return att;
  if (att.frozenPath && fs.existsSync(att.frozenPath)) return att;
  if (!fs.existsSync(att.path)) return att;
  try {
    const stat = fs.statSync(att.path);
    if (!stat.isFile()) return att;
    const isImg = att.type === 'image';
    const maxFreezeBytes = isImg ? 15 * 1024 * 1024 : 2 * 1024 * 1024;
    if (stat.size > maxFreezeBytes) {
      return { ...att, frozenSize: stat.size, frozenMtimeMs: stat.mtimeMs };
    }
    const buf = fs.readFileSync(att.path);
    const sha1 = crypto.createHash('sha1').update(buf).digest('hex');
    const ext = path.extname(att.name || att.path).toLowerCase().replace(/[^.a-z0-9_-]/g, '') || '.bin';
    if (dataDir) {
      const frozenDir = path.join(dataDir, 'frozen-attachments');
      fs.mkdirSync(frozenDir, { recursive: true });
      const frozenPath = path.join(frozenDir, `${sha1}${ext}`);
      if (!fs.existsSync(frozenPath)) {
        fs.writeFileSync(frozenPath, buf);
      }
      return {
        ...att,
        frozenPath,
        frozenSha1: sha1,
        frozenSize: stat.size
      };
    }
    return { ...att, frozenSha1: sha1, frozenSize: stat.size };
  } catch (_) {
    return att;
  }
}

function readAttachmentForApi(att) {
  if (!att) return null;
  let sourcePath = '';
  if (att.frozenPath && fs.existsSync(att.frozenPath)) {
    sourcePath = att.frozenPath;
  } else if (att.path && fs.existsSync(att.path)) {
    sourcePath = att.path;
  } else {
    return {
      kind: 'missing',
      name: att.name || path.basename(att.path || 'attachment'),
      path: att.path || '',
      notice: `[历史附件 ${att.name || path.basename(att.path || '')} 原文件已被移走或删除，且无本地冻结副本]`
    };
  }

  try {
    const stat = fs.statSync(sourcePath);
    const displayName = att.name || path.basename(att.path || sourcePath);
    const displayPath = att.path || sourcePath;

    // If falling back to live att.path on a legacy message that recorded frozenSha1/frozenSize, block silent re-read if external file changed!
    if (sourcePath === att.path && !att.frozenPath && (att.frozenSha1 || typeof att.frozenSize === 'number')) {
      if (typeof att.frozenSize === 'number' && stat.size !== att.frozenSize) {
        return {
          kind: 'tampered',
          name: displayName,
          path: displayPath,
          notice: `[历史附件 ${displayName} 在发送后已被外部修改，为防止未确认的新内容混入上下文，已跳过重读]`
        };
      }
      if (att.frozenSha1 && stat.size <= 15 * 1024 * 1024) {
        const probeBuf = fs.readFileSync(sourcePath);
        const curSha1 = crypto.createHash('sha1').update(probeBuf).digest('hex');
        if (curSha1 !== att.frozenSha1) {
          return {
            kind: 'tampered',
            name: displayName,
            path: displayPath,
            notice: `[历史附件 ${displayName} 在发送后已被外部修改，为防止未确认的新内容混入上下文，已跳过重读]`
          };
        }
      }
    }

    if (att.type === 'image' && stat.size <= 15 * 1024 * 1024) {
      const buf = fs.readFileSync(sourcePath);
      const ext = path.extname(displayPath).toLowerCase();
      const mime =
        att.mimeType ||
        (ext === '.png' ? 'image/png' : ext === '.webp' ? 'image/webp' : ext === '.gif' ? 'image/gif' : 'image/jpeg');
      return {
        kind: 'image',
        mimeType: mime,
        base64: buf.toString('base64'),
        dataUrl: `data:${mime};base64,${buf.toString('base64')}`,
        name: displayName,
        path: displayPath
      };
    }
    if (stat.size <= 512 * 1024) {
      const raw = fs.readFileSync(sourcePath, 'utf8');
      return {
        kind: 'text',
        name: displayName,
        path: displayPath,
        text: raw.slice(0, 14000)
      };
    }
    return {
      kind: 'binary',
      name: displayName,
      path: displayPath,
      size: stat.size
    };
  } catch (_) {
    return null;
  }
}

const VALID_EFFORTS = new Set(['minimal', 'low', 'medium', 'high', 'xhigh']);

function resolveEffectiveEffort(thinkingEffort, agent) {
  const req = String(thinkingEffort || '').trim().toLowerCase();
  if (VALID_EFFORTS.has(req)) return req;
  const ag = String(agent?.thinkingEffort || '').trim().toLowerCase();
  if (VALID_EFFORTS.has(ag)) return ag;
  return '';
}

function buildEffortAndSandboxHint(effort, readOnly) {
  const notes = [];
  if (readOnly) {
    notes.push(
      '【沙箱只读锁已开启】当前会话处于「仅讨论/只读规划」模式：严禁创建、修改或删除任何本地文件，严禁执行会修改工作区或系统状态的命令；请仅做读取分析、架构设计与代码评审。'
    );
  }
  const effortHints = {
    minimal: '【思考强度：极速 (Minimal)】请跳过冗长铺垫，直接给出最精炼的核心结论或代码片段。',
    low: '【思考强度：轻量 (Low)】请保持简洁高效，聚焦关键问题快速作答。',
    medium: '【思考强度：标准 (Medium)】请兼顾清晰度与完整性，条理分明地作答。',
    high: '【思考强度：深度 (High)】请进行深入的多维推理，主动审视边界条件、潜在风险与架构取舍后再给出高质量方案。',
    xhigh:
      '【思考强度：极限满血 (Max/XHigh)】请调动最高强度的深度推演：穷尽边界场景、性能瓶颈、安全性与可维护性细节，严密推敲后再输出大师级完整方案。'
  };
  if (effort && effortHints[effort]) {
    notes.push(effortHints[effort]);
  }
  return notes.join('\n');
}

function prependHintToPrompt(prompt, hint) {
  if (!hint) return prompt;
  return `${hint}\n\n${prompt || ''}`;
}

/**
 * 1. Antigravity Python SDK Adapter (via antigravity_bridge.py)
 */
async function runAntigravitySdk({
  agent,
  allAgents,
  appRoot,
  prompt,
  systemPrompt,
  workspaceDir,
  sessionId,
  thinkingEffort,
  readOnly,
  disableTools = false,
  abortSignal,
  callbacks
}) {
  const effectiveEffort = resolveEffectiveEffort(thinkingEffort, agent);
  const pythonExe =
    agent.cliPath && fs.existsSync(agent.cliPath)
      ? agent.cliPath
      : process.env.STAYY_PYTHON_EXE && fs.existsSync(process.env.STAYY_PYTHON_EXE)
      ? process.env.STAYY_PYTHON_EXE
      : '';
  if (!pythonExe || !fs.existsSync(pythonExe)) {
    throw new Error('未找到 Antigravity Python 运行环境 (.venv/Scripts/python.exe)，请在 Agent 配置中检查路径。');
  }
  const embeddedBridge = path.join(__dirname, 'antigravity_bridge.py');
  const bridgeScript = fs.existsSync(embeddedBridge)
    ? embeddedBridge
    : path.join(appRoot, 'src', 'main', 'antigravity_bridge.py');
  const cwd = requireValidWorkspaceDir(workspaceDir, { allowStatelessTemp: Boolean(disableTools) });

  let effectiveApiKey = resolveRuntimeApiKey(agent);
  let effectiveBaseUrl = (agent.baseUrl || '').trim();
  let effectiveModel = (agent.model || '').trim();

  if (!effectiveApiKey && Array.isArray(allAgents)) {
    const geminiDonor = allAgents.find(a => a.adapter === 'gemini_api' && resolveRuntimeApiKey(a));
    const openAiDonor = findSharedApiDonor(allAgents, agent.id);
    if (geminiDonor) {
      effectiveApiKey = resolveRuntimeApiKey(geminiDonor);
      effectiveBaseUrl = '';
      effectiveModel = effectiveModel || geminiDonor.model || '';
    } else if (openAiDonor) {
      effectiveApiKey = openAiDonor.apiKey.trim();
      effectiveBaseUrl = (
        openAiDonor.baseUrl ||
        (openAiDonor.id.includes('deepseek') ? 'https://api.deepseek.com/v1' : 'https://api.openai.com/v1')
      ).trim();
      effectiveModel = effectiveModel || openAiDonor.model || '';
    }
  }

  if (effectiveBaseUrl) {
    await validateAndResolveApiUrl(effectiveBaseUrl);
  }

  if (abortSignal?.aborted) {
    return { aborted: true };
  }

  return new Promise((resolve, reject) => {
    const child = spawn(pythonExe, [bridgeScript], {
      cwd,
      windowsHide: true,
      env: {
        ...process.env,
        PYTHONIOENCODING: 'utf-8',
        ...(effectiveApiKey && !effectiveBaseUrl ? { GEMINI_API_KEY: effectiveApiKey } : {})
      },
      stdio: ['pipe', 'pipe', 'pipe']
    });

    let hadError = null;
    let sawDone = false;
    let stderrBuf = '';

    createLineReader(child.stdout, line => {
      try {
        const evt = JSON.parse(line);
        if (evt.type === 'session' && evt.sessionId) {
          callbacks.onSession?.(evt.sessionId);
        } else if (evt.type === 'delta' && evt.delta) {
          callbacks.onDelta?.(evt.delta);
        } else if (evt.type === 'thought' && evt.delta) {
          callbacks.onThought?.(evt.delta);
        } else if (evt.type === 'demote_to_thought') {
          callbacks.onDemoteToThought?.();
        } else if (evt.type === 'tool') {
          const argsObj = evt.args && typeof evt.args === 'object' ? evt.args : {};
          const rawWriteTarget =
            /create_file|edit_file|write/i.test(String(evt.name || ''))
              ? argsObj.Path || argsObj.path || argsObj.file_path || ''
              : '';
          const relW = extractSafeRelWritePath(cwd, rawWriteTarget);
          if (relW) callbacks.onWriteFile?.(relW);
          callbacks.onTool?.({ name: evt.name, detail: JSON.stringify(argsObj) });
        } else if (evt.type === 'done') {
          sawDone = true;
        } else if (evt.type === 'error') {
          hadError = evt.message || 'Antigravity SDK 调用出错';
        }
      } catch (_) {}
    });

    child.stderr.setEncoding('utf8');
    child.stderr.on('data', chunk => {
      stderrBuf += chunk;
    });

    const life = bindManagedChild(child, abortSignal, {
      resolve,
      reject,
      onClose: (code, settleResolve, settleReject) => {
        if (hadError) return settleReject(new Error(hadError));
        if (code !== 0) {
          return settleReject(new Error(stderrBuf.trim() || `Antigravity 进程退出码: ${code}`));
        }
        if (!sawDone) {
          return settleReject(new Error(stderrBuf.trim() || 'Antigravity SDK 未返回正常完成终态事件'));
        }
        settleResolve({ aborted: false });
      }
    });

    if (!life.isAborted()) {
      const payload = JSON.stringify({
        prompt,
        systemPrompt: systemPrompt || agent.systemPrompt || '',
        workspaceDir: cwd,
        sessionId: sessionId || null,
        apiKey: effectiveApiKey,
        baseUrl: effectiveBaseUrl,
        model: effectiveModel,
        thinkingEffort: effectiveEffort,
        readOnly: Boolean(readOnly),
        allowTools: !disableTools,
        allowedLocalLlmPorts: Array.from(getAllowedLocalLlmPorts())
      });
      child.stdin.write(payload, 'utf8');
      child.stdin.end();
    }
  });
}

/**
 * 2. OpenAI Codex Local CLI Adapter (codex.exe exec --json / review, supports -i image attachments & native xhigh)
 */
async function runCodexCli({
  agent,
  prompt,
  attachments = [],
  workspaceDir,
  sessionId,
  thinkingEffort,
  readOnly,
  disableTools = false,
  useNativeDiffReview = false,
  abortSignal,
  callbacks
}) {
  const codexExe = agent.cliPath;
  if (!codexExe || !fs.existsSync(codexExe)) {
    throw new Error('未检测到本地 OpenAI Codex CLI (codex.exe)，请在 Agent 配置中检查路径或切换为 OpenAI API 模式。');
  }
  const cwd = requireValidWorkspaceDir(workspaceDir, { allowStatelessTemp: Boolean(disableTools && readOnly) });
  const imagePaths = (attachments || [])
    .map(a => (a && a.type === 'image' ? (a.frozenPath && fs.existsSync(a.frozenPath) ? a.frozenPath : a.path) : ''))
    .filter(p => p && fs.existsSync(p));
  const effectiveEffort = resolveEffectiveEffort(thinkingEffort, agent);
  // GPT-6.2 Astra / Sol 原生支持 low/medium/high/xhigh/max，仅将 minimal 映射为 low
  const codexEffort = effectiveEffort === 'minimal' ? 'low' : effectiveEffort;
  const finalPrompt = prependHintToPrompt(
    prompt,
    buildEffortAndSandboxHint('', Boolean(readOnly))
  );
  const runtimeKey = resolveRuntimeApiKey(agent);

  // If readOnly is enabled, avoid resuming a previous workspace-write session so sandbox mode is strictly enforced
  const usableSessionId = readOnly || useNativeDiffReview ? null : sessionId;
  const shouldUseNativeReview = Boolean(useNativeDiffReview && readOnly && !imagePaths.length);

  let args;
  let sendStdin = true;
  if (shouldUseNativeReview) {
    args = [
      'exec',
      'review',
      '--json',
      '--ephemeral',
      '--uncommitted',
      '-c',
      'sandbox_mode="read-only"',
      '-c',
      'approval_policy="never"'
    ];
    if (codexEffort) args.push('-c', `model_reasoning_effort="${codexEffort}"`);
    if (agent.model) args.push('-m', agent.model);
    sendStdin = false;
  } else if (usableSessionId) {
    args = ['exec', 'resume', '--json', '--skip-git-repo-check'];
    if (codexEffort) args.push('-c', `model_reasoning_effort="${codexEffort}"`);
    if (agent.model) args.push('-m', agent.model);
    for (const img of imagePaths) args.push('-i', img);
    args.push(usableSessionId, '-');
  } else {
    args = ['exec', '--json', '--skip-git-repo-check', '-s', readOnly ? 'read-only' : 'workspace-write', '-C', cwd];
    if (readOnly) args.push('-c', 'approval_policy="never"');
    if (codexEffort) args.push('-c', `model_reasoning_effort="${codexEffort}"`);
    if (agent.model) args.push('-m', agent.model);
    for (const img of imagePaths) args.push('-i', img);
    args.push('-');
  }

  if (abortSignal?.aborted) {
    return { aborted: true };
  }

  return new Promise((resolve, reject) => {
    const child = spawn(codexExe, args, {
      cwd,
      windowsHide: true,
      env: {
        ...process.env,
        ...(runtimeKey ? { OPENAI_API_KEY: runtimeKey } : {})
      },
      stdio: [sendStdin ? 'pipe' : 'ignore', 'pipe', 'pipe']
    });

    let turnStarted = false;
    let turnCompleted = false;
    let sawJsonProtocol = false;
    let fatalError = null;
    let emittedAnyText = false;
    let stderrBuf = '';

    createLineReader(child.stdout, line => {
      try {
        const evt = JSON.parse(line);
        sawJsonProtocol = true;
        if (evt.type === 'thread.started' && evt.thread_id) {
          if (!readOnly && !shouldUseNativeReview) {
            callbacks.onSession?.(evt.thread_id);
          }
        } else if (evt.type === 'turn.started') {
          turnStarted = true;
        } else if (evt.type === 'turn.completed') {
          turnCompleted = true;
        } else if (evt.type === 'turn.failed') {
          fatalError = evt.error?.message || JSON.stringify(evt.error || evt);
        } else if (evt.type === 'error') {
          fatalError = evt.message || JSON.stringify(evt);
        } else if ((evt.type === 'item.completed' || evt.type === 'item.updated' || evt.type === 'item.started') && evt.item) {
          const item = evt.item;
          if (item.type === 'agent_message' && evt.type === 'item.completed' && item.text) {
            if (item.phase === 'commentary') {
              callbacks.onThought?.(item.text + '\n\n');
            } else {
              if (emittedAnyText) callbacks.onDelta?.('\n\n');
              callbacks.onDelta?.(item.text);
              emittedAnyText = true;
            }
          } else if (item.type === 'reasoning' && evt.type === 'item.completed' && item.text) {
            callbacks.onThought?.(item.text + '\n');
          } else if (item.type === 'command_execution' && evt.type === 'item.started') {
            if (emittedAnyText) {
              callbacks.onDemoteToThought?.();
              emittedAnyText = false;
            }
            callbacks.onTool?.({ name: 'shell', detail: item.command || '执行终端命令' });
          } else if (item.type === 'file_change' && evt.type === 'item.completed') {
            if (emittedAnyText) {
              callbacks.onDemoteToThought?.();
              emittedAnyText = false;
            }
            if (Array.isArray(item.changes)) {
              for (const ch of item.changes) {
                const relW = extractSafeRelWritePath(cwd, ch?.path || ch?.file_path || '');
                if (relW) callbacks.onWriteFile?.(relW);
              }
            } else if (item.path) {
              const relW = extractSafeRelWritePath(cwd, item.path);
              if (relW) callbacks.onWriteFile?.(relW);
            }
            callbacks.onTool?.({ name: 'edit_file', detail: '修改工作区文件' });
          } else if (item.type === 'mcp_tool_call' && evt.type === 'item.started') {
            if (emittedAnyText) {
              callbacks.onDemoteToThought?.();
              emittedAnyText = false;
            }
            callbacks.onTool?.({ name: item.tool || 'mcp_tool', detail: item.server || '' });
          } else if (item.type === 'error' && turnStarted) {
            fatalError = item.message || fatalError;
          }
        }
      } catch (_) {}
    });

    child.stderr.setEncoding('utf8');
    child.stderr.on('data', chunk => {
      stderrBuf += chunk;
    });

    const life = bindManagedChild(child, abortSignal, {
      resolve,
      reject,
      onClose: (code, settleResolve, settleReject) => {
        // #21: NEVER ignore fatalError or non-zero exit just because partial text was already streamed!
        if (fatalError) return settleReject(new Error(fatalError));
        if (code !== 0) {
          const cleanErr = stderrBuf
            .split(/\r?\n/)
            .filter(l => !l.includes('Reading additional input from stdin'))
            .join('\n')
            .trim();
          return settleReject(new Error(cleanErr || `Codex CLI 异常退出 (退出码: ${code})`));
        }
        if (sawJsonProtocol && turnStarted && !turnCompleted) {
          return settleReject(new Error('Codex CLI 流未收到 turn.completed 终态事件即提前退出'));
        }
        settleResolve({ aborted: false });
      }
    });

    if (!life.isAborted() && sendStdin && child.stdin) {
      child.stdin.write(finalPrompt, 'utf8');
      child.stdin.end();
    }
  });
}

/**
 * 3. DeepSeek Harness Local CLI Adapter (direct Electron Node spawn)
 */
async function runDshCli({
  agent,
  allAgents,
  prompt,
  workspaceDir,
  sessionId,
  thinkingEffort,
  readOnly,
  disableTools = false,
  abortSignal,
  callbacks
}) {
  const dshCmd = agent.cliPath;
  if (!dshCmd || !fs.existsSync(dshCmd)) {
    throw new Error('未检测到 DeepSeek Harness CLI (dsh.cmd)，请在 Agent 配置中检查路径。');
  }
  const cwd = requireValidWorkspaceDir(workspaceDir, { allowStatelessTemp: Boolean(disableTools && readOnly) });
  const effectiveEffort = resolveEffectiveEffort(thinkingEffort, agent);
  const finalPrompt = prependHintToPrompt(prompt, buildEffortAndSandboxHint(effectiveEffort, Boolean(readOnly)));

  let effectiveKey = resolveRuntimeApiKey(agent);
  if (!effectiveKey && Array.isArray(allAgents)) {
    const dsDonor = allAgents.find(a => {
      if (!resolveRuntimeApiKey(a)) return false;
      const h = extractNormalizedHostname(a.baseUrl);
      return a.id.includes('deepseek') || (h && OFFICIAL_DEEPSEEK_HOSTS.has(h));
    });
    if (dsDonor) effectiveKey = resolveRuntimeApiKey(dsDonor);
  }

  const cliArgs = [
    '--profile',
    'headless',
    '--json',
    '--approval-policy',
    'never',
    '--permission-mode',
    readOnly ? 'read-only' : 'workspace-write'
  ];
  const safeSessionId =
    typeof sessionId === 'string' && /^[A-Za-z0-9._:-]{1,128}$/.test(sessionId.trim())
      ? sessionId.trim()
      : '';
  if (safeSessionId) {
    cliArgs.push('--session-id', safeSessionId);
  }
  cliArgs.push('-');

  const dshBinDir = path.dirname(dshCmd);
  const directDshExe = path.resolve(dshBinDir, '..', '..', '..', '..', 'DeepSeek Harness.exe');
  const directCliJs = path.resolve(
    dshBinDir,
    '..',
    '..',
    '..',
    'app.asar',
    'dsh',
    'node_modules',
    '@deepseek-ai',
    'dsh-desktop-host',
    'lib',
    'cli.js'
  );
  const canSpawnDirect = fs.existsSync(directDshExe) && fs.existsSync(directCliJs);
  if (!canSpawnDirect && /[&|<>^%!"\r\n]/.test(String(dshCmd || ''))) {
    throw new Error('DeepSeek Harness 启动路径包含非法 Shell 元字符，已安全拦截');
  }

  if (abortSignal?.aborted) {
    return { aborted: true };
  }

  return new Promise((resolve, reject) => {
    const child = canSpawnDirect
      ? spawn(directDshExe, ['--expose-internals', directCliJs, ...cliArgs], {
          cwd,
          windowsHide: true,
          env: {
            ...process.env,
            ELECTRON_RUN_AS_NODE: '1',
            ...(effectiveKey ? { DEEPSEEK_API_KEY: effectiveKey } : {})
          },
          stdio: ['pipe', 'pipe', 'pipe']
        })
      : spawn('cmd.exe', ['/d', '/s', '/c', `""${dshCmd}" ${cliArgs.map(a => (a.includes(' ') ? `"${a}"` : a)).join(' ')}"`], {
          cwd,
          windowsHide: true,
          windowsVerbatimArguments: true,
          env: {
            ...process.env,
            ...(effectiveKey ? { DEEPSEEK_API_KEY: effectiveKey } : {})
          },
          stdio: ['pipe', 'pipe', 'pipe']
        });

    let streamedDelta = false;
    let sawJsonProtocol = false;
    let sawFinalOk = false;
    let fatalError = null;
    let stderrBuf = '';

    createLineReader(child.stdout, line => {
      try {
        const evt = JSON.parse(line);
        sawJsonProtocol = true;
        if (evt.type === 'session' && evt.sessionId) {
          callbacks.onSession?.(evt.sessionId);
        } else if (evt.type === 'text' || evt.type === 'text_delta' || evt.type === 'delta') {
          const t = evt.delta || evt.text || '';
          if (t) {
            streamedDelta = true;
            callbacks.onDelta?.(t);
          }
        } else if (evt.type === 'thinking' || evt.type === 'reasoning_delta' || evt.type === 'thought') {
          const t = evt.delta || evt.text || '';
          if (t) callbacks.onThought?.(t);
        } else if (evt.type === 'tool_call' || evt.type === 'tool_start' || evt.phase === 'tool_start') {
          if (streamedDelta) {
            callbacks.onDemoteToThought?.();
            streamedDelta = false;
          }
          callbacks.onTool?.({ name: evt.toolName || evt.name || 'dsh_tool', detail: '' });
        } else if (evt.type === 'final') {
          if (evt.sessionId) callbacks.onSession?.(evt.sessionId);
          if (evt.reason?.kind === 'error') {
            fatalError = evt.reason.error?.message || 'DeepSeek Harness 执行失败';
          } else {
            sawFinalOk = true;
            if (evt.text && !streamedDelta) {
              callbacks.onDelta?.(evt.text);
              streamedDelta = true;
            }
          }
        } else if (evt.type === 'status' && evt.reason?.kind === 'error') {
          fatalError = evt.reason.error?.message || fatalError;
        }
      } catch (_) {}
    });

    child.stderr.setEncoding('utf8');
    child.stderr.on('data', chunk => {
      stderrBuf += chunk;
    });

    const life = bindManagedChild(child, abortSignal, {
      resolve,
      reject,
      onClose: (code, settleResolve, settleReject) => {
        // #21: Enforce protocol terminal state & exit code even when partial delta text was already emitted!
        if (fatalError) {
          if (fatalError.includes('MISSING_CREDENTIAL')) {
            return settleReject(
              new Error(
                'DeepSeek Harness 尚未配置 API Key。你可以在右上角「Agent 配置 -> DeepSeek Harness」填写 DeepSeek API Key，或运行 dsh web 配置凭证。'
              )
            );
          }
          return settleReject(new Error(fatalError));
        }
        if (code !== 0) {
          return settleReject(new Error(stderrBuf.trim() || `DeepSeek Harness 异常退出 (退出码: ${code})`));
        }
        if (sawJsonProtocol && !sawFinalOk) {
          return settleReject(new Error('DeepSeek Harness 流未收到正常 final 终态事件即提前结束'));
        }
        settleResolve({ aborted: false });
      }
    });

    if (!life.isAborted()) {
      child.stdin.write(finalPrompt, 'utf8');
      child.stdin.end();
    }
  });
}

/**
 * Non-destructively merge SuperTeams managed model entry into <workspace>/.codebuddy/models.json (#05).
 * Preserves ALL user-authored top-level fields, custom models, and availableModels order!
 */
function ensureCodeBuddyModelsJson(cwd, donor) {
  const cbDir = path.join(cwd, '.codebuddy');
  const modelsFile = path.join(cbDir, 'models.json');
  const donorKey = resolveRuntimeApiKey(donor);
  let baseUrl = (
    donor.baseUrl || (String(donor.id || '').includes('deepseek') ? 'https://api.deepseek.com/v1' : 'https://api.openai.com/v1')
  ).replace(/\/+$/, '');
  if (baseUrl === 'https://api.deepseek.com') baseUrl = 'https://api.deepseek.com/v1';
  const completionsUrl = baseUrl.endsWith('/chat/completions') ? baseUrl : `${baseUrl}/chat/completions`;
  const rawModelName = (donor.model || '').trim() || (baseUrl.includes('deepseek.com') ? 'deepseek-flash' : 'gpt-4o');
  const managedId = `superteams-${rawModelName.replace(/[^A-Za-z0-9._-]/g, '_')}`;

  let existingDoc = {};
  let rawExistingStr = '';
  if (fs.existsSync(modelsFile)) {
    rawExistingStr = fs.readFileSync(modelsFile, 'utf8');
    if (rawExistingStr.trim()) {
      try {
        const parsed = JSON.parse(rawExistingStr);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          existingDoc = parsed;
        }
      } catch (parseErr) {
        // Never overwrite a user's malformed hand-edited models.json!
        throw new Error(
          `工作区已存在自定义的 .codebuddy/models.json 但 JSON 格式有误 (${parseErr.message})；为保护您原有的配置，已取消自动写入。`
        );
      }
    }
  }

  const managedEntry = {
    id: managedId,
    model: rawModelName,
    name: `SuperTeams (${rawModelName})`,
    vendor: baseUrl.includes('deepseek') ? 'DeepSeek' : 'OpenAI',
    url: completionsUrl,
    apiKey: donorKey,
    maxInputTokens: 128000,
    maxOutputTokens: 8192,
    supportsToolCall: true,
    supportsImages: true,
    _managedBySuperTeams: true
  };

  const prevModels = Array.isArray(existingDoc.models) ? existingDoc.models : [];
  const nextModels = [];
  let replaced = false;
  for (const item of prevModels) {
    if (item && typeof item === 'object' && item.id === managedId) {
      nextModels.push({ ...item, ...managedEntry });
      replaced = true;
    } else {
      // Strictly preserve every user-configured model untouched!
      nextModels.push(item);
    }
  }
  if (!replaced) {
    nextModels.push(managedEntry);
  }

  const prevAvail = Array.isArray(existingDoc.availableModels) ? existingDoc.availableModels : null;
  let nextAvail;
  if (prevAvail) {
    nextAvail = prevAvail.includes(managedId) ? [...prevAvail] : [...prevAvail, managedId];
  } else {
    const existingIds = prevModels.map(m => m && m.id).filter(Boolean);
    nextAvail = Array.from(new Set([...existingIds, managedId]));
  }

  const mergedDoc = {
    ...existingDoc,
    models: nextModels,
    availableModels: nextAvail
  };

  const serialized = JSON.stringify(mergedDoc, null, 2);
  if (serialized !== rawExistingStr) {
    if (fs.existsSync(cbDir) && fs.lstatSync(cbDir).isSymbolicLink()) {
      throw new Error('安全沙箱拦截：工作区 .codebuddy 目录为符号链接，拒绝写入配置');
    }
    fs.mkdirSync(cbDir, { recursive: true });
    if (fs.existsSync(modelsFile) && fs.lstatSync(modelsFile).isSymbolicLink()) {
      throw new Error('安全沙箱拦截：工作区 .codebuddy/models.json 为符号链接，拒绝写入凭据');
    }
    const cbGitignore = path.join(cbDir, '.gitignore');
    if (!fs.existsSync(cbGitignore)) {
      try {
        fs.writeFileSync(cbGitignore, '*\n', 'utf8');
      } catch (_) {}
    }
    fs.writeFileSync(modelsFile, serialized, 'utf8');
  }
  return `custom-local:${managedId}`;
}

function findExistingManagedCodeBuddyModel(cwd) {
  const modelsFile = path.join(cwd, '.codebuddy', 'models.json');
  if (!fs.existsSync(modelsFile)) return '';
  try {
    const parsed = JSON.parse(fs.readFileSync(modelsFile, 'utf8'));
    const list = Array.isArray(parsed?.models) ? parsed.models : [];
    const managed = list.find(m => m && (m._managedBySuperTeams || String(m.id || '').startsWith('superteams-')));
    return managed?.id ? `custom-local:${managed.id}` : '';
  } catch (_) {
    return '';
  }
}

/**
 * 4. WorkBuddy Local CLI Adapter (supports native Tencent login AND headless .codebuddy/models.json auto-fallback!)
 */
async function runWorkBuddyCliOnce({
  cliScript,
  nodeExe,
  cwd,
  prompt,
  sessionId,
  modelArg,
  effortArg = '',
  readOnly = false,
  useProductConfig = true,
  abortSignal,
  callbacks
}) {
  const args = [cliScript, '-p', '--output-format', 'stream-json', '--include-partial-messages', '-y'];
  if (sessionId) args.push('--resume', sessionId);
  if (modelArg) args.push('--model', modelArg);
  if (effortArg) args.push('--effort', effortArg);
  if (readOnly) args.push('--disallowedTools', 'Write,Edit,MultiEdit,Bash,NotebookEdit');

  const wbProductJson = path.resolve(path.dirname(cliScript), '..', 'product.json');

  if (abortSignal?.aborted) {
    return { aborted: true };
  }

  return new Promise((resolve, reject) => {
    const child = spawn(nodeExe, args, {
      cwd,
      windowsHide: true,
      env: {
        ...process.env,
        CODEBUDDY_SKIP_GIT_BASH_CHECK: '1',
        ...(useProductConfig && fs.existsSync(wbProductJson) ? { ACC_PRODUCT_CONFIG_PATH: wbProductJson } : {})
      },
      stdio: ['pipe', 'pipe', 'pipe']
    });

    let streamedDelta = false;
    let assistantSnapshot = '';
    let sawJsonProtocol = false;
    let sawResultOk = false;
    let resultError = null;
    let stderrBuf = '';

    createLineReader(child.stdout, line => {
      try {
        const evt = JSON.parse(line);
        sawJsonProtocol = true;
        if (evt.session_id) {
          callbacks.onSession?.(evt.session_id);
        }
        if (evt.type === 'stream_event' && evt.event) {
          const inner = evt.event;
          if (inner.type === 'content_block_delta' && inner.delta) {
            if (inner.delta.type === 'text_delta' && inner.delta.text) {
              streamedDelta = true;
              callbacks.onDelta?.(inner.delta.text);
            } else if (inner.delta.type === 'thinking_delta' && inner.delta.thinking) {
              callbacks.onThought?.(inner.delta.thinking);
            }
          } else if (inner.type === 'content_block_start' && inner.content_block?.type === 'tool_use') {
            if (streamedDelta) {
              callbacks.onDemoteToThought?.();
              streamedDelta = false;
            }
            callbacks.onTool?.({ name: inner.content_block.name || 'tool', detail: '' });
          }
        } else if (evt.type === 'assistant' && Array.isArray(evt.message?.content)) {
          let txt = '';
          for (const block of evt.message.content) {
            if (block.type === 'text' && block.text) txt += block.text;
            if (block.type === 'tool_use') {
              const tName = block.name || 'tool';
              const inp = block.input && typeof block.input === 'object' ? block.input : {};
              if (/^(Write|Edit|MultiEdit|NotebookEdit)$/i.test(tName)) {
                const relW = extractSafeRelWritePath(cwd, inp.file_path || inp.notebook_path || inp.path || '');
                if (relW) callbacks.onWriteFile?.(relW);
              }
              callbacks.onTool?.({ name: tName, detail: JSON.stringify(inp) });
            }
          }
          if (txt && !txt.includes('Authentication required')) assistantSnapshot = txt;
        } else if (evt.type === 'result') {
          if (evt.is_error) {
            resultError =
              Array.isArray(evt.errors) && evt.errors.length
                ? evt.errors.join('; ')
                : evt.result || 'WorkBuddy CLI 返回错误';
          } else {
            sawResultOk = true;
            if (!streamedDelta) {
              const finalTxt = evt.result || assistantSnapshot;
              if (finalTxt) {
                callbacks.onDelta?.(finalTxt);
                streamedDelta = true;
              }
            }
          }
        }
      } catch (_) {}
    });

    child.stderr.setEncoding('utf8');
    child.stderr.on('data', chunk => {
      stderrBuf += chunk;
    });

    const life = bindManagedChild(child, abortSignal, {
      resolve,
      reject,
      onClose: (code, settleResolve, settleReject) => {
        if (!streamedDelta && assistantSnapshot) {
          callbacks.onDelta?.(assistantSnapshot);
          streamedDelta = true;
        }
        if (resultError) return settleReject(new Error(resultError));
        if (code !== 0) {
          return settleReject(new Error(stderrBuf.trim() || `WorkBuddy CLI 异常退出 (退出码: ${code})`));
        }
        if (sawJsonProtocol && !sawResultOk) {
          return settleReject(new Error('WorkBuddy CLI 流未收到正常 result 终态事件即提前结束'));
        }
        settleResolve({ aborted: false });
      }
    });

    if (!life.isAborted()) {
      child.stdin.write(prompt, 'utf8');
      child.stdin.end();
    }
  });
}

async function runWorkBuddyCli({
  agent,
  allAgents,
  envInfo,
  prompt,
  workspaceDir,
  sessionId,
  thinkingEffort,
  readOnly,
  disableTools = false,
  abortSignal,
  callbacks
}) {
  const cliScript = agent.cliPath;
  const nodeExe = agent.nodePath || envInfo?.nodeExe;
  if (!cliScript || !fs.existsSync(cliScript)) {
    throw new Error('未找到 WorkBuddy CLI 脚本 (codebuddy-lite-wb.mjs)，请在 Agent 配置中检查路径。');
  }
  if (!nodeExe || !fs.existsSync(nodeExe)) {
    throw new Error('未找到 Node.js 运行时，无法启动 WorkBuddy CLI。');
  }

  const cwd = requireValidWorkspaceDir(workspaceDir, { allowStatelessTemp: Boolean(disableTools && readOnly) });
  const effectiveEffort = resolveEffectiveEffort(thinkingEffort, agent);
  const finalPrompt = prependHintToPrompt(prompt, buildEffortAndSandboxHint(effectiveEffort, Boolean(readOnly)));

  // #05: Never overwrite user's existing .codebuddy/models.json during normal chat just because another agent has a shared donor key!
  // Only proactively provision our namespaced SuperTeams entry when the user explicitly configured an API key on WorkBuddy itself,
  // or reuse an already-provisioned SuperTeams managed entry without touching user models.
  const ownKey = resolveRuntimeApiKey(agent);
  const existingManagedArg = findExistingManagedCodeBuddyModel(cwd);
  if (ownKey || existingManagedArg) {
    const customModelArg = readOnly
      ? existingManagedArg
      : ownKey
      ? ensureCodeBuddyModelsJson(cwd, { ...agent, apiKey: ownKey })
      : existingManagedArg;
    if (customModelArg) {
      return runWorkBuddyCliOnce({
        cliScript,
        nodeExe,
        cwd,
        prompt: finalPrompt,
        sessionId,
        modelArg: customModelArg,
        effortArg: effectiveEffort,
        readOnly: Boolean(readOnly),
        useProductConfig: false,
        abortSignal,
        callbacks
      });
    }
  }

  // If a shared donor key exists and user hasn't explicitly configured a native WorkBuddy model, check if .codebuddy/models.json should be used as fallback
  try {
    return await runWorkBuddyCliOnce({
      cliScript,
      nodeExe,
      cwd,
      prompt: finalPrompt,
      sessionId,
      modelArg: agent.model || '',
      effortArg: effectiveEffort,
      readOnly: Boolean(readOnly),
      useProductConfig: true,
      abortSignal,
      callbacks
    });
  } catch (err) {
    const msg = err?.message || '';
    if (msg.includes('/login') || msg.includes('Authentication required')) {
      const donor = findSharedApiDonor(allAgents, agent.id);
      if (donor && !readOnly) {
        const customModelArg = ensureCodeBuddyModelsJson(cwd, donor);
        return runWorkBuddyCliOnce({
          cliScript,
          nodeExe,
          cwd,
          prompt: finalPrompt,
          sessionId: null,
          modelArg: customModelArg,
          effortArg: effectiveEffort,
          readOnly: Boolean(readOnly),
          useProductConfig: false,
          abortSignal,
          callbacks
        });
      }
      throw new Error(
        readOnly
          ? 'WorkBuddy CLI 尚未登录腾讯账号（当前会话处于「🔒 仅讨论只读」保护下，已阻止自动在工作区创建 .codebuddy 凭证文件；请先解锁运行一次或点击终端登录）。'
          : 'WorkBuddy CLI 尚未登录腾讯账号且无可用共享 Key。请点击「配置 -> 终端登录/配置」输入 /login，或填写 API Key。'
      );
    }
    throw err;
  }
}

/**
 * 5. Gemini Official CLI Adapter (gemini -p --output-format stream-json)
 */
async function runGeminiCli({
  agent,
  prompt,
  workspaceDir,
  thinkingEffort,
  readOnly,
  disableTools = false,
  abortSignal,
  callbacks
}) {
  if (readOnly && !supportsEnforcedReadOnly('gemini_cli', agent)) {
    throw new Error(
      `「${agent.name || agent.id || 'Gemini CLI'}」（Gemini CLI）不支持进程级强制只读沙箱隔离，无法保证工作区文件不被修改。当前请求处于「🔒 只读模式」，已阻止派发；请改用 Gemini 云端 API / Codex / Antigravity 或解锁只读模式。`
    );
  }
  const cliCmd = (agent.cliPath || 'gemini').trim();
  const cwd = requireValidWorkspaceDir(workspaceDir, { allowStatelessTemp: Boolean(disableTools && readOnly) });
  const effectiveEffort = resolveEffectiveEffort(thinkingEffort, agent);
  const finalPrompt = prependHintToPrompt(prompt, buildEffortAndSandboxHint(effectiveEffort, Boolean(readOnly)));
  const runtimeKey = resolveRuntimeApiKey(agent);

  if (abortSignal?.aborted) {
    return { aborted: true };
  }

  return new Promise((resolve, reject) => {
    // Pass prompt via stdin instead of argv + shell:true to eliminate cmd.exe command injection and 8191-char truncation!
    const safeModel = String(agent.model || '').trim().replace(/[^A-Za-z0-9._:/-]/g, '');
    const args = ['-p', '', '--output-format', 'json'];
    if (safeModel) args.push('-m', safeModel);

    const isBatchWrapper = process.platform === 'win32' && /\.(cmd|bat)$/i.test(cliCmd);
    const needsCmdLookup = process.platform === 'win32' && !path.isAbsolute(cliCmd) && !/\.exe$/i.test(cliCmd);
    const child =
      isBatchWrapper || needsCmdLookup
        ? spawn(
            'cmd.exe',
            ['/d', '/s', '/c', `""${cliCmd.replace(/"/g, '')}" ${args.map(a => `"${a}"`).join(' ')}"`],
            {
              cwd,
              windowsHide: true,
              windowsVerbatimArguments: true,
              env: {
                ...process.env,
                ...(runtimeKey ? { GEMINI_API_KEY: runtimeKey } : {})
              },
              stdio: ['pipe', 'pipe', 'pipe']
            }
          )
        : spawn(cliCmd, args, {
            cwd,
            windowsHide: true,
            env: {
              ...process.env,
              ...(runtimeKey ? { GEMINI_API_KEY: runtimeKey } : {})
            },
            stdio: ['pipe', 'pipe', 'pipe']
          });

    let outBuf = '';
    let errBuf = '';

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', d => (outBuf += d));
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', d => (errBuf += d));

    const life = bindManagedChild(child, abortSignal, {
      resolve,
      reject,
      onClose: (code, settleResolve, settleReject) => {
        const trimmedOut = outBuf.trim();
        let parsedErr = '';
        if (trimmedOut) {
          try {
            const parsed = JSON.parse(trimmedOut);
            if (parsed?.error) {
              parsedErr = parsed.error.message || JSON.stringify(parsed.error);
            }
            if (parsed?.response) {
              callbacks.onDelta?.(parsed.response);
            } else if (!parsedErr) {
              callbacks.onDelta?.(trimmedOut);
            }
          } catch (_) {
            callbacks.onDelta?.(trimmedOut);
          }
        }
        if (parsedErr) return settleReject(new Error(parsedErr));
        if (code !== 0) {
          return settleReject(new Error(errBuf.trim() || `Gemini CLI 异常退出 (退出码: ${code})`));
        }
        settleResolve({ aborted: false });
      }
    });

    if (!life.isAborted()) {
      writeStdinSafely(child, finalPrompt);
    }
  });
}

/**
 * 6. OpenAI-Compatible Streaming API Adapter (supports multimodal vision + DeepSeek R1 reasoning + Workspace R/W Tool Loop!)
 */
async function runOpenAiApi({
  agent,
  messages,
  systemPrompt,
  workspaceDir,
  thinkingEffort,
  readOnly,
  disableTools = false,
  abortSignal,
  callbacks
}) {
  const apiKey = resolveRuntimeApiKey(agent);
  let baseUrl = (agent.baseUrl || 'https://api.openai.com/v1').replace(/\/+$/, '');
  if (baseUrl === 'https://api.deepseek.com') {
    baseUrl = 'https://api.deepseek.com/v1';
  }
  const isLocalEndpoint = isLoopbackBaseUrl(baseUrl);

  if (!apiKey && !isLocalEndpoint) {
    throw new Error(`${agent.name} 尚未填写 API Key。请点击右上角「Agent 配置」填入 API Key（当前接口：${baseUrl}）。`);
  }

  const cwd = !disableTools && workspaceDir ? requireValidWorkspaceDir(workspaceDir) : '';
  const hasWorkspace = Boolean(cwd && !/^[\\/]{2}/.test(cwd));
  const isReadOnly = Boolean(readOnly);
  const { openAiTools } = hasWorkspace ? getWorkspaceToolSchemas(isReadOnly) : { openAiTools: [] };
  let toolsEnabled = hasWorkspace && openAiTools.length > 0;

  const wsCapabilityHint = hasWorkspace
    ? `【共享工作区直连工具已启用】当前绑定的本地工作区为 \`${cwd}\`。当讨论涉及项目文档（如 docs/API.md）、代码文件或目录结构时，请直接调用 \`list_workspace_files\` / \`read_workspace_file\` / \`search_workspace\` 获取真实内容，不要猜测或要求他人复制粘贴。${
        isReadOnly
          ? '当前处于「仅讨论(只读)」模式，禁止写文件。'
          : '当前允许改码：如需创建或修改文件，可直接调用 `write_workspace_file` 或 `edit_workspace_file` 落盘。'
      }`
    : '';

  const model = (agent.model || '').trim() || (baseUrl.includes('deepseek') ? 'deepseek-flash' : 'gpt-4o');
  const effectiveEffort = resolveEffectiveEffort(thinkingEffort, agent);
  const extraHint = buildEffortAndSandboxHint(effectiveEffort, isReadOnly);
  const apiMessages = [];
  const sys = [systemPrompt || agent.systemPrompt || '', wsCapabilityHint, extraHint].filter(Boolean).join('\n\n').trim();
  if (sys) {
    apiMessages.push({ role: 'system', content: sys });
  }

  for (const m of messages) {
    if (m.role === 'user' && Array.isArray(m.attachments) && m.attachments.length > 0) {
      const parts = [{ type: 'text', text: m.content || '请查看附件内容。' }];
      for (const att of m.attachments) {
        const info = readAttachmentForApi(att);
        if (!info) continue;
        if (info.kind === 'image' && !baseUrl.includes('deepseek.com')) {
          parts.push({ type: 'image_url', image_url: { url: info.dataUrl } });
        } else if (info.kind === 'text') {
          parts.push({ type: 'text', text: `\n\n[附件文件: ${info.name} (${info.path})]\n\`\`\`\n${info.text}\n\`\`\`` });
        } else if (info.kind === 'missing' || info.kind === 'tampered') {
          parts.push({ type: 'text', text: `\n\n${info.notice}` });
        } else {
          parts.push({ type: 'text', text: `\n\n[附件路径: ${info.path}]` });
        }
      }
      apiMessages.push({ role: 'user', content: parts.length === 1 ? parts[0].text : parts });
    } else {
      apiMessages.push({ role: m.role, content: m.content });
    }
  }

  const headers = { 'Content-Type': 'application/json' };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

  const supportsReasoningEffort = /^(o1|o3|o4|gpt-5|gpt-6|deepseek-reasoner|deepseek-r1|qwq)/i.test(model);
  const supportsXhigh = /^gpt-6\.2/i.test(model);
  const mappedOpenAiEffort =
    effectiveEffort === 'xhigh'
      ? supportsXhigh
        ? 'xhigh'
        : 'high'
      : effectiveEffort === 'minimal'
      ? 'low'
      : effectiveEffort;
  let useReasoningParam = Boolean(effectiveEffort && supportsReasoningEffort);

  const MAX_TOOL_ROUNDS = 8;
  try {
  for (let round = 0; round <= MAX_TOOL_ROUNDS; round++) {
    if (abortSignal?.aborted) return { aborted: true };

    const buildReqBody = () => {
      const b = { model, messages: apiMessages, stream: true };
      if (toolsEnabled && round < MAX_TOOL_ROUNDS) b.tools = openAiTools;
      if (useReasoningParam) b.reasoning_effort = mappedOpenAiEffort;
      return b;
    };

    let resp = await safeFetch(`${baseUrl}/chat/completions`, {
      method: 'POST',
      headers,
      body: JSON.stringify(buildReqBody()),
      signal: abortSignal
    });

    if (!resp.ok && useReasoningParam && (resp.status === 400 || resp.status === 422)) {
      try { await resp.body?.cancel?.(); } catch (_) {}
      useReasoningParam = false;
      resp = await safeFetch(`${baseUrl}/chat/completions`, {
        method: 'POST',
        headers,
        body: JSON.stringify(buildReqBody()),
        signal: abortSignal
      });
    }

    if (!resp.ok && toolsEnabled && round === 0 && (resp.status === 400 || resp.status === 422 || resp.status === 501)) {
      try { await resp.body?.cancel?.(); } catch (_) {}
      // Graceful fallback for plain chat models / relays that do not support Function Calling
      toolsEnabled = false;
      resp = await safeFetch(`${baseUrl}/chat/completions`, {
        method: 'POST',
        headers,
        body: JSON.stringify(buildReqBody()),
        signal: abortSignal
      });
    }

    if (!resp.ok) {
      const errText = await resp.text().catch(() => '');
      throw new Error(`API 请求失败 (${resp.status}): ${errText.slice(0, 400) || resp.statusText}`);
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';
    let stepText = '';
    let stepReasoning = '';
    let sawDoneMarker = false;
    let sawValidChoice = false;
    let finishReason = null;
    let streamError = null;
    let malformedSseJson = false;
    let rawNonSseLines = '';
    const toolCallsByIdx = new Map();

    const consumeSseLine = rawLine => {
      const line = rawLine.trim();
      if (!line || line.startsWith(':')) return;
      if (!line.startsWith('data:')) {
        if (rawNonSseLines.length < 4096) rawNonSseLines += line + '\n';
        return;
      }
      const dataStr = line.slice(5).trim();
      if (!dataStr) return;
      if (dataStr === '[DONE]') {
        sawDoneMarker = true;
        return;
      }
      try {
        const chunk = JSON.parse(dataStr);
        if (chunk?.error) {
          streamError =
            typeof chunk.error === 'string'
              ? chunk.error
              : chunk.error.message || chunk.error.code || JSON.stringify(chunk.error);
          return;
        }
        if (Array.isArray(chunk?.choices) && chunk.choices.length > 0) {
          sawValidChoice = true;
          const choice = chunk.choices[0];
          if (choice?.error) {
            streamError = choice.error.message || JSON.stringify(choice.error);
            return;
          }
          if (choice?.finish_reason) {
            finishReason = choice.finish_reason;
          }
          const delta = choice?.delta || choice?.message;
          if (!delta) return;
          if (delta.reasoning_content) {
            stepReasoning += delta.reasoning_content;
            callbacks.onThought?.(delta.reasoning_content);
          }
          if (delta.content) {
            stepText += delta.content;
            callbacks.onDelta?.(delta.content);
          }
          if (Array.isArray(delta.tool_calls)) {
            for (const tc of delta.tool_calls) {
              const idx = typeof tc.index === 'number' ? tc.index : 0;
              if (!toolCallsByIdx.has(idx)) {
                toolCallsByIdx.set(idx, {
                  id: tc.id || `call_${round}_${idx}`,
                  name: '',
                  arguments: ''
                });
              }
              const entry = toolCallsByIdx.get(idx);
              if (tc.id) entry.id = tc.id;
              if (tc.function?.name) entry.name += tc.function.name;
              if (tc.function?.arguments && entry.arguments.length < 2 * 1024 * 1024) {
                entry.arguments += tc.function.arguments;
              }
            }
          }
        }
      } catch (_) {
        malformedSseJson = true;
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        buffer += decoder.decode();
        if (buffer.trim()) {
          for (const remLine of buffer.split(/\r?\n/)) {
            consumeSseLine(remLine);
          }
          buffer = '';
        }
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() || '';
      for (const rawLine of lines) {
        consumeSseLine(rawLine);
      }
    }

    // #22: Strictly validate stream errors, content filter blocks, and valid terminal state!
    if (!sawValidChoice && rawNonSseLines.trim()) {
      try {
        const plainObj = JSON.parse(rawNonSseLines.trim());
        if (plainObj?.error) {
          streamError =
            typeof plainObj.error === 'string'
              ? plainObj.error
              : plainObj.error.message || JSON.stringify(plainObj.error);
        } else if (Array.isArray(plainObj?.choices) && plainObj.choices[0]?.message) {
          sawValidChoice = true;
          finishReason = plainObj.choices[0].finish_reason || 'stop';
          const msgObj = plainObj.choices[0].message;
          if (msgObj.reasoning_content) {
            stepReasoning += msgObj.reasoning_content;
            callbacks.onThought?.(msgObj.reasoning_content);
          }
          if (msgObj.content) {
            stepText += msgObj.content;
            callbacks.onDelta?.(msgObj.content);
          }
          if (Array.isArray(msgObj.tool_calls)) {
            msgObj.tool_calls.forEach((tc, idx) => {
              toolCallsByIdx.set(idx, {
                id: tc.id || `call_${round}_${idx}`,
                name: tc.function?.name || '',
                arguments: tc.function?.arguments || '{}'
              });
            });
          }
        }
      } catch (_) {}
    }

    if (streamError) {
      throw new Error(`API 流式响应报错: ${streamError}`);
    }
    const validNormalFinishReasons = new Set(['stop', 'length', 'tool_calls', 'function_call']);
    if (finishReason && !validNormalFinishReasons.has(String(finishReason).toLowerCase())) {
      throw new Error(`API 响应因策略或异常终态中止 (finish_reason: ${finishReason})`);
    }
    if (malformedSseJson && !finishReason && !sawDoneMarker) {
      throw new Error('API 流式数据帧在传输途中损坏截断，未收到有效完成终态');
    }
    if (!sawValidChoice) {
      throw new Error('API 流式响应未返回任何有效模型候选内容 (empty stream / no choices)');
    }
    const hasMeaningfulPayload = Boolean(stepText || stepReasoning || toolCallsByIdx.size > 0);
    if (!finishReason && !sawDoneMarker) {
      throw new Error(
        hasMeaningfulPayload
          ? 'API 流式连接在回答中途意外中断，未收到完成终态标记（结果可能不完整）'
          : 'API 流式连接提前关闭，未收到任何有效响应内容或完成终态标记'
      );
    }

    const toolCallsList = Array.from(toolCallsByIdx.values())
      .filter(tc => tc.name)
      .slice(0, 12);
    if (!toolCallsList.length || !toolsEnabled || round >= MAX_TOOL_ROUNDS) {
      break;
    }

    if (stepText.trim()) {
      callbacks.onDemoteToThought?.();
    }

    const assistantTurnMsg = {
      role: 'assistant',
      content: stepText || null,
      tool_calls: toolCallsList.map(tc => ({
        id: tc.id,
        type: 'function',
        function: { name: tc.name, arguments: tc.arguments || '{}' }
      }))
    };
    if (stepReasoning) {
      assistantTurnMsg.reasoning_content = stepReasoning;
    }
    apiMessages.push(assistantTurnMsg);

    for (const tc of toolCallsList) {
      if (abortSignal?.aborted) {
        return { aborted: true };
      }
      const execRes = executeWorkspaceToolCall({
        name: tc.name,
        rawArgs: tc.arguments,
        workspaceDir: cwd,
        readOnly: isReadOnly,
        onWriteRelPath: rel => callbacks.onWriteFile?.(rel)
      });
      callbacks.onTool?.({ name: tc.name, detail: execRes.summary });
      apiMessages.push({
        role: 'tool',
        tool_call_id: tc.id,
        content: execRes.output
      });
    }
  }

  return { aborted: false };
  } catch (err) {
    if (abortSignal?.aborted || err?.name === 'AbortError') {
      return { aborted: true };
    }
    throw err;
  }
}

/**
 * 7. Official Google Gemini Streaming REST API Adapter (supports inlineData images/files + Workspace R/W Tool Loop!)
 */
async function runGeminiApi({
  agent,
  messages,
  systemPrompt,
  workspaceDir,
  thinkingEffort,
  readOnly,
  disableTools = false,
  abortSignal,
  callbacks
}) {
  const apiKey = resolveRuntimeApiKey(agent);
  if (!apiKey) {
    throw new Error(`${agent.name} 尚未填写 Gemini API Key。请点击右上角「Agent 配置」填入 API Key（或切换适配器为 OpenAI 兼容 API）。`);
  }

  const baseUrl = (agent.baseUrl || 'https://generativelanguage.googleapis.com/v1beta').replace(/\/+$/, '');
  const model = (agent.model || 'gemini-2.5-pro').trim().replace(/^models\//, '');
  const effectiveEffort = resolveEffectiveEffort(thinkingEffort, agent);
  const isReadOnly = Boolean(readOnly);
  const extraHint = buildEffortAndSandboxHint(effectiveEffort, isReadOnly);

  const cwd = !disableTools && workspaceDir ? requireValidWorkspaceDir(workspaceDir) : '';
  const hasWorkspace = Boolean(cwd && !/^[\\/]{2}/.test(cwd));
  const { geminiTools } = hasWorkspace ? getWorkspaceToolSchemas(isReadOnly) : { geminiTools: [] };
  let toolsEnabled = hasWorkspace && geminiTools.length > 0;

  const wsCapabilityHint = hasWorkspace
    ? `【共享工作区直连工具已启用】当前绑定的本地工作区为 \`${cwd}\`。请优先调用 \`list_workspace_files\` / \`read_workspace_file\` / \`search_workspace\` 查阅真实项目文件。${
        isReadOnly ? '当前处于只读讨论模式。' : '如需新建或修改代码文件，可直接调用 `write_workspace_file` 或 `edit_workspace_file`。'
      }`
    : '';

  const contents = messages.map(m => {
    const parts = [{ text: m.content || '' }];
    if (m.role === 'user' && Array.isArray(m.attachments)) {
      for (const att of m.attachments) {
        const info = readAttachmentForApi(att);
        if (!info) continue;
        if (info.kind === 'image') {
          parts.push({ inlineData: { mimeType: info.mimeType, data: info.base64 } });
        } else if (info.kind === 'text') {
          parts.push({ text: `\n\n[附件文件 ${info.name}]:\n${info.text}` });
        } else if (info.kind === 'missing' || info.kind === 'tampered') {
          parts.push({ text: `\n\n${info.notice}` });
        }
      }
    }
    return {
      role: m.role === 'assistant' ? 'model' : 'user',
      parts
    };
  });

  const sys = [systemPrompt || agent.systemPrompt || '', wsCapabilityHint, extraHint].filter(Boolean).join('\n\n').trim();
  const geminiBudgets = {
    minimal: /pro/i.test(model) ? 128 : 0,
    low: 1024,
    medium: 8192,
    high: 16384,
    xhigh: 24576
  };
  let useThinkingCfg = Boolean(effectiveEffort && Object.prototype.hasOwnProperty.call(geminiBudgets, effectiveEffort));

  const url = `${baseUrl}/models/${encodeURIComponent(model)}:streamGenerateContent?alt=sse`;
  const MAX_TOOL_ROUNDS = 8;
  const gemHeaders = {
    'Content-Type': 'application/json',
    'x-goog-api-key': apiKey
  };

  try {
  for (let round = 0; round <= MAX_TOOL_ROUNDS; round++) {
    if (abortSignal?.aborted) return { aborted: true };

    const buildGemBody = () => {
      const b = { contents };
      if (sys) b.systemInstruction = { parts: [{ text: sys }] };
      if (toolsEnabled && round < MAX_TOOL_ROUNDS) b.tools = geminiTools;
      if (useThinkingCfg) b.generationConfig = { thinkingConfig: { thinkingBudget: geminiBudgets[effectiveEffort] } };
      return b;
    };

    let resp = await safeFetch(url, {
      method: 'POST',
      headers: gemHeaders,
      body: JSON.stringify(buildGemBody()),
      signal: abortSignal
    });

    if (!resp.ok && useThinkingCfg && resp.status === 400) {
      try { await resp.body?.cancel?.(); } catch (_) {}
      useThinkingCfg = false;
      resp = await safeFetch(url, {
        method: 'POST',
        headers: gemHeaders,
        body: JSON.stringify(buildGemBody()),
        signal: abortSignal
      });
    }

    if (!resp.ok && toolsEnabled && round === 0 && resp.status === 400) {
      try { await resp.body?.cancel?.(); } catch (_) {}
      toolsEnabled = false;
      resp = await safeFetch(url, {
        method: 'POST',
        headers: gemHeaders,
        body: JSON.stringify(buildGemBody()),
        signal: abortSignal
      });
    }

    if (!resp.ok) {
      const errText = await resp.text().catch(() => '');
      throw new Error(`Gemini API 请求失败 (${resp.status}): ${errText.slice(0, 400) || resp.statusText}`);
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';
    let stepText = '';
    let stepThought = '';
    let streamError = null;
    let blockReason = null;
    let finishReason = null;
    let finishMessage = '';
    let sawAnyCandidate = false;
    let malformedGemJson = false;
    let rawNonSseLines = '';
    const modelParts = [];
    const fnCalls = [];

    const consumeGemLine = rawLine => {
      const line = rawLine.trim();
      if (!line || line.startsWith(':')) return;
      if (!line.startsWith('data:')) {
        if (rawNonSseLines.length < 4096) rawNonSseLines += line + '\n';
        return;
      }
      const dataStr = line.slice(5).trim();
      if (!dataStr || dataStr === '[DONE]') return;
      try {
        const chunk = JSON.parse(dataStr);
        if (chunk?.error) {
          streamError =
            typeof chunk.error === 'string'
              ? chunk.error
              : chunk.error.message || chunk.error.status || JSON.stringify(chunk.error);
          return;
        }
        if (chunk?.promptFeedback?.blockReason) {
          blockReason = chunk.promptFeedback.blockReason;
          finishMessage = chunk.promptFeedback.blockReasonMessage || finishMessage;
          return;
        }
        if (Array.isArray(chunk?.candidates) && chunk.candidates.length > 0) {
          sawAnyCandidate = true;
          const cand = chunk.candidates[0];
          if (cand?.finishReason) finishReason = cand.finishReason;
          if (cand?.finishMessage) finishMessage = cand.finishMessage;
          const parts = cand?.content?.parts || [];
          for (const part of parts) {
            modelParts.push(part);
            if (part.thought && part.text) {
              stepThought += part.text;
              callbacks.onThought?.(part.text);
            } else if (part.functionCall && part.functionCall.name) {
              fnCalls.push(part.functionCall);
            } else if (part.text) {
              stepText += part.text;
              callbacks.onDelta?.(part.text);
            }
          }
        }
      } catch (_) {
        malformedGemJson = true;
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        buffer += decoder.decode();
        if (buffer.trim()) {
          for (const remLine of buffer.split(/\r?\n/)) {
            consumeGemLine(remLine);
          }
          buffer = '';
        }
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() || '';
      for (const rawLine of lines) {
        consumeGemLine(rawLine);
      }
    }

    // #22: Validate Gemini stream errors, promptFeedback blocks, safety finishReasons, and missing terminal state!
    if (!sawAnyCandidate && rawNonSseLines.trim()) {
      try {
        const plainObj = JSON.parse(rawNonSseLines.trim());
        const firstItem = Array.isArray(plainObj) ? plainObj[0] : plainObj;
        if (firstItem?.error) {
          streamError = firstItem.error.message || JSON.stringify(firstItem.error);
        } else if (firstItem?.promptFeedback?.blockReason) {
          blockReason = firstItem.promptFeedback.blockReason;
          finishMessage = firstItem.promptFeedback.blockReasonMessage || '';
        }
      } catch (_) {}
    }

    if (streamError) {
      throw new Error(`Gemini 流式响应报错: ${streamError}`);
    }
    if (blockReason) {
      throw new Error(
        `Gemini 请求被上游安全策略拦截 (blockReason: ${blockReason}${finishMessage ? ' · ' + finishMessage : ''})`
      );
    }
    const blockedFinishReasons = new Set([
      'SAFETY',
      'RECITATION',
      'BLOCKLIST',
      'PROHIBITED_CONTENT',
      'SPII',
      'IMAGE_SAFETY',
      'MALFORMED_FUNCTION_CALL'
    ]);
    if (finishReason && blockedFinishReasons.has(String(finishReason).toUpperCase())) {
      throw new Error(
        `Gemini 生成被安全或格式策略中止 (finishReason: ${finishReason}${finishMessage ? ' · ' + finishMessage : ''})`
      );
    }
    if (!sawAnyCandidate) {
      throw new Error('Gemini 流式响应未返回任何有效候选内容 (empty candidates)');
    }
    if (malformedGemJson && !finishReason) {
      throw new Error('Gemini 流式数据帧在传输途中损坏截断，未收到有效终态');
    }
    const hasGemPayload = Boolean(stepText || stepThought || fnCalls.length > 0);
    if (!finishReason) {
      throw new Error(
        hasGemPayload
          ? 'Gemini 流式连接在回答中途意外中断，未收到终态标记 (missing finishReason)'
          : 'Gemini 流式连接提前中断，未收到任何有效内容或终态标记 (missing finishReason)'
      );
    }

    const cappedFnCalls = fnCalls.slice(0, 12);
    if (!cappedFnCalls.length || !toolsEnabled || round >= MAX_TOOL_ROUNDS) {
      break;
    }

    if (stepText.trim()) {
      callbacks.onDemoteToThought?.();
    }

    contents.push({ role: 'model', parts: modelParts });
    const responseParts = [];
    for (const fc of cappedFnCalls) {
      if (abortSignal?.aborted) {
        return { aborted: true };
      }
      const execRes = executeWorkspaceToolCall({
        name: fc.name,
        rawArgs: fc.args || {},
        workspaceDir: cwd,
        readOnly: isReadOnly,
        onWriteRelPath: rel => callbacks.onWriteFile?.(rel)
      });
      callbacks.onTool?.({ name: fc.name, detail: execRes.summary });
      responseParts.push({
        functionResponse: {
          name: fc.name,
          response: { result: execRes.output }
        }
      });
    }
    contents.push({ role: 'user', parts: responseParts });
  }

  return { aborted: false };
  } catch (err) {
    if (abortSignal?.aborted || err?.name === 'AbortError') {
      return { aborted: true };
    }
    throw err;
  }
}

/**
 * 8. Generic Custom CLI Adapter
 */
async function runCustomCli({
  agent,
  prompt,
  workspaceDir,
  thinkingEffort,
  readOnly,
  disableTools = false,
  abortSignal,
  callbacks
}) {
  if (readOnly && !supportsEnforcedReadOnly('custom_cli', agent)) {
    throw new Error(
      `「${agent.name || agent.id || 'Custom CLI'}」（自定义 CLI）未提供进程级强制只读沙箱隔离，无法保证工作区文件不被修改。当前请求处于「🔒 只读模式」，已阻止派发；请改用支持强制只读沙箱的成员或解锁只读模式。`
    );
  }
  const cmdTemplate = (agent.cliPath || '').trim();
  if (!cmdTemplate) {
    throw new Error(`${agent.name} 未设置启动命令，请在「Agent 配置」中填写可执行文件路径或命令。`);
  }
  const cwd = requireValidWorkspaceDir(workspaceDir, { allowStatelessTemp: Boolean(disableTools && readOnly) });
  const effectiveEffort = resolveEffectiveEffort(thinkingEffort, agent);
  const finalPrompt = prependHintToPrompt(prompt, buildEffortAndSandboxHint(effectiveEffort, Boolean(readOnly)));
  const extraArgs = (agent.customArgs || '').trim();
  const fullCmd = extraArgs ? `${cmdTemplate} ${extraArgs}` : cmdTemplate;

  if (abortSignal?.aborted) {
    return { aborted: true };
  }

  return new Promise((resolve, reject) => {
    const child = spawn(fullCmd, {
      cwd,
      shell: true,
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe']
    });

    let stderrBuf = '';

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', chunk => {
      callbacks.onDelta?.(chunk);
    });

    child.stderr.setEncoding('utf8');
    child.stderr.on('data', chunk => {
      stderrBuf += chunk;
    });

    const life = bindManagedChild(child, abortSignal, {
      resolve,
      reject,
      onClose: (code, settleResolve, settleReject) => {
        if (code !== 0) {
          return settleReject(new Error(stderrBuf.trim() || `自定义 CLI 异常退出 (退出码: ${code})`));
        }
        settleResolve({ aborted: false });
      }
    });

    if (!life.isAborted()) {
      child.stdin.write(finalPrompt, 'utf8');
      child.stdin.end();
    }
  });
}

function isStatefulCliAdapter(adapter) {
  return ['antigravity_sdk', 'antigravity_gemini', 'codex_cli', 'dsh_cli', 'workbuddy_cli', 'gemini_cli', 'custom_cli'].includes(adapter);
}

async function invokeAgentAdapter(params) {
  const { agent } = params;
  assertValidModelName(agent?.model);
  if (process.env.STAYY_EMBEDDED_DISABLE_CUSTOM_CLI === '1' && agent?.adapter === 'custom_cli') {
    throw new Error('内嵌安全模式禁止执行自定义任意 CLI 适配器 (custom_cli)');
  }

  const dispatch = effectiveParams => {
    switch (agent.adapter) {
      case 'antigravity_sdk':
      case 'antigravity_gemini':
        return runAntigravitySdk(effectiveParams);
      case 'codex_cli':
        return runCodexCli(effectiveParams);
      case 'dsh_cli':
        return runDshCli(effectiveParams);
      case 'workbuddy_cli':
        return runWorkBuddyCli(effectiveParams);
      case 'gemini_cli':
        return runGeminiCli(effectiveParams);
      case 'openai_api':
        return runOpenAiApi(effectiveParams);
      case 'gemini_api':
        return runGeminiApi(effectiveParams);
      case 'custom_cli':
        return runCustomCli(effectiveParams);
      default:
        throw new Error(`未知适配器类型: ${agent.adapter}`);
    }
  };

  if (!isStatefulCliAdapter(agent?.adapter)) {
    return dispatch(params);
  }

  const rawTimeoutSec = Number(params.cliTimeoutSec);
  const timeoutSec =
    Number.isFinite(rawTimeoutSec) && rawTimeoutSec > 0 ? Math.max(0.05, Math.min(3600, rawTimeoutSec)) : 240;
  const outerSignal = params.abortSignal || null;
  const combinedCtrl = new AbortController();
  let timedOut = false;
  const onOuterAbort = () => combinedCtrl.abort();

  if (outerSignal) {
    if (outerSignal.aborted) {
      combinedCtrl.abort();
    } else {
      outerSignal.addEventListener('abort', onOuterAbort, { once: true });
    }
  }

  const timer = setTimeout(() => {
    timedOut = true;
    combinedCtrl.abort();
  }, Math.round(timeoutSec * 1000));
  if (typeof timer.unref === 'function') timer.unref();

  try {
    const res = await dispatch({ ...params, abortSignal: combinedCtrl.signal });
    if (timedOut && !outerSignal?.aborted) {
      throw new Error(`${agent.name || agent.adapter} CLI 执行超时（>${timeoutSec}s），已中止子进程`);
    }
    return res;
  } finally {
    clearTimeout(timer);
    if (outerSignal) {
      outerSignal.removeEventListener('abort', onOuterAbort);
    }
  }
}

module.exports = {
  invokeAgentAdapter,
  isStatefulCliAdapter,
  requireValidWorkspaceDir,
  supportsEnforcedReadOnly,
  resolveRuntimeApiKey,
  isLoopbackBaseUrl,
  ensureCodeBuddyModelsJson,
  freezeAttachmentForHistory,
  readAttachmentForApi,
  isForbiddenIp,
  validateAndResolveApiUrl,
  safeFetch,
  assertValidModelName
};
