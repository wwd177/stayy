const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { pathToFileURL } = require('url');
const { execFileSync } = require('child_process');

function findFirstExisting(candidates) {
  for (const p of candidates) {
    if (p && fs.existsSync(p)) return p;
  }
  return '';
}

let cachedCodexExePath = null;

function discoverCodexExe(hintPath = '') {
  if (hintPath && fs.existsSync(hintPath)) {
    cachedCodexExePath = hintPath;
    return hintPath;
  }
  if (cachedCodexExePath !== null && (!cachedCodexExePath || fs.existsSync(cachedCodexExePath))) {
    return cachedCodexExePath;
  }

  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const directAlias = path.join(localAppData, 'Microsoft', 'WindowsApps', 'codex.exe');
  if (fs.existsSync(directAlias)) {
    cachedCodexExePath = directAlias;
    return directAlias;
  }

  // Fast pure-FS scan of WindowsApps\OpenAI.Codex_* BEFORE falling back to slow PowerShell (~800ms -> <2ms!)
  const winAppsRoot = path.join(process.env.ProgramFiles || 'C:\\Program Files', 'WindowsApps');
  try {
    if (fs.existsSync(winAppsRoot)) {
      const dirs = fs
        .readdirSync(winAppsRoot)
        .filter(d => d.startsWith('OpenAI.Codex_'))
        .sort()
        .reverse();
      for (const d of dirs) {
        const candidate = path.join(winAppsRoot, d, 'app', 'resources', 'codex.exe');
        if (fs.existsSync(candidate)) {
          cachedCodexExePath = candidate;
          return candidate;
        }
      }
    }
  } catch (_) {}

  try {
    const out = execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-Command',
        '(Get-AppxPackage -Name "OpenAI.Codex" | Sort-Object Version -Descending | Select-Object -First 1).InstallLocation'
      ],
      { encoding: 'utf8', timeout: 3500, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] }
    ).trim();
    if (out) {
      const candidate = path.join(out, 'app', 'resources', 'codex.exe');
      if (fs.existsSync(candidate)) {
        cachedCodexExePath = candidate;
        return candidate;
      }
    }
  } catch (_) {
    // ignore
  }
  cachedCodexExePath = '';
  return '';
}

function discoverLocalEnvironment(appRoot, savedCodexHint = '', allowedWorkspaceRoots = []) {
  const home = os.homedir();
  const localPrograms = path.join(process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'), 'Programs');

  const nodeExe = findFirstExisting([
    path.join(localPrograms, 'DeepSeek Harness', 'resources', 'runtime', 'primary-runtime', 'dependencies', 'node', 'bin', 'node.exe'),
    path.join(process.env.ProgramFiles || 'C:\\Program Files', 'nodejs', 'node.exe')
  ]);

  const dshCmd = findFirstExisting([
    path.join(localPrograms, 'DeepSeek Harness', 'resources', 'runtime', 'cli', 'bin', 'dsh.cmd'),
    path.join(home, '.dsh', 'bin', 'dsh.cmd')
  ]);

  const workbuddyMjs = findFirstExisting([
    path.join(localPrograms, 'WorkBuddy', 'resources', 'app.asar.unpacked', 'cli', 'dist', 'codebuddy-lite-wb.mjs'),
    path.join(localPrograms, 'WorkBuddy', 'resources', 'app.asar.unpacked', 'cli', 'bin', 'codebuddy')
  ]);

  const codexExe = discoverCodexExe(savedCodexHint);

  const venvPython = findFirstExisting([
    path.join(appRoot, '.venv', 'Scripts', 'python.exe'),
    path.join(localPrograms, 'DeepSeek Harness', 'resources', 'runtime', 'primary-runtime', 'dependencies', 'python', 'python.exe')
  ]);

  const agentApiBat = findFirstExisting([
    path.join(home, '.gemini', 'antigravity', 'bin', 'agentapi.bat')
  ]);

  const hasExplicitRoots = Array.isArray(allowedWorkspaceRoots) && allowedWorkspaceRoots.length > 0;
  let preferredWorkspace = '';
  if (hasExplicitRoots) {
    for (const rawRoot of allowedWorkspaceRoots) {
      const cleanRoot = String(rawRoot || '').trim();
      if (!cleanRoot || /^[\\/]{2}/.test(cleanRoot)) continue;
      try {
        const absRoot = path.resolve(cleanRoot);
        const lst = fs.lstatSync(absRoot);
        if (lst.isDirectory() && !lst.isSymbolicLink()) {
          preferredWorkspace = fs.realpathSync(absRoot);
          break;
        }
      } catch (_) {}
    }
  } else {
    preferredWorkspace = fs.existsSync('F:\\')
      ? 'F:\\SuperTeams'
      : path.join(home, '.gemini', 'antigravity', 'scratch');
    try {
      fs.mkdirSync(preferredWorkspace, { recursive: true });
    } catch (_) {}
  }

  return {
    nodeExe,
    dshCmd,
    workbuddyMjs,
    codexExe,
    venvPython,
    agentApiBat,
    defaultWorkspace: preferredWorkspace
  };
}

function createDefaultAgents(envInfo) {
  return [
    {
      id: 'antigravity',
      name: 'Antigravity',
      role: 'Google DeepMind 全栈研发 Agent',
      avatarText: 'AG',
      avatarBg: '#4f46e5',
      adapter: 'antigravity_sdk', // 'antigravity_sdk' | 'openai_api' | 'gemini_api' | 'custom_cli'
      enabled: true,
      cliPath: envInfo.venvPython,
      secondaryPath: envInfo.agentApiBat,
      model: '',
      apiKey: '',
      baseUrl: '',
      systemPrompt: '你是 Antigravity，Google DeepMind 设计的全能研发与行动派 Agent。擅长架构设计、写代码、排查问题与落地执行。回答简洁清晰、务实高效。'
    },
    {
      id: 'chatgpt',
      name: 'ChatGPT',
      role: 'OpenAI Codex / GPT 智能体',
      avatarText: 'GP',
      avatarBg: '#10a37f',
      adapter: envInfo.codexExe ? 'codex_cli' : 'openai_api',
      enabled: true,
      cliPath: envInfo.codexExe,
      model: '',
      apiKey: '',
      baseUrl: 'https://api.openai.com/v1',
      systemPrompt: '你是 ChatGPT (OpenAI Codex Agent)，擅长逻辑推演、方案评审、代码重构与多角度思考。'
    },
    {
      id: 'deepseek-harness',
      name: 'DeepSeek Harness',
      role: 'DeepSeek 插件化本地任务 Agent',
      avatarText: 'DS',
      avatarBg: '#2563eb',
      adapter: envInfo.dshCmd ? 'dsh_cli' : 'openai_api',
      enabled: true,
      cliPath: envInfo.dshCmd,
      model: 'deepseek-chat',
      apiKey: '',
      baseUrl: 'https://api.deepseek.com/v1',
      systemPrompt: '你是 DeepSeek Harness (DSH)，擅长深度推理、底层算法分析、仓库级代码检视与严谨拆解。'
    },
    {
      id: 'workbuddy',
      name: 'WorkBuddy',
      role: '腾讯桌面办公与工程协作 Agent',
      avatarText: 'WB',
      avatarBg: '#0ea5e9',
      adapter: envInfo.workbuddyMjs ? 'workbuddy_cli' : 'openai_api',
      enabled: true,
      cliPath: envInfo.workbuddyMjs,
      nodePath: envInfo.nodeExe,
      model: '',
      apiKey: '',
      baseUrl: '',
      systemPrompt: '你是腾讯 WorkBuddy 智能工作台 Agent，擅长办公自动化、文档梳理、项目管理与本地脚本执行。'
    },
    {
      id: 'gemini',
      name: 'Gemini',
      role: 'Google 多模态与长上下文专家',
      avatarText: 'GM',
      avatarBg: '#8b5cf6',
      adapter: 'gemini_api',
      enabled: true,
      cliPath: '',
      model: 'gemini-2.5-pro',
      apiKey: '',
      baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
      systemPrompt: '你是 Google Gemini，擅长创意发散、超长上下文综合分析、跨领域知识整合与清晰总结。'
    },
    {
      id: 'deepseek-api',
      name: 'DeepSeek API',
      role: 'DeepSeek 官方直连对话 / R1 推理',
      avatarText: 'R1',
      avatarBg: '#0284c7',
      adapter: 'openai_api',
      enabled: Boolean(process.env.DEEPSEEK_API_KEY),
      cliPath: '',
      model: 'deepseek-chat',
      apiKey: '',
      baseUrl: 'https://api.deepseek.com/v1',
      systemPrompt: '你是 DeepSeek 助手，回答直击本质、条理分明。'
    }
  ];
}

function createInitialChats(agents, defaultWorkspace) {
  const now = Date.now();
  const enabledIds = agents.filter(a => a.enabled).map(a => a.id);

  const chats = [
    {
      id: 'group-all',
      type: 'group',
      name: 'AI 全员作战群',
      pinned: true,
      memberIds: enabledIds,
      groupMode: 'roundtable', // 'roundtable' | 'broadcast' | 'mention_only'
      maxRounds: 2,
      workspaceDir: defaultWorkspace,
      unread: 0,
      updatedAt: now,
      announcement: '支持 @指定成员 或 @所有人；圆桌模式下未点名时将按序发言，且成员可通过 @队友 自动接力讨论。',
      messages: [
        {
          id: 'msg-welcome-group',
          role: 'system',
          content: '你已创建「AI 全员作战群」，成员包含 Antigravity、ChatGPT、DeepSeek Harness、WorkBuddy、Gemini。输入 @ 可点名指定 Agent，直接发消息可开启多 Agent 协作讨论。',
          timestamp: now
        }
      ],
      agentSessions: {},
      lastSeenIndex: {}
    }
  ];

  agents.forEach((agent, idx) => {
    chats.push({
      id: `dm-${agent.id}`,
      type: 'dm',
      agentId: agent.id,
      name: agent.name,
      pinned: false,
      workspaceDir: defaultWorkspace,
      unread: 0,
      updatedAt: now - (idx + 1) * 1000,
      messages: [
        {
          id: `msg-welcome-${agent.id}`,
          role: 'system',
          content: `现在可以开始与 ${agent.name} 私聊了（当前通道：${formatAdapterLabel(agent.adapter)}）。`,
          timestamp: now - (idx + 1) * 1000
        }
      ],
      agentSessions: {},
      lastSeenIndex: {}
    });
  });

  return chats;
}

function formatAdapterLabel(adapter) {
  const map = {
    antigravity_sdk: 'Antigravity 本地 SDK',
    antigravity_gemini: 'Antigravity 本地 SDK',
    codex_cli: 'OpenAI Codex 本地 CLI',
    dsh_cli: 'DeepSeek Harness 本地 CLI',
    workbuddy_cli: 'WorkBuddy 本地 CLI',
    gemini_cli: 'Google Gemini CLI',
    openai_api: 'OpenAI 兼容 API',
    gemini_api: 'Google Gemini API',
    custom_cli: '自定义命令行 CLI'
  };
  return map[adapter] || adapter;
}

function computeStateBodyDigest(stateWithoutDigest) {
  const clone = { ...stateWithoutDigest };
  delete clone._integritySha1;
  return crypto.createHash('sha1').update(JSON.stringify(clone)).digest('hex');
}

function deriveLocalVaultKey(dataDir) {
  const seed = `super-teams-vault-v1|${os.hostname()}|${os.userInfo().username}|${path.resolve(dataDir)}`;
  return crypto.createHash('sha256').update(seed).digest();
}

/**
 * Isolated encrypted credential store (#26).
 * Uses Electron safeStorage (OS DPAPI / Keychain) when available, with authenticated AES-256-GCM fallback in headless Node tests.
 * Chat state JSON & .bak files ONLY ever store opaque credentialRef strings and empty apiKey: ""!
 */
class CredentialVault {
  constructor(dataDir, safeStorage = null, options = {}) {
    this.dataDir = dataDir;
    this.vaultPath = path.join(dataDir, 'credentials.vault.json');
    this.safeStorage = safeStorage;
    this.masterKeyBuf =
      Buffer.isBuffer(options.masterKeyBuf) && options.masterKeyBuf.length === 32 ? options.masterKeyBuf : null;
    this.entries = {};
    this._load();
    this._verifyIntegrityFailClosed();
  }

  _canUseSafeStorage() {
    try {
      return Boolean(
        this.safeStorage &&
          typeof this.safeStorage.isEncryptionAvailable === 'function' &&
          this.safeStorage.isEncryptionAvailable()
      );
    } catch (_) {
      return false;
    }
  }

  _canUseDpapiMaster() {
    return Boolean(this.masterKeyBuf && this.masterKeyBuf.length === 32);
  }

  _load() {
    if (!fs.existsSync(this.vaultPath)) return;
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(this.vaultPath, 'utf8'));
    } catch (err) {
      throw new Error(`凭证库损坏，拒绝静默覆盖（Fail-Closed）: ${err?.message || String(err)}`);
    }
    if (parsed && typeof parsed.entries === 'object' && parsed.entries !== null) {
      this.entries = parsed.entries;
    }
  }

  _verifyIntegrityFailClosed() {
    const refs = Object.keys(this.entries);
    for (const ref of refs) {
      const item = this.entries[ref];
      if (!item || typeof item !== 'object') continue;
      if (item.scheme === 'stayy-dpapi-aes256gcm') {
        if (!this._canUseDpapiMaster()) {
          throw new Error('发现 DPAPI 托管加密密钥，但缺少主密钥句柄，拒绝打开凭证库 (Fail-Closed)');
        }
        const dec = this._decryptDpapiGcm(ref, item);
        if (!dec) {
          throw new Error(`DPAPI 托管条目 ${ref} 解密或认证标签校验失败，拒绝加载或覆盖凭证库`);
        }
      }
    }
  }

  _decryptDpapiGcm(credRef, item) {
    if (!this._canUseDpapiMaster() || !item?.iv || !item?.tag || !item?.payload) return '';
    try {
      const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        this.masterKeyBuf,
        Buffer.from(item.iv, 'base64')
      );
      decipher.setAAD(Buffer.from(`stayy-st-vault-v2|${credRef}`, 'utf8'));
      decipher.setAuthTag(Buffer.from(item.tag, 'base64'));
      const dec = Buffer.concat([
        decipher.update(Buffer.from(item.payload, 'base64')),
        decipher.final()
      ]);
      return dec.toString('utf8');
    } catch (_) {
      return '';
    }
  }

  _persist({ scrubBackup = false } = {}) {
    fs.mkdirSync(this.dataDir, { recursive: true });
    const tmp = `${this.vaultPath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    const bak = `${this.vaultPath}.bak`;
    const body = JSON.stringify({ version: 2, entries: this.entries }, null, 2);
    fs.writeFileSync(tmp, body, { encoding: 'utf8', mode: 0o600 });
    if (scrubBackup) {
      // Overwrite or remove .bak immediately on deletion so revoked ciphertexts never linger on disk
      try {
        fs.writeFileSync(bak, body, { encoding: 'utf8', mode: 0o600 });
      } catch (_) {
        try {
          if (fs.existsSync(bak)) fs.unlinkSync(bak);
        } catch (_2) {}
      }
    } else if (fs.existsSync(this.vaultPath)) {
      try {
        fs.copyFileSync(this.vaultPath, bak);
      } catch (_) {}
    }
    fs.renameSync(tmp, this.vaultPath);
  }

  setSecret(credRef, plainText) {
    const clean = String(plainText || '').trim();
    if (!credRef) return;
    if (!clean) {
      this.deleteSecret(credRef);
      return;
    }
    // Avoid rewriting credentials.vault.json on every 250ms chat autosave when the secret value is unchanged
    if (this.entries[credRef] && this.getSecret(credRef) === clean) {
      return;
    }
    if (this._canUseDpapiMaster()) {
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', this.masterKeyBuf, iv);
      cipher.setAAD(Buffer.from(`stayy-st-vault-v2|${credRef}`, 'utf8'));
      const enc = Buffer.concat([cipher.update(clean, 'utf8'), cipher.final()]);
      const tag = cipher.getAuthTag();
      this.entries[credRef] = {
        scheme: 'stayy-dpapi-aes256gcm',
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
        payload: enc.toString('base64'),
        updatedAt: Date.now()
      };
    } else if (this._canUseSafeStorage()) {
      const encBuf = this.safeStorage.encryptString(clean);
      this.entries[credRef] = {
        scheme: 'electron-safe-storage',
        payload: encBuf.toString('base64'),
        updatedAt: Date.now()
      };
    } else {
      const key = deriveLocalVaultKey(this.dataDir);
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const enc = Buffer.concat([cipher.update(clean, 'utf8'), cipher.final()]);
      const tag = cipher.getAuthTag();
      this.entries[credRef] = {
        scheme: 'aes-256-gcm',
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
        payload: enc.toString('base64'),
        updatedAt: Date.now()
      };
    }
    this._persist();
  }

  getSecret(credRef) {
    if (!credRef || !Object.prototype.hasOwnProperty.call(this.entries, credRef)) return '';
    const item = this.entries[credRef];
    if (!item || typeof item !== 'object' || !item.payload) return '';
    try {
      if (item.scheme === 'stayy-dpapi-aes256gcm') {
        return this._decryptDpapiGcm(credRef, item);
      }
      if (item.scheme === 'electron-safe-storage') {
        if (!this._canUseSafeStorage()) return '';
        return this.safeStorage.decryptString(Buffer.from(item.payload, 'base64')) || '';
      }
      if (item.scheme === 'aes-256-gcm' && item.iv && item.tag) {
        const key = deriveLocalVaultKey(this.dataDir);
        const decipher = crypto.createDecipheriv(
          'aes-256-gcm',
          key,
          Buffer.from(item.iv, 'base64')
        );
        decipher.setAuthTag(Buffer.from(item.tag, 'base64'));
        const dec = Buffer.concat([
          decipher.update(Buffer.from(item.payload, 'base64')),
          decipher.final()
        ]);
        return dec.toString('utf8');
      }
    } catch (_) {}
    return '';
  }

  deleteSecret(credRef) {
    if (credRef && Object.prototype.hasOwnProperty.call(this.entries, credRef)) {
      delete this.entries[credRef];
      try {
        this._persist({ scrubBackup: true });
      } catch (_) {}
    }
  }
}

function normalizeEndpointKey(rawUrl) {
  const txt = String(rawUrl || '').trim();
  if (!txt) return '';
  try {
    const parsed = new URL(txt);
    const normPath = (parsed.pathname || '/').replace(/\/+$/, '') || '/';
    return `${parsed.origin.toLowerCase()}${normPath}`;
  } catch (_) {
    return txt.toLowerCase().replace(/\/+$/, '');
  }
}

function isCopiedFromEnvSecret(rawKey) {
  const k = String(rawKey || '').trim();
  if (!k) return false;
  const envSecrets = [
    process.env.OPENAI_API_KEY,
    process.env.DEEPSEEK_API_KEY,
    process.env.GEMINI_API_KEY
  ]
    .map(v => String(v || '').trim())
    .filter(Boolean);
  return envSecrets.includes(k);
}

class AppStore {
  constructor(appRoot, dataDir, options = {}) {
    this.appRoot = appRoot;
    this.dataDir = dataDir;
    this.allowedWorkspaceRoots = Array.isArray(options.allowedWorkspaceRoots) ? options.allowedWorkspaceRoots : [];
    this.filePath = path.join(dataDir, 'agent-wechat-state.json');
    this.vault = new CredentialVault(dataDir, options.safeStorage || null, {
      masterKeyBuf: options.masterKeyBuf || null
    });
    let savedCodexHint = '';
    try {
      if (fs.existsSync(this.filePath)) {
        const peek = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
        const ag = Array.isArray(peek?.agents) ? peek.agents.find(a => a.adapter === 'codex_cli' && a.cliPath) : null;
        if (ag?.cliPath) savedCodexHint = ag.cliPath;
      }
    } catch (_) {}
    this.envInfo = discoverLocalEnvironment(appRoot, savedCodexHint, this.allowedWorkspaceRoots);
    this.state = null;
    this.saveTimer = null;
    this.load();
  }

  load() {
    fs.mkdirSync(this.dataDir, { recursive: true });
    // #15: Parse all intact candidates (including unique-named .<pid>.<hex>.tmp files) and select the latest complete
    // recovery point by (_saveSeq, _savedAt) so a fully written .tmp is NEVER overwritten after an interrupted rename!
    const tmpPattern = /^agent-wechat-state\.json(?:\.\d+\.[0-9a-f]+)?\.tmp$/i;
    const discoveredTmpPaths = [];
    try {
      for (const entryName of fs.readdirSync(this.dataDir)) {
        if (tmpPattern.test(entryName)) {
          discoveredTmpPaths.push(path.join(this.dataDir, entryName));
        }
      }
    } catch (_) {}
    const candidateSpecs = [
      { path: this.filePath, rank: 3 },
      ...discoveredTmpPaths.map(p => ({ path: p, rank: 2 })),
      { path: `${this.filePath}.bak`, rank: 1 }
    ];
    const validCandidates = [];

    for (const spec of candidateSpecs) {
      if (!fs.existsSync(spec.path)) continue;
      try {
        const rawText = fs.readFileSync(spec.path, 'utf8');
        const parsed = JSON.parse(rawText);
        if (!parsed || !Array.isArray(parsed.agents) || !Array.isArray(parsed.chats)) {
          continue;
        }
        // Verify optional integrity digest when present to distinguish complete recovery points from partial/tampered files
        if (typeof parsed._integritySha1 === 'string' && parsed._integritySha1) {
          const actualDigest = computeStateBodyDigest(parsed);
          if (actualDigest !== parsed._integritySha1) {
            console.warn(`Skipping state candidate with mismatched integrity digest: ${spec.path}`);
            continue;
          }
        }
        let mtimeMs = 0;
        try {
          mtimeMs = fs.statSync(spec.path).mtimeMs;
        } catch (_) {}
        validCandidates.push({
          path: spec.path,
          rank: spec.rank,
          seq: Number(parsed._saveSeq) || 0,
          savedAt: Number(parsed._savedAt) || mtimeMs,
          state: parsed
        });
      } catch (err) {
        console.error(`Failed to parse state file ${spec.path}:`, err.message || err);
      }
    }

    if (validCandidates.length > 0) {
      validCandidates.sort((a, b) => {
        if (b.seq !== a.seq) return b.seq - a.seq;
        if (b.savedAt !== a.savedAt) return b.savedAt - a.savedAt;
        return b.rank - a.rank;
      });
      const chosen = validCandidates[0];
      const primaryWasCorrupt = fs.existsSync(this.filePath) && !validCandidates.some(c => c.path === this.filePath);
      this.state = chosen.state;

      let saveOk = true;
      if (chosen.path !== this.filePath) {
        if (primaryWasCorrupt) {
          try {
            fs.renameSync(this.filePath, `${this.filePath}.corrupt-${Date.now()}`);
          } catch (_) {
            try {
              fs.unlinkSync(this.filePath);
            } catch (_2) {}
          }
        }
        this.hydrateAndMigrateCredentials();
        saveOk = this.saveSync();
      } else {
        const migratedSecrets = this.hydrateAndMigrateCredentials();
        if (migratedSecrets) {
          saveOk = this.saveSync();
        }
      }
      if (saveOk && discoveredTmpPaths.length > 0) {
        for (const staleTmp of discoveredTmpPaths) {
          try {
            if (fs.existsSync(staleTmp)) fs.unlinkSync(staleTmp);
          } catch (_) {}
        }
      }
      this.repairPathsIfNeeded();
      return;
    }

    const agents = createDefaultAgents(this.envInfo);
    const chats = createInitialChats(agents, this.envInfo.defaultWorkspace);
    this.state = {
      version: 1,
      userProfile: {
        name: '我',
        avatarText: '我',
        avatarBg: '#07c160'
      },
      settings: {
        defaultWorkspace: this.envInfo.defaultWorkspace,
        sendOnEnter: true, // Enter 发送, Shift+Enter 换行
        showReasoning: false, // 默认隐藏思考过程与工具步骤，保持聊天框清爽
        thinkingEffort: 'auto', // 'auto' | 'minimal' | 'low' | 'medium' | 'high' | 'xhigh'
        theme: 'glacial', // 'glacial' | 'alabaster' | 'obsidian'
        arenaMode: false,
        arenaSyncScroll: true,
        composerHeight: 176,
        promptTemplates: [
          {
            id: 'tpl-plan',
            title: '先出架构与拆解方案',
            content: '请先不要直接修改文件。先阅读当前工作区结构，给出清晰的架构方案、模块职责拆分、潜在风险与实施步骤，等我确认后再动手。'
          },
          {
            id: 'tpl-review',
            title: '交叉代码审查与挑刺',
            content: '请以资深架构师视角对上述方案/代码进行严苛审查：重点指出潜在 Bug、并发/边界漏洞、性能隐患及更优替代写法。'
          },
          {
            id: 'tpl-debate',
            title: '开启正反方交锋辩论',
            content: '请不要附和前面的观点！请明确指出前序发言中被忽略的盲区或反例，提出具有区分度的竞争性方案，并说明取舍依据。'
          },
          {
            id: 'tpl-fix',
            title: '最小改动定位并修复 Bug',
            content: '请定位该问题的根本原因（Root Cause），给出证据链，并用最小、最稳妥的代码改动完成修复与验证。'
          }
        ],
        autoScroll: true,
        cliTimeoutSec: 240
      },
      agents,
      chats
    };
    this.saveSync();
  }

  /**
   * Hydrate manual secrets from CredentialVault into runtime memory & scrub any legacy plaintext/env keys from state (#26).
   */
  hydrateAndMigrateCredentials() {
    if (!this.state || !Array.isArray(this.state.agents)) return false;
    let scrubbedLegacyPlaintext = false;
    for (const agent of this.state.agents) {
      if (!agent || !agent.id) continue;
      const legacyPlain = typeof agent.apiKey === 'string' ? agent.apiKey.trim() : '';
      const credRef = agent.credentialRef || `vault:agent:${agent.id}`;
      if (legacyPlain) {
        scrubbedLegacyPlaintext = true;
        if (isCopiedFromEnvSecret(legacyPlain)) {
          // Drop auto-copied environment variable secret; adapters read process.env on demand!
          agent.apiKey = '';
          agent.credentialRef = '';
        } else {
          this.vault.setSecret(credRef, legacyPlain);
          agent.credentialRef = credRef;
          agent.apiKey = legacyPlain;
        }
      } else if (agent.credentialRef) {
        const decrypted = this.vault.getSecret(agent.credentialRef);
        agent.apiKey = decrypted || '';
        if (!decrypted) {
          agent.credentialRef = '';
        }
      } else {
        agent.apiKey = '';
      }
    }
    return scrubbedLegacyPlaintext;
  }

  repairPathsIfNeeded() {
    if (!this.state) return;
    let mutated = false;

    // Clean up orphaned streaming=true messages: drop empty placeholders, mark partial replies as interrupted (#20)!
    if (Array.isArray(this.state.chats)) {
      for (const chat of this.state.chats) {
        if (!Array.isArray(chat.messages)) continue;
        const beforeLen = chat.messages.length;
        chat.messages = chat.messages.filter(m => {
          if (m.streaming) {
            m.streaming = false;
            mutated = true;
            if (!(m.content || '').trim() && !(m.thought || '').trim()) {
              return false; // drop empty zombie placeholder
            }
            m.interrupted = true;
            const interruptNotice = '*(⚠️ 上次会话意外中断，此回复未完整生成)*';
            if (!String(m.content || '').includes('上次会话意外中断')) {
              m.content = (m.content || '').trim()
                ? `${m.content.trim()}\n\n${interruptNotice}`
                : interruptNotice;
            }
          }
          if (Array.isArray(m.attachments)) {
            for (const att of m.attachments) {
              if (att && att.path) {
                if (!att.fileUrl) {
                  try {
                    att.fileUrl = pathToFileURL(att.path).href;
                  } catch (_) {}
                }
                if (att.previewDataUrl && fs.existsSync(att.path)) {
                  delete att.previewDataUrl;
                  mutated = true;
                }
              }
            }
          }
          return true;
        });
        if (chat.messages.length !== beforeLen) mutated = true;
      }
    }

    if (!this.state.settings.thinkingEffort) {
      this.state.settings.thinkingEffort = 'auto';
    }
    if (!Array.isArray(this.state.settings.promptTemplates) || !this.state.settings.promptTemplates.length) {
      this.state.settings.promptTemplates = [
        {
          id: 'tpl-plan',
          title: '先出架构与拆解方案',
          content: '请先不要直接修改文件。先阅读当前工作区结构，给出清晰的架构方案、模块职责拆分、潜在风险与实施步骤，等我确认后再动手。'
        },
        {
          id: 'tpl-review',
          title: '交叉代码审查与挑刺',
          content: '请以资深架构师视角对上述方案/代码进行严苛审查：重点指出潜在 Bug、并发/边界漏洞、性能隐患及更优替代写法。'
        },
        {
          id: 'tpl-debate',
          title: '开启正反方交锋辩论',
          content: '请不要附和前面的观点！请明确指出前序发言中被忽略的盲区或反例，提出具有区分度的竞争性方案，并说明取舍依据。'
        },
        {
          id: 'tpl-fix',
          title: '最小改动定位并修复 Bug',
          content: '请定位该问题的根本原因（Root Cause），给出证据链，并用最小、最稳妥的代码改动完成修复与验证。'
        }
      ];
    }

    if (!Array.isArray(this.state.agents)) return;
    for (const agent of this.state.agents) {
      if (agent.adapter === 'codex_cli' && (!agent.cliPath || !fs.existsSync(agent.cliPath))) {
        if (this.envInfo.codexExe) agent.cliPath = this.envInfo.codexExe;
      }
      if (agent.adapter === 'dsh_cli' && (!agent.cliPath || !fs.existsSync(agent.cliPath))) {
        if (this.envInfo.dshCmd) agent.cliPath = this.envInfo.dshCmd;
      }
      if (agent.adapter === 'workbuddy_cli') {
        if (!agent.cliPath || !fs.existsSync(agent.cliPath)) {
          if (this.envInfo.workbuddyMjs) agent.cliPath = this.envInfo.workbuddyMjs;
        }
        if (!agent.nodePath || !fs.existsSync(agent.nodePath)) {
          if (this.envInfo.nodeExe) agent.nodePath = this.envInfo.nodeExe;
        }
      }
      if ((agent.adapter === 'antigravity_sdk' || agent.adapter === 'antigravity_gemini') && (!agent.cliPath || !fs.existsSync(agent.cliPath))) {
        if (this.envInfo.venvPython) agent.cliPath = this.envInfo.venvPython;
      }
    }
    if (mutated) {
      this.saveSync();
    }
  }

  getState() {
    return this.state;
  }

  getEnvInfo() {
    return this.envInfo;
  }

  getAgent(agentId) {
    return this.state.agents.find(a => a.id === agentId);
  }

  getChat(chatId) {
    return this.state.chats.find(c => c.id === chatId);
  }

  scheduleSave(retryCount = 0) {
    if (this.saveTimer) clearTimeout(this.saveTimer);
    this.saveTimer = setTimeout(() => {
      this.saveTimer = null;
      const ok = this.saveSync();
      if (!ok && retryCount < 2) {
        this.scheduleSave(retryCount + 1);
      }
    }, retryCount > 0 ? 800 * retryCount : 250);
  }

  saveSync() {
    const tmp = `${this.filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    const bak = `${this.filePath}.bak`;
    try {
      fs.mkdirSync(this.dataDir, { recursive: true });
      const nextSeq = (Math.floor(Number(this.state._saveSeq)) || 0) + 1;
      const savedAt = Date.now();
      this.state._saveSeq = nextSeq;
      this.state._savedAt = savedAt;

      // #26: Sync manual secrets into encrypted CredentialVault and NEVER write plaintext apiKey into state JSON or .bak!
      const sanitizedAgents = (this.state.agents || []).map(ag => {
        const manualKey = typeof ag.apiKey === 'string' ? ag.apiKey.trim() : '';
        let credRef = ag.credentialRef || '';
        const normBase = String(ag.baseUrl || '').trim();
        let officialHost = '';
        if (normBase) {
          try {
            officialHost = (new URL(normBase).hostname || '').toLowerCase();
          } catch (_) {
            officialHost = '__invalid__';
          }
        }
        const isOfficialDefault =
          !normBase ||
          officialHost === 'api.openai.com' ||
          officialHost === 'api.deepseek.com' ||
          officialHost === 'generativelanguage.googleapis.com';
        const shouldStripEnvDuplicate = isOfficialDefault && isCopiedFromEnvSecret(manualKey) && !credRef;
        if (manualKey && !shouldStripEnvDuplicate) {
          credRef = `vault:agent:${ag.id}`;
          this.vault.setSecret(credRef, manualKey);
          ag.credentialRef = credRef;
        } else {
          if (credRef) this.vault.deleteSecret(credRef);
          credRef = '';
          ag.credentialRef = '';
        }
        return {
          ...ag,
          apiKey: '',
          credentialRef: credRef
        };
      });

      const diskObject = {
        ...this.state,
        _saveSeq: nextSeq,
        _savedAt: savedAt,
        agents: sanitizedAgents
      };
      delete diskObject._integritySha1;
      diskObject._integritySha1 = computeStateBodyDigest(diskObject);

      const payload = JSON.stringify(diskObject, null, 2);
      fs.writeFileSync(tmp, payload, 'utf8');
      if (fs.existsSync(this.filePath)) {
        try {
          // Ensure .bak is also scrubbed of ANY legacy non-empty plaintext apiKey on upgrade (#26)
          const prevRaw = fs.readFileSync(this.filePath, 'utf8');
          if (!/"apiKey"\s*:\s*"[^"]+"/.test(prevRaw)) {
            fs.copyFileSync(this.filePath, bak);
          } else {
            fs.writeFileSync(bak, payload, 'utf8');
          }
        } catch (_) {}
      }
      fs.renameSync(tmp, this.filePath);
      return true;
    } catch (err) {
      // Keep valid .tmp snapshot intact (with higher _saveSeq & valid _integritySha1) for recovery on next startup (#15)!
      console.error('Deferred state rename (will retry or recover from .tmp):', err.message || err);
      return false;
    }
  }

  upsertAgent(agentData) {
    if (agentData && typeof agentData.model === 'string' && agentData.model.trim()) {
      const m = agentData.model.trim();
      if (m.startsWith('-') || !/^[A-Za-z0-9._:/@-]{1,120}$/.test(m)) {
        throw new Error(`非法的模型名称格式: ${m.slice(0, 40)}`);
      }
    }
    const idx = agentData.id ? this.state.agents.findIndex(a => a.id === agentData.id) : -1;
    let targetId = agentData.id;
    let credentialMutated = false;

    if (idx >= 0) {
      const existing = this.state.agents[idx];
      const incomingKey = typeof agentData.apiKey === 'string' ? agentData.apiKey.trim() : '';
      const endpointChanged =
        typeof agentData.baseUrl === 'string' &&
        normalizeEndpointKey(agentData.baseUrl) !== normalizeEndpointKey(existing.baseUrl || '');
      let resolvedKey = existing.apiKey || '';
      if (agentData.clearApiKey) {
        resolvedKey = '';
      } else if (incomingKey) {
        resolvedKey = incomingKey;
      } else if (endpointChanged) {
        // Astra P0-4: Clear previous API key if origin OR pathname changed without supplying a new key
        resolvedKey = '';
      }
      credentialMutated = Boolean(
        agentData.clearApiKey || incomingKey || endpointChanged || resolvedKey !== (existing.apiKey || '')
      );
      const nextPatch = { ...agentData };
      delete nextPatch.clearApiKey;
      nextPatch.apiKey = resolvedKey;
      this.state.agents[idx] = { ...existing, ...nextPatch };
      targetId = existing.id;
    } else {
      const randSuffix = crypto.randomUUID ? crypto.randomUUID().slice(0, 8) : `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      targetId = agentData.id || `agent-${randSuffix}`;
      const initKey = agentData.clearApiKey ? '' : (agentData.apiKey || '').trim();
      credentialMutated = Boolean(initKey);
      const newAgent = {
        id: targetId,
        name: agentData.name || '新 Agent',
        role: agentData.role || '自定义智能体',
        avatarText: (agentData.avatarText || agentData.name || 'AI').slice(0, 2).toUpperCase(),
        avatarBg: agentData.avatarBg || '#6366f1',
        adapter: agentData.adapter || 'openai_api',
        enabled: agentData.enabled !== false,
        cliPath: agentData.cliPath || '',
        nodePath: agentData.nodePath || this.envInfo.nodeExe || '',
        model: agentData.model || '',
        apiKey: initKey,
        baseUrl:
          agentData.baseUrl ||
          ((agentData.adapter || 'openai_api') === 'gemini_api'
            ? 'https://generativelanguage.googleapis.com/v1beta'
            : 'https://api.openai.com/v1'),
        thinkingEffort: agentData.thinkingEffort || 'auto',
        customArgs: agentData.customArgs || '',
        systemPrompt: agentData.systemPrompt || ''
      };
      this.state.agents.push(newAgent);
      if (!this.state.chats.some(c => c.type === 'dm' && c.agentId === targetId)) {
        this.state.chats.push({
          id: `dm-${targetId}`,
          type: 'dm',
          agentId: targetId,
          name: newAgent.name,
          pinned: false,
          workspaceDir: this.state.settings.defaultWorkspace,
          unread: 0,
          updatedAt: Date.now(),
          messages: [
            {
              id: `msg-welcome-${targetId}`,
              role: 'system',
              content: `已添加 ${newAgent.name}，现在可以开始私聊，或将其拉入群聊。`,
              timestamp: Date.now()
            }
          ],
          agentSessions: {},
          lastSeenIndex: {}
        });
      }
    }

    // Sync DM chat display name & group-all membership consistently using targetId
    const updated = this.getAgent(targetId);
    if (updated) {
      const dm = this.state.chats.find(c => c.type === 'dm' && c.agentId === updated.id);
      if (dm) dm.name = updated.name;

      const allGroup = this.getChat('group-all');
      if (allGroup && Array.isArray(allGroup.memberIds)) {
        if (updated.enabled && !allGroup.memberIds.includes(updated.id)) {
          allGroup.memberIds.push(updated.id);
        } else if (!updated.enabled && allGroup.memberIds.includes(updated.id)) {
          allGroup.memberIds = allGroup.memberIds.filter(mid => mid !== updated.id);
        }
      }
    }

    if (credentialMutated) {
      if (this.saveTimer) {
        clearTimeout(this.saveTimer);
        this.saveTimer = null;
      }
      this.saveSync();
    } else {
      this.scheduleSave();
    }
    return this.state;
  }

  deleteAgent(agentId) {
    this.vault.deleteSecret(`vault:agent:${agentId}`);
    this.state.agents = this.state.agents.filter(a => a.id !== agentId);
    this.state.chats = this.state.chats.filter(c => !(c.type === 'dm' && c.agentId === agentId));
    for (const c of this.state.chats) {
      if (c.type === 'group' && Array.isArray(c.memberIds)) {
        c.memberIds = c.memberIds.filter(id => id !== agentId);
        if (c.leadAgentId === agentId) {
          c.leadAgentId = c.memberIds[0] || '';
        }
        if (c.reviewerAgentId === agentId) {
          c.reviewerAgentId = '';
        }
      }
      if (Array.isArray(c.tasks)) {
        for (const t of c.tasks) {
          if (t.assigneeId === agentId) t.assigneeId = '';
        }
      }
      if (c.agentSessions) delete c.agentSessions[agentId];
      if (c.lastSeenIndex) delete c.lastSeenIndex[agentId];
      if (c.pinboardSeenVer) delete c.pinboardSeenVer[agentId];
    }
    if (this.saveTimer) {
      clearTimeout(this.saveTimer);
      this.saveTimer = null;
    }
    this.saveSync();
    return this.state;
  }

  createGroup({
    name,
    memberIds,
    groupMode = 'roundtable',
    maxRounds = 2,
    workspaceDir,
    announcement = '',
    readOnly = false,
    pinboard = null,
    scenarioId = ''
  }) {
    const id = `group-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const now = Date.now();
    const safeMembers = Array.from(new Set(Array.isArray(memberIds) ? memberIds.filter(Boolean) : []));
    let cleanPinboard = null;
    if (pinboard && typeof pinboard === 'object' && typeof pinboard.content === 'string' && pinboard.content.trim()) {
      cleanPinboard = {
        version: Math.max(1, Number(pinboard.version) || 1),
        content: pinboard.content.trim().slice(0, 8000),
        updatedAt: now,
        updatedBy: String(pinboard.updatedBy || '场景预设').slice(0, 40)
      };
    }
    const chat = {
      id,
      type: 'group',
      name: name || `AI 讨论组 (${safeMembers.length})`,
      pinned: false,
      memberIds: safeMembers,
      groupMode,
      maxRounds: Number(maxRounds) || 2,
      workspaceDir: workspaceDir || this.state.settings.defaultWorkspace,
      readOnly: Boolean(readOnly),
      scenarioId: scenarioId ? String(scenarioId).slice(0, 40) : '',
      pinboard: cleanPinboard,
      tasks: [],
      unread: 0,
      updatedAt: now,
      announcement,
      messages: [
        {
          id: `msg-init-${id}`,
          role: 'system',
          content: `群聊「${name || 'AI 讨论组'}」已创建，共 ${safeMembers.length} 名 Agent 成员${
            cleanPinboard ? ' · 已挂载初始共享黑板契约' : ''
          }。`,
          timestamp: now
        }
      ],
      agentSessions: {},
      lastSeenIndex: {},
      pinboardSeenVer: {}
    };
    this.state.chats.unshift(chat);
    this.scheduleSave();
    return chat;
  }

  sanitizeTaskList(rawTasks) {
    if (!Array.isArray(rawTasks)) return [];
    const validStatuses = new Set(['todo', 'doing', 'done']);
    const out = [];
    for (const item of rawTasks.slice(0, 120)) {
      if (!item || typeof item !== 'object') continue;
      const title = String(item.title || '').trim().slice(0, 240);
      if (!title) continue;
      const status = validStatuses.has(item.status) ? item.status : 'todo';
      out.push({
        id:
          typeof item.id === 'string' && /^task-[A-Za-z0-9_-]+$/.test(item.id)
            ? item.id
            : `task-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        title,
        status,
        assigneeId: typeof item.assigneeId === 'string' ? item.assigneeId.slice(0, 64) : '',
        sourceMsgId: typeof item.sourceMsgId === 'string' ? item.sourceMsgId.slice(0, 80) : '',
        createdAt: Number(item.createdAt) || Date.now(),
        updatedAt: Number(item.updatedAt) || Date.now()
      });
    }
    return out;
  }

  upsertChatTask(chatId, taskInput = {}) {
    const chat = this.getChat(chatId);
    if (!chat) throw new Error('会话不存在');
    if (!Array.isArray(chat.tasks)) chat.tasks = [];
    const validStatuses = new Set(['todo', 'doing', 'done']);
    const now = Date.now();
    const existingIdx =
      typeof taskInput.id === 'string' ? chat.tasks.findIndex(t => t.id === taskInput.id) : -1;

    if (existingIdx >= 0) {
      const prev = chat.tasks[existingIdx];
      const nextTitle =
        taskInput.title !== undefined ? String(taskInput.title).trim().slice(0, 240) : prev.title;
      if (!nextTitle) throw new Error('待办标题不能为空');
      chat.tasks[existingIdx] = {
        ...prev,
        title: nextTitle,
        status: validStatuses.has(taskInput.status) ? taskInput.status : prev.status,
        assigneeId:
          taskInput.assigneeId !== undefined ? String(taskInput.assigneeId || '').slice(0, 64) : prev.assigneeId,
        updatedAt: now
      };
    } else {
      const title = String(taskInput.title || '').trim().slice(0, 240);
      if (!title) throw new Error('请输入待办任务内容');
      if (chat.tasks.length >= 120) {
        throw new Error('当前会话待办数量已达上限 (120 条)，请先清理已完成项');
      }
      chat.tasks.unshift({
        id: `task-${now}-${Math.random().toString(36).slice(2, 6)}`,
        title,
        status: validStatuses.has(taskInput.status) ? taskInput.status : 'todo',
        assigneeId: typeof taskInput.assigneeId === 'string' ? taskInput.assigneeId.slice(0, 64) : '',
        sourceMsgId: typeof taskInput.sourceMsgId === 'string' ? taskInput.sourceMsgId.slice(0, 80) : '',
        createdAt: now,
        updatedAt: now
      });
    }
    this.scheduleSave();
    return chat;
  }

  appendExtractedTasksBatch(chatId, rawItems = [], memberPool = []) {
    const chat = this.getChat(chatId);
    if (!chat) throw new Error('会话不存在');
    if (!Array.isArray(chat.tasks)) chat.tasks = [];
    const existingNormSet = new Set(chat.tasks.map(t => String(t.title || '').trim().toLowerCase()));
    const validMsgIds = new Set((chat.messages || []).map(m => m.id));
    const now = Date.now();
    let addedCount = 0;

    for (const item of rawItems) {
      if (chat.tasks.length >= 120 || addedCount >= 6) break;
      if (!item || typeof item !== 'object') continue;
      const title = String(item.title || '').trim().slice(0, 220);
      if (!title || existingNormSet.has(title.toLowerCase())) continue;
      existingNormSet.add(title.toLowerCase());

      let assigneeId = '';
      const rawAssignee = String(item.assignee || item.assigneeName || '').trim().toLowerCase();
      if (rawAssignee && Array.isArray(memberPool)) {
        const matched = memberPool.find(
          a => a && (a.name.toLowerCase() === rawAssignee || a.name.toLowerCase().includes(rawAssignee))
        );
        if (matched) assigneeId = matched.id;
      }
      const srcId = typeof item.sourceMsgId === 'string' && validMsgIds.has(item.sourceMsgId) ? item.sourceMsgId : '';
      chat.tasks.unshift({
        id: `task-${now}-${addedCount}-${Math.random().toString(36).slice(2, 6)}`,
        title,
        status: 'todo',
        assigneeId,
        sourceMsgId: srcId,
        createdAt: now,
        updatedAt: now
      });
      addedCount += 1;
    }

    if (addedCount > 0) {
      this.scheduleSave();
    }
    return { addedCount, tasks: chat.tasks };
  }

  deleteChatTask(chatId, taskId) {
    const chat = this.getChat(chatId);
    if (!chat) throw new Error('会话不存在');
    if (Array.isArray(chat.tasks)) {
      chat.tasks = chat.tasks.filter(t => t.id !== taskId);
      this.scheduleSave();
    }
    return chat;
  }

  toggleMessageStar(chatId, messageId) {
    const chat = this.getChat(chatId);
    if (!chat) throw new Error('会话不存在');
    const msg = (chat.messages || []).find(m => m.id === messageId && m.role !== 'system');
    if (!msg) throw new Error('目标消息不存在');
    msg.starred = !Boolean(msg.starred);
    this.scheduleSave();
    return { chat, starred: msg.starred };
  }

  forkChatFromMessage({ chatId, messageId = '', customName = '' }) {
    const srcChat = this.getChat(chatId);
    if (!srcChat) throw new Error('源会话不存在');

    const srcMessages = Array.isArray(srcChat.messages) ? srcChat.messages : [];
    let sliceEnd = srcMessages.length;
    let pivotMsgId = '';
    if (messageId) {
      const idx = srcMessages.findIndex(m => m.id === messageId);
      if (idx < 0) throw new Error('未找到指定的分叉节点消息');
      sliceEnd = idx + 1;
      pivotMsgId = messageId;
    } else if (srcMessages.length > 0) {
      pivotMsgId = srcMessages[srcMessages.length - 1].id;
    }

    const now = Date.now();
    const newChatId = `${srcChat.type === 'group' ? 'group' : 'fork'}-${now}-${Math.random().toString(36).slice(2, 6)}`;
    const msgIdMap = new Map();

    // Deep-clone messages up to branch point with fresh IDs and stripped snapshot revert handles (R-002 isolation)
    const clonedMessages = srcMessages.slice(0, sliceEnd).map((m, i) => {
      const freshId = `msg-fk-${now}-${i}-${Math.random().toString(36).slice(2, 5)}`;
      msgIdMap.set(m.id, freshId);
      const copy = JSON.parse(JSON.stringify(m));
      copy.id = freshId;
      copy.streaming = false;
      delete copy._runId;
      // Strip reversible snapshotId so forked branch cannot accidentally revert parent chat's snapshot
      if (copy.fileChanges) {
        delete copy.fileChanges;
      }
      return copy;
    });

    for (const m of clonedMessages) {
      if (m.quote && m.quote.messageId) {
        m.quote.messageId = msgIdMap.has(m.quote.messageId) ? msgIdMap.get(m.quote.messageId) : '';
      }
    }

    // Only carry over open tasks when branching from the latest head; mid-history forks start with a clean board to prevent future-task time-travel
    const isHeadFork = sliceEnd === srcMessages.length;
    const clonedTasks =
      isHeadFork && Array.isArray(srcChat.tasks)
        ? srcChat.tasks
            .filter(t => t.status !== 'done' && (!t.sourceMsgId || msgIdMap.has(t.sourceMsgId)))
            .map((t, idx) => ({
              ...JSON.parse(JSON.stringify(t)),
              id: `task-fk-${now}-${idx}-${Math.random().toString(36).slice(2, 5)}`,
              sourceMsgId: t.sourceMsgId && msgIdMap.has(t.sourceMsgId) ? msgIdMap.get(t.sourceMsgId) : ''
            }))
        : [];

    const clonedPinboard =
      srcChat.pinboard && srcChat.pinboard.content
        ? JSON.parse(JSON.stringify(srcChat.pinboard))
        : null;
    const clonedPinnedFiles = Array.isArray(srcChat.pinnedFiles) ? [...srcChat.pinnedFiles] : [];

    const baseName = String(customName || '').trim() || `${srcChat.name} · 分支`;
    clonedMessages.push({
      id: `msg-fork-sys-${now}`,
      role: 'system',
      content: `🌿 已从「${srcChat.name}」分叉出平行会话（继承 ${sliceEnd} 条历史上下文），可独立探索新方案且互不干扰。`,
      timestamp: now
    });

    const forkedChat =
      srcChat.type === 'group'
        ? {
            id: newChatId,
            type: 'group',
            name: baseName.slice(0, 60),
            pinned: false,
            memberIds: Array.isArray(srcChat.memberIds) ? [...srcChat.memberIds] : [],
            groupMode: srcChat.groupMode || 'dual_core',
            leadAgentId: srcChat.leadAgentId || '',
            reviewerAgentId: srcChat.reviewerAgentId || '',
            maxRounds: Number(srcChat.maxRounds) || 2,
            workspaceDir: srcChat.workspaceDir || this.state.settings.defaultWorkspace,
            readOnly: Boolean(srcChat.readOnly),
            pinboard: clonedPinboard,
            pinnedFiles: clonedPinnedFiles,
            tasks: clonedTasks,
            forkedFrom: {
              chatId: srcChat.id,
              chatName: srcChat.name,
              messageId: pivotMsgId,
              timestamp: now
            },
            unread: 0,
            updatedAt: now,
            announcement: srcChat.announcement || '',
            messages: clonedMessages,
            // Decouple CLI sessions completely so forked turns never mutate parent CLI session memory (R-002)
            agentSessions: {},
            lastSeenIndex: {},
            pinboardSeenVer: {}
          }
        : {
            id: newChatId,
            type: 'group',
            name: baseName.slice(0, 60),
            pinned: false,
            memberIds: srcChat.agentId ? [srcChat.agentId] : [],
            // Use roundtable (1 round) instead of mention_only when forking a DM so user doesn't have to @mention in a 1-on-1 branch!
            groupMode: 'roundtable',
            leadAgentId: srcChat.agentId || '',
            maxRounds: 1,
            workspaceDir: srcChat.workspaceDir || this.state.settings.defaultWorkspace,
            readOnly: Boolean(srcChat.readOnly),
            pinboard: clonedPinboard,
            pinnedFiles: clonedPinnedFiles,
            tasks: clonedTasks,
            forkedFrom: {
              chatId: srcChat.id,
              chatName: srcChat.name,
              messageId: pivotMsgId,
              timestamp: now
            },
            unread: 0,
            updatedAt: now,
            messages: clonedMessages,
            agentSessions: {},
            lastSeenIndex: {},
            pinboardSeenVer: {}
          };

    this.state.chats.unshift(forkedChat);
    this.scheduleSave();
    return forkedChat;
  }

  updateChat(chatId, patch = {}) {
    const chat = this.getChat(chatId);
    if (!chat) return null;
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
      throw new Error('非法的会话更新参数');
    }

    // Validate entire patch atomically before mutating chat state
    const staged = {};
    if (patch.name !== undefined) {
      if (typeof patch.name !== 'string' || !patch.name.trim()) throw new Error('会话名称必须为非空字符串');
      staged.name = patch.name.trim().slice(0, 80);
    }
    if (patch.pinned !== undefined) {
      if (typeof patch.pinned !== 'boolean') throw new Error('pinned 必须为布尔值');
      staged.pinned = patch.pinned;
    }
    if (patch.readOnly !== undefined) {
      if (typeof patch.readOnly !== 'boolean') throw new Error('readOnly 必须为布尔值');
      staged.readOnly = patch.readOnly;
    }
    if (patch.memberIds !== undefined) {
      if (!Array.isArray(patch.memberIds) || !patch.memberIds.every(id => typeof id === 'string')) {
        throw new Error('memberIds 必须为字符串数组');
      }
      const knownIds = new Set((this.state.agents || []).map(a => a.id));
      staged.memberIds = Array.from(new Set(patch.memberIds.filter(id => knownIds.has(id))));
    }
    if (patch.groupMode !== undefined) {
      const validModes = new Set(['dual_core', 'blind_debate', 'moderator', 'roundtable', 'parallel', 'mention_only']);
      if (typeof patch.groupMode !== 'string' || !validModes.has(patch.groupMode)) {
        throw new Error('非法的群聊调度模式');
      }
      staged.groupMode = patch.groupMode;
    }
    if (patch.leadAgentId !== undefined) {
      if (typeof patch.leadAgentId !== 'string') throw new Error('leadAgentId 必须为字符串');
      staged.leadAgentId = patch.leadAgentId;
    }
    if (patch.reviewerAgentId !== undefined) {
      if (typeof patch.reviewerAgentId !== 'string') throw new Error('reviewerAgentId 必须为字符串');
      staged.reviewerAgentId = patch.reviewerAgentId;
    }
    if (patch.maxRounds !== undefined) {
      const r = Number(patch.maxRounds);
      if (!Number.isFinite(r) || r < 1 || r > 4) throw new Error('maxRounds 必须为 1~4 之间的数字');
      staged.maxRounds = Math.round(r);
    }
    if (patch.workspaceDir !== undefined) {
      if (typeof patch.workspaceDir !== 'string') throw new Error('workspaceDir 必须为字符串');
      const nextWs = patch.workspaceDir.trim();
      staged.workspaceDir = nextWs;
      if (nextWs !== String(chat.workspaceDir || '').trim()) {
        // Reset stateful CLI session bindings when workspace changes so resume threads never leak across dirs
        staged.agentSessions = {};
        staged.lastSeenIndex = {};
        staged.pinboardSeenVer = {};
      }
    }
    if (patch.announcement !== undefined) {
      if (typeof patch.announcement !== 'string') throw new Error('announcement 必须为字符串');
      staged.announcement = patch.announcement.slice(0, 2000);
    }
    if (patch.unread !== undefined) {
      const u = Number(patch.unread);
      if (!Number.isFinite(u) || u < 0) throw new Error('unread 必须为非负数字');
      staged.unread = Math.floor(u);
    }
    if (patch.pinboard !== undefined) {
      if (patch.pinboard === null) {
        staged.pinboard = null;
      } else if (typeof patch.pinboard === 'object' && !Array.isArray(patch.pinboard) && typeof patch.pinboard.content === 'string') {
        const trimmedPb = patch.pinboard.content.trim().slice(0, 8000);
        staged.pinboard = trimmedPb
          ? {
              version: Math.max(1, Math.floor(Number(patch.pinboard.version) || 1)),
              content: trimmedPb,
              updatedAt: Number(patch.pinboard.updatedAt) || Date.now(),
              updatedBy: String(patch.pinboard.updatedBy || '用户').slice(0, 40)
            }
          : null;
      } else {
        throw new Error('非法的共享黑板结构');
      }
    }
    const nextTasks = patch.tasks !== undefined ? this.sanitizeTaskList(patch.tasks) : undefined;
    let nextPinnedFiles;
    if (patch.pinnedFiles !== undefined) {
      if (!Array.isArray(patch.pinnedFiles)) {
        throw new Error('pinnedFiles 必须为字符串数组');
      }
      const { isBlockedSensitiveRelPath } = require('./workspace_tools');
      const cleanedFiles = [];
      for (const rawRel of patch.pinnedFiles) {
        if (typeof rawRel !== 'string') continue;
        const norm = rawRel.trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
        if (!norm || norm.includes('..') || /^[A-Za-z]:/.test(norm) || isBlockedSensitiveRelPath(norm)) continue;
        if (!cleanedFiles.includes(norm)) cleanedFiles.push(norm);
        if (cleanedFiles.length >= 6) break;
      }
      nextPinnedFiles = cleanedFiles;
    }

    Object.assign(chat, staged);
    if (nextTasks !== undefined) {
      chat.tasks = nextTasks;
    }
    if (nextPinnedFiles !== undefined) {
      chat.pinnedFiles = nextPinnedFiles;
    }

    // Reconcile group role references if memberIds changed
    if (chat.type === 'group' && Array.isArray(chat.memberIds)) {
      const memberSet = new Set(chat.memberIds);
      if (chat.leadAgentId && !memberSet.has(chat.leadAgentId)) {
        chat.leadAgentId = chat.memberIds[0] || '';
      }
      if (chat.reviewerAgentId && !memberSet.has(chat.reviewerAgentId)) {
        chat.reviewerAgentId = '';
      }
    }

    this.scheduleSave();
    return chat;
  }

  clearCompletedTasks(chatId) {
    const chat = this.getChat(chatId);
    if (!chat) throw new Error('会话不存在');
    if (Array.isArray(chat.tasks)) {
      chat.tasks = chat.tasks.filter(t => t.status !== 'done');
      this.scheduleSave();
    }
    return chat;
  }

  deleteMessage(chatId, messageId) {
    const chat = this.getChat(chatId);
    if (!chat) return null;
    const msgs = Array.isArray(chat.messages) ? chat.messages : [];
    const delIdx = msgs.findIndex(m => m.id === messageId);
    if (delIdx < 0) return chat;
    if (msgs[delIdx]?.streaming) {
      throw new Error('该消息正在流式生成中，请先点击「停止生成」后再删除。');
    }
    chat.messages = msgs.filter(m => m.id !== messageId);
    if (Array.isArray(chat.tasks)) {
      for (const t of chat.tasks) {
        if (t.sourceMsgId === messageId) t.sourceMsgId = '';
      }
    }
    // Shift down & clamp stateful CLI lastSeenIndex cursors so subsequent turns never slice past chat.messages.length!
    if (chat.lastSeenIndex && typeof chat.lastSeenIndex === 'object') {
      const newLen = chat.messages.length;
      for (const aid of Object.keys(chat.lastSeenIndex)) {
        const prev = Number(chat.lastSeenIndex[aid]);
        if (Number.isFinite(prev)) {
          const shifted = prev > delIdx ? prev - 1 : prev;
          chat.lastSeenIndex[aid] = Math.max(0, Math.min(newLen, shifted));
        }
      }
    }
    this.scheduleSave();
    return chat;
  }

  deleteChat(chatId) {
    if (chatId === 'group-all') return this.state; // Keep primary group
    this.state.chats = this.state.chats.filter(c => c.id !== chatId);
    this.scheduleSave();
    return this.state;
  }

  clearChatMessages(chatId) {
    const chat = this.getChat(chatId);
    if (!chat) return null;
    chat.messages = [
      {
        id: `msg-clear-${Date.now()}`,
        role: 'system',
        content: '会话记录已清空，Agent 上下文已重置。',
        timestamp: Date.now()
      }
    ];
    chat.agentSessions = {};
    chat.lastSeenIndex = {};
    chat.pinboardSeenVer = {};
    chat.updatedAt = Date.now();
    this.scheduleSave();
    return chat;
  }

  updateSettings(patch) {
    const safePatch = { ...(patch || {}) };
    if (safePatch.theme !== undefined && !['glacial', 'alabaster', 'obsidian'].includes(safePatch.theme)) {
      safePatch.theme = 'glacial';
    }
    this.state.settings = { ...this.state.settings, ...safePatch };
    if (safePatch.userName) {
      this.state.userProfile.name = safePatch.userName;
    }
    this.scheduleSave();
    return this.state.settings;
  }
}

module.exports = { AppStore, CredentialVault, normalizeEndpointKey, formatAdapterLabel, discoverLocalEnvironment, discoverCodexExe };
