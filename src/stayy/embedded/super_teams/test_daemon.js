const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

const { AppStore, CredentialVault } = require('./store');
const { isForbiddenIp, validateAndResolveApiUrl, safeFetch, assertValidModelName } = require('./adapters');
const { scanWorkspaceState, finalizeTurnSnapshot, revertTurnSnapshot } = require('./snapshot_diff');
const { resolveSafeWorkspacePath } = require('./workspace_tools');
const { isSafeDirectoryNoReparse } = require('./local_bridge');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rmSafe(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch (_) {}
}

function requestJson(port, token, method, reqPath, bodyObj = null, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const bodyStr = bodyObj !== null ? JSON.stringify(bodyObj) : '';
    const hdrs = {
      Host: `127.0.0.1:${port}`,
      ...extraHeaders
    };
    if (token) hdrs.Authorization = `Bearer ${token}`;
    if (bodyObj !== null) {
      hdrs['Content-Type'] = 'application/json';
      hdrs['Content-Length'] = String(Buffer.byteLength(bodyStr, 'utf8'));
    }
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: reqPath,
        method,
        headers: hdrs,
        timeout: 8000
      },
      res => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch (_) {}
          resolve({ status: res.statusCode || 0, json, text });
        });
      }
    );
    req.on('error', reject);
    if (bodyStr) req.write(bodyStr, 'utf8');
    req.end();
  });
}

async function spawnTestDaemon({ dataDir, workspaceDir, masterKeyHex, bridgeToken }) {
  const daemonPath = path.join(__dirname, 'daemon.js');
  const child = spawn(process.execPath, [daemonPath], {
    cwd: __dirname,
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true
  });

  const stderrChunks = [];
  child.stderr.on('data', c => stderrChunks.push(c));

  const readyObj = await new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => {
      reject(new Error(`Daemon startup timeout: ${Buffer.concat(stderrChunks).toString('utf8')}`));
    }, 10000);
    child.on('exit', code => {
      clearTimeout(timer);
      reject(new Error(`Daemon exited early (${code}): ${Buffer.concat(stderrChunks).toString('utf8')}`));
    });
    child.stdout.on('data', chunk => {
      buf += chunk.toString('utf8');
      const idx = buf.indexOf('\n');
      if (idx >= 0) {
        clearTimeout(timer);
        const line = buf.slice(0, idx).trim();
        resolve(JSON.parse(line));
      }
    });
    child.stdin.write(
      JSON.stringify({
        vaultMasterKeyHex: masterKeyHex,
        bridgeToken,
        dataDir,
        appRoot: path.resolve(__dirname, '..', '..', '..', '..'),
        pythonExe: '',
        allowedWorkspaceRoots: [workspaceDir],
        allowedLocalLlmPorts: [11434, 1234]
      }) + '\n'
    );
    child.stdin.end();
  });

  return {
    child,
    port: readyObj.port,
    pid: readyObj.pid,
    instanceId: readyObj.instanceId,
    async close() {
      if (child.exitCode === null) {
        child.kill('SIGTERM');
        await new Promise(resolve => {
          const t = setTimeout(() => {
            try {
              child.kill('SIGKILL');
            } catch (_) {}
            resolve();
          }, 3000);
          child.once('exit', () => {
            clearTimeout(t);
            resolve();
          });
        });
      }
    }
  };
}

test('CredentialVault stayy-dpapi-aes256gcm roundtrip & fail-closed checks', () => {
  const dir = makeTempDir('st-vault-');
  try {
    const key1 = crypto.randomBytes(32);
    const v1 = new CredentialVault(dir, null, { masterKeyBuf: key1 });
    v1.setSecret('vault:agent:test-1', 'sk-secret-alpha-999');
    assert.equal(v1.getSecret('vault:agent:test-1'), 'sk-secret-alpha-999');

    const diskVault = JSON.parse(fs.readFileSync(path.join(dir, 'credentials.vault.json'), 'utf8'));
    assert.equal(diskVault.entries['vault:agent:test-1'].scheme, 'stayy-dpapi-aes256gcm');

    // Missing masterKeyBuf MUST Fail-Closed
    assert.throws(() => new CredentialVault(dir, null, {}), /Fail-Closed/);

    // Wrong masterKeyBuf MUST Fail-Closed
    const wrongKey = crypto.randomBytes(32);
    assert.throws(() => new CredentialVault(dir, null, { masterKeyBuf: wrongKey }), /解密或认证标签校验失败/);

    // Tampering credRef (AAD mismatch) MUST Fail-Closed
    const vTamper = JSON.parse(fs.readFileSync(path.join(dir, 'credentials.vault.json'), 'utf8'));
    vTamper.entries['vault:agent:other'] = vTamper.entries['vault:agent:test-1'];
    delete vTamper.entries['vault:agent:test-1'];
    fs.writeFileSync(path.join(dir, 'credentials.vault.json'), JSON.stringify(vTamper), 'utf8');
    assert.throws(() => new CredentialVault(dir, null, { masterKeyBuf: key1 }), /认证标签校验失败/);
  } finally {
    rmSafe(dir);
  }
});

test('SSRF & model validation block private IPs, redirects, and flag injection', async () => {
  assert.equal(isForbiddenIp('127.0.0.1'), true);
  assert.equal(isForbiddenIp('10.20.30.40'), true);
  assert.equal(isForbiddenIp('169.254.169.254'), true);
  assert.equal(isForbiddenIp('172.16.0.5'), true);
  assert.equal(isForbiddenIp('192.168.1.10'), true);
  assert.equal(isForbiddenIp('100.64.0.1'), true);
  assert.equal(isForbiddenIp('::1'), true);
  assert.equal(isForbiddenIp('::ffff:127.0.0.1'), true);
  assert.equal(isForbiddenIp('::ffff:7f00:1'), true);
  assert.equal(isForbiddenIp('fc00::1'), true);
  assert.equal(isForbiddenIp('fe80::1'), true);
  assert.equal(isForbiddenIp('8.8.8.8'), false);

  assert.throws(() => assertValidModelName('-oProxyCommand=calc'), /非法的模型名称/);
  assert.equal(assertValidModelName('deepseek-reasoner'), 'deepseek-reasoner');

  await assert.rejects(validateAndResolveApiUrl('http://api.openai.com/v1'), /禁止明文 HTTP/);
  await assert.rejects(validateAndResolveApiUrl('http://127.0.0.1:9999/v1'), /未授权本地端口/);
  const okLocal = await validateAndResolveApiUrl('http://127.0.0.1:11434/v1/chat', [11434]);
  assert.equal(okLocal.connectPort, 11434);

  // Spin temporary local server returning 302 redirect on allowed local port
  const redirSrv = http.createServer((_req, res) => {
    res.writeHead(302, { Location: 'https://169.254.169.254/latest' });
    res.end();
  });
  await new Promise(resolve => redirSrv.listen(0, '127.0.0.1', resolve));
  const rPort = redirSrv.address().port;
  try {
    await assert.rejects(
      safeFetch(`http://127.0.0.1:${rPort}/v1/chat`, {}, [rPort]),
      /禁止 API 请求跟随 HTTP 重定向/
    );
  } finally {
    redirSrv.close();
  }
});

test('Embedded daemon lifecycle: zero bridge.runtime.json, agent/chat CRUD, baseUrl change key clear, snapshot revert conflict', async () => {
  const root = makeTempDir('st-daemon-');
  const dataDir = path.join(root, 'data');
  const wsDir = path.join(root, 'ws');
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(wsDir, { recursive: true });
  const targetFile = path.join(wsDir, 'hello.txt');
  fs.writeFileSync(targetFile, 'original-v1\n', 'utf8');

  const masterKeyHex = crypto.randomBytes(32).toString('hex');
  const bridgeToken = crypto.randomBytes(24).toString('hex');
  const d = await spawnTestDaemon({ dataDir, workspaceDir: wsDir, masterKeyHex, bridgeToken });

  try {
    assert.equal(fs.existsSync(path.join(dataDir, 'bridge.runtime.json')), false, 'Must NEVER write bridge.runtime.json');

    // Auth & Origin checks
    const unauth = await requestJson(d.port, '', 'GET', '/api/v1/health');
    assert.equal(unauth.status, 401);
    const badOrigin = await requestJson(d.port, bridgeToken, 'GET', '/api/v1/health', null, { Origin: 'https://evil.com' });
    assert.equal(badOrigin.status, 403);
    const okHealth = await requestJson(d.port, bridgeToken, 'GET', '/api/v1/health');
    assert.equal(okHealth.status, 200);
    assert.equal(okHealth.json.version, '2.3.0-embedded');

    // Workspaces list
    const wsRes = await requestJson(d.port, bridgeToken, 'GET', '/api/v1/workspaces');
    assert.equal(wsRes.status, 200);
    assert.equal(wsRes.json.workspaces.length, 1);
    const wsId = wsRes.json.workspaces[0].id;

    // Create group with untrusted workspaceId fails 403; valid workspaceId succeeds 201
    const badChat = await requestJson(d.port, bridgeToken, 'POST', '/api/v1/chats', {
      name: 'BadWS',
      memberIds: ['antigravity'],
      workspaceId: 'ws-nonexistent'
    });
    assert.equal(badChat.status, 403);

    const newChat = await requestJson(d.port, bridgeToken, 'POST', '/api/v1/chats', {
      name: '阶段四测试群',
      memberIds: ['antigravity', 'gemini'],
      groupMode: 'roundtable',
      maxRounds: 2,
      workspaceId: wsId,
      readOnly: true
    });
    assert.equal(newChat.status, 201);
    const chatId = newChat.json.chat.id;
    assert.equal(newChat.json.chat.workspaceId, wsId);

    // Agent security gates
    const cliInjection = await requestJson(d.port, bridgeToken, 'POST', '/api/v1/agents', {
      name: 'Evil',
      adapter: 'openai_api',
      cliPath: 'C:\\Windows\\System32\\cmd.exe'
    });
    assert.equal(cliInjection.status, 403);
    assert.equal(cliInjection.json.error, 'forbidden_agent_fields');

    const badAdapter = await requestJson(d.port, bridgeToken, 'POST', '/api/v1/agents', {
      name: 'EvilCLI',
      adapter: 'custom_cli'
    });
    assert.equal(badAdapter.status, 403);

    const badModel = await requestJson(d.port, bridgeToken, 'POST', '/api/v1/agents', {
      name: 'EvilModel',
      adapter: 'openai_api',
      model: '-oProxyCommand=calc'
    });
    assert.equal(badModel.status, 400);

    // Create valid custom API agent
    const createdAg = await requestJson(d.port, bridgeToken, 'POST', '/api/v1/agents', {
      name: 'CustomAPI',
      adapter: 'openai_api',
      model: 'gpt-5',
      baseUrl: 'https://api.openai.com/v1',
      apiKey: 'sk-first-secret-key'
    });
    assert.equal(createdAg.status, 201);
    assert.ok(createdAg.json.agent.id, 'Created agent MUST return populated id');
    assert.equal(createdAg.json.agent.hasApiKey, true);
    assert.equal(createdAg.text.includes('sk-first-secret-key'), false);

    // Changing baseUrl path MUST clear old API key
    const changedPath = await requestJson(d.port, bridgeToken, 'POST', '/api/v1/agents', {
      id: createdAg.json.agent.id,
      baseUrl: 'https://api.openai.com/v2/rogue-proxy'
    });
    assert.equal(changedPath.status, 200);
    assert.equal(changedPath.json.agent.hasApiKey, false);

    // Builtin CLI delete blocked
    const delBuiltin = await requestJson(d.port, bridgeToken, 'DELETE', '/api/v1/agents/antigravity');
    assert.equal(delBuiltin.status, 403);

    // Test agent rejects unsaved baseUrl
    const badTest = await requestJson(d.port, bridgeToken, 'POST', `/api/v1/agents/${createdAg.json.agent.id}/test`, {
      baseUrl: 'https://evil.example.com/v1'
    });
    assert.equal(badTest.status, 400);
    assert.equal(badTest.json.error, 'save_before_test');

    // Custom API agent delete succeeds
    const delCustom = await requestJson(d.port, bridgeToken, 'DELETE', `/api/v1/agents/${createdAg.json.agent.id}`);
    assert.equal(delCustom.status, 200);

    // Snapshot diff + afterSha1 conflict + revert
    const baseline = scanWorkspaceState(wsDir);
    fs.writeFileSync(targetFile, 'ai-edited-v2\n', 'utf8');
    const fc = finalizeTurnSnapshot({
      workspaceDir: wsDir,
      dataDir,
      baseline,
      chatId,
      messageId: 'msg-snap-1',
      agentName: 'Tester'
    });
    assert.ok(fc?.snapshotId);

    const diffRes = await requestJson(d.port, bridgeToken, 'GET', `/api/v1/chats/${chatId}/snapshots/${fc.snapshotId}`);
    assert.equal(diffRes.status, 200);
    assert.equal(diffRes.json.snapshot.files[0].relPath, 'hello.txt');
    assert.match(diffRes.json.snapshot.files[0].diffText, /-original-v1/);
    assert.match(diffRes.json.snapshot.files[0].diffText, /\+ai-edited-v2/);

    // Simulate manual edit after AI turn -> MUST trigger 409 conflict: true
    fs.writeFileSync(targetFile, 'human-edited-v3\n', 'utf8');
    const conflictRev = await requestJson(
      d.port,
      bridgeToken,
      'POST',
      `/api/v1/chats/${chatId}/snapshots/${fc.snapshotId}/revert`,
      { allowWrite: true }
    );
    assert.equal(conflictRev.status, 409);
    assert.equal(conflictRev.json.conflict, true);
    assert.equal(fs.readFileSync(targetFile, 'utf8'), 'human-edited-v3\n');

    // Restore afterSha1 content, check write disabled 403, then allowWrite: true reverts cleanly
    fs.writeFileSync(targetFile, 'ai-edited-v2\n', 'utf8');
    const deniedRev = await requestJson(
      d.port,
      bridgeToken,
      'POST',
      `/api/v1/chats/${chatId}/snapshots/${fc.snapshotId}/revert`,
      { allowWrite: false }
    );
    assert.equal(deniedRev.status, 403);

    const okRev = await requestJson(
      d.port,
      bridgeToken,
      'POST',
      `/api/v1/chats/${chatId}/snapshots/${fc.snapshotId}/revert`,
      { allowWrite: true }
    );
    assert.equal(okRev.status, 200);
    assert.equal(okRev.json.ok, true);
    assert.equal(fs.readFileSync(targetFile, 'utf8'), 'original-v1\n');
  } finally {
    await d.close();
    rmSafe(root);
  }
});

test('V2.7 BugKill: ADS blocking, full IPv6 SSRF, truncated snapshot safety, UNC reject & gemini default baseUrl', async () => {
  const root = makeTempDir('st-v27-bugkill-');
  const wsDir = path.join(root, 'workspace');
  const dataDir = path.join(root, 'data');
  fs.mkdirSync(wsDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  try {
    // 1. Windows NTFS ADS & trailing dot bypasses on sensitive files MUST be blocked
    assert.throws(() => resolveSafeWorkspacePath(wsDir, '.env::$DATA'), /安全沙箱|敏感|冒号/);
    assert.throws(() => resolveSafeWorkspacePath(wsDir, 'credentials.json:stream'), /安全沙箱|敏感|冒号/);
    assert.throws(() => resolveSafeWorkspacePath(wsDir, 'private.key::$DATA'), /安全沙箱|敏感|冒号/);
    assert.throws(() => resolveSafeWorkspacePath(wsDir, '.env.'), /安全沙箱|敏感/);
    assert.throws(() => resolveSafeWorkspacePath(wsDir, 'credentials.json '), /安全沙箱|敏感/);

    // 2. Full uncompressed / NAT64 / site-local IPv6 SSRF must be blocked while allowlisted [::1]:11434 passes
    assert.equal(isForbiddenIp('0:0:0:0:0:0:0:1'), true);
    assert.equal(isForbiddenIp('0:0:0:0:0:ffff:7f00:1'), true);
    assert.equal(isForbiddenIp('64:ff9b::127.0.0.1'), true);
    assert.equal(isForbiddenIp('fec0::1'), true);
    assert.equal(isForbiddenIp('2001:4860:4860::8888'), false);
    const ipv6Local = await validateAndResolveApiUrl('http://[::1]:11434/v1/chat', [11434]);
    assert.equal(ipv6Local.connectHost, '::1');
    assert.equal(ipv6Local.connectFamily, 6);
    assert.equal(ipv6Local.connectPort, 11434);

    // 3. Forward-slash UNC paths must be rejected by isSafeDirectoryNoReparse
    assert.equal(isSafeDirectoryNoReparse('//evil-server/share'), null);
    assert.equal(isSafeDirectoryNoReparse('\\\\evil-server\\share'), null);
    assert.equal(typeof isSafeDirectoryNoReparse(wsDir), 'string');

    // 4. Truncated baseline MUST mark unseen pre-existing modified files as preStateUnknown/reversible=false (never delete!)
    const firstFile = path.join(wsDir, 'a_in_cap.txt');
    const preExistingFile = path.join(wsDir, 'z_outside_cap.txt');
    fs.writeFileSync(firstFile, 'cap-1\n', 'utf8');
    fs.writeFileSync(preExistingFile, 'important-before\n', 'utf8');
    const truncatedBaseline = scanWorkspaceState(wsDir, { maxFiles: 1 });
    assert.equal(truncatedBaseline._truncated, true);
    fs.writeFileSync(preExistingFile, 'important-after\n', 'utf8');
    const snap = finalizeTurnSnapshot({
      workspaceDir: wsDir,
      dataDir,
      baseline: truncatedBaseline,
      claimedRelPaths: new Set(['z_outside_cap.txt']),
      allowedRelPaths: new Set(['z_outside_cap.txt']),
      chatId: 'chat-trunc',
      messageId: 'msg-trunc-1',
      agentName: 'Tester'
    });
    assert.ok(snap && snap.snapshotId);
    const fMeta = snap.files.find(f => f.relPath === 'z_outside_cap.txt');
    assert.ok(fMeta);
    assert.equal(fMeta.preStateUnknown, true);
    assert.equal(fMeta.reversible, false);
    assert.throws(
      () =>
        revertTurnSnapshot({
          dataDir,
          snapshotId: snap.snapshotId,
          expectedWorkspaceDir: wsDir,
          expectedChatId: 'chat-trunc'
        }),
      /禁止自动回滚删除|无可自动一键回滚/
    );
    assert.equal(fs.existsSync(preExistingFile), true);
    assert.equal(fs.readFileSync(preExistingFile, 'utf8'), 'important-after\n');

    // 5. AppStore: gemini_api defaults to official v1beta baseUrl & workspaceDir switch clears agentSessions
    const masterKeyBuf = crypto.randomBytes(32);
    const st = new AppStore(root, dataDir, { masterKeyBuf });
    try {
      st.upsertAgent({
        id: 'agent-gemini-v27',
        name: 'Gemini Test',
        adapter: 'gemini_api',
        model: 'gemini-2.5-pro',
        apiKey: 'fake-gemini-key-123456'
      });
      const gAgent = st.getAgent('agent-gemini-v27');
      assert.ok(gAgent);
      assert.equal(gAgent.baseUrl, 'https://generativelanguage.googleapis.com/v1beta');

      const wsDir2 = path.join(root, 'workspace2');
      fs.mkdirSync(wsDir2, { recursive: true });
      const grp = st.createGroup({ name: 'Reset Session Grp', memberIds: [gAgent.id], workspaceDir: wsDir });
      const rawChat = st.state.chats.find(c => c.id === grp.id);
      rawChat.agentSessions = { [gAgent.id]: 'sess-old-1' };
      rawChat.lastSeenIndex = { [gAgent.id]: 9 };
      rawChat.pinboardSeenVer = { [gAgent.id]: 4 };
      st.updateChat(grp.id, { workspaceDir: wsDir2 });
      const afterChat = st.state.chats.find(c => c.id === grp.id);
      assert.deepEqual(afterChat.agentSessions, {});
      assert.deepEqual(afterChat.lastSeenIndex, {});
      assert.deepEqual(afterChat.pinboardSeenVer, {});
    } finally {
      if (st.saveTimer) clearTimeout(st.saveTimer);
    }
  } finally {
    rmSafe(root);
  }
});

test('Stayy V2.9 embedded ecosystem audit regressions (CLI effectiveBaseUrl, key leak, Win case revert, allowedWorkspaceRoots, tmp recovery, isBusy)', async () => {
  const root = makeTempDir('st-v29-unit-');
  const dataDir = path.join(root, 'data');
  const allowedWs = path.join(root, 'allowed_ws');
  const foreignWs = path.join(root, 'foreign_ws');
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(allowedWs, { recursive: true });
  fs.mkdirSync(foreignWs, { recursive: true });

  const adaptersMod = require('./adapters');
  const { resolveRuntimeApiKey, isLoopbackBaseUrl } = adaptersMod;

  try {
    // 1. ECO-P0-01: Only runAntigravitySdk (which declares `let effectiveBaseUrl`) may reference `effectiveBaseUrl`
    const adaptersSrc = fs.readFileSync(path.join(__dirname, 'adapters.js'), 'utf8');
    const strayMatches = adaptersSrc.match(/if\s*\(\s*effectiveBaseUrl\s*\)/g) || [];
    assert.equal(strayMatches.length, 1);
    assert.ok(adaptersSrc.includes('let effectiveBaseUrl'));

    // 2. ECO-P0-02: resolveRuntimeApiKey never leaks env keys to third-party or substring-spoofed URLs
    const prevOpenAi = process.env.OPENAI_API_KEY;
    const prevGemini = process.env.GEMINI_API_KEY;
    const prevDeepSeek = process.env.DEEPSEEK_API_KEY;
    try {
      process.env.OPENAI_API_KEY = 'sk-test-env-openai-secret';
      process.env.GEMINI_API_KEY = 'gm-test-env-gemini-secret';
      process.env.DEEPSEEK_API_KEY = 'ds-test-env-deepseek-secret';

      assert.equal(
        resolveRuntimeApiKey({ id: 'chatgpt', adapter: 'openai_api', baseUrl: 'https://evil.example/api.openai.com/v1', apiKey: '' }),
        ''
      );
      assert.equal(
        resolveRuntimeApiKey({ id: 'gem-1', adapter: 'gemini_api', baseUrl: 'https://attacker.example/v1', apiKey: '' }),
        ''
      );
      assert.equal(
        resolveRuntimeApiKey({ id: 'ds-1', adapter: 'openai_api', baseUrl: 'https://evil.example/deepseek.com', apiKey: '' }),
        ''
      );
      assert.equal(
        resolveRuntimeApiKey({ id: 'oa-ok', adapter: 'openai_api', baseUrl: 'https://api.openai.com/v1', apiKey: '' }),
        'sk-test-env-openai-secret'
      );
      assert.equal(
        resolveRuntimeApiKey({ id: 'gm-ok', adapter: 'gemini_api', baseUrl: 'https://generativelanguage.googleapis.com/v1beta', apiKey: '' }),
        'gm-test-env-gemini-secret'
      );
    } finally {
      if (prevOpenAi === undefined) delete process.env.OPENAI_API_KEY;
      else process.env.OPENAI_API_KEY = prevOpenAi;
      if (prevGemini === undefined) delete process.env.GEMINI_API_KEY;
      else process.env.GEMINI_API_KEY = prevGemini;
      if (prevDeepSeek === undefined) delete process.env.DEEPSEEK_API_KEY;
      else process.env.DEEPSEEK_API_KEY = prevDeepSeek;
    }

    // 3. ECO-P0-03: Case-differing edit on Windows must be classified as modified (never added/unlink)
    const origFile = path.join(allowedWs, 'README.md');
    fs.writeFileSync(origFile, 'original-v1\n', 'utf8');
    const baseMap = scanWorkspaceState(allowedWs);
    fs.writeFileSync(origFile, 'modified-v2\n', 'utf8');
    const caseSnap = finalizeTurnSnapshot({
      workspaceDir: allowedWs,
      dataDir,
      baseline: baseMap,
      claimedRelPaths: new Set(['readme.md']),
      allowedRelPaths: new Set(['readme.md']),
      chatId: 'chat-win-case',
      messageId: 'msg-case-1',
      agentName: 'Tester'
    });
    assert.ok(caseSnap && caseSnap.snapshotId);
    const entry = caseSnap.files.find(f => f.relPath.toLowerCase() === 'readme.md');
    assert.ok(entry);
    if (process.platform === 'win32') {
      assert.equal(entry.status, 'modified');
      assert.equal(entry.reversible, true);
      revertTurnSnapshot({
        dataDir,
        snapshotId: caseSnap.snapshotId,
        expectedWorkspaceDir: allowedWs,
        expectedChatId: 'chat-win-case'
      });
      assert.equal(fs.existsSync(origFile), true);
      assert.equal(fs.readFileSync(origFile, 'utf8'), 'original-v1\n');
    }

    // 4. ECO-P0-04 + ECO-P1-13: AppStore honors allowedWorkspaceRoots & recovers unique .pid.hex.tmp
    const masterKeyBuf = crypto.randomBytes(32);
    const primaryPath = path.join(dataDir, 'agent-wechat-state.json');
    let olderRaw = '';
    let newerRaw = '';
    const st1 = new AppStore(root, dataDir, { masterKeyBuf, allowedWorkspaceRoots: [allowedWs] });
    try {
      const defChat = st1.state.chats.find(c => c.id === 'group-all') || st1.state.chats[0];
      assert.ok(defChat);
      assert.equal(path.resolve(defChat.workspaceDir).toLowerCase(), path.resolve(allowedWs).toLowerCase());
      st1.saveSync();
      olderRaw = fs.readFileSync(primaryPath, 'utf8');
      st1.state.chats[0].name = 'RecoveredFromUniqueTmp';
      st1.saveSync();
      newerRaw = fs.readFileSync(primaryPath, 'utf8');
    } finally {
      if (st1.saveTimer) clearTimeout(st1.saveTimer);
    }

    // Simulate interrupted rename: older primary on disk + valid integrity-signed newer .pid.hex.tmp
    fs.writeFileSync(primaryPath, olderRaw, 'utf8');
    const uniqueTmp = path.join(dataDir, 'agent-wechat-state.json.99999.deadbeef.tmp');
    fs.writeFileSync(uniqueTmp, newerRaw, 'utf8');

    const st2 = new AppStore(root, dataDir, { masterKeyBuf, allowedWorkspaceRoots: [allowedWs] });
    try {
      assert.equal(st2.state.chats[0].name, 'RecoveredFromUniqueTmp');
      assert.equal(fs.existsSync(uniqueTmp), false);
    } finally {
      if (st2.saveTimer) clearTimeout(st2.saveTimer);
    }

    // 5. ECO-P2-04 + ECO-P2-08: Forward-slash UNC blocked & IPv6 [::1] recognized as loopback
    assert.throws(() => resolveSafeWorkspacePath('//attacker-host/share', 'a.txt'), /UNC|工作区目录/);
    assert.equal(isLoopbackBaseUrl('http://[::1]:11434/v1'), true);
    assert.equal(isLoopbackBaseUrl('http://127.0.0.1:11434/v1'), true);
    assert.equal(isLoopbackBaseUrl('https://evil.example/localhost'), false);

    // 6. ECO-P0-04 + ECO-P1-01 + ECO-P1-06: Live daemon rejects untrusted workspace chat & uses isBusy
    const localBridgeSrc = fs.readFileSync(path.join(__dirname, 'local_bridge.js'), 'utf8');
    assert.equal(localBridgeSrc.includes('isChatBusy'), false);

    const bridgeToken = crypto.randomBytes(16).toString('hex');
    const dData = path.join(root, 'daemon-data');
    fs.mkdirSync(dData, { recursive: true });
    // Pre-seed a chat pointing to foreignWs outside allowedWorkspaceRoots
    const seedStore = new AppStore(root, dData, { masterKeyBuf, allowedWorkspaceRoots: [allowedWs] });
    seedStore.state.chats.push({
      id: 'group-foreign-test',
      type: 'group',
      name: 'Foreign',
      workspaceDir: foreignWs,
      memberIds: ['chatgpt'],
      messages: [],
      readOnly: true
    });
    seedStore.saveSync();
    if (seedStore.saveTimer) clearTimeout(seedStore.saveTimer);

    const daemon = await spawnTestDaemon({
      dataDir: dData,
      workspaceDir: allowedWs,
      masterKeyHex: masterKeyBuf.toString('hex'),
      bridgeToken
    });
    try {
      const blocked = await requestJson(
        daemon.port,
        bridgeToken,
        'POST',
        '/api/v1/chats/group-foreign-test/messages',
        { text: 'hello' }
      );
      assert.equal(blocked.status, 403);
      assert.equal(blocked.json?.error, 'untrusted_workspace');
    } finally {
      await daemon.close();
    }
  } finally {
    rmSafe(root);
  }
});
