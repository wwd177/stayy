const fs = require('fs');
const path = require('path');
const { AppStore } = require('./store');
const { ChatOrchestrator } = require('./orchestrator');
const { createLocalBridge } = require('./local_bridge');

function readBootstrapLineFromStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const timeout = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error('Bootstrap stdin timeout'));
    }, 10000);

    const finish = rawText => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      try {
        process.stdin.pause();
        if (typeof process.stdin.destroy === 'function') process.stdin.destroy();
      } catch (_) {}
      const firstLine = String(rawText || '').split(/\r?\n/, 1)[0].trim();
      if (!firstLine) {
        reject(new Error('Empty bootstrap payload'));
        return;
      }
      try {
        resolve(JSON.parse(firstLine));
      } catch (err) {
        reject(new Error(`Invalid bootstrap JSON: ${err.message}`));
      }
    };

    process.stdin.on('data', chunk => {
      total += chunk.length;
      if (total > 256 * 1024) {
        if (!settled) {
          settled = true;
          clearTimeout(timeout);
          reject(new Error('Bootstrap payload exceeds 256KB limit'));
        }
        return;
      }
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      const joined = Buffer.concat(chunks).toString('utf8');
      if (joined.includes('\n')) {
        finish(joined);
      }
    });

    process.stdin.on('end', () => {
      if (!settled) {
        finish(Buffer.concat(chunks).toString('utf8'));
      }
    });

    process.stdin.on('error', err => {
      if (!settled) {
        settled = true;
        clearTimeout(timeout);
        reject(err);
      }
    });
  });
}

async function main() {
  const cfg = await readBootstrapLineFromStdin();
  const hexKey = String(cfg?.vaultMasterKeyHex || '').trim();
  const bridgeToken = String(cfg?.bridgeToken || '').trim();
  const rawDataDir = String(cfg?.dataDir || '').trim();
  const appRoot = path.resolve(String(cfg?.appRoot || path.resolve(__dirname, '..', '..', '..')));
  const pythonExe = String(cfg?.pythonExe || '').trim();
  const allowedWorkspaceRoots = Array.isArray(cfg?.allowedWorkspaceRoots) ? cfg.allowedWorkspaceRoots : [];
  const allowedLocalLlmPorts = Array.isArray(cfg?.allowedLocalLlmPorts) ? cfg.allowedLocalLlmPorts : [11434, 1234];

  if (!/^[0-9a-fA-F]{64}$/.test(hexKey)) {
    throw new Error('Invalid vaultMasterKeyHex (expected 64-char hex)');
  }
  if (bridgeToken.length < 16) {
    throw new Error('Invalid bridgeToken');
  }
  if (!rawDataDir) {
    throw new Error('Missing dataDir');
  }
  const dataDir = path.resolve(rawDataDir);

  const masterKeyBuf = Buffer.from(hexKey, 'hex');
  // Scrub bootstrap sensitive strings from memory references
  cfg.vaultMasterKeyHex = '';
  cfg.bridgeToken = '';

  process.env.STAYY_EMBEDDED_DISABLE_CUSTOM_CLI = '1';
  if (pythonExe && fs.existsSync(pythonExe)) {
    process.env.STAYY_PYTHON_EXE = pythonExe;
  }
  globalThis.__stayyAllowedLocalLlmPorts = allowedLocalLlmPorts;

  const store = new AppStore(appRoot, dataDir, { masterKeyBuf, allowedWorkspaceRoots });
  let bridge = null;
  const emitEvent = (channel, payload) => {
    bridge?.broadcast(channel, payload);
  };
  const orchestrator = new ChatOrchestrator(store, appRoot, emitEvent);
  bridge = createLocalBridge({
    store,
    orchestrator,
    dataDir,
    appVersion: '2.3.0-embedded',
    writeRuntimeFile: false,
    fixedToken: bridgeToken,
    allowedWorkspaceRoots,
    allowedLocalLlmPorts,
    onSyncRendererState: () => bridge?.broadcast('app:state-changed', {})
  });

  const info = await bridge.start();
  process.stdout.write(
    `${JSON.stringify({
      ready: true,
      port: info.port,
      pid: process.pid,
      instanceId: info.instanceId
    })}\n`
  );

  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    try {
      const busyChatIds =
        typeof orchestrator?.getBusyChatIds === 'function' ? orchestrator.getBusyChatIds() : [];
      for (const cid of busyChatIds) {
        try {
          orchestrator.stopChat(cid);
        } catch (_) {}
      }
    } catch (_) {}
    try {
      bridge?.close();
    } catch (_) {}
    try {
      store.saveSync();
    } catch (_) {}
    process.exit(0);
  };

  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
  process.on('SIGHUP', shutdown);
}

main().catch(err => {
  process.stderr.write(`${err?.message || String(err)}\n`);
  process.exit(10);
});
