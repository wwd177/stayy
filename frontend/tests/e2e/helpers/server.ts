import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const REPO_ROOT = path.resolve(__dirname, '../../../..');
export const VENV_PYTHON = path.join(REPO_ROOT, '.venv', 'Scripts', 'python.exe');
export const RUNNER_PY = path.join(__dirname, 'e2e_server_runner.py');
export const LEGACY_STATIC_DIR = path.join(REPO_ROOT, 'src', 'stayy', 'static');
export const V2_STATIC_DIR = path.join(REPO_ROOT, 'src', 'stayy', 'static_v2');

export interface StartedServerInfo {
  ok: boolean;
  web_port: number;
  admin_port: number;
  control_port: number;
  token: string;
  host_id: string;
  host_label: string;
  static_dir: string;
  tmp_root: string;
  inbox_dir: string;
  chat_img: string;
  desk_img: string;
}

export interface StayyTestServer {
  info: StartedServerInfo;
  baseUrl: string;
  wsOrigin: string;
  pushIncrementalHistory: (text?: string, msgId?: string) => Promise<Record<string, unknown>>;
  buildPagesBundle: (opts: {
    staticDir: string;
    stageDir: string;
    tunnelUrl?: string;
    lanUrl?: string;
    namedTunnelUrl?: string;
    tailscaleUrl?: string;
    hostLabel?: string;
    owner?: string;
    repo?: string;
  }) => Promise<Record<string, unknown>>;
  getState: () => Promise<Record<string, unknown>>;
  stop: () => Promise<void>;
}

async function httpJson(
  port: number,
  method: 'GET' | 'POST',
  reqPath: string,
  body?: Record<string, unknown>
): Promise<Record<string, unknown>> {
  const payload = body ? JSON.stringify(body) : '';
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: reqPath,
        method,
        headers: payload
          ? {
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(payload),
            }
          : undefined,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf-8');
          try {
            resolve(JSON.parse(text) as Record<string, unknown>);
          } catch {
            resolve({ raw: text, status: res.statusCode });
          }
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

export async function startStayyTestServer(options?: {
  staticDir?: string;
  allowOrigins?: string[];
  hostLabel?: string;
  token?: string;
  enableTaskRunner?: boolean;
  enableGitWrite?: boolean;
  enableTerminal?: boolean;
  initGitRepo?: boolean;
}): Promise<StayyTestServer> {
  const staticDir = options?.staticDir || V2_STATIC_DIR;
  const pyArgs = [RUNNER_PY, '--static-dir', staticDir];
  if (options?.allowOrigins?.length) {
    pyArgs.push('--allow-origins', options.allowOrigins.join(','));
  }
  if (options?.hostLabel) {
    pyArgs.push('--host-label', options.hostLabel);
  }
  if (options?.token) {
    pyArgs.push('--token', options.token);
  }
  if (options?.enableTaskRunner) {
    pyArgs.push('--enable-task-runner');
  }
  if (options?.enableGitWrite) {
    pyArgs.push('--enable-git-write');
  }
  if (options?.enableTerminal) {
    pyArgs.push('--enable-terminal');
  }
  if (options?.initGitRepo) {
    pyArgs.push('--init-git-repo');
  }

  const proc: ChildProcessWithoutNullStreams = spawn(VENV_PYTHON, pyArgs, {
    cwd: REPO_ROOT,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const stderrChunks: string[] = [];
  proc.stderr.on('data', (buf) => stderrChunks.push(buf.toString('utf-8')));

  const info = await new Promise<StartedServerInfo>((resolve, reject) => {
    const rl = readline.createInterface({ input: proc.stdout });
    const timer = setTimeout(() => {
      rl.close();
      proc.kill();
      reject(new Error(`Timed out waiting for E2E Python server. stderr:\n${stderrChunks.join('')}`));
    }, 15000);

    rl.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed.startsWith('{')) return;
      try {
        const parsed = JSON.parse(trimmed) as StartedServerInfo;
        if (parsed.ok) {
          clearTimeout(timer);
          rl.close();
          resolve(parsed);
        }
      } catch {
        // Ignore non-JSON log lines
      }
    });

    proc.once('exit', (code) => {
      clearTimeout(timer);
      rl.close();
      reject(new Error(`E2E Python server exited prematurely (${code}). stderr:\n${stderrChunks.join('')}`));
    });
  });

  let stopped = false;
  return {
    info,
    baseUrl: `http://127.0.0.1:${info.web_port}`,
    wsOrigin: `ws://127.0.0.1:${info.web_port}`,
    pushIncrementalHistory: (text?: string, msgId?: string) =>
      httpJson(info.control_port, 'POST', '/__e2e/push-incremental', { text, msg_id: msgId }),
    buildPagesBundle: (opts) =>
      httpJson(info.control_port, 'POST', '/__e2e/build-pages', {
        static_dir: opts.staticDir,
        stage_dir: opts.stageDir,
        tunnel_url: opts.tunnelUrl !== undefined ? opts.tunnelUrl : `http://127.0.0.1:${info.web_port}`,
        lan_url: opts.lanUrl !== undefined ? opts.lanUrl : opts.tunnelUrl !== undefined ? opts.tunnelUrl : `http://127.0.0.1:${info.web_port}`,
        named_tunnel_url: opts.namedTunnelUrl || '',
        tailscale_url: opts.tailscaleUrl || '',
        host_label: opts.hostLabel || info.host_label || '',
        owner: opts.owner || 'e2e-owner',
        repo: opts.repo || 'stayy',
      }),
    getState: () => httpJson(info.control_port, 'GET', '/__e2e/state'),
    stop: async () => {
      if (stopped) return;
      stopped = true;
      try {
        await httpJson(info.control_port, 'POST', '/__e2e/shutdown', {});
      } catch {
        // Fallback to terminate signal below
      }
      await new Promise<void>((resolve) => {
        if (proc.exitCode !== null) {
          resolve();
          return;
        }
        const killTimer = setTimeout(() => {
          try {
            proc.kill('SIGKILL');
          } catch {
            // Ignore kill error
          }
          resolve();
        }, 4000);
        proc.once('exit', () => {
          clearTimeout(killTimer);
          resolve();
        });
      });
    },
  };
}

export interface PagesMockServer {
  origin: string;
  baseUrl: string;
  setStageDir: (dir: string) => void;
  setFailAsset: (urlSuffixOrNull: string | null) => void;
  getRequestedPaths: () => string[];
  close: () => Promise<void>;
}

function guessMime(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.html') return 'text/html; charset=utf-8';
  if (ext === '.js' || ext === '.mjs') return 'application/javascript; charset=utf-8';
  if (ext === '.css') return 'text/css; charset=utf-8';
  if (ext === '.json') return 'application/json; charset=utf-8';
  if (ext === '.png') return 'image/png';
  if (ext === '.svg') return 'image/svg+xml';
  return 'application/octet-stream';
}

export async function startPagesMockServer(initialStageDir: string): Promise<PagesMockServer> {
  let currentStageDir = path.resolve(initialStageDir);
  let failSuffix: string | null = null;
  const requestedPaths: string[] = [];

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const p = reqUrl.pathname;
    requestedPaths.push(p);

    if (p === '/stayy') {
      res.writeHead(301, {
        Location: `/stayy/${reqUrl.search}`,
        'Cache-Control': 'no-cache',
      });
      res.end();
      return;
    }

    if (!p.startsWith('/stayy/')) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }

    const rel = p === '/stayy/' ? 'index.html' : p.slice('/stayy/'.length);
    if (failSuffix && (p.endsWith(failSuffix) || rel === failSuffix || `./${rel}` === failSuffix)) {
      res.writeHead(404, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end('Simulated missing asset');
      return;
    }

    const normalized = path.normalize(rel).replace(/^([/\\])+/, '');
    const candidate = path.resolve(currentStageDir, normalized);
    const rootWithSep = currentStageDir.endsWith(path.sep) ? currentStageDir : `${currentStageDir}${path.sep}`;
    if (candidate !== currentStageDir && !candidate.startsWith(rootWithSep)) {
      res.writeHead(404);
      res.end('Forbidden');
      return;
    }

    try {
      const stat = await fs.stat(candidate);
      if (!stat.isFile()) {
        res.writeHead(404);
        res.end('Not Found');
        return;
      }
      const data = await fs.readFile(candidate);
      const isSw = rel === 'sw.js' || rel === 'beacon.json' || rel === 'index.html';
      res.writeHead(200, {
        'Content-Type': guessMime(candidate),
        'Content-Length': String(data.length),
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': isSw ? 'no-cache' : 'public, max-age=31536000',
      });
      if (req.method === 'HEAD') {
        res.end();
      } else {
        res.end(data);
      }
    } catch {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
    }
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;

  return {
    origin: `http://127.0.0.1:${port}`,
    baseUrl: `http://127.0.0.1:${port}/stayy/`,
    setStageDir: (dir: string) => {
      currentStageDir = path.resolve(dir);
    },
    setFailAsset: (urlSuffixOrNull: string | null) => {
      failSuffix = urlSuffixOrNull;
    },
    getRequestedPaths: () => [...requestedPaths],
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
