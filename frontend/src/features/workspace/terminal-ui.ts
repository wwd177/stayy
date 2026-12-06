import { $, actions, state } from '../../state/store';
import { escapeHtml } from '../../utils/escape';

const MAX_TERM_CHARS = 180000;

export function stripAnsiControlSequences(raw: string): string {
  return String(raw || '')
    // Strip OSC sequences (`ESC ] ... BEL` or `ESC ] ... ESC \`)
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    // Strip DCS/PM/APC sequences
    .replace(/\x1b[P_^][^\x1b]*\x1b\\/g, '')
    // Strip CSI sequences (`ESC [ ... @-~`)
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    // Strip remaining single-char ESC sequences
    .replace(/\x1b[@-Z\\-_]/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '')
    // Keep only printable text, newline, and tab
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
}

function sendWs(payload: Record<string, unknown>): boolean {
  if (state.ws && state.ws.readyState === 1) {
    state.ws.send(JSON.stringify(payload));
    return true;
  }
  return false;
}

export function isTerminalEnabled(): boolean {
  return Boolean(state.serverCapabilities?.remote_terminal?.enabled);
}

export function renderTerminalTab(body: HTMLElement): void {
  body.innerHTML = '';
  if (!isTerminalEnabled()) {
    const lockBanner = document.createElement('div');
    lockBanner.className = 'ws-banner locked';
    lockBanner.textContent =
      '受控终端默认严禁开启（独立最高危权限）：需在电脑端 .env 设置 REMOTE_TERMINAL_ENABLED=true 或通过本地控制面显式开启。';
    body.appendChild(lockBanner);
    return;
  }

  if (state.termStatus === 'idle' || state.termStatus === 'closed') {
    const warnCard = document.createElement('div');
    warnCard.className = 'ws-banner error';
    warnCard.style.flexDirection = 'column';
    warnCard.style.alignItems = 'flex-start';
    warnCard.innerHTML = `
      <div style="font-weight:700">⚠ 高危操作警示：即将启动本机交互式终端 (${escapeHtml(state.serverCapabilities?.remote_terminal?.backend || 'pty')})</div>
      <div style="font-size:12px;color:var(--text-sec)">
        终端允许在工作区执行交互式命令（受 Win32 Job Object 隔离，设备吊销后整树终止）。请确认在可信网络与私人设备上操作。
      </div>
      <div style="display:flex;gap:8px;margin-top:4px">
        <button type="button" id="termAckOpenBtn" class="pill-btn" style="background:#ef4444;border-color:#f87171;color:#fff;font-weight:600">
          我已知晓风险，开启终端
        </button>
      </div>
    `;
    body.appendChild(warnCard);
    const ackBtn = warnCard.querySelector('#termAckOpenBtn') as HTMLButtonElement | null;
    if (ackBtn) {
      ackBtn.onclick = () => {
        state.termRiskAccepted = true;
        state.termStatus = 'opening';
        state.termOutput = '';
        renderTerminalTab(body);
        if (!sendWs({ type: 'term_open', cols: 90, rows: 26 })) {
          state.termStatus = 'idle';
          renderTerminalTab(body);
        }
      };
    }
    if (state.termOutput) {
      const prevPre = document.createElement('pre');
      prevPre.id = 'termOutputBox';
      prevPre.className = 'task-log-box';
      prevPre.textContent = state.termOutput;
      body.appendChild(prevPre);
    }
    return;
  }

  if (state.termStatus === 'opening') {
    const waitBox = document.createElement('div');
    waitBox.className = 'ws-banner';
    waitBox.textContent = '正在建立受控交互式终端会话...';
    body.appendChild(waitBox);
    return;
  }

  const hdr = document.createElement('div');
  hdr.style.cssText = 'display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:4px';
  hdr.innerHTML = `
    <div style="display:flex;align-items:center;gap:6px">
      <span class="task-status-badge running">终端运行中</span>
      <span style="font-size:11.5px;color:var(--text-muted);font-family:Consolas,monospace">${escapeHtml(state.termId)}</span>
    </div>
    <div style="display:flex;gap:5px">
      <button type="button" id="termCtrlCBtn" class="git-act-btn">Ctrl+C</button>
      <button type="button" id="termCtrlDBtn" class="git-act-btn">Ctrl+D</button>
      <button type="button" id="termClearBtn" class="git-act-btn">清屏</button>
      <button type="button" id="termCloseBtn" class="git-act-btn danger-confirm">关闭终端</button>
    </div>
  `;
  body.appendChild(hdr);

  const pre = document.createElement('pre');
  pre.id = 'termOutputBox';
  pre.className = 'task-log-box';
  pre.dataset.termId = state.termId;
  pre.textContent = state.termOutput || '终端已就绪，请在下方输入命令...\n';
  body.appendChild(pre);
  pre.scrollTop = pre.scrollHeight;

  const inpRow = document.createElement('div');
  inpRow.style.cssText = 'display:flex;gap:6px;align-items:center;margin-top:6px';
  inpRow.innerHTML = `
    <input id="termInput" class="token-input" type="text" style="font-family:Consolas,monospace;font-size:16px;padding:8px 11px" placeholder="输入命令后按 Enter 发送到受控终端..." />
    <button type="button" id="termSendBtn" class="pill-btn is-primary" style="flex-shrink:0">发送 ↵</button>
  `;
  body.appendChild(inpRow);

  const termInp = inpRow.querySelector('#termInput') as HTMLInputElement | null;
  const sendCmd = () => {
    if (!termInp || !state.termId) return;
    const cmd = termInp.value;
    sendWs({ type: 'term_input', term_id: state.termId, data: cmd + '\r' });
    termInp.value = '';
    termInp.focus();
  };
  if (termInp) {
    termInp.addEventListener('keydown', (e) => {
      const ke = e as KeyboardEvent;
      if (ke.isComposing || ke.keyCode === 229) return;
      if (ke.key === 'Enter') {
        ke.preventDefault();
        sendCmd();
      }
    });
  }
  const sendBtn = inpRow.querySelector('#termSendBtn') as HTMLButtonElement | null;
  if (sendBtn) sendBtn.onclick = sendCmd;

  const ctrlC = hdr.querySelector('#termCtrlCBtn') as HTMLButtonElement | null;
  if (ctrlC) ctrlC.onclick = () => sendWs({ type: 'term_input', term_id: state.termId, data: '\x03' });

  const ctrlD = hdr.querySelector('#termCtrlDBtn') as HTMLButtonElement | null;
  if (ctrlD) ctrlD.onclick = () => sendWs({ type: 'term_input', term_id: state.termId, data: '\x04' });

  const clrBtn = hdr.querySelector('#termClearBtn') as HTMLButtonElement | null;
  if (clrBtn) {
    clrBtn.onclick = () => {
      state.termOutput = '';
      const outEl = $('termOutputBox');
      if (outEl) outEl.textContent = '';
    };
  }
  const clsBtn = hdr.querySelector('#termCloseBtn') as HTMLButtonElement | null;
  if (clsBtn) {
    clsBtn.onclick = () => {
      if (state.termId) sendWs({ type: 'term_close', term_id: state.termId });
      state.termStatus = 'closed';
      state.termId = '';
      actions.renderWsInspector();
    };
  }
}

export function handleTermStarted(data: Record<string, unknown>): void {
  state.termId = String(data.term_id || '');
  state.termStatus = state.termId ? 'running' : 'idle';
  state.termOutput = '';
  if ($('wsModal')?.classList.contains('show') && state.wsTab === 'term') {
    actions.renderWsInspector();
  }
}

export function handleTermOutput(data: Record<string, unknown>): void {
  const tid = String(data.term_id || '');
  const clean = stripAnsiControlSequences(String(data.chunk || ''));
  if (!tid || !clean) return;
  if (state.termId && tid !== state.termId) return;
  const combined = state.termOutput + clean;
  state.termOutput = combined.length > MAX_TERM_CHARS ? combined.slice(-MAX_TERM_CHARS) : combined;
  const box = $('termOutputBox');
  if (box && box.dataset.termId === tid && state.wsTab === 'term') {
    box.textContent = state.termOutput;
    box.scrollTop = box.scrollHeight;
  }
}

export function handleTermClosed(data: Record<string, unknown>): void {
  const tid = String(data.term_id || '');
  if (state.termId && tid && tid !== state.termId) return;
  state.termStatus = 'closed';
  state.termId = '';
  if ($('wsModal')?.classList.contains('show') && state.wsTab === 'term') {
    actions.renderWsInspector();
  }
}

export function handleTermError(data: Record<string, unknown>): void {
  const errCode = String(data?.error_code || '');
  const msg = String(data?.message || '');
  if (state.termStatus === 'opening') {
    state.termStatus = 'idle';
  } else if (state.termStatus === 'running' && (errCode === 'not_found' || msg.includes('不存在或已关闭'))) {
    state.termStatus = 'closed';
    state.termId = '';
  }
  if ($('wsModal')?.classList.contains('show') && state.wsTab === 'term') {
    actions.renderWsInspector();
  }
}
