import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderMissionDashboard } from '../../src/features/mission/dashboard';
import { formatLatencyBadgeText, parseBinaryDesktopFrame } from '../../src/features/remote/binary-frame';
import {
  grantCloudSttConsent,
  hasCloudSttConsent,
  initVoiceBindings,
  revokeCloudSttConsent,
  runWithCloudSttConsent,
  speakLocalTts,
} from '../../src/features/voice/voice-controller';
import { renderTerminalTab, stripAnsiControlSequences } from '../../src/features/workspace/terminal-ui';
import { actions, state } from '../../src/state/store';

function buildStf1Buffer(headerObj: Record<string, unknown>, jpegBytes: Uint8Array): ArrayBuffer {
  const hdrJson = new TextEncoder().encode(JSON.stringify(headerObj));
  const total = 8 + hdrJson.byteLength + jpegBytes.byteLength;
  const out = new Uint8Array(total);
  out[0] = 'S'.charCodeAt(0);
  out[1] = 'T'.charCodeAt(0);
  out[2] = 'F'.charCodeAt(0);
  out[3] = '1'.charCodeAt(0);
  const view = new DataView(out.buffer);
  view.setUint32(4, hdrJson.byteLength, false);
  out.set(hdrJson, 8);
  out.set(jpegBytes, 8 + hdrJson.byteLength);
  return out.buffer;
}

describe('Phase 2 Tier 3 + Phase 3 + Phase 4 Frontend Unit Tests', () => {
  const sentFrames: Array<Record<string, unknown>> = [];
  const origSpeech = (globalThis as Record<string, unknown>).SpeechSynthesisUtterance;
  const origSpeechSynth = window.speechSynthesis;

  beforeEach(() => {
    localStorage.clear();
    sentFrames.length = 0;
    document.body.innerHTML = `
      <div id="wsModal" class="overlay show"><div id="wsBody"></div></div>
      <div id="missionControlBox"></div>
      <div id="voiceConsentStatusLbl"></div>
      <button id="voiceConsentActionBtn"></button>
      <button id="ttsToggleBtn"></button>
      <div id="voiceConsentModal" class="overlay">
        <input id="voiceConsentAgreeCheck" type="checkbox" />
        <button id="voiceConsentConfirmBtn" disabled></button>
        <button id="voiceConsentCancelBtn"></button>
        <button id="voiceConsentCloseBtn"></button>
      </div>
      <button id="voiceBtn"></button>
      <textarea id="msgInput"></textarea>
    `;
    state.activeHostId = 'host-unit-1';
    state.serverCapabilities = null;
    state.termId = '';
    state.termStatus = 'idle';
    state.termOutput = '';
    state.termRiskAccepted = false;
    state.latestMissionData = null;
    state.localTtsEnabled = false;
    state.ws = {
      readyState: 1,
      send: (raw: string) => {
        sentFrames.push(JSON.parse(raw) as Record<string, unknown>);
      },
    } as unknown as WebSocket;
  });

  afterEach(() => {
    (globalThis as Record<string, unknown>).SpeechSynthesisUtterance = origSpeech;
    Object.defineProperty(window, 'speechSynthesis', {
      configurable: true,
      writable: true,
      value: origSpeechSynth,
    });
  });

  it('strips ANSI escapes safely and enforces terminal risk confirmation before term_open', () => {
    const dirty = '\x1b]0;Title\x07\x1b[32mHELLO\x1b[0m\r\nWORLD\x07!';
    expect(stripAnsiControlSequences(dirty)).toBe('HELLO\nWORLD!');

    const body = document.getElementById('wsBody')!;
    renderTerminalTab(body);
    expect(body.textContent).toContain('默认严禁开启');

    state.serverCapabilities = { remote_terminal: { enabled: true, backend: 'conpty' } };
    renderTerminalTab(body);
    const ackBtn = document.getElementById('termAckOpenBtn') as HTMLButtonElement | null;
    expect(ackBtn).not.toBeNull();
    expect(sentFrames.length).toBe(0);

    ackBtn!.click();
    expect(state.termRiskAccepted).toBe(true);
    expect(sentFrames[0]?.type).toBe('term_open');
  });

  it('renders Mission Control KPIs, approvals, and unread dismiss action', () => {
    const openedDesk = vi.fn();
    actions.openDesktopModal = openedDesk;
    state.latestMissionData = {
      agents: [{ id: 'gemini', label: 'Gemini', kind: 'cli', configured: true }],
      running_chats: [{ slot: 'default-chat', title: 'S1' }],
      running_tasks: [{ run_id: 'r1', task_id: 'test', label: 'Run Tests' }],
      terminal_count: 1,
      pending_approvals: [{ token: 'ap-1', label: 'Allow', context_summary: 'Pending tool' }],
      unread_items: [{ slot: 's2', conversation_id: 'c2', title: 'Done Task', preview: 'All green' }],
      notify_channels: ['Bark', 'Feishu'],
    };
    const box = document.getElementById('missionControlBox')!;
    renderMissionDashboard(box);
    expect(box.textContent).toContain('Mission Control');
    expect(box.textContent).toContain('Bark/Feishu');
    expect(box.textContent).toContain('Allow');

    const apBtn = box.querySelector('.mission-item.approval') as HTMLButtonElement | null;
    apBtn?.click();
    expect(openedDesk).toHaveBeenCalledTimes(1);

    const disBtn = box.querySelector('[data-dismiss-slot="s2"]') as HTMLButtonElement | null;
    disBtn?.click();
    expect(sentFrames.some((f) => f.type === 'mission_control_dismiss_unread' && f.slot === 's2')).toBe(true);
  });

  it('enforces R-005 per-host Cloud STT consent gating, revocation, and local-only TTS', () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    const msgInput = document.getElementById('msgInput') as HTMLTextAreaElement;
    initVoiceBindings(msgInput);

    const uploadFn = vi.fn();
    expect(hasCloudSttConsent('host-unit-1')).toBe(false);
    expect(runWithCloudSttConsent('host-unit-1', uploadFn)).toBe(false);
    expect(uploadFn).not.toHaveBeenCalled();
    expect(document.getElementById('voiceConsentModal')!.classList.contains('show')).toBe(true);

    grantCloudSttConsent('host-unit-1');
    expect(hasCloudSttConsent('host-unit-1')).toBe(true);
    expect(runWithCloudSttConsent('host-unit-1', uploadFn)).toBe(true);
    expect(uploadFn).toHaveBeenCalledTimes(1);
    expect(hasCloudSttConsent('host-other-2')).toBe(false);

    revokeCloudSttConsent('host-unit-1');
    expect(runWithCloudSttConsent('host-unit-1', uploadFn)).toBe(false);
    expect(uploadFn).toHaveBeenCalledTimes(1);

    // Local speechSynthesis TTS obeys state.localTtsEnabled with zero network calls
    const speakMock = vi.fn();
    const cancelMock = vi.fn();
    Object.defineProperty(window, 'speechSynthesis', {
      configurable: true,
      writable: true,
      value: { speak: speakMock, cancel: cancelMock },
    });
    (globalThis as Record<string, unknown>).SpeechSynthesisUtterance = function (
      this: { text: string; lang: string },
      txt: string
    ) {
      this.text = txt;
      this.lang = '';
    };

    expect(speakLocalTts('hello')).toBe(false);
    expect(speakMock).not.toHaveBeenCalled();

    state.localTtsEnabled = true;
    expect(speakLocalTts('任务已完成')).toBe(true);
    expect(cancelMock).toHaveBeenCalledTimes(1);
    expect(speakMock).toHaveBeenCalledTimes(1);
    expect(fetchSpy).not.toHaveBeenCalled();
    fetchSpy.mockRestore();
  });

  it('parses STF1 binary desktop frames cleanly and rejects malformed payloads', () => {
    const fakeJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0xaa, 0xff, 0xd9]);
    const buf = buildStf1Buffer(
      {
        type: 'desktop_frame',
        binary: true,
        ts: 1700000000,
        sent_ms: 1700000000,
        stream_profile: 'balanced',
        telemetry: { capture_p50_ms: 28, capture_p95_ms: 45, e2e_p50_ms: 62, e2e_p95_ms: 140 },
      },
      fakeJpeg
    );

    const parsed = parseBinaryDesktopFrame(buf);
    expect(parsed).not.toBeNull();
    expect(parsed!.header.monitor_id).toBeUndefined();
    expect(parsed!.header.binary).toBe(true);
    expect(parsed!.jpegBlob.size).toBe(fakeJpeg.byteLength);
    expect(parsed!.jpegBlob.type).toBe('image/jpeg');

    const badgeText = formatLatencyBadgeText(parsed!.header.telemetry, parsed!.header.stream_profile);
    expect(badgeText).toBe('P50 62ms · P95 140ms · balanced');

    const badBuf = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9]).buffer;
    expect(parseBinaryDesktopFrame(badBuf)).toBeNull();
  });
});
