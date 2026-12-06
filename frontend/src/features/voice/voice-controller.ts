import { $, state } from '../../state/store';
import { showToast } from '../../utils/escape';

const CONSENT_STORAGE_PREFIX = 'stayy_h:';
const CONSENT_KEY_SUFFIX = ':cloud_stt_consent';
const LEGACY_CONSENT_KEY = 'stayy_cloud_stt_consent';

let pendingApprovalCallback: (() => void) | null = null;
let activeRecognition: SpeechRecognitionInstance | null = null;
let activeVoiceListening = false;
let activeVoiceUsesCloud = false;
let voiceProbeInFlight = false;

export function abortActiveVoiceRecognition(): void {
  voiceProbeInFlight = false;
  const rec = activeRecognition;
  activeRecognition = null;
  activeVoiceListening = false;
  activeVoiceUsesCloud = false;
  $('voiceBtn')?.classList.remove('recording');
  if (!rec) return;
  try {
    if (typeof rec.abort === 'function') rec.abort();
    else rec.stop();
  } catch {
    // Ignore abort error
  }
}

function consentStorageKey(hostId: string): string {
  const clean = String(hostId || '').trim();
  return clean ? `${CONSENT_STORAGE_PREFIX}${encodeURIComponent(clean)}${CONSENT_KEY_SUFFIX}` : LEGACY_CONSENT_KEY;
}

export function hasCloudSttConsent(hostId: string): boolean {
  try {
    return localStorage.getItem(consentStorageKey(hostId)) === 'granted_v1';
  } catch {
    return false;
  }
}

export function grantCloudSttConsent(hostId: string): void {
  try {
    localStorage.setItem(consentStorageKey(hostId), 'granted_v1');
  } catch {
    // Ignore storage error
  }
  refreshVoiceUi();
}

export function revokeCloudSttConsent(hostId: string): void {
  try {
    localStorage.removeItem(consentStorageKey(hostId));
  } catch {
    // Ignore storage error
  }
  if (activeVoiceUsesCloud) {
    abortActiveVoiceRecognition();
  }
  refreshVoiceUi();
}

export function openVoiceConsentModal(onApproved: (() => void) | null = null): void {
  pendingApprovalCallback = onApproved;
  const chk = $('voiceConsentAgreeCheck') as HTMLInputElement | null;
  const confirmBtn = $('voiceConsentConfirmBtn') as HTMLButtonElement | null;
  if (chk) chk.checked = false;
  if (confirmBtn) confirmBtn.disabled = true;
  $('voiceConsentModal')?.classList.add('show');
}

export function closeVoiceConsentModal(): void {
  pendingApprovalCallback = null;
  $('voiceConsentModal')?.classList.remove('show');
}

/**
 * Enforce R-005 privacy rule: NEVER transmit audio to any cloud STT endpoint
 * unless the user has explicitly accepted the privacy prompt on the active host.
 */
export function runWithCloudSttConsent(hostId: string, uploadFn: () => void): boolean {
  if (hasCloudSttConsent(hostId)) {
    uploadFn();
    return true;
  }
  openVoiceConsentModal(() => uploadFn());
  return false;
}

export function speakLocalTts(text: string): boolean {
  if (!state.localTtsEnabled) return false;
  const clean = String(text || '').trim();
  if (!clean || typeof window === 'undefined' || !('speechSynthesis' in window)) return false;
  try {
    window.speechSynthesis.cancel();
    const utt = new SpeechSynthesisUtterance(clean.slice(0, 800));
    utt.lang = 'zh-CN';
    window.speechSynthesis.speak(utt);
    return true;
  } catch {
    return false;
  }
}

export function refreshVoiceUi(): void {
  const granted = hasCloudSttConsent(state.activeHostId);
  const lbl = $('voiceConsentStatusLbl');
  const btn = $('voiceConsentActionBtn');
  const ttsBtn = $('ttsToggleBtn');
  if (lbl) {
    lbl.textContent = granted
      ? '云端语音识别：已明确授权（可随时撤回）'
      : '云端语音识别：未授权（严格禁止外传录音）';
  }
  if (btn) {
    btn.textContent = granted ? '撤回授权' : '授权设置';
  }
  if (ttsBtn) {
    ttsBtn.textContent = state.localTtsEnabled ? '播报：开' : '播报：关';
  }
}

export function initVoiceBindings(msgInput: HTMLTextAreaElement | null): void {
  const chk = $('voiceConsentAgreeCheck') as HTMLInputElement | null;
  const confirmBtn = $('voiceConsentConfirmBtn') as HTMLButtonElement | null;
  const cancelBtn = $('voiceConsentCancelBtn');
  const closeBtn = $('voiceConsentCloseBtn');

  if (chk && confirmBtn) {
    chk.onchange = () => {
      confirmBtn.disabled = !chk.checked;
    };
  }
  if (confirmBtn && chk) {
    confirmBtn.onclick = () => {
      if (!chk.checked) return;
      const cb = pendingApprovalCallback;
      grantCloudSttConsent(state.activeHostId);
      closeVoiceConsentModal();
      showToast('已启用云端语音授权，可随时在设置中撤回');
      if (cb) cb();
    };
  }
  cancelBtn?.addEventListener('click', closeVoiceConsentModal);
  closeBtn?.addEventListener('click', closeVoiceConsentModal);

  $('voiceConsentActionBtn')?.addEventListener('click', () => {
    if (hasCloudSttConsent(state.activeHostId)) {
      revokeCloudSttConsent(state.activeHostId);
      showToast('已撤回云端语音授权，绝不上传任何音频');
    } else {
      openVoiceConsentModal(null);
    }
  });
  $('ttsToggleBtn')?.addEventListener('click', () => {
    state.localTtsEnabled = !state.localTtsEnabled;
    if (!state.localTtsEnabled && typeof window !== 'undefined' && 'speechSynthesis' in window) {
      try {
        window.speechSynthesis.cancel();
      } catch {
        // Ignore
      }
    }
    refreshVoiceUi();
    showToast(state.localTtsEnabled ? '已开启本机语音播报（零外传）' : '已关闭本机语音播报');
  });

  const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
  const voiceBtn = $('voiceBtn');
  if (SpeechRec && voiceBtn) {
    voiceBtn.style.display = 'inline-flex';
    const startRecognition = (localOnly: boolean): void => {
      abortActiveVoiceRecognition();
      const rec = new SpeechRec();
      rec.lang = 'zh-CN';
      rec.interimResults = false;
      if (localOnly && 'processLocally' in rec) {
        rec.processLocally = true;
      }
      activeRecognition = rec;
      activeVoiceUsesCloud = !localOnly;
      rec.onstart = () => {
        if (activeRecognition !== rec) return;
        activeVoiceListening = true;
        voiceBtn.classList.add('recording');
        showToast(
          localOnly ? '正在使用本机离线语音聆听...' : '正在使用浏览器云端语音识别（已授权）...'
        );
      };
      rec.onresult = (ev) => {
        if (activeRecognition !== rec) return;
        const transcript = Array.from(ev.results)
          .map((r) => r[0].transcript)
          .join('');
        if (transcript && msgInput) {
          msgInput.value = (msgInput.value ? msgInput.value + ' ' : '') + transcript;
          msgInput.dispatchEvent(new Event('input'));
        }
      };
      rec.onend = () => {
        if (activeRecognition === rec) {
          activeRecognition = null;
          activeVoiceListening = false;
          activeVoiceUsesCloud = false;
          voiceBtn.classList.remove('recording');
        }
      };
      rec.onerror = (ev) => {
        if (activeRecognition === rec) {
          activeRecognition = null;
          activeVoiceListening = false;
          activeVoiceUsesCloud = false;
          voiceBtn.classList.remove('recording');
        }
        const errCode = String((ev && ev.error) || '').trim();
        if (errCode && errCode !== 'aborted' && errCode !== 'no-speech') {
          showToast(
            errCode === 'not-allowed' || errCode === 'service-not-allowed'
              ? '麦克风或语音识别权限被浏览器拒绝'
              : `语音识别中断 (${errCode})`
          );
        }
      };
      try {
        rec.start();
      } catch {
        abortActiveVoiceRecognition();
        showToast('无法启动语音识别，请检查麦克风权限');
      }
    };

    const probeLocalOnlySupport = async (): Promise<boolean> => {
      try {
        const probeInst = new SpeechRec();
        if (!('processLocally' in probeInst) || typeof SpeechRec.available !== 'function') {
          return false;
        }
        const status = await SpeechRec.available({ langs: ['zh-CN'], processLocally: true });
        return status === 'available';
      } catch {
        return false;
      }
    };

    voiceBtn.onclick = () => {
      if (activeVoiceListening && activeRecognition) {
        activeRecognition.stop();
        return;
      }
      if (voiceProbeInFlight) return;
      voiceProbeInFlight = true;
      const hostAtClick = state.activeHostId;
      void probeLocalOnlySupport()
        .then((localOnlySupported) => {
          if (!voiceProbeInFlight || hostAtClick !== state.activeHostId) {
            voiceProbeInFlight = false;
            return;
          }
          voiceProbeInFlight = false;
          if (localOnlySupported) {
            startRecognition(true);
            return;
          }
          runWithCloudSttConsent(state.activeHostId, () => startRecognition(false));
        })
        .catch(() => {
          voiceProbeInFlight = false;
        });
    };
  } else if (voiceBtn && msgInput) {
    voiceBtn.onclick = () => {
      msgInput.focus();
      showToast('当前浏览器未提供内置语音接口，可使用系统键盘麦克风直接听写输入');
    };
  }
  refreshVoiceUi();
}
