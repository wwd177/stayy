import { beforeEach, describe, expect, it, vi } from 'vitest';
import { sendChat, uploadFile } from '../../src/features/chat/composer';
import {
  closeAiCleanerModal,
  handleAiCleanerMessage,
  openAiCleanerModal,
} from '../../src/features/ecosystem/ai-cleaner-ui';
import {
  handleSuperTeamsMessage,
  openSuperTeamsModal,
  openSuperTeamsWithDraft,
} from '../../src/features/ecosystem/super-teams-ui';
import { openDesktopModal } from '../../src/features/remote/desktop';
import { openWsModal, renderFilePreview } from '../../src/features/workspace/inspector';
import { renderTerminalTab } from '../../src/features/workspace/terminal-ui';
import { attachImgTicketRetry, openLightbox } from '../../src/media/tickets';
import { initAuthBindings, resetWorkspacePhase2State } from '../../src/net/ws-client';
import { canAutoReloadForSw } from '../../src/pwa/sw-lifecycle';
import { getHostProfile, upsertHostProfile } from '../../src/state/host-store';
import { actions, state } from '../../src/state/store';
import { copyTextSafe } from '../../src/utils/escape';

class MockSocket {
  readyState = 1;
  bufferedAmount = 0;
  sent: Array<Record<string, unknown>> = [];
  send(raw: string): void {
    this.sent.push(JSON.parse(raw));
  }
}

describe('Stayy V2.7 Full Bug-Kill Frontend Regression Suite', () => {
  let sock: MockSocket;

  beforeEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
    document.body.innerHTML = `
      <div id="toast" class="toast"></div>
      <div id="chatScroll"><div id="emptyHero"></div></div>
      <div id="attStrip" style="display:none"></div>
      <textarea id="msgInput"></textarea>
      <div id="authModal" class="overlay">
        <div id="authModalDesc"></div>
        <input id="tokenInput" />
        <button id="saveTokenBtn" type="button">保存</button>
      </div>
      <div id="deskModal" class="overlay">
        <span id="deskTs"></span>
        <img id="deskImg" />
        <div id="deskMonitorBar"></div>
        <div id="deskWindowsBar"></div>
        <button id="deskAttachAiBtn" type="button">截屏发给 AI</button>
      </div>
      <div id="wsModal" class="overlay">
        <div id="wsBody"></div>
      </div>
      <div id="aiCleanerModal" class="overlay">
        <div id="aiCleanerSub"></div>
        <div id="aiCleanerBody"></div>
      </div>
      <div id="superTeamsModal" class="overlay">
        <span id="stConnBadge"></span>
        <button id="stWakeBtn"></button>
        <button id="stFocusBtn"></button>
        <div id="superTeamsBody"></div>
      </div>
      <div id="lightbox" class="overlay"><img id="lightboxImg" /></div>
    `;
    sock = new MockSocket();
    state.ws = sock as unknown as WebSocket;
    state.connEpoch = 1;
    state.activeHostId = 'host-a';
    state.activeSlot = 'ide:slot-a';
    state.apiBase = '';
    state.token = '';
    state.isStaticShell = false;
    state.useRemoteHostRouting = false;
    state.isStreaming = false;
    state.optimisticWaitRowId = null;
    state.pendingLocalUserIds.clear();
    state.pendingAttachments = [];
    state.slotAttachments = {};
    state.activeUploads.clear();
    state.failedUploads.clear();
    state.outboundQueue = [];
    state.taskRuns.clear();
    state.termId = '';
    state.termStatus = 'idle';
    state.termOutput = '';
    state.wsSearchQuery = '';
    state.wsSearchLoading = false;
    state.wsSearchResult = null;
    state.deskWindows = [];
    state.deskMonitors = [];
    state.aiCleanerOverview = null;
    state.aiCleanerScanning = false;
    state.aiCleanerPlanLoading = false;
    state.aiCleanerApplying = false;
    state.aiCleanerPlan = null;
    state.aiCleanerPlanSelectedIds = [];
    state.aiCleanerPlanConfirming = false;
    state.superTeamsState = null;
    state.superTeamsActiveChatId = '';
    state.superTeamsActiveChat = null;
    state.superTeamsActiveTab = 'chat';
    state.superTeamsActiveSubModal = '';
    state.superTeamsWorkspaces = [];
    state.superTeamsSending = false;
    state.superTeamsSnapshotReverting = false;
    state.mediaTicketCache.clear();
    state.mediaTicketIssuedAt.clear();
    state.mediaTicketLastReqAt.clear();
    state.mediaTicketPendingReqs.clear();
    state.serverCapabilities = {
      remote_terminal: { enabled: true, backend: 'conpty' },
      super_teams: { enabled: true },
      ai_cleaner: { enabled: true },
    } as typeof state.serverCapabilities;
    actions.connect = vi.fn();
    actions.syncManifestToken = vi.fn();
    actions.refreshSendBtnVisual = vi.fn();
    actions.setPlusOpen = vi.fn();
    actions.setMainView = vi.fn();
    actions.renderDeskMonitorBar = vi.fn();
    actions.renderDeskWindowsBar = vi.fn();
    actions.revokeDeskBlobUrl = vi.fn();
    actions.refreshVoiceUi = vi.fn();
    actions.renderWsInspector = vi.fn();
  });

  it('FE-P0-1: remote host routing with empty apiBase must NEVER POST target token to same-origin /api/auth/login', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}', { status: 200 }));
    upsertHostProfile({ hostId: 'host-b', hostLabel: 'PC-B', endpoints: { tailscaleUrl: 'https://pc-b.ts.net' } }, true);
    state.isStaticShell = false;
    state.useRemoteHostRouting = true;
    state.apiBase = '';
    state.activeHostId = 'host-b';

    initAuthBindings();
    const inp = document.getElementById('tokenInput') as HTMLInputElement;
    inp.value = 'host-b-secret-token-xyz';
    (document.getElementById('saveTokenBtn') as HTMLButtonElement).click();
    await Promise.resolve();

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(state.token).toBe('host-b-secret-token-xyz');
    expect(getHostProfile('host-b')?.token).toBe('host-b-secret-token-xyz');
  });

  it('FE-P0-2: terminal-ui and file preview escape untrusted backend/termId/href values', () => {
    state.serverCapabilities = {
      remote_terminal: { enabled: true, backend: '<img src=x onerror=alert(1)>' },
    } as typeof state.serverCapabilities;
    const body = document.getElementById('wsBody')!;
    renderTerminalTab(body);
    expect(body.querySelector('img')).toBeNull();
    expect(body.textContent).toContain('<img src=x onerror=alert(1)>');

    state.termStatus = 'running';
    state.termId = 't-<script>evil()</script>';
    renderTerminalTab(body);
    expect(body.querySelector('script')).toBeNull();
    expect(body.textContent).toContain('t-<script>evil()</script>');

    renderFilePreview({
      ok: true,
      name: 'a.txt',
      path: 'a.txt',
      content: 'hello',
      media_id: 'm1" onclick="alert(1)',
      media_ticket: 'tk1',
    });
    const link = body.querySelector('.file-dl-link') as HTMLAnchorElement;
    expect(link).not.toBeNull();
    expect(link.getAttribute('onclick')).toBeNull();
  });

  it('FE-P0-3: switching host mid-upload aborts cleanly without polluting failedUploads', async () => {
    const file = new File([new Uint8Array(1024)], 'big.bin', { type: 'application/octet-stream' });
    const origSlice = file.slice.bind(file);
    vi.spyOn(file, 'slice').mockImplementation((start?: number, end?: number) => {
      const b = origSlice(start, end);
      b.arrayBuffer = async () => {
        state.connEpoch += 1;
        state.activeHostId = 'host-b';
        return new ArrayBuffer(1024);
      };
      return b;
    });

    await uploadFile(file);
    expect(state.failedUploads.size).toBe(0);
    expect(state.activeUploads.size).toBe(0);
  });

  it('FE-P1-1 & FE-P1-5: openSuperTeamsWithDraft preserves prefill across initial st_state -> st_chat_detail and st_workspaces keeps form input', () => {
    openSuperTeamsWithDraft('请双核审查这段关键补丁');
    // First frame arrives with activeChat still null -> draft MUST NOT be discarded
    handleSuperTeamsMessage({
      type: 'st_state',
      ok: true,
      embedded: true,
      online: true,
      mode: 'embedded_daemon',
      stayy_write_allowed: false,
      agents: [{ id: 'a1', name: 'Astra', role: '红队', adapter: 'openai_api', enabled: true, ready: true, isApiAdapter: true }],
      chats: [{ id: 'g1', type: 'group', name: '审查群', groupMode: 'dual_core', memberIds: ['a1'], busy: false, readOnly: true }],
    });
    expect(document.getElementById('stMsgInput')).toBeNull();

    // Second frame delivers chat detail -> #stMsgInput mounts and receives the draft
    handleSuperTeamsMessage({
      type: 'st_chat_detail',
      ok: true,
      chat: {
        id: 'g1',
        type: 'group',
        name: '审查群',
        groupMode: 'dual_core',
        memberIds: ['a1'],
        busy: false,
        readOnly: true,
        messages: [],
        tasks: [],
      },
    });
    const ta = document.getElementById('stMsgInput') as HTMLTextAreaElement;
    expect(ta).not.toBeNull();
    expect(ta.value).toBe('请双核审查这段关键补丁');

    // Open create_chat drawer, type group name, then receive late st_workspaces -> typed name survives!
    (document.getElementById('stNewGroupBtn') as HTMLButtonElement).click();
    const nameInp = document.getElementById('stCreateChatName') as HTMLInputElement;
    nameInp.value = '我的自定义审查群';
    handleSuperTeamsMessage({
      type: 'st_workspaces',
      ok: true,
      workspaces: [{ id: 'ws-1', label: 'stayy', is_stayy_active: true }],
    });
    expect((document.getElementById('stCreateChatName') as HTMLInputElement).value).toBe('我的自定义审查群');
    expect((document.getElementById('stCreateChatWs') as HTMLSelectElement).value).toBe('ws-1');
  });

  it('FE-P1-2 & FE-P0-4: main sheets are mutually exclusive and resetWorkspacePhase2State clears stale workspace/desktop state', () => {
    openAiCleanerModal();
    expect(document.getElementById('aiCleanerModal')!.classList.contains('show')).toBe(true);
    openDesktopModal();
    expect(document.getElementById('deskModal')!.classList.contains('show')).toBe(true);
    expect(document.getElementById('aiCleanerModal')!.classList.contains('show')).toBe(false);
    openWsModal('files');
    expect(document.getElementById('wsModal')!.classList.contains('show')).toBe(true);
    expect(document.getElementById('deskModal')!.classList.contains('show')).toBe(false);

    state.wsSearchQuery = 'secret';
    state.wsSearchResult = { ok: true, query: 'secret', files: [], matches: [], scanned_files: 1, truncated: false };
    state.deskWindows = [{ hwnd: 1, title: 'Old', process: 'a.exe', active: true }];
    resetWorkspacePhase2State();
    expect(state.wsSearchQuery).toBe('');
    expect(state.wsSearchResult).toBeNull();
    expect(state.deskWindows).toEqual([]);
  });

  it('FE-P1-4: canAutoReloadForSw blocks reload when ecosystem modals, active plans, or terminal are active', () => {
    expect(canAutoReloadForSw()).toBe(true);
    document.getElementById('superTeamsModal')!.classList.add('show');
    expect(canAutoReloadForSw()).toBe(false);
    document.getElementById('superTeamsModal')!.classList.remove('show');
    expect(canAutoReloadForSw()).toBe(true);

    state.termStatus = 'running';
    expect(canAutoReloadForSw()).toBe(false);
    state.termStatus = 'idle';

    state.aiCleanerPlan = {
      planId: 'p1',
      mode: 'DailySafe',
      ttlSec: 90,
      expiresAt: Date.now() + 90000,
      rows: [],
      totalBytes: 0,
      totalFormatted: '0 B',
    };
    expect(canAutoReloadForSw()).toBe(false);
  });

  it('FE-P1-6: stale ai_cleaner_daily_cancel_result does not wipe newer plan & applying survives modal close', () => {
    openAiCleanerModal();
    state.aiCleanerPlan = {
      planId: 'plan-new',
      mode: 'DailySafe',
      ttlSec: 90,
      expiresAt: Date.now() + 90000,
      rows: [],
      totalBytes: 100,
      totalFormatted: '100 B',
    };
    handleAiCleanerMessage({ type: 'ai_cleaner_daily_cancel_result', ok: true, plan_id: 'plan-old' });
    expect(state.aiCleanerPlan?.planId).toBe('plan-new');

    state.aiCleanerApplying = true;
    closeAiCleanerModal();
    expect(state.aiCleanerApplying).toBe(true);
    expect(sock.sent.some((f) => f.type === 'ai_cleaner_daily_cancel')).toBe(false);
  });

  it('FE-P1-8: attachImgTicketRetry reads live dataset.mediaId when reused on lightbox image', () => {
    const img = document.getElementById('lightboxImg') as HTMLImageElement;
    // Pre-seed cache so openLightbox itself doesn't trigger proactive ticket fetch
    state.mediaTicketCache.set('m1', 'tk1');
    state.mediaTicketIssuedAt.set('m1', Date.now());
    state.mediaTicketCache.set('m2', 'tk2');
    state.mediaTicketIssuedAt.set('m2', Date.now());

    openLightbox('/dl/m1', 'm1');
    openLightbox('/dl/m2', 'm2');
    sock.sent.length = 0;
    state.mediaTicketLastReqAt.clear();

    img.dispatchEvent(new Event('error'));
    const reqs = sock.sent.filter((f) => f.type === 'request_media_ticket');
    expect(reqs.length).toBe(1);
    expect(reqs[0]?.media_id).toBe('m2');
  });

  it('FE-P1-9: copyTextSafe shows toast confirmation when btnEl is null', async () => {
    Object.defineProperty(window, 'isSecureContext', { value: true, configurable: true });
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
      configurable: true,
    });
    await copyTextSafe('# Transcript', null, '已复制 Markdown 全文');
    const toast = document.getElementById('toast')!;
    expect(toast.classList.contains('show')).toBe(true);
    expect(toast.textContent).toBe('已复制 Markdown 全文');
  });

  it('FE-P1-10: active upload in slot A does not block sending plain text in slot B', () => {
    state.activeUploads.set('up-a', {
      name: 'a.zip',
      size: 100,
      pct: 50,
      previewUrl: '',
      hostId: 'host-a',
      slot: 'ide:slot-a',
    });
    state.activeSlot = 'codex:slot-b';
    const inp = document.getElementById('msgInput') as HTMLTextAreaElement;
    inp.value = '发给会话 B 的纯文本';
    sendChat();
    const chatFrame = sock.sent.find((f) => f.type === 'chat');
    expect(chatFrame).toBeDefined();
    expect(chatFrame?.slot).toBe('codex:slot-b');
    expect(chatFrame?.text).toBe('发给会话 B 的纯文本');
  });
});
