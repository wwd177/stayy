import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  closeAiCleanerModal,
  formatCleanerBytes,
  handleAiCleanerMessage,
  openAiCleanerModal,
  renderAiCleanerModal,
} from '../../src/features/ecosystem/ai-cleaner-ui';
import {
  formatSnapshotDiffHtml,
  handleSuperTeamsMessage,
  openSuperTeamsModal,
  renderSuperTeamsModal,
} from '../../src/features/ecosystem/super-teams-ui';
import { resetWorkspacePhase2State } from '../../src/net/ws-client';
import { state } from '../../src/state/store';

function buildEcosystemDomFixture(): void {
  document.body.innerHTML = `
    <div id="toast" class="toast"></div>
    <div id="aiCleanerModal" class="modal-backdrop">
      <div class="modal-sheet">
        <div id="aiCleanerSub"></div>
        <button id="refreshAiCleanerBtn"></button>
        <button id="closeAiCleanerBtn"></button>
        <div id="aiCleanerBody"></div>
      </div>
    </div>
    <div id="superTeamsModal" class="modal-backdrop">
      <div class="modal-sheet">
        <span id="stConnBadge"></span>
        <button id="refreshSuperTeamsBtn"></button>
        <button id="closeSuperTeamsBtn"></button>
        <div id="superTeamsBody"></div>
      </div>
    </div>
  `;
}

describe('Stayy V2.2 Ecosystem Workbenches (AI Cleaner & Super Teams)', () => {
  let sentFrames: Array<Record<string, unknown>> = [];

  beforeEach(() => {
    localStorage.clear();
    sentFrames = [];
    buildEcosystemDomFixture();
    resetWorkspacePhase2State();
    state.ws = {
      readyState: 1,
      send: (raw: string) => {
        sentFrames.push(JSON.parse(raw));
      },
    } as unknown as WebSocket;
  });

  it('formats bytes cleanly across B/KB/MB/GB/TB boundaries', () => {
    expect(formatCleanerBytes(null)).toBe('—');
    expect(formatCleanerBytes(undefined)).toBe('—');
    expect(formatCleanerBytes(512)).toBe('512 B');
    expect(formatCleanerBytes(2048)).toBe('2.00 KB');
    expect(formatCleanerBytes(5 * 1024 * 1024 * 1024)).toBe('5.00 GB');
  });

  it('renders AI Cleaner 4-tier cards with isolated zone vs full scan and diagnostic radar', () => {
    openAiCleanerModal();
    expect(document.getElementById('aiCleanerModal')!.classList.contains('show')).toBe(true);
    expect(sentFrames.some((f) => f.type === 'ai_cleaner_overview')).toBe(true);

    handleAiCleanerMessage({
      type: 'ai_cleaner_overview',
      ok: true,
      installed: true,
      appVersion: '3.5.0',
      scanning: false,
      activeScanId: '',
      activeZone: null,
      cumulativeFreedBytes: 72447080824,
      cumulativeRecycledBytes: 4096,
      zones: [
        {
          slug: 'antigravity',
          id: 'Antigravity',
          displayName: 'Antigravity',
          isReadOnlyZone: false,
          detected: true,
          running: true,
          runningProcessCount: 2,
          runningProcesses: ['Antigravity.exe'],
        },
        {
          slug: 'claude-code',
          id: 'ClaudeCode',
          displayName: 'Claude Code',
          isReadOnlyZone: false,
          detected: true,
          running: false,
          runningProcessCount: 0,
          runningProcesses: [],
        },
      ],
      lastFullScan: {
        scan_id: 'full-1',
        scope: 'full',
        zone: null,
        schemaVersion: '1.0',
        appVersion: '3.5.0',
        generatedAt: '2026-12-04T12:00:00Z',
        readOnly: true,
        status: 'ok',
        exitCode: 0,
        recycleBin: { available: true, bytes: 1048576, items: 3, formatted: '1.00 MB' },
        summary: {
          safeOnlineBytes: 1073741824,
          recycleCandidateBytes: 2147483648,
          offlineCacheBytes: 3221225472,
          diagnosticBytes: 9663676416,
          reclaimableBytesExclDiagnostic: 6442450944,
        },
        zones: [
          {
            slug: 'antigravity',
            id: 'Antigravity',
            displayName: 'Antigravity',
            isReadOnlyZone: false,
            detected: true,
            status: 'ok',
            accessDeniedCount: 0,
            ioErrorCount: 0,
            elapsedMs: 120,
            errorMessage: '',
            running: true,
            runningProcessCount: 2,
            safeOnlineBytes: 1073741824,
            recycleCandidateBytes: 2147483648,
            offlineCacheBytes: 3221225472,
            diagnosticBytes: 9663676416,
            candidates: [
              {
                title: 'Old Antigravity Logs',
                category: 'Logs',
                pathLabel: 'C:\\...\\Antigravity\\logs',
                tier: 'SafeOnline',
                tierBadge: '绿灯',
                actionType: 'Delete',
                canSelect: true,
                isReadOnlyDiagnostic: false,
                isCautionAlert: false,
                sizeBytes: 1073741824,
                sizeFormatted: '1.00 GB',
                fileCount: 12,
                junctionCount: 0,
                recentSkippedCount: 0,
                officialCommand: '',
                reason: '已过期日志文件',
                scanSkippedReasons: {},
              },
            ],
          },
        ],
      },
      zoneScans: {
        'claude-code': {
          scan_id: 'zone-cc-1',
          scope: 'zone',
          zone: 'claude-code',
          schemaVersion: '1.0',
          appVersion: '3.5.0',
          generatedAt: '2026-12-04T12:05:00Z',
          readOnly: true,
          status: 'partial',
          exitCode: 3,
          recycleBin: { available: true, bytes: 1048576, items: 3, formatted: '1.00 MB' },
          summary: {
            safeOnlineBytes: 102400,
            recycleCandidateBytes: 204800,
            offlineCacheBytes: 0,
            diagnosticBytes: 0,
            reclaimableBytesExclDiagnostic: 307200,
          },
          zones: [
            {
              slug: 'claude-code',
              id: 'ClaudeCode',
              displayName: 'Claude Code',
              isReadOnlyZone: false,
              detected: true,
              status: 'partial',
              accessDeniedCount: 1,
              ioErrorCount: 0,
              elapsedMs: 40,
              errorMessage: '',
              running: false,
              runningProcessCount: 0,
              safeOnlineBytes: 102400,
              recycleCandidateBytes: 204800,
              offlineCacheBytes: 0,
              diagnosticBytes: 0,
              candidates: [],
            },
          ],
        },
      },
      history: [],
    });

    const bodyText = document.getElementById('aiCleanerBody')!.textContent || '';
    expect(bodyText).toContain('全盘只读快照');
    expect(bodyText).toContain('安全在线缓存');
    expect(bodyText).toContain('只读空间雷达');
    expect(bodyText).toContain('不计入可回收');
    expect(bodyText).toContain('1.00 GB');
    expect(bodyText).toContain('9.00 GB');

    // Switch to Claude Code single-zone view -> MUST display isolated note and NOT erase full scan
    const zoneButtons = document.querySelectorAll('.eco-zone-main');
    (zoneButtons[1] as HTMLButtonElement).click();
    const zoneBodyText = document.getElementById('aiCleanerBody')!.textContent || '';
    expect(zoneBodyText).toContain('独立单区扫描 (Claude Code)');
    expect(zoneBodyText).toContain('不改动整机总计');
    expect(state.aiCleanerOverview?.lastFullScan?.summary.reclaimableBytesExclDiagnostic).toBe(6442450944);

    // Scan started -> cancel button appears -> scan result restores buttons
    handleAiCleanerMessage({ type: 'ai_cleaner_scan_started', scan_id: 's-run-1', zone: 'claude-code' });
    expect(document.getElementById('aiCleanerBody')!.textContent).toContain('取消「claude-code」扫描');
    handleAiCleanerMessage({ type: 'ai_cleaner_scan_result', ok: false, error_code: 'cancelled' });
    expect(document.getElementById('aiCleanerFullScanBtn')).not.toBeNull();
  });

  it('enforces read-only lock, preserves draft during streaming patch, resolves pinboard 409, and clears on reset', () => {
    if (typeof globalThis.CSS === 'undefined') {
      (globalThis as unknown as { CSS: { escape: (s: string) => string } }).CSS = {
        escape: (s: string) => s.replace(/[^a-zA-Z0-9_-]/g, '\\$&'),
      };
    }

    openSuperTeamsModal();
    expect(document.getElementById('superTeamsModal')!.classList.contains('show')).toBe(true);
    expect(sentFrames.some((f) => f.type === 'st_subscribe')).toBe(true);
    expect(sentFrames.some((f) => f.type === 'st_state')).toBe(true);

    handleSuperTeamsMessage({
      type: 'st_state',
      ok: true,
      configured: true,
      online: true,
      mode: 'online',
      stayy_write_allowed: false,
      userName: '测试主持人',
      agents: [
        {
          id: 'ag-1',
          name: 'Codex 审校',
          role: '架构审查',
          avatarText: '审',
          avatarBg: '#10a37f',
          adapter: 'codex',
          enabled: true,
          model: 'gpt-5.4',
          thinkingEffort: 'high',
          readOnlySafe: true,
          hasApiKey: true,
          ready: true,
        },
      ],
      chats: [
        {
          id: 'grp-1',
          type: 'group',
          name: '双核评审群',
          pinned: true,
          readOnly: false,
          unread: 0,
          updatedAt: 1733300000000,
          groupMode: 'dual_core',
          memberIds: ['ag-1'],
          leadAgentId: 'ag-1',
          reviewerAgentId: '',
          maxRounds: 2,
          workspaceLabel: 'stayy',
          messageCount: 2,
          lastPreview: '上一条发言',
          pinboardVersion: 3,
          taskCount: 1,
          openTaskCount: 1,
          busy: true,
          activeRunToken: 'rt-1',
        },
      ],
    });

    handleSuperTeamsMessage({
      type: 'st_chat_detail',
      ok: true,
      online: true,
      chat: {
        id: 'grp-1',
        type: 'group',
        name: '双核评审群',
        pinned: true,
        readOnly: false,
        unread: 0,
        updatedAt: 1733300000000,
        groupMode: 'dual_core',
        memberIds: ['ag-1'],
        leadAgentId: 'ag-1',
        reviewerAgentId: '',
        maxRounds: 2,
        workspaceLabel: 'stayy',
        messageCount: 2,
        lastPreview: '上一条发言',
        pinboardVersion: 3,
        taskCount: 1,
        openTaskCount: 1,
        busy: true,
        activeRunToken: 'rt-1',
        pinboard: { version: 3, content: '契约 v3', updatedAt: 1733299000000, updatedBy: '桌面端' },
        tasks: [{ id: 't1', title: '核对门禁', status: 'todo', assigneeId: 'ag-1', sourceMsgId: '', createdAt: 1, updatedAt: 1 }],
        messages: [
          {
            id: 'm1',
            role: 'user',
            senderName: '我',
            agentId: '',
            avatarText: '我',
            avatarBg: '#3b82f6',
            adapter: '',
            content: '发起审校',
            streaming: false,
            timestamp: 1733297000000,
          },
          {
            id: 'm2',
            role: 'assistant',
            senderName: 'Codex 审校',
            agentId: 'ag-1',
            avatarText: '审',
            avatarBg: '#10a37f',
            adapter: 'codex',
            content: '初始输出',
            streaming: true,
            readOnlyUsed: true,
            timestamp: 1733297500000,
          },
        ],
        totalMessages: 2,
        hasMore: false,
        oldestMessageId: 'm1',
      },
    });

    // Host read-only enforcement button MUST be disabled and explicitly say 宿主禁写
    const roBtn = document.getElementById('stReadOnlyToggleBtn') as HTMLButtonElement;
    expect(roBtn.disabled).toBe(true);
    expect(roBtn.textContent).toContain('宿主禁写：强制只读讨论');

    // Type user draft in #stMsgInput before streaming patch arrives
    const msgInput = document.getElementById('stMsgInput') as HTMLTextAreaElement;
    msgInput.value = '我正在打的中途草稿';
    msgInput.focus();

    // Streaming delta updates message node IN-PLACE without wiping #stMsgInput draft
    handleSuperTeamsMessage({
      type: 'st_event',
      event_name: 'chat_message_updated',
      payload: {
        chatId: 'grp-1',
        messageId: 'm2',
        patch: { content: '流式追加增量后的完整输出', streaming: false, durationMs: 1200 },
      },
    });
    const m2Node = document.querySelector('[data-st-msgid="m2"]');
    expect(m2Node?.textContent).toContain('流式追加增量后的完整输出');
    expect((document.getElementById('stMsgInput') as HTMLTextAreaElement).value).toBe('我正在打的中途草稿');

    // Pinboard 409 conflict banner & Adopt New button
    state.superTeamsActiveTab = 'pinboard';
    renderSuperTeamsModal();
    handleSuperTeamsMessage({
      type: 'st_pinboard_result',
      ok: false,
      error_code: 'version_conflict',
      pinboard: { version: 4, content: '桌面端更新契约 v4', updatedAt: 1733299999000, updatedBy: '桌面主持人' },
    });
    expect(document.getElementById('superTeamsBody')!.textContent).toContain('检测到黑板已被更新至 v4');
    const adoptBtn = Array.from(document.querySelectorAll('#superTeamsBody button')).find((b) =>
      b.textContent?.includes('采用新版')
    ) as HTMLButtonElement;
    adoptBtn.click();
    expect((document.getElementById('stPinboardEditor') as HTMLTextAreaElement).value).toBe('桌面端更新契约 v4');

    // Workspace switch reset MUST close both ecosystem modals & clear slices
    document.getElementById('aiCleanerModal')!.classList.add('show');
    resetWorkspacePhase2State();
    expect(state.aiCleanerOverview).toBeNull();
    expect(state.superTeamsState).toBeNull();
    expect(state.superTeamsActiveChat).toBeNull();
    expect(document.getElementById('aiCleanerModal')!.classList.contains('show')).toBe(false);
    expect(document.getElementById('superTeamsModal')!.classList.contains('show')).toBe(false);
  });

  it('handles AI Cleaner frozen DailySafe plan checklist, partial fallback, and close cancellation', () => {
    openAiCleanerModal();
    handleAiCleanerMessage({
      type: 'ai_cleaner_overview',
      ok: true,
      installed: true,
      bundled: true,
      appVersion: '3.5.0',
      scanning: false,
      activeScanId: '',
      activeZone: null,
      cumulativeFreedBytes: 1024,
      cumulativeRecycledBytes: 0,
      zones: [],
      lastFullScan: null,
      zoneScans: {},
      history: [],
    });

    expect(document.getElementById('aiCleanerSub')!.textContent).toContain('Stayy 原生内置引擎');
    expect(document.getElementById('aiCleanerLaunchGuiBtn')).toBeNull();
    const dailyBtn = document.getElementById('aiCleanerDailyPlanBtn') as HTMLButtonElement;
    dailyBtn.click();
    expect(sentFrames.some((f) => f.type === 'ai_cleaner_daily_plan' && f.mode === 'DailySafe')).toBe(true);

    // Partial scan blocked -> shows graceful ScheduledTemp fallback button
    handleAiCleanerMessage({
      type: 'ai_cleaner_daily_plan_result',
      ok: false,
      error_code: 'partial_scan_blocked',
      mode: 'DailySafe',
      fallback_mode: 'ScheduledTemp',
      message: '受保护目录访问受限 (Partial)',
    });
    expect(document.getElementById('aiCleanerPartialCard')!.textContent).toContain('Partial');
    const fbBtn = document.getElementById('aiCleanerScheduledTempBtn') as HTMLButtonElement;
    fbBtn.click();
    expect(sentFrames.some((f) => f.type === 'ai_cleaner_daily_plan' && f.mode === 'ScheduledTemp')).toBe(true);

    // Receive frozen plan rows -> uncheck row 2 -> inline confirm -> apply ONLY row 1
    handleAiCleanerMessage({
      type: 'ai_cleaner_daily_plan_result',
      ok: true,
      empty: false,
      plan_id: 'plan-unit-1',
      mode: 'ScheduledTemp',
      ttlSec: 90,
      totalBytes: 3072,
      totalFormatted: '3.00 KB',
      rows: [
        { id: 1, title: 'Temp A', pathLabel: '...\\a', sizeBytes: 1024, sizeFormatted: '1.00 KB', fileCount: 1, action: 'Delete' },
        { id: 2, title: 'Temp B', pathLabel: '...\\b', sizeBytes: 2048, sizeFormatted: '2.00 KB', fileCount: 2, action: 'Delete' },
      ],
    });
    const chk2 = document.querySelector('input[data-plan-row-id="2"]') as HTMLInputElement;
    chk2.checked = false;
    chk2.dispatchEvent(new Event('change'));
    (document.getElementById('aiCleanerPlanApplyBtn') as HTMLButtonElement).click();
    expect(document.getElementById('aiCleanerPlanConfirmApplyBtn')).not.toBeNull();
    (document.getElementById('aiCleanerPlanConfirmApplyBtn') as HTMLButtonElement).click();

    const applyFrame = sentFrames.find((f) => f.type === 'ai_cleaner_daily_apply');
    expect(applyFrame).toEqual({
      type: 'ai_cleaner_daily_apply',
      plan_id: 'plan-unit-1',
      selected_ids: [1],
    });

    // Closing modal while a plan is active MUST send ai_cleaner_daily_cancel
    handleAiCleanerMessage({
      type: 'ai_cleaner_daily_plan_result',
      ok: true,
      empty: false,
      plan_id: 'plan-unit-cancel',
      mode: 'DailySafe',
      ttlSec: 90,
      totalBytes: 1024,
      totalFormatted: '1.00 KB',
      rows: [{ id: 1, title: 'Temp A', pathLabel: '...\\a', sizeBytes: 1024, sizeFormatted: '1.00 KB', fileCount: 1, action: 'Delete' }],
    });
    closeAiCleanerModal();
    expect(sentFrames.some((f) => f.type === 'ai_cleaner_daily_cancel' && f.plan_id === 'plan-unit-cancel')).toBe(true);
  });

  it('renders V2.3 embedded Super Teams create-group whitelist, members tab, agent form guards & XSS-safe Diff drawer', () => {
    openSuperTeamsModal();
    expect(sentFrames.some((f) => f.type === 'st_workspaces')).toBe(true);

    handleSuperTeamsMessage({
      type: 'st_workspaces',
      ok: true,
      workspaces: [{ id: 'ws-alpha', label: 'stayy' }],
    });
    handleSuperTeamsMessage({
      type: 'st_state',
      ok: true,
      configured: true,
      embedded: true,
      online: true,
      mode: 'online',
      stayy_write_allowed: false,
      userName: '主持人',
      agents: [
        {
          id: 'antigravity',
          name: 'Antigravity',
          role: '本地主控',
          avatarText: 'AG',
          avatarBg: '#4f46e5',
          adapter: 'antigravity_sdk',
          enabled: true,
          model: 'gemini-4',
          thinkingEffort: 'auto',
          readOnlySafe: true,
          isBuiltin: true,
          isApiAdapter: false,
          hasApiKey: false,
          ready: true,
        },
        {
          id: 'custom-api-1',
          name: 'DeepSeek R1',
          role: '审校',
          avatarText: 'R1',
          avatarBg: '#0284c7',
          adapter: 'openai_api',
          enabled: true,
          model: 'deepseek-reasoner',
          thinkingEffort: 'high',
          readOnlySafe: true,
          baseUrl: 'https://api.deepseek.com/v1',
          isBuiltin: false,
          isApiAdapter: true,
          hasApiKey: true,
          ready: true,
        },
      ],
      chats: [
        {
          id: 'group-all',
          type: 'group',
          name: '全员群',
          pinned: true,
          readOnly: false,
          unread: 0,
          updatedAt: 1733300000000,
          groupMode: 'roundtable',
          memberIds: ['antigravity', 'custom-api-1'],
          maxRounds: 2,
          workspaceId: 'ws-alpha',
          workspaceLabel: 'stayy',
          messageCount: 1,
          lastPreview: 'hello',
          pinboardVersion: 0,
          taskCount: 0,
          openTaskCount: 0,
          busy: false,
          activeRunToken: '',
        },
      ],
    });

    // Native built-in badge without external wake/focus controls
    expect(document.getElementById('stConnBadge')!.textContent).toContain('原生内置 · 在线');
    expect(document.getElementById('stWakeBtn')).toBeNull();
    expect(document.getElementById('stFocusBtn')).toBeNull();

    // Create-group drawer uses ONLY whitelisted workspaceId select
    (document.getElementById('stNewGroupBtn') as HTMLButtonElement).click();
    const wsSel = document.getElementById('stCreateChatWs') as HTMLSelectElement;
    expect(wsSel.options.length).toBe(1);
    expect(wsSel.options[0].value).toBe('ws-alpha');
    (document.getElementById('stCreateChatName') as HTMLInputElement).value = '安全评审组';
    (document.getElementById('stSubmitCreateChatBtn') as HTMLButtonElement).click();
    expect(sentFrames.some((f) => f.type === 'st_chat_create' && f.workspace_id === 'ws-alpha')).toBe(true);
    (document.getElementById('stCloseSubDrawerBtn') as HTMLButtonElement)?.click();

    // Members tab: add API agent modal never renders cliPath/customArgs & sends st_agent_upsert
    (document.getElementById('stTab_members') as HTMLButtonElement).click();
    (document.getElementById('stAddAgentBtn') as HTMLButtonElement).click();
    const drawerHtml = document.getElementById('superTeamsSubDrawer')!.innerHTML;
    expect(drawerHtml).not.toContain('cliPath');
    expect(drawerHtml).not.toContain('customArgs');
    (document.getElementById('stAgentFormName') as HTMLInputElement).value = 'New GPT';
    (document.getElementById('stAgentFormModel') as HTMLInputElement).value = 'gpt-5';
    (document.getElementById('stAgentFormApiKey') as HTMLInputElement).value = 'sk-write-only-xyz';
    (document.getElementById('stSaveAgentBtn') as HTMLButtonElement).click();
    const upsertFrame = sentFrames.find((f) => f.type === 'st_agent_upsert');
    expect((upsertFrame?.agent as Record<string, unknown>)?.adapter).toBe('openai_api');
    expect((upsertFrame?.agent as Record<string, unknown>)?.apiKey).toBe('sk-write-only-xyz');

    // Snapshot diff XSS escape check + read-only host disables revert button
    const escapedDiff = formatSnapshotDiffHtml('+<script>alert(1)</script>\n-old');
    expect(escapedDiff).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(escapedDiff).not.toContain('<script>');
    handleSuperTeamsMessage({
      type: 'st_snapshot_diff_result',
      ok: true,
      snapshot: {
        id: 'snap-1',
        chatId: 'group-all',
        totalAdded: 1,
        totalRemoved: 1,
        reverted: false,
        partiallyReverted: false,
        files: [
          {
            relPath: 'xss.txt',
            status: 'modified',
            added: 1,
            removed: 1,
            reversible: true,
            itemReverted: false,
            diffText: '+<img src=x onerror=alert(1)>',
          },
        ],
      },
    });
    const diffDrawer = document.getElementById('superTeamsSubDrawer')!;
    expect(diffDrawer.querySelector('img')).toBeNull();
    expect(document.getElementById('stStartRevertBtn')).toBeNull();
    expect(diffDrawer.textContent).toContain('只读审阅');
  });

  it('supports V3.0 native CustomSelection candidate checkboxes and inline large-cleanup second confirmation', () => {
    openAiCleanerModal();
    handleAiCleanerMessage({
      type: 'ai_cleaner_overview',
      ok: true,
      installed: true,
      bundled: true,
      native: true,
      appVersion: '3.0.0-native',
      scanning: false,
      activeScanId: '',
      activeZone: null,
      cumulativeFreedBytes: 0,
      cumulativeRecycledBytes: 0,
      zones: [],
      zoneScans: {},
      history: [],
      lastFullScan: {
        scan_id: 'scan-v30',
        scope: 'full',
        zone: null,
        schemaVersion: '1.0',
        appVersion: '3.0.0-native',
        generatedAt: '2026-12-07T12:00:00Z',
        readOnly: true,
        status: 'ok',
        exitCode: 0,
        recycleBin: { available: true, bytes: 0, items: 0, formatted: '0 B' },
        summary: {
          safeOnlineBytes: 1024,
          recycleCandidateBytes: 600 * 1024 * 1024,
          offlineCacheBytes: 0,
          diagnosticBytes: 2048,
          reclaimableBytesExclDiagnostic: 1024 + 600 * 1024 * 1024,
        },
        zones: [
          {
            slug: 'claude-code',
            id: 'ClaudeCode',
            displayName: 'Claude Code',
            isReadOnlyZone: false,
            detected: true,
            status: 'ok',
            accessDeniedCount: 0,
            ioErrorCount: 0,
            elapsedMs: 12,
            running: false,
            runningProcessCount: 0,
            safeOnlineBytes: 1024,
            recycleCandidateBytes: 600 * 1024 * 1024,
            offlineCacheBytes: 0,
            diagnosticBytes: 2048,
            candidates: [
              {
                candidateId: 'cand-big-1',
                title: '大型缓存目录',
                category: 'Cache',
                pathLabel: '~\\.claude\\cache',
                tier: 'RecycleCandidate',
                tierBadge: '回收',
                actionType: 'Recycle',
                canSelect: true,
                isReadOnlyDiagnostic: false,
                isCautionAlert: false,
                sizeBytes: 600 * 1024 * 1024,
                sizeFormatted: '600 MB',
                fileCount: 5,
                junctionCount: 0,
                recentSkippedCount: 0,
                officialCommand: '',
                reason: '可移入系统回收站',
              },
              {
                candidateId: 'cand-ro-1',
                title: '只读模型雷达',
                category: 'Models',
                pathLabel: '~\\models',
                tier: 'ReadOnlyDiagnostic',
                tierBadge: '雷达',
                actionType: 'Diagnostic',
                canSelect: false,
                isReadOnlyDiagnostic: true,
                isCautionAlert: false,
                sizeBytes: 2048,
                sizeFormatted: '2.00 KB',
                fileCount: 1,
                junctionCount: 0,
                recentSkippedCount: 0,
                officialCommand: '',
                reason: '只读统计',
              },
            ],
          },
        ],
      },
    });

    // Only selectable non-diagnostic candidate renders checkbox
    const chks = document.querySelectorAll<HTMLInputElement>('input.eco-cand-chk');
    expect(chks.length).toBe(1);
    expect(chks[0].dataset.candidateId).toBe('cand-big-1');

    chks[0].checked = true;
    chks[0].dispatchEvent(new Event('change'));
    (document.getElementById('aiCleanerCustomPlanBtn') as HTMLButtonElement).click();

    const customPlanReq = sentFrames.find(
      (f) => f.type === 'ai_cleaner_daily_plan' && f.mode === 'CustomSelection'
    );
    expect(customPlanReq).toBeDefined();
    expect(customPlanReq?.candidate_ids).toEqual(['cand-big-1']);

    // Simulate backend returning frozen plan -> first apply triggers largeConfirmRequired -> inline second confirm sends confirm_large: true
    handleAiCleanerMessage({
      type: 'ai_cleaner_daily_plan_result',
      ok: true,
      empty: false,
      plan_id: 'plan-large-1',
      mode: 'CustomSelection',
      ttlSec: 90,
      totalBytes: 600 * 1024 * 1024,
      totalFormatted: '600 MB',
      rows: [
        {
          id: 1,
          title: '大型缓存目录',
          pathLabel: '~\\.claude\\cache',
          sizeBytes: 600 * 1024 * 1024,
          sizeFormatted: '600 MB',
          fileCount: 5,
          action: 'Recycle',
        },
      ],
    });
    handleAiCleanerMessage({
      type: 'ai_cleaner_daily_apply_result',
      ok: false,
      largeConfirmRequired: true,
      error_code: 'large_cleanup_requires_desktop_confirm',
      message: '所选体积超过 500MB，请二次确认',
    });

    // Plan stays alive and exposes inline second confirmation button
    const inlineBtn = document.getElementById('aiCleanerLargeInlineConfirmBtn') as HTMLButtonElement;
    expect(inlineBtn).not.toBeNull();
    expect(document.getElementById('aiCleanerLargeLaunchBtn')).toBeNull();
    inlineBtn.click();

    const confirmFrame = sentFrames.find(
      (f) => f.type === 'ai_cleaner_daily_apply' && f.confirm_large === true
    );
    expect(confirmFrame).toEqual({
      type: 'ai_cleaner_daily_apply',
      plan_id: 'plan-large-1',
      selected_ids: [1],
      confirm_large: true,
    });
  });
});
