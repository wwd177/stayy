import { notifyBackgroundEvent, safeWsSend } from '../../net/ws-client';
import { $, actions, state } from '../../state/store';
import type {
  AiCleanerApplyResult,
  AiCleanerCandidate,
  AiCleanerDailyPlanRow,
  AiCleanerOverview,
  AiCleanerScanSnapshot,
  AiCleanerZoneMeta,
  AiCleanerZoneReport,
} from '../../types/protocol';
import { copyTextSafe, escapeHtml, showToast } from '../../utils/escape';
import { svgIcon } from '../../utils/icons';

let aiCleanerPlanCountdownTimer: ReturnType<typeof setInterval> | null = null;

function clearPlanExpireTimer(): void {
  if (state.aiCleanerPlanExpireTimer) {
    clearTimeout(state.aiCleanerPlanExpireTimer);
    state.aiCleanerPlanExpireTimer = null;
  }
  if (aiCleanerPlanCountdownTimer) {
    clearInterval(aiCleanerPlanCountdownTimer);
    aiCleanerPlanCountdownTimer = null;
  }
}

function updatePlanCountdownDom(): void {
  const el = $('aiCleanerPlanCountdown');
  if (!el || !state.aiCleanerPlan) return;
  const remSec = Math.max(0, Math.ceil((state.aiCleanerPlan.expiresAt - Date.now()) / 1000));
  el.textContent = `剩余 ${remSec}s`;
}

function schedulePlanExpireTimer(expiresAt: number): void {
  clearPlanExpireTimer();
  const remainingMs = Math.max(1000, expiresAt - Date.now());
  aiCleanerPlanCountdownTimer = setInterval(updatePlanCountdownDom, 1000);
  state.aiCleanerPlanExpireTimer = setTimeout(() => {
    clearPlanExpireTimer();
    if (!state.aiCleanerPlan || state.aiCleanerApplying) return;
    state.aiCleanerPlan = null;
    state.aiCleanerPlanSelectedIds = [];
    state.aiCleanerPlanConfirming = false;
    state.aiCleanerLargeConfirmPending = false;
    state.aiCleanerLargeConfirmPrompt = '';
    showToast('安全清理冻结计划已过期，请重新生成', 3200);
    if ($('aiCleanerModal')?.classList.contains('show')) {
      renderAiCleanerModal();
    }
  }, remainingMs);
}

export function formatCleanerBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) return '—';
  const n = Math.max(0, Number(bytes));
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = n / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

function formatIsoBrief(iso: string | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 16);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${d.getMonth() + 1}/${d.getDate()} ${hh}:${mm}:${ss}`;
}

export function requestAiCleanerOverview(refreshZones = true): void {
  safeWsSend({ type: 'ai_cleaner_overview', refresh_zones: refreshZones });
}

export function triggerAiCleanerScan(zone: string | null = null): void {
  if (state.aiCleanerScanning || state.aiCleanerPlanLoading || state.aiCleanerApplying || state.aiCleanerPlan) {
    showToast('当前已有体检扫描或冻结清理计划进行中');
    return;
  }
  if (!safeWsSend({ type: 'ai_cleaner_scan', ...(zone ? { zone } : {}) })) {
    showToast('尚未连接电脑端网关');
    return;
  }
  state.aiCleanerScanning = true;
  state.aiCleanerActiveZone = zone;
  renderAiCleanerModal();
}

export function cancelAiCleanerScan(): void {
  safeWsSend({ type: 'ai_cleaner_scan_cancel', scan_id: state.aiCleanerScanId });
}

export function triggerAiCleanerDailyPlan(
  mode: 'DailySafe' | 'ScheduledTemp' | 'CustomSelection' = 'DailySafe',
  candidateIds?: string[],
  zone?: string
): void {
  if (state.aiCleanerScanning || state.aiCleanerPlanLoading || state.aiCleanerApplying) {
    showToast('当前有清理或体检任务运行中，请稍候');
    return;
  }
  if (mode === 'CustomSelection' && (!candidateIds || !candidateIds.length)) {
    showToast('请先在下方勾选要清理的安全候选项');
    return;
  }
  if (state.aiCleanerPlan?.planId) {
    clearPlanExpireTimer();
    safeWsSend({ type: 'ai_cleaner_daily_cancel', plan_id: state.aiCleanerPlan.planId });
    state.aiCleanerPlan = null;
    state.aiCleanerPlanSelectedIds = [];
  }
  state.aiCleanerPartialBlocked = null;
  state.aiCleanerLastApplyResult = null;
  state.aiCleanerPlanConfirming = false;
  state.aiCleanerLargeConfirmPending = false;
  state.aiCleanerLargeConfirmPrompt = '';
  state.aiCleanerPlanLoading = true;
  const payload: Record<string, unknown> = { type: 'ai_cleaner_daily_plan', mode };
  if (candidateIds && candidateIds.length) {
    payload.candidate_ids = [...candidateIds];
  }
  if (zone && zone !== 'all') {
    payload.zone = zone;
  }
  if (!safeWsSend(payload)) {
    state.aiCleanerPlanLoading = false;
    showToast('尚未连接电脑端网关');
    renderAiCleanerModal();
    return;
  }
  renderAiCleanerModal();
}

export function applyAiCleanerDailyPlan(confirmLarge = false): void {
  const plan = state.aiCleanerPlan;
  if (!plan?.planId || state.aiCleanerApplying) return;
  if (!state.aiCleanerPlanSelectedIds.length) {
    showToast('请至少勾选一项要清理的安全项目');
    return;
  }
  state.aiCleanerApplying = true;
  state.aiCleanerPlanConfirming = false;
  if (confirmLarge) {
    state.aiCleanerLargeConfirmPending = false;
    state.aiCleanerLargeConfirmPrompt = '';
  }
  if (
    !safeWsSend({
      type: 'ai_cleaner_daily_apply',
      plan_id: plan.planId,
      selected_ids: [...state.aiCleanerPlanSelectedIds],
      ...(confirmLarge ? { confirm_large: true } : {}),
    })
  ) {
    state.aiCleanerApplying = false;
    showToast('尚未连接电脑端网关');
  }
  renderAiCleanerModal();
}

export function cancelAiCleanerDailyPlan(): void {
  clearPlanExpireTimer();
  const plan = state.aiCleanerPlan;
  if (plan?.planId || state.aiCleanerPlanLoading) {
    safeWsSend({ type: 'ai_cleaner_daily_cancel', plan_id: plan?.planId || '' });
  }
  state.aiCleanerPlanLoading = false;
  state.aiCleanerPlan = null;
  state.aiCleanerPlanSelectedIds = [];
  state.aiCleanerPlanConfirming = false;
  state.aiCleanerLargeConfirmPending = false;
  state.aiCleanerLargeConfirmPrompt = '';
  renderAiCleanerModal();
}

export function isAiCleanerSupportedByGateway(): boolean {
  return !state.serverCapabilities || Boolean(state.serverCapabilities.ai_cleaner?.enabled);
}

function clearAiCleanerLoadTimer(): void {
  if (state.aiCleanerLoadTimer) {
    clearTimeout(state.aiCleanerLoadTimer);
    state.aiCleanerLoadTimer = null;
  }
}

export function openAiCleanerModal(): void {
  actions.closeConflictingMainSheets('aiCleanerModal');
  clearAiCleanerLoadTimer();
  state.aiCleanerLoadTimedOut = false;
  $('aiCleanerModal')?.classList.add('show');
  if (!isAiCleanerSupportedByGateway()) {
    renderAiCleanerModal();
    return;
  }
  renderAiCleanerModal();
  requestAiCleanerOverview(true);
  if (!state.aiCleanerOverview) {
    state.aiCleanerLoadTimer = setTimeout(() => {
      state.aiCleanerLoadTimer = null;
      if (!state.aiCleanerOverview && $('aiCleanerModal')?.classList.contains('show')) {
        state.aiCleanerLoadTimedOut = true;
        renderAiCleanerModal();
      }
    }, 6000);
  }
}

export function handleAiCleanerEscape(): boolean {
  if (!$('aiCleanerModal')?.classList.contains('show')) return false;
  if (state.aiCleanerLargeConfirmPending) {
    state.aiCleanerLargeConfirmPending = false;
    state.aiCleanerLargeConfirmPrompt = '';
    renderAiCleanerModal();
    return true;
  }
  if (state.aiCleanerPlanConfirming) {
    state.aiCleanerPlanConfirming = false;
    renderAiCleanerModal();
    return true;
  }
  closeAiCleanerModal();
  return true;
}

export function buildRedactedCleanerSummaryForStayy(opts: {
  scopeLabel: string;
  status: string;
  safeBytes: number | null;
  recycleBytes: number | null;
  offlineBytes: number | null;
  diagBytes: number | null;
  runningProcesses: string[];
  partialMessage?: string;
}): string {
  const lines: string[] = [
    `[来自 AI 清理助手 · ${opts.scopeLabel}（已脱敏，不含本机路径）]`,
    `- 扫描状态：${opts.status || 'ok'}`,
    `- 安全在线缓存：${formatCleanerBytes(opts.safeBytes)} · 建议进回收站：${formatCleanerBytes(opts.recycleBytes)} · 需退出后清理：${formatCleanerBytes(opts.offlineBytes)} · 只读雷达：${formatCleanerBytes(opts.diagBytes)}`,
  ];
  const uniqueProcs = Array.from(new Set((opts.runningProcesses || []).map((p) => String(p || '').trim()).filter(Boolean))).slice(0, 10);
  if (uniqueProcs.length) {
    lines.push(`- 当前运行中相关进程：${uniqueProcs.join(', ')}`);
  }
  if (opts.partialMessage) {
    lines.push(`- 拦截说明：${opts.partialMessage.slice(0, 260)}`);
  }
  lines.push('', '请结合以上统计给出安全释放空间的建议或进程占用排查步骤：');
  return lines.join('\n');
}

function sendCleanerReportToMainChat(summaryText: string): void {
  const clean = String(summaryText || '').trim();
  if (!clean) return;
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  const sk = state.activeSlot || 'default-chat';
  state.slotDrafts[sk] = clean;
  closeAiCleanerModal();
  actions.setMainView('home');
  if (msgInput) {
    msgInput.value = clean;
    msgInput.dispatchEvent(new Event('input'));
    msgInput.focus();
  }
  showToast('已将脱敏体检摘要填入 Stayy 主会话输入框');
}

export function closeAiCleanerModal(): void {
  clearAiCleanerLoadTimer();
  state.aiCleanerLoadTimedOut = false;
  if (!state.aiCleanerApplying) {
    clearPlanExpireTimer();
    if (state.aiCleanerPlan?.planId || state.aiCleanerPlanLoading) {
      safeWsSend({ type: 'ai_cleaner_daily_cancel', plan_id: state.aiCleanerPlan?.planId || '' });
    }
    state.aiCleanerPlanLoading = false;
    state.aiCleanerPlan = null;
    state.aiCleanerPlanSelectedIds = [];
    state.aiCleanerPlanConfirming = false;
    state.aiCleanerLargeConfirmPending = false;
    state.aiCleanerLargeConfirmPrompt = '';
    state.aiCleanerPartialBlocked = null;
    state.aiCleanerSelectedCandidateIds = [];
  }
  $('aiCleanerModal')?.classList.remove('show');
}

function collectAllKnownSelectableCandidateIds(ov: AiCleanerOverview | null): Set<string> {
  const valid = new Set<string>();
  if (!ov) return valid;
  const collectZones = (zones?: AiCleanerZoneReport[]) => {
    (zones || []).forEach((z) => {
      (z.candidates || []).forEach((c) => {
        if (c && c.canSelect && !c.isReadOnlyDiagnostic && c.candidateId) {
          valid.add(String(c.candidateId));
        }
      });
    });
  };
  if (ov.lastFullScan?.zones) collectZones(ov.lastFullScan.zones);
  Object.values(ov.zoneScans || {}).forEach((sc) => {
    if (sc?.zones) collectZones(sc.zones);
  });
  return valid;
}

export function syncDrawerCleanerBadge(): void {
  const el = $('drawerCleanerBadge');
  if (!el) return;
  const ov = state.aiCleanerOverview;
  if (state.aiCleanerScanning) {
    el.textContent = '体检中';
    el.style.display = 'inline-block';
    return;
  }
  if (ov && Number(ov.cumulativeFreedBytes || 0) > 0) {
    el.textContent = formatCleanerBytes(Number(ov.cumulativeFreedBytes || 0));
    el.style.display = 'inline-block';
    return;
  }
  el.textContent = '';
  el.style.display = 'none';
}

export function handleAiCleanerMessage(data: Record<string, unknown>): void {
  const mtype = String(data.type || '');
  if (mtype === 'ai_cleaner_overview') {
    clearAiCleanerLoadTimer();
    state.aiCleanerLoadTimedOut = false;
    const ov = data as unknown as AiCleanerOverview;
    state.aiCleanerOverview = ov;
    state.aiCleanerScanning = Boolean(ov.scanning);
    state.aiCleanerScanId = String(ov.activeScanId || '');
    state.aiCleanerActiveZone = ov.activeZone || null;
    if (ov.planActive === false && (state.aiCleanerPlan || state.aiCleanerPlanLoading || state.aiCleanerApplying)) {
      clearPlanExpireTimer();
      state.aiCleanerPlanLoading = false;
      state.aiCleanerApplying = false;
      state.aiCleanerPlan = null;
      state.aiCleanerPlanSelectedIds = [];
      state.aiCleanerPlanConfirming = false;
      state.aiCleanerLargeConfirmPending = false;
      state.aiCleanerLargeConfirmPrompt = '';
    }
    const validIds = collectAllKnownSelectableCandidateIds(ov);
    if (validIds.size > 0) {
      state.aiCleanerSelectedCandidateIds = state.aiCleanerSelectedCandidateIds.filter((id) => validIds.has(id));
    }
    syncDrawerCleanerBadge();
    if ($('aiCleanerModal')?.classList.contains('show')) {
      renderAiCleanerModal();
    }
    return;
  }
  if (mtype === 'ai_cleaner_scan_started') {
    state.aiCleanerScanning = true;
    state.aiCleanerScanId = String(data.scan_id || '');
    state.aiCleanerActiveZone = data.zone ? String(data.zone) : null;
    syncDrawerCleanerBadge();
    if ($('aiCleanerModal')?.classList.contains('show')) {
      renderAiCleanerModal();
    }
    showToast(state.aiCleanerActiveZone ? `正在只读体检「${state.aiCleanerActiveZone}」...` : '正在全盘只读空间体检...');
    return;
  }
  if (mtype === 'ai_cleaner_scan_result') {
    state.aiCleanerScanning = false;
    state.aiCleanerScanId = '';
    const scannedZone = data.zone ? String(data.zone) : null;
    state.aiCleanerActiveZone = null;
    if (data.ok && data.scan) {
      const scan = data.scan as AiCleanerScanSnapshot;
      if (state.aiCleanerOverview) {
        if (scannedZone) {
          state.aiCleanerOverview.zoneScans = {
            ...(state.aiCleanerOverview.zoneScans || {}),
            [scannedZone]: scan,
          };
        } else {
          state.aiCleanerOverview.lastFullScan = scan;
        }
        const validIds = collectAllKnownSelectableCandidateIds(state.aiCleanerOverview);
        state.aiCleanerSelectedCandidateIds = state.aiCleanerSelectedCandidateIds.filter((id) => validIds.has(id));
      }
      state.aiCleanerSelectedZoneTab = scannedZone || 'all';
      showToast(
        scan.status === 'partial'
          ? '体检已完成（部分受限目录已跳过并标为 partial）'
          : scannedZone
            ? `专区「${scannedZone}」只读体检完成`
            : '全盘 AI 空间只读体检完成',
        2600
      );
      notifyBackgroundEvent(
        '空间清理 · Stayy',
        scannedZone ? `专区「${scannedZone}」只读体检已完成` : '全盘 AI 空间只读体检已完成，点击查看报告',
        'stayy-aicleaner'
      );
    } else if (data.error_code !== 'cancelled') {
      showToast(String(data.message || '空间体检失败'), 3200);
    }
    syncDrawerCleanerBadge();
    if ($('aiCleanerModal')?.classList.contains('show')) {
      renderAiCleanerModal();
    }
    return;
  }
  if (mtype === 'ai_cleaner_daily_plan_result') {
    const modalVisible = Boolean($('aiCleanerModal')?.classList.contains('show'));
    state.aiCleanerPlanLoading = false;
    state.aiCleanerApplying = false;
    state.aiCleanerPlanConfirming = false;
    if (!modalVisible) {
      clearPlanExpireTimer();
      if (data.ok && data.plan_id) {
        safeWsSend({ type: 'ai_cleaner_daily_cancel', plan_id: String(data.plan_id) });
      }
      state.aiCleanerPlan = null;
      state.aiCleanerPlanSelectedIds = [];
      return;
    }
    if (data.ok) {
      state.aiCleanerPartialBlocked = null;
      if (data.empty) {
        clearPlanExpireTimer();
        state.aiCleanerPlan = null;
        state.aiCleanerPlanSelectedIds = [];
        showToast(String(data.message || '当前范围内暂无需要处理的安全清理项'), 2800);
      } else {
        const rows = Array.isArray(data.rows) ? (data.rows as AiCleanerDailyPlanRow[]) : [];
        const ttlSec = Math.max(15, Number(data.ttlSec) || 90);
        const expiresAt = Date.now() + ttlSec * 1000;
        state.aiCleanerPlan = {
          planId: String(data.plan_id || ''),
          mode: String(data.mode || 'DailySafe'),
          ttlSec,
          expiresAt,
          rows,
          totalBytes: Number(data.totalBytes) || 0,
          totalFormatted: String(data.totalFormatted || formatCleanerBytes(Number(data.totalBytes) || 0)),
        };
        state.aiCleanerPlanSelectedIds = rows.map((r) => r.id);
        schedulePlanExpireTimer(expiresAt);
      }
    } else {
      clearPlanExpireTimer();
      state.aiCleanerPlan = null;
      state.aiCleanerPlanSelectedIds = [];
      if (data.error_code === 'partial_scan_blocked') {
        state.aiCleanerPartialBlocked = {
          mode: String(data.mode || 'DailySafe'),
          fallbackMode: String(data.fallback_mode || 'ScheduledTemp'),
          message: String(
            data.message ||
              '检测到受保护或正在运行的目录扫描不完整（Partial），已阻止自动清理；可改试仅清理过期临时缓存或在下方单区勾选可清理项。'
          ),
        };
      } else if (data.error_code !== 'cancelled') {
        showToast(String(data.message || '生成安全清理计划失败'), 3400);
      }
    }
    renderAiCleanerModal();
    return;
  }
  if (mtype === 'ai_cleaner_daily_apply_result') {
    const res = data as unknown as AiCleanerApplyResult;
    state.aiCleanerApplying = false;
    if (
      !res.ok &&
      (res.largeConfirmRequired || res.error_code === 'large_cleanup_requires_desktop_confirm') &&
      state.aiCleanerPlan
    ) {
      // 中间大额二次确认拦截：绝不污染 aiCleanerLastApplyResult，取消/过期后不残留幽灵黄卡
      state.aiCleanerLargeConfirmPending = true;
      state.aiCleanerLargeConfirmPrompt =
        res.message || '所选清理体积超过安全阈值，请再次确认后移入系统回收站。';
      state.aiCleanerPlanConfirming = false;
      showToast(res.message || '所选清理体积较大，请在确认卡中进行大额二次确认', 3600);
      if ($('aiCleanerModal')?.classList.contains('show')) {
        renderAiCleanerModal();
      }
      return;
    }
    state.aiCleanerLastApplyResult = res;
    clearPlanExpireTimer();
    state.aiCleanerPlan = null;
    state.aiCleanerPlanSelectedIds = [];
    state.aiCleanerPlanConfirming = false;
    state.aiCleanerLargeConfirmPending = false;
    state.aiCleanerLargeConfirmPrompt = '';
    if (res.ok) {
      state.aiCleanerSelectedCandidateIds = [];
      showToast(res.message || '安全清理已完成，文件已移入系统回收站', 3200);
      notifyBackgroundEvent('空间清理 · Stayy', res.message || '安全清理已完成', 'stayy-aicleaner');
    } else {
      showToast(res.message || '安全清理未完成', 3600);
    }
    syncDrawerCleanerBadge();
    if ($('aiCleanerModal')?.classList.contains('show')) {
      renderAiCleanerModal();
    }
    return;
  }
  if (mtype === 'ai_cleaner_daily_cancel_result') {
    const respPlanId = String(data.plan_id || '');
    if (state.aiCleanerPlanLoading) {
      return;
    }
    if (state.aiCleanerPlan?.planId && respPlanId && state.aiCleanerPlan.planId !== respPlanId) {
      return;
    }
    clearPlanExpireTimer();
    state.aiCleanerPlanLoading = false;
    state.aiCleanerApplying = false;
    state.aiCleanerPlan = null;
    state.aiCleanerPlanSelectedIds = [];
    state.aiCleanerPlanConfirming = false;
    state.aiCleanerLargeConfirmPending = false;
    state.aiCleanerLargeConfirmPrompt = '';
    if ($('aiCleanerModal')?.classList.contains('show')) {
      renderAiCleanerModal();
    }
  }
}

function tierBadgeClass(c: AiCleanerCandidate): string {
  if (c.isCautionAlert) return 'eco-tier caution';
  if (c.isReadOnlyDiagnostic) return 'eco-tier radar';
  if (c.tier === 'SafeOnline') return 'eco-tier green';
  if (c.tier === 'RecycleCandidate') return 'eco-tier amber';
  if (c.tier === 'OfflineCache') return 'eco-tier blue';
  return 'eco-tier red';
}

function renderCandidatesList(zones: AiCleanerZoneReport[], activeTab: string): HTMLElement {
  const wrap = document.createElement('div');
  wrap.className = 'eco-cand-list';

  const allCands: Array<{ zoneName: string; c: AiCleanerCandidate }> = [];
  zones.forEach((z) => {
    (z.candidates || []).forEach((c) => {
      allCands.push({ zoneName: z.displayName || z.slug, c });
    });
  });

  if (!allCands.length) {
    const empty = document.createElement('div');
    empty.className = 'eco-empty';
    empty.textContent = '当前范围内未检测到待处理缓存或诊断项。';
    wrap.appendChild(empty);
    return wrap;
  }

  const selectableCands = allCands.filter(
    ({ c }) => Boolean(c.canSelect && !c.isReadOnlyDiagnostic && c.candidateId)
  );
  const allKnownIds = collectAllKnownSelectableCandidateIds(state.aiCleanerOverview);
  if (allKnownIds.size > 0) {
    state.aiCleanerSelectedCandidateIds = state.aiCleanerSelectedCandidateIds.filter((id) => allKnownIds.has(id));
  }
  const visibleSelectableIds = selectableCands.map(({ c }) => String(c.candidateId || ''));
  const sizeByCandId = new Map<string, number>();
  selectableCands.forEach(({ c }) => {
    sizeByCandId.set(String(c.candidateId || ''), Number(c.sizeBytes || 0));
  });
  const selCandSet = new Set(state.aiCleanerSelectedCandidateIds);
  const isBusyAction =
    state.aiCleanerScanning ||
    state.aiCleanerPlanLoading ||
    state.aiCleanerApplying ||
    Boolean(state.aiCleanerPlan);

  let infoSpan: HTMLSpanElement | null = null;
  let selectAllBtn: HTMLButtonElement | null = null;
  let clearSelBtn: HTMLButtonElement | null = null;
  let customBtn: HTMLButtonElement | null = null;

  const updateCandidateSelectionDom = () => {
    const curSet = new Set(state.aiCleanerSelectedCandidateIds);
    const visibleSelectedIds = visibleSelectableIds.filter((id) => curSet.has(id));
    const visibleSelBytes = visibleSelectedIds.reduce((acc, id) => acc + (sizeByCandId.get(id) || 0), 0);
    const crossZoneExtra = curSet.size - visibleSelectedIds.length;
    if (infoSpan) {
      if (visibleSelectedIds.length > 0) {
        const extraHint = crossZoneExtra > 0 ? `（另跨区已选 ${crossZoneExtra} 项）` : '';
        infoSpan.textContent = `本页已选 ${visibleSelectedIds.length} 项（${formatCleanerBytes(visibleSelBytes)}）${extraHint}`;
      } else if (curSet.size > 0) {
        infoSpan.textContent = `其他专区已选 ${curSet.size} 项 · 本页可选 ${selectableCands.length} 项`;
      } else {
        infoSpan.textContent = `可勾选 ${selectableCands.length} 项安全缓存移入系统回收站`;
      }
    }
    if (selectAllBtn) {
      const allVisPicked =
        visibleSelectableIds.length > 0 && visibleSelectedIds.length === visibleSelectableIds.length;
      selectAllBtn.disabled = isBusyAction || allVisPicked;
    }
    if (clearSelBtn) {
      clearSelBtn.disabled = isBusyAction || curSet.size === 0;
    }
    if (customBtn) {
      customBtn.disabled = curSet.size === 0 || isBusyAction;
      customBtn.textContent =
        curSet.size > 0
          ? `冻结清理已选 ${curSet.size} 项（移入回收站）`
          : '冻结清理已选项目（移入回收站）';
    }
    wrap.querySelectorAll<HTMLElement>('.eco-cand-card[data-candidate-id]').forEach((cardEl) => {
      const id = cardEl.dataset.candidateId || '';
      const picked = curSet.has(id);
      cardEl.classList.toggle('is-picked', picked);
      const inputEl = cardEl.querySelector('input.eco-cand-chk') as HTMLInputElement | null;
      if (inputEl && inputEl.checked !== picked) {
        inputEl.checked = picked;
      }
    });
  };

  if (selectableCands.length > 0) {
    const selBar = document.createElement('div');
    selBar.className = 'eco-cand-select-bar';
    infoSpan = document.createElement('span');
    infoSpan.id = 'aiCleanerCandSelectMeta';
    infoSpan.className = 'eco-cand-select-meta';

    const actWrap = document.createElement('div');
    actWrap.className = 'eco-cand-select-actions';

    selectAllBtn = document.createElement('button');
    selectAllBtn.type = 'button';
    selectAllBtn.id = 'aiCleanerSelectPageAllBtn';
    selectAllBtn.className = 'git-act-btn';
    selectAllBtn.textContent = '全选本页';
    selectAllBtn.onclick = () => {
      const merged = new Set(state.aiCleanerSelectedCandidateIds);
      visibleSelectableIds.forEach((id) => merged.add(id));
      state.aiCleanerSelectedCandidateIds = Array.from(merged);
      updateCandidateSelectionDom();
    };

    clearSelBtn = document.createElement('button');
    clearSelBtn.type = 'button';
    clearSelBtn.id = 'aiCleanerClearSelectionBtn';
    clearSelBtn.className = 'git-act-btn';
    clearSelBtn.textContent = '清空';
    clearSelBtn.onclick = () => {
      state.aiCleanerSelectedCandidateIds = [];
      updateCandidateSelectionDom();
    };

    customBtn = document.createElement('button');
    customBtn.type = 'button';
    customBtn.id = 'aiCleanerCustomPlanBtn';
    customBtn.className = 'pill-btn is-primary';
    customBtn.onclick = () => {
      triggerAiCleanerDailyPlan('CustomSelection', [...state.aiCleanerSelectedCandidateIds], activeTab);
    };

    actWrap.appendChild(selectAllBtn);
    actWrap.appendChild(clearSelBtn);
    actWrap.appendChild(customBtn);
    selBar.appendChild(infoSpan);
    selBar.appendChild(actWrap);
    wrap.appendChild(selBar);
  }

  allCands.slice(0, 120).forEach(({ zoneName, c }) => {
    const canPick = Boolean(c.canSelect && !c.isReadOnlyDiagnostic && c.candidateId);
    const cid = String(c.candidateId || '');
    const isChecked = canPick && selCandSet.has(cid);
    const row = document.createElement('div');
    row.className =
      'eco-cand-card' +
      (c.isCautionAlert ? ' is-caution' : '') +
      (canPick ? ' is-selectable' : '') +
      (isChecked ? ' is-picked' : '');
    if (canPick) {
      row.dataset.candidateId = cid;
    }

    const top = document.createElement('div');
    top.className = 'eco-cand-top';

    const toggleCandidatePick = (forceState?: boolean) => {
      const want = typeof forceState === 'boolean' ? forceState : !state.aiCleanerSelectedCandidateIds.includes(cid);
      if (want) {
        if (!state.aiCleanerSelectedCandidateIds.includes(cid)) {
          state.aiCleanerSelectedCandidateIds = [...state.aiCleanerSelectedCandidateIds, cid];
        }
      } else {
        state.aiCleanerSelectedCandidateIds = state.aiCleanerSelectedCandidateIds.filter((x) => x !== cid);
      }
      updateCandidateSelectionDom();
    };

    if (canPick) {
      const chkWrap = document.createElement('label');
      chkWrap.className = 'eco-cand-chk-wrap';
      chkWrap.onclick = (ev) => ev.stopPropagation();
      const chk = document.createElement('input');
      chk.type = 'checkbox';
      chk.className = 'eco-cand-chk';
      chk.checked = isChecked;
      chk.dataset.candidateId = cid;
      chk.setAttribute('aria-label', `勾选清理 ${c.title || c.category || '扫描项'}`);
      chk.onchange = () => toggleCandidatePick(chk.checked);
      chkWrap.appendChild(chk);
      top.appendChild(chkWrap);
      top.onclick = () => toggleCandidatePick();
    }

    const titleWrap = document.createElement('div');
    titleWrap.style.cssText = 'min-width:0;flex:1';
    const titleEl = document.createElement('div');
    titleEl.className = 'eco-cand-title';
    titleEl.textContent = c.title || c.category || '扫描项';
    const metaEl = document.createElement('div');
    metaEl.className = 'eco-cand-sub';
    metaEl.textContent = `${zoneName}${c.pathLabel ? ` · ${c.pathLabel}` : ''}`;
    titleWrap.appendChild(titleEl);
    titleWrap.appendChild(metaEl);

    const rightWrap = document.createElement('div');
    rightWrap.style.cssText = 'display:flex;flex-direction:column;align-items:flex-end;gap:3px;flex-shrink:0';
    const szEl = document.createElement('span');
    szEl.className = 'eco-cand-size';
    szEl.textContent = c.sizeFormatted || formatCleanerBytes(Number(c.sizeBytes || 0));
    const badge = document.createElement('span');
    badge.className = tierBadgeClass(c);
    badge.textContent = c.tierBadge || c.tier || '只读';
    rightWrap.appendChild(szEl);
    rightWrap.appendChild(badge);

    top.appendChild(titleWrap);
    top.appendChild(rightWrap);
    row.appendChild(top);

    if (c.reason || c.fileCount !== null) {
      const reasonEl = document.createElement('div');
      reasonEl.className = 'eco-cand-reason';
      const cntNum = Number(c.fileCount || 0);
      const cntTxt = c.fileCount !== null && cntNum > 0 ? `[${cntNum} 文件] ` : '';
      reasonEl.textContent = `${cntTxt}${c.reason || ''}`;
      row.appendChild(reasonEl);
    }

    if (c.officialCommand) {
      const cmdRow = document.createElement('div');
      cmdRow.className = 'eco-cmd-row';
      const code = document.createElement('code');
      code.textContent = c.officialCommand;
      const cpBtn = document.createElement('button');
      cpBtn.type = 'button';
      cpBtn.className = 'git-act-btn';
      cpBtn.textContent = '复制命令';
      cpBtn.onclick = () => void copyTextSafe(c.officialCommand, cpBtn, '已复制');
      cmdRow.appendChild(code);
      cmdRow.appendChild(cpBtn);
      row.appendChild(cmdRow);
    }

    wrap.appendChild(row);
  });

  if (selectableCands.length > 0) {
    updateCandidateSelectionDom();
  }
  return wrap;
}

export function renderAiCleanerModal(): void {
  const body = $('aiCleanerBody');
  const titleSub = $('aiCleanerSub');
  if (!body) return;

  if (!isAiCleanerSupportedByGateway()) {
    if (titleSub) titleSub.textContent = '当前主机网关版本暂不支持内置空间清理';
    body.innerHTML =
      '<div class="ws-banner error">当前连接的电脑端网关版本暂不支持内置空间清理协议，请升级 Stayy 电脑端后重试。</div>';
    return;
  }

  const ov = state.aiCleanerOverview;
  if (!ov) {
    if (state.aiCleanerLoadTimedOut) {
      if (titleSub) titleSub.textContent = '读取内置空间清理状态超时';
      body.innerHTML = '';
      const box = document.createElement('div');
      box.className = 'ws-banner error';
      box.textContent = '读取内置空间清理状态超时，请确认网关连接正常后点击重试。';
      const retry = document.createElement('button');
      retry.type = 'button';
      retry.className = 'pill-btn is-primary';
      retry.style.marginTop = '10px';
      retry.textContent = '重试读取';
      retry.onclick = () => openAiCleanerModal();
      box.appendChild(retry);
      body.appendChild(box);
      return;
    }
    if (titleSub) titleSub.textContent = '正在读取内置空间清理引擎...';
    body.innerHTML = '<div class="eco-empty">正在读取内置空间清理专区状态与审计记录...</div>';
    return;
  }

  if (titleSub) {
    titleSub.textContent = ov.installed
      ? `Stayy 原生内置引擎 · v${ov.appVersion || '3.1.0-native'} · 两阶段冻结移入回收站`
      : '内置空间清理引擎初始化中';
  }

  body.innerHTML = '';

  // 1. Top KPI strip + Actions
  const kpiRow = document.createElement('div');
  kpiRow.className = 'eco-kpi-grid';
  const latestScan = ov.lastFullScan || Object.values(ov.zoneScans || {})[0] || null;
  const rb = latestScan?.recycleBin;
  const rbDisplay = rb?.available ? (rb.formatted || formatCleanerBytes(Number(rb.bytes || 0))) : '—';
  const rbSub = rb?.available && rb.items !== null ? `${Number(rb.items || 0)} 项` : '等待体检采样';
  kpiRow.innerHTML = `
    <div class="eco-kpi-card">
      <div class="eco-kpi-lbl">累计直接释放</div>
      <div class="eco-kpi-val green">${escapeHtml(formatCleanerBytes(Number(ov.cumulativeFreedBytes || 0)))}</div>
      <div class="eco-kpi-sub">移入回收站 ${escapeHtml(formatCleanerBytes(Number(ov.cumulativeRecycledBytes || 0)))}</div>
    </div>
    <div class="eco-kpi-card">
      <div class="eco-kpi-lbl">系统回收站</div>
      <div class="eco-kpi-val amber">${escapeHtml(rbDisplay)}</div>
      <div class="eco-kpi-sub">${escapeHtml(rbSub)}</div>
    </div>
    <div class="eco-kpi-card">
      <div class="eco-kpi-lbl">原生安全边界</div>
      <div class="eco-kpi-val">两阶段冻结</div>
      <div class="eco-kpi-sub">90s 指纹校验 · 移入回收站可还原</div>
    </div>
  `;
  body.appendChild(kpiRow);

  const actRow = document.createElement('div');
  actRow.className = 'eco-act-row';
  const busyOther = state.aiCleanerPlanLoading || state.aiCleanerApplying || Boolean(state.aiCleanerPlan);
  if (state.aiCleanerScanning) {
    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'pill-btn danger';
    cancelBtn.textContent = state.aiCleanerActiveZone
      ? `取消「${state.aiCleanerActiveZone}」扫描`
      : '取消全盘扫描';
    cancelBtn.onclick = cancelAiCleanerScan;
    actRow.appendChild(cancelBtn);
  } else {
    const dailyBtn = document.createElement('button');
    dailyBtn.type = 'button';
    dailyBtn.className = 'pill-btn is-primary';
    dailyBtn.id = 'aiCleanerDailyPlanBtn';
    dailyBtn.disabled = !ov.installed || busyOther;
    dailyBtn.textContent = state.aiCleanerPlanLoading ? '生成安全清单中...' : '日常安全清理';
    dailyBtn.onclick = () => triggerAiCleanerDailyPlan('DailySafe');
    actRow.appendChild(dailyBtn);

    const fullScanBtn = document.createElement('button');
    fullScanBtn.type = 'button';
    fullScanBtn.className = 'pill-btn';
    fullScanBtn.id = 'aiCleanerFullScanBtn';
    fullScanBtn.disabled = !ov.installed || busyOther;
    fullScanBtn.textContent = '全盘只读体检';
    fullScanBtn.onclick = () => triggerAiCleanerScan(null);
    actRow.appendChild(fullScanBtn);
  }
  body.appendChild(actRow);

  // 1B. Partial scan fallback card
  if (state.aiCleanerPartialBlocked) {
    const pb = state.aiCleanerPartialBlocked;
    const pbCard = document.createElement('div');
    pbCard.id = 'aiCleanerPartialCard';
    pbCard.className = 'eco-plan-card is-warn';
    const pbMsg = document.createElement('div');
    pbMsg.className = 'eco-plan-msg';
    pbMsg.textContent = pb.message;
    pbCard.appendChild(pbMsg);
    const pbActs = document.createElement('div');
    pbActs.className = 'eco-plan-actions';
    if (pb.fallbackMode) {
      const fbBtn = document.createElement('button');
      fbBtn.type = 'button';
      fbBtn.id = 'aiCleanerScheduledTempBtn';
      fbBtn.className = 'pill-btn is-primary eco-icon-btn';
      fbBtn.innerHTML = `${svgIcon('broom', 13)}<span>仅扫过期临时缓存 (ScheduledTemp)</span>`;
      fbBtn.onclick = () => triggerAiCleanerDailyPlan('ScheduledTemp');
      pbActs.appendChild(fbBtn);
    }

    const pAskBtn = document.createElement('button');
    pAskBtn.type = 'button';
    pAskBtn.id = 'aiCleanerPartialAskStayyBtn';
    pAskBtn.className = 'pill-btn eco-icon-btn';
    pAskBtn.innerHTML = `${svgIcon('sparkles', 13)}<span>让 Stayy 排查占用</span>`;
    pAskBtn.onclick = () => {
      const runningProcs = (ov.zones || []).flatMap((z) => z.runningProcesses || []);
      const scanRef = ov.lastFullScan;
      sendCleanerReportToMainChat(
        buildRedactedCleanerSummaryForStayy({
          scopeLabel: `安全清理拦截 (${pb.mode})`,
          status: 'partial_scan_blocked',
          safeBytes: scanRef?.summary?.safeOnlineBytes ?? null,
          recycleBytes: scanRef?.summary?.recycleCandidateBytes ?? null,
          offlineBytes: scanRef?.summary?.offlineCacheBytes ?? null,
          diagBytes: scanRef?.summary?.diagnosticBytes ?? null,
          runningProcesses: runningProcs,
          partialMessage: pb.message,
        })
      );
    };
    pbActs.appendChild(pAskBtn);
    pbCard.appendChild(pbActs);
    body.appendChild(pbCard);
  }

  // 1C. Apply result feedback card
  if (state.aiCleanerLastApplyResult && !state.aiCleanerPlan) {
    const res = state.aiCleanerLastApplyResult;
    const resCard = document.createElement('div');
    resCard.id = 'aiCleanerApplyResultCard';
    resCard.className = 'eco-plan-card ' + (res.ok ? 'is-ok' : 'is-warn');
    const resMsg = document.createElement('div');
    resMsg.className = 'eco-plan-msg';
    resMsg.textContent = res.message || (res.ok ? '清理完成' : '清理未完成');
    resCard.appendChild(resMsg);
    body.appendChild(resCard);
  }

  // 1D. Frozen plan checklist card
  if (state.aiCleanerPlan) {
    const plan = state.aiCleanerPlan;
    const selSet = new Set(state.aiCleanerPlanSelectedIds);
    const selectedBytes = plan.rows
      .filter((r) => selSet.has(r.id))
      .reduce((acc, r) => acc + (Number(r.sizeBytes) || 0), 0);

    const planCard = document.createElement('div');
    planCard.id = 'aiCleanerPlanCard';
    planCard.className = 'eco-plan-card' + (state.aiCleanerLargeConfirmPending ? ' is-warn' : '');

    const pHdr = document.createElement('div');
    pHdr.className = 'eco-plan-hdr';
    const modeLabel =
      plan.mode === 'ScheduledTemp'
        ? '过期临时缓存清单'
        : plan.mode === 'CustomSelection'
          ? '自定义勾选清理清单'
          : '日常安全清理冻结清单';
    const remSec = Math.max(0, Math.ceil((Number(plan.expiresAt || 0) - Date.now()) / 1000));
    const selectedRows = plan.rows.filter((r) => selSet.has(r.id));
    const hasDirectCleanRow = selectedRows.some((r) => r.recycleMode === 'direct_delete' || r.action === 'DirectClean');
    const actionDestText = hasDirectCleanRow ? '移入回收站 / 直接安全清理' : '安全移入系统回收站';
    pHdr.innerHTML = `
      <div>
        <div class="eco-plan-title">${escapeHtml(modeLabel)} · ${plan.rows.length} 项 (${escapeHtml(plan.totalFormatted)})</div>
        <div class="eco-plan-sub">冻结指纹快照 <span id="aiCleanerPlanCountdown" class="eco-plan-countdown">剩余 ${remSec}s</span> · 所选项目将${actionDestText}</div>
      </div>
      <label class="eco-plan-all">
        <input id="aiCleanerPlanSelectAll" type="checkbox" ${selSet.size === plan.rows.length ? 'checked' : ''} />
        <span>全选</span>
      </label>
    `;
    const allChk = pHdr.querySelector('#aiCleanerPlanSelectAll') as HTMLInputElement | null;
    if (allChk) {
      allChk.onchange = () => {
        state.aiCleanerPlanSelectedIds = allChk.checked ? plan.rows.map((r) => r.id) : [];
        state.aiCleanerPlanConfirming = false;
        state.aiCleanerLargeConfirmPending = false;
        state.aiCleanerLargeConfirmPrompt = '';
        renderAiCleanerModal();
      };
    }
    planCard.appendChild(pHdr);

    const listEl = document.createElement('div');
    listEl.className = 'eco-plan-rows';
    plan.rows.forEach((r) => {
      const lbl = document.createElement('label');
      lbl.className = 'eco-plan-row' + (selSet.has(r.id) ? ' checked' : '');
      const chk = document.createElement('input');
      chk.type = 'checkbox';
      chk.checked = selSet.has(r.id);
      chk.dataset.planRowId = String(r.id);
      chk.onchange = () => {
        if (chk.checked) {
          if (!state.aiCleanerPlanSelectedIds.includes(r.id)) {
            state.aiCleanerPlanSelectedIds = [...state.aiCleanerPlanSelectedIds, r.id];
          }
        } else {
          state.aiCleanerPlanSelectedIds = state.aiCleanerPlanSelectedIds.filter((x) => x !== r.id);
        }
        state.aiCleanerPlanConfirming = false;
        state.aiCleanerLargeConfirmPending = false;
        state.aiCleanerLargeConfirmPrompt = '';
        renderAiCleanerModal();
      };

      const modeTag =
        r.recycleMode === 'direct_delete' || r.action === 'DirectClean' ? '直接安全清理' : '移入系统回收站';
      const info = document.createElement('div');
      info.className = 'eco-plan-row-info';
      info.innerHTML = `
        <div class="eco-plan-row-top">
          <span class="eco-cand-title">${escapeHtml(r.title)}</span>
          <span class="eco-cand-size">${escapeHtml(r.sizeFormatted)}</span>
        </div>
        <div class="eco-cand-sub">${escapeHtml(r.pathLabel)} · ${Number(r.fileCount || 0)} 文件 · ${escapeHtml(modeTag)}</div>
      `;
      lbl.appendChild(chk);
      lbl.appendChild(info);
      listEl.appendChild(lbl);
    });
    planCard.appendChild(listEl);

    if (state.aiCleanerLargeConfirmPending) {
      const warnMsg = document.createElement('div');
      warnMsg.className = 'eco-plan-msg';
      warnMsg.style.marginTop = '8px';
      warnMsg.textContent =
        state.aiCleanerLargeConfirmPrompt ||
        `本次选中体积 ${formatCleanerBytes(selectedBytes)} 超过大额安全阈值，请再次确认后移入系统回收站。`;
      planCard.appendChild(warnMsg);
    }

    const footer = document.createElement('div');
    footer.className = 'eco-plan-actions';
    if (state.aiCleanerLargeConfirmPending) {
      const largeBtn = document.createElement('button');
      largeBtn.type = 'button';
      largeBtn.id = 'aiCleanerLargeInlineConfirmBtn';
      largeBtn.className = 'pill-btn danger';
      largeBtn.disabled = state.aiCleanerApplying || selSet.size === 0;
      largeBtn.textContent = state.aiCleanerApplying
        ? '正在移入系统回收站...'
        : `确认移入系统回收站（大额二次确认 · ${formatCleanerBytes(selectedBytes)}）`;
      largeBtn.onclick = () => applyAiCleanerDailyPlan(true);
      footer.appendChild(largeBtn);

      const cancelPlanBtn = document.createElement('button');
      cancelPlanBtn.type = 'button';
      cancelPlanBtn.id = 'aiCleanerPlanCancelBtn';
      cancelPlanBtn.className = 'pill-btn';
      cancelPlanBtn.disabled = state.aiCleanerApplying;
      cancelPlanBtn.textContent = '取消计划';
      cancelPlanBtn.onclick = cancelAiCleanerDailyPlan;
      footer.appendChild(cancelPlanBtn);
    } else if (state.aiCleanerPlanConfirming) {
      const confirmBtn = document.createElement('button');
      confirmBtn.type = 'button';
      confirmBtn.id = 'aiCleanerPlanConfirmApplyBtn';
      confirmBtn.className = 'pill-btn danger';
      confirmBtn.disabled = state.aiCleanerApplying;
      confirmBtn.textContent = state.aiCleanerApplying
        ? '正在安全清理...'
        : `确认移入回收站 ${selSet.size} 项 (${formatCleanerBytes(selectedBytes)})`;
      confirmBtn.onclick = () => applyAiCleanerDailyPlan(false);
      footer.appendChild(confirmBtn);

      const backBtn = document.createElement('button');
      backBtn.type = 'button';
      backBtn.id = 'aiCleanerPlanBackBtn';
      backBtn.className = 'pill-btn';
      backBtn.disabled = state.aiCleanerApplying;
      backBtn.textContent = '返回修改';
      backBtn.onclick = () => {
        state.aiCleanerPlanConfirming = false;
        renderAiCleanerModal();
      };
      footer.appendChild(backBtn);
    } else {
      const applyBtn = document.createElement('button');
      applyBtn.type = 'button';
      applyBtn.id = 'aiCleanerPlanApplyBtn';
      applyBtn.className = 'pill-btn danger';
      applyBtn.disabled = selSet.size === 0 || state.aiCleanerApplying;
      applyBtn.textContent = `执行所选清理 (${selSet.size} 项 · ${formatCleanerBytes(selectedBytes)})`;
      applyBtn.onclick = () => {
        state.aiCleanerPlanConfirming = true;
        renderAiCleanerModal();
      };
      footer.appendChild(applyBtn);

      const cancelPlanBtn = document.createElement('button');
      cancelPlanBtn.type = 'button';
      cancelPlanBtn.id = 'aiCleanerPlanCancelBtn';
      cancelPlanBtn.className = 'pill-btn';
      cancelPlanBtn.disabled = state.aiCleanerApplying;
      cancelPlanBtn.textContent = '取消计划';
      cancelPlanBtn.onclick = cancelAiCleanerDailyPlan;
      footer.appendChild(cancelPlanBtn);
    }
    planCard.appendChild(footer);
    body.appendChild(planCard);
  }

  if (ov.zonesError) {
    const warn = document.createElement('div');
    warn.className = 'ws-banner error';
    warn.textContent = ov.zonesError;
    body.appendChild(warn);
  }

  // 2. 8-Zone Status & Click-to-Scan Grid
  const zones = Array.isArray(ov.zones) ? ov.zones : [];
  if (zones.length > 0) {
    const zHdr = document.createElement('div');
    zHdr.className = 'eco-sec-title';
    zHdr.textContent = `8 大 AI 生态专区状态（点击任意区可发起只读体检）`;
    body.appendChild(zHdr);

    const zGrid = document.createElement('div');
    zGrid.className = 'eco-zone-grid';
    zones.forEach((z: AiCleanerZoneMeta) => {
      const zScan = ov.zoneScans?.[z.slug] || null;
      const fromFull = ov.lastFullScan?.zones?.find((x) => x.slug === z.slug) || null;
      const zReport = zScan?.zones?.[0] || fromFull;
      const isSelected = state.aiCleanerSelectedZoneTab === z.slug;
      const isScanningThis = state.aiCleanerScanning && state.aiCleanerActiveZone === z.slug;

      const card = document.createElement('div');
      card.className = 'eco-zone-card' + (isSelected ? ' active' : '');

      const topBtn = document.createElement('button');
      topBtn.type = 'button';
      topBtn.className = 'eco-zone-main';
      topBtn.onclick = () => {
        state.aiCleanerSelectedZoneTab = isSelected ? 'all' : z.slug;
        renderAiCleanerModal();
      };

      const nameRow = document.createElement('div');
      nameRow.className = 'eco-zone-name-row';
      const nm = document.createElement('span');
      nm.className = 'eco-zone-name';
      nm.textContent = z.displayName;
      const dot = document.createElement('span');
      dot.className = z.running ? 'eco-dot running' : z.detected ? 'eco-dot ready' : 'eco-dot off';
      dot.title = z.running
        ? `运行中 (${z.runningProcesses.join(', ')})`
        : z.detected
          ? '已检测到'
          : '未安装';
      nameRow.appendChild(nm);
      nameRow.appendChild(dot);

      const meta = document.createElement('div');
      meta.className = 'eco-zone-meta';
      const statusTxt = z.running
        ? `● 运行中 (${Number(z.runningProcessCount || 0)})`
        : z.isReadOnlyZone
          ? '只读雷达'
          : z.detected
            ? '已就绪'
            : '未检测到';
      const szSum =
        zReport &&
        zReport.safeOnlineBytes !== null &&
        zReport.recycleCandidateBytes !== null &&
        zReport.offlineCacheBytes !== null
          ? formatCleanerBytes(
              Number(zReport.safeOnlineBytes || 0) +
                Number(zReport.recycleCandidateBytes || 0) +
                Number(zReport.offlineCacheBytes || 0)
            )
          : zReport?.diagnosticBytes !== null && zReport?.diagnosticBytes !== undefined
            ? `雷达 ${formatCleanerBytes(Number(zReport.diagnosticBytes || 0))}`
            : '';
      meta.textContent = `${statusTxt}${szSum ? ` · ${szSum}` : ''}`;

      topBtn.appendChild(nameRow);
      topBtn.appendChild(meta);

      const scanOneBtn = document.createElement('button');
      scanOneBtn.type = 'button';
      scanOneBtn.className = 'git-act-btn eco-zone-scan-btn';
      scanOneBtn.disabled = state.aiCleanerScanning || !ov.installed || busyOther;
      scanOneBtn.textContent = isScanningThis ? '扫描中...' : '体检';
      scanOneBtn.onclick = (ev) => {
        ev.stopPropagation();
        triggerAiCleanerScan(z.slug);
      };

      card.appendChild(topBtn);
      card.appendChild(scanOneBtn);
      zGrid.appendChild(card);
    });
    body.appendChild(zGrid);
  }

  // 3. Scan Report View (Strict Isolation: Full Scan vs Zone Scan)
  const activeTab = state.aiCleanerSelectedZoneTab || 'all';
  const activeZoneScan = activeTab !== 'all' ? ov.zoneScans?.[activeTab] || null : null;
  const fullScan = ov.lastFullScan || null;

  let displaySummary: {
    safe: number | null;
    recycle: number | null;
    offline: number | null;
    diag: number | null;
    sourceNote: string;
    zonesToShow: AiCleanerZoneReport[];
    status: string;
  } | null = null;

  if (activeTab === 'all' && fullScan) {
    displaySummary = {
      safe: fullScan.summary.safeOnlineBytes,
      recycle: fullScan.summary.recycleCandidateBytes,
      offline: fullScan.summary.offlineCacheBytes,
      diag: fullScan.summary.diagnosticBytes,
      sourceNote: `全盘只读快照 · ${formatIsoBrief(fullScan.generatedAt)}`,
      zonesToShow: fullScan.zones || [],
      status: fullScan.status,
    };
  } else if (activeTab !== 'all' && activeZoneScan && activeZoneScan.zones?.[0]) {
    const zr = activeZoneScan.zones[0];
    displaySummary = {
      safe: zr.safeOnlineBytes,
      recycle: zr.recycleCandidateBytes,
      offline: zr.offlineCacheBytes,
      diag: zr.diagnosticBytes,
      sourceNote: `独立单区扫描 (${zr.displayName}) · ${formatIsoBrief(activeZoneScan.generatedAt)} · 不改动整机总计`,
      zonesToShow: [zr],
      status: activeZoneScan.status,
    };
  } else if (activeTab !== 'all' && fullScan) {
    const zr = fullScan.zones.find((z) => z.slug === activeTab);
    if (zr) {
      displaySummary = {
        safe: zr.safeOnlineBytes,
        recycle: zr.recycleCandidateBytes,
        offline: zr.offlineCacheBytes,
        diag: zr.diagnosticBytes,
        sourceNote: `取自全盘快照 (${zr.displayName}) · ${formatIsoBrief(fullScan.generatedAt)}`,
        zonesToShow: [zr],
        status: zr.status,
      };
    }
  }

  if (displaySummary) {
    const repHdr = document.createElement('div');
    repHdr.className = 'eco-sec-title';
    const repLeft = document.createElement('span');
    repLeft.textContent = displaySummary.sourceNote;
    const repRight = document.createElement('span');
    repRight.style.cssText = 'display:inline-flex;align-items:center;gap:6px;flex-shrink:0';
    const stPill = document.createElement('span');
    stPill.className = 'eco-status-pill';
    stPill.textContent = displaySummary.status;
    const askStayyBtn = document.createElement('button');
    askStayyBtn.type = 'button';
    askStayyBtn.id = 'aiCleanerAskStayyBtn';
    askStayyBtn.className = 'git-act-btn eco-icon-btn';
    askStayyBtn.innerHTML = `${svgIcon('sparkles', 12)}<span>让 Stayy 分析</span>`;
    askStayyBtn.onclick = () => {
      const targetSlugs = new Set((displaySummary?.zonesToShow || []).map((z) => z.slug));
      const runningProcs = (ov.zones || [])
        .filter((z) => !targetSlugs.size || targetSlugs.has(z.slug))
        .flatMap((z) => z.runningProcesses || []);
      sendCleanerReportToMainChat(
        buildRedactedCleanerSummaryForStayy({
          scopeLabel: activeTab === 'all' ? '全盘体检报告' : `专区 ${activeTab}`,
          status: displaySummary?.status || 'ok',
          safeBytes: displaySummary?.safe ?? null,
          recycleBytes: displaySummary?.recycle ?? null,
          offlineBytes: displaySummary?.offline ?? null,
          diagBytes: displaySummary?.diag ?? null,
          runningProcesses: runningProcs,
        })
      );
    };
    repRight.appendChild(stPill);
    repRight.appendChild(askStayyBtn);
    repHdr.appendChild(repLeft);
    repHdr.appendChild(repRight);
    body.appendChild(repHdr);

    const tierGrid = document.createElement('div');
    tierGrid.className = 'eco-tier-grid';
    tierGrid.innerHTML = `
      <div class="eco-tier-box green">
        <div class="eco-tier-lbl"><span class="eco-dot ready"></span>安全在线缓存</div>
        <div class="eco-tier-val">${escapeHtml(formatCleanerBytes(displaySummary.safe))}</div>
      </div>
      <div class="eco-tier-box amber">
        <div class="eco-tier-lbl"><span class="eco-dot running"></span>建议进回收站</div>
        <div class="eco-tier-val">${escapeHtml(formatCleanerBytes(displaySummary.recycle))}</div>
      </div>
      <div class="eco-tier-box blue">
        <div class="eco-tier-lbl"><span class="eco-dot info"></span>需退出后清理</div>
        <div class="eco-tier-val">${escapeHtml(formatCleanerBytes(displaySummary.offline))}</div>
      </div>
      <div class="eco-tier-box radar">
        <div class="eco-tier-lbl"><span class="eco-dot radar"></span>只读空间雷达</div>
        <div class="eco-tier-val">${escapeHtml(formatCleanerBytes(displaySummary.diag))}</div>
        <div class="eco-tier-note">不计入可回收</div>
      </div>
    `;
    body.appendChild(tierGrid);
    body.appendChild(renderCandidatesList(displaySummary.zonesToShow, activeTab));
  } else {
    const tip = document.createElement('div');
    tip.className = 'eco-empty';
    tip.textContent =
      activeTab === 'all'
        ? '尚未执行全盘只读体检。可点击上方「全盘只读体检」，或先点击某个秒级专区胶囊（如 Claude Code）体验局部诊断。'
        : `专区「${activeTab}」暂无扫描快照，可点击该卡片右侧「体检」按钮立即只读扫描。`;
    body.appendChild(tip);
  }

  // 4. Collapsible Audit History
  const hist = Array.isArray(ov.history) ? ov.history : [];
  if (hist.length > 0) {
    const det = document.createElement('details');
    det.className = 'eco-history-details';
    const sum = document.createElement('summary');
    sum.textContent = `最近清理审计历史（${hist.length} 次 · 只读）`;
    det.appendChild(sum);
    const list = document.createElement('div');
    list.className = 'eco-hist-list';
    hist.forEach((h) => {
      const row = document.createElement('div');
      row.className = 'eco-hist-row';
      const freedTxt = h.freedText || formatCleanerBytes(h.totalFreedBytes);
      row.innerHTML = `
        <div style="min-width:0;flex:1">
          <div style="font-size:12.5px;font-weight:600;color:var(--text-pri)">${escapeHtml(h.zoneLabel || h.zone)}</div>
          <div style="font-size:11px;color:var(--text-muted)">${escapeHtml(h.displayTime || h.timestamp)} · ${Number(h.okCount || 0)} 成功 / ${Number(h.skippedCount || 0)} 跳过${Number(h.errorCount || 0) ? ` / ${Number(h.errorCount || 0)} 失败` : ''}</div>
        </div>
        <div style="font-size:12px;font-weight:600;color:var(--accent-green-text);flex-shrink:0">${escapeHtml(freedTxt)}</div>
      `;
      list.appendChild(row);
    });
    det.appendChild(list);
    body.appendChild(det);
  }
}
