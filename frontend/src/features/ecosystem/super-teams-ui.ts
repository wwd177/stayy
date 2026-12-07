import { openLightbox } from '../../media/tickets';
import { notifyBackgroundEvent, safeWsSend } from '../../net/ws-client';
import { $, actions, state } from '../../state/store';
import { closeAiCleanerModal, requestAiCleanerOverview } from './ai-cleaner-ui';
import type {
  SuperTeamsAgent,
  SuperTeamsChatDetail,
  SuperTeamsChatSummary,
  SuperTeamsMessage,
  SuperTeamsPinboard,
  SuperTeamsPipeline,
  SuperTeamsSnapshotDiff,
  SuperTeamsStatePayload,
  SuperTeamsTask,
  SuperTeamsWorkspaceOption,
} from '../../types/protocol';
import { escapeHtml, showToast } from '../../utils/escape';
import { svgIcon } from '../../utils/icons';
import { handleCodeCardClick, renderRichText } from '../../utils/markdown';

const HEX_COLOR_RE = /^#[0-9a-fA-F]{3,8}$/;
export function safeHexColor(raw: unknown, fallback = '#6366f1'): string {
  const s = String(raw || '').trim();
  return HEX_COLOR_RE.test(s) ? s : fallback;
}

let stDetailReqSeq = 0;
let stPendingPrefillDraft = '';
let stSubscribedWs: WebSocket | null = null;
let stAgentTestTimer: ReturnType<typeof setTimeout> | null = null;
let stSnapshotLoadTimer: ReturnType<typeof setTimeout> | null = null;
let stPatchRafId: number | null = null;
const stPendingPatchQueue = new Map<string, SuperTeamsMessage>();

function clearAgentTestTimer(): void {
  if (stAgentTestTimer) {
    clearTimeout(stAgentTestTimer);
    stAgentTestTimer = null;
  }
}

function clearSnapshotLoadTimer(): void {
  if (stSnapshotLoadTimer) {
    clearTimeout(stSnapshotLoadTimer);
    stSnapshotLoadTimer = null;
  }
}

function clearPendingMsgPatchRaf(): void {
  if (stPatchRafId !== null && typeof cancelAnimationFrame === 'function') {
    cancelAnimationFrame(stPatchRafId);
  }
  stPatchRafId = null;
  stPendingPatchQueue.clear();
}

function sendTeamsOrToast(payload: Record<string, unknown>, offlineMsg = '尚未连接电脑端网关'): boolean {
  if (!safeWsSend(payload)) {
    showToast(offlineMsg);
    return false;
  }
  return true;
}

export function syncSuperTeamsSubscription(): void {
  const modalOpen = Boolean($('superTeamsModal')?.classList.contains('show'));
  const drawerTeamsOpen = Boolean($('sidebarDrawer')?.classList.contains('show') && state.drawerMode === 'teams');
  const shouldSubscribe = (modalOpen || drawerTeamsOpen) && isSuperTeamsSupportedByGateway();
  const ws = state.ws;
  if (shouldSubscribe) {
    if (ws && ws.readyState === 1 && stSubscribedWs !== ws) {
      if (safeWsSend({ type: 'st_subscribe' })) {
        stSubscribedWs = ws;
      }
    }
  } else {
    if (stSubscribedWs !== null) {
      safeWsSend({ type: 'st_unsubscribe' });
      stSubscribedWs = null;
    }
  }
}

function persistActiveTeamDraftFromDom(): void {
  const ta = $('stMsgInput') as HTMLTextAreaElement | null;
  const cid = state.superTeamsActiveChat?.id || state.superTeamsActiveChatId || '';
  if (ta && cid) {
    state.superTeamsDrafts[cid] = ta.value;
  }
}

function updateSuperTeamsConnBadge(stState: SuperTeamsStatePayload | null): void {
  const statusPill = $('stConnBadge');
  if (!statusPill) return;
  if (!isSuperTeamsSupportedByGateway()) {
    statusPill.className = 'eco-status-pill err';
    statusPill.textContent = '网关版本过旧';
    return;
  }
  if (!stState) {
    statusPill.className = state.superTeamsLoadTimedOut ? 'eco-status-pill offline' : 'eco-status-pill';
    statusPill.textContent = state.superTeamsLoadTimedOut ? '加载超时' : '就绪中...';
    return;
  }
  if (stState.online && (stState.native || stState.embedded)) {
    statusPill.className = 'eco-status-pill online';
    statusPill.textContent = '原生内置 · 在线';
  } else if (stState.online) {
    statusPill.className = 'eco-status-pill online';
    statusPill.textContent = '实时在线';
  } else if (stState.error_code === 'bridge_auth_failed') {
    statusPill.className = 'eco-status-pill err';
    statusPill.textContent = '鉴权异常';
  } else if (stState.configured === false) {
    statusPill.className = 'eco-status-pill';
    statusPill.textContent = '未配置';
  } else {
    statusPill.className = 'eco-status-pill offline';
    statusPill.textContent = '只读模式';
  }
}

const GROUP_MODE_LABELS: Record<string, string> = {
  dual_core: '双核红队',
  blind_debate: '盲审辩论',
  moderator: '群主调度',
  roundtable: '圆桌接力',
  parallel: '并发竞速',
  mention_only: '仅点名',
};

const EFFORT_OPTIONS: Array<{ id: string; label: string }> = [
  { id: 'auto', label: '自动' },
  { id: 'minimal', label: '极速 (minimal)' },
  { id: 'low', label: '低 (low)' },
  { id: 'medium', label: '中 (medium)' },
  { id: 'high', label: '高 (high)' },
  { id: 'xhigh', label: '超高 (xhigh)' },
];

let snapshotRevertFeedback = '';

function formatClock(ts: number | undefined): string {
  if (!ts) return '';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return '';
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

export function requestSuperTeamsState(): void {
  safeWsSend({ type: 'st_state' });
}

export function requestSuperTeamsWorkspaces(): void {
  safeWsSend({ type: 'st_workspaces' });
}

export function requestSuperTeamsChatDetail(chatId: string, before = ''): void {
  if (!chatId) return;
  stDetailReqSeq += 1;
  safeWsSend({ type: 'st_chat_detail', chat_id: chatId, limit: 80, before, req_seq: stDetailReqSeq });
}

export function isSuperTeamsSupportedByGateway(): boolean {
  return !state.serverCapabilities || Boolean(state.serverCapabilities.super_teams?.enabled);
}

function clearSuperTeamsLoadTimer(): void {
  if (state.superTeamsLoadTimer) {
    clearTimeout(state.superTeamsLoadTimer);
    state.superTeamsLoadTimer = null;
  }
}

export function openSuperTeamsModal(): void {
  actions.closeConflictingMainSheets('superTeamsModal');
  clearSuperTeamsLoadTimer();
  state.superTeamsLoadTimedOut = false;
  $('superTeamsModal')?.classList.add('show');
  if (!isSuperTeamsSupportedByGateway()) {
    renderSuperTeamsModal();
    return;
  }
  syncSuperTeamsSubscription();
  requestSuperTeamsState();
  requestSuperTeamsWorkspaces();
  renderSuperTeamsModal();
  if (!state.superTeamsState) {
    state.superTeamsLoadTimer = setTimeout(() => {
      state.superTeamsLoadTimer = null;
      if (!state.superTeamsState && $('superTeamsModal')?.classList.contains('show')) {
        state.superTeamsLoadTimedOut = true;
        renderSuperTeamsModal();
      }
    }, 6000);
  }
}

export function openSuperTeamsChat(chatId?: string, openCreate = false): void {
  const cleanId = String(chatId || '').trim();
  if (cleanId) {
    state.superTeamsActiveChatId = cleanId;
    state.superTeamsActiveChat = null;
    state.superTeamsActiveTab = 'chat';
  }
  if (openCreate) {
    state.superTeamsActiveSubModal = 'create_chat';
  }
  openSuperTeamsModal();
  if (cleanId) {
    requestSuperTeamsChatDetail(cleanId);
  }
}

export function openSuperTeamsWithDraft(draftText = ''): void {
  stPendingPrefillDraft = String(draftText || '').trim();
  state.superTeamsActiveTab = 'chat';
  openSuperTeamsModal();
}

export function handleSuperTeamsEscape(): boolean {
  if (!$('superTeamsModal')?.classList.contains('show')) return false;
  if (state.superTeamsRevertConfirming) {
    state.superTeamsRevertConfirming = false;
    renderSuperTeamsModal();
    return true;
  }
  if (state.superTeamsPendingConfirmAction) {
    state.superTeamsPendingConfirmAction = '';
    renderSuperTeamsModal();
    return true;
  }
  if (state.superTeamsActiveSubModal) {
    state.superTeamsActiveSubModal = '';
    state.superTeamsEditingAgentId = '';
    state.superTeamsRevertConfirming = false;
    renderSuperTeamsModal();
    return true;
  }
  closeSuperTeamsModal();
  return true;
}

export function closeSuperTeamsModal(): void {
  persistActiveTeamDraftFromDom();
  clearSuperTeamsLoadTimer();
  clearAgentTestTimer();
  clearSnapshotLoadTimer();
  clearPendingMsgPatchRaf();
  state.superTeamsLoadTimedOut = false;
  state.superTeamsActiveSubModal = '';
  state.superTeamsEditingAgentId = '';
  state.superTeamsPendingConfirmAction = '';
  state.superTeamsRevertConfirming = false;
  state.superTeamsSending = false;
  state.superTeamsTestingAgentId = '';
  state.superTeamsSnapshotLoading = false;
  state.superTeamsSnapshotReverting = false;
  state.superTeamsPipeline = null;
  stPendingPrefillDraft = '';
  snapshotRevertFeedback = '';
  $('superTeamsModal')?.classList.remove('show');
  syncSuperTeamsSubscription();
}

function selectSuperTeamsChat(chatId: string): void {
  if (!chatId) return;
  persistActiveTeamDraftFromDom();
  if (state.superTeamsActiveChatId !== chatId) {
    clearPendingMsgPatchRaf();
    state.superTeamsActiveChatId = chatId;
    state.superTeamsActiveChat = null;
    state.superTeamsPinboardDraft = null;
    state.superTeamsPinboardConflict = null;
    state.superTeamsSelectedAgents = [];
    state.superTeamsPipeline = null;
    state.superTeamsPendingConfirmAction = '';
  }
  renderSuperTeamsModal();
  requestSuperTeamsChatDetail(chatId);
}

function syncSummaryFromDetail(detail: SuperTeamsChatDetail): void {
  const chats = state.superTeamsState?.chats;
  if (!Array.isArray(chats)) return;
  const idx = chats.findIndex((c) => c.id === detail.id);
  if (idx >= 0) {
    chats[idx] = {
      ...chats[idx],
      busy: detail.busy,
      activeRunToken: detail.activeRunToken,
      messageCount: detail.totalMessages,
      taskCount: (detail.tasks || []).length,
      openTaskCount: (detail.tasks || []).filter((t) => t.status !== 'done').length,
      pinboardVersion: detail.pinboard ? detail.pinboard.version : 0,
    };
  }
}

export function formatSnapshotDiffHtml(diffText: string): string {
  const lines = String(diffText || '').split(/\r?\n/);
  return lines
    .map((line) => {
      const cls = line.startsWith('@@')
        ? 'hunk'
        : line.startsWith('+') && !line.startsWith('+++')
          ? 'add'
          : line.startsWith('-') && !line.startsWith('---')
            ? 'del'
            : 'ctx';
      return `<span class="st-diff-line ${cls}">${escapeHtml(line)}</span>`;
    })
    .join('\n');
}

export function handleSuperTeamsMessage(data: Record<string, unknown>): void {
  const mtype = String(data.type || '');
  const isModalOpen = Boolean($('superTeamsModal')?.classList.contains('show'));

  if (mtype === 'st_workspaces') {
    if (data.ok && Array.isArray(data.workspaces)) {
      state.superTeamsWorkspaces = data.workspaces as SuperTeamsWorkspaceOption[];
      if (isModalOpen && (state.superTeamsActiveSubModal === 'create_chat' || state.superTeamsActiveSubModal === 'edit_chat')) {
        const selId = state.superTeamsActiveSubModal === 'create_chat' ? 'stCreateChatWs' : 'stEditChatWs';
        const sel = $(selId) as HTMLSelectElement | null;
        if (sel) {
          const prevVal = sel.value;
          const wsList = state.superTeamsWorkspaces;
          const activeWsIdx = wsList.findIndex((w) => w.is_stayy_active);
          const fallbackVal =
            state.superTeamsActiveSubModal === 'edit_chat'
              ? state.superTeamsActiveChat?.workspaceId || ''
              : activeWsIdx >= 0
                ? wsList[activeWsIdx].id
                : wsList[0]?.id || '';
          const targetVal = prevVal && wsList.some((w) => w.id === prevVal) ? prevVal : fallbackVal;
          sel.innerHTML = wsList.length
            ? wsList
                .map(
                  (w) =>
                    `<option value="${escapeHtml(w.id)}"${w.id === targetVal ? ' selected' : ''}>${escapeHtml(w.label)}${w.is_stayy_active ? ' · Stayy 当前项目' : ''}</option>`
                )
                .join('')
            : '<option value="">默认工作区</option>';
          if (targetVal) sel.value = targetVal;
        }
      }
    }
    return;
  }

  if (mtype === 'st_state') {
    clearSuperTeamsLoadTimer();
    state.superTeamsLoadTimedOut = false;
    const st = data as unknown as SuperTeamsStatePayload;
    state.superTeamsState = st;
    if (!st.online) {
      state.superTeamsSending = false;
      state.superTeamsTestingAgentId = '';
      state.superTeamsSnapshotLoading = false;
      state.superTeamsSnapshotReverting = false;
    }
    if (st.ok && Array.isArray(st.chats) && st.chats.length > 0) {
      const hasCur = st.chats.some((c) => c.id === state.superTeamsActiveChatId);
      if (!hasCur) {
        state.superTeamsActiveChatId = st.chats[0].id;
        state.superTeamsActiveChat = null;
      }
      if (isModalOpen && state.superTeamsActiveChatId) {
        requestSuperTeamsChatDetail(state.superTeamsActiveChatId);
      }
    }
    const teamsCntEl = $('drawerTeamsCnt');
    if (teamsCntEl) {
      const cnt = Array.isArray(st.chats) ? st.chats.length : 0;
      teamsCntEl.textContent = cnt > 0 ? String(cnt) : '';
      teamsCntEl.style.display = cnt > 0 ? 'inline-block' : 'none';
    }
    if (state.drawerMode === 'teams') {
      actions.renderConvList();
    }
    const editingFormOpen =
      state.superTeamsActiveSubModal === 'create_chat' ||
      state.superTeamsActiveSubModal === 'edit_chat' ||
      state.superTeamsActiveSubModal === 'agent_form';
    if (isModalOpen && !editingFormOpen) renderSuperTeamsModal();
    else if (isModalOpen) updateSuperTeamsConnBadge(st);
    return;
  }

  if (mtype === 'st_chat_detail') {
    if (!data.ok || !data.chat) {
      if (data.error_code === 'bridge_auth_failed') {
        showToast(String(data.message || '团队群聊引擎鉴权失败'), 3600);
      }
      return;
    }
    const respSeq = Number(data.req_seq || 0);
    if (respSeq > 0 && respSeq < stDetailReqSeq) {
      return;
    }
    const incoming = data.chat as SuperTeamsChatDetail;
    if (state.superTeamsActiveChatId && incoming.id !== state.superTeamsActiveChatId) {
      return;
    }
    const beforeParam = String(data.before || '');
    const isOlderPage = Boolean(beforeParam && state.superTeamsActiveChat && state.superTeamsActiveChat.id === incoming.id);
    if (isOlderPage && state.superTeamsActiveChat) {
      const existingIds = new Set((state.superTeamsActiveChat.messages || []).map((m) => m.id));
      const older = (incoming.messages || []).filter((m) => !existingIds.has(m.id));
      state.superTeamsActiveChat.messages = [...older, ...(state.superTeamsActiveChat.messages || [])];
      state.superTeamsActiveChat.hasMore = incoming.hasMore;
      state.superTeamsActiveChat.oldestMessageId = incoming.oldestMessageId;
      state.superTeamsActiveChat.totalMessages = incoming.totalMessages;
    } else {
      const prevChat = state.superTeamsActiveChat;
      const prevMsgs = prevChat && prevChat.id === incoming.id ? prevChat.messages || [] : [];
      const incMsgs = incoming.messages || [];
      let mergedIncoming = incoming;
      if (prevChat && prevChat.id === incoming.id && prevMsgs.length > 0 && incMsgs.length > 0) {
        const firstIncId = incMsgs[0].id;
        const overlapIdx = prevMsgs.findIndex((m) => m.id === firstIncId);
        if (overlapIdx > 0) {
          const incIds = new Set(incMsgs.map((m) => m.id));
          const olderPrefix = prevMsgs.slice(0, overlapIdx).filter((m) => !incIds.has(m.id));
          if (olderPrefix.length > 0) {
            mergedIncoming = {
              ...incoming,
              messages: [...olderPrefix, ...incMsgs],
              hasMore: prevChat.hasMore,
              oldestMessageId: prevChat.oldestMessageId || olderPrefix[0].id,
            };
          }
        }
      }
      state.superTeamsActiveChat = mergedIncoming;
      state.superTeamsActiveChatId = mergedIncoming.id;
    }
    syncSummaryFromDetail(state.superTeamsActiveChat);
    const editingFormOpen =
      state.superTeamsActiveSubModal === 'create_chat' ||
      state.superTeamsActiveSubModal === 'edit_chat' ||
      state.superTeamsActiveSubModal === 'agent_form';
    if (isModalOpen && !editingFormOpen) {
      const listEl = $('stMsgList');
      if (isOlderPage && state.superTeamsActiveTab === 'chat' && listEl) {
        const prevH = listEl.scrollHeight;
        const prevTop = listEl.scrollTop;
        renderMessagesListOnly(false);
        const deltaH = listEl.scrollHeight - prevH;
        listEl.scrollTop = Math.max(0, prevTop + deltaH);
      } else {
        renderSuperTeamsModal();
      }
    }
    return;
  }

  if (mtype === 'st_chat_manage_result') {
    const action = String(data.action || '');
    state.superTeamsPendingConfirmAction = '';
    if (!data.ok) {
      showToast(String(data.message || '群聊或消息操作失败'), 3400);
      const inForm =
        state.superTeamsActiveSubModal === 'create_chat' || state.superTeamsActiveSubModal === 'edit_chat';
      if (isModalOpen && !inForm) renderSuperTeamsModal();
      return;
    }
    if (action === 'create') {
      const created = data.chat as SuperTeamsChatSummary | undefined;
      state.superTeamsActiveSubModal = '';
      if (created?.id) {
        state.superTeamsActiveChatId = created.id;
        requestSuperTeamsChatDetail(created.id);
      }
      showToast('已创建新协同群聊');
    } else if (action === 'update') {
      state.superTeamsActiveSubModal = '';
      const cid = String(data.chat_id || state.superTeamsActiveChatId || '');
      if (cid) requestSuperTeamsChatDetail(cid);
      showToast('已保存会话配置');
    } else if (action === 'delete') {
      state.superTeamsActiveSubModal = '';
      const delId = String(data.chat_id || '');
      if (state.superTeamsActiveChatId === delId) {
        state.superTeamsActiveChatId = '';
        state.superTeamsActiveChat = null;
      }
      showToast('已删除群聊');
    } else if (action === 'clear') {
      state.superTeamsActiveSubModal = '';
      if (data.chat && state.superTeamsActiveChat?.id === data.chat_id) {
        state.superTeamsActiveChat = data.chat as SuperTeamsChatDetail;
        syncSummaryFromDetail(state.superTeamsActiveChat);
      }
      showToast('已清空当前会话记录');
    } else if (action === 'delete_message') {
      const cid = String(data.chat_id || state.superTeamsActiveChatId || '');
      if (cid) requestSuperTeamsChatDetail(cid);
      showToast('已删除消息');
    }
    if (state.drawerMode === 'teams') {
      actions.renderConvList();
    }
    if (isModalOpen) renderSuperTeamsModal();
    return;
  }

  if (mtype === 'st_agent_manage_result') {
    const action = String(data.action || '');
    const aid = String(data.agent_id || data.agentId || '');
    state.superTeamsPendingConfirmAction = '';
    if (action === 'test') {
      clearAgentTestTimer();
      state.superTeamsTestingAgentId = '';
      state.superTeamsAgentTestResult = {
        agentId: aid,
        ok: Boolean(data.ok),
        latencyMs: Number(data.latencyMs || 0),
        sample: String(data.sample || ''),
        message: String(data.message || ''),
      };
      showToast(
        data.ok
          ? `成员连通测试成功 (${Number(data.latencyMs || 0)}ms)`
          : String(data.message || '成员连通测试失败'),
        3200
      );
      if (isModalOpen) renderSuperTeamsModal();
      return;
    }
    if (!data.ok) {
      showToast(String(data.message || '成员操作失败'), 3400);
      if (isModalOpen && state.superTeamsActiveSubModal !== 'agent_form') renderSuperTeamsModal();
      return;
    }
    if (action === 'upsert') {
      state.superTeamsActiveSubModal = '';
      state.superTeamsEditingAgentId = '';
      showToast('成员配置已安全保存');
    } else if (action === 'delete') {
      showToast('已删除自定义成员');
    }
    if (isModalOpen) renderSuperTeamsModal();
    return;
  }

  if (mtype === 'st_snapshot_diff_result') {
    clearSnapshotLoadTimer();
    state.superTeamsSnapshotLoading = false;
    snapshotRevertFeedback = '';
    if (!data.ok || !data.snapshot) {
      showToast(String(data.message || '加载代码快照失败'), 3200);
      if (isModalOpen) renderSuperTeamsModal();
      return;
    }
    state.superTeamsSnapshotDiff = data.snapshot as SuperTeamsSnapshotDiff;
    state.superTeamsActiveSubModal = 'snapshot_diff';
    state.superTeamsRevertConfirming = false;
    if (isModalOpen) renderSuperTeamsModal();
    return;
  }

  if (mtype === 'st_snapshot_revert_result') {
    state.superTeamsSnapshotReverting = false;
    state.superTeamsRevertConfirming = false;
    if (!data.ok) {
      const msg = String(data.message || '回滚失败');
      snapshotRevertFeedback = data.conflict
        ? `冲突拦截：${msg}`
        : msg;
      showToast(snapshotRevertFeedback, 3800);
    } else {
      snapshotRevertFeedback = '已完成安全回滚，改动文件已还原。';
      if (state.superTeamsSnapshotDiff && state.superTeamsSnapshotDiff.id === data.snapshot_id) {
        state.superTeamsSnapshotDiff.reverted = Boolean(data.fullyReverted ?? true);
        state.superTeamsSnapshotDiff.partiallyReverted = Boolean(data.partiallyReverted);
      }
      showToast('已完成代码快照回滚');
    }
    if (isModalOpen) renderSuperTeamsModal();
    return;
  }

  if (mtype === 'st_event') {
    const evName = String(data.event_name || '');
    const payload = (data.payload || {}) as Record<string, unknown>;
    const evChatId = String(payload.chatId || '');

    if (evName === 'state_changed') {
      if (isModalOpen || state.drawerMode === 'teams') {
        requestSuperTeamsState();
      }
      return;
    }

    if (evName === 'chat_status') {
      const busy = Boolean(payload.busy);
      const runToken = String(payload.runToken || '');
      const sum = state.superTeamsState?.chats?.find((c) => c.id === evChatId);
      const wasBusy = Boolean(
        sum?.busy || (state.superTeamsActiveChat && state.superTeamsActiveChat.id === evChatId && state.superTeamsActiveChat.busy)
      );
      if (sum) {
        sum.busy = busy;
        sum.activeRunToken = runToken;
      }
      if (state.superTeamsActiveChat && state.superTeamsActiveChat.id === evChatId) {
        state.superTeamsActiveChat.busy = busy;
        state.superTeamsActiveChat.activeRunToken = runToken;
      }
      if (!busy && evChatId === state.superTeamsActiveChatId) {
        state.superTeamsSending = false;
      }
      if (wasBusy && !busy) {
        const chatTitle = sum?.name || state.superTeamsActiveChat?.name || '协作群聊';
        notifyBackgroundEvent('Super Teams · Stayy', `「${chatTitle}」多智能体讨论已完成，点击查看结论`, 'stayy-super-teams');
      }
      if (state.drawerMode === 'teams') actions.renderConvList();
      if (isModalOpen) updateSuperTeamsDynamicControls();
      return;
    }

    if (evName === 'chat_pipeline') {
      if (evChatId === state.superTeamsActiveChatId) {
        state.superTeamsPipeline = payload as unknown as SuperTeamsPipeline;
        if (isModalOpen && state.superTeamsActiveTab === 'chat') {
          renderPipelineBarOnly();
        }
      }
      return;
    }

    if (evName === 'chat_message_added') {
      const newMsg = payload.message as SuperTeamsMessage | undefined;
      if (!newMsg) return;
      const sum = state.superTeamsState?.chats?.find((c) => c.id === evChatId);
      if (sum) {
        sum.messageCount = Number(sum.messageCount || 0) + 1;
        sum.lastPreview = String(newMsg.content || '').replace(/\s+/g, ' ').trim().slice(0, 140);
        sum.updatedAt = Number(newMsg.timestamp || Date.now());
      }
      if (state.superTeamsActiveChat && state.superTeamsActiveChat.id === evChatId) {
        const list = state.superTeamsActiveChat.messages || [];
        if (!list.some((m) => m.id === newMsg.id)) {
          list.push(newMsg);
          state.superTeamsActiveChat.totalMessages = Number(state.superTeamsActiveChat.totalMessages || list.length) + 1;
          if (isModalOpen && state.superTeamsActiveTab === 'chat') {
            appendSingleMessageNode(newMsg, evChatId);
          }
        }
      }
      if (state.drawerMode === 'teams') actions.renderConvList();
      return;
    }

    if (evName === 'chat_message_updated') {
      const msgId = String(payload.messageId || '');
      const patch = (payload.patch || {}) as Partial<SuperTeamsMessage>;
      if (state.superTeamsActiveChat && state.superTeamsActiveChat.id === evChatId) {
        const target = (state.superTeamsActiveChat.messages || []).find((m) => m.id === msgId);
        if (target) {
          Object.assign(target, patch);
          if (isModalOpen && state.superTeamsActiveTab === 'chat') {
            scheduleMessagePatch(msgId, target);
          }
        }
      }
      return;
    }
    return;
  }

  if (mtype === 'st_resync_required') {
    if (isModalOpen || state.drawerMode === 'teams') {
      requestSuperTeamsState();
      if (isModalOpen && state.superTeamsActiveChatId) requestSuperTeamsChatDetail(state.superTeamsActiveChatId);
    }
    return;
  }

  if (mtype === 'st_error') {
    showToast(String(data.message || '团队群聊实时连接异常'), 3200);
    return;
  }

  if (mtype === 'st_send_result') {
    state.superTeamsSending = false;
    if (!data.ok) {
      showToast(String(data.message || '发送失败'), 3400);
      updateSuperTeamsDynamicControls();
      return;
    }
    if (state.superTeamsActiveChat && state.superTeamsActiveChat.id === data.chat_id && data.runToken) {
      state.superTeamsActiveChat.busy = true;
      state.superTeamsActiveChat.activeRunToken = String(data.runToken);
    }
    updateSuperTeamsDynamicControls();
    return;
  }

  if (mtype === 'st_stop_result') {
    if (data.ok && data.stopped) {
      showToast('已请求停止本轮讨论');
    } else if (data.reason === 'run_changed') {
      showToast('讨论已进入下一轮次，未停止新轮次', 2600);
    } else if (!data.ok) {
      showToast(String(data.message || '停止失败'), 2600);
    }
    return;
  }

  if (mtype === 'st_pinboard_result') {
    if (data.error_code === 'version_conflict' && data.pinboard) {
      state.superTeamsPinboardConflict = data.pinboard as SuperTeamsPinboard;
      if (state.superTeamsActiveChat) {
        state.superTeamsActiveChat.pinboard = data.pinboard as SuperTeamsPinboard;
      }
      showToast('共享黑板版本已被其他端更新，请先对比确认', 3200);
      if (isModalOpen) renderSuperTeamsModal();
      return;
    }
    if (!data.ok) {
      showToast(String(data.message || '黑板操作失败'), 3000);
      return;
    }
    state.superTeamsPinboardConflict = null;
    state.superTeamsPinboardDraft = null;
    if (state.superTeamsActiveChat && data.chat_id === state.superTeamsActiveChat.id) {
      state.superTeamsActiveChat.pinboard = (data.pinboard as SuperTeamsPinboard | null) || null;
      syncSummaryFromDetail(state.superTeamsActiveChat);
    }
    showToast(data.action === 'refresh' ? '共享黑板已由主持人提炼更新' : '共享黑板已保存');
    if (isModalOpen) renderSuperTeamsModal();
    return;
  }

  if (mtype === 'st_tasks_result') {
    if (!data.ok) {
      showToast(String(data.message || '待办操作失败'), 3000);
      return;
    }
    if (state.superTeamsActiveChat && data.chat_id === state.superTeamsActiveChat.id && Array.isArray(data.tasks)) {
      state.superTeamsActiveChat.tasks = data.tasks as SuperTeamsTask[];
      syncSummaryFromDetail(state.superTeamsActiveChat);
    }
    if (data.action === 'extract') {
      showToast(`已提炼新增 ${Number(data.addedCount || 0)} 项协同待办`);
    }
    if (isModalOpen) renderSuperTeamsModal();
    return;
  }

  if (mtype === 'st_wake_result') {
    showToast(String(data.message || (data.ok ? '内置团队群聊引擎已就绪' : '引擎唤醒失败')), 3000);
    if (data.state && typeof data.state === 'object') {
      state.superTeamsState = data.state as SuperTeamsStatePayload;
      if (state.drawerMode === 'teams') actions.renderConvList();
      if (isModalOpen) renderSuperTeamsModal();
    }
  }
}

function buildMessageCardHtml(m: SuperTeamsMessage): string {
  const isUser = m.role === 'user';
  const isSystem = m.role === 'system';
  if (isSystem) {
    return `<div class="st-sys-msg">${escapeHtml(m.content || '')}</div>`;
  }
  const avatarBg = safeHexColor(m.avatarBg, isUser ? '#3b82f6' : '#6366f1');
  const avatarTxt = escapeHtml((m.avatarText || m.senderName || 'AI').slice(0, 2));
  const roTag = m.readOnlyUsed ? '<span class="st-msg-tag">只读</span>' : '';
  const streamTag = m.streaming ? '<span class="st-msg-tag live">● 输出中</span>' : '';
  const durMs = Number(m.durationMs || 0);
  const durTag = !m.streaming && durMs > 0 ? `<span class="st-msg-time">${(durMs / 1000).toFixed(1)}s</span>` : '';
  const timeTxt = formatClock(m.timestamp);

  let thoughtHtml = '';
  if (m.thought && m.thought.trim()) {
    thoughtHtml = `<details class="st-thought-box"${m.streaming && !m.content ? ' open' : ''}><summary>推理与轨迹 (${m.thought.length} 字)</summary><pre>${escapeHtml(m.thought)}</pre></details>`;
  }

  let toolsHtml = '';
  if (Array.isArray(m.tools) && m.tools.length > 0) {
    const chips = m.tools
      .slice(-8)
      .map((t) => `<span class="st-tool-chip" title="${escapeHtml(t.detail || '')}">${escapeHtml(t.name)}</span>`)
      .join('');
    toolsHtml = `<div class="st-tools-row">${chips}</div>`;
  }

  let attHtml = '';
  if (Array.isArray(m.attachments) && m.attachments.length > 0) {
    attHtml = `<div class="st-tools-row">${m.attachments
      .map((a) => `<span class="st-tool-chip">${escapeHtml(a.name)} (${Math.max(1, Math.round((a.size || 0) / 1024))}KB)</span>`)
      .join('')}</div>`;
  }

  let fcHtml = '';
  if (m.fileChanges && Array.isArray(m.fileChanges.files) && m.fileChanges.files.length > 0) {
    const fc = m.fileChanges;
    const revTxt = fc.reverted ? ' · 已回滚' : fc.partiallyReverted ? ' · 部分回滚' : '';
    const diffBtnHtml = fc.snapshotId
      ? `<button type="button" class="git-act-btn st-fc-diff-btn" data-snapshot-id="${escapeHtml(fc.snapshotId)}">查看 Diff</button>`
      : '';
    fcHtml = `<div class="st-fc-bar"><span>${fc.files.length} 个文件变更 (+${Number(fc.totalAdded || 0)}/-${Number(fc.totalRemoved || 0)})${revTxt}</span>${diffBtnHtml}</div>`;
  }

  const delActionKey = `del_msg:${m.id}`;
  const online = Boolean(state.superTeamsState?.online);
  let delHtml = '';
  const bringBackHtml =
    !isUser && !m.streaming && m.content
      ? `<button type="button" class="st-msg-del-btn st-bring-back-btn" data-msg-id="${escapeHtml(m.id)}" title="引用到主会话输入框">带回主会话</button>`
      : '';
  if (online && !m.streaming) {
    if (state.superTeamsPendingConfirmAction === delActionKey) {
      delHtml = `<span class="st-msg-del-wrap"><button type="button" class="git-act-btn st-msg-del-confirm" data-msg-id="${escapeHtml(m.id)}">确认删</button><button type="button" class="st-msg-del-cancel st-msg-del-btn">取消</button></span>`;
    } else {
      delHtml = `<button type="button" class="st-msg-del-btn" data-msg-id="${escapeHtml(m.id)}" title="删除此消息">删除</button>`;
    }
  }

  const bodyHtml = m.content ? renderRichText(m.content) : m.streaming ? '<span class="gpt-dot"></span>' : '';

  return `
    <div class="st-msg-hdr">
      <div class="st-msg-author">
        <span class="st-avatar" style="background:${avatarBg}">${avatarTxt}</span>
        <span class="st-sender">${escapeHtml(m.senderName || (isUser ? '我' : 'Agent'))}</span>
        ${roTag}${streamTag}
      </div>
      <div class="st-msg-meta">${durTag}${timeTxt ? `<span class="st-msg-time">${escapeHtml(timeTxt)}</span>` : ''}${bringBackHtml}${delHtml}</div>
    </div>
    ${attHtml}${thoughtHtml}${toolsHtml}
    <div class="st-msg-body md-body">${bodyHtml}</div>
    ${fcHtml}
  `;
}

function sendSummaryToMainChat(label: string, content: string): void {
  const clean = String(content || '').trim();
  if (!clean) return;
  const snippet = clean.length > 1200 ? clean.slice(0, 1200) + '…' : clean;
  const quoted = `[来自团队群聊 · ${label}]\n${snippet}\n\n请基于以上团队讨论结论继续推进：`;
  const msgInput = $('msgInput') as HTMLTextAreaElement | null;
  const sk = state.activeSlot || 'default-chat';
  state.slotDrafts[sk] = quoted;
  closeSuperTeamsModal();
  actions.setMainView('home');
  if (msgInput) {
    msgInput.value = quoted;
    msgInput.dispatchEvent(new Event('input'));
    msgInput.focus();
  }
  showToast('已将团队结论填入主会话输入框');
}

function wireMessageCardActions(container: HTMLElement, chatId: string): void {
  const bringBtn = container.querySelector('.st-bring-back-btn') as HTMLButtonElement | null;
  if (bringBtn && bringBtn.dataset.msgId) {
    const mid = bringBtn.dataset.msgId;
    bringBtn.onclick = () => {
      const msgObj = (state.superTeamsActiveChat?.messages || []).find((x) => x.id === mid);
      if (msgObj?.content) {
        sendSummaryToMainChat(msgObj.senderName || state.superTeamsActiveChat?.name || '团队结论', msgObj.content);
      }
    };
  }
  const diffBtn = container.querySelector('.st-fc-diff-btn') as HTMLButtonElement | null;
  if (diffBtn && diffBtn.dataset.snapshotId) {
    const sid = diffBtn.dataset.snapshotId;
    diffBtn.onclick = () => {
      state.superTeamsSnapshotLoading = true;
      state.superTeamsSnapshotDiff = null;
      state.superTeamsRevertConfirming = false;
      snapshotRevertFeedback = '';
      state.superTeamsActiveSubModal = 'snapshot_diff';
      if (!sendTeamsOrToast({ type: 'st_snapshot_diff', chat_id: chatId, snapshot_id: sid })) {
        state.superTeamsSnapshotLoading = false;
        state.superTeamsActiveSubModal = '';
        return;
      }
      clearSnapshotLoadTimer();
      stSnapshotLoadTimer = setTimeout(() => {
        stSnapshotLoadTimer = null;
        if (state.superTeamsSnapshotLoading) {
          state.superTeamsSnapshotLoading = false;
          showToast('读取代码快照超时，请重试', 3200);
          if ($('superTeamsModal')?.classList.contains('show')) renderSuperTeamsModal();
        }
      }, 25000);
      renderSuperTeamsModal();
    };
  }
  const delBtn = container.querySelector('.st-msg-del-btn:not(.st-bring-back-btn)[data-msg-id]') as HTMLButtonElement | null;
  if (delBtn && delBtn.dataset.msgId) {
    const mid = delBtn.dataset.msgId;
    delBtn.onclick = () => {
      state.superTeamsPendingConfirmAction = `del_msg:${mid}`;
      renderMessagesListOnly(false);
    };
  }
  const delConfirm = container.querySelector('.st-msg-del-confirm') as HTMLButtonElement | null;
  if (delConfirm && delConfirm.dataset.msgId) {
    const mid = delConfirm.dataset.msgId;
    delConfirm.onclick = () => {
      state.superTeamsPendingConfirmAction = '';
      sendTeamsOrToast({ type: 'st_message_delete', chat_id: chatId, message_id: mid });
    };
  }
  const delCancel = container.querySelector('.st-msg-del-cancel') as HTMLButtonElement | null;
  if (delCancel) {
    delCancel.onclick = () => {
      state.superTeamsPendingConfirmAction = '';
      renderMessagesListOnly(false);
    };
  }
}

function hasSelectionInside(el: HTMLElement): boolean {
  try {
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed || !sel.toString()) return false;
    return Boolean(
      (sel.anchorNode && el.contains(sel.anchorNode)) || (sel.focusNode && el.contains(sel.focusNode))
    );
  } catch {
    return false;
  }
}

function scheduleMessagePatch(msgId: string, msg: SuperTeamsMessage): void {
  // 流式结束终帧立即同步落地 DOM，仅对高频 streaming 中间帧执行 rAF 合并节流
  if (!msg.streaming) {
    stPendingPatchQueue.delete(msgId);
    patchSingleMessageNodeOrRender(msgId, msg);
    return;
  }
  stPendingPatchQueue.set(msgId, msg);
  if (typeof requestAnimationFrame !== 'function') {
    const batch = Array.from(stPendingPatchQueue.entries());
    stPendingPatchQueue.clear();
    batch.forEach(([id, m]) => patchSingleMessageNodeOrRender(id, m));
    return;
  }
  if (stPatchRafId !== null) return;
  stPatchRafId = requestAnimationFrame(() => {
    stPatchRafId = null;
    const batch = Array.from(stPendingPatchQueue.entries());
    stPendingPatchQueue.clear();
    batch.forEach(([id, m]) => patchSingleMessageNodeOrRender(id, m));
  });
}

function patchSingleMessageNodeOrRender(msgId: string, msg: SuperTeamsMessage): void {
  const listEl = $('stMsgList');
  const chatId = state.superTeamsActiveChat?.id || '';
  if (!listEl) return;
  const nearBottom = listEl.scrollHeight - listEl.scrollTop - listEl.clientHeight < 64;
  const existing = listEl.querySelector(`[data-st-msgid="${CSS.escape(msgId)}"]`) as HTMLElement | null;
  if (!existing) {
    renderMessagesListOnly(nearBottom);
    return;
  }
  if (msg.streaming && hasSelectionInside(existing)) {
    return;
  }
  const openThoughts = Array.from(existing.querySelectorAll('details.st-thought-box')).some((d) =>
    (d as HTMLDetailsElement).open
  );
  existing.innerHTML = buildMessageCardHtml(msg);
  wireMessageCardActions(existing, chatId);
  if (openThoughts) {
    const det = existing.querySelector('details.st-thought-box') as HTMLDetailsElement | null;
    if (det) det.open = true;
  }
  if (nearBottom) {
    listEl.scrollTop = listEl.scrollHeight;
  }
}

function appendSingleMessageNode(m: SuperTeamsMessage, chatId: string): void {
  const listEl = $('stMsgList');
  if (!listEl) return;
  if (listEl.querySelector(`[data-st-msgid="${CSS.escape(m.id)}"]`)) return;
  const emptyEl = listEl.querySelector('.eco-empty');
  if (emptyEl) emptyEl.remove();
  const nearBottom = listEl.scrollHeight - listEl.scrollTop - listEl.clientHeight < 64;
  const row = document.createElement('div');
  row.className =
    'st-msg-card' +
    (m.role === 'user' ? ' is-user' : m.role === 'system' ? ' is-sys' : '') +
    (m.isError ? ' is-error' : '');
  row.dataset.stMsgid = m.id;
  row.innerHTML = buildMessageCardHtml(m);
  wireMessageCardActions(row, chatId);
  listEl.appendChild(row);
  if (nearBottom) {
    listEl.scrollTop = listEl.scrollHeight;
  }
}

function renderPipelineBarOnly(): void {
  const bar = $('stPipelineBar');
  if (!bar) return;
  const pl = state.superTeamsPipeline;
  if (!pl || !pl.active || !Array.isArray(pl.stages) || !pl.stages.length) {
    bar.style.display = 'none';
    bar.innerHTML = '';
    return;
  }
  bar.style.display = 'flex';
  const chips = pl.stages
    .map((s) => {
      const cls =
        s.status === 'active' || s.status === 'running'
          ? 'active'
          : s.status === 'done'
            ? 'done'
            : s.status === 'error'
              ? 'err'
              : s.status === 'aborted'
                ? 'aborted'
                : '';
      return `<span class="st-pl-chip ${cls}"><span class="st-pl-dot" style="background:${safeHexColor(s.avatarBg)}"></span><span>${escapeHtml(s.name)}</span><span class="st-pl-role">${escapeHtml(s.roleLabel)}</span></span>`;
    })
    .join('');
  bar.innerHTML = `<span class="st-pl-lbl">${escapeHtml(pl.modeLabel || '协作流水线')}</span><div class="st-pl-stages">${chips}</div>`;
}

function renderMessagesListOnly(scrollToEnd = false): void {
  const listEl = $('stMsgList');
  const chat = state.superTeamsActiveChat;
  if (!listEl) return;
  const prevNearBottom = listEl.scrollHeight - listEl.scrollTop - listEl.clientHeight < 64;
  const prevTop = listEl.scrollTop;

  listEl.innerHTML = '';
  if (!chat) {
    listEl.innerHTML = '<div class="eco-empty">请选择或等待加载团队群聊会话...</div>';
    return;
  }
  if (chat.hasMore && chat.oldestMessageId) {
    const olderBtn = document.createElement('button');
    olderBtn.type = 'button';
    olderBtn.className = 'pill-btn st-load-older-btn';
    const remOlder = Math.max(0, Number(chat.totalMessages || 0) - (chat.messages || []).length);
    olderBtn.textContent = `加载更早讨论 (${remOlder} 条)`;
    olderBtn.onclick = () => requestSuperTeamsChatDetail(chat.id, chat.oldestMessageId);
    listEl.appendChild(olderBtn);
  }
  (chat.messages || []).forEach((m) => {
    const row = document.createElement('div');
    row.className =
      'st-msg-card' +
      (m.role === 'user' ? ' is-user' : m.role === 'system' ? ' is-sys' : '') +
      (m.isError ? ' is-error' : '');
    row.dataset.stMsgid = m.id;
    row.innerHTML = buildMessageCardHtml(m);
    wireMessageCardActions(row, chat.id);
    listEl.appendChild(row);
  });

  if (scrollToEnd || prevNearBottom) {
    listEl.scrollTop = listEl.scrollHeight;
  } else {
    listEl.scrollTop = prevTop;
  }
}

function updateSuperTeamsDynamicControls(): void {
  const chat = state.superTeamsActiveChat;
  const stState = state.superTeamsState;
  const online = Boolean(stState?.online);
  const busy = Boolean(chat?.busy);
  const sendBtn = $('stSendBtn') as HTMLButtonElement | null;
  const stopBtn = $('stStopBtn') as HTMLButtonElement | null;
  const inp = $('stMsgInput') as HTMLTextAreaElement | null;

  if (sendBtn) {
    sendBtn.disabled = !online || state.superTeamsSending || (busy && chat?.type === 'dm');
    sendBtn.textContent = !online
      ? '离线只读'
      : state.superTeamsSending
        ? '发送中...'
        : busy && chat?.type === 'group'
          ? '中途插话'
          : '发送';
  }
  if (stopBtn) {
    stopBtn.style.display = online && busy ? 'inline-flex' : 'none';
  }
  if (inp) {
    inp.placeholder = !online
      ? '内置团队群聊引擎暂离线（仅只读浏览）...'
      : busy && chat?.type === 'group'
        ? '输入中途插话引导多 Agent（实时注入当前讨论队列）...'
        : '向团队群聊发送消息（支持 @成员名 点名）...';
  }
  const quickRow = $('stQuickRow');
  if (quickRow) {
    quickRow.style.display = chat?.type === 'group' && online && !busy ? 'flex' : 'none';
  }
  const chats = Array.isArray(stState?.chats) ? stState.chats : [];
  document.querySelectorAll<HTMLElement>('.st-chat-pill[data-st-chat-id]').forEach((pill) => {
    const cid = pill.dataset.stChatId || '';
    const sum = chats.find((c) => c.id === cid);
    const isBusy = Boolean(sum?.busy);
    const topEl = pill.querySelector('.st-chat-pill-top');
    if (!topEl) return;
    const dot = topEl.querySelector('.st-busy-dot');
    if (isBusy && !dot) {
      const span = document.createElement('span');
      span.className = 'st-busy-dot';
      topEl.prepend(span);
    } else if (!isBusy && dot) {
      dot.remove();
    }
  });
}

function sendSuperTeamsMessage(opts: { extraRoundOnly?: boolean; summarizeOnly?: boolean } = {}): void {
  const stState = state.superTeamsState;
  const chat = state.superTeamsActiveChat;
  if (!stState?.online || !chat) {
    showToast('内置团队群聊引擎当前未在线');
    return;
  }
  if (state.superTeamsSending) {
    return;
  }
  if (chat.busy && chat.type === 'dm') {
    showToast('当前私聊成员正在回复中，请稍候...');
    return;
  }
  const inp = $('stMsgInput') as HTMLTextAreaElement | null;
  const text = inp ? inp.value.trim() : '';
  if (!opts.extraRoundOnly && !opts.summarizeOnly && !text) {
    showToast('请输入讨论内容');
    return;
  }
  const stayyAllowsWrite = Boolean(stState.stayy_write_allowed);
  const effectiveRo = !stayyAllowsWrite || Boolean(chat.readOnly) || Boolean(state.superTeamsForceReadOnly);
  const cid = `st-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  state.superTeamsSending = true;
  updateSuperTeamsDynamicControls();

  const ok = safeWsSend({
    type: 'st_send',
    chat_id: chat.id,
    content: text,
    target_agent_ids: [...state.superTeamsSelectedAgents],
    thinking_effort: 'auto',
    force_read_only_once: effectiveRo,
    extra_round_only: Boolean(opts.extraRoundOnly),
    summarize_only: Boolean(opts.summarizeOnly),
    client_id: cid,
  });
  if (!ok) {
    state.superTeamsSending = false;
    updateSuperTeamsDynamicControls();
    showToast('网关连接断开，请稍后重试');
    return;
  }
  if (!opts.extraRoundOnly && !opts.summarizeOnly && inp) {
    inp.value = '';
    state.superTeamsDrafts[chat.id] = '';
  }
}

function renderSubModalDrawer(stState: SuperTeamsStatePayload, activeChat: SuperTeamsChatDetail | null): HTMLElement | null {
  const mode = state.superTeamsActiveSubModal;
  if (!mode) return null;

  const overlay = document.createElement('div');
  overlay.id = 'superTeamsSubDrawer';
  overlay.className = 'st-drawer-overlay';

  const hdr = document.createElement('div');
  hdr.className = 'st-drawer-hdr';
  const titleMap: Record<string, string> = {
    create_chat: '新建协同群聊',
    edit_chat: '群聊与会话设置',
    agent_form: state.superTeamsEditingAgentId ? '编辑 Agent 成员' : '添加 API 智能体',
    snapshot_diff: '代码变更快照审阅 (Diff)',
  };
  hdr.innerHTML = `<span class="st-drawer-title">${escapeHtml(titleMap[mode] || '')}</span>`;
  const closeDrawerBtn = document.createElement('button');
  closeDrawerBtn.type = 'button';
  closeDrawerBtn.className = 'pill-btn';
  closeDrawerBtn.id = 'stCloseSubDrawerBtn';
  closeDrawerBtn.textContent = '返回';
  closeDrawerBtn.onclick = () => {
    state.superTeamsActiveSubModal = '';
    state.superTeamsEditingAgentId = '';
    state.superTeamsPendingConfirmAction = '';
    state.superTeamsRevertConfirming = false;
    renderSuperTeamsModal();
  };
  hdr.appendChild(closeDrawerBtn);
  overlay.appendChild(hdr);

  const dBody = document.createElement('div');
  dBody.className = 'st-drawer-body';

  const agents = Array.isArray(stState.agents) ? stState.agents : [];
  const workspaces = Array.isArray(state.superTeamsWorkspaces) ? state.superTeamsWorkspaces : [];

  if (mode === 'create_chat') {
    const activeWsIdx = workspaces.findIndex((w) => w.is_stayy_active);
    const wsOptionsHtml = workspaces.length
      ? workspaces
          .map(
            (w, idx) =>
              `<option value="${escapeHtml(w.id)}"${(activeWsIdx >= 0 ? idx === activeWsIdx : idx === 0) ? ' selected' : ''}>${escapeHtml(w.label)}${w.is_stayy_active ? ' · Stayy 当前项目' : ''}</option>`
          )
          .join('')
      : '<option value="">默认工作区</option>';
    const modeOptionsHtml = Object.entries(GROUP_MODE_LABELS)
      .map(([k, lbl]) => `<option value="${k}"${k === 'roundtable' ? ' selected' : ''}>${escapeHtml(lbl)}</option>`)
      .join('');
    const membersHtml = agents
      .map(
        (ag) => `<label class="st-check-chip"><input type="checkbox" name="stCreateMember" value="${escapeHtml(ag.id)}" ${ag.enabled ? 'checked' : ''} /><span>${escapeHtml(ag.name)}</span></label>`
      )
      .join('');

    dBody.innerHTML = `
      <div class="st-form-field">
        <label for="stCreateChatName">群聊名称</label>
        <input id="stCreateChatName" class="token-input" type="text" maxlength="80" placeholder="例如：架构双核审查组" />
      </div>
      <div class="st-form-row2">
        <div class="st-form-field">
          <label for="stCreateChatMode">协作模式</label>
          <select id="stCreateChatMode" class="token-input">${modeOptionsHtml}</select>
        </div>
        <div class="st-form-field">
          <label for="stCreateChatRounds">最大轮数</label>
          <select id="stCreateChatRounds" class="token-input">
            <option value="1">1 轮</option>
            <option value="2" selected>2 轮</option>
            <option value="3">3 轮</option>
            <option value="4">4 轮</option>
          </select>
        </div>
      </div>
      <div class="st-form-field">
        <label for="stCreateChatWs">绑定工作区（严格宿主白名单）</label>
        <select id="stCreateChatWs" class="token-input">${wsOptionsHtml}</select>
      </div>
      <div class="st-form-field">
        <span class="st-form-lbl">选择成员 (${agents.length})</span>
        <div class="st-check-list">${membersHtml || '<span style="font-size:12px;color:var(--text-muted)">暂无可用成员</span>'}</div>
      </div>
      <div class="st-form-field">
        <label for="stCreateChatAnn">群公告（可选）</label>
        <textarea id="stCreateChatAnn" class="token-input" rows="2" placeholder="团队分工约束或输出规范..."></textarea>
      </div>
      <label class="st-check-chip" style="align-self:flex-start">
        <input id="stCreateChatRo" type="checkbox" checked />
        <span>默认锁定只读模式（推荐）</span>
      </label>
      <div class="eco-act-row">
        <button id="stSubmitCreateChatBtn" type="button" class="pill-btn is-primary">创建群聊</button>
      </div>
    `;
    const subBtn = dBody.querySelector('#stSubmitCreateChatBtn') as HTMLButtonElement | null;
    if (subBtn) {
      subBtn.onclick = () => {
        const name = ((dBody.querySelector('#stCreateChatName') as HTMLInputElement | null)?.value || '').trim();
        if (!name) {
          showToast('请输入群聊名称');
          return;
        }
        const memberIds = Array.from(dBody.querySelectorAll('input[name="stCreateMember"]:checked')).map(
          (el) => (el as HTMLInputElement).value
        );
        if (!memberIds.length) {
          showToast('请至少选择 1 名成员');
          return;
        }
        const groupMode = (dBody.querySelector('#stCreateChatMode') as HTMLSelectElement | null)?.value || 'roundtable';
        const maxRounds = Number((dBody.querySelector('#stCreateChatRounds') as HTMLSelectElement | null)?.value || 2);
        const workspaceId = (dBody.querySelector('#stCreateChatWs') as HTMLSelectElement | null)?.value || '';
        const announcement = (dBody.querySelector('#stCreateChatAnn') as HTMLTextAreaElement | null)?.value || '';
        const readOnly = Boolean((dBody.querySelector('#stCreateChatRo') as HTMLInputElement | null)?.checked);
        sendTeamsOrToast({
          type: 'st_chat_create',
          name,
          member_ids: memberIds,
          group_mode: groupMode,
          max_rounds: maxRounds,
          read_only: readOnly,
          announcement,
          workspace_id: workspaceId,
        });
      };
    }
  } else if (mode === 'edit_chat' && activeChat) {
    const isGroup = activeChat.type === 'group';
    const wsOptionsHtml = workspaces.length
      ? workspaces
          .map(
            (w) =>
              `<option value="${escapeHtml(w.id)}"${w.id === (activeChat.workspaceId || '') ? ' selected' : ''}>${escapeHtml(w.label)}${w.is_stayy_active ? ' · Stayy 当前项目' : ''}</option>`
          )
          .join('')
      : `<option value="">${escapeHtml(activeChat.workspaceLabel || '默认工作区')}</option>`;
    const modeOptionsHtml = Object.entries(GROUP_MODE_LABELS)
      .map(([k, lbl]) => `<option value="${k}"${k === activeChat.groupMode ? ' selected' : ''}>${escapeHtml(lbl)}</option>`)
      .join('');
    const memberSet = new Set(activeChat.memberIds || []);
    const membersHtml = agents
      .map(
        (ag) =>
          `<label class="st-check-chip"><input type="checkbox" name="stEditMember" value="${escapeHtml(ag.id)}" ${memberSet.has(ag.id) ? 'checked' : ''} /><span>${escapeHtml(ag.name)}</span></label>`
      )
      .join('');
    const agentOpts = (selId: string) =>
      ['<option value="">自动指派</option>']
        .concat(agents.map((a) => `<option value="${escapeHtml(a.id)}"${a.id === selId ? ' selected' : ''}>${escapeHtml(a.name)}</option>`))
        .join('');

    const canDeleteGroup = isGroup && activeChat.id !== 'group-all';
    const confirmAction = state.superTeamsPendingConfirmAction;

    dBody.innerHTML = `
      <div class="st-form-field">
        <label for="stEditChatName">会话名称</label>
        <input id="stEditChatName" class="token-input" type="text" maxlength="80" value="${escapeHtml(activeChat.name)}" />
      </div>
      ${
        isGroup
          ? `
        <div class="st-form-row2">
          <div class="st-form-field">
            <label for="stEditChatMode">协作模式</label>
            <select id="stEditChatMode" class="token-input">${modeOptionsHtml}</select>
          </div>
          <div class="st-form-field">
            <label for="stEditChatRounds">最大轮数</label>
            <select id="stEditChatRounds" class="token-input">
              ${[1, 2, 3, 4].map((n) => `<option value="${n}"${n === activeChat.maxRounds ? ' selected' : ''}>${n} 轮</option>`).join('')}
            </select>
          </div>
        </div>
        <div class="st-form-row2">
          <div class="st-form-field">
            <label for="stEditChatLead">主控成员 (Lead)</label>
            <select id="stEditChatLead" class="token-input">${agentOpts(activeChat.leadAgentId || '')}</select>
          </div>
          <div class="st-form-field">
            <label for="stEditChatRev">审校成员 (Reviewer)</label>
            <select id="stEditChatRev" class="token-input">${agentOpts(activeChat.reviewerAgentId || '')}</select>
          </div>
        </div>
        <div class="st-form-field">
          <span class="st-form-lbl">群成员</span>
          <div class="st-check-list">${membersHtml}</div>
        </div>
        <div class="st-form-field">
          <label for="stEditChatAnn">群公告</label>
          <textarea id="stEditChatAnn" class="token-input" rows="2">${escapeHtml(activeChat.announcement || '')}</textarea>
        </div>`
          : ''
      }
      <div class="st-form-field">
        <label for="stEditChatWs">绑定工作区（白名单切换）</label>
        <select id="stEditChatWs" class="token-input">${wsOptionsHtml}</select>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:10px">
        <label class="st-check-chip"><input id="stEditChatPinned" type="checkbox" ${activeChat.pinned ? 'checked' : ''} /><span>置顶会话</span></label>
        <label class="st-check-chip"><input id="stEditChatRo" type="checkbox" ${activeChat.readOnly ? 'checked' : ''} /><span>锁定只读</span></label>
      </div>
      <div class="eco-act-row">
        <button id="stSaveEditChatBtn" type="button" class="pill-btn is-primary">保存设置</button>
      </div>
      <div class="eco-plan-card is-warn">
        <div class="eco-plan-title">危险维护操作</div>
        <div class="eco-plan-actions">
          ${
            confirmAction === 'clear_chat'
              ? `<button id="stConfirmClearChatBtn" type="button" class="pill-btn danger">确认清空全部消息 · 不可恢复</button><button id="stCancelActionBtn" type="button" class="pill-btn">放弃</button>`
              : `<button id="stClearChatBtn" type="button" class="pill-btn">清空会话记录</button>`
          }
          ${
            canDeleteGroup
              ? confirmAction === 'delete_chat'
                ? `<button id="stConfirmDeleteChatBtn" type="button" class="pill-btn danger">确认永久删除该群聊</button><button id="stCancelActionBtn" type="button" class="pill-btn">放弃</button>`
                : `<button id="stDeleteChatBtn" type="button" class="pill-btn danger">删除群聊</button>`
              : ''
          }
        </div>
      </div>
    `;

    (dBody.querySelector('#stSaveEditChatBtn') as HTMLButtonElement | null)?.addEventListener('click', () => {
      const name = ((dBody.querySelector('#stEditChatName') as HTMLInputElement | null)?.value || '').trim();
      if (!name) {
        showToast('会话名称不能为空');
        return;
      }
      const patch: Record<string, unknown> = {
        name,
        pinned: Boolean((dBody.querySelector('#stEditChatPinned') as HTMLInputElement | null)?.checked),
        readOnly: Boolean((dBody.querySelector('#stEditChatRo') as HTMLInputElement | null)?.checked),
      };
      const wsId = (dBody.querySelector('#stEditChatWs') as HTMLSelectElement | null)?.value || '';
      if (wsId) patch.workspaceId = wsId;
      if (isGroup) {
        const memberIds = Array.from(dBody.querySelectorAll('input[name="stEditMember"]:checked')).map(
          (el) => (el as HTMLInputElement).value
        );
        if (!memberIds.length) {
          showToast('群聊至少保留 1 名成员');
          return;
        }
        patch.memberIds = memberIds;
        patch.groupMode = (dBody.querySelector('#stEditChatMode') as HTMLSelectElement | null)?.value || 'roundtable';
        patch.maxRounds = Number((dBody.querySelector('#stEditChatRounds') as HTMLSelectElement | null)?.value || 2);
        patch.leadAgentId = (dBody.querySelector('#stEditChatLead') as HTMLSelectElement | null)?.value || '';
        patch.reviewerAgentId = (dBody.querySelector('#stEditChatRev') as HTMLSelectElement | null)?.value || '';
        patch.announcement = (dBody.querySelector('#stEditChatAnn') as HTMLTextAreaElement | null)?.value || '';
      }
      sendTeamsOrToast({ type: 'st_chat_update', chat_id: activeChat.id, patch });
    });

    (dBody.querySelector('#stClearChatBtn') as HTMLButtonElement | null)?.addEventListener('click', () => {
      state.superTeamsPendingConfirmAction = 'clear_chat';
      renderSuperTeamsModal();
    });
    (dBody.querySelector('#stConfirmClearChatBtn') as HTMLButtonElement | null)?.addEventListener('click', () => {
      state.superTeamsPendingConfirmAction = '';
      sendTeamsOrToast({ type: 'st_chat_clear', chat_id: activeChat.id });
    });
    (dBody.querySelector('#stDeleteChatBtn') as HTMLButtonElement | null)?.addEventListener('click', () => {
      state.superTeamsPendingConfirmAction = 'delete_chat';
      renderSuperTeamsModal();
    });
    (dBody.querySelector('#stConfirmDeleteChatBtn') as HTMLButtonElement | null)?.addEventListener('click', () => {
      state.superTeamsPendingConfirmAction = '';
      sendTeamsOrToast({ type: 'st_chat_delete', chat_id: activeChat.id });
    });
    (dBody.querySelector('#stCancelActionBtn') as HTMLButtonElement | null)?.addEventListener('click', () => {
      state.superTeamsPendingConfirmAction = '';
      renderSuperTeamsModal();
    });
  } else if (mode === 'agent_form') {
    const editing = state.superTeamsEditingAgentId
      ? agents.find((a) => a.id === state.superTeamsEditingAgentId) || null
      : null;
    const effAdapter = editing ? editing.adapter : 'openai_api';
    const isApi = effAdapter === 'openai_api' || effAdapter === 'gemini_api';
    const editingHasOwnKey = Boolean(editing && (editing.hasOwnApiKey ?? (!editing.sharedFromStayy && editing.hasApiKey)));
    const editingPureShared = Boolean(editing && editing.sharedFromStayy && !editingHasOwnKey);
    const effortHtml = EFFORT_OPTIONS.map(
      (e) =>
        `<option value="${e.id}"${e.id === (editing?.thinkingEffort || 'auto') ? ' selected' : ''}>${escapeHtml(e.label)}</option>`
    ).join('');

    dBody.innerHTML = `
      <div class="st-form-row2">
        <div class="st-form-field">
          <label for="stAgentFormName">成员显示名称</label>
          <input id="stAgentFormName" class="token-input" type="text" maxlength="60" value="${escapeHtml(editing?.name || '')}" placeholder="例如：DeepSeek Reasoner" />
        </div>
        <div class="st-form-field">
          <label for="stAgentFormAdapter">接入协议${editing ? '（不可更改）' : ''}</label>
          ${
            editing
              ? `<input id="stAgentFormAdapter" class="token-input" type="text" value="${escapeHtml(effAdapter)}" disabled />`
              : `<select id="stAgentFormAdapter" class="token-input"><option value="openai_api" selected>OpenAI 兼容 API (openai_api)</option><option value="gemini_api">Google Gemini API (gemini_api)</option></select>`
          }
        </div>
      </div>
      <div class="st-form-field">
        <label for="stAgentFormRole">职责定位</label>
        <input id="stAgentFormRole" class="token-input" type="text" maxlength="80" value="${escapeHtml(editing?.role || '')}" placeholder="例如：独立架构红队与代码审查" />
      </div>
      <div class="st-form-row2">
        <div class="st-form-field">
          <label for="stAgentFormModel">模型名称</label>
          <input id="stAgentFormModel" class="token-input" type="text" maxlength="120" value="${escapeHtml(editing?.model || '')}" placeholder="如 deepseek-reasoner / gpt-5.2" />
        </div>
        <div class="st-form-field">
          <label for="stAgentFormEffort">默认推理深度</label>
          <select id="stAgentFormEffort" class="token-input">${effortHtml}</select>
        </div>
      </div>
      ${
        isApi
          ? `
        <div class="st-form-field">
          <label for="stAgentFormBaseUrl">API Base URL（仅 HTTPS 或本机受信大模型端口）</label>
          <input id="stAgentFormBaseUrl" class="token-input" type="url" maxlength="400" value="${escapeHtml(editing?.baseUrl || '')}" placeholder="https://api.openai.com/v1" />
        </div>
        <div class="st-form-field">
          <label for="stAgentFormApiKey">API Key（只写经 Win32 DPAPI+AES256-GCM 加密保存，绝不回显）</label>
          <input id="stAgentFormApiKey" class="token-input" type="password" autocomplete="new-password" maxlength="512" placeholder="${editingHasOwnKey ? '已安全托管独立密钥；留空保持不变，输入则覆盖' : editingPureShared ? '当前共享宿主密钥；留空继续共享，输入则覆盖为独立密文' : 'sk-...'}" />
        </div>
        ${
          editingHasOwnKey
            ? `<label class="st-check-chip"><input id="stAgentFormClearKey" type="checkbox" /><span>清除当前已托管的 API Key</span></label>`
            : ''
        }
      `
          : `<div class="ws-banner">本成员为本地受信引擎（${escapeHtml(effAdapter)}），可执行路径由桌面安全策略托管，远程仅开放名称/模型/系统提示词调整。</div>`
      }
      <div class="st-form-field">
        <label for="stAgentFormPrompt">系统人设 / 提示词 (System Prompt)</label>
        <textarea id="stAgentFormPrompt" class="token-input" rows="4" maxlength="4000">${escapeHtml(editing?.systemPrompt || '')}</textarea>
      </div>
      <div class="eco-act-row">
        <button id="stSaveAgentBtn" type="button" class="pill-btn is-primary">保存成员配置</button>
      </div>
    `;

    (dBody.querySelector('#stSaveAgentBtn') as HTMLButtonElement | null)?.addEventListener('click', () => {
      const name = ((dBody.querySelector('#stAgentFormName') as HTMLInputElement | null)?.value || '').trim();
      const model = ((dBody.querySelector('#stAgentFormModel') as HTMLInputElement | null)?.value || '').trim();
      if (!name) {
        showToast('请输入成员名称');
        return;
      }
      if (model && model.startsWith('-')) {
        showToast('模型名称格式非法：禁止以连字符开头');
        return;
      }
      const agentPayload: Record<string, unknown> = {
        name,
        role: ((dBody.querySelector('#stAgentFormRole') as HTMLInputElement | null)?.value || '').trim(),
        model,
        thinkingEffort: (dBody.querySelector('#stAgentFormEffort') as HTMLSelectElement | null)?.value || 'auto',
        systemPrompt: (dBody.querySelector('#stAgentFormPrompt') as HTMLTextAreaElement | null)?.value || '',
      };
      if (editing) {
        agentPayload.id = editing.id;
      } else {
        agentPayload.adapter = (dBody.querySelector('#stAgentFormAdapter') as HTMLSelectElement | null)?.value || 'openai_api';
      }
      if (isApi) {
        const baseUrlEl = dBody.querySelector('#stAgentFormBaseUrl') as HTMLInputElement | null;
        const apiKeyEl = dBody.querySelector('#stAgentFormApiKey') as HTMLInputElement | null;
        const clearKeyEl = dBody.querySelector('#stAgentFormClearKey') as HTMLInputElement | null;
        if (baseUrlEl) agentPayload.baseUrl = baseUrlEl.value.trim();
        if (clearKeyEl?.checked) agentPayload.clearApiKey = true;
        else if (apiKeyEl && apiKeyEl.value.trim()) agentPayload.apiKey = apiKeyEl.value.trim();
      }
      sendTeamsOrToast({ type: 'st_agent_upsert', agent: agentPayload });
    });
  } else if (mode === 'snapshot_diff') {
    if (state.superTeamsSnapshotLoading) {
      dBody.innerHTML = '<div class="eco-empty">正在读取本轮改动快照与 Diff...</div>';
    } else if (!state.superTeamsSnapshotDiff) {
      dBody.innerHTML = '<div class="eco-empty">未能加载快照内容，请重试。</div>';
    } else {
      const diff = state.superTeamsSnapshotDiff;
      const sumBanner = document.createElement('div');
      sumBanner.className = 'ws-banner';
      const statusText = diff.reverted ? '已全部回滚' : diff.partiallyReverted ? '部分已回滚' : '可安全审阅';
      sumBanner.innerHTML = `<span class="eco-inline-meta">${svgIcon('code', 13)}<span>共 ${(diff.files || []).length} 个文件 (+${Number(diff.totalAdded || 0)} / -${Number(diff.totalRemoved || 0)})</span></span><span>${escapeHtml(statusText)}</span>`;
      dBody.appendChild(sumBanner);

      if (snapshotRevertFeedback) {
        const fb = document.createElement('div');
        fb.className = 'ws-banner' + (snapshotRevertFeedback.includes('冲突') || snapshotRevertFeedback.includes('失败') ? ' error' : '');
        fb.textContent = snapshotRevertFeedback;
        dBody.appendChild(fb);
      }

      (diff.files || []).forEach((f) => {
        const card = document.createElement('div');
        card.className = 'st-diff-file';
        const tagTxt = f.itemReverted ? '已回滚' : !f.reversible ? `不可回滚(${f.irreversibleReason || '受限'})` : f.status;
        card.innerHTML = `
          <div class="st-diff-file-hdr">
            <span>${escapeHtml(f.relPath)}</span>
            <span class="eco-status-pill">${escapeHtml(tagTxt)} (+${Number(f.added || 0)}/-${Number(f.removed || 0)})</span>
          </div>
          <pre class="st-diff-pre">${formatSnapshotDiffHtml(f.diffText || '(无文本差异展示)')}</pre>
        `;
        dBody.appendChild(card);
      });

      const writeEnabled = Boolean(stState.stayy_write_allowed);
      const foot = document.createElement('div');
      foot.className = 'eco-act-row';
      if (diff.reverted) {
        foot.innerHTML = `<span class="eco-status-pill eco-inline-meta">${svgIcon('check', 12)}<span>该轮次快照已完成回滚</span></span>`;
      } else if (!writeEnabled) {
        foot.innerHTML = `<span class="eco-status-pill eco-inline-meta">${svgIcon('lock', 12)}<span>宿主当前禁止远程写操作（STAYY_ALLOW_AGENT_WRITE=false），仅支持只读审阅</span></span>`;
      } else if (state.superTeamsRevertConfirming) {
        const cBtn = document.createElement('button');
        cBtn.type = 'button';
        cBtn.id = 'stConfirmRevertBtn';
        cBtn.className = 'pill-btn danger';
        cBtn.disabled = state.superTeamsSnapshotReverting;
        cBtn.textContent = state.superTeamsSnapshotReverting ? '正在校验并回滚...' : '确认回滚该轮次改动 · 覆盖工作区文件';
        cBtn.onclick = () => {
          state.superTeamsSnapshotReverting = true;
          if (!safeWsSend({ type: 'st_snapshot_revert', chat_id: diff.chatId || activeChat?.id || '', snapshot_id: diff.id })) {
            state.superTeamsSnapshotReverting = false;
            showToast('尚未连接电脑端网关');
            return;
          }
          renderSuperTeamsModal();
        };
        const backBtn = document.createElement('button');
        backBtn.type = 'button';
        backBtn.className = 'pill-btn';
        backBtn.textContent = '取消';
        backBtn.onclick = () => {
          state.superTeamsRevertConfirming = false;
          renderSuperTeamsModal();
        };
        foot.appendChild(cBtn);
        foot.appendChild(backBtn);
      } else {
        const revBtn = document.createElement('button');
        revBtn.type = 'button';
        revBtn.id = 'stStartRevertBtn';
        revBtn.className = 'pill-btn danger';
        revBtn.textContent = '回滚本轮改动';
        revBtn.onclick = () => {
          state.superTeamsRevertConfirming = true;
          renderSuperTeamsModal();
        };
        foot.appendChild(revBtn);
      }
      dBody.appendChild(foot);
    }
  }

  overlay.appendChild(dBody);
  return overlay;
}

function renderMembersTab(bodyEl: HTMLElement, stState: SuperTeamsStatePayload): void {
  const agents = Array.isArray(stState.agents) ? stState.agents : [];
  const online = Boolean(stState.online);
  const mBox = document.createElement('div');
  mBox.className = 'st-subpanel';

  const topRow = document.createElement('div');
  topRow.className = 'eco-act-row';
  const addApiBtn = document.createElement('button');
  addApiBtn.type = 'button';
  addApiBtn.id = 'stAddAgentBtn';
  addApiBtn.className = 'pill-btn is-primary';
  addApiBtn.disabled = !online;
  addApiBtn.textContent = '+ 添加 API 智能体';
  addApiBtn.onclick = () => {
    state.superTeamsEditingAgentId = '';
    state.superTeamsActiveSubModal = 'agent_form';
    renderSuperTeamsModal();
  };
  topRow.appendChild(addApiBtn);
  const tip = document.createElement('span');
  tip.style.cssText = 'font-size:11.5px;color:var(--text-muted);align-self:center';
  tip.textContent = `共 ${agents.length} 名成员（API 密钥均经 Win32 DPAPI+AES256 密文托管，修改端点请先保存再测试）`;
  topRow.appendChild(tip);
  mBox.appendChild(topRow);

  agents.forEach((ag: SuperTeamsAgent) => {
    const card = document.createElement('div');
    card.className = 'st-member-card';

    const top = document.createElement('div');
    top.className = 'st-member-top';
    top.innerHTML = `
      <div class="st-member-id">
        <span class="st-avatar" style="background:${safeHexColor(ag.avatarBg)}">${escapeHtml((ag.avatarText || ag.name || 'AI').slice(0, 2))}</span>
        <div style="min-width:0;flex:1">
          <div style="font-size:13px;font-weight:700;color:var(--text-pri)">${escapeHtml(ag.name)}</div>
          <div style="font-size:11px;color:var(--text-muted)">${escapeHtml(ag.role || ag.adapter)}</div>
        </div>
      </div>
      <span class="eco-status-pill ${ag.enabled ? (ag.ready ? 'online' : '') : 'offline'}">${ag.enabled ? (ag.ready ? '● 已就绪' : '○ 待配置') : '已停用'}</span>
    `;
    card.appendChild(top);

    const badges = document.createElement('div');
    badges.className = 'st-member-badges';
    const hasOwnKey = Boolean(ag.hasOwnApiKey ?? (!ag.sharedFromStayy && ag.hasApiKey));
    const keyBadgeHtml = ag.isApiAdapter
      ? hasOwnKey
        ? `<span class="st-msg-tag eco-inline-meta">${svgIcon('key', 11)}<span>Key 已托管</span></span>`
        : ag.sharedFromStayy && ag.hasApiKey
          ? `<span class="st-msg-tag st-shared-badge eco-inline-meta">${svgIcon('key', 11)}<span>共享主机密钥</span></span>`
          : ag.ready
            ? '<span class="st-msg-tag">免密就绪</span>'
            : '<span class="st-msg-tag">未设 Key</span>'
      : '';
    badges.innerHTML = `
      <span class="st-msg-tag">${ag.isBuiltin ? '内置' : '自定义'} · ${escapeHtml(ag.adapter)}</span>
      ${ag.sharedFromStayy ? `<span class="st-msg-tag st-shared-badge">共享配置</span>` : ''}
      ${ag.model ? `<span class="st-msg-tag">${escapeHtml(ag.model)}</span>` : ''}
      ${keyBadgeHtml}
      ${ag.baseUrl ? `<span class="st-msg-tag">${escapeHtml(ag.baseUrl)}</span>` : ''}
    `;
    card.appendChild(badges);

    const acts = document.createElement('div');
    acts.className = 'st-member-actions';

    const toggleBtn = document.createElement('button');
    toggleBtn.type = 'button';
    toggleBtn.className = 'git-act-btn';
    toggleBtn.disabled = !online;
    toggleBtn.textContent = ag.enabled ? '停用' : '启用';
    toggleBtn.onclick = () => {
      sendTeamsOrToast({ type: 'st_agent_upsert', agent: { id: ag.id, enabled: !ag.enabled } });
    };
    acts.appendChild(toggleBtn);

    const editBtn = document.createElement('button');
    editBtn.type = 'button';
    editBtn.className = 'git-act-btn';
    editBtn.disabled = !online;
    editBtn.textContent = '编辑';
    editBtn.onclick = () => {
      state.superTeamsEditingAgentId = ag.id;
      state.superTeamsActiveSubModal = 'agent_form';
      renderSuperTeamsModal();
    };
    acts.appendChild(editBtn);

    if (ag.adapter !== 'custom_cli') {
      const testBtn = document.createElement('button');
      testBtn.type = 'button';
      testBtn.className = 'git-act-btn';
      testBtn.disabled = !online || state.superTeamsTestingAgentId === ag.id;
      testBtn.textContent = state.superTeamsTestingAgentId === ag.id ? '测试中...' : '测试连通';
      testBtn.onclick = () => {
        state.superTeamsTestingAgentId = ag.id;
        state.superTeamsAgentTestResult = null;
        if (!sendTeamsOrToast({ type: 'st_agent_test', agent_id: ag.id })) {
          state.superTeamsTestingAgentId = '';
          return;
        }
        clearAgentTestTimer();
        stAgentTestTimer = setTimeout(() => {
          stAgentTestTimer = null;
          if (state.superTeamsTestingAgentId === ag.id) {
            state.superTeamsTestingAgentId = '';
            showToast('成员连通测试超时（25s），请稍后重试', 3200);
            if ($('superTeamsModal')?.classList.contains('show')) renderSuperTeamsModal();
          }
        }, 25000);
        renderSuperTeamsModal();
      };
      acts.appendChild(testBtn);
    }

    if (!ag.isBuiltin && ag.isApiAdapter) {
      const delKey = `del_agent:${ag.id}`;
      if (state.superTeamsPendingConfirmAction === delKey) {
        const cDel = document.createElement('button');
        cDel.type = 'button';
        cDel.className = 'git-act-btn';
        cDel.style.color = 'var(--danger-text)';
        cDel.textContent = '确认删除';
        cDel.onclick = () => {
          state.superTeamsPendingConfirmAction = '';
          sendTeamsOrToast({ type: 'st_agent_delete', agent_id: ag.id });
        };
        const cancelDel = document.createElement('button');
        cancelDel.type = 'button';
        cancelDel.className = 'git-act-btn';
        cancelDel.textContent = '取消';
        cancelDel.onclick = () => {
          state.superTeamsPendingConfirmAction = '';
          renderSuperTeamsModal();
        };
        acts.appendChild(cDel);
        acts.appendChild(cancelDel);
      } else {
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'git-act-btn';
        delBtn.disabled = !online;
        delBtn.textContent = '删除';
        delBtn.onclick = () => {
          state.superTeamsPendingConfirmAction = delKey;
          renderSuperTeamsModal();
        };
        acts.appendChild(delBtn);
      }
    }
    card.appendChild(acts);

    if (state.superTeamsAgentTestResult && state.superTeamsAgentTestResult.agentId === ag.id) {
      const tr = state.superTeamsAgentTestResult;
      const resBanner = document.createElement('div');
      resBanner.className = 'ws-banner' + (tr.ok ? '' : ' error');
      resBanner.textContent = tr.ok
        ? `✓ 连通测试通过 (${tr.latencyMs || 0}ms)：${tr.sample || 'OK'}`
        : `✕ 测试失败：${tr.message || '未知错误'}`;
      card.appendChild(resBanner);
    }

    mBox.appendChild(card);
  });

  bodyEl.appendChild(mBox);
}

export function renderSuperTeamsModal(): void {
  const body = $('superTeamsBody');
  const statusPill = $('stConnBadge');
  if (!body) return;

  if (!isSuperTeamsSupportedByGateway()) {
    updateSuperTeamsConnBadge(null);
    body.innerHTML =
      '<div class="ws-banner error">当前连接的电脑端网关版本不支持团队群聊协议。请升级 Stayy 电脑端后重试。</div>';
    return;
  }

  const stState = state.superTeamsState;
  if (!stState) {
    updateSuperTeamsConnBadge(null);
    if (state.superTeamsLoadTimedOut) {
      body.innerHTML = '';
      const box = document.createElement('div');
      box.className = 'ws-banner error';
      box.textContent = '读取内置团队群聊状态超时，请确认网关连接正常后点击重试。';
      const retry = document.createElement('button');
      retry.type = 'button';
      retry.className = 'pill-btn is-primary';
      retry.style.marginTop = '10px';
      retry.textContent = '重试连接';
      retry.onclick = () => openSuperTeamsModal();
      box.appendChild(retry);
      body.appendChild(box);
      return;
    }
    body.innerHTML = '<div class="eco-empty">正在加载 Stayy 内置团队群聊工作台...</div>';
    return;
  }

  updateSuperTeamsConnBadge(stState);

  if (!stState.ok) {
    body.innerHTML = '';
    const errBox = document.createElement('div');
    errBox.className = 'ws-banner error';
    errBox.textContent = stState.message || '团队群聊引擎暂不可用';
    if ((stState.native || stState.embedded) && !stState.online) {
      const bootBtn = document.createElement('button');
      bootBtn.type = 'button';
      bootBtn.id = 'stStartEmbeddedBtn';
      bootBtn.className = 'pill-btn is-primary';
      bootBtn.style.marginTop = '10px';
      bootBtn.textContent = '重新就绪引擎';
      bootBtn.onclick = () => {
        if (sendTeamsOrToast({ type: 'st_wake', background: true })) {
          showToast('正在初始化 Stayy 内置团队群聊引擎...');
        }
      };
      errBox.appendChild(bootBtn);
    }
    body.appendChild(errBox);
    return;
  }

  // Preserve active input drafts per chat id, scroll position & focus when re-rendering shell
  persistActiveTeamDraftFromDom();
  const activeChatIdForDraft = state.superTeamsActiveChat?.id || state.superTeamsActiveChatId || '';
  const prevInputVal =
    stPendingPrefillDraft ||
    (activeChatIdForDraft ? state.superTeamsDrafts[activeChatIdForDraft] || '' : '') ||
    '';
  const prevWasFocused = document.activeElement?.id === 'stMsgInput';
  const prevTaskInputVal = (($('stNewTaskInput') as HTMLInputElement | null)?.value) || '';
  const prevTaskFocused = document.activeElement?.id === 'stNewTaskInput';
  const prevPbEl = $('stPinboardEditor') as HTMLTextAreaElement | null;
  const prevPbFocused = document.activeElement?.id === 'stPinboardEditor';
  const prevPbSelStart = prevPbFocused && prevPbEl ? prevPbEl.selectionStart : null;
  const prevPbSelEnd = prevPbFocused && prevPbEl ? prevPbEl.selectionEnd : null;
  const prevMsgListEl = $('stMsgList');
  const prevMsgListChatId = prevMsgListEl?.dataset.stChatId || '';
  const prevMsgListTop = prevMsgListEl ? prevMsgListEl.scrollTop : 0;
  const prevMsgListNearBottom = prevMsgListEl
    ? prevMsgListEl.scrollHeight - prevMsgListEl.scrollTop - prevMsgListEl.clientHeight < 64
    : true;

  body.innerHTML = '';
  if (stState.embedded && !stState.online) {
    const offBar = document.createElement('div');
    offBar.className = 'ws-banner';
    offBar.style.marginBottom = '10px';
    offBar.innerHTML = '<span>内置本地引擎当前离线（历史记录可只读浏览）</span>';
    const bootBtn = document.createElement('button');
    bootBtn.type = 'button';
    bootBtn.id = 'stStartEmbeddedBtn';
    bootBtn.className = 'git-act-btn';
    bootBtn.textContent = '↻ 启动内置引擎';
    bootBtn.onclick = () => {
      if (sendTeamsOrToast({ type: 'st_wake', background: true })) {
        showToast('正在启动内置团队群聊引擎...');
      }
    };
    offBar.appendChild(bootBtn);
    body.appendChild(offBar);
  }

  const workbench = document.createElement('div');
  workbench.className = 'st-workbench';

  // 1. Sidebar (Desktop left column / Mobile horizontal switcher strip)
  const sidebar = document.createElement('div');
  sidebar.className = 'st-sidebar';
  const chats = Array.isArray(stState.chats) ? stState.chats : [];

  const sbHdr = document.createElement('div');
  sbHdr.className = 'st-sidebar-hdr';
  sbHdr.innerHTML = `<span class="st-sidebar-title">全部会话 (${chats.length})</span>`;
  const newGrpBtn = document.createElement('button');
  newGrpBtn.type = 'button';
  newGrpBtn.id = 'stNewGroupBtn';
  newGrpBtn.className = 'git-act-btn';
  newGrpBtn.disabled = !stState.online;
  newGrpBtn.textContent = '+ 新建群聊';
  newGrpBtn.onclick = () => {
    if (!state.superTeamsWorkspaces.length) requestSuperTeamsWorkspaces();
    state.superTeamsActiveSubModal = 'create_chat';
    renderSuperTeamsModal();
  };
  sbHdr.appendChild(newGrpBtn);
  sidebar.appendChild(sbHdr);

  const chatStrip = document.createElement('div');
  chatStrip.className = 'st-chat-strip';
  chats.forEach((c: SuperTeamsChatSummary) => {
    const pill = document.createElement('button');
    pill.type = 'button';
    pill.className = 'st-chat-pill' + (c.id === state.superTeamsActiveChatId ? ' active' : '');
    pill.dataset.stChatId = c.id;
    const modeTag = c.type === 'group' ? GROUP_MODE_LABELS[c.groupMode] || '群聊' : '私聊';
    const busyDot = c.busy ? '<span class="st-busy-dot"></span>' : '';
    const pinPrefix = c.pinned ? `<span class="st-pill-ico" aria-hidden="true">${svgIcon('pin', 11)}</span>` : '';
    const roLock = c.readOnly ? `<span class="st-pill-ico" aria-hidden="true">${svgIcon('lock', 11)}</span>` : '';
    const wsBadge = c.workspaceLabel ? ` · ${escapeHtml(c.workspaceLabel)}` : '';
    pill.innerHTML = `
      <span class="st-chat-pill-top">${busyDot}${roLock}${pinPrefix}<span>${escapeHtml(c.name)}</span></span>
      <span class="st-chat-pill-sub">${escapeHtml(modeTag)}${wsBadge}</span>
    `;
    pill.onclick = () => selectSuperTeamsChat(c.id);
    chatStrip.appendChild(pill);
  });
  sidebar.appendChild(chatStrip);
  workbench.appendChild(sidebar);

  // 2. Main Pane (attach workbench -> mainPane to DOM immediately so helper lookups find live elements)
  const mainPane = document.createElement('div');
  mainPane.className = 'st-main-pane';
  workbench.appendChild(mainPane);
  body.appendChild(workbench);

  const activeChat = state.superTeamsActiveChat;
  if (activeChat) {
    const hdrBar = document.createElement('div');
    hdrBar.className = 'st-chat-hdr-bar';
    const hdrMeta = document.createElement('div');
    hdrMeta.className = 'st-chat-hdr-meta';
    const modeTxt = activeChat.type === 'group' ? GROUP_MODE_LABELS[activeChat.groupMode] || '群聊' : '成员私聊';
    hdrMeta.innerHTML = `
      <span class="st-chat-hdr-name">${escapeHtml(activeChat.name)}</span>
      <span class="st-msg-tag">${escapeHtml(modeTxt)}</span>
      ${activeChat.workspaceLabel ? `<span class="st-msg-tag">${escapeHtml(activeChat.workspaceLabel)}</span>` : ''}
      ${activeChat.readOnly ? '<span class="st-msg-tag">只读</span>' : ''}
    `;
    const hdrRight = document.createElement('div');
    hdrRight.className = 'st-chat-hdr-actions';
    if (activeChat.workspaceLabel) {
      const openWsBtn = document.createElement('button');
      openWsBtn.type = 'button';
      openWsBtn.id = 'stOpenStayyWsBtn';
      openWsBtn.className = 'git-act-btn eco-icon-btn';
      openWsBtn.innerHTML = `${svgIcon('git-branch', 12)}<span>工作区</span>`;
      openWsBtn.title = '切换到 Stayy 原生工作区查看 Git 变更与代码文件';
      openWsBtn.onclick = () => {
        closeSuperTeamsModal();
        actions.openWsModal('git');
      };
      hdrRight.appendChild(openWsBtn);
    }
    const gearBtn = document.createElement('button');
    gearBtn.type = 'button';
    gearBtn.id = 'stEditChatBtn';
    gearBtn.className = 'git-act-btn';
    gearBtn.disabled = !stState.online;
    gearBtn.textContent = '设置';
    gearBtn.onclick = () => {
      if (!state.superTeamsWorkspaces.length) requestSuperTeamsWorkspaces();
      state.superTeamsPendingConfirmAction = '';
      state.superTeamsActiveSubModal = 'edit_chat';
      renderSuperTeamsModal();
    };
    hdrRight.appendChild(gearBtn);
    hdrBar.appendChild(hdrMeta);
    hdrBar.appendChild(hdrRight);
    mainPane.appendChild(hdrBar);
  }

  const openTasks = (activeChat?.tasks || []).filter((t) => t.status !== 'done').length;

  // Sub-tabs (讨论流 / 黑板 / 待办 / 成员)
  const tabRow = document.createElement('div');
  tabRow.className = 'st-subtabs';
  const tabs: Array<{ id: 'chat' | 'pinboard' | 'tasks' | 'members'; label: string }> = [
    { id: 'chat', label: '对话' },
    { id: 'pinboard', label: activeChat?.pinboard ? `黑板 v${activeChat.pinboard.version}` : '黑板' },
    { id: 'tasks', label: `任务${openTasks > 0 ? ` (${openTasks})` : ''}` },
    { id: 'members', label: `成员 (${(stState.agents || []).length})` },
  ];
  tabs.forEach((tb) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.id = `stTab_${tb.id}`;
    b.className = 'pill-btn' + (state.superTeamsActiveTab === tb.id ? ' is-active' : '');
    b.textContent = tb.label;
    b.onclick = () => {
      persistActiveTeamDraftFromDom();
      state.superTeamsActiveTab = tb.id;
      renderSuperTeamsModal();
    };
    tabRow.appendChild(b);
  });
  mainPane.appendChild(tabRow);

  if (state.superTeamsActiveTab === 'members') {
    renderMembersTab(mainPane, stState);
  } else if (!activeChat) {
    const wait = document.createElement('div');
    wait.className = 'eco-empty';
    wait.textContent = '正在加载会话内容...';
    mainPane.appendChild(wait);
  } else if (state.superTeamsActiveTab === 'chat') {
    const plBar = document.createElement('div');
    plBar.id = 'stPipelineBar';
    plBar.className = 'st-pipeline-bar';
    plBar.style.display = 'none';
    mainPane.appendChild(plBar);
    renderPipelineBarOnly();

    const msgList = document.createElement('div');
    msgList.id = 'stMsgList';
    msgList.className = 'st-msg-list';
    msgList.dataset.stChatId = activeChat.id;
    mainPane.appendChild(msgList);
    if (prevMsgListEl && prevMsgListChatId === activeChat.id && !prevMsgListNearBottom) {
      renderMessagesListOnly(false);
      msgList.scrollTop = prevMsgListTop;
    } else {
      renderMessagesListOnly(true);
    }

    // Composer Box
    const dock = document.createElement('div');
    dock.className = 'st-composer-dock';

    const controlRow = document.createElement('div');
    controlRow.className = 'st-ctrl-row';

    if (activeChat.type === 'group' && Array.isArray(activeChat.memberIds)) {
      const agents = stState.agents || [];
      activeChat.memberIds.forEach((aid) => {
        const ag = agents.find((a: SuperTeamsAgent) => a.id === aid);
        if (!ag || !ag.enabled) return;
        const selected = state.superTeamsSelectedAgents.includes(aid);
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'st-mention-chip' + (selected ? ' active' : '');
        chip.textContent = `@${ag.name}`;
        chip.onclick = () => {
          if (selected) {
            state.superTeamsSelectedAgents = state.superTeamsSelectedAgents.filter((x) => x !== aid);
          } else {
            state.superTeamsSelectedAgents.push(aid);
          }
          renderSuperTeamsModal();
        };
        controlRow.appendChild(chip);
      });
    }

    const stayyAllowsWrite = Boolean(stState.stayy_write_allowed);
    const roBtn = document.createElement('button');
    roBtn.type = 'button';
    roBtn.id = 'stReadOnlyToggleBtn';
    if (!stayyAllowsWrite) {
      roBtn.className = 'st-ro-pill locked eco-icon-btn';
      roBtn.disabled = true;
      roBtn.innerHTML = `${svgIcon('lock', 11)}<span>宿主禁写：强制只读讨论</span>`;
      roBtn.title = 'Stayy 当前 STAYY_ALLOW_AGENT_WRITE=false，服务端强制全员只读';
    } else if (activeChat.readOnly) {
      roBtn.className = 'st-ro-pill locked eco-icon-btn';
      roBtn.disabled = true;
      roBtn.innerHTML = `${svgIcon('lock', 11)}<span>会话已锁只读</span>`;
    } else {
      const isRo = Boolean(state.superTeamsForceReadOnly);
      roBtn.className = 'st-ro-pill eco-icon-btn' + (isRo ? ' locked' : ' writable');
      roBtn.innerHTML = isRo ? `${svgIcon('lock', 11)}<span>本次强制只读</span>` : `${svgIcon('unlock', 11)}<span>允许协作改码</span>`;
      roBtn.onclick = () => {
        state.superTeamsForceReadOnly = !state.superTeamsForceReadOnly;
        renderSuperTeamsModal();
      };
    }
    controlRow.appendChild(roBtn);
    dock.appendChild(controlRow);

    const inputRow = document.createElement('div');
    inputRow.className = 'st-input-row';
    const ta = document.createElement('textarea');
    ta.id = 'stMsgInput';
    ta.className = 'token-input st-msg-input';
    ta.rows = 2;
    ta.value = prevInputVal;
    if (stPendingPrefillDraft) {
      state.superTeamsDrafts[activeChat.id] = prevInputVal;
      stPendingPrefillDraft = '';
    }
    ta.addEventListener('input', () => {
      state.superTeamsDrafts[activeChat.id] = ta.value;
    });
    ta.addEventListener('keydown', (ev) => {
      if (ev.isComposing || ev.keyCode === 229) return;
      const isDesktopWide = typeof window !== 'undefined' && window.innerWidth > 700;
      if (ev.key === 'Enter' && (ev.ctrlKey || ev.metaKey || (isDesktopWide && !ev.shiftKey))) {
        ev.preventDefault();
        sendSuperTeamsMessage();
      }
    });

    const btnCol = document.createElement('div');
    btnCol.className = 'st-btn-col';
    const sendBtn = document.createElement('button');
    sendBtn.type = 'button';
    sendBtn.id = 'stSendBtn';
    sendBtn.className = 'pill-btn is-primary';
    sendBtn.onclick = () => sendSuperTeamsMessage();

    const stopBtn = document.createElement('button');
    stopBtn.type = 'button';
    stopBtn.id = 'stStopBtn';
    stopBtn.className = 'pill-btn danger eco-icon-btn';
    stopBtn.innerHTML = `${svgIcon('stop', 12)}<span>停止</span>`;
    stopBtn.onclick = () => {
      sendTeamsOrToast({
        type: 'st_stop',
        chat_id: activeChat.id,
        run_token: activeChat.activeRunToken || '',
      });
    };
    btnCol.appendChild(sendBtn);
    btnCol.appendChild(stopBtn);
    inputRow.appendChild(ta);
    inputRow.appendChild(btnCol);
    dock.appendChild(inputRow);

    if (activeChat.type === 'group') {
      const quickRow = document.createElement('div');
      quickRow.id = 'stQuickRow';
      quickRow.className = 'st-quick-row';
      quickRow.style.display = stState.online && !activeChat.busy ? 'flex' : 'none';
      const exBtn = document.createElement('button');
      exBtn.type = 'button';
      exBtn.className = 'git-act-btn';
      exBtn.textContent = '追问互评一轮';
      exBtn.onclick = () => sendSuperTeamsMessage({ extraRoundOnly: true });
      const sumBtn = document.createElement('button');
      sumBtn.type = 'button';
      sumBtn.className = 'git-act-btn';
      sumBtn.textContent = '主持人收敛总结';
      sumBtn.onclick = () => sendSuperTeamsMessage({ summarizeOnly: true });
      quickRow.appendChild(exBtn);
      quickRow.appendChild(sumBtn);
      dock.appendChild(quickRow);
    }

    mainPane.appendChild(dock);
    updateSuperTeamsDynamicControls();
    if (prevWasFocused && !state.superTeamsActiveSubModal) ta.focus();
  } else if (state.superTeamsActiveTab === 'pinboard') {
    const pb = activeChat.pinboard;
    const online = Boolean(stState.online);
    const box = document.createElement('div');
    box.className = 'st-subpanel';

    const meta = document.createElement('div');
    meta.className = 'ws-banner';
    meta.innerHTML = pb
      ? `<span class="eco-inline-meta">${svgIcon('pin', 12)}<span>当前版本 <b>v${pb.version}</b> · 由 ${escapeHtml(pb.updatedBy || '系统')} 更新</span></span><span>${escapeHtml(formatClock(pb.updatedAt))}</span>`
      : `<span class="eco-inline-meta">${svgIcon('pin', 12)}<span>暂无共享黑板契约，可直接撰写或点击 AI 提炼</span></span><span></span>`;
    box.appendChild(meta);

    if (state.superTeamsPinboardConflict) {
      const conf = document.createElement('div');
      conf.className = 'ws-banner error';
      conf.innerHTML = `<span>检测到黑板已被更新至 v${state.superTeamsPinboardConflict.version}，请决定如何合并：</span>`;
      const adoptBtn = document.createElement('button');
      adoptBtn.type = 'button';
      adoptBtn.className = 'git-act-btn';
      adoptBtn.textContent = '采用新版';
      adoptBtn.onclick = () => {
        state.superTeamsPinboardDraft = state.superTeamsPinboardConflict?.content || '';
        state.superTeamsPinboardConflict = null;
        renderSuperTeamsModal();
      };
      conf.appendChild(adoptBtn);
      box.appendChild(conf);
    }

    const ta = document.createElement('textarea');
    ta.id = 'stPinboardEditor';
    ta.className = 'token-input st-pb-textarea';
    ta.rows = 10;
    ta.disabled = !online;
    ta.value = state.superTeamsPinboardDraft !== null ? state.superTeamsPinboardDraft : pb?.content || '';
    ta.placeholder = online ? '输入团队共享契约、架构裁决或约束红线（<= 8000 字）...' : '离线只读状态不可编辑黑板';
    ta.addEventListener('input', () => {
      state.superTeamsPinboardDraft = ta.value;
    });
    ta.addEventListener('keydown', (ev) => {
      if (ev.isComposing || ev.keyCode === 229) return;
      if ((ev.ctrlKey || ev.metaKey) && (ev.key === 's' || ev.key === 'S' || ev.key === 'Enter')) {
        ev.preventDefault();
        if (online) {
          safeWsSend({
            type: 'st_pinboard_save',
            chat_id: activeChat.id,
            content: ta.value,
            expected_version: pb ? pb.version : 0,
          });
        }
      }
    });
    box.appendChild(ta);
    if (prevPbFocused && !state.superTeamsActiveSubModal && !ta.disabled) {
      queueMicrotask(() => {
        ta.focus();
        if (prevPbSelStart !== null && prevPbSelEnd !== null) {
          try {
            ta.setSelectionRange(prevPbSelStart, prevPbSelEnd);
          } catch {
            // Ignore selection restore error
          }
        }
      });
    }

    const acts = document.createElement('div');
    acts.className = 'eco-act-row';
    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'pill-btn is-primary';
    saveBtn.disabled = !online;
    saveBtn.textContent = '保存黑板';
    saveBtn.onclick = () => {
      sendTeamsOrToast({
        type: 'st_pinboard_save',
        chat_id: activeChat.id,
        content: ta.value,
        expected_version: pb ? pb.version : 0,
      });
    };
    const refBtn = document.createElement('button');
    refBtn.type = 'button';
    refBtn.className = 'pill-btn';
    refBtn.disabled = !online || Boolean(activeChat.busy);
    refBtn.textContent = 'AI 提炼最新黑板';
    refBtn.onclick = () => {
      if (sendTeamsOrToast({ type: 'st_pinboard_refresh', chat_id: activeChat.id })) {
        showToast('已请主持人 AI 只读提炼共享黑板...');
      }
    };
    acts.appendChild(saveBtn);
    acts.appendChild(refBtn);
    if (pb?.content || state.superTeamsPinboardDraft) {
      const bringPbBtn = document.createElement('button');
      bringPbBtn.type = 'button';
      bringPbBtn.className = 'pill-btn';
      bringPbBtn.textContent = '带回主会话';
      bringPbBtn.onclick = () => sendSummaryToMainChat(`${activeChat.name} · 共享黑板`, ta.value);
      acts.appendChild(bringPbBtn);
    }
    box.appendChild(acts);
    mainPane.appendChild(box);
  } else {
    const online = Boolean(stState.online);
    const tBox = document.createElement('div');
    tBox.className = 'st-subpanel';

    if (online) {
      const addRow = document.createElement('div');
      addRow.className = 'st-task-add-row';
      const tInp = document.createElement('input');
      tInp.type = 'text';
      tInp.id = 'stNewTaskInput';
      tInp.className = 'token-input';
      tInp.placeholder = '输入新待办事项...';
      tInp.value = prevTaskInputVal;
      const submitNewTask = () => {
        const val = tInp.value.trim();
        if (!val) return;
        if (!safeWsSend({ type: 'st_task_upsert', chat_id: activeChat.id, task: { title: val, status: 'todo' } })) {
          showToast('尚未连接电脑端网关');
          return;
        }
        tInp.value = '';
      };
      tInp.addEventListener('keydown', (ev) => {
        if (ev.isComposing || ev.keyCode === 229) return;
        if (ev.key === 'Enter') {
          ev.preventDefault();
          submitNewTask();
        }
      });
      const addBtn = document.createElement('button');
      addBtn.type = 'button';
      addBtn.className = 'pill-btn is-primary';
      addBtn.textContent = '+ 添加';
      addBtn.onclick = submitNewTask;
      addRow.appendChild(tInp);
      addRow.appendChild(addBtn);
      tBox.appendChild(addRow);
      if (prevTaskFocused && !state.superTeamsActiveSubModal) {
        queueMicrotask(() => tInp.focus());
      }

      const toolBar = document.createElement('div');
      toolBar.className = 'eco-act-row';
      const extBtn = document.createElement('button');
      extBtn.type = 'button';
      extBtn.className = 'pill-btn';
      extBtn.disabled = Boolean(activeChat.busy);
      extBtn.textContent = 'AI 提炼待办';
      extBtn.onclick = () => {
        if (sendTeamsOrToast({ type: 'st_task_extract', chat_id: activeChat.id })) {
          showToast('正在从讨论流只读提炼协同待办...');
        }
      };
      const clrBtn = document.createElement('button');
      clrBtn.type = 'button';
      clrBtn.className = 'pill-btn';
      clrBtn.textContent = '清理已完成';
      clrBtn.onclick = () => sendTeamsOrToast({ type: 'st_task_clear_done', chat_id: activeChat.id });
      toolBar.appendChild(extBtn);
      toolBar.appendChild(clrBtn);
      tBox.appendChild(toolBar);
    }

    const tasks = Array.isArray(activeChat.tasks) ? activeChat.tasks : [];
    if (!tasks.length) {
      const em = document.createElement('div');
      em.className = 'eco-empty';
      em.textContent = '当前会话暂无协同待办事项。';
      tBox.appendChild(em);
    } else {
      tasks.forEach((tk) => {
        const card = document.createElement('div');
        card.className = 'task-card';
        const nextStatus = tk.status === 'todo' ? 'doing' : tk.status === 'doing' ? 'done' : 'todo';
        const badgeTxt = tk.status === 'done' ? '✓ 已完成' : tk.status === 'doing' ? '▶ 进行中' : '○ 待办';
        const left = document.createElement('div');
        left.className = 'task-card-meta';
        left.innerHTML = `<div class="task-card-title" style="${tk.status === 'done' ? 'text-decoration:line-through;opacity:0.6' : ''}">${escapeHtml(tk.title)}</div>`;

        const right = document.createElement('div');
        right.style.cssText = 'display:flex;gap:6px;align-items:center;flex-shrink:0';
        const stBtn = document.createElement('button');
        stBtn.type = 'button';
        stBtn.className = 'git-act-btn';
        stBtn.disabled = !online;
        stBtn.textContent = badgeTxt;
        stBtn.onclick = () =>
          sendTeamsOrToast({
            type: 'st_task_upsert',
            chat_id: activeChat.id,
            task: { id: tk.id, status: nextStatus },
          });
        right.appendChild(stBtn);
        if (online) {
          const delBtn = document.createElement('button');
          delBtn.type = 'button';
          delBtn.className = 'git-act-btn';
          delBtn.textContent = '×';
          delBtn.onclick = () => sendTeamsOrToast({ type: 'st_task_delete', chat_id: activeChat.id, task_id: tk.id });
          right.appendChild(delBtn);
        }
        card.appendChild(left);
        card.appendChild(right);
        tBox.appendChild(card);
      });
    }
    mainPane.appendChild(tBox);
  }

  const subDrawer = renderSubModalDrawer(stState, activeChat);
  if (subDrawer) {
    body.appendChild(subDrawer);
  }
}

export function initEcosystemBindings(): void {
  $('closeAiCleanerBtn')?.addEventListener('click', closeAiCleanerModal);
  $('refreshAiCleanerBtn')?.addEventListener('click', () => requestAiCleanerOverview(true));

  $('closeSuperTeamsBtn')?.addEventListener('click', closeSuperTeamsModal);
  $('refreshSuperTeamsBtn')?.addEventListener('click', () => {
    requestSuperTeamsState();
    requestSuperTeamsWorkspaces();
    if (state.superTeamsActiveChatId) requestSuperTeamsChatDetail(state.superTeamsActiveChatId);
  });
  $('superTeamsBody')?.addEventListener('click', (e) => {
    const tgt = e.target as HTMLElement | null;
    const imgEl = tgt?.closest('img.chat-img') as HTMLImageElement | null;
    if (imgEl && imgEl.src) {
      openLightbox(imgEl.src, imgEl.dataset.mediaId || '');
      return;
    }
    handleCodeCardClick(tgt);
  });
}

// Re-export helpers for direct unit/e2e coverage
export { closeAiCleanerModal, requestAiCleanerOverview };
