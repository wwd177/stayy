"""Multi-agent group-chat orchestrator for native Stayy Teams.

Supports DM and all 6 group orchestration modes:
- `dual_core`: Lead build/propose -> Snapshot/Git diff injection -> Red-team strict VERDICT -> fix/re-review loop.
- `blind_debate`: Parallel blind answers (isolated from peers) -> cross-examination -> lead synthesis.
- `parallel`: Concurrent race with `concurrent_shared_ws=True` file-change attribution.
- `moderator`: Lead breakdown -> specialist turns -> lead synthesis.
- `roundtable`: Sequential turns with `@teammate` relay up to `maxRounds`.
- `mention_only`: Only explicitly targeted / `@mentioned` agents respond.

Also provides runtime interjection, read-only latch enforcement, pipeline progress events,
lead-driven pinboard refresh, and lead-driven task extraction.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..agents.base import CREATE_NO_WINDOW
from .teams_adapters import (
    invoke_agent_adapter,
    is_likely_configured,
    supports_enforced_read_only,
)
from .teams_snapshot import (
    WorkspaceScanState,
    finalize_turn_snapshot,
    format_snapshot_diff_for_prompt,
    scan_workspace_state,
)
from .teams_store import NativeTeamsStore
from .teams_workspace import is_blocked_sensitive_rel_path, resolve_safe_workspace_path

BINARY_EXT_RE = re.compile(
    r"\.(png|jpe?g|gif|webp|ico|bmp|pdf|zip|7z|rar|tar|gz|exe|dll|node|wasm|mp3|mp4|wav|woff2?|ttf|otf|sqlite|db|bin)$",
    re.IGNORECASE,
)
IGNORED_UNTRACKED_RE = re.compile(
    r"(^|[\\/])(node_modules|\.venv|\.git|dist|build|__pycache__)([\\/]|$)",
    re.IGNORECASE,
)
VERDICT_LINE_RE = re.compile(
    r"^(?:VERDICT|裁决结论)\s*[:：]\s*(LGTM|NEEDS_FIX|DEADLOCK)(?:\s*[（(][^）)\r\n]*[）)])?\s*[。.!]?$",
    re.IGNORECASE,
)

MODE_LABELS: dict[str, str] = {
    "dual_core": "双核审校",
    "blind_debate": "盲评辩论",
    "moderator": "群主统筹",
    "roundtable": "圆桌接力",
    "parallel": "并发竞速",
    "mention_only": "按需点名",
    "dm": "单聊对话",
}


def make_id(prefix: str = "msg") -> str:
    return f"{prefix}-{int(time.time() * 1000)}-{secrets.token_hex(3)}"


def parse_redteam_verdict(review_text: str) -> dict[str, str]:
    """Strictly parse the sole formal verdict on the first non-empty raw line (anti-bypass)."""
    txt = str(review_text or "").strip()
    if not txt:
        return {"verdict": "INVALID", "reason": "审查回复为空，无法确认裁决"}

    non_empty = [ln.strip() for ln in re.split(r"\r?\n", txt) if ln.strip()]
    if not non_empty:
        return {"verdict": "INVALID", "reason": "审查回复为空，无法确认裁决"}

    first_raw = non_empty[0]
    if re.match(r"^[>\-+#]", first_raw) or re.match(r"^\*\s+", first_raw):
        return {
            "verdict": "INVALID",
            "reason": "首行包含引用、列表或标题前缀，不符合正式裁决归属规范",
        }
    first_norm = first_raw.replace("**", "").replace("`", "").strip()
    m = VERDICT_LINE_RE.match(first_norm)
    if not m:
        return {
            "verdict": "INVALID",
            "reason": "首个非空行不是合法的唯一裁决行（需为 VERDICT: LGTM / NEEDS_FIX / DEADLOCK）",
        }
    primary = m.group(1).upper()

    for idx, line in enumerate(non_empty[1:], start=2):
        stripped = line.replace("**", "").replace("`", "").strip()
        if VERDICT_LINE_RE.match(stripped):
            return {
                "verdict": "INVALID",
                "reason": f"检测到重复裁决声明（第 {idx} 行重复出现裁决字段）",
            }
    return {"verdict": primary, "reason": ""}


def parse_mentions(
    text: str,
    group_agents: Sequence[dict[str, Any]],
    *,
    exclude_agent_id: str | None = None,
) -> dict[str, Any]:
    """Extract `@mentions` with strict email/decorator boundary checks, longest-name-first."""
    if not text:
        return {"all": False, "mentionedAgents": []}

    is_all = bool(
        re.search(
            r"(?:^|[^A-Za-z0-9._%+-])[@＠](?:所有人(?![\u4e00-\u9fa5])|全体成员(?![\u4e00-\u9fa5])|(?:all|everyone)(?![A-Za-z0-9_-]))",
            text,
            re.IGNORECASE,
        )
    )

    sorted_agents = sorted(group_agents, key=lambda a: len(str(a.get("name") or "")), reverse=True)
    found: list[dict[str, Any]] = []
    found_ids: set[str] = set()

    for idx, ch in enumerate(text):
        if ch not in {"@", "＠"}:
            continue
        if idx > 0 and re.match(r"[A-Za-z0-9._%+-]", text[idx - 1]):
            continue
        tail = text[idx + 1 :]
        tail_low = tail.lower()

        matched: dict[str, Any] | None = None
        for ag in sorted_agents:
            name = str(ag.get("name") or "")
            if not name:
                continue
            if tail_low.startswith(name.lower()):
                next_ch = tail[len(name) : len(name) + 1]
                if not next_ch or re.match(r"[\s,，.。!！?？:：;；)\]\n\r\u4e00-\u9fa5]", next_ch):
                    matched = ag
                    break

        if matched is None:
            tm = re.match(r"^([A-Za-z0-9_-]{2,})", tail)
            if tm:
                tok = tm.group(1).lower()
                hits = [
                    a
                    for a in sorted_agents
                    if str(a.get("name") or "").lower().startswith(tok)
                    or str(a.get("id") or "").lower() == tok
                ]
                if len(hits) == 1:
                    matched = hits[0]

        if matched is not None:
            mid = str(matched.get("id") or "")
            if mid and mid != exclude_agent_id and mid not in found_ids:
                found_ids.add(mid)
                found.append(matched)

    return {"all": is_all, "mentionedAgents": found}


def _unquote_git_path(raw: str) -> str:
    s = str(raw or "").strip()
    if s.startswith('"') and s.endswith('"'):
        s = s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return s.replace("\\", "/")


def collect_workspace_git_context(
    workspace_dir: str,
    *,
    max_diff_chars: int = 12000,
    max_untracked_total_chars: int = 6000,
) -> dict[str, Any]:
    """Read-only collection of workspace git status/diff/untracked summaries with sensitive-path filtering."""
    if not workspace_dir or not os.path.isdir(workspace_dir):
        return {"isGit": False, "hasChanges": False, "summary": "", "coverageNote": ""}

    def _run_git(args: list[str]) -> str:
        cp = subprocess.run(
            ["git", *args],
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )
        if cp.returncode != 0:
            raise RuntimeError(cp.stderr or f"git exited {cp.returncode}")
        return cp.stdout

    try:
        if _run_git(["rev-parse", "--is-inside-work-tree"]).strip().lower() != "true":
            return {"isGit": False, "hasChanges": False, "summary": "", "coverageNote": ""}
        raw_status = _run_git(["status", "--short"])
        safe_status: list[str] = []
        untracked: list[str] = []
        skipped_sensitive: set[str] = set()

        for line in raw_status.splitlines():
            clean = line.rstrip()
            if not clean:
                continue
            code = clean[:2]
            rest = clean[3:].strip()
            if " -> " in rest:
                p1, p2 = rest.split(" -> ", 1)
                cands = [_unquote_git_path(p1), _unquote_git_path(p2)]
            else:
                cands = [_unquote_git_path(rest)]
            if any(is_blocked_sensitive_rel_path(p) for p in cands):
                skipped_sensitive.add(cands[-1])
                continue
            safe_status.append(clean)
            if code == "??" and cands[0]:
                untracked.append(cands[0])

        use_head = True
        try:
            tracked_raw = _run_git(["diff", "--name-only", "HEAD"]).strip()
        except Exception:
            use_head = False
            parts_t = []
            for sub in (["diff", "--name-only"], ["diff", "--cached", "--name-only"]):
                try:
                    out_t = _run_git(sub).strip()
                    if out_t:
                        parts_t.append(out_t)
                except Exception:
                    pass
            tracked_raw = "\n".join(parts_t)

        safe_tracked: list[str] = []
        for rel in dict.fromkeys(_unquote_git_path(x) for x in tracked_raw.splitlines() if x.strip()):
            if is_blocked_sensitive_rel_path(rel):
                skipped_sensitive.add(rel)
            elif not BINARY_EXT_RE.search(rel):
                safe_tracked.append(rel)

        diff_txt = ""
        if safe_tracked:
            batch = safe_tracked[:120]
            try:
                if use_head:
                    diff_txt = _run_git(["diff", "HEAD", "--", *batch]).strip()
                else:
                    d1 = _run_git(["diff", "--", *batch]).strip()
                    d2 = _run_git(["diff", "--cached", "--", *batch]).strip()
                    diff_txt = "\n".join(x for x in (d1, d2) if x)
            except Exception:
                diff_txt = ""

        status_str = "\n".join(safe_status).strip()
        has_changes = bool(status_str or diff_txt or skipped_sensitive)
        if not has_changes:
            return {"isGit": True, "hasChanges": False, "summary": "", "coverageNote": "工作区无未提交变更。"}

        cov: list[str] = []
        parts: list[str] = []
        if skipped_sensitive:
            cov.append(f"安全沙箱已过滤 {len(skipped_sensitive)} 个受保护敏感配置文件的变更内容")
        if status_str:
            parts.append(f"### 工作区 Git 变更文件\n```\n{status_str}\n```")
        if diff_txt:
            if len(diff_txt) > max_diff_chars:
                cov.append(f"git diff 共 {len(diff_txt)} 字符，已截断至前 {max_diff_chars} 字符")
                parts.append(f"### 工作区 Git Diff\n```diff\n{diff_txt[:max_diff_chars]}\n... [已截断]\n```")
            else:
                cov.append(f"git diff 已完整附带（{len(diff_txt)} 字符）")
                parts.append(f"### 工作区 Git Diff\n```diff\n{diff_txt}\n```")

        if untracked:
            used_u = 0
            for rel in untracked:
                if IGNORED_UNTRACKED_RE.search(rel) or BINARY_EXT_RE.search(rel) or is_blocked_sensitive_rel_path(rel):
                    continue
                try:
                    fp = resolve_safe_workspace_path(workspace_dir, rel, allow_root=False)["fullPath"]
                    if not os.path.isfile(fp) or os.path.getsize(fp) > 4096:
                        continue
                    raw = Path(fp).read_text(encoding="utf-8", errors="replace")
                    if "\x00" in raw or used_u + len(raw) > max_untracked_total_chars:
                        continue
                    used_u += len(raw)
                    parts.append(f"### 新建未跟踪文件：{rel}\n```\n{raw}\n```")
                except Exception:
                    continue

        cov_note = "；".join(cov)
        if cov_note:
            parts.append(f"### 本次变更摘要覆盖范围\n{cov_note}")
        return {"isGit": True, "hasChanges": True, "summary": "\n\n".join(parts), "coverageNote": cov_note}
    except Exception:
        return {"isGit": False, "hasChanges": False, "summary": "", "coverageNote": ""}


@dataclass
class _ActiveChatRun:
    chat_id: str
    run_token: str
    read_only_latch: bool
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task[Any] | None = None
    active_agent_id: str = ""
    active_agent_name: str = ""
    pending_interjections: list[str] = field(default_factory=list)
    started_at: float = field(default_factory=time.monotonic)


class NativeTeamsOrchestrator:
    """In-process pure-Python multi-agent group chat orchestrator."""

    def __init__(
        self,
        store: NativeTeamsStore,
        *,
        emit_event: Callable[[str, dict[str, Any]], None] | None = None,
        allowed_local_ports: Sequence[int] = (11434, 1234),
        config: Any | None = None,
        agent_registry: Any | None = None,
        adapter_invoker: Callable[..., Any] | None = None,
        allow_agent_write_fn: Callable[[], bool] | None = None,
    ) -> None:
        self.store = store
        self._emit = emit_event or (lambda _ch, _pl: None)
        self.allowed_local_ports = tuple(int(p) for p in allowed_local_ports)
        self.config = config
        self.agent_registry = agent_registry
        self._invoke_adapter = adapter_invoker or invoke_agent_adapter
        self._allow_agent_write_fn = allow_agent_write_fn
        self._active_runs: dict[str, _ActiveChatRun] = {}
        self._aux_locks: dict[str, asyncio.Lock] = {}

    def is_busy(self, chat_id: str) -> bool:
        run = self._active_runs.get(chat_id)
        return bool(run is not None and (run.task is None or not run.task.done()))

    def get_busy_chat_ids(self) -> list[str]:
        return [cid for cid in list(self._active_runs.keys()) if self.is_busy(cid)]

    def get_active_run_info(self, chat_id: str) -> dict[str, Any]:
        run = self._active_runs.get(chat_id)
        if run is None or (run.task is not None and run.task.done()):
            return {"busy": False, "runToken": "", "activeAgentName": None, "activeAgentId": ""}
        return {
            "busy": True,
            "runToken": run.run_token,
            "activeAgentName": run.active_agent_name or None,
            "activeAgentId": run.active_agent_id,
        }

    def stop_chat_checked(self, chat_id: str, expected_run_token: str = "") -> dict[str, Any]:
        run = self._active_runs.get(chat_id)
        if run is None or (run.task is not None and run.task.done()):
            return {"ok": True, "stopped": False}
        exp = str(expected_run_token or "").strip()
        if exp and exp != run.run_token:
            return {
                "ok": False,
                "stopped": False,
                "reason": "run_changed",
                "currentRunToken": run.run_token,
            }
        run.cancel_event.set()
        return {"ok": True, "stopped": True}

    async def stop_all(self) -> None:
        tasks = []
        for run in list(self._active_runs.values()):
            run.cancel_event.set()
            if run.task is not None and not run.task.done():
                tasks.append(run.task)
        if tasks:
            try:
                await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=1.5)
            except Exception:
                for t in tasks:
                    if not t.done():
                        t.cancel()
                try:
                    await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=0.6)
                except Exception:
                    pass
        self._active_runs.clear()

    def _get_group_agents(self, chat: dict[str, Any]) -> list[dict[str, Any]]:
        all_agents = self.store.get_state().get("agents", [])
        by_id = {str(a.get("id") or ""): a for a in all_agents if isinstance(a, dict)}
        if chat.get("type") == "dm":
            ag = by_id.get(str(chat.get("agentId") or ""))
            return [ag] if (ag is not None and ag.get("enabled")) else []
        out: list[dict[str, Any]] = []
        for mid in chat.get("memberIds") or []:
            ag = by_id.get(str(mid))
            if ag is not None and ag.get("enabled"):
                out.append(ag)
        return out

    def _pick_lead_and_reviewer(
        self, chat: dict[str, Any], members: list[dict[str, Any]]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        if not members:
            return None, None
        by_id = {str(a.get("id") or ""): a for a in members}
        lead = by_id.get(str(chat.get("leadAgentId") or "")) or members[0]
        rev = by_id.get(str(chat.get("reviewerAgentId") or ""))
        if rev is None or rev.get("id") == lead.get("id"):
            rev = next((a for a in members if a.get("id") != lead.get("id")), None)
        return lead, rev

    def _build_conversation_context(
        self,
        chat: dict[str, Any],
        *,
        current_agent: dict[str, Any] | None = None,
        exclude_msg_ids: set[str] | None = None,
        extra_instruction: str = "",
        max_history: int = 24,
    ) -> list[dict[str, str]]:
        excl = exclude_msg_ids or set()
        msgs = [
            m
            for m in (chat.get("messages") or [])
            if isinstance(m, dict)
            and m.get("id") not in excl
            and not m.get("isError")
            and m.get("role") in {"user", "assistant"}
            and str(m.get("content") or "").strip()
        ]
        recent = msgs[-max_history:]
        history_lines: list[str] = []
        pb = chat.get("pinboard")
        if isinstance(pb, dict) and str(pb.get("content") or "").strip():
            history_lines.append(f"【共享黑板 v{int(pb.get('version') or 1)}】\n{pb['content']}")
        ann = str(chat.get("announcement") or "").strip()
        if ann:
            history_lines.append(f"【群公告】{ann}")

        cur_aid = str(current_agent.get("id") or "") if isinstance(current_agent, dict) else ""
        cur_name = str(current_agent.get("name") or "") if isinstance(current_agent, dict) else ""

        result: list[dict[str, str]] = []
        if history_lines:
            result.append({"role": "user", "content": "\n\n".join(history_lines)})
        for m in recent:
            sender = str(m.get("senderName") or ("用户" if m.get("role") == "user" else "助手"))
            body = str(m.get("content") or "").strip()
            if m.get("interrupted"):
                body = "[上次回复中途中断，以下为残稿]\n" + body
            if m.get("role") == "user":
                result.append({"role": "user", "content": f"[{sender}]: {body}"})
            else:
                if cur_aid:
                    if str(m.get("agentId") or "") == cur_aid:
                        for prefix in (f"[{cur_name}]:", f"[{sender}]:", "[自己]:"):
                            if prefix and body.startswith(prefix):
                                body = body[len(prefix) :].lstrip()
                                break
                        result.append({"role": "assistant", "content": body})
                    else:
                        result.append({"role": "user", "content": f"[队友 {sender}]: {body}"})
                else:
                    result.append({"role": "assistant", "content": f"[{sender}]: {body}"})
        if extra_instruction:
            result.append({"role": "user", "content": extra_instruction})
        if not result or result[-1]["role"] == "assistant":
            result.append({"role": "user", "content": "请结合以上上下文直接给出你的回应。"})
        return result

    def _emit_pipeline(
        self,
        chat_id: str,
        *,
        active: bool,
        aborted: bool,
        mode_label: str,
        stages: list[dict[str, Any]],
        total_duration_ms: int | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "chatId": chat_id,
            "active": active,
            "aborted": aborted,
            "modeLabel": mode_label,
            "stages": [dict(s) for s in stages],
        }
        if total_duration_ms is not None:
            payload["totalDurationMs"] = total_duration_ms
        self._emit("chat:pipeline", payload)

    async def _run_single_agent_turn(
        self,
        *,
        chat: dict[str, Any],
        agent: dict[str, Any],
        run: _ActiveChatRun,
        messages: list[dict[str, str]],
        read_only: bool,
        thinking_effort: str,
        concurrent_shared_ws: bool = False,
        disable_tools: bool = False,
    ) -> dict[str, Any]:
        chat_id = str(chat["id"])
        ws_dir = str(chat.get("workspaceDir") or self.store.get_state().get("settings", {}).get("defaultWorkspace") or "")
        all_agents = self.store.get_state().get("agents", [])
        msg_id = make_id("msg")
        started_ms = int(time.time() * 1000)
        eff_used = str(thinking_effort or agent.get("thinkingEffort") or "auto")

        host_ro = (self._allow_agent_write_fn is not None) and (not bool(self._allow_agent_write_fn()))
        eff_ro = bool(read_only or run.read_only_latch or host_ro)
        if eff_ro:
            run.read_only_latch = True

        msg_obj: dict[str, Any] = {
            "id": msg_id,
            "role": "assistant",
            "senderName": str(agent.get("name") or agent.get("id")),
            "agentId": str(agent.get("id") or ""),
            "avatarText": str(agent.get("avatarText") or "AI"),
            "avatarBg": str(agent.get("avatarBg") or "#6366f1"),
            "adapter": str(agent.get("adapter") or ""),
            "content": "",
            "thought": "",
            "tools": [],
            "streaming": True,
            "isError": False,
            "interrupted": False,
            "effortUsed": eff_used,
            "readOnlyUsed": eff_ro,
            "durationMs": 0,
            "timestamp": started_ms,
        }
        self.store.add_message(chat_id, msg_obj)
        self._emit("chat:message-added", {"chatId": chat_id, "message": msg_obj})

        run.active_agent_id = str(agent.get("id") or "")
        run.active_agent_name = str(agent.get("name") or "")
        self._emit(
            "chat:status",
            {
                "chatId": chat_id,
                "busy": True,
                "activeAgentId": run.active_agent_id,
                "activeAgentName": run.active_agent_name,
            },
        )

        # Capture workspace baseline when writes are allowed
        baseline: WorkspaceScanState | None = None
        if (not eff_ro) and ws_dir and os.path.isdir(ws_dir):
            baseline = await asyncio.to_thread(scan_workspace_state, ws_dir)

        last_flush_ts = 0.0
        turn_finished = False
        content_buf: list[str] = []
        thought_buf: list[str] = []
        tools_buf: list[dict[str, Any]] = []

        def _flush_streaming(force: bool = False) -> None:
            nonlocal last_flush_ts
            if turn_finished:
                return
            now_m = time.monotonic()
            if (not force) and (now_m - last_flush_ts < 0.10):
                return
            last_flush_ts = now_m
            patch = {
                "content": "".join(content_buf),
                "thought": "".join(thought_buf),
                "tools": list(tools_buf[-40:]),
                "streaming": True,
            }
            self.store.update_message(chat_id, msg_id, patch, persist=False)
            self._emit("chat:message-updated", {"chatId": chat_id, "messageId": msg_id, "patch": patch})

        def _on_delta(chunk: str) -> None:
            if turn_finished:
                return
            if chunk:
                content_buf.append(str(chunk))
                _flush_streaming(False)

        def _on_thought(chunk: str) -> None:
            if turn_finished:
                return
            if chunk:
                thought_buf.append(str(chunk))
                _flush_streaming(False)

        def _on_tool(tool_item: dict[str, Any]) -> None:
            if turn_finished:
                return
            if isinstance(tool_item, dict):
                tools_buf.append(tool_item)
                _flush_streaming(True)

        aborted = False
        is_error = False
        touched_paths: set[str] = set()
        final_text = ""
        final_thought = ""
        try:
            if eff_ro and not supports_enforced_read_only(agent):
                raise PermissionError(
                    f"安全策略拦截：成员「{agent.get('name') or agent.get('id')}」不支持强制只读隔离"
                )
            res = await self._invoke_adapter(
                agent=agent,
                all_agents=all_agents,
                messages=messages,
                prompt=messages[-1]["content"] if messages else "",
                workspace_dir=ws_dir,
                thinking_effort=eff_used,
                read_only=eff_ro,
                disable_tools=disable_tools,
                allowed_local_ports=self.allowed_local_ports,
                config=self.config,
                agent_registry=self.agent_registry,
                cancel_event=run.cancel_event,
                callbacks={"on_delta": _on_delta, "on_thought": _on_thought, "on_tool": _on_tool},
            )
            aborted = bool(res.get("aborted") or run.cancel_event.is_set())
            final_text = str(res.get("text") or "").strip() or "".join(content_buf).strip()
            final_thought = str(res.get("thought") or "").strip() or "".join(thought_buf).strip()
            touched_paths = set(res.get("touchedRelPaths") or set())
            if not final_text and not aborted:
                final_text = "(已完成，无文本输出)"
        except asyncio.CancelledError:
            aborted = True
            final_text = "".join(content_buf).strip() or "(已中止)"
            final_thought = "".join(thought_buf).strip()
            raise
        except Exception as exc:
            is_error = True
            final_text = f"调用失败：{exc}"
            final_thought = "".join(thought_buf).strip()
        finally:
            turn_finished = True
            if aborted:
                dur_ms_c = max(0, int(time.time() * 1000) - started_ms)
                abort_patch: dict[str, Any] = {
                    "content": final_text or "".join(content_buf).strip(),
                    "thought": final_thought or "".join(thought_buf).strip(),
                    "tools": list(tools_buf[-40:]),
                    "streaming": False,
                    "isError": is_error,
                    "interrupted": True,
                    "durationMs": dur_ms_c,
                    "readOnlyUsed": eff_ro,
                }
                self.store.update_message(chat_id, msg_id, abort_patch, persist=True)
                self._emit("chat:message-updated", {"chatId": chat_id, "messageId": msg_id, "patch": abort_patch})

        dur_ms = max(0, int(time.time() * 1000) - started_ms)
        file_changes = None
        if baseline is not None and not eff_ro and ws_dir:
            try:
                file_changes = await asyncio.to_thread(
                    finalize_turn_snapshot,
                    workspace_dir=ws_dir,
                    data_dir=self.store.data_dir,
                    baseline=baseline,
                    chat_id=chat_id,
                    message_id=msg_id,
                    agent_name=str(agent.get("name") or agent.get("id")),
                    claimed_rel_paths=touched_paths or None,
                    concurrent_shared_ws=concurrent_shared_ws,
                )
            except Exception:
                file_changes = None

        final_patch: dict[str, Any] = {
            "content": final_text,
            "thought": final_thought,
            "tools": list(tools_buf[-40:]),
            "streaming": False,
            "isError": is_error,
            "interrupted": aborted,
            "durationMs": dur_ms,
            "readOnlyUsed": eff_ro,
            "fileChanges": file_changes,
        }
        updated_msg = self.store.update_message(chat_id, msg_id, final_patch, persist=True) or {**msg_obj, **final_patch}
        self._emit("chat:message-updated", {"chatId": chat_id, "messageId": msg_id, "patch": final_patch})
        self._emit("app:state-changed", {})
        return updated_msg

    def _drain_interjections_note(self, run: _ActiveChatRun) -> str:
        if not run.pending_interjections:
            return ""
        items = list(run.pending_interjections)
        run.pending_interjections.clear()
        joined = "\n".join(f"- {x}" for x in items)
        return f"\n\n【用户刚刚插入补充指示，请务必纳入本轮回应】\n{joined}"

    async def send_user_message(
        self,
        *,
        chat_id: str,
        content: str,
        target_agent_ids: list[str] | None = None,
        thinking_effort: str = "auto",
        force_read_only_once: bool = False,
        extra_round_only: bool = False,
        summarize_only: bool = False,
    ) -> dict[str, Any]:
        chat = self.store.get_chat(chat_id)
        if chat is None:
            raise ValueError("会话不存在")

        eff_ro = bool(chat.get("readOnly") or force_read_only_once)
        clean_content = str(content or "").strip()

        # Check active run -> handle interjection or reject write escalation
        existing_run = self._active_runs.get(chat_id)
        if existing_run is not None and (existing_run.task is None or not existing_run.task.done()):
            if existing_run.read_only_latch and not eff_ro:
                raise PermissionError("安全策略拦截：当前讨论正在只读模式下运行，禁止插话提升写权限")
            if not clean_content:
                raise ValueError("当前会话正在回复中，插话内容不能为空")
            user_msg = {
                "id": make_id("msg"),
                "role": "user",
                "senderName": str(self.store.get_state().get("userProfile", {}).get("name") or "我"),
                "content": clean_content,
                "timestamp": int(time.time() * 1000),
            }
            self.store.add_message(chat_id, user_msg)
            self._emit("chat:message-added", {"chatId": chat_id, "message": user_msg})
            existing_run.pending_interjections.append(clean_content)
            return {
                "interjected": True,
                "runToken": existing_run.run_token,
                "effectiveReadOnly": existing_run.read_only_latch,
            }

        members = self._get_group_agents(chat)
        if not members:
            raise ValueError("当前会话没有已启用的 Agent 成员，请先在成员设置中启用")

        # Validate read-only capability upfront
        if eff_ro:
            for ag in members:
                if target_agent_ids and ag.get("id") not in target_agent_ids:
                    continue
                if not supports_enforced_read_only(ag):
                    raise PermissionError(
                        f"安全策略拦截：成员「{ag.get('name') or ag.get('id')}」不支持强制只读隔离"
                    )

        # Record user message (unless summarize_only / extra_round_only with empty content)
        if clean_content:
            user_msg = {
                "id": make_id("msg"),
                "role": "user",
                "senderName": str(self.store.get_state().get("userProfile", {}).get("name") or "我"),
                "content": clean_content,
                "timestamp": int(time.time() * 1000),
            }
            self.store.add_message(chat_id, user_msg)
            self._emit("chat:message-added", {"chatId": chat_id, "message": user_msg})

        run_token = secrets.token_hex(12)
        run = _ActiveChatRun(chat_id=chat_id, run_token=run_token, read_only_latch=eff_ro)
        self._active_runs[chat_id] = run

        async def _execute_orchestration() -> None:
            t0 = time.monotonic()
            mode_label = MODE_LABELS.get(
                "dm" if str(chat.get("type") or "dm") == "dm" else str(chat.get("groupMode") or "roundtable"),
                str(chat.get("groupMode") or "roundtable"),
            )
            stages: list[dict[str, Any]] = []

            def _make_stage(key: str, ag: dict[str, Any], role_label: str) -> dict[str, Any]:
                st = {
                    "key": key,
                    "name": str(ag.get("name") or ag.get("id")),
                    "avatarText": str(ag.get("avatarText") or "AI"),
                    "avatarBg": str(ag.get("avatarBg") or "#6366f1"),
                    "roleLabel": role_label,
                    "status": "queued",
                    "durationMs": 0,
                }
                stages.append(st)
                return st

            try:
                await asyncio.sleep(0)
                chat_type = str(chat.get("type") or "dm")
                mode = "dm" if chat_type == "dm" else str(chat.get("groupMode") or "roundtable")
                mode_label = MODE_LABELS.get(mode, mode)
                max_rounds = max(1, min(4, int(chat.get("maxRounds") or 2)))
                self._emit("chat:status", {"chatId": chat_id, "busy": True, "activeAgentName": None})

                # Filter target agents if explicitly chosen
                explicit_targets: list[dict[str, Any]] = []
                if target_agent_ids:
                    tset = set(target_agent_ids)
                    explicit_targets = [a for a in members if a.get("id") in tset]
                mentions = parse_mentions(clean_content, members)
                mentioned_agents: list[dict[str, Any]] = list(mentions["mentionedAgents"])
                lead, reviewer = self._pick_lead_and_reviewer(chat, members)

                if summarize_only:
                    mode_label = "总结收敛"
                    if lead is not None:
                        st = _make_stage("summary", lead, "群主总结")
                        st["status"] = "active"
                        self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                        t_s = time.monotonic()
                        ctx = self._build_conversation_context(
                            chat,
                            current_agent=lead,
                            extra_instruction="请对以上团队讨论做一份结构化总结：包含最终共识、行动清单与尚未解决的风险点。",
                        )
                        res_m = await self._run_single_agent_turn(
                            chat=chat,
                            agent=lead,
                            run=run,
                            messages=ctx,
                            read_only=True,
                            thinking_effort=thinking_effort,
                            disable_tools=True,
                        )
                        st["durationMs"] = int((time.monotonic() - t_s) * 1000)
                        st["status"] = "aborted" if res_m.get("interrupted") else ("error" if res_m.get("isError") else "done")

                elif extra_round_only:
                    mode_label = "追加互评"
                    participants = explicit_targets or (mentioned_agents if mentioned_agents else members)
                    for idx_e, ag in enumerate(participants):
                        if run.cancel_event.is_set():
                            break
                        st = _make_stage(f"extra-{idx_e}-{ag['id']}", ag, "追加互评")
                        st["status"] = "active"
                        self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                        t_e = time.monotonic()
                        ctx = self._build_conversation_context(
                            chat,
                            current_agent=ag,
                            extra_instruction=(
                                "【追加交叉互评轮】请审视群内最新发言与潜在分歧，指出遗漏风险、补充关键证据或提出更优改进方案。"
                                + self._drain_interjections_note(run)
                            ),
                        )
                        res_e = await self._run_single_agent_turn(
                            chat=chat,
                            agent=ag,
                            run=run,
                            messages=ctx,
                            read_only=eff_ro,
                            thinking_effort=thinking_effort,
                        )
                        st["durationMs"] = int((time.monotonic() - t_e) * 1000)
                        st["status"] = "aborted" if res_e.get("interrupted") else ("error" if res_e.get("isError") else "done")

                elif mode == "dm":
                    ag = members[0]
                    st = _make_stage("dm-0", ag, "单聊")
                    st["status"] = "active"
                    self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                    t_s = time.monotonic()
                    ctx = self._build_conversation_context(chat, current_agent=ag)
                    res_m = await self._run_single_agent_turn(
                        chat=chat, agent=ag, run=run, messages=ctx, read_only=eff_ro, thinking_effort=thinking_effort
                    )
                    st["durationMs"] = int((time.monotonic() - t_s) * 1000)
                    st["status"] = "aborted" if res_m.get("interrupted") else ("error" if res_m.get("isError") else "done")

                elif mode == "dual_core":
                    chosen_dc = explicit_targets or (mentioned_agents if not mentions["all"] else [])
                    dc_lead = lead
                    dc_rev = reviewer
                    if chosen_dc:
                        dc_lead = chosen_dc[0]
                        if len(chosen_dc) >= 2:
                            dc_rev = chosen_dc[1]
                        elif dc_rev is None or dc_rev.get("id") == dc_lead.get("id"):
                            dc_rev = next((a for a in members if a.get("id") != dc_lead.get("id")), None)
                    if dc_lead is None:
                        return
                    last_verdict_error = ""
                    for rnd in range(1, max_rounds + 1):
                        if run.cancel_event.is_set():
                            break
                        st_lead = _make_stage(f"lead-r{rnd}", dc_lead, f"主控 R{rnd}")
                        st_rev = _make_stage(f"rev-r{rnd}", dc_rev, f"红队审校 R{rnd}") if dc_rev else None
                        st_lead["status"] = "active"
                        self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)

                        t_l = time.monotonic()
                        if rnd == 1:
                            extra_l = "你是双核主控，请直接完成任务或输出清晰方案。"
                        elif last_verdict_error:
                            extra_l = (
                                f"上一轮红队裁决格式不合规（{last_verdict_error}），"
                                "请结合其有效反馈进一步完善方案或直接澄清关键变更点，便于本轮红队给出正式裁决。"
                            )
                        else:
                            extra_l = "请严格针对红队审校提出的缺陷逐条整改并说明变更点。"
                        extra_l += self._drain_interjections_note(run)
                        lead_msg = await self._run_single_agent_turn(
                            chat=chat,
                            agent=dc_lead,
                            run=run,
                            messages=self._build_conversation_context(
                                chat, current_agent=dc_lead, extra_instruction=extra_l
                            ),
                            read_only=eff_ro,
                            thinking_effort=thinking_effort,
                        )
                        st_lead["durationMs"] = int((time.monotonic() - t_l) * 1000)
                        st_lead["status"] = "aborted" if lead_msg.get("interrupted") else ("error" if lead_msg.get("isError") else "done")
                        if run.cancel_event.is_set() or lead_msg.get("isError") or dc_rev is None or st_rev is None:
                            if st_rev is not None and st_rev.get("status") == "queued":
                                st_rev["status"] = "aborted"
                            break

                        # Inject Snapshot Diff or Git Diff for red-team audit
                        ws_dir = str(chat.get("workspaceDir") or "")
                        diff_block = ""
                        fc = lead_msg.get("fileChanges")
                        if isinstance(fc, dict) and fc.get("snapshotId"):
                            diff_block = await asyncio.to_thread(
                                format_snapshot_diff_for_prompt,
                                self.store.data_dir,
                                str(fc["snapshotId"]),
                                expected_chat_id=chat_id,
                                expected_workspace_dir=ws_dir,
                            )
                        if not diff_block and ws_dir:
                            git_ctx = await asyncio.to_thread(collect_workspace_git_context, ws_dir)
                            if git_ctx.get("hasChanges"):
                                diff_block = str(git_ctx.get("summary") or "")

                        st_rev["status"] = "active"
                        self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                        t_r = time.monotonic()
                        verdict_fix_hint = (
                            f"\n\n【重要格式纠偏】上一轮输出未通过裁决解析（原因：{last_verdict_error}），本轮首个非空行必须严格且唯一地输出 VERDICT: LGTM / NEEDS_FIX / DEADLOCK。"
                            if last_verdict_error
                            else ""
                        )
                        rev_instr = (
                            "你是严格只读的独立红队审查员。你的回复首个非空行必须严格且唯一地输出："
                            "`VERDICT: LGTM` 或 `VERDICT: NEEDS_FIX` 或 `VERDICT: DEADLOCK`，"
                            "不得添加引用符或列表前缀，不得在后文重复输出 VERDICT 行。随后按 P0/P1/P2 给出带证据链的审查意见。"
                            + verdict_fix_hint
                            + (f"\n\n{diff_block}" if diff_block else "")
                            + self._drain_interjections_note(run)
                        )
                        rev_msg = await self._run_single_agent_turn(
                            chat=chat,
                            agent=dc_rev,
                            run=run,
                            messages=self._build_conversation_context(
                                chat, current_agent=dc_rev, extra_instruction=rev_instr
                            ),
                            read_only=True,
                            thinking_effort=thinking_effort,
                        )
                        st_rev["durationMs"] = int((time.monotonic() - t_r) * 1000)
                        st_rev["status"] = "aborted" if rev_msg.get("interrupted") else ("error" if rev_msg.get("isError") else "done")
                        if run.cancel_event.is_set() or rev_msg.get("isError"):
                            break

                        verdict_info = parse_redteam_verdict(str(rev_msg.get("content") or ""))
                        if verdict_info["verdict"] in {"LGTM", "DEADLOCK"}:
                            break
                        last_verdict_error = (
                            str(verdict_info.get("reason") or "")
                            if verdict_info["verdict"] == "INVALID"
                            else ""
                        )

                elif mode == "blind_debate":
                    participants = explicit_targets or (mentioned_agents if mentioned_agents else members)
                    blind_stages = [_make_stage(f"blind-{a['id']}", a, "独立盲答") for a in participants]
                    for st in blind_stages:
                        st["status"] = "active"
                    self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)

                    # Snapshot per-agent history BEFORE any peer answers so peers are truly blind to each other
                    per_agent_blind_ctx: dict[str, list[dict[str, str]]] = {
                        str(ag.get("id") or ""): self._build_conversation_context(
                            chat,
                            current_agent=ag,
                            extra_instruction="【双盲独立作答阶段】请独立给出你的分析、方案与关键假设，不要迎合他人。",
                        )
                        for ag in participants
                    }

                    async def _blind_one(ag: dict[str, Any], st: dict[str, Any]) -> dict[str, Any]:
                        t_b = time.monotonic()
                        m = await self._run_single_agent_turn(
                            chat=chat,
                            agent=ag,
                            run=run,
                            messages=list(per_agent_blind_ctx.get(str(ag.get("id") or ""), [])),
                            read_only=True,
                            thinking_effort=thinking_effort,
                            concurrent_shared_ws=True,
                        )
                        st["durationMs"] = int((time.monotonic() - t_b) * 1000)
                        st["status"] = "aborted" if m.get("interrupted") else ("error" if m.get("isError") else "done")
                        self._emit_pipeline(chat_id, active=True, aborted=run.cancel_event.is_set(), mode_label=mode_label, stages=stages)
                        return m

                    blind_results = await asyncio.gather(
                        *(_blind_one(a, s) for a, s in zip(participants, blind_stages))
                    )
                    any_blind_ok = any(
                        (not m.get("isError")) and (not m.get("interrupted")) for m in blind_results
                    )

                    # Cross-examination round when maxRounds >= 2 and at least one blind answer succeeded
                    if any_blind_ok and not run.cancel_event.is_set() and max_rounds >= 2 and len(participants) > 1:
                        for ag in participants:
                            if run.cancel_event.is_set():
                                break
                            st_x = _make_stage(f"cross-{ag['id']}", ag, "交叉质证")
                            st_x["status"] = "active"
                            self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                            t_x = time.monotonic()
                            m_x = await self._run_single_agent_turn(
                                chat=chat,
                                agent=ag,
                                run=run,
                                messages=self._build_conversation_context(
                                    chat,
                                    current_agent=ag,
                                    extra_instruction="【交叉质证阶段】请对照刚才其他成员的独立答卷，指出最核心的分歧、盲区或值得吸纳的亮点。"
                                    + self._drain_interjections_note(run),
                                ),
                                read_only=True,
                                thinking_effort=thinking_effort,
                            )
                            st_x["durationMs"] = int((time.monotonic() - t_x) * 1000)
                            st_x["status"] = "aborted" if m_x.get("interrupted") else ("error" if m_x.get("isError") else "done")

                    if any_blind_ok and not run.cancel_event.is_set() and lead is not None:
                        st_s = _make_stage("synth", lead, "群主收敛")
                        st_s["status"] = "active"
                        self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                        t_s = time.monotonic()
                        m_s = await self._run_single_agent_turn(
                            chat=chat,
                            agent=lead,
                            run=run,
                            messages=self._build_conversation_context(
                                chat,
                                current_agent=lead,
                                extra_instruction="【最终收敛】请综合各位成员的独立观点与交叉质证，给出明确的最终结论与执行建议。"
                                + self._drain_interjections_note(run),
                            ),
                            read_only=eff_ro,
                            thinking_effort=thinking_effort,
                        )
                        st_s["durationMs"] = int((time.monotonic() - t_s) * 1000)
                        st_s["status"] = "aborted" if m_s.get("interrupted") else ("error" if m_s.get("isError") else "done")

                elif mode == "parallel":
                    participants = explicit_targets or (mentioned_agents if mentioned_agents and not mentions["all"] else members)
                    p_stages = [_make_stage(f"par-{a['id']}", a, "并发响应") for a in participants]
                    for st in p_stages:
                        st["status"] = "active"
                    self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                    per_agent_par_ctx: dict[str, list[dict[str, str]]] = {
                        str(ag.get("id") or ""): self._build_conversation_context(chat, current_agent=ag)
                        for ag in participants
                    }

                    async def _par_one(ag: dict[str, Any], st: dict[str, Any]) -> dict[str, Any]:
                        t_p = time.monotonic()
                        m = await self._run_single_agent_turn(
                            chat=chat,
                            agent=ag,
                            run=run,
                            messages=list(per_agent_par_ctx.get(str(ag.get("id") or ""), [])),
                            read_only=eff_ro,
                            thinking_effort=thinking_effort,
                            concurrent_shared_ws=len(participants) > 1,
                        )
                        st["durationMs"] = int((time.monotonic() - t_p) * 1000)
                        st["status"] = "aborted" if m.get("interrupted") else ("error" if m.get("isError") else "done")
                        self._emit_pipeline(chat_id, active=True, aborted=run.cancel_event.is_set(), mode_label=mode_label, stages=stages)
                        return m

                    await asyncio.gather(*(_par_one(a, s) for a, s in zip(participants, p_stages)))

                elif mode == "moderator":
                    if lead is None:
                        return
                    specialists = [a for a in (explicit_targets or members) if a.get("id") != lead.get("id")]
                    st_plan = _make_stage("mod-plan", lead, "群主拆解")
                    st_plan["status"] = "active"
                    self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                    t_p = time.monotonic()
                    m_plan = await self._run_single_agent_turn(
                        chat=chat,
                        agent=lead,
                        run=run,
                        messages=self._build_conversation_context(
                            chat,
                            current_agent=lead,
                            extra_instruction="你是群主统筹者，请先拆解核心问题并为队友明确分工重点。"
                            + self._drain_interjections_note(run),
                        ),
                        read_only=eff_ro,
                        thinking_effort=thinking_effort,
                    )
                    st_plan["durationMs"] = int((time.monotonic() - t_p) * 1000)
                    st_plan["status"] = "aborted" if m_plan.get("interrupted") else ("error" if m_plan.get("isError") else "done")

                    if not run.cancel_event.is_set() and not m_plan.get("isError") and not m_plan.get("interrupted"):
                        for sp in specialists:
                            if run.cancel_event.is_set():
                                break
                            st_sp = _make_stage(f"mod-{sp['id']}", sp, "专家接力")
                            st_sp["status"] = "active"
                            self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                            t_sp = time.monotonic()
                            m_sp = await self._run_single_agent_turn(
                                chat=chat,
                                agent=sp,
                                run=run,
                                messages=self._build_conversation_context(
                                    chat,
                                    current_agent=sp,
                                    extra_instruction="请围绕群主的拆解与你的专长给出深入补充。"
                                    + self._drain_interjections_note(run),
                                ),
                                read_only=eff_ro,
                                thinking_effort=thinking_effort,
                            )
                            st_sp["durationMs"] = int((time.monotonic() - t_sp) * 1000)
                            st_sp["status"] = "aborted" if m_sp.get("interrupted") else ("error" if m_sp.get("isError") else "done")

                        if not run.cancel_event.is_set() and specialists:
                            st_sum = _make_stage("mod-sum", lead, "群主终结")
                            st_sum["status"] = "active"
                            self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                            t_f = time.monotonic()
                            m_f = await self._run_single_agent_turn(
                                chat=chat,
                                agent=lead,
                                run=run,
                                messages=self._build_conversation_context(
                                    chat,
                                    current_agent=lead,
                                    extra_instruction="请综合各位专家意见做最终统筹结论与可执行方案。"
                                    + self._drain_interjections_note(run),
                                ),
                                read_only=eff_ro,
                                thinking_effort=thinking_effort,
                            )
                            st_sum["durationMs"] = int((time.monotonic() - t_f) * 1000)
                            st_sum["status"] = "aborted" if m_f.get("interrupted") else ("error" if m_f.get("isError") else "done")

                elif mode == "mention_only":
                    targets = (
                        explicit_targets
                        or (members if mentions["all"] else mentioned_agents)
                        or ([lead] if lead is not None else [])
                    )
                    for idx, ag in enumerate(targets):
                        if run.cancel_event.is_set():
                            break
                        st = _make_stage(f"men-{idx}-{ag['id']}", ag, "被点名")
                        st["status"] = "active"
                        self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                        t_m = time.monotonic()
                        m_out = await self._run_single_agent_turn(
                            chat=chat,
                            agent=ag,
                            run=run,
                            messages=self._build_conversation_context(
                                chat, current_agent=ag, extra_instruction=self._drain_interjections_note(run)
                            ),
                            read_only=eff_ro,
                            thinking_effort=thinking_effort,
                        )
                        st["durationMs"] = int((time.monotonic() - t_m) * 1000)
                        st["status"] = "aborted" if m_out.get("interrupted") else ("error" if m_out.get("isError") else "done")

                else:
                    # Default: `roundtable` (sequential + @teammate relay up to maxRounds)
                    queue: list[dict[str, Any]] = list(
                        explicit_targets
                        or (members if mentions["all"] else (mentioned_agents or members))
                    )
                    for rnd in range(1, max_rounds + 1):
                        if run.cancel_event.is_set() or not queue:
                            break
                        next_round_queue: list[dict[str, Any]] = []
                        seen_next: set[str] = set()
                        for ag in queue:
                            if run.cancel_event.is_set():
                                break
                            st = _make_stage(f"rt-r{rnd}-{ag['id']}", ag, f"圆桌 R{rnd}")
                            st["status"] = "active"
                            self._emit_pipeline(chat_id, active=True, aborted=False, mode_label=mode_label, stages=stages)
                            t_r = time.monotonic()
                            m_out = await self._run_single_agent_turn(
                                chat=chat,
                                agent=ag,
                                run=run,
                                messages=self._build_conversation_context(
                                    chat, current_agent=ag, extra_instruction=self._drain_interjections_note(run)
                                ),
                                read_only=eff_ro,
                                thinking_effort=thinking_effort,
                            )
                            st["durationMs"] = int((time.monotonic() - t_r) * 1000)
                            st["status"] = "aborted" if m_out.get("interrupted") else ("error" if m_out.get("isError") else "done")
                            if rnd < max_rounds and not m_out.get("isError") and not run.cancel_event.is_set():
                                relay = parse_mentions(
                                    str(m_out.get("content") or ""),
                                    members,
                                    exclude_agent_id=str(ag.get("id") or ""),
                                )
                                for peer in relay["mentionedAgents"]:
                                    pid = str(peer.get("id") or "")
                                    if pid and pid not in seen_next:
                                        seen_next.add(pid)
                                        next_round_queue.append(peer)
                        queue = next_round_queue

            finally:
                total_ms = int((time.monotonic() - t0) * 1000)
                if stages:
                    self._emit_pipeline(
                        chat_id,
                        active=False,
                        aborted=run.cancel_event.is_set(),
                        mode_label=mode_label,
                        stages=stages,
                        total_duration_ms=total_ms,
                    )
                if self._active_runs.get(chat_id) is run:
                    del self._active_runs[chat_id]
                self._emit("chat:status", {"chatId": chat_id, "busy": False, "activeAgentName": None})
                self._emit("app:state-changed", {})

        run.task = asyncio.create_task(_execute_orchestration())
        return {
            "interjected": False,
            "runToken": run_token,
            "effectiveReadOnly": eff_ro,
        }

    async def refresh_pinboard_by_lead(self, *, chat_id: str) -> dict[str, Any]:
        lock = self._aux_locks.setdefault(chat_id, asyncio.Lock())
        async with lock:
            chat = self.store.get_chat(chat_id)
            if chat is None:
                raise ValueError("会话不存在")
            if self.is_busy(chat_id):
                raise RuntimeError("当前会话正在运行中，请稍后再提炼共享黑板")
            members = self._get_group_agents(chat)
            lead, _ = self._pick_lead_and_reviewer(chat, members)
            if lead is None:
                raise ValueError("当前会话缺少可用主控成员")

            old_pb = chat.get("pinboard")
            base_ver = (
                max(1, int(old_pb.get("version") or 1))
                if isinstance(old_pb, dict) and old_pb.get("content")
                else 0
            )
            ctx = self._build_conversation_context(
                chat,
                current_agent=lead,
                extra_instruction=(
                    "请将本会话迄今为止的关键决策、技术约束、接口契约与未决事项提炼为一份简洁 Markdown 共享黑板（不超过 1500 字），直接输出正文，不要额外寒暄。"
                ),
                max_history=30,
            )
            try:
                res = await asyncio.wait_for(
                    self._invoke_adapter(
                        agent=lead,
                        all_agents=self.store.get_state().get("agents", []),
                        messages=ctx,
                        prompt=ctx[-1]["content"],
                        workspace_dir=str(chat.get("workspaceDir") or ""),
                        thinking_effort="low",
                        read_only=True,
                        disable_tools=True,
                        allowed_local_ports=self.allowed_local_ports,
                        config=self.config,
                        agent_registry=self.agent_registry,
                        cancel_event=None,
                        callbacks={},
                    ),
                    timeout=90.0,
                )
            except asyncio.TimeoutError as exc:
                raise RuntimeError("提炼共享黑板超时（>90s），请稍后重试") from exc
            text = str(res.get("text") or "").strip()[:8000]
            if not text:
                raise RuntimeError("主控模型返回空内容，无法更新共享黑板")

            latest_chat = self.store.get_chat(chat_id)
            if latest_chat is None:
                raise ValueError("会话已不存在")
            latest_pb = latest_chat.get("pinboard")
            latest_ver = (
                max(1, int(latest_pb.get("version") or 1))
                if isinstance(latest_pb, dict) and latest_pb.get("content")
                else 0
            )
            if latest_ver != base_ver:
                raise RuntimeError("共享黑板在提炼期间已被更新，请查看最新版本后再试")

            new_pb = {
                "version": latest_ver + 1,
                "content": text,
                "updatedAt": int(time.time() * 1000),
                "updatedBy": str(lead.get("name") or "主控 AI"),
            }
            self.store.update_chat(chat_id, {"pinboard": new_pb})
            self._emit("app:state-changed", {})
            return new_pb

    async def extract_tasks_by_lead(self, *, chat_id: str) -> dict[str, Any]:
        lock = self._aux_locks.setdefault(chat_id, asyncio.Lock())
        async with lock:
            chat = self.store.get_chat(chat_id)
            if chat is None:
                raise ValueError("会话不存在")
            if self.is_busy(chat_id):
                raise RuntimeError("当前会话正在运行中，请稍后再提取待办")
            members = self._get_group_agents(chat)
            lead, _ = self._pick_lead_and_reviewer(chat, members)
            if lead is None:
                raise ValueError("当前会话缺少可用主控成员")

            ctx = self._build_conversation_context(
                chat,
                current_agent=lead,
                extra_instruction=(
                    '请从近期讨论中提取明确的可执行待办任务，严格仅输出 JSON 数组，每项形如 {"title":"任务描述","assigneeId":""}，最多 8 条。'
                ),
                max_history=24,
            )
            try:
                res = await asyncio.wait_for(
                    self._invoke_adapter(
                        agent=lead,
                        all_agents=self.store.get_state().get("agents", []),
                        messages=ctx,
                        prompt=ctx[-1]["content"],
                        workspace_dir=str(chat.get("workspaceDir") or ""),
                        thinking_effort="low",
                        read_only=True,
                        disable_tools=True,
                        allowed_local_ports=self.allowed_local_ports,
                        config=self.config,
                        agent_registry=self.agent_registry,
                        cancel_event=None,
                        callbacks={},
                    ),
                    timeout=90.0,
                )
            except asyncio.TimeoutError as exc:
                raise RuntimeError("提取待办任务超时（>90s），请稍后重试") from exc
            raw = str(res.get("text") or "").strip()
            m = re.search(r"\[[\s\S]*\]", raw)
            items: list[dict[str, Any]] = []
            if m:
                try:
                    parsed = json.loads(m.group(0))
                    if isinstance(parsed, list):
                        items = [x for x in parsed if isinstance(x, dict)]
                except json.JSONDecodeError:
                    items = []
            if not items:
                # Line fallback for bullet lists
                for ln in raw.splitlines():
                    cleaned = re.sub(r"^\s*(?:[-*•]|\d+[.)、])\s*", "", ln).strip()
                    if 3 <= len(cleaned) <= 120:
                        items.append({"title": cleaned, "assigneeId": ""})
                    if len(items) >= 6:
                        break

            latest_chat = self.store.get_chat(chat_id) or chat
            existing_titles = {
                str(t.get("title") or "").strip().lower()
                for t in (latest_chat.get("tasks") or [])
                if isinstance(t, dict)
            }
            added = 0
            for it in items[:8]:
                title = str(it.get("title") or "").strip()[:200]
                if not title or title.lower() in existing_titles:
                    continue
                existing_titles.add(title.lower())
                self.store.upsert_chat_task(
                    chat_id,
                    {"title": title, "status": "todo", "assigneeId": str(it.get("assigneeId") or "").strip()},
                )
                added += 1
            updated = self.store.get_chat(chat_id) or latest_chat
            self._emit("app:state-changed", {})
            return {"addedCount": added, "tasks": updated.get("tasks") or []}


__all__ = [
    "NativeTeamsOrchestrator",
    "collect_workspace_git_context",
    "is_likely_configured",
    "make_id",
    "parse_mentions",
    "parse_redteam_verdict",
]
