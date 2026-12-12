"""Cloudflare dual-tunnel lifecycle and GitHub Pages encrypted beacon mixin for Stayy Launcher."""

from __future__ import annotations

import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

from .auth import atomic_update_env_vars
from .beacon import (
    load_beacon_state,
    publish_ios_pwa_and_beacon,
    resolve_explicit_beacon_target,
    save_beacon_state,
    verify_published_beacon,
)
from .launcher_platform import (
    ANSI_RE,
    BUNDLE_DIR,
    CREATE_NEW_PROCESS_GROUP,
    CREATE_NO_WINDOW,
    PROJECT_DIR,
    RUNTIME_DIR,
    TRYCLOUDFLARE_RE,
    _allocate_loopback_port,
    _ln_attr,
    kill_pid_tree,
)
from .tunnel_utils import (
    build_cloudflared_launch,
    scrub_secrets_from_text,
    validate_named_tunnel_config,
)
from .web_pwa import get_lan_ipv4


class LauncherTunnelBeaconMixin:
    """Provides dual-active Cloudflare tunnel management and GitHub Pages beacon sync/verification."""

    def _open_pages_settings(self) -> None:
        raw_rem = self._beacon_remote_var.get().strip() or self.settings.beacon_git_remote
        target = resolve_explicit_beacon_target(
            self.settings.project_dir,
            beacon_enabled=True,
            explicit_remote=raw_rem,
            allow_upstream_protected=self.settings.beacon_allow_upstream,
        )
        if target:
            _, owner, repo, _ = target
            webbrowser.open(f"https://github.com/{owner}/{repo}/settings/pages")
        else:
            webbrowser.open("https://github.com/new")

    def _enable_permanent_app_clicked(self) -> None:
        if self._beacon_enabling:
            return
        cand_rem = self._beacon_remote_var.get().strip()
        target = resolve_explicit_beacon_target(
            self.settings.project_dir,
            beacon_enabled=True,
            explicit_remote=cand_rem,
            allow_upstream_protected=self.settings.beacon_allow_upstream,
        )
        if target is None:
            self._beacon_state = "invalid_remote"
            self._enqueue_log(
                "Tunnel",
                "永久 App 未启动：请输入您自己名下的 GitHub 仓库（如 https://github.com/<user>/stayy.git，已拦截受保护上游仓库）。",
                "warn",
            )
            self._render_inline_qr()
            return

        lock = self._get_beacon_lock()
        with lock:
            self._beacon_gen += 1
            beacon_gen = self._beacon_gen
            self._beacon_enabling = True
            self._beacon_synced = False
            self._beacon_pending_nonce = ""
            self._beacon_state = "pushing"
        self._render_inline_qr()
        threading.Thread(
            target=self._enable_permanent_app_worker,
            args=(cand_rem, target, beacon_gen),
            daemon=True,
        ).start()

    def _get_beacon_lock(self) -> threading.Lock:
        lock = getattr(self, "_beacon_state_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._beacon_state_lock = lock
        if not hasattr(self, "_beacon_gen"):
            self._beacon_gen = 0
        if not hasattr(self, "_beacon_active_poll_gen"):
            self._beacon_active_poll_gen = 0
        if not hasattr(self, "_beacon_active_poll_key"):
            self._beacon_active_poll_key = None
        if not hasattr(self, "_closing"):
            self._closing = False
        return lock

    def _start_beacon_poll_locked(
        self,
        gen: int,
        pages_url: str,
        expected_nonce: str,
        token_snap: str,
        *,
        enforce_freshness: bool = True,
    ) -> bool:
        if (
            getattr(self, "_closing", False)
            or not pages_url
            or not expected_nonce
            or gen != getattr(self, "_beacon_gen", 0)
            or token_snap != self.settings.web_access_token
            or expected_nonce != getattr(self, "_beacon_pending_nonce", "")
        ):
            return False
        poll_key = (gen, expected_nonce)
        if getattr(self, "_beacon_active_poll_key", None) == poll_key:
            return False
        self._beacon_active_poll_gen = gen
        self._beacon_active_poll_key = poll_key
        threading.Thread(
            target=self._poll_pending_beacon_verification,
            args=(pages_url, expected_nonce),
            kwargs={
                "poll_gen": gen,
                "token_snap": token_snap,
                "enforce_freshness": enforce_freshness,
            },
            daemon=True,
        ).start()
        return True

    def _resolve_beacon_static_dir(self) -> Path | None:
        """返回供 GitHub Pages 信标同步的现代 Vite 前端构建目录 (static_v2)，兼容开发态与冻结态。"""
        is_frozen = bool(getattr(sys, "frozen", False))
        meipass_raw = getattr(sys, "_MEIPASS", None)
        bundle_root = Path(meipass_raw) if meipass_raw else BUNDLE_DIR
        candidates = [Path(self.settings.project_dir) / "src" / "stayy" / "static_v2"]
        if is_frozen:
            candidates.extend(
                [
                    bundle_root / "stayy" / "static_v2",
                    bundle_root / "src" / "stayy" / "static_v2",
                ]
            )
        for cand in candidates:
            if (cand / "index.html").is_file():
                return cand
        return None

    def _enable_permanent_app_worker(
        self,
        explicit_remote: str,
        target: tuple[str, str, str, str],
        beacon_gen: int = 0,
    ) -> None:
        lock = self._get_beacon_lock()
        try:
            remote_url, owner, repo, pages_url = target
            lan_url = f"http://{_ln_attr('get_lan_ipv4', get_lan_ipv4)()}:{self.settings.web_pwa_port}"
            pub_url = str(getattr(self.settings, "public_base_url", "") or "").strip()
            tun_url = pub_url or self._tunnel_url or lan_url
            snap_tok = self.settings.web_access_token
            meta: dict[str, Any] = {}
            named_url = pub_url if pub_url.startswith("https://") else ""
            backups = self._active_backup_tunnel_urls()
            extra_beacon_kw: dict[str, Any] = {"backup_tunnel_urls": backups} if backups else {}
            ok, state_code, info = _ln_attr('publish_ios_pwa_and_beacon', publish_ios_pwa_and_beacon)(
                self.settings.project_dir,
                access_token=snap_tok,
                tunnel_url=tun_url,
                lan_url=lan_url,
                host_id=self._host_id,
                beacon_enabled=True,
                explicit_remote=remote_url,
                beacon_branch=self.settings.beacon_branch,
                allow_upstream_protected=self.settings.beacon_allow_upstream,
                verify_live=True,
                runtime_dir=_ln_attr('RUNTIME_DIR', RUNTIME_DIR),
                out_meta=meta,
                tailscale_url=str(getattr(self.settings, "tailscale_https_url", "") or ""),
                named_tunnel_url=named_url,
                host_label=str(getattr(self.settings, "host_label", "") or ""),
                static_dir=self._resolve_beacon_static_dir(),
                **extra_beacon_kw,
            )
            with lock:
                if (
                    self._closing
                    or (beacon_gen and beacon_gen != self._beacon_gen)
                    or snap_tok != self.settings.web_access_token
                ):
                    return
                if meta.get("pushed"):
                    try:
                        _ln_attr('atomic_update_env_vars', atomic_update_env_vars)(
                            PROJECT_DIR / ".env",
                            {"BEACON_ENABLED": "true", "BEACON_GIT_REMOTE": remote_url},
                        )
                        self.settings.beacon_enabled = True
                        self.settings.beacon_git_remote = remote_url
                        self._ios_pages_url = pages_url
                    except Exception as exc:
                        self._enqueue_log("Tunnel", f"写入永久 App 配置失败：{exc}", "err")
                self._beacon_pending_nonce = str(meta.get("pending_nonce") or "")
                self._beacon_state = state_code
                self._beacon_synced = bool(ok)
                if ok:
                    self._enqueue_log("Tunnel", f"✓ 永久手机 App 已验真就绪 -> {pages_url}", "tunnel")
                elif (
                    state_code == "pages_not_ready"
                    or (state_code == "decrypt_failed" and bool(meta.get("pushed")))
                ) and self._beacon_pending_nonce:
                    self._enqueue_log(
                        "Tunnel",
                        f"已推送到 {owner}/{repo}:{self.settings.beacon_branch}，正在等待 GitHub Pages 构建生效（生效前不出码）...",
                        "warn",
                    )
                    self._start_beacon_poll_locked(
                        beacon_gen or self._beacon_gen,
                        pages_url,
                        self._beacon_pending_nonce,
                        snap_tok,
                    )
                else:
                    self._enqueue_log("Tunnel", f"永久 App 同步未就绪 [{state_code}]：{info}", "warn")
        finally:
            self._beacon_enabling = False
            self._post_ui(self._render_inline_qr)

    def _poll_pending_beacon_verification(
        self,
        pages_url: str,
        expected_nonce: str,
        *,
        poll_gen: int = 0,
        token_snap: str = "",
        enforce_freshness: bool = True,
    ) -> None:
        lock = self._get_beacon_lock()
        eff_tok = token_snap or self.settings.web_access_token
        poll_key = (poll_gen, expected_nonce)
        last_detail = ""
        try:
            for _ in range(12):
                with lock:
                    if (
                        self._closing
                        or not expected_nonce
                        or poll_gen != self._beacon_gen
                        or eff_tok != self.settings.web_access_token
                        or expected_nonce != self._beacon_pending_nonce
                    ):
                        return
                _ln_attr('time', time).sleep(8.0)
                with lock:
                    if (
                        self._closing
                        or poll_gen != self._beacon_gen
                        or eff_tok != self.settings.web_access_token
                        or expected_nonce != self._beacon_pending_nonce
                    ):
                        return
                ok, scode, detail = _ln_attr('verify_published_beacon', verify_published_beacon)(
                    pages_url,
                    eff_tok,
                    self._host_id,
                    expected_nonce,
                    timeout=6.0,
                    enforce_freshness=enforce_freshness,
                    allow_post_push_stale_host=True,
                )
                if detail:
                    last_detail = detail
                if ok:
                    with lock:
                        if (
                            self._closing
                            or poll_gen != self._beacon_gen
                            or eff_tok != self.settings.web_access_token
                            or expected_nonce != self._beacon_pending_nonce
                        ):
                            return
                        self._beacon_synced = True
                        self._beacon_state = "verified"
                        try:
                            cur = load_beacon_state(_ln_attr('RUNTIME_DIR', RUNTIME_DIR))
                            cur.update(
                                {
                                    "state": "verified",
                                    "pages_url": pages_url,
                                    "host_id": self._host_id,
                                    "pending_nonce": expected_nonce,
                                    "pushed": True,
                                    "updated_ms": int(time.time() * 1000),
                                }
                            )
                            save_beacon_state(_ln_attr('RUNTIME_DIR', RUNTIME_DIR), cur)
                        except Exception:
                            pass
                    self._enqueue_log("Tunnel", f"✓ GitHub Pages 已正式生效 -> {pages_url}", "tunnel")
                    self._post_ui(self._render_inline_qr)
                    return
                if scode in {"host_conflict", "auth_denied"}:
                    with lock:
                        if (
                            self._closing
                            or poll_gen != self._beacon_gen
                            or eff_tok != self.settings.web_access_token
                            or expected_nonce != self._beacon_pending_nonce
                        ):
                            return
                        self._beacon_state = scode
                        self._beacon_synced = False
                        self._beacon_pending_nonce = ""
                        try:
                            cur = load_beacon_state(_ln_attr('RUNTIME_DIR', RUNTIME_DIR))
                            cur.update(
                                {
                                    "state": scode,
                                    "pages_url": pages_url,
                                    "host_id": self._host_id,
                                    "pending_nonce": "",
                                    "updated_ms": int(time.time() * 1000),
                                }
                            )
                            save_beacon_state(_ln_attr('RUNTIME_DIR', RUNTIME_DIR), cur)
                        except Exception:
                            pass
                    self._enqueue_log(
                        "Tunnel",
                        detail if scode == "auth_denied" else "目标 GitHub Pages 与本机 host_id 冲突，已停止等待。",
                        "err",
                    )
                    self._post_ui(self._render_inline_qr)
                    return

            with lock:
                if (
                    self._closing
                    or poll_gen != self._beacon_gen
                    or eff_tok != self.settings.web_access_token
                    or expected_nonce != self._beacon_pending_nonce
                ):
                    return
                self._beacon_synced = False
                self._beacon_state = "pages_timeout"
                try:
                    cur = load_beacon_state(_ln_attr('RUNTIME_DIR', RUNTIME_DIR))
                    cur.update(
                        {
                            "state": "pages_timeout",
                            "pages_url": pages_url,
                            "host_id": self._host_id,
                            "pending_nonce": expected_nonce,
                            "pushed": True,
                            "updated_ms": int(time.time() * 1000),
                        }
                    )
                    save_beacon_state(_ln_attr('RUNTIME_DIR', RUNTIME_DIR), cur)
                except Exception:
                    pass
            hint = f"（{last_detail}）" if last_detail else ""
            self._enqueue_log("Tunnel", f"等待 GitHub Pages 生效超时，请确认 Pages 部署状态后重试{hint}", "warn")
            self._post_ui(self._render_inline_qr)
        finally:
            with lock:
                if getattr(self, "_beacon_active_poll_key", None) == poll_key:
                    self._beacon_active_poll_key = None
                    self._beacon_active_poll_gen = 0

    def _verify_persisted_beacon_bg(
        self,
        pages_url: str,
        check_gen: int = 0,
        token_snap: str = "",
    ) -> None:
        lock = self._get_beacon_lock()
        eff_tok = token_snap or self.settings.web_access_token
        ok, scode, detail = _ln_attr('verify_published_beacon', verify_published_beacon)(
            pages_url,
            eff_tok,
            self._host_id,
            "",
            timeout=6.0,
            ignore_nonce=True,
        )
        with lock:
            if (
                self._closing
                or check_gen != self._beacon_gen
                or eff_tok != self.settings.web_access_token
            ):
                return
            if ok:
                self._beacon_synced = True
                self._beacon_state = "verified"
                self._enqueue_log("Tunnel", f"✓ 已核验本机历史信标依然归属当前密钥 -> {pages_url}", "tunnel")
            elif scode in {"host_conflict", "decrypt_failed", "auth_denied"}:
                self._beacon_synced = False
                self._beacon_state = scode
                self._enqueue_log("Tunnel", f"历史信标核验失效 [{scode}]：{detail}", "warn")
        self._post_ui(self._render_inline_qr)

    def _is_quick_tunnel_mode(self) -> bool:
        return bool(
            getattr(self.settings, "web_pwa_enabled", False)
            and getattr(self.settings, "tunnel_enabled", False)
            and not str(getattr(self.settings, "cloudflare_tunnel_token", "") or "").strip()
            and not str(getattr(self.settings, "public_base_url", "") or "").strip()
        )

    def _active_backup_tunnel_urls(self) -> list[str]:
        sb_proc = getattr(self, "_standby_tunnel_proc", None)
        sb_url = str(getattr(self, "_standby_tunnel_url", "") or "").strip().rstrip("/")
        pri_url = str(getattr(self, "_tunnel_url", "") or "").strip().rstrip("/")
        if sb_proc is not None and sb_proc.poll() is None and sb_url and sb_url != pri_url:
            return [sb_url]
        return []

    def _push_endpoints_to_gateway_bg(self, *, force: bool = False) -> None:
        if getattr(self, "_closing", False) or not hasattr(self, "_admin_request"):
            return
        primary = (
            str(getattr(self.settings, "public_base_url", "") or "").strip().rstrip("/")
            or str(getattr(self, "_tunnel_url", "") or "").strip().rstrip("/")
        )
        backups = self._active_backup_tunnel_urls()
        if not primary and not backups:
            return
        sig = (primary, tuple(backups))
        if not force and getattr(self, "_last_pushed_endpoints_sig", None) == sig:
            return
        pages_u = str(getattr(self, "_ios_pages_url", "") or "").strip()

        def _worker() -> None:
            if getattr(self, "_closing", False):
                return
            res = self._admin_request(
                "POST",
                "/admin/endpoints",
                payload={"tunnel_url": primary, "backup_tunnel_urls": backups, "pages_url": pages_u},
                timeout=1.5,
            )
            if res and res.get("ok"):
                self._last_pushed_endpoints_sig = sig

        threading.Thread(target=_worker, daemon=True).start()

    def _promote_standby_tunnel_locked(self) -> bool:
        """Promote a live, URL-ready warm standby quick tunnel to primary with zero cold-start delay."""
        if not self._is_quick_tunnel_mode():
            return False
        sb_proc = getattr(self, "_standby_tunnel_proc", None)
        sb_url = str(getattr(self, "_standby_tunnel_url", "") or "").strip().rstrip("/")
        if sb_proc is None or sb_proc.poll() is not None or not sb_url:
            return False

        old_proc = getattr(self, "_tunnel_proc", None)
        if old_proc is not None and old_proc is not sb_proc and old_proc.poll() is None:
            _ln_attr('kill_pid_tree', kill_pid_tree)(old_proc.pid)

        self._tunnel_gen = int(getattr(self, "_tunnel_gen", 0) or 0) + 1
        self._tunnel_proc = sb_proc
        self._tunnel_url = sb_url
        self._pending_named_tunnel_url = ""
        self._tunnel_metrics_port = int(getattr(self, "_standby_tunnel_metrics_port", 0) or 0)
        self._tunnel_started_mono = float(getattr(self, "_standby_tunnel_started_mono", 0.0) or time.monotonic())
        self._tunnel_unready_since_mono = 0.0
        self._tunnel_ready_conns = max(1, int(getattr(self, "_standby_tunnel_ready_conns", 0) or 0))
        self._tunnel_last_e2e_check_mono = 0.0
        self._tunnel_e2e_fail_count = 0
        self._tunnel_consecutive_restarts = 0
        self._tunnel_last_restart_mono = time.monotonic()

        self._standby_tunnel_gen = int(getattr(self, "_standby_tunnel_gen", 0) or 0) + 1
        self._standby_tunnel_proc = None
        self._standby_tunnel_url = ""
        self._standby_tunnel_metrics_port = 0
        self._standby_tunnel_started_mono = 0.0
        self._standby_tunnel_unready_since_mono = 0.0
        self._standby_tunnel_ready_conns = 0
        self._standby_last_restart_mono = time.monotonic()

        if hasattr(self, "_enqueue_log"):
            self._enqueue_log("Tunnel", f"⚡ 主隧道异常，已 0 秒无缝切换至热备加密隧道：{self._tunnel_url}", "tunnel")
        if hasattr(self, "_post_ui") and hasattr(self, "_render_inline_qr"):
            self._post_ui(self._render_inline_qr)
        self._push_endpoints_to_gateway_bg(force=True)
        if getattr(self.settings, "beacon_enabled", False) and getattr(self, "_ios_pages_url", "") and not getattr(self, "_closing", False):
            threading.Thread(
                target=self._sync_ios_beacon_worker,
                args=(self._tunnel_url, self._tunnel_gen),
                daemon=True,
            ).start()
        return True

    def _launch_standby_tunnel(self) -> None:
        if not self._is_quick_tunnel_mode() or getattr(self, "_closing", False):
            return
        cur_sb = getattr(self, "_standby_tunnel_proc", None)
        if cur_sb is not None and cur_sb.poll() is None:
            return
        cf_exe = self.settings.project_dir / "bin" / "cloudflared.exe"
        if not cf_exe.is_file():
            which_cf = shutil.which("cloudflared")
            if which_cf and Path(which_cf).is_file():
                cf_exe = Path(which_cf)
            else:
                return

        self._standby_tunnel_gen = int(getattr(self, "_standby_tunnel_gen", 0) or 0) + 1
        sb_gen = self._standby_tunnel_gen
        metrics_port = _allocate_loopback_port()
        self._standby_tunnel_metrics_port = metrics_port
        self._standby_tunnel_started_mono = time.monotonic()
        self._standby_tunnel_unready_since_mono = 0.0
        self._standby_tunnel_ready_conns = 0
        self._standby_tunnel_url = ""
        try:
            cmd, env, _ = build_cloudflared_launch(
                cf_exe,
                self.settings.web_pwa_port,
                metrics_port,
                local_host=self._local_probe_host(),
            )
            self._standby_tunnel_proc = _ln_attr('subprocess', subprocess).Popen(
                cmd,
                cwd=str(self.settings.project_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
                creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            )
            threading.Thread(
                target=self._stream_process_output,
                args=(self._standby_tunnel_proc, "StandbyTunnel", "tunnel", sb_gen),
                daemon=True,
            ).start()
        except Exception as exc:
            self._standby_tunnel_proc = None
            self._standby_tunnel_url = ""
            self._standby_tunnel_metrics_port = 0
            if hasattr(self, "_enqueue_log"):
                self._enqueue_log("Tunnel", f"拉起热备加密隧道失败（不影响主隧道）：{exc}", "warn")

    def _launch_tunnel(self) -> None:
        ok_cfg, mode_or_err, val_or_err = validate_named_tunnel_config(
            self.settings.cloudflare_tunnel_token,
            self.settings.public_base_url,
        )
        if not ok_cfg:
            safe_err = scrub_secrets_from_text(
                val_or_err,
                [self.settings.cloudflare_tunnel_token, self.settings.web_access_token],
            )
            self._tunnel_config_error = safe_err
            self._enqueue_log("Tunnel", f"✗ {safe_err}", "err")
            return
        self._tunnel_config_error = ""

        cf_exe = self.settings.project_dir / "bin" / "cloudflared.exe"
        if not cf_exe.is_file():
            which_cf = shutil.which("cloudflared")
            if which_cf and Path(which_cf).is_file():
                cf_exe = Path(which_cf)
            else:
                self._enqueue_log("系统", "未检测到 cloudflared.exe，当前可通过同 Wi-Fi 局域网扫码配对。", "warn")
                return

        self._tunnel_gen += 1
        cur_gen = self._tunnel_gen
        metrics_port = _allocate_loopback_port()
        self._tunnel_metrics_port = metrics_port
        self._tunnel_started_mono = time.monotonic()
        self._tunnel_unready_since_mono = 0.0
        self._tunnel_ready_conns = 0
        self._tunnel_last_e2e_check_mono = 0.0
        self._tunnel_e2e_fail_count = 0
        self._tunnel_url = ""
        self._pending_named_tunnel_url = ""
        self._beacon_synced = False
        try:
            cmd, env, pub_hint = build_cloudflared_launch(
                cf_exe,
                self.settings.web_pwa_port,
                metrics_port,
                local_host=self._local_probe_host(),
                tunnel_token=self.settings.cloudflare_tunnel_token,
                public_base_url=self.settings.public_base_url,
            )
        except Exception as exc:
            safe_exc = scrub_secrets_from_text(
                str(exc),
                [self.settings.cloudflare_tunnel_token, self.settings.web_access_token],
            )
            self._tunnel_config_error = safe_exc
            self._enqueue_log("Tunnel", f"✗ 隧道参数校验失败：{safe_exc}", "err")
            self._post_ui(self._render_inline_qr)
            return

        is_named = mode_or_err == "named"
        if is_named and pub_hint:
            self._pending_named_tunnel_url = pub_hint
            self._enqueue_log(
                "Tunnel",
                f"正在建立 Cloudflare Named Tunnel 固定公网隧道 -> {pub_hint}（等待隧道就绪）...",
                "sys",
            )
        else:
            self._enqueue_log("系统", "正在建立全球 4G/5G 加密隧道 (HTTP/2 直连)...", "sys")
        try:
            self._tunnel_proc = _ln_attr('subprocess', subprocess).Popen(
                cmd,
                cwd=str(self.settings.project_dir),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
                creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
            )
            threading.Thread(
                target=self._stream_process_output,
                args=(self._tunnel_proc, "Tunnel", "tunnel", cur_gen),
                daemon=True,
            ).start()
            if is_named and pub_hint:
                threading.Thread(target=self._health_poll_worker, daemon=True).start()
        except Exception as exc:
            self._pending_named_tunnel_url = ""
            self._tunnel_url = ""
            safe_exc = scrub_secrets_from_text(
                str(exc),
                [self.settings.cloudflare_tunnel_token, self.settings.web_access_token],
            )
            self._tunnel_config_error = f"启动加密隧道失败：{safe_exc}"
            self._enqueue_log("系统", self._tunnel_config_error, "warn")
            self._post_ui(self._render_inline_qr)

    def _stream_process_output(
        self,
        proc: subprocess.Popen[str],
        source: str,
        default_tag: str,
        tun_gen: int = 0,
    ) -> None:
        assert proc.stdout is not None
        try:
            for raw_line in proc.stdout:
                if self._closing:
                    break
                line = ANSI_RE.sub("", raw_line).rstrip("\r\n")
                line = scrub_secrets_from_text(line, self._collect_log_secrets())
                if not line.strip():
                    continue

                if source == "Tunnel":
                    m_cf = TRYCLOUDFLARE_RE.search(line)
                    if m_cf and tun_gen == self._tunnel_gen and not self._tunnel_url:
                        self._tunnel_url = m_cf.group(0)
                        self._enqueue_log(
                            "Tunnel",
                            f"全球 4G/5G 加密隧道已就绪：{self._tunnel_url}",
                            "tunnel",
                        )
                        self._post_ui(self._render_inline_qr)
                        self._push_endpoints_to_gateway_bg(force=True)
                        threading.Thread(target=self._health_poll_worker, daemon=True).start()
                        threading.Thread(
                            target=self._sync_ios_beacon_worker,
                            args=(self._tunnel_url, tun_gen),
                            daemon=True,
                        ).start()
                    if not self._show_debug:
                        if any(
                            marker in line
                            for marker in (
                                "Unregistered tunnel connection",
                                "Failed to dial",
                                "Unable to establish connection",
                                "connection with edge closed",
                                "ERR ",
                            )
                        ):
                            now_w = time.monotonic()
                            if (now_w - self._tunnel_last_warn_mono) >= 15.0:
                                self._tunnel_last_warn_mono = now_w
                                self._enqueue_log("Tunnel", line, "warn")
                        continue

                if source == "StandbyTunnel":
                    m_sb = TRYCLOUDFLARE_RE.search(line)
                    if (
                        m_sb
                        and tun_gen == int(getattr(self, "_standby_tunnel_gen", 0) or 0)
                        and not getattr(self, "_standby_tunnel_url", "")
                    ):
                        sb_found = m_sb.group(0)
                        if sb_found != self._tunnel_url:
                            self._standby_tunnel_url = sb_found
                            self._enqueue_log(
                                "Tunnel",
                                f"热备 4G/5G 加密隧道已就绪（双通道零中断容灾）：{self._standby_tunnel_url}",
                                "tunnel",
                            )
                            self._push_endpoints_to_gateway_bg(force=True)
                            if self._tunnel_url and self._ios_pages_url and self.settings.beacon_enabled:
                                threading.Thread(
                                    target=self._sync_ios_beacon_worker,
                                    args=(self._tunnel_url, self._tunnel_gen),
                                    daemon=True,
                                ).start()
                    if not self._show_debug:
                        continue

                if source == "Engine" and "auto-switching to " in line:
                    new_m = line.split("auto-switching to ", 1)[1].split()[0].strip()
                    if new_m:
                        self._active_model_override = new_m
                        self._post_ui(self._refresh_engine_detail_label)

                tag = default_tag
                if "[ERROR]" in line or "未找到 agy" in line:
                    tag = "err"
                elif "[WARNING]" in line or "[warn]" in line.lower():
                    tag = "warn"

                self._enqueue_log(source, line, tag)
        except Exception as exc:
            if not self._closing:
                self._enqueue_log("系统", f"{source} 日志流中断：{exc}", "warn")
        finally:
            code = proc.poll()
            if not self._closing and code is not None:
                self._enqueue_log("系统", f"{source} 进程已退出（退出码 {code}）。", "warn")

    def _sync_ios_beacon_worker(self, tunnel_url: str, tun_gen: int = 0) -> None:
        if not self._ios_pages_url or (tun_gen and tun_gen != self._tunnel_gen):
            return
        lock = self._get_beacon_lock()
        with lock:
            if self._closing:
                return
            self._beacon_gen += 1
            my_gen = self._beacon_gen
            snap_token = self.settings.web_access_token
        lan_url = f"http://{_ln_attr('get_lan_ipv4', get_lan_ipv4)()}:{self.settings.web_pwa_port}"
        eff_tunnel = (tunnel_url or "").strip() or lan_url
        meta: dict[str, Any] = {}
        pub_url = str(getattr(self.settings, "public_base_url", "") or "").strip()
        named_url = pub_url if pub_url.startswith("https://") else ""
        backups = self._active_backup_tunnel_urls()
        extra_beacon_kw: dict[str, Any] = {"backup_tunnel_urls": backups} if backups else {}
        ok, state_code, info = _ln_attr('publish_ios_pwa_and_beacon', publish_ios_pwa_and_beacon)(
            self.settings.project_dir,
            access_token=snap_token,
            tunnel_url=eff_tunnel,
            lan_url=lan_url,
            host_id=self._host_id,
            beacon_enabled=self.settings.beacon_enabled,
            explicit_remote=self.settings.beacon_git_remote,
            beacon_branch=self.settings.beacon_branch,
            allow_upstream_protected=self.settings.beacon_allow_upstream,
            verify_live=True,
            runtime_dir=_ln_attr('RUNTIME_DIR', RUNTIME_DIR),
            out_meta=meta,
            tailscale_url=str(getattr(self.settings, "tailscale_https_url", "") or ""),
            named_tunnel_url=named_url,
            host_label=str(getattr(self.settings, "host_label", "") or ""),
            static_dir=self._resolve_beacon_static_dir(),
            **extra_beacon_kw,
        )
        with lock:
            if (
                self._closing
                or my_gen != self._beacon_gen
                or (tun_gen and tun_gen != self._tunnel_gen)
                or snap_token != self.settings.web_access_token
            ):
                return
            self._beacon_state = state_code
            self._beacon_pending_nonce = str(meta.get("pending_nonce") or "")
            if ok:
                self._beacon_synced = True
                self._enqueue_log(
                    "Tunnel",
                    f"✓ 已推送并读回验真用户自建信标 -> {info}",
                    "tunnel",
                )
            else:
                self._beacon_synced = False
                self._enqueue_log("Tunnel", f"信标未就绪 [{state_code}]：{info}", "warn")
                if (
                    state_code == "pages_not_ready"
                    or (state_code == "decrypt_failed" and bool(meta.get("pushed")))
                ) and self._beacon_pending_nonce:
                    self._start_beacon_poll_locked(
                        my_gen,
                        self._ios_pages_url,
                        self._beacon_pending_nonce,
                        snap_token,
                    )
        self._post_ui(self._render_inline_qr)
