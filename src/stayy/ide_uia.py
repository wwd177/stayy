"""Antigravity IDE Windows UIA window bridge and Codex CLI discovery utilities."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .tunnel_utils import sanitized_subprocess_env

logger = logging.getLogger(__name__)
_DESKTOP_UIA_LOCK = threading.Lock()
_IDE_ACTION_LOCK = threading.Lock()
_IDE_ACTION_TOKENS: dict[str, dict[str, Any]] = {}
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

_CACHED_CODEX_CLI: Path | None = None
_CODEX_CLI_CHECKED: bool = False


def find_codex_cli_executable() -> Path | None:
    """Locate official OpenAI `codex.exe` CLI (PATH or WindowsApps `OpenAI.Codex` bundle)."""
    global _CACHED_CODEX_CLI, _CODEX_CLI_CHECKED
    if _CODEX_CLI_CHECKED:
        return _CACHED_CODEX_CLI
    _CODEX_CLI_CHECKED = True

    direct = shutil.which("codex")
    if direct:
        p = Path(direct)
        if p.is_file():
            _CACHED_CODEX_CLI = p
            return p

    if sys.platform == "win32":
        try:
            res = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
                    "$pkg = Get-AppxPackage -Name 'OpenAI.Codex' -ErrorAction SilentlyContinue | "
                    "Sort-Object Version -Descending | Select-Object -First 1; "
                    "if ($pkg) { Join-Path $pkg.InstallLocation 'app\\resources\\codex.exe' }",
                ],
                env=sanitized_subprocess_env(),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
            cand_raw = (res.stdout or "").strip().splitlines()
            if cand_raw:
                cand = Path(cand_raw[-1].strip())
                if cand.is_file():
                    _CACHED_CODEX_CLI = cand
                    return cand
        except Exception as exc:
            logger.debug("Codex CLI discovery skipped: %s", exc)

    return None


def _run_powershell_script(
    ps_script: str,
    *,
    env: dict[str, str] | None = None,
    timeout: float = 16.0,
    sta: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Execute a PowerShell script via UTF-8 Base64 stdin pipe (immune to Win32 32,767-char WinError 206 & GBK encoding)."""
    b64_payload = base64.b64encode(ps_script.encode("utf-8")).decode("ascii")
    bootstrap = (
        "$raw = [Console]::In.ReadToEnd().Trim(); "
        "if ($raw) { Invoke-Expression ([System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($raw))) }"
    )
    cmd = ["powershell.exe"]
    if sta:
        cmd.append("-Sta")
    cmd.extend(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", bootstrap])
    return subprocess.run(
        cmd,
        input=b64_payload,
        env=sanitized_subprocess_env(env),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )


def send_prompt_to_antigravity_ide_window(
    conversation_id: str,
    title: str,
    prompt: str,
) -> tuple[bool, str]:
    """Deliver a user prompt directly into the live PC Antigravity Desktop IDE window via Windows UIA.

    Switches to `conversation_id` in the left Sidebar if another chat is currently shown, verifies the
    active webview Document URL matches `/c/<conversation_id>`, pastes `prompt` via Clipboard (`Ctrl+V`,
    immune to Chinese Pinyin IME composition), and presses `Enter`.
    """
    if sys.platform != "win32":
        return (False, "仅支持 Windows 桌面窗口投递")

    cid = (conversation_id or "").strip()
    if not cid:
        return (False, "会话 ID 为空")

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AgyWin32 {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);

    public static void ClickAt(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(35);
        mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
    }

    public static void WheelDownAt(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(30);
        mouse_event(0x0800, 0, 0, -480, UIntPtr.Zero);
    }

    public static void PasteAndEnter() {
        keybd_event(0x11, 0, 0, UIntPtr.Zero);
        keybd_event(0x56, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        keybd_event(0x56, 0, 0x0002, UIntPtr.Zero);
        keybd_event(0x11, 0, 0x0002, UIntPtr.Zero);
    }

    public static void PressEnter() {
        keybd_event(0x0D, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        keybd_event(0x0D, 0, 0x0002, UIntPtr.Zero);
    }
}
"@

[AgyWin32]::SetProcessDPIAware() | Out-Null

$targetCid = $env:AGY_TARGET_CID
$targetTitle = $env:AGY_TARGET_TITLE
$promptBytes = [Convert]::FromBase64String($env:AGY_PROMPT_B64)
$promptText = [System.Text.Encoding]::UTF8.GetString($promptBytes)
$ideBrainDir = $env:AGY_IDE_BRAIN_DIR

function Get-ActiveCid($winEl) {
    $docCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Document
    )
    $docs = $winEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $docCond)
    foreach ($d in $docs) {
        try {
            $vp = $null
            if ($d.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
                $u = [string]$vp.Current.Value
                if ($u -match '/c/([A-Za-z0-9_-]{6,80})') {
                    return $Matches[1]
                }
            }
        } catch {}
    }
    return ""
}

function Find-ChatInputBox($winEl) {
    $wRect = $winEl.Current.BoundingRectangle
    $minTop = if (-not $wRect.IsEmpty) { $wRect.Top + 88 } else { 80 }
    $inputNameRe = 'Message input|Ask anything|输入任何问题|询问任何问题|有问题|发送消息|输入消息|向.*提问|Prompt|Chat input|继续对话'
    $excludeRe = 'Editor content|Monaco|编辑器|Search|搜索|查找|Filter|筛选|Command|命令面板|Terminal|终端|xterm'
    $composerBtnRe = '^(Send|发送|提交|Stop|停止|Attach|添加|上传|切换模型|Select model)\b|发送消息|Send message'

    $orTypes = New-Object System.Windows.Automation.OrCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::ComboBox)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Edit))
    )
    $allBoxes = $winEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $orTypes)
    $composerCandidates = @()
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker

    foreach ($bx in $allBoxes) {
        try {
            $r = $bx.Current.BoundingRectangle
            if ($r.IsEmpty -or $r.Width -lt 130 -or $r.Height -lt 16 -or $r.Top -lt $minTop) { continue }
            $nm = [string]$bx.Current.Name
            $cls = [string]$bx.Current.ClassName
            $aid = [string]$bx.Current.AutomationId
            if ("$nm $cls $aid" -match $excludeRe) { continue }
            if ($nm -match $inputNameRe) {
                return $bx
            }
            # Secondary positive check (never blind fallback!): compact height <= 220px AND parent container holds a chat composer button
            if ($bx.Current.IsKeyboardFocusable -and $r.Height -le 220 -and $r.Width -ge 175) {
                $parent = $walker.GetParent($bx)
                if ($null -ne $parent) {
                    $btnCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
                    $sibBtns = $parent.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)
                    foreach ($sb in $sibBtns) {
                        if ([string]$sb.Current.Name -match $composerBtnRe) {
                            $composerCandidates += $bx
                            break
                        }
                    }
                }
            }
        } catch {}
    }
    if ($composerCandidates.Count -eq 1) { return $composerCandidates[0] }
    return $null
}

$root = [System.Windows.Automation.AutomationElement]::RootElement
$topChildren = $root.FindAll(
    [System.Windows.Automation.TreeScope]::Children,
    [System.Windows.Automation.Condition]::TrueCondition
)

$agyWin = $null
$bestScore = -1
foreach ($el in $topChildren) {
    try {
        $hwndVal = $el.Current.NativeWindowHandle
        if ($hwndVal -eq 0) { continue }
        $proc = Get-Process -Id $el.Current.ProcessId -ErrorAction SilentlyContinue
        if ($null -eq $proc -or $proc.ProcessName -ne 'Antigravity') { continue }
        $score = 10
        $wName = [string]$el.Current.Name
        if ($wName -match 'Antigravity') { $score += 20 }
        if ($targetTitle.Length -ge 3 -and $wName.IndexOf($targetTitle.Substring(0, [Math]::Min(10, $targetTitle.Length)), [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $score += 60
        }
        $curDocCid = Get-ActiveCid $el
        if ($curDocCid -eq $targetCid) {
            $agyWin = $el
            break
        }
        if ($score -gt $bestScore) {
            $bestScore = $score
            $agyWin = $el
        }
    } catch {}
}

if ($null -eq $agyWin) {
    Write-Output "ERR:未检测到打开的 Antigravity 桌面端窗口"
    exit 0
}

$hwnd = [IntPtr]$agyWin.Current.NativeWindowHandle
$winPid = $agyWin.Current.ProcessId
if ([AgyWin32]::IsIconic($hwnd)) {
    [AgyWin32]::ShowWindow($hwnd, 9) | Out-Null
    Start-Sleep -Milliseconds 220
}
try {
    $wshell = New-Object -ComObject WScript.Shell
    $wshell.AppActivate($winPid) | Out-Null
} catch {}
# Nudge Alt key state legally so Windows ForegroundLock permits bringing user's own IDE window to front
[AgyWin32]::keybd_event(0x12, 0, 0, [UIntPtr]::Zero)
[AgyWin32]::keybd_event(0x12, 0, 0x0002, [UIntPtr]::Zero)
[AgyWin32]::BringWindowToTop($hwnd) | Out-Null
[AgyWin32]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 150

function Find-ConversationLink($scopeEl, $cidStr, $titleStr) {
    $linkCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Hyperlink
    )
    $links = $scopeEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $linkCond)
    $bestByTitle = $null
    foreach ($lnk in $links) {
        try {
            $vp = $null
            if ($lnk.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$vp)) {
                $href = [string]$vp.Current.Value
                if ($href -match ("/c/" + [regex]::Escape($cidStr) + "([/?#]|$)")) {
                    return $lnk
                }
            }
            if ($null -eq $bestByTitle -and $titleStr.Length -gt 0) {
                $rawName = [string]$lnk.Current.Name
                $cleanName = ($rawName -replace '\s+\d+\s*(秒|分钟|小时|天|周|个月|年).*$', '').Trim()
                if ($cleanName -eq $titleStr) {
                    $bestByTitle = $lnk
                } elseif ($cleanName.Length -ge 4) {
                    $stem = ($cleanName -replace '(\.\.\.|…)+$', '').Trim()
                    if ($stem.Length -ge 4 -and $titleStr.StartsWith($stem, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $bestByTitle = $lnk
                    } elseif ($cleanName.StartsWith($titleStr, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $bestByTitle = $lnk
                    }
                }
            }
        } catch {}
    }
    return $bestByTitle
}

function Activate-Element($el) {
    $rect = $el.Current.BoundingRectangle
    if (-not $rect.IsEmpty -and $rect.Width -gt 4 -and $rect.Height -gt 4) {
        $x = [int]($rect.Left + [Math]::Min(90, $rect.Width / 2))
        $y = [int]($rect.Top + ($rect.Height / 2))
        [AgyWin32]::ClickAt($x, $y)
        return $true
    }
    $inv = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$inv)) {
        $inv.Invoke()
        return $true
    }
    return $false
}

$activeCid = Get-ActiveCid $agyWin
if ($activeCid -ne $targetCid) {
    $navCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Custom
    )
    $sidebar = $null
    $allDesc = $agyWin.FindAll(
        [System.Windows.Automation.TreeScope]::Descendants,
        (New-Object System.Windows.Automation.PropertyCondition(
            [System.Windows.Automation.AutomationElement]::NameProperty,
            "Sidebar"
        ))
    )
    if ($allDesc.Count -gt 0) {
        $sidebar = $allDesc.Item(0)
    } else {
        $toggleBtns = $agyWin.FindAll(
            [System.Windows.Automation.TreeScope]::Descendants,
            (New-Object System.Windows.Automation.PropertyCondition(
                [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
                [System.Windows.Automation.ControlType]::Button
            ))
        )
        foreach ($b in $toggleBtns) {
            if ($b.Current.Name -match '切换侧边栏|Toggle Sidebar') {
                Activate-Element $b | Out-Null
                Start-Sleep -Milliseconds 280
                break
            }
        }
        $allDesc2 = $agyWin.FindAll(
            [System.Windows.Automation.TreeScope]::Descendants,
            (New-Object System.Windows.Automation.PropertyCondition(
                [System.Windows.Automation.AutomationElement]::NameProperty,
                "Sidebar"
            ))
        )
        if ($allDesc2.Count -gt 0) { $sidebar = $allDesc2.Item(0) }
    }

    $searchScope = if ($null -ne $sidebar) { $sidebar } else { $agyWin }
    $targetLink = Find-ConversationLink $searchScope $targetCid $targetTitle

    if ($null -eq $targetLink -and $null -ne $sidebar) {
        $sRect = $sidebar.Current.BoundingRectangle
        if (-not $sRect.IsEmpty -and $sRect.Width -gt 20 -and $sRect.Height -gt 60) {
            $sx = [int]($sRect.Left + ($sRect.Width / 2))
            $sy = [int]($sRect.Top + ($sRect.Height * 0.65))
            for ($sc = 0; $sc -lt 4; $sc++) {
                [AgyWin32]::WheelDownAt($sx, $sy)
                Start-Sleep -Milliseconds 220
                $targetLink = Find-ConversationLink $sidebar $targetCid $targetTitle
                if ($null -ne $targetLink) { break }
            }
        }
    }

    $clickedLink = $false
    if ($null -ne $targetLink) {
        $clickedLink = Activate-Element $targetLink
        for ($w = 0; $w -lt 14; $w++) {
            Start-Sleep -Milliseconds 180
            $activeCid = Get-ActiveCid $agyWin
            if ($activeCid -eq $targetCid) { break }
        }
    }

    $activeCid = Get-ActiveCid $agyWin
    $winTitleNow = [string]$agyWin.Current.Name
    $titleAligned = ($targetTitle.Length -ge 3 -and $winTitleNow.IndexOf($targetTitle.Substring(0, [Math]::Min(8, $targetTitle.Length)), [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
    if ($activeCid -ne $targetCid -and -not ($activeCid -eq "" -and ($clickedLink -or $titleAligned))) {
        Write-Output "ERR:桌面端当前未能确认切换到该会话窗口"
        exit 0
    }
}

$msgBox = Find-ChatInputBox $agyWin
if ($null -eq $msgBox) {
    Write-Output "ERR:未找到桌面端对话输入框"
    exit 0
}

$boxRect = $msgBox.Current.BoundingRectangle
if ($boxRect.IsEmpty -or $boxRect.Width -lt 30 -or $boxRect.Height -lt 10) {
    Write-Output "ERR:桌面端对话输入框当前不可见"
    exit 0
}

$clipKind = "empty"
$oldClipText = ""
$oldClipImg = $null
$oldClipFiles = $null
try {
    if ([System.Windows.Forms.Clipboard]::ContainsText()) {
        $clipKind = "text"
        $oldClipText = [System.Windows.Forms.Clipboard]::GetText()
    } elseif ([System.Windows.Forms.Clipboard]::ContainsImage()) {
        $clipKind = "image"
        $oldClipImg = [System.Windows.Forms.Clipboard]::GetImage()
    } elseif ([System.Windows.Forms.Clipboard]::ContainsFileDropList()) {
        $clipKind = "files"
        $oldClipFiles = [System.Windows.Forms.Clipboard]::GetFileDropList()
    }
} catch {}

[AgyWin32]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 40
if ([AgyWin32]::GetForegroundWindow() -ne $hwnd) {
    Write-Output "ERR:桌面窗口未处于前台焦点（可能电脑已锁屏），已安全中止投递"
    exit 0
}

$cx = [int]($boxRect.Left + [Math]::Min(120, $boxRect.Width / 2))
$cy = [int]($boxRect.Top + ($boxRect.Height / 2))
[AgyWin32]::ClickAt($cx, $cy)
Start-Sleep -Milliseconds 140

[System.Windows.Forms.Clipboard]::SetText($promptText)
$clipSeqAfterSet = [AgyWin32]::GetClipboardSequenceNumber()
Start-Sleep -Milliseconds 50

try {
    $recheckCid = Get-ActiveCid $agyWin
    if ([AgyWin32]::GetForegroundWindow() -ne $hwnd -or ($recheckCid -ne "" -and $recheckCid -ne $targetCid)) {
        Write-Output "ERR:桌面窗口焦点或目标会话发生变化，已安全中止投递"
        exit 0
    }
    [AgyWin32]::PasteAndEnter()
    Start-Sleep -Milliseconds 230
    if ([AgyWin32]::GetForegroundWindow() -ne $hwnd) {
        Write-Output "ERR:粘贴后桌面窗口失去焦点，已中止回车提交（草稿保留在输入框）"
        exit 0
    }
    [AgyWin32]::PressEnter()
    Start-Sleep -Milliseconds 180
} finally {
    try {
        if ([AgyWin32]::GetClipboardSequenceNumber() -eq $clipSeqAfterSet) {
            if ($clipKind -eq "text") { [System.Windows.Forms.Clipboard]::SetText($oldClipText) }
            elseif ($clipKind -eq "image" -and $null -ne $oldClipImg) { [System.Windows.Forms.Clipboard]::SetImage($oldClipImg) }
            elseif ($clipKind -eq "files" -and $null -ne $oldClipFiles) { [System.Windows.Forms.Clipboard]::SetFileDropList($oldClipFiles) }
            else { [System.Windows.Forms.Clipboard]::Clear() }
        }
    } catch {}
}

Write-Output "OK:已投递至电脑端 Antigravity 窗口"
"""

    env = os.environ.copy()
    env["AGY_TARGET_CID"] = cid
    env["AGY_TARGET_TITLE"] = (title or "").strip()
    env["AGY_PROMPT_B64"] = base64.b64encode((prompt or "").encode("utf-8")).decode("ascii")

    with _DESKTOP_UIA_LOCK:
        try:
            res = _run_powershell_script(ps_script, env=env, timeout=16, sta=True)
            lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
            for ln in reversed(lines):
                if ln.startswith("OK:"):
                    return (True, ln.removeprefix("OK:").strip())
                if ln.startswith("ERR:"):
                    return (False, ln.removeprefix("ERR:").strip())
            err_tail = (res.stderr or "").strip()[:160]
            return (False, f"桌面窗口投递未返回确认 {err_tail}".strip())
        except Exception as exc:
            return (False, f"桌面窗口投递异常：{exc}")


def cancel_antigravity_ide_window_turn(conversation_id: str) -> bool:
    """Click the Stop/Cancel button in the open PC Antigravity IDE window if matching `conversation_id`."""
    if sys.platform != "win32" or not (conversation_id or "").strip():
        return False

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AgyStopWin32 {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
    public static void ClickAt(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(30);
        mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
    }
}
"@
[AgyStopWin32]::SetProcessDPIAware() | Out-Null
$cid = $env:AGY_TARGET_CID
$root = [System.Windows.Automation.AutomationElement]::RootElement
foreach ($el in $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
    try {
        if ($el.Current.NativeWindowHandle -eq 0) { continue }
        $p = Get-Process -Id $el.Current.ProcessId -ErrorAction SilentlyContinue
        if ($null -eq $p -or $p.ProcessName -ne 'Antigravity') { continue }
        $docs = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Document)))
        $matched = $false
        foreach ($d in $docs) {
            try {
                $vp = $d.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
                if ([string]$vp.Current.Value -match ("/c/" + [regex]::Escape($cid))) { $matched = $true; break }
            } catch {}
        }
        if (-not $matched) { continue }
        $btns = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)))
        foreach ($b in $btns) {
            if ($b.Current.Name -match '取消|停止|Stop|Cancel') {
                $r = $b.Current.BoundingRectangle
                if (-not $r.IsEmpty -and $r.Width -gt 6) {
                    [AgyStopWin32]::SetForegroundWindow([IntPtr]$el.Current.NativeWindowHandle) | Out-Null
                    [AgyStopWin32]::ClickAt([int]($r.Left + $r.Width / 2), [int]($r.Top + $r.Height / 2))
                    Write-Output "STOPPED"
                    exit 0
                }
            }
        }
    } catch {}
}
"""
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    env = sanitized_subprocess_env()
    env["AGY_TARGET_CID"] = conversation_id.strip()
    with _DESKTOP_UIA_LOCK:
        try:
            res = subprocess.run(
                ["powershell.exe", "-Sta", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
                creationflags=CREATE_NO_WINDOW,
            )
            return "STOPPED" in (res.stdout or "")
        except Exception:
            return False


def _normalize_workspace_target(workspace: str = "") -> tuple[str, str]:
    raw = str(workspace or "").strip()
    if not raw:
        return ("", "")
    try:
        resolved = str(Path(raw).expanduser().resolve())
    except OSError:
        resolved = os.path.abspath(raw)
    name = Path(resolved).name.strip() or resolved
    return (resolved, name)


def open_new_antigravity_ide_chat_window(workspace: str = "") -> tuple[bool, str]:
    """Click `+ 新建会话` (`New Conversation`) in the matching open PC Antigravity Desktop window."""
    if sys.platform != "win32":
        return (False, "仅支持 Windows 桌面窗口操作")

    ws_full, ws_name = _normalize_workspace_target(workspace)
    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AgyNewWin32 {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
    public static void ClickAt(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(35);
        mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
    }
}
"@
[AgyNewWin32]::SetProcessDPIAware() | Out-Null

$targetWsFull = ""
$targetWsName = ""
try {
    if ($env:AGY_TARGET_WS_B64) { $targetWsFull = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:AGY_TARGET_WS_B64)) }
    if ($env:AGY_TARGET_WS_NAME_B64) { $targetWsName = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:AGY_TARGET_WS_NAME_B64)) }
} catch {}

$agyPids = @{}
foreach ($ap in (Get-Process -Name 'Antigravity' -ErrorAction SilentlyContinue)) {
    $agyPids[[int]$ap.Id] = $true
}
if ($agyPids.Count -eq 0) {
    Write-Output "ERR:未检测到打开的 Antigravity 桌面窗口"
    exit 0
}

$root = [System.Windows.Automation.AutomationElement]::RootElement
$agyWin = $null
$openedTitles = @()
foreach ($el in $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
    try {
        if ($el.Current.NativeWindowHandle -eq 0) { continue }
        if (-not $agyPids.ContainsKey([int]$el.Current.ProcessId)) { continue }
        $wTitle = [string]$el.Current.Name
        if ($wTitle -ne "") { $openedTitles += $wTitle }
        if ($targetWsName -ne "") {
            $escName = [Regex]::Escape($targetWsName)
            $segRe = "(?i)(?:^|[\s\-\u2014\u2013\|:：/\\])$escName(?:$|[\s\-\u2014\u2013\|:：])"
            $fullMatch = ($targetWsFull -ne "" -and $wTitle.IndexOf($targetWsFull, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
            if (($wTitle -match $segRe) -or $fullMatch) {
                $agyWin = $el
                break
            }
        } else {
            $agyWin = $el
            if ($wTitle -match 'Antigravity') { break }
        }
    } catch {}
}
if ($null -eq $agyWin) {
    if ($targetWsName -ne "") {
        $openedDesc = if ($openedTitles.Count -gt 0) { ($openedTitles -join " / ") } else { "无" }
        Write-Output "ERR:电脑端未检测到工作区为「$targetWsName」的 Antigravity 窗口（当前已打开：$openedDesc），已拦截以防误投至其他项目"
    } else {
        Write-Output "ERR:未检测到打开的 Antigravity 桌面窗口"
    }
    exit 0
}

$hwnd = [IntPtr]$agyWin.Current.NativeWindowHandle
if ([AgyNewWin32]::IsIconic($hwnd)) {
    [AgyNewWin32]::ShowWindow($hwnd, 9) | Out-Null
    Start-Sleep -Milliseconds 140
}
try { (New-Object -ComObject WScript.Shell).AppActivate($agyWin.Current.ProcessId) | Out-Null } catch {}
[AgyNewWin32]::BringWindowToTop($hwnd) | Out-Null
[AgyNewWin32]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 80

function Activate-El($el) {
    $r = $el.Current.BoundingRectangle
    if (-not $r.IsEmpty -and $r.Width -gt 4 -and $r.Height -gt 4) {
        [AgyNewWin32]::ClickAt([int]($r.Left + [Math]::Min(80, $r.Width / 2)), [int]($r.Top + $r.Height / 2))
        return $true
    }
    $inv = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$inv)) {
        $inv.Invoke()
        return $true
    }
    return $false
}

$sidebarDesc = $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, "Sidebar")))
if ($sidebarDesc.Count -eq 0) {
    $btns = $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)))
    foreach ($b in $btns) {
        if ($b.Current.Name -match '切换侧边栏|Toggle Sidebar') {
            Activate-El $b | Out-Null
            Start-Sleep -Milliseconds 180
            break
        }
    }
}

$orCond = New-Object System.Windows.Automation.OrCondition(
    (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
    (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Hyperlink))
)
$candidates = $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, $orCond)
$newBtn = $null
foreach ($c in $candidates) {
    $nm = [string]$c.Current.Name
    if ($nm -match '新建会话|新建对话|New Conversation|New Chat') {
        $newBtn = $c
        break
    }
}

if ($null -eq $newBtn) {
    Write-Output "ERR:未在桌面窗口中找到「新建会话」按钮"
    exit 0
}

Activate-El $newBtn | Out-Null
Start-Sleep -Milliseconds 120
Write-Output "OK:已在电脑端打开新对话窗口"
"""
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    run_env = sanitized_subprocess_env()
    if ws_full:
        run_env["AGY_TARGET_WS_B64"] = base64.b64encode(ws_full.encode("utf-8")).decode("ascii")
    if ws_name:
        run_env["AGY_TARGET_WS_NAME_B64"] = base64.b64encode(ws_name.encode("utf-8")).decode("ascii")
    with _DESKTOP_UIA_LOCK:
        try:
            res = subprocess.run(
                ["powershell.exe", "-Sta", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
                env=run_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=6,
                creationflags=CREATE_NO_WINDOW,
            )
            for ln in reversed([x.strip() for x in (res.stdout or "").splitlines() if x.strip()]):
                if ln.startswith("OK:"):
                    return (True, ln.removeprefix("OK:").strip())
                if ln.startswith("ERR:"):
                    return (False, ln.removeprefix("ERR:").strip())
            return (False, "打开电脑端新对话未返回确认")
        except Exception as exc:
            return (False, f"打开电脑端新对话异常：{exc}")


def create_and_send_antigravity_ide_new_chat(
    prompt: str,
    ide_store_dir: Path | None = None,
    workspace: str = "",
) -> tuple[bool, str, str]:
    """Create a brand-new conversation in the workspace-matched PC Antigravity window, submit `prompt`, and return `(ok, new_cid, note)`."""
    if sys.platform != "win32":
        return (False, "", "仅支持 Windows 桌面窗口投递")

    ws_full, ws_name = _normalize_workspace_target(workspace)
    ide_root = ide_store_dir if ide_store_dir is not None else (Path.home() / ".gemini" / "antigravity")
    brain_dir = ide_root / "brain"
    before_ids: set[str] = set()
    if brain_dir.is_dir():
        try:
            before_ids = {d.name for d in brain_dir.iterdir() if d.is_dir()}
        except OSError:
            pass

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class AgyCreateWin32 {
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);

    public static void ClickAt(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(35);
        mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
    }
    public static void PasteClip() {
        keybd_event(0x11, 0, 0, UIntPtr.Zero);
        keybd_event(0x56, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        keybd_event(0x56, 0, 0x0002, UIntPtr.Zero);
        keybd_event(0x11, 0, 0x0002, UIntPtr.Zero);
    }
    public static void PressEnter() {
        keybd_event(0x0D, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(25);
        keybd_event(0x0D, 0, 0x0002, UIntPtr.Zero);
    }
}
"@
[AgyCreateWin32]::SetProcessDPIAware() | Out-Null

$promptBytes = [Convert]::FromBase64String($env:AGY_PROMPT_B64)
$promptText = [System.Text.Encoding]::UTF8.GetString($promptBytes)
$ideBrainDir = $env:AGY_IDE_BRAIN_DIR

$targetWsFull = ""
$targetWsName = ""
try {
    if ($env:AGY_TARGET_WS_B64) { $targetWsFull = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:AGY_TARGET_WS_B64)) }
    if ($env:AGY_TARGET_WS_NAME_B64) { $targetWsName = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:AGY_TARGET_WS_NAME_B64)) }
} catch {}

$root = [System.Windows.Automation.AutomationElement]::RootElement
$agyWin = $null
$openedTitles = @()
foreach ($el in $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
    try {
        if ($el.Current.NativeWindowHandle -eq 0) { continue }
        $p = Get-Process -Id $el.Current.ProcessId -ErrorAction SilentlyContinue
        if ($null -eq $p -or $p.ProcessName -ne 'Antigravity') { continue }
        $wTitle = [string]$el.Current.Name
        if ($wTitle -ne "") { $openedTitles += $wTitle }
        if ($targetWsName -ne "") {
            $escName = [Regex]::Escape($targetWsName)
            $segRe = "(?i)(?:^|[\s\-\u2014\u2013\|:：/\\])$escName(?:$|[\s\-\u2014\u2013\|:：])"
            $fullMatch = ($targetWsFull -ne "" -and $wTitle.IndexOf($targetWsFull, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
            if (($wTitle -match $segRe) -or $fullMatch) {
                $agyWin = $el
                break
            }
        } else {
            $agyWin = $el
            if ($wTitle -match 'Antigravity') { break }
        }
    } catch {}
}
if ($null -eq $agyWin) {
    if ($targetWsName -ne "") {
        $openedDesc = if ($openedTitles.Count -gt 0) { ($openedTitles -join " / ") } else { "无" }
        Write-Output "ERR:电脑端未检测到工作区为「$targetWsName」的 Antigravity 窗口（当前已打开：$openedDesc），已拦截以防误投至其他项目"
    } else {
        Write-Output "ERR:未检测到打开的 Antigravity 桌面端窗口"
    }
    exit 0
}

$hwnd = [IntPtr]$agyWin.Current.NativeWindowHandle
if ([AgyCreateWin32]::IsIconic($hwnd)) {
    [AgyCreateWin32]::ShowWindow($hwnd, 9) | Out-Null
    Start-Sleep -Milliseconds 220
}
try { (New-Object -ComObject WScript.Shell).AppActivate($agyWin.Current.ProcessId) | Out-Null } catch {}
[AgyCreateWin32]::BringWindowToTop($hwnd) | Out-Null
[AgyCreateWin32]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 140

function Get-ActiveCid($winEl) {
    $docCond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Document
    )
    foreach ($d in $winEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $docCond)) {
        try {
            $vp = $d.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
            if ($null -ne $vp) {
                $u = [string]$vp.Current.Value
                if ($u -match '/c/([A-Za-z0-9_-]{6,80})') {
                    return $Matches[1]
                }
            }
        } catch {}
    }
    return ""
}

function Activate-El($el) {
    $r = $el.Current.BoundingRectangle
    if (-not $r.IsEmpty -and $r.Width -gt 4 -and $r.Height -gt 4) {
        [AgyCreateWin32]::ClickAt([int]($r.Left + [Math]::Min(80, $r.Width / 2)), [int]($r.Top + $r.Height / 2))
        return $true
    }
    $inv = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$inv)) {
        $inv.Invoke()
        return $true
    }
    return $false
}

$prevCid = Get-ActiveCid $agyWin
$prevHasHistory = $false
if ($prevCid -ne "" -and $ideBrainDir -ne "") {
    $prevTf = Join-Path $ideBrainDir "$prevCid\.system_generated\logs\transcript.jsonl"
    if (Test-Path -LiteralPath $prevTf) {
        try {
            if ((Get-Item -LiteralPath $prevTf).Length -gt 0) { $prevHasHistory = $true }
        } catch { $prevHasHistory = $true }
    }
}

if ($prevHasHistory) {
    $sidebarDesc = $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, "Sidebar")))
    if ($sidebarDesc.Count -eq 0) {
        $btns = $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)))
        foreach ($b in $btns) {
            if ($b.Current.Name -match '切换侧边栏|Toggle Sidebar') {
                Activate-El $b | Out-Null
                Start-Sleep -Milliseconds 260
                break
            }
        }
    }
    $orCond = New-Object System.Windows.Automation.OrCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Hyperlink))
    )
    $newBtn = $null
    foreach ($c in $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, $orCond)) {
        if ([string]$c.Current.Name -match '新建会话|新建对话|New Conversation|New Chat') {
            $newBtn = $c
            break
        }
    }
    if ($null -eq $newBtn) {
        Write-Output "ERR:未找到桌面窗口「新建会话」按钮"
        exit 0
    }
    Activate-El $newBtn | Out-Null
    for ($i = 0; $i -lt 12; $i++) {
        Start-Sleep -Milliseconds 160
        $curCid = Get-ActiveCid $agyWin
        if ($curCid -ne $prevCid) { break }
    }
    $afterClickCid = Get-ActiveCid $agyWin
    if ($afterClickCid -ne "" -and $afterClickCid -eq $prevCid) {
        Write-Output "ERR:桌面窗口未能切换到新建会话页"
        exit 0
    }
}

$msgBox = $null
$wRect2 = $agyWin.Current.BoundingRectangle
$minTop2 = if (-not $wRect2.IsEmpty) { $wRect2.Top + 88 } else { 80 }
$inRe2 = 'Message input|Ask anything|输入任何问题|询问任何问题|有问题|发送消息|输入消息|向.*提问|Prompt|Chat input|继续对话'
$exRe2 = 'Editor content|Monaco|编辑器|Search|搜索|查找|Filter|筛选|Command|命令面板|Terminal|终端|xterm'
$orCondBox = New-Object System.Windows.Automation.OrCondition(
    (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::ComboBox)),
    (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Edit))
)
foreach ($bx2 in $agyWin.FindAll([System.Windows.Automation.TreeScope]::Descendants, $orCondBox)) {
    try {
        $r2 = $bx2.Current.BoundingRectangle
        if ($r2.IsEmpty -or $r2.Width -lt 130 -or $r2.Height -lt 16 -or $r2.Top -lt $minTop2) { continue }
        $nm2 = [string]$bx2.Current.Name
        $cls2 = [string]$bx2.Current.ClassName
        if ("$nm2 $cls2" -match $exRe2) { continue }
        if ($nm2 -match $inRe2) { $msgBox = $bx2; break }
    } catch {}
}
if ($null -eq $msgBox) {
    Write-Output "ERR:未找到新建会话输入框"
    exit 0
}
$boxRect = $msgBox.Current.BoundingRectangle
if ($boxRect.IsEmpty -or $boxRect.Width -lt 30 -or $boxRect.Height -lt 10) {
    Write-Output "ERR:新建会话输入框不可见"
    exit 0
}

$clipKind = "empty"
$oldClipText = ""
$oldClipImg = $null
$oldClipFiles = $null
try {
    if ([System.Windows.Forms.Clipboard]::ContainsText()) {
        $clipKind = "text"
        $oldClipText = [System.Windows.Forms.Clipboard]::GetText()
    } elseif ([System.Windows.Forms.Clipboard]::ContainsImage()) {
        $clipKind = "image"
        $oldClipImg = [System.Windows.Forms.Clipboard]::GetImage()
    } elseif ([System.Windows.Forms.Clipboard]::ContainsFileDropList()) {
        $clipKind = "files"
        $oldClipFiles = [System.Windows.Forms.Clipboard]::GetFileDropList()
    }
} catch {}

[AgyCreateWin32]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 40
if ([AgyCreateWin32]::GetForegroundWindow() -ne $hwnd) {
    Write-Output "ERR:桌面窗口未处于前台焦点，已安全中止新建投递"
    exit 0
}

[AgyCreateWin32]::ClickAt([int]($boxRect.Left + [Math]::Min(120, $boxRect.Width / 2)), [int]($boxRect.Top + $boxRect.Height / 2))
Start-Sleep -Milliseconds 140

[System.Windows.Forms.Clipboard]::SetText($promptText)
$clipSeqAfterSet = [AgyCreateWin32]::GetClipboardSequenceNumber()
Start-Sleep -Milliseconds 50

$newCid = ""
try {
    if ([AgyCreateWin32]::GetForegroundWindow() -ne $hwnd) {
        Write-Output "ERR:桌面窗口失去焦点，已安全中止新建投递"
        exit 0
    }
    [AgyCreateWin32]::PasteClip()
    Start-Sleep -Milliseconds 230
    if ([AgyCreateWin32]::GetForegroundWindow() -ne $hwnd) {
        Write-Output "ERR:粘贴后桌面窗口失去焦点，已中止回车提交（草稿保留在输入框）"
        exit 0
    }
    [AgyCreateWin32]::PressEnter()

    for ($w = 0; $w -lt 22; $w++) {
        Start-Sleep -Milliseconds 180
        $cand = Get-ActiveCid $agyWin
        if ($cand -ne "" -and ((-not $prevHasHistory) -or ($cand -ne $prevCid))) {
            $newCid = $cand
            break
        }
    }
} finally {
    try {
        if ([AgyCreateWin32]::GetClipboardSequenceNumber() -eq $clipSeqAfterSet) {
            if ($clipKind -eq "text") { [System.Windows.Forms.Clipboard]::SetText($oldClipText) }
            elseif ($clipKind -eq "image" -and $null -ne $oldClipImg) { [System.Windows.Forms.Clipboard]::SetImage($oldClipImg) }
            elseif ($clipKind -eq "files" -and $null -ne $oldClipFiles) { [System.Windows.Forms.Clipboard]::SetFileDropList($oldClipFiles) }
            else { [System.Windows.Forms.Clipboard]::Clear() }
        }
    } catch {}
}

Write-Output "OK:$newCid"
"""
    env = os.environ.copy()
    env["AGY_PROMPT_B64"] = base64.b64encode((prompt or "").encode("utf-8")).decode("ascii")
    env["AGY_IDE_BRAIN_DIR"] = str(brain_dir)
    if ws_full:
        env["AGY_TARGET_WS_B64"] = base64.b64encode(ws_full.encode("utf-8")).decode("ascii")
    if ws_name:
        env["AGY_TARGET_WS_NAME_B64"] = base64.b64encode(ws_name.encode("utf-8")).decode("ascii")

    with _DESKTOP_UIA_LOCK:
        try:
            res = _run_powershell_script(ps_script, env=env, timeout=18, sta=True)
            ok_matched = False
            new_cid = ""
            for ln in reversed([x.strip() for x in (res.stdout or "").splitlines() if x.strip()]):
                if ln.startswith("OK:"):
                    ok_matched = True
                    new_cid = ln.removeprefix("OK:").strip()
                    break
                if ln.startswith("ERR:"):
                    return (False, "", ln.removeprefix("ERR:").strip())

            if not ok_matched:
                return (False, "", "新建桌面会话未返回确认")

            # Fallback: only accept an unambiguous single newly created brain/<uuid> directory
            if not new_cid and brain_dir.is_dir():
                for _ in range(10):
                    time.sleep(0.45)
                    try:
                        candidates = [
                            d
                            for d in brain_dir.iterdir()
                            if d.is_dir() and d.name != "tempmediaStorage" and d.name not in before_ids
                        ]
                        if len(candidates) == 1:
                            new_cid = candidates[0].name
                            break
                        if len(candidates) > 1:
                            break
                    except OSError:
                        pass

            if not new_cid:
                return (False, "", "未能唯一定位新建桌面会话 ID，请点击同步刷新")

            return (True, new_cid, "已在电脑端新建 Antigravity 会话并发送")
        except Exception as exc:
            return (False, "", f"新建桌面会话异常：{exc}")


def inspect_antigravity_ide_actions(conversation_id: str = "") -> list[dict[str, Any]]:
    """Read-only scan of open Antigravity IDE windows for pending confirmation buttons + bounded card context.

    Does NOT issue any auto-click token (enforces Branch B safety).
    Marks detections as `verified: False` when conversation ID or confirmation context cannot be confirmed.
    """
    if sys.platform != "win32":
        return []

    ps_script = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$reqCid = $env:AGY_REQ_CID
$exactAllow = @(
    'proceed', 'accept', 'accept all', 'allow', 'allow once', 'approve',
    'run', 'run command', 'continue', 'retry', 'confirm',
    '继续', '接受', '全部接受', '允许', '仅允许一次', '同意', '运行', '执行', '重试', '确认'
)

$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$root = [System.Windows.Automation.AutomationElement]::RootElement
$found = @()
foreach ($el in $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
    try {
        $hwnd = [long]$el.Current.NativeWindowHandle
        if ($hwnd -eq 0) { continue }
        $p = Get-Process -Id $el.Current.ProcessId -ErrorAction SilentlyContinue
        if ($null -eq $p -or $p.ProcessName -ne 'Antigravity') { continue }

        $activeCid = ""
        $docCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Document)
        foreach ($d in $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, $docCond)) {
            try {
                $vp = $d.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
                if ($null -ne $vp -and ([string]$vp.Current.Value -match '/c/([A-Za-z0-9_-]{6,80})')) {
                    $activeCid = $Matches[1]
                    break
                }
            } catch {}
        }
        if ($reqCid -ne "" -and $activeCid -ne "" -and $activeCid -ne $reqCid) { continue }

        $btnCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
        foreach ($b in $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, $btnCond)) {
            try {
                if (-not $b.Current.IsEnabled -or $b.Current.IsOffscreen) { continue }
                $invCheck = $null
                if (-not $b.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$invCheck)) { continue }
                $nm = ([string]$b.Current.Name).Trim()
                if ($exactAllow -notcontains $nm.ToLowerInvariant()) { continue }
                $r = $b.Current.BoundingRectangle
                if ($r.IsEmpty -or $r.Width -lt 18 -or $r.Height -lt 14) { continue }

                # Collect bounded context text from ancestor card container (up to 6 levels, 400 chars)
                $ctxParts = New-Object System.Collections.Generic.List[string]
                $container = $b
                for ($depth = 0; $depth -lt 5; $depth++) {
                    $par = $walker.GetParent($container)
                    if ($null -eq $par -or [long]$par.Current.NativeWindowHandle -eq $hwnd) { break }
                    $container = $par
                    $pr = $container.Current.BoundingRectangle
                    if (-not $pr.IsEmpty -and $pr.Height -ge 72 -and $pr.Width -ge 180) { break }
                }
                if ($null -ne $container) {
                    $txtCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Text)
                    foreach ($tNode in $container.FindAll([System.Windows.Automation.TreeScope]::Descendants, $txtCond)) {
                        $tStr = ([string]$tNode.Current.Name).Trim()
                        if ($tStr -and $tStr -ne $nm -and $ctxParts.Count -lt 12) {
                            $ctxParts.Add($tStr)
                        }
                    }
                }
                $rawCtx = ($ctxParts -join ' · ')
                $isTrunc = $false
                if ($rawCtx.Length -gt 400) {
                    $rawCtx = $rawCtx.Substring(0, 400)
                    $isTrunc = $true
                }

                $found += [PSCustomObject]@{
                    hwnd = $hwnd
                    cid  = $activeCid
                    label = $nm
                    context_summary = $rawCtx
                    truncated = $isTrunc
                }
                if ($found.Count -ge 6) { break }
            } catch {}
        }
    } catch {}
}
ConvertTo-Json -InputObject @($found) -Compress
"""
    req_cid = (conversation_id or "").strip()
    env = os.environ.copy()
    env["AGY_REQ_CID"] = req_cid

    try:
        res = _run_powershell_script(ps_script, env=env, timeout=6, sta=True)
        raw = (res.stdout or "").strip()
        if not raw or raw == "null":
            return []
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            parsed = [parsed]
        if not isinstance(parsed, list):
            return []

        out: list[dict[str, Any]] = []
        for item in parsed[:6]:
            if not isinstance(item, dict):
                continue
            hwnd = int(item.get("hwnd") or 0)
            label = str(item.get("label") or "").strip()
            cid = str(item.get("cid") or "").strip()
            ctx = str(item.get("context_summary") or "").strip()
            trunc = bool(item.get("truncated"))
            if not hwnd or not label:
                continue

            # Strict fail-closed verification flags
            verified = True
            reason = ""
            if not cid or (req_cid and cid != req_cid):
                verified = False
                reason = "unverified_window"
            elif not ctx:
                verified = False
                reason = "missing_context"
            elif trunc:
                verified = False
                reason = "context_truncated"

            ekey = hashlib.sha256(f"{hwnd}|{cid}|{label}|{ctx[:160]}".encode("utf-8")).hexdigest()[:16]
            out.append(
                {
                    "hwnd": hwnd,
                    "conversation_id": cid,
                    "label": label,
                    "context_summary": ctx,
                    "truncated": trunc,
                    "verified": verified,
                    "reason": reason,
                    "mode": "manual_screen_only",
                    "event_key": ekey,
                }
            )
        return out
    except Exception as exc:
        logger.debug("inspect_antigravity_ide_actions failed: %s", exc)
        return []


def invoke_antigravity_ide_action(action_token: str) -> tuple[bool, str]:
    """Branch B safety policy: Stayy disables blind token-based button invocation."""
    _ = action_token
    return (
        False,
        "为防连续同文审批弹窗替身误触，Stayy 已禁用盲点自动放行，请使用 3.2× 放大镜看屏手动点击。",
    )

