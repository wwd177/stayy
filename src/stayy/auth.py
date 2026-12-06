"""Unified authentication, persistent epoch/session revocation, pairing codes, media tickets, and admin ACL helpers."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import stat
import subprocess
import sys
import threading
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

_WIN32_OWNER_SID_CACHE: str | None = None
_WIN32_OWNER_SID_LOCK = threading.Lock()
_WIN32_ADV_BIND_LOCK = threading.Lock()
_WIN32_ADV_API: tuple[Any, Any] | None = None
_SDDL_ACE_RE = re.compile(r"\(([^()]*)\)")
_ENV_EXPORT_PREFIX_RE = re.compile(r"^export\s+")


class _PostReplaceError(OSError):
    """Internal marker indicating an error occurred AFTER `os.replace` committed the target file."""


if sys.platform == "win32":
    from ctypes import wintypes as _wintypes

    class _WIN32_SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", _wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", _wintypes.BOOL),
        ]

    class _WIN32_BY_HANDLE_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", _wintypes.DWORD),
            ("ftCreationTime", _wintypes.FILETIME),
            ("ftLastAccessTime", _wintypes.FILETIME),
            ("ftLastWriteTime", _wintypes.FILETIME),
            ("dwVolumeSerialNumber", _wintypes.DWORD),
            ("nFileSizeHigh", _wintypes.DWORD),
            ("nFileSizeLow", _wintypes.DWORD),
            ("nNumberOfLinks", _wintypes.DWORD),
            ("nFileIndexHigh", _wintypes.DWORD),
            ("nFileIndexLow", _wintypes.DWORD),
        ]
else:
    _WIN32_SECURITY_ATTRIBUTES = Any  # type: ignore[misc,assignment]
    _WIN32_BY_HANDLE_FILE_INFO = Any  # type: ignore[misc,assignment]


def _ct_eq(a: str, b: str) -> bool:
    """Constant-time UTF-8 comparison that safely rejects non-string or lone-surrogate inputs."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    try:
        a_bytes = a.encode("utf-8")
        b_bytes = b.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return hmac.compare_digest(a_bytes, b_bytes)


def _clean_label(raw: str, max_len: int = 48) -> str:
    chars = []
    for ch in str(raw or ""):
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            continue
        chars.append(ch)
    return "".join(chars).strip()[:max_len]


def parse_device_label(user_agent: str) -> str:
    """Extract a short, redacted device/browser label without storing full raw User-Agent strings."""
    ua = (user_agent or "").strip()
    if not ua:
        return "Unknown"
    low = ua.lower()

    if "iphone" in low:
        os_name = "iPhone"
    elif "ipad" in low:
        os_name = "iPad"
    elif "android" in low:
        os_name = "Android"
    elif "windows" in low:
        os_name = "Windows"
    elif "macintosh" in low or "mac os x" in low:
        os_name = "macOS"
    elif "linux" in low:
        os_name = "Linux"
    else:
        os_name = ""

    if "edg/" in low or "edgios/" in low or "edge" in low:
        br = "Edge"
    elif "crios/" in low or "chrome/" in low:
        br = "Chrome"
    elif "fxios/" in low or "firefox/" in low:
        br = "Firefox"
    elif "safari/" in low and "chrome/" not in low and "crios/" not in low:
        br = "Safari"
    elif "curl/" in low or "python" in low or "websockets" in low:
        return "CLI/Client"
    else:
        br = ""

    if os_name and br:
        return f"{os_name} {br}"
    if os_name:
        return os_name
    if br:
        return br
    return "Browser"


def _get_win32_security_apis() -> tuple[Any, Any]:
    global _WIN32_ADV_API
    if _WIN32_ADV_API is not None:
        return _WIN32_ADV_API
    with _WIN32_ADV_BIND_LOCK:
        if _WIN32_ADV_API is not None:
            return _WIN32_ADV_API
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        adv = ctypes.WinDLL("advapi32", use_last_error=True)

        k32.GetCurrentProcess.argtypes = []
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(_WIN32_SECURITY_ATTRIBUTES),
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.GetFileInformationByHandle.restype = wintypes.BOOL
        k32.GetFileType.argtypes = [wintypes.HANDLE]
        k32.GetFileType.restype = wintypes.DWORD

        adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        adv.OpenProcessToken.restype = wintypes.BOOL
        adv.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        adv.GetTokenInformation.restype = wintypes.BOOL
        adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        adv.ConvertSidToStringSidW.restype = wintypes.BOOL
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG),
        ]
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
        adv.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        adv.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        adv.SetNamedSecurityInfoW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        adv.SetNamedSecurityInfoW.restype = wintypes.DWORD
        adv.GetNamedSecurityInfoW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        adv.GetNamedSecurityInfoW.restype = wintypes.DWORD
        adv.GetSecurityInfo.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        adv.GetSecurityInfo.restype = wintypes.DWORD
        adv.SetSecurityInfo.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        adv.SetSecurityInfo.restype = wintypes.DWORD
        adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG),
        ]
        adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL

        _WIN32_ADV_API = (k32, adv)
        return _WIN32_ADV_API


def _get_current_user_sid_win32() -> str:
    global _WIN32_OWNER_SID_CACHE
    if _WIN32_OWNER_SID_CACHE:
        return _WIN32_OWNER_SID_CACHE
    with _WIN32_OWNER_SID_LOCK:
        if _WIN32_OWNER_SID_CACHE:
            return _WIN32_OWNER_SID_CACHE
        from ctypes import wintypes

        k32, adv = _get_win32_security_apis()
        tok = wintypes.HANDLE()
        if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):
            raise OSError(f"OpenProcessToken failed: winerr={ctypes.get_last_error()}")
        sid_str_ptr = ctypes.c_void_p()
        try:
            needed = wintypes.DWORD(0)
            adv.GetTokenInformation(tok, 1, None, 0, ctypes.byref(needed))
            if needed.value <= 0:
                raise OSError(f"GetTokenInformation size failed: winerr={ctypes.get_last_error()}")
            buf = ctypes.create_string_buffer(needed.value)
            if not adv.GetTokenInformation(tok, 1, buf, needed.value, ctypes.byref(needed)):
                raise OSError(f"GetTokenInformation failed: winerr={ctypes.get_last_error()}")

            class _SID_AND_ATTR(ctypes.Structure):
                _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

            sid_ptr = _SID_AND_ATTR.from_buffer(buf).Sid
            if not sid_ptr or not adv.ConvertSidToStringSidW(sid_ptr, ctypes.byref(sid_str_ptr)):
                raise OSError(f"ConvertSidToStringSidW failed: winerr={ctypes.get_last_error()}")
            sid_text = ctypes.wstring_at(sid_str_ptr.value)
        finally:
            if sid_str_ptr.value:
                k32.LocalFree(sid_str_ptr)
            k32.CloseHandle(tok)
        _WIN32_OWNER_SID_CACHE = sid_text
        return sid_text


def _verify_sddl_owner_only(
    sddl: str, owner_sid: str, *, is_dir: bool, require_owner: bool = False
) -> tuple[bool, str]:
    text = (sddl or "").strip()
    dacl_text = text
    if text.startswith("O:"):
        d_idx = text.find("D:")
        if d_idx <= 2:
            return False, f"SDDL missing D: section after O: header: {text!r}"
        sddl_owner = text[2:d_idx].strip()
        if not sddl_owner or ":" in sddl_owner or sddl_owner != owner_sid:
            return False, f"unexpected SDDL owner ({sddl_owner}) in {text!r}"
        dacl_text = text[d_idx:]
    elif require_owner:
        return False, f"SDDL missing O: owner prefix: {text!r}"

    if not dacl_text.startswith("D:"):
        return False, f"unexpected SDDL header: {text!r}"
    first_paren = dacl_text.find("(")
    if first_paren < 0:
        return False, f"SDDL missing ACE entries: {text!r}"
    dacl_flags = dacl_text[2:first_paren].strip()
    if "P" not in dacl_flags or not set(dacl_flags).issubset({"P", "A", "I", "R"}):
        return False, f"DACL is not protected against inheritance: {text!r}"
    ace_body = dacl_text[first_paren:]
    if re.sub(r"\([^()]*\)", "", ace_body).strip():
        return False, f"malformed trailing SDDL body: {text!r}"
    aces = _SDDL_ACE_RE.findall(ace_body)
    if not aces:
        return False, f"no ACE entries parsed: {text!r}"
    for raw_ace in aces:
        parts = raw_ace.split(";")
        if len(parts) != 6:
            return False, f"malformed ACE ({raw_ace}) in {text!r}"
        ace_type, ace_flags, rights, _obj_guid, _inh_guid, acct_sid = [p.strip() for p in parts]
        if ace_type != "A":
            return False, f"disallowed non-allow ACE ({raw_ace}) in {text!r}"
        if len(ace_flags) % 2 != 0:
            return False, f"malformed ACE flags ({ace_flags}) in {text!r}"
        flag_tokens = {ace_flags[i : i + 2] for i in range(0, len(ace_flags), 2)}
        if "ID" in flag_tokens:
            return False, f"unexpected inherited ACE ({raw_ace}) in {text!r}"
        if "IO" in flag_tokens:
            return False, f"disallowed inherit-only ACE ({raw_ace}) in {text!r}"
        if acct_sid != owner_sid:
            return False, f"unexpected foreign SID ({acct_sid}) in {text!r}"
        if rights.upper() not in {"FA", "0X1F01FF"}:
            return False, f"unexpected rights ({rights}) in {text!r}"
        if is_dir and not {"OI", "CI"}.issubset(flag_tokens):
            return False, f"directory ACE missing OI/CI ({ace_flags}) in {text!r}"
    return True, owner_sid


def _verify_stat_owner_only(st: os.stat_result, expected_mode: int, label: str) -> tuple[bool, str]:
    actual_mode = stat.S_IMODE(st.st_mode)
    if actual_mode != expected_mode:
        return False, f"unexpected POSIX mode {oct(actual_mode)} on {label}"
    getuid = getattr(os, "getuid", None)
    if callable(getuid) and st.st_uid != getuid():
        return False, f"unexpected POSIX uid {st.st_uid} on {label}"
    return True, f"mode {oct(expected_mode)}"


def _query_win32_security_sddl(
    target: Path | int,
    *,
    is_handle: bool,
    include_dacl: bool,
) -> tuple[bool, str, str, str]:
    """Query Win32 owner SID (and optionally SDDL with DACL) on a file/dir handle or path."""
    try:
        from ctypes import wintypes

        k32, adv = _get_win32_security_apis()
        sec_info = 0x00000001 | (0x00000004 if include_dacl else 0)
        owner_ptr = ctypes.c_void_p()
        dacl_ptr = ctypes.c_void_p()
        sd_ptr = ctypes.c_void_p()
        dacl_ref = ctypes.byref(dacl_ptr) if include_dacl else None
        if is_handle:
            import msvcrt

            os_h = wintypes.HANDLE(msvcrt.get_osfhandle(int(target)))
            rc = int(
                adv.GetSecurityInfo(
                    os_h,
                    1,
                    sec_info,
                    ctypes.byref(owner_ptr),
                    None,
                    dacl_ref,
                    None,
                    ctypes.byref(sd_ptr),
                )
            )
        else:
            rc = int(
                adv.GetNamedSecurityInfoW(
                    str(target),
                    1,
                    sec_info,
                    ctypes.byref(owner_ptr),
                    None,
                    dacl_ref,
                    None,
                    ctypes.byref(sd_ptr),
                )
            )
        if rc != 0:
            return (
                False,
                "",
                "",
                f"{'GetSecurityInfo' if is_handle else 'GetNamedSecurityInfoW'} failed: winerr={rc}",
            )
        owner_str_ptr = ctypes.c_void_p()
        sddl_ptr = ctypes.c_void_p()
        sddl = ""
        try:
            if not sd_ptr.value or not owner_ptr.value or (include_dacl and not dacl_ptr.value):
                return False, "", "", "empty security descriptor, owner, or NULL DACL returned"
            if not adv.ConvertSidToStringSidW(owner_ptr, ctypes.byref(owner_str_ptr)):
                return False, "", "", f"ConvertSidToStringSidW(owner) failed: winerr={ctypes.get_last_error()}"
            actual_owner_sid = ctypes.wstring_at(owner_str_ptr.value)
            if include_dacl:
                if not adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd_ptr,
                    1,
                    sec_info,
                    ctypes.byref(sddl_ptr),
                    None,
                ):
                    return (
                        False,
                        "",
                        "",
                        f"ConvertSecurityDescriptorToStringSecurityDescriptorW failed: winerr={ctypes.get_last_error()}",
                    )
                sddl = ctypes.wstring_at(sddl_ptr.value)
        finally:
            if owner_str_ptr.value:
                k32.LocalFree(owner_str_ptr)
            if sddl_ptr.value:
                k32.LocalFree(sddl_ptr)
            if sd_ptr.value:
                k32.LocalFree(sd_ptr)
        return True, actual_owner_sid, sddl, ""
    except Exception as exc:
        return False, "", "", str(exc)


def _verify_owner_only_win32(
    target: Path | int,
    *,
    is_handle: bool,
    expected_owner_sid: str | None = None,
) -> tuple[bool, str]:
    """Verify Win32 object owner matches current user BEFORE any DACL mutation."""
    try:
        owner_sid = expected_owner_sid or _get_current_user_sid_win32()
    except Exception as exc:
        return False, str(exc)
    ok_q, actual_owner_sid, _sddl, err_q = _query_win32_security_sddl(
        target, is_handle=is_handle, include_dacl=False
    )
    if not ok_q:
        return False, err_q
    if actual_owner_sid != owner_sid:
        return False, f"unexpected object owner SID ({actual_owner_sid}) vs current ({owner_sid})"
    return True, owner_sid


def _verify_acl_target_win32(target: Path | int, *, is_dir: bool, is_handle: bool) -> tuple[bool, str]:
    try:
        owner_sid = _get_current_user_sid_win32()
    except Exception as exc:
        return False, str(exc)
    ok_q, actual_owner_sid, sddl, err_q = _query_win32_security_sddl(
        target, is_handle=is_handle, include_dacl=True
    )
    if not ok_q:
        return False, err_q
    if actual_owner_sid != owner_sid:
        return False, f"unexpected object owner SID ({actual_owner_sid}) vs current ({owner_sid})"
    return _verify_sddl_owner_only(sddl, owner_sid, is_dir=is_dir, require_owner=True)


def _set_win32_dacl_target(target: Path | int, *, is_dir: bool, is_handle: bool) -> tuple[bool, str]:
    try:
        from ctypes import wintypes

        k32, adv = _get_win32_security_apis()
        owner_sid = _get_current_user_sid_win32()
        # Verify owner on the same handle/target BEFORE writing a new DACL so foreign-owned
        # objects with WRITE_DAC never have their existing permissions clobbered on rejection.
        ok_owner, owner_err = _verify_owner_only_win32(
            target, is_handle=is_handle, expected_owner_sid=owner_sid
        )
        if not ok_owner:
            return False, owner_err
        sddl_in = f"D:P(A;OICI;FA;;;{owner_sid})" if is_dir else f"D:P(A;;FA;;;{owner_sid})"
        sd_ptr = ctypes.c_void_p()
        if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_in,
            1,
            ctypes.byref(sd_ptr),
            None,
        ):
            return False, f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed: winerr={ctypes.get_last_error()}"
        try:
            dacl_present = wintypes.BOOL()
            dacl_ptr = ctypes.c_void_p()
            dacl_defaulted = wintypes.BOOL()
            if not adv.GetSecurityDescriptorDacl(
                sd_ptr,
                ctypes.byref(dacl_present),
                ctypes.byref(dacl_ptr),
                ctypes.byref(dacl_defaulted),
            ):
                return False, f"GetSecurityDescriptorDacl failed: winerr={ctypes.get_last_error()}"
            if not dacl_present.value or not dacl_ptr.value:
                return False, "constructed security descriptor has no DACL"
            if is_handle:
                import msvcrt

                os_h = wintypes.HANDLE(msvcrt.get_osfhandle(int(target)))
                rc = int(adv.SetSecurityInfo(os_h, 1, 0x00000004 | 0x80000000, None, None, dacl_ptr, None))
                if rc != 0:
                    return False, f"SetSecurityInfo failed: winerr={rc}"
            else:
                rc = int(adv.SetNamedSecurityInfoW(str(target), 1, 0x00000004 | 0x80000000, None, None, dacl_ptr, None))
                if rc != 0:
                    return False, f"SetNamedSecurityInfoW failed: winerr={rc}"
        finally:
            if sd_ptr.value:
                k32.LocalFree(sd_ptr)
        return _verify_acl_target_win32(target, is_dir=is_dir, is_handle=is_handle)
    except Exception as exc:
        return False, str(exc)


def _apply_win32_dacl(path: Path, *, is_dir: bool) -> tuple[bool, str]:
    return _set_win32_dacl_target(path, is_dir=is_dir, is_handle=False)


def _apply_win32_dacl_to_handle(fd: int, *, is_dir: bool) -> tuple[bool, str]:
    return _set_win32_dacl_target(fd, is_dir=is_dir, is_handle=True)


def verify_file_acl_current_user(path: Path) -> tuple[bool, str]:
    """Read back and verify `path` DACL/POSIX mode permits ONLY the current user."""
    if sys.platform != "win32":
        try:
            return _verify_stat_owner_only(path.stat(), 0o600, str(path))
        except OSError as exc:
            return False, str(exc)
    return _verify_acl_target_win32(path, is_dir=False, is_handle=False)


def verify_handle_acl_current_user(fd: int) -> tuple[bool, str]:
    """Read back and verify DACL/POSIX mode directly on an open file descriptor `fd`."""
    if sys.platform != "win32":
        try:
            return _verify_stat_owner_only(os.fstat(fd), 0o600, f"fd={fd}")
        except OSError as exc:
            return False, str(exc)
    return _verify_acl_target_win32(fd, is_dir=False, is_handle=True)


def restrict_file_to_current_user(path: Path) -> tuple[bool, str]:
    """Open `path` no-follow on a file handle, apply current-user-only ACL, and verify readback on the handle."""
    if _lstat_file_state(path) != "regular":
        return False, f"Refusing symlink or non-regular file ({path})"
    if sys.platform != "win32":
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        if not o_nofollow:
            return False, f"POSIX O_NOFOLLOW unsupported on platform; refusing file ACL operation ({path})"
        flags = os.O_RDONLY | o_nofollow
        try:
            fd = os.open(str(path), flags)
        except OSError as exc:
            return False, str(exc)
        try:
            st_fd = os.fstat(fd)
            if not stat.S_ISREG(st_fd.st_mode):
                return False, f"Opened path is not a regular file ({path})"
            os.fchmod(fd, 0o600)
            return _verify_stat_owner_only(os.fstat(fd), 0o600, str(path))
        except OSError as exc:
            return False, str(exc)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    import msvcrt

    k32, _adv = _get_win32_security_apis()
    ctypes.set_last_error(0)
    h = k32.CreateFileW(
        str(path),
        0x00020000 | 0x00040000 | 0x00000080,  # READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES
        0x00000001 | 0x00000002 | 0x00000004,
        None,
        3,  # OPEN_EXISTING
        0x00200000,  # FILE_FLAG_OPEN_REPARSE_POINT
        None,
    )
    winerr = int(ctypes.get_last_error())
    invalid_handle = ctypes.c_void_p(-1).value
    if not h or h == invalid_handle:
        return False, f"CreateFileW failed opening file ({path}): winerr={winerr}"
    try:
        if int(k32.GetFileType(h)) != 1:  # FILE_TYPE_DISK
            raise OSError(f"Refusing non-disk Win32 file handle ({path})")
        info = _WIN32_BY_HANDLE_FILE_INFO()
        if not k32.GetFileInformationByHandle(h, ctypes.byref(info)):
            raise OSError(f"GetFileInformationByHandle failed ({path}): winerr={ctypes.get_last_error()}")
        if int(info.dwFileAttributes) & (0x0400 | 0x0010):
            raise OSError(f"Refusing Win32 reparse point or directory handle ({path})")
        fd = msvcrt.open_osfhandle(int(h), os.O_RDONLY)
    except Exception as exc:
        k32.CloseHandle(h)
        return False, str(exc)
    try:
        return _apply_win32_dacl_to_handle(fd, is_dir=False)
    except OSError as exc:
        return False, str(exc)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _is_reparse_or_link(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x0400)


def _lstat_dir_state(path: Path) -> str:
    """Inspect directory path via `os.lstat` without following symlinks or Win32 reparse points: `'missing'`, `'dir'`, or `'invalid'`."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "invalid"
    if _is_reparse_or_link(st) or not stat.S_ISDIR(st.st_mode):
        return "invalid"
    return "dir"


def _reject_symlink_ancestors(path: Path) -> None:
    """Reject any symlink or Win32 reparse point in unresolved parent components before path resolution."""
    raw = Path(path).expanduser()
    if sys.platform == "win32" and raw.drive and not raw.root:
        raise OSError(f"Refusing Windows drive-relative path ({path})")
    parent = raw.parent
    if raw.is_absolute():
        cur = Path(raw.anchor) if raw.anchor else Path("/")
        if _lstat_dir_state(cur) == "invalid":
            raise OSError(f"Refusing symlink or reparse ancestor directory ({cur}) for {path}")
        segments = parent.parts[1:] if parent.anchor else parent.parts
    else:
        cwd = Path(os.getcwd())
        cur = Path(cwd.anchor) if cwd.anchor else Path("/")
        if _lstat_dir_state(cur) == "invalid":
            raise OSError(f"Refusing symlink or reparse ancestor directory ({cur}) for {path}")
        for cwd_part in (cwd.parts[1:] if cwd.anchor else cwd.parts):
            if cwd_part in {"", "."}:
                continue
            cur = cur / cwd_part
            if _lstat_dir_state(cur) == "invalid":
                raise OSError(f"Refusing symlink or reparse ancestor directory ({cur}) for {path}")
        segments = parent.parts

    for part in segments:
        if part in {"", "."}:
            continue
        if part == "..":
            cur = cur.parent
            if _lstat_dir_state(cur) == "invalid":
                raise OSError(f"Refusing symlink or reparse ancestor directory ({cur}) for {path}")
            continue
        cur = cur / part
        if _lstat_dir_state(cur) == "invalid":
            raise OSError(f"Refusing symlink or reparse ancestor directory ({cur}) for {path}")


def _verify_parent_dir_exclusive(dir_path: Path) -> tuple[bool, str]:
    """Verify `dir_path` is a real non-symlink directory owned exclusively by the current user."""
    if _lstat_dir_state(dir_path) != "dir":
        return False, f"Parent directory missing or invalid ({dir_path})"
    if sys.platform != "win32":
        try:
            return _verify_stat_owner_only(os.lstat(dir_path), 0o700, str(dir_path))
        except OSError as exc:
            return False, str(exc)
    return _verify_acl_target_win32(dir_path, is_dir=True, is_handle=False)


def restrict_directory_to_current_user_with_id(
    path: Path,
    *,
    base_dir: Path | None = None,
) -> tuple[bool, str, tuple[int, int] | None]:
    """Create `path` if missing, refuse symlink/reparse ancestors and leaf, set handle ACL, and return `(ok, info, (st_dev, st_ino))`.

    Security model (single-user trusted-parent assumption): ancestor link rejection is a pre-check
    over trusted single-owner parent directories after lexical expansion (`expanduser` + `abspath`,
    never `resolve`), while the leaf directory is opened no-follow (`O_NOFOLLOW | O_DIRECTORY` on POSIX,
    `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` on Win32) and verified on the handle.
    """
    try:
        raw_target = Path(path).expanduser()
        _reject_symlink_ancestors(raw_target)
    except (OSError, RuntimeError) as exc:
        return False, str(exc), None
    target = Path(os.path.abspath(str(raw_target)))
    dir_state = _lstat_dir_state(target)
    if dir_state == "invalid":
        return False, f"Refusing symlink or non-directory path ({target})", None
    try:
        _mkdir_parents_with_fsync_posix(target, base_dir=base_dir)
    except OSError as exc:
        return False, str(exc), None
    try:
        _reject_symlink_ancestors(target)
    except OSError as exc:
        return False, str(exc), None
    if _lstat_dir_state(target) != "dir":
        return False, f"Refusing symlink or non-directory path after mkdir ({target})", None
    if sys.platform != "win32":
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        if not o_nofollow:
            return False, f"POSIX O_NOFOLLOW unsupported on platform; refusing directory open ({target})", None
        flags = os.O_RDONLY | o_nofollow | getattr(os, "O_DIRECTORY", 0)
        try:
            fd = os.open(str(target), flags)
        except OSError as exc:
            return False, str(exc), None
        try:
            st_fd = os.fstat(fd)
            if not stat.S_ISDIR(st_fd.st_mode):
                return False, f"Opened path is not a directory ({target})", None
            os.fchmod(fd, 0o700)
            st_chk = os.fstat(fd)
            ok_chk, info_chk = _verify_stat_owner_only(st_chk, 0o700, str(target))
            if not ok_chk:
                return False, info_chk, None
            return True, info_chk, (int(st_chk.st_dev), int(st_chk.st_ino))
        except OSError as exc:
            return False, str(exc), None
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    import msvcrt

    k32, _adv = _get_win32_security_apis()
    ctypes.set_last_error(0)
    h = k32.CreateFileW(
        str(target),
        0x00020000 | 0x00040000,  # READ_CONTROL | WRITE_DAC
        0x00000001 | 0x00000002 | 0x00000004,
        None,
        3,  # OPEN_EXISTING
        0x02000000 | 0x00200000,  # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        None,
    )
    winerr = int(ctypes.get_last_error())
    invalid_handle = ctypes.c_void_p(-1).value
    if not h or h == invalid_handle:
        return False, f"CreateFileW failed opening directory ({target}): winerr={winerr}", None
    try:
        info = _WIN32_BY_HANDLE_FILE_INFO()
        if not k32.GetFileInformationByHandle(h, ctypes.byref(info)):
            raise OSError(f"GetFileInformationByHandle failed ({target}): winerr={ctypes.get_last_error()}")
        attrs = int(info.dwFileAttributes)
        if (attrs & 0x0400) or not (attrs & 0x0010):
            raise OSError(f"Refusing Win32 reparse point or non-directory handle ({target})")
        fd = msvcrt.open_osfhandle(int(h), os.O_RDONLY)
    except Exception as exc:
        k32.CloseHandle(h)
        return False, str(exc), None
    try:
        ok_hdl, hdl_info = _apply_win32_dacl_to_handle(fd, is_dir=True)
        if not ok_hdl:
            return False, hdl_info, None
        st_fd = os.fstat(fd)
        return True, hdl_info, (int(st_fd.st_dev), int(st_fd.st_ino))
    except OSError as exc:
        return False, str(exc), None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def restrict_directory_to_current_user(path: Path, *, base_dir: Path | None = None) -> tuple[bool, str]:
    """Create `path` if missing, refuse symlink targets, replace directory ACL exclusively for current user, and verify readback."""
    ok, info, _did = restrict_directory_to_current_user_with_id(path, base_dir=base_dir)
    return ok, info


def _fsync_parent_dir_posix(path: Path) -> None:
    if sys.platform == "win32":
        return
    o_rdonly = getattr(os, "O_RDONLY", 0)
    dir_fd = os.open(str(path.parent), o_rdonly)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _fsync_dir_chain_posix(target_dir: Path, *, base_dir: Path | None = None) -> None:
    """Fsync parent directory entries top-down along the directory chain under `base_dir` (or filesystem root)."""
    abs_dir = Path(os.path.abspath(str(Path(target_dir).expanduser())))
    stop_root: Path | None = None
    if base_dir is not None:
        stop_root = Path(os.path.abspath(str(Path(base_dir).expanduser())))
        if abs_dir != stop_root and stop_root not in abs_dir.parents:
            raise OSError(f"Directory ({abs_dir}) is outside trusted base_dir ({stop_root})")
        if _lstat_dir_state(stop_root) != "dir":
            raise OSError(f"Trusted base_dir is missing or not a directory ({stop_root})")

    chain: list[Path] = []
    cur = abs_dir
    while True:
        if stop_root is not None:
            if cur == stop_root:
                break
        elif cur.parent == cur:
            break
        chain.append(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent

    for entry in reversed(chain):
        dstate = _lstat_dir_state(entry)
        if dstate != "dir":
            raise OSError(f"Refusing missing, symlink, or non-directory ancestor during fsync ({entry})")
        _fsync_parent_dir_posix(entry)


_PENDING_DIR_FSYNC_LOCK = threading.Lock()
_PENDING_DIR_FSYNC_PATHS: set[Path] = set()


def _mkdir_parents_with_fsync_posix(dir_path: Path, *, base_dir: Path | None = None) -> None:
    """Create `dir_path` step-by-step under `base_dir`, fsyncing each created directory's parent before descending."""
    abs_dir = Path(os.path.abspath(str(dir_path)))
    stop_root: Path | None = None
    if base_dir is not None:
        stop_root = Path(os.path.abspath(str(Path(base_dir).expanduser())))
        if abs_dir != stop_root and stop_root not in abs_dir.parents:
            raise OSError(f"Directory ({abs_dir}) is outside trusted base_dir ({stop_root})")
        if _lstat_dir_state(stop_root) != "dir":
            raise OSError(f"Trusted base_dir is missing or not a directory ({stop_root})")

    chain_set = {abs_dir, *abs_dir.parents}
    with _PENDING_DIR_FSYNC_LOCK:
        pending_to_retry = sorted(
            (p for p in _PENDING_DIR_FSYNC_PATHS if p in chain_set and (stop_root is None or stop_root in p.parents)),
            key=lambda p: len(p.parts),
        )
        for pending_dir in pending_to_retry:
            dstate = _lstat_dir_state(pending_dir)
            if dstate != "dir":
                raise OSError(f"Refusing missing, symlink, or non-directory pending sync entry ({pending_dir})")
            _fsync_parent_dir_posix(pending_dir)
            _PENDING_DIR_FSYNC_PATHS.discard(pending_dir)

        missing_dirs: list[Path] = []
        cur = abs_dir
        while True:
            if stop_root is not None and cur == stop_root:
                break
            cstate = _lstat_dir_state(cur)
            if cstate == "dir":
                break
            if cstate != "missing":
                raise OSError(f"Refusing symlink or non-directory path ({cur})")
            missing_dirs.append(cur)
            parent = cur.parent
            if parent == cur:
                break
            cur = parent

        for created_dir in reversed(missing_dirs):
            try:
                created_dir.mkdir(exist_ok=True)
            except OSError:
                if _lstat_dir_state(created_dir) == "dir":
                    _PENDING_DIR_FSYNC_PATHS.add(created_dir)
                raise
            _PENDING_DIR_FSYNC_PATHS.add(created_dir)
            if _lstat_dir_state(created_dir) != "dir":
                raise OSError(f"Refusing missing, symlink, or non-directory path after mkdir ({created_dir})")
            _fsync_parent_dir_posix(created_dir)
            _PENDING_DIR_FSYNC_PATHS.discard(created_dir)


def _open_private_temp_fd(tmp_path: Path) -> int:
    """Atomically create an exclusive temp file with current-user-only permissions and return an open writable fd."""
    if sys.platform != "win32":
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        fd = os.open(str(tmp_path), flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            ok_hdl, hdl_info = verify_handle_acl_current_user(fd)
            if not ok_hdl:
                raise OSError(f"Handle ACL verification failed on temp file ({tmp_path}): {hdl_info}")
            return fd
        except Exception:
            try:
                os.close(fd)
            finally:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

    import msvcrt

    k32, adv = _get_win32_security_apis()
    owner_sid = _get_current_user_sid_win32()
    sd_ptr = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        f"D:P(A;;FA;;;{owner_sid})",
        1,
        ctypes.byref(sd_ptr),
        None,
    ):
        raise OSError(
            f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed: winerr={ctypes.get_last_error()}"
        )
    try:
        sa = _WIN32_SECURITY_ATTRIBUTES(ctypes.sizeof(_WIN32_SECURITY_ATTRIBUTES), sd_ptr, False)
        ctypes.set_last_error(0)
        h = k32.CreateFileW(
            str(tmp_path),
            0x40000000 | 0x00020000 | 0x00040000,  # GENERIC_WRITE | READ_CONTROL | WRITE_DAC
            0,
            ctypes.byref(sa),
            1,  # CREATE_NEW
            0x80,  # FILE_ATTRIBUTE_NORMAL
            None,
        )
        winerr = int(ctypes.get_last_error())
    finally:
        if sd_ptr.value:
            k32.LocalFree(sd_ptr)

    invalid_handle = ctypes.c_void_p(-1).value
    if not h or h == invalid_handle:
        if winerr in {80, 183}:
            raise FileExistsError(errno.EEXIST, f"Temp file already exists: {tmp_path}", str(tmp_path))
        raise OSError(winerr, f"CreateFileW failed creating private temp file ({tmp_path}): winerr={winerr}")

    try:
        fd = msvcrt.open_osfhandle(int(h), os.O_WRONLY)
    except Exception:
        k32.CloseHandle(h)
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    try:
        ok_hdl, hdl_info = verify_handle_acl_current_user(fd)
        if not ok_hdl:
            raise OSError(f"Handle ACL verification failed on temp file ({tmp_path}): {hdl_info}")
        return fd
    except Exception:
        try:
            os.close(fd)
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _atomic_write_private_file(target_path: Path, content: str, *, tmp_prefix: str = ".priv") -> None:
    """Create a private temp handle, verify exclusive ACL before writing any secret bytes, fsync, replace, and verify."""
    _reject_symlink_ancestors(target_path)
    _mkdir_parents_with_fsync_posix(target_path.parent)
    _reject_symlink_ancestors(target_path)
    tmp_path = target_path.with_name(f"{tmp_prefix}.{secrets.token_hex(6)}.tmp")
    created_tmp = False
    replaced = False
    try:
        fd = _open_private_temp_fd(tmp_path)
        created_tmp = True
        try:
            fh = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        with fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if _lstat_file_state(target_path) == "invalid":
            raise OSError(f"Refusing symlink or non-regular target before replace ({target_path})")
        os.replace(tmp_path, target_path)
        replaced = True
        try:
            _fsync_parent_dir_posix(target_path)
            ok_final, final_info = restrict_file_to_current_user(target_path)
            if not ok_final:
                raise OSError(f"Post-replace ACL verification failed ({target_path}): {final_info}")
        except Exception as post_exc:
            raise _PostReplaceError(str(post_exc)) from post_exc
    except Exception:
        if created_tmp and not replaced:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _lstat_file_state(path: Path) -> str:
    """Inspect directory entry via `os.lstat` without following symlinks or Win32 reparse points: `'missing'`, `'regular'`, or `'invalid'`."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "invalid"
    if _is_reparse_or_link(st) or not stat.S_ISREG(st.st_mode):
        return "invalid"
    return "regular"


def _open_verified_regular_fd_readonly(
    path: Path,
    *,
    allow_fix_acl: bool = False,
    verify_acl: bool = True,
) -> int:
    """Open `path` without following symlinks/reparse points and optionally verify current-user handle ACL before returning `fd`."""
    f_state = _lstat_file_state(path)
    if f_state == "missing":
        raise FileNotFoundError(errno.ENOENT, f"Private file not found: {path}", str(path))
    if f_state != "regular":
        raise OSError(f"Refusing symlink or non-regular private file ({path})")

    if allow_fix_acl:
        ok_fix, fix_info = restrict_file_to_current_user(path)
        if not ok_fix:
            raise OSError(f"Failed to restrict ACL on private file ({path}): {fix_info}")
        if _lstat_file_state(path) != "regular":
            raise OSError(f"Private file changed to non-regular entry during ACL restriction ({path})")

    if sys.platform != "win32":
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        if not o_nofollow:
            raise OSError(f"POSIX O_NOFOLLOW unsupported on platform; refusing private file open ({path})")
        flags = os.O_RDONLY | o_nofollow
        fd = os.open(str(path), flags)
        try:
            st_fd = os.fstat(fd)
            if not stat.S_ISREG(st_fd.st_mode):
                raise OSError(f"Opened private fd is not a regular file ({path})")
            if verify_acl:
                ok_hdl, hdl_info = verify_handle_acl_current_user(fd)
                if not ok_hdl:
                    raise OSError(f"Handle ACL verification failed on private file ({path}): {hdl_info}")
            return fd
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    import msvcrt

    k32, _adv = _get_win32_security_apis()
    ctypes.set_last_error(0)
    h = k32.CreateFileW(
        str(path),
        0x80000000 | 0x00020000,  # GENERIC_READ | READ_CONTROL
        0x00000001 | 0x00000002 | 0x00000004,  # FILE_SHARE_READ | WRITE | DELETE
        None,
        3,  # OPEN_EXISTING
        0x00200000,  # FILE_FLAG_OPEN_REPARSE_POINT (do not follow symlinks/reparse points)
        None,
    )
    winerr = int(ctypes.get_last_error())
    invalid_handle = ctypes.c_void_p(-1).value
    if not h or h == invalid_handle:
        if winerr in {2, 3}:
            raise FileNotFoundError(errno.ENOENT, f"Private file not found ({path}): winerr={winerr}", str(path))
        raise OSError(winerr, f"CreateFileW failed opening private file ({path}): winerr={winerr}")

    try:
        info = _WIN32_BY_HANDLE_FILE_INFO()
        if not k32.GetFileInformationByHandle(h, ctypes.byref(info)):
            raise OSError(f"GetFileInformationByHandle failed ({path}): winerr={ctypes.get_last_error()}")
        if int(info.dwFileAttributes) & (0x0400 | 0x0010):  # REPARSE_POINT | DIRECTORY
            raise OSError(f"Refusing Win32 reparse point or directory handle ({path})")
        fd = msvcrt.open_osfhandle(int(h), os.O_RDONLY)
    except Exception:
        k32.CloseHandle(h)
        raise

    try:
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode):
            raise OSError(f"Opened Win32 fd is not a regular file ({path})")
        if verify_acl:
            ok_hdl, hdl_info = verify_handle_acl_current_user(fd)
            if not ok_hdl:
                raise OSError(f"Handle ACL verification failed on private file ({path}): {hdl_info}")
        return fd
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _read_verified_private_text(
    path: Path,
    *,
    allow_fix_acl: bool = False,
    encoding: str = "utf-8",
    verify_acl: bool = True,
) -> str:
    """Read text strictly from an already no-follow opened regular file descriptor (handle-ACL-verified when `verify_acl=True`)."""
    fd = _open_verified_regular_fd_readonly(path, allow_fix_acl=allow_fix_acl, verify_acl=verify_acl)
    with os.fdopen(fd, "r", encoding=encoding) as fh:
        return fh.read()


def atomic_update_env_vars(env_path: Path, updates: dict[str, str]) -> None:
    """Atomically upsert key=value entries in `env_path`, refusing symlink/reparse ancestors and targets.

    Contracts:
    1. Single-user trusted-parent model with lexical normalization (`expanduser` + `abspath`, never
       `resolve`), ancestor reparse checks before write and after directory creation, and no-follow
       leaf handles plus a leaf state re-check immediately before `os.replace`.
    2. Existing `.env` files may carry user/editor inherited ACLs before rotation, so initial read uses
       a no-follow regular-file fd (`verify_acl=False`), while replacement creates a private temp handle
       and post-replace verification forces and checks an exclusive current-user handle ACL
       (`verify_acl=True`, raising `_PostReplaceError` on failure).
    3. Single-writer assumption: programmatic rotations are serialized by `AuthManager._lock` and
       `launcher.py`'s single-instance mutex; external editors must not modify `.env` concurrently with
       an active rotation.
    """
    from dotenv import dotenv_values
    from dotenv.parser import parse_stream

    normalized_updates: dict[str, str] = {}
    for raw_k, raw_v in updates.items():
        clean_k = str(raw_k).strip()
        if not clean_k:
            continue
        val_str = str(raw_v)
        if "\r" in val_str or "\n" in val_str:
            raise ValueError(f"Refusing multiline value for env var {clean_k}")
        normalized_updates[clean_k] = val_str

    raw_env = Path(env_path).expanduser()
    _reject_symlink_ancestors(raw_env)
    if _lstat_file_state(raw_env) == "invalid":
        raise OSError(f"Refusing symlink or non-regular target for env file ({env_path})")
    real_env = Path(os.path.abspath(str(raw_env)))
    parent_dir = real_env.parent
    if _lstat_dir_state(parent_dir) == "invalid":
        raise OSError(f"Refusing invalid or symlink parent directory for env file ({env_path})")
    env_state = _lstat_file_state(real_env)
    if env_state == "invalid":
        raise OSError(f"Refusing symlink or non-regular target for env file ({env_path})")

    _mkdir_parents_with_fsync_posix(parent_dir)
    _reject_symlink_ancestors(real_env)
    if _lstat_dir_state(parent_dir) != "dir":
        raise OSError(f"Refusing invalid or symlink parent directory after mkdir ({env_path})")
    if env_state == "regular":
        raw = _read_verified_private_text(real_env, allow_fix_acl=False, encoding="utf-8-sig", verify_acl=False)
        before_vals = dict(dotenv_values(stream=io.StringIO(raw), interpolate=False))
    else:
        raw = ""
        before_vals = {}

    remaining = dict(normalized_updates)
    chunks: list[str] = []
    for binding in parse_stream(io.StringIO(raw)):
        if binding.error:
            raise OSError(
                f"Malformed .env syntax near line {binding.original.line}; refusing rewrite ({real_env})"
            )
        clean_bkey = binding.key.lstrip("\ufeff").strip() if binding.key is not None else None
        if clean_bkey is not None and clean_bkey in normalized_updates:
            if clean_bkey in remaining:
                raw_orig = binding.original.string
                leading_ws = ""
                idx = 0
                while idx < len(raw_orig) and raw_orig[idx] in {"\r", "\n"}:
                    leading_ws += raw_orig[idx]
                    idx += 1
                chunks.append(f"{leading_ws}{clean_bkey}={remaining.pop(clean_bkey)}\n")
            continue
        chunks.append(binding.original.string)

    content = "".join(chunks)
    if remaining:
        if content and not content.endswith("\n"):
            content += "\n"
        for key, val in remaining.items():
            content += f"{key}={val}\n"
    elif content and not content.endswith("\n"):
        content += "\n"

    # Pre-replace in-memory verification with identical utf-8-sig text & interpolate=False
    cand_vals = dict(dotenv_values(stream=io.StringIO(content), interpolate=False))
    for key, val in normalized_updates.items():
        if cand_vals.get(key) != val:
            raise OSError(f"Pre-write .env candidate mismatch for {key}; refusing disk write ({real_env})")
    for key, prev_val in before_vals.items():
        if key not in normalized_updates:
            if key not in cand_vals or cand_vals.get(key) != prev_val:
                raise OSError(f"Pre-write .env non-target key would be altered ({key}); refusing disk write")

    _atomic_write_private_file(real_env, content, tmp_prefix=f".{real_env.name}")
    try:
        after_raw = _read_verified_private_text(real_env, allow_fix_acl=False, encoding="utf-8-sig", verify_acl=True)
        after_vals = dict(dotenv_values(stream=io.StringIO(after_raw), interpolate=False))
        for key, val in normalized_updates.items():
            if after_vals.get(key) != val:
                raise _PostReplaceError(f"Post-write .env verification mismatch for {key}")
        for key, prev_val in before_vals.items():
            if key not in normalized_updates:
                if key not in after_vals or after_vals.get(key) != prev_val:
                    raise _PostReplaceError(f"Post-write .env non-target key altered ({key})")
    except _PostReplaceError:
        raise
    except Exception as post_exc:
        raise _PostReplaceError(f"Post-write .env readback failed ({real_env}): {post_exc}") from post_exc


def atomic_write_env_token(env_path: Path, new_token: str) -> None:
    """Atomically persist `WEB_ACCESS_TOKEN=<new_token>` to `env_path` with private ACL and fsync."""
    atomic_update_env_vars(env_path, {"WEB_ACCESS_TOKEN": new_token})


def load_or_create_host_id(runtime_dir: Path, *, base_dir: Path | None = None) -> str:
    """Persist and return a unique random `host_id` identifying this host."""
    _mkdir_parents_with_fsync_posix(runtime_dir, base_dir=base_dir)
    host_file = runtime_dir / "host_id"
    if host_file.is_file():
        existing = host_file.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    new_id = str(uuid.uuid4())
    tmp = host_file.with_name(f".host_id.{secrets.token_hex(4)}.tmp")
    try:
        tmp.write_text(new_id + "\n", encoding="utf-8")
        os.replace(tmp, host_file)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
    return new_id


def write_admin_state(runtime_dir: Path, port: int, admin_token: str, pid: int) -> Path:
    """Persist loopback-only admin API coordinates with strict pre-write ACL restriction."""
    restrict_directory_to_current_user(runtime_dir)
    admin_file = runtime_dir / "admin.json"
    payload = json.dumps(
        {
            "port": int(port),
            "admin_token": admin_token,
            "pid": int(pid),
            "service": "stayy",
        },
        ensure_ascii=False,
        indent=2,
    )
    _atomic_write_private_file(admin_file, payload + "\n", tmp_prefix=".admin")
    return admin_file


def cleanup_admin_state(admin_file: Path | None) -> None:
    if admin_file is None:
        return
    try:
        admin_file.unlink(missing_ok=True)
    except OSError:
        pass


class AuthManager:
    """Centralized thread-safe authentication, persistent revocation state, pairing codes, and media tickets.

    Single-writer assumption: production runtime enforces a single process owning each `runtime_dir`
    via `launcher.py`'s Windows single-instance `CreateMutexW` lock and exclusive server port.
    """

    MAX_REVOKED_SESSIONS = 1024
    MAX_SESSION_META = 256
    MAX_SESSION_TTL_SEC = 86400 * 30

    def __init__(
        self,
        access_token: str,
        *,
        runtime_dir: Path | None = None,
        host_id: str | None = None,
        env_path: Path | None = None,
        base_dir: Path | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.access_token = (access_token or "").strip()
        self.auth_epoch: int = 1
        self.env_path = env_path
        self.base_dir = base_dir
        self.runtime_dir = runtime_dir
        self.host_id = host_id or (
            load_or_create_host_id(runtime_dir, base_dir=base_dir)
            if (runtime_dir is not None and base_dir is not None)
            else (load_or_create_host_id(runtime_dir) if runtime_dir is not None else str(uuid.uuid4()))
        )
        self._failed_auth: dict[str, list[float]] = {}
        self._failed_media_auth: dict[str, list[float]] = {}
        self._pairing_codes: OrderedDict[str, float] = OrderedDict()
        self._revoked_sessions: dict[str, int] = {}
        self._sessions_meta: dict[str, dict[str, Any]] = {}
        self._state_corrupted: bool = False
        self._state_marker_seen: bool = False
        self._marker_v2_required: bool = False
        self._pending_dir_fsync_needed: bool = False
        self._state_salt: str = ""
        self._state_file: Path | None = (runtime_dir / "auth_state.json") if runtime_dir is not None else None
        self._state_marker: Path | None = (runtime_dir / ".auth_state.initialized") if runtime_dir is not None else None
        self._rotation_pending: Path | None = (runtime_dir / ".auth_rotation_pending") if runtime_dir is not None else None
        self._epoch_hwm: Path | None = (runtime_dir / ".auth_epoch_hwm") if runtime_dir is not None else None
        self._load_auth_state_locked()

    def _restrict_runtime_dir_locked(self) -> tuple[bool, str]:
        if self.runtime_dir is None:
            return True, "no_runtime_dir"
        if self.base_dir is not None:
            return restrict_directory_to_current_user(self.runtime_dir, base_dir=self.base_dir)
        return restrict_directory_to_current_user(self.runtime_dir)

    def _has_pending_flag_locked(self) -> bool:
        return self._rotation_pending is not None and _lstat_file_state(self._rotation_pending) != "missing"

    def _write_pending_flag_locked(self, reason: str) -> bool:
        if self._rotation_pending is None or self.runtime_dir is None:
            return True
        ok_dir, dir_info = self._restrict_runtime_dir_locked()
        if not ok_dir:
            logger.error("Failed to restrict directory ACL for pending flag (%s): %s", self.runtime_dir, dir_info)
            return False
        try:
            _atomic_write_private_file(
                self._rotation_pending,
                f"{reason or 'pending'}\n",
                tmp_prefix=".auth_pending",
            )
            return True
        except Exception as exc:
            logger.error("Unable to write auth rotation pending flag (%s): %s", self._rotation_pending, exc)
            if isinstance(exc, _PostReplaceError) or self._has_pending_flag_locked():
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
            return False

    def _clear_pending_flag_status_locked(self) -> tuple[bool, str]:
        if self._rotation_pending is None:
            self._pending_dir_fsync_needed = False
            return True, "ok"
        if not self._has_pending_flag_locked():
            if self._pending_dir_fsync_needed:
                try:
                    _fsync_parent_dir_posix(self._rotation_pending)
                except OSError as exc:
                    logger.error(
                        "Retry dir fsync failed after prior pending flag unlink (%s): %s",
                        self._rotation_pending,
                        exc,
                    )
                    return False, "dir_fsync_failed"
                self._pending_dir_fsync_needed = False
            return True, "ok"
        try:
            self._rotation_pending.unlink(missing_ok=True)
        except OSError as exc:
            logger.error("Unable to remove auth rotation pending flag (%s): %s", self._rotation_pending, exc)
            return False, "unlink_failed"
        if self._has_pending_flag_locked():
            logger.error("Auth rotation pending flag still present after unlink (%s)", self._rotation_pending)
            return False, "unlink_failed"
        try:
            _fsync_parent_dir_posix(self._rotation_pending)
        except OSError as exc:
            self._pending_dir_fsync_needed = True
            logger.error(
                "Pending flag unlinked (%s) but parent directory fsync failed: %s",
                self._rotation_pending,
                exc,
            )
            return False, "dir_fsync_failed"
        self._pending_dir_fsync_needed = False
        return True, "ok"

    def _clear_pending_flag_locked(self) -> bool:
        return self._clear_pending_flag_status_locked()[0]

    def _read_epoch_hwm_status_locked(self) -> tuple[int | None, bool]:
        """Return `(epoch_or_None, unreadable_or_corrupted)` distinguishing missing file from damaged/symlink HWM."""
        if self._epoch_hwm is None:
            return None, False
        hwm_state = _lstat_file_state(self._epoch_hwm)
        if hwm_state == "missing":
            return None, False
        if hwm_state != "regular":
            return None, True
        try:
            raw = _read_verified_private_text(self._epoch_hwm, allow_fix_acl=False).strip()
            if not raw:
                return None, True
            if raw.startswith("{"):
                data = json.loads(raw)
                if isinstance(data, dict):
                    ep = data.get("min_epoch")
                    if type(ep) is int and ep >= 1:
                        return ep, False
                return None, True
            if raw.isdigit():
                val = int(raw)
                return (val, False) if val >= 1 else (None, True)
            return None, True
        except Exception:
            return None, True

    def _read_epoch_hwm_locked(self) -> int:
        ep, _unreadable = self._read_epoch_hwm_status_locked()
        return ep if ep is not None else 1

    def _write_epoch_hwm_locked(self, epoch: int) -> bool:
        if self._epoch_hwm is None or self.runtime_dir is None:
            return True
        ok_dir, dir_info = self._restrict_runtime_dir_locked()
        if not ok_dir:
            logger.error("Failed to restrict directory ACL for epoch HWM (%s): %s", self.runtime_dir, dir_info)
            return False
        cur_ep, unreadable = self._read_epoch_hwm_status_locked()
        if unreadable:
            logger.error(
                "Existing auth epoch HWM is unreadable or corrupted (%s); refusing lower overwrite",
                self._epoch_hwm,
            )
            return False
        target_ep = max(1, int(epoch), cur_ep or 1)
        payload = json.dumps({"version": 1, "min_epoch": target_ep}, ensure_ascii=False) + "\n"
        try:
            _atomic_write_private_file(self._epoch_hwm, payload, tmp_prefix=".auth_hwm")
            return True
        except Exception as exc:
            logger.error("Unable to persist auth epoch HWM (%s): %s", self._epoch_hwm, exc)
            return False

    def _read_marker_epoch_status_locked(
        self, *, allow_legacy_v1: bool | None = None
    ) -> tuple[int | None, bool]:
        """Return `(epoch_or_None, unreadable_or_corrupted)` enforcing JSON v2 once migrated and rejecting truncated markers."""
        if self._state_marker is None:
            return None, False
        marker_state = _lstat_file_state(self._state_marker)
        if marker_state == "missing":
            return None, False
        if marker_state != "regular":
            return None, True
        allow_v1 = (not self._marker_v2_required) if allow_legacy_v1 is None else bool(allow_legacy_v1)
        try:
            raw = _read_verified_private_text(self._state_marker, allow_fix_acl=False)
            stripped = raw.strip()
            if not stripped:
                return None, True
            if stripped.startswith("{"):
                data = json.loads(stripped)
                if (
                    isinstance(data, dict)
                    and set(data.keys()) == {"version", "min_epoch"}
                    and type(data.get("version")) is int
                    and data["version"] == 2
                    and type(data.get("min_epoch")) is int
                    and data["min_epoch"] >= 1
                ):
                    return data["min_epoch"], False
                return None, True
            if not allow_v1:
                return None, True
            lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
            if lines == ["v1"]:
                return None, False
            idx = 1 if lines[0] == "v1" else 0
            if len(lines) - idx != 1:
                return None, True
            line = lines[idx]
            if not line.startswith("min_epoch="):
                return None, True
            val_s = line.split("=", 1)[1].strip()
            if val_s.isdigit():
                val = int(val_s)
                if val >= 1:
                    return val, False
            return None, True
        except Exception:
            return None, True

    def _read_marker_epoch_locked(self) -> int:
        ep, _unreadable = self._read_marker_epoch_status_locked()
        return ep if ep is not None else 1

    def _write_marker_file_locked(self, min_epoch: int) -> bool:
        if self._state_marker is None or self.runtime_dir is None:
            return True
        cur_ep, unreadable = self._read_marker_epoch_status_locked(
            allow_legacy_v1=not self._marker_v2_required
        )
        if unreadable:
            logger.error(
                "Existing auth_state marker is unreadable or corrupted (%s); refusing overwrite",
                self._state_marker,
            )
            return False
        eff = max(1, int(min_epoch), cur_ep or 1)
        payload = json.dumps({"version": 2, "min_epoch": eff}, ensure_ascii=False) + "\n"
        try:
            _atomic_write_private_file(
                self._state_marker,
                payload,
                tmp_prefix=".auth_marker",
            )
            self._state_marker_seen = True
            self._marker_v2_required = True
            return True
        except Exception as exc:
            logger.error("Unable to persist auth_state marker (%s): %s", self._state_marker, exc)
            return False

    def _read_state_file_epoch_status_locked(self) -> tuple[int | None, bool]:
        if self._state_file is None:
            return None, False
        sf_state = _lstat_file_state(self._state_file)
        if sf_state == "missing":
            return None, False
        if sf_state != "regular":
            return None, True
        try:
            raw = _read_verified_private_text(self._state_file, allow_fix_acl=False)
            data = json.loads(raw)
            if isinstance(data, dict):
                ep = data.get("min_epoch")
                if type(ep) is int and ep >= 1:
                    return ep, False
            return None, True
        except Exception:
            return None, True

    def _ensure_marker_locked(self, *, allow_create: bool = False, min_epoch: int | None = None) -> bool:
        if self._state_marker is None:
            return True
        if self.runtime_dir is not None:
            ok_dir, dir_info = self._restrict_runtime_dir_locked()
            if not ok_dir:
                logger.error("Failed to verify runtime_dir ACL for marker (%s): %s", self.runtime_dir, dir_info)
                return False
        try:
            m_state = _lstat_file_state(self._state_marker)
            if m_state == "invalid":
                logger.error("Auth state marker is not a regular file (%s)", self._state_marker)
                return False
            if m_state == "regular":
                ok_acl, info = restrict_file_to_current_user(self._state_marker)
                if not ok_acl:
                    logger.error("Failed to verify ACL on auth_state marker (%s): %s", self._state_marker, info)
                    return False
                raw_text = _read_verified_private_text(self._state_marker, allow_fix_acl=False)
                is_json_v2 = raw_text.lstrip().startswith("{")
                if not self._marker_v2_required and self._state_file is not None and _lstat_file_state(self._state_file) == "regular":
                    try:
                        sf_raw = _read_verified_private_text(self._state_file, allow_fix_acl=False)
                        sf_obj = json.loads(sf_raw)
                        if isinstance(sf_obj, dict) and type(sf_obj.get("marker_format")) is int and sf_obj["marker_format"] >= 2:
                            self._marker_v2_required = True
                    except Exception:
                        pass
                cur_m_ep, m_unreadable = self._read_marker_epoch_status_locked(
                    allow_legacy_v1=not self._marker_v2_required
                )
                if m_unreadable:
                    logger.error("Auth state marker is corrupted, downgraded, or truncated (%s)", self._state_marker)
                    return False
                if (min_epoch is not None and int(min_epoch) > (cur_m_ep or 1)) or not is_json_v2:
                    target_ep = max(int(min_epoch) if min_epoch is not None else 1, cur_m_ep or 1, self.auth_epoch)
                    return self._write_marker_file_locked(target_ep)
                self._state_marker_seen = True
                self._marker_v2_required = True
                return True
            if not allow_create:
                return False
            target_ep = int(min_epoch) if min_epoch is not None else self.auth_epoch
            return self._write_marker_file_locked(target_ep)
        except Exception as exc:
            logger.error("Failed to inspect auth_state marker (%s): %s", self._state_marker, exc)
            return False

    def _check_state_file_intact_locked(self) -> bool:
        if self._state_corrupted:
            return False
        if self._state_file is not None and self._state_marker is not None:
            marker_bad = self._read_marker_epoch_status_locked(
                allow_legacy_v1=not self._marker_v2_required
            )[1]
            hwm_bad = self._read_epoch_hwm_status_locked()[1]
            if (
                self._has_pending_flag_locked()
                or not self._state_marker_seen
                or _lstat_file_state(self._state_file) != "regular"
                or _lstat_file_state(self._state_marker) != "regular"
                or marker_bad
                or hwm_bad
            ):
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
                logger.error(
                    "auth_state integrity check failed (%s / %s, marker_bad=%s, hwm_bad=%s); failing CLOSED until revoke_and_rotate",
                    self._state_file,
                    self._state_marker,
                    marker_bad,
                    hwm_bad,
                )
                return False
        return True

    def _peek_disk_min_epoch_locked(self) -> int:
        hwm_ep, _ = self._read_epoch_hwm_status_locked()
        marker_ep, _ = self._read_marker_epoch_status_locked()
        state_ep, _ = self._read_state_file_epoch_status_locked()
        return max(1, hwm_ep or 1, marker_ep or 1, state_ep or 1)

    def _load_auth_state_locked(self) -> None:
        """Load persisted `auth_state.json`; fail CLOSED if corrupted, pending rotation, or ACL/HWM/marker invalid."""
        if self._state_file is None:
            return
        if self.runtime_dir is not None and _lstat_dir_state(self.runtime_dir) != "missing":
            ok_rt_dir, rt_dir_info = self._restrict_runtime_dir_locked()
            if not ok_rt_dir:
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
                logger.error(
                    "Runtime directory failed exclusive ACL/type verification (%s); failing CLOSED: %s",
                    self.runtime_dir,
                    rt_dir_info,
                )
                return
        if self._has_pending_flag_locked():
            self._state_corrupted = True
            self._revoked_sessions.clear()
            self._sessions_meta.clear()
            self.auth_epoch = max(self.auth_epoch, self._peek_disk_min_epoch_locked())
            logger.error(
                "Pending or interrupted auth rotation detected (%s); failing CLOSED until revoke_and_rotate",
                self._rotation_pending,
            )
            return
        if (
            self._rotation_pending is not None
            and self.runtime_dir is not None
            and _lstat_dir_state(self.runtime_dir) == "dir"
        ):
            try:
                _fsync_dir_chain_posix(self.runtime_dir, base_dir=self.base_dir)
                _fsync_parent_dir_posix(self._rotation_pending)
            except OSError as exc:
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
                self.auth_epoch = max(self.auth_epoch, self._peek_disk_min_epoch_locked())
                logger.error(
                    "Startup parent directory fsync failed for auth runtime_dir (%s); failing CLOSED: %s",
                    self.runtime_dir,
                    exc,
                )
                return
        if self._epoch_hwm is not None:
            hwm_state = _lstat_file_state(self._epoch_hwm)
            if hwm_state == "invalid":
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
                self.auth_epoch = max(self.auth_epoch, self._peek_disk_min_epoch_locked())
                logger.error("auth_epoch HWM is symlink or non-regular file (%s); failing CLOSED", self._epoch_hwm)
                return
            if hwm_state == "regular":
                ok_hwm_acl, hwm_acl_info = restrict_file_to_current_user(self._epoch_hwm)
                if not ok_hwm_acl:
                    self._state_corrupted = True
                    self._revoked_sessions.clear()
                    self._sessions_meta.clear()
                    self.auth_epoch = max(self.auth_epoch, self._peek_disk_min_epoch_locked())
                    logger.error(
                        "Failed to verify ACL on auth_epoch HWM (%s); failing CLOSED: %s",
                        self._epoch_hwm,
                        hwm_acl_info,
                    )
                    return
                _hwm_ep, hwm_unreadable = self._read_epoch_hwm_status_locked()
                if hwm_unreadable:
                    self._state_corrupted = True
                    self._revoked_sessions.clear()
                    self._sessions_meta.clear()
                    self.auth_epoch = max(self.auth_epoch, self._peek_disk_min_epoch_locked())
                    logger.error(
                        "Corrupted or empty auth_epoch HWM detected (%s); failing CLOSED until revoke_and_rotate",
                        self._epoch_hwm,
                    )
                    return
        sf_state = _lstat_file_state(self._state_file)
        if sf_state == "missing":
            has_marker = self._state_marker is not None and _lstat_file_state(self._state_marker) != "missing"
            has_hwm = self._epoch_hwm is not None and _lstat_file_state(self._epoch_hwm) != "missing"
            if has_marker or has_hwm:
                self._state_marker_seen = has_marker
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
                self.auth_epoch = max(self.auth_epoch, self._peek_disk_min_epoch_locked())
                logger.error(
                    "Missing initialized auth_state.json (%s); failing CLOSED until global revoke_and_rotate",
                    self._state_file,
                )
            else:
                self._state_salt = secrets.token_hex(16)
                try:
                    ok_init = self._persist_auth_state_locked(
                        state_salt=self._state_salt,
                        allow_create_marker=True,
                    )
                except Exception as exc:
                    ok_init = False
                    logger.error("Failed to initialize auth_state.json (%s): %s", self._state_file, exc)
                if not ok_init:
                    self._state_corrupted = True
                    self._revoked_sessions.clear()
                    self._sessions_meta.clear()
                    self.auth_epoch = max(self.auth_epoch, self._peek_disk_min_epoch_locked())
                    logger.error(
                        "Failed to initialize baseline auth_state.json (%s); failing CLOSED until revoke_and_rotate",
                        self._state_file,
                    )
            return
        if self._state_marker is not None and (
            _lstat_file_state(self._state_marker) != "regular" or not self._ensure_marker_locked(allow_create=False)
        ):
            self._state_corrupted = True
            self._revoked_sessions.clear()
            self._sessions_meta.clear()
            self.auth_epoch = max(self.auth_epoch, self._peek_disk_min_epoch_locked())
            logger.error(
                "Missing or invalid auth_state marker (%s) for existing state (%s); failing CLOSED until global revoke_and_rotate",
                self._state_marker,
                self._state_file,
            )
            return
        if sf_state != "regular":
            self._state_corrupted = True
            self._revoked_sessions.clear()
            self._sessions_meta.clear()
            self.auth_epoch = max(self.auth_epoch, self._peek_disk_min_epoch_locked())
            logger.error("auth_state.json is not a regular file (%s); failing CLOSED", self._state_file)
            return
        try:
            raw_txt = _read_verified_private_text(self._state_file, allow_fix_acl=True)
            data = json.loads(raw_txt)
            if not isinstance(data, dict):
                raise ValueError("auth_state must be a JSON object")
            ver = data.get("version")
            if type(ver) is not int or ver != 1:
                raise ValueError(f"unsupported auth_state version: {ver!r}")
            min_ep = data.get("min_epoch")
            if type(min_ep) is not int or min_ep < 1:
                raise ValueError(f"invalid min_epoch: {min_ep!r}")
            if "marker_format" in data:
                mf = data.get("marker_format")
                if type(mf) is not int or mf not in {1, 2}:
                    raise ValueError(f"invalid marker_format: {mf!r}")
                if mf >= 2:
                    self._marker_v2_required = True
                    m_ep_chk, m_bad_chk = self._read_marker_epoch_status_locked(allow_legacy_v1=False)
                    if m_bad_chk or (self._state_marker is not None and m_ep_chk is None):
                        raise ValueError("auth_state marker missing v2 structure or corrupted")
            effective_min_ep = max(self.auth_epoch, min_ep, self._peek_disk_min_epoch_locked())
            self.auth_epoch = effective_min_ep
            rev_raw = data.get("revoked_sessions")
            if not isinstance(rev_raw, dict):
                raise ValueError("revoked_sessions must be a dict")

            now_unix = int(time.time())
            revoked: dict[str, int] = {}
            for sid, exp_ts in rev_raw.items():
                if not isinstance(sid, str) or not sid or type(exp_ts) is not int:
                    raise ValueError("invalid entry in revoked_sessions")
                if exp_ts >= now_unix:
                    revoked[sid] = exp_ts

            sessions_meta: dict[str, dict[str, Any]] = {}
            sess_raw = data.get("sessions")
            if sess_raw is not None:
                if not isinstance(sess_raw, dict):
                    raise ValueError("sessions must be a dict")
                for sid, meta in sess_raw.items():
                    if not isinstance(sid, str) or not sid or not isinstance(meta, dict):
                        raise ValueError("invalid entry in sessions")
                    exp_ts = meta.get("exp_ts", 0)
                    if type(exp_ts) is not int:
                        raise ValueError("invalid exp_ts in sessions")
                    if (exp_ts == 0 or exp_ts > now_unix) and sid not in revoked:
                        sessions_meta[sid] = {
                            "session_id": sid,
                            "device_label": _clean_label(str(meta.get("device_label") or "Unknown")),
                            "ip": _clean_label(str(meta.get("ip") or ""), max_len=64),
                            "created_ts": int(meta.get("created_ts") or now_unix),
                            "last_seen_ts": int(meta.get("last_seen_ts") or now_unix),
                            "exp_ts": exp_ts,
                            "legacy": False,
                        }

            if "state_salt" in data:
                state_salt = data.get("state_salt")
                if not isinstance(state_salt, str) or len(state_salt.strip()) < 16:
                    raise ValueError("invalid or missing state_salt in auth_state")
                self.auth_epoch = max(self.auth_epoch, min_ep)
                self._state_salt = state_salt.strip()
                self._revoked_sessions = revoked
                self._sessions_meta = sessions_meta
                self._state_corrupted = False
            else:
                legacy_keys_ok = (
                    "marker_format" not in data
                    and set(data.keys()) <= {"version", "min_epoch", "revoked_sessions", "sessions"}
                    and (self._epoch_hwm is None or _lstat_file_state(self._epoch_hwm) == "missing")
                )
                if not legacy_keys_ok:
                    raise ValueError("invalid or missing state_salt in auth_state")
                migrated_salt = secrets.token_hex(16)
                if not self._persist_auth_state_locked(
                    min_epoch=effective_min_ep,
                    revoked_sessions=revoked,
                    sessions_meta={},
                    state_salt=migrated_salt,
                    allow_create_marker=False,
                ):
                    raise OSError("failed to persist migrated salted auth_state.json")
                self.auth_epoch = effective_min_ep
                self._state_salt = migrated_salt
                self._revoked_sessions = revoked
                self._sessions_meta = {}
                self._state_corrupted = False
                logger.warning(
                    "Migrated legacy unsalted auth_state.json (%s) to salted format (min_epoch=%d); prior s1/s2 sessions invalidated",
                    self._state_file,
                    effective_min_ep,
                )
        except Exception as exc:
            self._state_corrupted = True
            self._revoked_sessions.clear()
            self._sessions_meta.clear()
            self.auth_epoch = max(self.auth_epoch, self._peek_disk_min_epoch_locked())
            logger.error(
                "Corrupted or unverified auth_state.json (%s); failing CLOSED on all auth checks until global revoke_and_rotate: %s",
                self._state_file,
                exc,
            )

    def _persist_auth_state_locked(
        self,
        *,
        min_epoch: int | None = None,
        revoked_sessions: dict[str, int] | None = None,
        sessions_meta: dict[str, dict[str, Any]] | None = None,
        state_salt: str | None = None,
        allow_create_marker: bool = False,
        keep_pending_managed_by_caller: bool = False,
    ) -> bool:
        """Atomically persist `auth_state.json` under `self._lock` with current-user ACL."""
        if self._state_file is None or self.runtime_dir is None:
            return True
        now_unix = int(time.time())
        target_min_ep = max(1, int(self.auth_epoch if min_epoch is None else min_epoch))
        rev_src = self._revoked_sessions if revoked_sessions is None else revoked_sessions
        sess_src = self._sessions_meta if sessions_meta is None else sessions_meta
        salt_val = (state_salt if state_salt is not None else self._state_salt).strip() or secrets.token_hex(16)
        clean_rev = {k: int(v) for k, v in rev_src.items() if k and int(v) >= now_unix}
        clean_sess = {
            sid: {
                "device_label": _clean_label(str(m.get("device_label") or "Unknown")),
                "ip": _clean_label(str(m.get("ip") or ""), max_len=64),
                "created_ts": int(m.get("created_ts") or now_unix),
                "last_seen_ts": int(m.get("last_seen_ts") or now_unix),
                "exp_ts": int(m.get("exp_ts") or 0),
            }
            for sid, m in sess_src.items()
            if sid and sid not in clean_rev and (int(m.get("exp_ts") or 0) == 0 or int(m.get("exp_ts") or 0) >= now_unix)
        }
        payload = json.dumps(
            {
                "version": 1,
                "marker_format": 2,
                "min_epoch": target_min_ep,
                "state_salt": salt_val,
                "revoked_sessions": clean_rev,
                "sessions": clean_sess,
            },
            ensure_ascii=False,
            indent=2,
        )
        ok_dir_acl, dir_acl_info = self._restrict_runtime_dir_locked()
        if not ok_dir_acl:
            logger.error("Failed to restrict directory ACL for %s: %s", self.runtime_dir, dir_acl_info)
            return False
        tmp = self._state_file.with_name(f".auth_state.{secrets.token_hex(6)}.tmp")
        created_tmp = False
        state_replaced = False
        pending_written_here = False
        try:
            fd = _open_private_temp_fd(tmp)
            created_tmp = True
            try:
                fh = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            with fh:
                fh.write(payload + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            if not allow_create_marker and not self._ensure_marker_locked(allow_create=False):
                raise OSError("auth_state marker missing or ACL failed")
            if not keep_pending_managed_by_caller and self._rotation_pending is not None:
                if not self._write_pending_flag_locked("state_write_in_progress"):
                    raise OSError("failed to persist pending guard")
                pending_written_here = True
            os.replace(tmp, self._state_file)
            state_replaced = True
        except Exception as exc:
            logger.error("Failed to persist auth_state.json (%s): %s", self._state_file, exc)
            if created_tmp and not state_replaced:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
            if state_replaced:
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
            elif pending_written_here and not self._clear_pending_flag_locked():
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
            return False

        try:
            _fsync_parent_dir_posix(self._state_file)
            ok_final_acl, final_acl_info = restrict_file_to_current_user(self._state_file)
            ok_hwm = self._write_epoch_hwm_locked(target_min_ep) if ok_final_acl else True
            if ok_final_acl and ok_hwm:
                if allow_create_marker:
                    ok_marker = self._ensure_marker_locked(allow_create=True, min_epoch=target_min_ep)
                elif self._state_marker is not None:
                    cur_m_ep, m_bad = self._read_marker_epoch_status_locked(
                        allow_legacy_v1=not self._marker_v2_required
                    )
                    if m_bad:
                        ok_marker = False
                    elif target_min_ep > (cur_m_ep or 1) or not self._marker_v2_required:
                        ok_marker = self._ensure_marker_locked(allow_create=False, min_epoch=target_min_ep)
                    else:
                        ok_marker = True
                else:
                    ok_marker = True
            else:
                ok_marker = True
        except Exception as exc:
            ok_final_acl = False
            final_acl_info = str(exc)
            ok_hwm = False
            ok_marker = False
        if not ok_final_acl or not ok_hwm or not ok_marker:
            self._state_corrupted = True
            self._revoked_sessions.clear()
            self._sessions_meta.clear()
            logger.error(
                "Post-replace integrity check failed on auth_state (%s, acl=%s, hwm=%s, marker=%s); failing CLOSED",
                self._state_file,
                final_acl_info if not ok_final_acl else "ok",
                ok_hwm,
                ok_marker,
            )
            return False

        if pending_written_here and not self._clear_pending_flag_locked():
            self._state_corrupted = True
            self._revoked_sessions.clear()
            self._sessions_meta.clear()
            logger.error("Failed to clear pending guard after auth_state commit; failing CLOSED")
            return False
        return True

    def _signing_key(self, epoch: int) -> bytes:
        material = f"{self.host_id}|{self._state_salt}|{epoch}|{self.access_token}".encode("utf-8")
        return hashlib.sha256(material).digest()

    def is_state_corrupted(self) -> bool:
        with self._lock:
            return not self._check_state_file_intact_locked()

    def is_ip_locked(self, ip: str) -> bool:
        with self._lock:
            now = time.monotonic()
            attempts = [t for t in self._failed_auth.get(ip, []) if now - t < 60.0]
            if attempts:
                self._failed_auth[ip] = attempts
            else:
                self._failed_auth.pop(ip, None)
            return len(attempts) >= 8

    def record_auth_failure(self, ip: str) -> None:
        with self._lock:
            now = time.monotonic()
            if len(self._failed_auth) >= 512 and ip not in self._failed_auth:
                stale_keys = [
                    k
                    for k, ts_list in list(self._failed_auth.items())
                    if not ts_list or now - ts_list[-1] >= 60.0
                ]
                for k in stale_keys:
                    self._failed_auth.pop(k, None)
                if len(self._failed_auth) >= 512:
                    oldest_key = next(iter(self._failed_auth))
                    self._failed_auth.pop(oldest_key, None)
            arr = [t for t in self._failed_auth.get(ip, []) if now - t < 60.0]
            arr.append(now)
            self._failed_auth[ip] = arr

    def is_media_ip_locked(self, ip: str) -> bool:
        """Separate rate limit for `/dl/` media fetches so expired/revoked asset reloads never lock login."""
        with self._lock:
            now = time.monotonic()
            attempts = [t for t in self._failed_media_auth.get(ip, []) if now - t < 60.0]
            if attempts:
                self._failed_media_auth[ip] = attempts
            else:
                self._failed_media_auth.pop(ip, None)
            return len(attempts) >= 24

    def record_media_auth_failure(self, ip: str) -> None:
        """Record an unauthorized `/dl/` media failure without consuming login/pairing quota."""
        with self._lock:
            now = time.monotonic()
            if len(self._failed_media_auth) >= 512 and ip not in self._failed_media_auth:
                stale_keys = [
                    k
                    for k, ts_list in list(self._failed_media_auth.items())
                    if not ts_list or now - ts_list[-1] >= 60.0
                ]
                for k in stale_keys:
                    self._failed_media_auth.pop(k, None)
                if len(self._failed_media_auth) >= 512:
                    oldest_key = next(iter(self._failed_media_auth))
                    self._failed_media_auth.pop(oldest_key, None)
            arr = [t for t in self._failed_media_auth.get(ip, []) if now - t < 60.0]
            arr.append(now)
            self._failed_media_auth[ip] = arr

    def clear_media_failures(self, ip: str) -> None:
        with self._lock:
            self._failed_media_auth.pop(ip, None)

    def current_epoch(self) -> int:
        with self._lock:
            return self.auth_epoch

    def is_epoch_active(self, epoch: int) -> bool:
        with self._lock:
            if not self._check_state_file_intact_locked():
                return False
            return epoch > 0 and epoch == self.auth_epoch

    def is_session_revoked(self, session_id: str) -> bool:
        clean_sid = (session_id or "").strip()
        if not clean_sid:
            return False
        now_unix = int(time.time())
        with self._lock:
            if not self._check_state_file_intact_locked():
                return True
            exp_ts = self._revoked_sessions.get(clean_sid)
            if exp_ts is None:
                return False
            if exp_ts < now_unix:
                self._revoked_sessions.pop(clean_sid, None)
                return False
            return True

    def issue_pairing_code(self, ttl_sec: float = 300.0) -> str:
        """Issue a high-entropy short-lived single-use pairing code for QR/onboarding exchange."""
        code = secrets.token_urlsafe(24)
        now = time.monotonic()
        with self._lock:
            if not self._check_state_file_intact_locked():
                return ""
            expired = [k for k, exp in self._pairing_codes.items() if exp <= now]
            for k in expired:
                self._pairing_codes.pop(k, None)
            while len(self._pairing_codes) >= 16:
                self._pairing_codes.popitem(last=False)
            self._pairing_codes[code] = now + max(15.0, float(ttl_sec))
        return code

    def is_pairing_code_valid(self, code: str) -> bool:
        """Check non-destructively whether `code` is still active and unconsumed."""
        cand = (code or "").strip()
        if not cand:
            return False
        now = time.monotonic()
        with self._lock:
            if not self._check_state_file_intact_locked():
                return False
            expired = [k for k, exp in self._pairing_codes.items() if exp <= now]
            for k in expired:
                self._pairing_codes.pop(k, None)
            return any(_ct_eq(cand, k) for k in self._pairing_codes)

    def _sign_token_at_exp(self, prefix: str, fields: list[str], epoch: int, exp_ts: int) -> str:
        nonce = secrets.token_urlsafe(10)
        parts = [prefix, str(epoch), str(int(exp_ts)), *fields, nonce]
        body = ".".join(parts)
        mac = hmac.new(self._signing_key(epoch), body.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
        return f"{body}.{mac}"

    def _sign_token(self, prefix: str, subject: str, epoch: int, ttl_sec: float) -> str:
        exp = int(time.time()) + max(15, int(ttl_sec))
        return self._sign_token_at_exp(prefix, [subject], epoch, exp)

    def _legacy_s1_session_id(self, epoch: int, exp: int, nonce: str) -> str:
        digest = hmac.new(
            self._signing_key(epoch),
            f"s1_sid|{epoch}|{exp}|{nonce}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:12]
        return f"d_leg_{digest}"

    def _verify_signed_session_locked(
        self, raw: str
    ) -> tuple[bool, int, int, str]:
        """Verify `s2` or legacy `s1` session token under `self._lock`."""
        if not self._check_state_file_intact_locked():
            return False, 0, 0, ""
        parts = (raw or "").strip().split(".")
        if len(parts) != 6:
            return False, 0, 0, ""
        prefix, epoch_s, exp_s, subject, nonce, mac_hex = parts
        if prefix not in {"s1", "s2"} or not nonce:
            return False, 0, 0, ""
        if prefix == "s1" and not _ct_eq(subject, "sess"):
            return False, 0, 0, ""
        if prefix == "s2" and not subject.startswith("d_"):
            return False, 0, 0, ""
        try:
            epoch = int(epoch_s)
            exp = int(exp_s)
        except ValueError:
            return False, 0, 0, ""
        if epoch != self.auth_epoch or epoch <= 0:
            return False, 0, 0, ""
        now_unix = int(time.time())
        if exp <= now_unix:
            return False, 0, 0, ""
        body = f"{prefix}.{epoch}.{exp}.{subject}.{nonce}"
        expected_mac = hmac.new(
            self._signing_key(epoch), body.encode("utf-8"), hashlib.sha256
        ).hexdigest()[:32]
        if not _ct_eq(mac_hex, expected_mac):
            return False, 0, 0, ""
        if prefix == "s2":
            rev_exp = self._revoked_sessions.get(subject)
            if rev_exp is not None:
                if rev_exp >= now_unix:
                    return False, 0, 0, ""
                self._revoked_sessions.pop(subject, None)
            return True, epoch, exp, subject
        leg_sid = self._legacy_s1_session_id(epoch, exp, nonce)
        rev_exp = self._revoked_sessions.get(leg_sid)
        if rev_exp is not None:
            if rev_exp >= now_unix:
                return False, 0, 0, ""
            self._revoked_sessions.pop(leg_sid, None)
        return True, epoch, exp, leg_sid

    def _verify_signed_token_with_expiry(
        self, raw: str, expected_prefix: str, expected_subject: str
    ) -> tuple[bool, int, int]:
        if expected_prefix in {"s1", "s2"}:
            with self._lock:
                ok, ep, exp, subj = self._verify_signed_session_locked(raw)
                if not ok:
                    return False, 0, 0
                raw_stripped = (raw or "").strip()
                if not raw_stripped.startswith(f"{expected_prefix}."):
                    return False, 0, 0
                if expected_subject:
                    legacy_match = expected_prefix == "s1" and _ct_eq(expected_subject, "sess")
                    if not (_ct_eq(subj or "sess", expected_subject) or legacy_match):
                        return False, 0, 0
                return True, ep, exp
        with self._lock:
            if not self._check_state_file_intact_locked():
                return False, 0, 0
            parts = (raw or "").strip().split(".")
            if len(parts) != 6:
                return False, 0, 0
            prefix, epoch_s, exp_s, subject, nonce, mac_hex = parts
            if prefix != expected_prefix or not nonce:
                return False, 0, 0
            if expected_subject and not _ct_eq(subject, expected_subject):
                return False, 0, 0
            try:
                epoch = int(epoch_s)
                exp = int(exp_s)
            except ValueError:
                return False, 0, 0
            if epoch != self.auth_epoch or epoch <= 0 or exp <= int(time.time()):
                return False, 0, 0
            body = f"{prefix}.{epoch}.{exp}.{subject}.{nonce}"
            expected_mac = hmac.new(
                self._signing_key(epoch), body.encode("utf-8"), hashlib.sha256
            ).hexdigest()[:32]
            if not _ct_eq(mac_hex, expected_mac):
                return False, 0, 0
            return True, epoch, exp

    def _verify_signed_token(self, raw: str, expected_prefix: str, expected_subject: str) -> tuple[bool, int]:
        ok, epoch, _ = self._verify_signed_token_with_expiry(raw, expected_prefix, expected_subject)
        return ok, epoch

    def _prune_sessions_meta_locked(self, now_unix: int) -> None:
        expired_rev = [k for k, exp_ts in self._revoked_sessions.items() if exp_ts < now_unix]
        for k in expired_rev:
            self._revoked_sessions.pop(k, None)
        expired = [
            k
            for k, m in self._sessions_meta.items()
            if (int(m.get("exp_ts") or 0) > 0 and int(m.get("exp_ts") or 0) <= now_unix)
            or (k in self._revoked_sessions)
        ]
        for k in expired:
            self._sessions_meta.pop(k, None)

    def issue_session_token(
        self,
        ttl_sec: float = 86400.0 * 30,
        *,
        device_label: str = "",
        ip: str = "",
        session_id: str | None = None,
        max_exp_ts: int = 0,
    ) -> str:
        """Issue an individually revocable `s2` session token after durable persistence succeeds."""
        now_unix = int(time.time())
        capped_ttl = min(float(ttl_sec), float(self.MAX_SESSION_TTL_SEC))
        if max_exp_ts > 0:
            if int(max_exp_ts) <= now_unix:
                return ""
            exp_ts = min(now_unix + max(15, int(capped_ttl)), int(max_exp_ts))
        else:
            exp_ts = now_unix + max(15, int(capped_ttl))
        raw_sid = (session_id or "").strip()
        if raw_sid and (not raw_sid.startswith("d_") or "." in raw_sid):
            return ""
        clean_dev = _clean_label(device_label) or "Unknown"
        clean_ip = _clean_label(ip, max_len=64)
        with self._lock:
            if not self._check_state_file_intact_locked():
                return ""
            self._prune_sessions_meta_locked(now_unix)
            if raw_sid:
                if raw_sid in self._revoked_sessions:
                    return ""
                sid = raw_sid
            else:
                sid = f"d_{secrets.token_hex(6)}"
                while sid in self._revoked_sessions or sid in self._sessions_meta:
                    sid = f"d_{secrets.token_hex(6)}"

            if sid not in self._sessions_meta and len(self._sessions_meta) >= self.MAX_SESSION_META:
                return ""

            prev_meta = self._sessions_meta.get(sid)
            created_ts = int(prev_meta.get("created_ts") or now_unix) if prev_meta else now_unix
            prev_exp = int(prev_meta.get("exp_ts") or 0) if prev_meta else 0
            meta_exp_ts = max(prev_exp, exp_ts) if prev_exp > 0 else exp_ts
            self._sessions_meta[sid] = {
                "session_id": sid,
                "device_label": clean_dev,
                "ip": clean_ip,
                "created_ts": created_ts,
                "last_seen_ts": now_unix,
                "exp_ts": meta_exp_ts,
                "legacy": False,
            }
            if not self._persist_auth_state_locked():
                if not self._state_corrupted:
                    if prev_meta is not None:
                        self._sessions_meta[sid] = prev_meta
                    else:
                        self._sessions_meta.pop(sid, None)
                return ""
            return self._sign_token_at_exp("s2", [sid], self.auth_epoch, exp_ts)

    def issue_media_ticket(
        self,
        media_id: str,
        ttl_sec: float = 3600.0,
        *,
        session_id: str = "",
        session_exp_ts: int = 0,
    ) -> str:
        """Issue a media ticket (`m2` strictly bound to a verified session deadline, or un-sessioned `m1`)."""
        clean_id = (media_id or "").strip()
        clean_sid = (session_id or "").strip()
        if not clean_id or "." in clean_id or any(ch.isspace() for ch in clean_id):
            return ""
        now_unix = int(time.time())
        with self._lock:
            if not self._check_state_file_intact_locked():
                return ""
            if clean_sid:
                if not clean_sid.startswith("d_") or "." in clean_sid:
                    return ""
                rev_exp = self._revoked_sessions.get(clean_sid)
                if rev_exp is not None and rev_exp >= now_unix:
                    return ""
                meta = self._sessions_meta.get(clean_sid)
                meta_exp = int(meta.get("exp_ts") or 0) if meta else 0
                arg_exp = int(session_exp_ts or 0)
                if arg_exp > 0 and meta_exp > 0:
                    sess_cap = min(arg_exp, meta_exp)
                elif arg_exp > 0:
                    sess_cap = arg_exp
                elif meta_exp > 0:
                    sess_cap = meta_exp
                else:
                    return ""
                sess_cap = min(sess_cap, now_unix + self.MAX_SESSION_TTL_SEC)
                if sess_cap <= now_unix:
                    return ""
                desired_exp = now_unix + max(15, int(ttl_sec))
                exp_ts = min(desired_exp, sess_cap)
                if exp_ts <= now_unix:
                    return ""
                return self._sign_token_at_exp("m2", [clean_id, clean_sid], self.auth_epoch, exp_ts)
            return self._sign_token("m1", clean_id, self.auth_epoch, ttl_sec)

    def verify_media_ticket_status(self, ticket: str, media_id: str) -> str:
        """Return `'valid'`, `'expired'` (valid non-revoked current-epoch MAC past `exp`), or `'invalid'`."""
        clean_id = (media_id or "").strip()
        parts = (ticket or "").strip().split(".")
        if not clean_id or "." in clean_id or any(ch.isspace() for ch in clean_id):
            return "invalid"
        now_unix = int(time.time())

        if len(parts) == 6 and parts[0] == "m1":
            prefix, epoch_s, exp_s, subject, nonce, mac_hex = parts
            if not nonce or not _ct_eq(subject, clean_id):
                return "invalid"
            try:
                epoch = int(epoch_s)
                exp = int(exp_s)
            except ValueError:
                return "invalid"
            with self._lock:
                if not self._check_state_file_intact_locked() or epoch != self.auth_epoch or epoch <= 0:
                    return "invalid"
                body = f"{prefix}.{epoch}.{exp}.{subject}.{nonce}"
                expected_mac = hmac.new(
                    self._signing_key(epoch), body.encode("utf-8"), hashlib.sha256
                ).hexdigest()[:32]
                if not _ct_eq(mac_hex, expected_mac):
                    return "invalid"
            return "expired" if exp <= now_unix else "valid"

        if len(parts) == 7 and parts[0] == "m2":
            prefix, epoch_s, exp_s, subject, sid, nonce, mac_hex = parts
            if not nonce or not sid or not _ct_eq(subject, clean_id):
                return "invalid"
            try:
                epoch = int(epoch_s)
                exp = int(exp_s)
            except ValueError:
                return "invalid"
            with self._lock:
                if not self._check_state_file_intact_locked() or epoch != self.auth_epoch or epoch <= 0:
                    return "invalid"
                rev_exp = self._revoked_sessions.get(sid)
                if rev_exp is not None:
                    if rev_exp >= now_unix:
                        return "invalid"
                    self._revoked_sessions.pop(sid, None)
                body = f"{prefix}.{epoch}.{exp}.{subject}.{sid}.{nonce}"
                expected_mac = hmac.new(
                    self._signing_key(epoch), body.encode("utf-8"), hashlib.sha256
                ).hexdigest()[:32]
                if not _ct_eq(mac_hex, expected_mac):
                    return "invalid"
            return "expired" if exp <= now_unix else "valid"

        return "invalid"

    def verify_media_ticket(self, ticket: str, media_id: str) -> bool:
        return self.verify_media_ticket_status(ticket, media_id) == "valid"

    def exchange_pairing_code_detailed(
        self,
        code: str,
        ip: str,
        *,
        session_ttl_sec: float = 86400.0 * 30,
        device_label: str = "",
    ) -> tuple[str, str, str, int, int]:
        """Verify pairing code and return `(status, sess_tok, sid, epoch, exp_ts)`.

        `status` is `'ok'`, `'unauthorized'`, or `'issue_failed'`. Valid codes remain unconsumed
        when session persistence fails so retry/failover does not burn a good onboarding code.
        """
        cand = (code or "").strip()
        with self._lock:
            if not self._check_state_file_intact_locked() or self.is_ip_locked(ip):
                return "unauthorized", "", "", 0, 0
            if not cand:
                self.record_auth_failure(ip)
                return "unauthorized", "", "", 0, 0

            now = time.monotonic()
            matched_key: str | None = None
            for k, exp in list(self._pairing_codes.items()):
                if exp <= now:
                    self._pairing_codes.pop(k, None)
                    continue
                if _ct_eq(cand, k):
                    matched_key = k
            if matched_key is None:
                self.record_auth_failure(ip)
                return "unauthorized", "", "", 0, 0

            sess_tok = self.issue_session_token(
                ttl_sec=session_ttl_sec,
                device_label=device_label,
                ip=ip,
            )
            if not sess_tok:
                return "issue_failed", "", "", 0, 0
            parts = sess_tok.split(".")
            if len(parts) != 6 or parts[0] != "s2" or not parts[3].startswith("d_") or not parts[2].isdigit():
                return "issue_failed", "", "", 0, 0
            self._pairing_codes.pop(matched_key, None)
            self._failed_media_auth.pop(ip, None)
            return "ok", sess_tok, parts[3], self.auth_epoch, int(parts[2])

    def exchange_pairing_code(
        self,
        code: str,
        ip: str,
        *,
        session_ttl_sec: float = 86400.0 * 30,
        device_label: str = "",
    ) -> tuple[bool, str, int]:
        status, sess_tok, _sid, ep, _exp = self.exchange_pairing_code_detailed(
            code,
            ip,
            session_ttl_sec=session_ttl_sec,
            device_label=device_label,
        )
        return (status == "ok"), sess_tok, ep

    def verify_credential_detailed(
        self,
        raw_credential: str,
        ip: str,
        *,
        allow_master: bool = True,
        record_failure: bool = True,
    ) -> tuple[bool, int, int, str]:
        """Verify credential and return `(ok, epoch, exp_ts, session_id)`."""
        with self._lock:
            if not self._check_state_file_intact_locked() or self.is_ip_locked(ip):
                return False, 0, 0, ""
            cand = (raw_credential or "").strip()
            if not cand:
                if record_failure:
                    self.record_auth_failure(ip)
                return False, 0, 0, ""

            ok_sess, ep, exp_ts, sid = self._verify_signed_session_locked(cand)
            if ok_sess:
                if sid:
                    self._touch_session_locked(sid, exp_ts=exp_ts, ip=ip)
                return True, ep, exp_ts, sid
            if allow_master and self.access_token and _ct_eq(cand, self.access_token):
                return True, self.auth_epoch, 0, ""

        if record_failure:
            self.record_auth_failure(ip)
        return False, 0, 0, ""

    def _touch_session_locked(
        self,
        session_id: str,
        *,
        exp_ts: int = 0,
        ip: str = "",
        device_label: str = "",
    ) -> None:
        clean_sid = (session_id or "").strip()
        if not clean_sid or clean_sid in self._revoked_sessions:
            return
        now_unix = int(time.time())
        meta = self._sessions_meta.get(clean_sid)
        if meta is None:
            self._prune_sessions_meta_locked(now_unix)
            meta = {
                "session_id": clean_sid,
                "device_label": _clean_label(device_label) or "Unknown",
                "ip": _clean_label(ip, max_len=64),
                "created_ts": now_unix,
                "last_seen_ts": now_unix,
                "exp_ts": int(exp_ts or 0),
                "legacy": False,
            }
            self._sessions_meta[clean_sid] = meta
        else:
            meta["last_seen_ts"] = now_unix
            if ip:
                meta["ip"] = _clean_label(ip, max_len=64)
            if device_label and str(meta.get("device_label") or "") in {"", "Unknown"}:
                meta["device_label"] = _clean_label(device_label)
            if exp_ts > int(meta.get("exp_ts") or 0):
                meta["exp_ts"] = int(exp_ts)

    def touch_session(
        self,
        session_id: str,
        *,
        ip: str = "",
        device_label: str = "",
    ) -> None:
        with self._lock:
            self._touch_session_locked(session_id, ip=ip, device_label=device_label)

    def get_session_label(self, session_id: str) -> str:
        clean_sid = (session_id or "").strip()
        if not clean_sid:
            return ""
        with self._lock:
            meta = self._sessions_meta.get(clean_sid)
            return str(meta.get("device_label") or "") if meta else ""

    def verify_credential_with_expiry(
        self,
        raw_credential: str,
        ip: str,
        *,
        allow_master: bool = True,
        record_failure: bool = True,
    ) -> tuple[bool, int, int]:
        ok, ep, exp_ts, _ = self.verify_credential_detailed(
            raw_credential,
            ip,
            allow_master=allow_master,
            record_failure=record_failure,
        )
        return ok, ep, exp_ts

    def verify_credential(
        self,
        raw_credential: str,
        ip: str,
        *,
        allow_master: bool = True,
        record_failure: bool = True,
    ) -> tuple[bool, int]:
        ok, ep, _ = self.verify_credential_with_expiry(
            raw_credential,
            ip,
            allow_master=allow_master,
            record_failure=record_failure,
        )
        return ok, ep

    def list_sessions(self, online_counts: dict[str, int] | None = None) -> list[dict[str, Any]]:
        """Return known active `s2` sessions sorted by online status and recent activity."""
        counts = online_counts or {}
        now_unix = int(time.time())
        with self._lock:
            self._prune_sessions_meta_locked(now_unix)
            rows: list[dict[str, Any]] = []
            for sid, meta in self._sessions_meta.items():
                rows.append(
                    {
                        "session_id": sid,
                        "device_label": str(meta.get("device_label") or "Unknown"),
                        "ip": str(meta.get("ip") or ""),
                        "created_ts": int(meta.get("created_ts") or 0),
                        "last_seen_ts": int(meta.get("last_seen_ts") or 0),
                        "exp_ts": int(meta.get("exp_ts") or 0),
                        "online_connections": int(counts.get(sid, 0)),
                        "revoked": sid in self._revoked_sessions,
                    }
                )
        rows.sort(
            key=lambda r: (
                r["online_connections"] > 0,
                r["last_seen_ts"],
            ),
            reverse=True,
        )
        return rows

    def revoke_session(self, session_id: str) -> tuple[bool, str]:
        """Persistently revoke one `s2` session ID without evicting unexpired revocations."""
        clean_sid = (session_id or "").strip()
        if not clean_sid or not clean_sid.startswith("d_") or "." in clean_sid:
            return False, "invalid_session_id"

        now_unix = int(time.time())
        with self._lock:
            if not self._check_state_file_intact_locked():
                return False, "auth_state_corrupted"

            # Purge strictly expired revocation entries first
            expired = [k for k, exp_ts in self._revoked_sessions.items() if exp_ts < now_unix]
            for k in expired:
                self._revoked_sessions.pop(k, None)

            if clean_sid not in self._revoked_sessions and len(self._revoked_sessions) >= self.MAX_REVOKED_SESSIONS:
                return False, "revocation_table_full"

            meta = self._sessions_meta.get(clean_sid)
            meta_exp = int(meta.get("exp_ts") or 0) if meta else 0
            # Note: issue_session_token caps every s2 expiry at MAX_SESSION_TTL_SEC (30d),
            # so retaining an unknown-SID revocation entry for MAX_SESSION_TTL_SEC guarantees coverage.
            retain_until = meta_exp if meta_exp > now_unix else (now_unix + self.MAX_SESSION_TTL_SEC)
            existing_rev = int(self._revoked_sessions.get(clean_sid) or 0)
            retain_until = max(existing_rev, retain_until)

            next_rev = dict(self._revoked_sessions)
            next_rev[clean_sid] = retain_until
            next_sess = {k: v for k, v in self._sessions_meta.items() if k != clean_sid}
            if not self._persist_auth_state_locked(
                min_epoch=self.auth_epoch,
                revoked_sessions=next_rev,
                sessions_meta=next_sess,
            ):
                return False, "persist_failed"

            self._revoked_sessions = next_rev
            self._sessions_meta = next_sess
            return True, "ok"

    def authenticate_and_issue_session_detailed(
        self,
        raw_credential: str,
        ip: str,
        *,
        ttl_sec: float,
        device_label: str = "",
        allow_master: bool = True,
    ) -> tuple[str, str, str, int]:
        """Verify credential and return `(status, sess_tok, sid, exp_ts)` while continuously holding `self._lock`.

        Inherits remaining `old_exp` cap across BOTH `s2` and legacy expiring tokens (not just `s2`),
        preserving `sid` when the presented credential already identifies an `s2` session.
        """
        with self._lock:
            ok_tok, _ep, old_exp, old_sid = self.verify_credential_detailed(
                raw_credential,
                ip,
                allow_master=allow_master,
                record_failure=True,
            )
            if not ok_tok:
                return "unauthorized", "", "", 0
            eff_ttl = float(ttl_sec)
            sid_arg: str | None = None
            max_exp_cap = 0
            if old_exp > 0:
                rem = int(old_exp) - int(time.time())
                if rem < 15:
                    return "unauthorized", "", "", 0
                eff_ttl = min(eff_ttl, float(rem))
                max_exp_cap = int(old_exp)
            if old_sid:
                sid_arg = old_sid
            self.clear_media_failures(ip)
            sess_tok = self.issue_session_token(
                ttl_sec=eff_ttl,
                device_label=device_label,
                ip=ip,
                session_id=sid_arg,
                max_exp_ts=max_exp_cap,
            )
            if not sess_tok:
                return "issue_failed", "", "", 0
            parts = sess_tok.split(".")
            if len(parts) != 6 or parts[0] != "s2" or not parts[3].startswith("d_") or not parts[2].isdigit():
                return "issue_failed", "", "", 0
            return "ok", sess_tok, parts[3], int(parts[2])

    def authenticate_and_issue_session_token(
        self,
        raw_credential: str,
        ip: str,
        *,
        ttl_sec: float,
        device_label: str = "",
        allow_master: bool = True,
    ) -> tuple[bool, str, str]:
        """Verify credential and issue an `s2` session token continuously holding `self._lock`."""
        status, sess_tok, login_sid, _exp = self.authenticate_and_issue_session_detailed(
            raw_credential,
            ip,
            ttl_sec=ttl_sec,
            device_label=device_label,
            allow_master=allow_master,
        )
        if status == "unauthorized":
            return False, "", ""
        if status != "ok":
            return True, "", ""
        return True, sess_tok, login_sid

    def revoke_and_rotate(self, env_path: Path | None = None) -> tuple[bool, str, int]:
        """Atomically persist a newly rotated `WEB_ACCESS_TOKEN`, increment `min_epoch`, and clear device state.

        Target identity contract: when both `self.env_path` and an explicit `env_path` are provided,
        equality uses exact case-sensitive string comparison after `expanduser()` + lexical
        `os.path.abspath()`, refusing case-only aliases as well as distinct `.env`/`.ENV` files
        on case-sensitive Windows directories.
        """
        new_token = secrets.token_urlsafe(24)
        new_salt = secrets.token_hex(16)
        raw_target = env_path if env_path is not None else self.env_path
        with self._lock:
            if self._state_file is not None and raw_target is None:
                return False, "持久模式轮换必须提供可写 .env 路径，已拒绝仅内存轮换", self.auth_epoch

            def _expand_and_abs_env(p: Path) -> tuple[Path, Path]:
                exp_p = Path(p).expanduser()
                return exp_p, Path(os.path.abspath(str(exp_p)))

            exp_arg_env: Path | None = None
            abs_arg_env: Path | None = None
            exp_self_env: Path | None = None
            abs_self_env: Path | None = None
            if self.env_path is not None and env_path is not None:
                try:
                    exp_arg_env, abs_arg_env = _expand_and_abs_env(env_path)
                    _reject_symlink_ancestors(exp_arg_env)
                except (OSError, RuntimeError):
                    return False, "轮换目标 .env 路径无效或所在目录包含符号链接/重解析点，已拒绝轮换", self.auth_epoch
                if _lstat_file_state(exp_arg_env) == "invalid":
                    return False, "轮换目标 .env 为符号链接或非常规文件，已拒绝轮换", self.auth_epoch
                try:
                    exp_self_env, abs_self_env = _expand_and_abs_env(self.env_path)
                except (OSError, RuntimeError):
                    return False, "启动权威 .env 路径展开失败，已拒绝轮换", self.auth_epoch
                if str(abs_arg_env) != str(abs_self_env):
                    return (
                        False,
                        "轮换目标 .env 路径与启动权威配置路径不一致，已拒绝轮换",
                        self.auth_epoch,
                    )

            canonical_env: Path | None = None
            if self.env_path is not None:
                try:
                    if exp_self_env is None or abs_self_env is None:
                        exp_self_env, abs_self_env = _expand_and_abs_env(self.env_path)
                    _reject_symlink_ancestors(exp_self_env)
                except (OSError, RuntimeError):
                    return False, "启动权威 .env 路径展开失败或所在目录包含符号链接/重解析点，已拒绝轮换", self.auth_epoch
                if _lstat_file_state(exp_self_env) == "invalid":
                    return False, "目标 .env 为符号链接或非常规文件，已拒绝轮换", self.auth_epoch
                canonical_env = abs_self_env
            elif raw_target is not None:
                try:
                    exp_raw_env, canonical_env = _expand_and_abs_env(raw_target)
                    _reject_symlink_ancestors(exp_raw_env)
                except (OSError, RuntimeError):
                    return False, "目标 .env 路径无效或所在目录包含符号链接/重解析点，已拒绝轮换", self.auth_epoch
                if _lstat_file_state(exp_raw_env) == "invalid":
                    return False, "目标 .env 为符号链接或非常规文件，已拒绝轮换", self.auth_epoch

            hwm_ep, hwm_unreadable = self._read_epoch_hwm_status_locked()
            if hwm_unreadable:
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
                return False, "高水位代次文件存在但不可读或已损坏，已拒绝降级轮换", self.auth_epoch
            marker_ep, marker_unreadable = self._read_marker_epoch_status_locked(
                allow_legacy_v1=not self._marker_v2_required
            )
            if marker_unreadable:
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
                return False, "认证状态标记存在但已损坏、截断或非普通文件，已拒绝降级轮换", self.auth_epoch
            state_ep, _state_unreadable = self._read_state_file_epoch_status_locked()

            old_token = self.access_token
            next_epoch = max(self.auth_epoch, hwm_ep or 1, marker_ep or 1, state_ep or 1) + 1
            was_corrupted = self._state_corrupted
            prior_pending = self._has_pending_flag_locked()
            if self._rotation_pending is not None and not self._write_pending_flag_locked("rotation_in_progress"):
                if self._state_corrupted:
                    return False, "写入轮换锁定标记后核验失败，已进入隔离保护", self.auth_epoch
                return False, "写入轮换锁定标记失败，已保留原状态", self.auth_epoch

            if canonical_env is not None:
                try:
                    atomic_write_env_token(canonical_env, new_token)
                except _PostReplaceError as post_exc:
                    self._state_corrupted = True
                    self._revoked_sessions.clear()
                    self._sessions_meta.clear()
                    return False, f"新密钥落盘后校验失败，已保持隔离保护：{post_exc}", self.auth_epoch
                except Exception as exc:
                    if not was_corrupted and not prior_pending:
                        clr_ok, clr_reason = self._clear_pending_flag_status_locked()
                        if not clr_ok:
                            self._state_corrupted = True
                            self._revoked_sessions.clear()
                            self._sessions_meta.clear()
                            if clr_reason == "dir_fsync_failed":
                                return (
                                    False,
                                    f"原子写入新密钥失败，轮换标记已删除但目录同步失败，当前进程已隔离（重启后请核验磁盘状态）：{exc}",
                                    self.auth_epoch,
                                )
                            return (
                                False,
                                f"原子写入新密钥失败且无法清理轮换锁定标记，已进入隔离保护：{exc}",
                                self.auth_epoch,
                            )
                        return False, f"原子写入新密钥失败，已保留原状态：{exc}", self.auth_epoch
                    return False, f"原子写入新密钥失败，已保持隔离保护：{exc}", self.auth_epoch

            if not self._persist_auth_state_locked(
                min_epoch=next_epoch,
                revoked_sessions={},
                sessions_meta={},
                state_salt=new_salt,
                allow_create_marker=True,
                keep_pending_managed_by_caller=True,
            ):
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
                if canonical_env is not None:
                    try:
                        atomic_write_env_token(canonical_env, old_token)
                        logger.warning(
                            "Rolled back .env token after auth_state persist failure (env=%s, restored=True)",
                            canonical_env,
                        )
                    except Exception as rb_exc:
                        logger.error(
                            "Failed to roll back .env token after auth_state persist failure (env=%s, restored=False, err=%s)",
                            canonical_env,
                            type(rb_exc).__name__,
                        )
                return False, "原子写入 auth_state.json 失败，已保持隔离保护", self.auth_epoch

            clr_fin_ok, clr_fin_reason = self._clear_pending_flag_status_locked()
            if not clr_fin_ok:
                self._state_corrupted = True
                self._revoked_sessions.clear()
                self._sessions_meta.clear()
                if clr_fin_reason == "dir_fsync_failed":
                    return (
                        False,
                        "新密钥与状态已落盘，但清理轮换标记时目录同步失败，当前进程已隔离（重启后请核验磁盘状态）",
                        self.auth_epoch,
                    )
                return False, "清理轮换锁定标记失败，已保持隔离保护", self.auth_epoch

            self.access_token = new_token
            self.auth_epoch = next_epoch
            self._state_salt = new_salt
            self._pairing_codes.clear()
            self._revoked_sessions.clear()
            self._sessions_meta.clear()
            self._state_corrupted = False
            return True, new_token, self.auth_epoch
