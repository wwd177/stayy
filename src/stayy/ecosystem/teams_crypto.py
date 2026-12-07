"""Zero-dependency pure-Python AES-256-GCM & Win32 DPAPI CredentialVault for native Stayy Teams.

Byte-for-byte compatible with legacy `credentials.vault.json` and `.vault_master.dpapi`:
- Scheme `stayy-dpapi-aes256gcm`: 32B DPAPI-protected master key, 12B random IV, 16B GCM auth tag,
  AAD = `f"stayy-st-vault-v2|{cred_ref}".encode("utf-8")`.
- Legacy fallback `aes-256-gcm`: deterministic local vault key, 12B IV, 16B tag, empty AAD.
- Fail-closed integrity verification on load; `.bak` scrubbing on secret revocation.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import getpass
import hashlib
import json
import os
import secrets
import socket
import sys
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

from ..agents.base import is_path_safe_no_reparse
from ..auth import restrict_directory_to_current_user, restrict_file_to_current_user


def atomic_replace_with_retry(tmp_path: Path, dst_path: Path, *, retries: int = 5) -> None:
    """Atomically replace `dst_path` with `tmp_path`, retrying transient Windows PermissionError & cleaning `.tmp`."""
    try:
        delay = 0.02
        for attempt in range(max(1, int(retries))):
            try:
                tmp_path.replace(dst_path)
                return
            except PermissionError:
                if sys.platform != "win32" or attempt >= retries - 1:
                    raise
                time.sleep(delay)
                delay = min(0.32, delay * 2.0)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

# ---------------------------------------------------------------------------
# Win32 DPAPI helpers (exact compatibility with existing `.vault_master.dpapi`)
# ---------------------------------------------------------------------------


def protect_bytes_dpapi(raw: bytes, *, description: str = "StayySuperTeamsVault") -> bytes:
    """Protect bytes using Win32 CryptProtectData bound to the current Windows user."""
    if sys.platform != "win32":
        raise RuntimeError("Win32 DPAPI is only supported on Windows")
    if not isinstance(raw, (bytes, bytearray)) or len(raw) == 0:
        raise ValueError("DPAPI plaintext cannot be empty")

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    raw_bytes = bytes(raw)
    buf = (ctypes.c_ubyte * len(raw_bytes)).from_buffer_copy(raw_bytes)
    in_blob = _DATA_BLOB(len(raw_bytes), buf)
    out_blob = _DATA_BLOB()
    cryptprotect_ui_forbidden = 0x01
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        description,
        None,
        None,
        None,
        cryptprotect_ui_forbidden,
        ctypes.byref(out_blob),
    ):
        err = ctypes.get_last_error()
        raise OSError(f"CryptProtectData failed (winerr={err})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def unprotect_bytes_dpapi(blob: bytes) -> bytes:
    """Decrypt bytes previously protected by Win32 CryptProtectData."""
    if sys.platform != "win32":
        raise RuntimeError("Win32 DPAPI is only supported on Windows")
    if not isinstance(blob, (bytes, bytearray)) or len(blob) == 0:
        raise ValueError("DPAPI ciphertext cannot be empty")

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    raw_blob = bytes(blob)
    buf = (ctypes.c_ubyte * len(raw_blob)).from_buffer_copy(raw_blob)
    in_blob = _DATA_BLOB(len(raw_blob), buf)
    out_blob = _DATA_BLOB()
    cryptprotect_ui_forbidden = 0x01
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        cryptprotect_ui_forbidden,
        ctypes.byref(out_blob),
    ):
        err = ctypes.get_last_error()
        raise OSError(f"CryptUnprotectData failed (winerr={err})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _vault_has_dpapi_entries(vault_path: Path) -> bool:
    if not vault_path.is_file():
        return False
    try:
        parsed = json.loads(vault_path.read_text(encoding="utf-8"))
        entries = parsed.get("entries") if isinstance(parsed, dict) else None
        if isinstance(entries, dict):
            return any(
                isinstance(v, dict) and v.get("scheme") == "stayy-dpapi-aes256gcm"
                for v in entries.values()
            )
    except Exception:
        # Malformed vault file must also fail-closed!
        return True
    return False


def ensure_or_load_vault_master_key(data_dir: Path) -> bytes:
    """Load or atomically initialize the DPAPI-protected 32-byte master key, failing closed on missing/corrupt state."""
    data_dir.mkdir(parents=True, exist_ok=True)
    restrict_directory_to_current_user(data_dir)
    if not is_path_safe_no_reparse(data_dir):
        raise RuntimeError("团队群聊数据目录存在不安全的符号链接或目录联结")
    master_file = data_dir / ".vault_master.dpapi"
    vault_file = data_dir / "credentials.vault.json"

    if master_file.is_symlink():
        raise RuntimeError("团队群聊主密钥文件存在不安全的符号链接")
    if master_file.is_file():
        if not is_path_safe_no_reparse(master_file):
            raise RuntimeError("团队群聊主密钥文件存在不安全的符号链接或目录联结")
        blob = master_file.read_bytes()
        if sys.platform == "win32":
            key_bytes = unprotect_bytes_dpapi(blob)
        else:
            key_bytes = blob
        if len(key_bytes) != 32:
            raise RuntimeError("团队群聊主密钥长度校验失败（必须为 32 字节），拒绝覆盖密钥库")
        return key_bytes

    if _vault_has_dpapi_entries(vault_file):
        raise RuntimeError(
            "检测到 credentials.vault.json 已包含 DPAPI 托管密钥但缺失 .vault_master.dpapi；"
            "严禁生成替代密钥，已拒绝启动（Fail-Closed）"
        )

    new_key = secrets.token_bytes(32)
    out_blob = protect_bytes_dpapi(new_key) if sys.platform == "win32" else new_key
    tmp_file = data_dir / f".vault_master.dpapi.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    if sys.platform != "win32":
        fd = os.open(str(tmp_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, out_blob)
        finally:
            os.close(fd)
    else:
        tmp_file.write_bytes(out_blob)
        restrict_file_to_current_user(tmp_file)
    atomic_replace_with_retry(tmp_file, master_file)
    restrict_file_to_current_user(master_file)
    if sys.platform != "win32":
        try:
            os.chmod(master_file, 0o600)
        except OSError:
            pass
    return new_key


def derive_local_vault_key(data_dir: Path | str) -> bytes:
    """Derive legacy local AES-256 key matching Node `deriveLocalVaultKey`."""
    try:
        user = getpass.getuser()
    except Exception:
        user = os.getenv("USERNAME") or os.getenv("USER") or ""
    host = socket.gethostname()
    resolved = os.path.abspath(str(data_dir))
    seed = f"super-teams-vault-v1|{host}|{user}|{resolved}"
    return hashlib.sha256(seed.encode("utf-8")).digest()


# ---------------------------------------------------------------------------
# Zero-dependency AES-256-GCM via Win32 CNG (`bcrypt.dll`) or OpenSSL `libcrypto`
# ---------------------------------------------------------------------------


class _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint32),
        ("dwInfoVersion", ctypes.c_uint32),
        ("pbNonce", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbNonce", ctypes.c_uint32),
        ("pbAuthData", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbAuthData", ctypes.c_uint32),
        ("pbTag", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbTag", ctypes.c_uint32),
        ("pbMacContext", ctypes.POINTER(ctypes.c_ubyte)),
        ("cbMacContext", ctypes.c_uint32),
        ("cbAAD", ctypes.c_uint32),
        ("cbData", ctypes.c_uint64),
        ("dwFlags", ctypes.c_uint32),
    ]


def _bcrypt_aes_gcm(
    *,
    encrypt: bool,
    key: bytes,
    iv: bytes,
    data: bytes,
    aad: bytes = b"",
    tag: bytes = b"",
) -> tuple[bytes, bytes]:
    """Perform AES-256-GCM encrypt/decrypt via Windows CNG `bcrypt.dll`."""
    bcrypt = ctypes.WinDLL("bcrypt")
    NTSTATUS = ctypes.c_long
    BCRYPT_HANDLE = ctypes.c_void_p

    bcrypt.BCryptOpenAlgorithmProvider.argtypes = [
        ctypes.POINTER(BCRYPT_HANDLE),
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
    ]
    bcrypt.BCryptOpenAlgorithmProvider.restype = NTSTATUS
    bcrypt.BCryptSetProperty.argtypes = [
        BCRYPT_HANDLE,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    bcrypt.BCryptSetProperty.restype = NTSTATUS
    bcrypt.BCryptGenerateSymmetricKey.argtypes = [
        BCRYPT_HANDLE,
        ctypes.POINTER(BCRYPT_HANDLE),
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    bcrypt.BCryptGenerateSymmetricKey.restype = NTSTATUS
    bcrypt.BCryptDestroyKey.argtypes = [BCRYPT_HANDLE]
    bcrypt.BCryptDestroyKey.restype = NTSTATUS
    bcrypt.BCryptCloseAlgorithmProvider.argtypes = [BCRYPT_HANDLE, wintypes.DWORD]
    bcrypt.BCryptCloseAlgorithmProvider.restype = NTSTATUS

    op_fn = bcrypt.BCryptEncrypt if encrypt else bcrypt.BCryptDecrypt
    op_fn.argtypes = [
        BCRYPT_HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.DWORD,
    ]
    op_fn.restype = NTSTATUS

    h_alg = BCRYPT_HANDLE()
    h_key = BCRYPT_HANDLE()
    status = bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0)
    if status != 0:
        raise OSError(f"BCryptOpenAlgorithmProvider failed: 0x{status & 0xFFFFFFFF:08X}")
    try:
        gcm_mode = "ChainingModeGCM".encode("utf-16-le") + b"\x00\x00"
        gcm_buf = ctypes.create_string_buffer(gcm_mode, len(gcm_mode))
        status = bcrypt.BCryptSetProperty(h_alg, "ChainingMode", gcm_buf, len(gcm_mode), 0)
        if status != 0:
            raise OSError(f"BCryptSetProperty(GCM) failed: 0x{status & 0xFFFFFFFF:08X}")

        key_buf = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
        status = bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(h_key), None, 0, key_buf, len(key), 0)
        if status != 0:
            raise OSError(f"BCryptGenerateSymmetricKey failed: 0x{status & 0xFFFFFFFF:08X}")
        try:
            iv_buf = (ctypes.c_ubyte * len(iv)).from_buffer_copy(iv)
            if encrypt:
                tag_buf = (ctypes.c_ubyte * 16)()
            else:
                if len(tag) != 16:
                    raise ValueError("AES-GCM auth tag must be 16 bytes")
                tag_buf = (ctypes.c_ubyte * len(tag)).from_buffer_copy(tag)

            auth_info = _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO()
            auth_info.cbSize = ctypes.sizeof(_BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO)
            auth_info.dwInfoVersion = 1
            auth_info.pbNonce = iv_buf
            auth_info.cbNonce = len(iv)
            auth_info.pbTag = tag_buf
            auth_info.cbTag = len(tag_buf)

            aad_buf = None
            if aad:
                aad_buf = (ctypes.c_ubyte * len(aad)).from_buffer_copy(aad)
                auth_info.pbAuthData = aad_buf
                auth_info.cbAuthData = len(aad)

            in_len = len(data)
            in_buf = (ctypes.c_ubyte * max(1, in_len))()
            if in_len:
                ctypes.memmove(in_buf, data, in_len)
            out_buf = (ctypes.c_ubyte * max(1, in_len))()
            cb_result = wintypes.DWORD(0)

            status = op_fn(
                h_key,
                in_buf if in_len else None,
                in_len,
                ctypes.byref(auth_info),
                None,
                0,
                out_buf if in_len else None,
                in_len,
                ctypes.byref(cb_result),
                0,
            )
            if status != 0:
                raise ValueError(f"AES-GCM {'encrypt' if encrypt else 'decrypt'} failed: 0x{status & 0xFFFFFFFF:08X}")

            out_bytes = bytes(out_buf[: cb_result.value]) if cb_result.value else b""
            out_tag = bytes(tag_buf)
            return out_bytes, out_tag
        finally:
            bcrypt.BCryptDestroyKey(h_key)
    finally:
        bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)


_LIBCRYPTO_CACHE: ctypes.CDLL | None = None


def _load_openssl_libcrypto() -> ctypes.CDLL:
    global _LIBCRYPTO_CACHE
    if _LIBCRYPTO_CACHE is not None:
        return _LIBCRYPTO_CACHE

    candidates: list[str] = []
    if sys.platform == "win32":
        py_dir = Path(sys.base_prefix)
        for dll_dir in (py_dir / "DLLs", py_dir):
            if dll_dir.is_dir():
                for p in sorted(dll_dir.glob("libcrypto*.dll"), reverse=True):
                    candidates.append(str(p))
    else:
        found = ctypes.util.find_library("crypto")
        if found:
            candidates.append(found)
        candidates.extend(["libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.dylib"])

    for cand in candidates:
        try:
            lib = ctypes.CDLL(cand)
            if hasattr(lib, "EVP_aes_256_gcm") and hasattr(lib, "EVP_CIPHER_CTX_new"):
                _LIBCRYPTO_CACHE = lib
                return lib
        except OSError:
            continue
    raise RuntimeError("未能加载 OpenSSL libcrypto AES-256-GCM 接口")


def _openssl_aes_gcm(
    *,
    encrypt: bool,
    key: bytes,
    iv: bytes,
    data: bytes,
    aad: bytes = b"",
    tag: bytes = b"",
) -> tuple[bytes, bytes]:
    lib = _load_openssl_libcrypto()
    EVP_CTRL_GCM_SET_IVLEN = 0x9
    EVP_CTRL_GCM_GET_TAG = 0x10
    EVP_CTRL_GCM_SET_TAG = 0x11

    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    lib.EVP_CIPHER_CTX_ctrl.restype = ctypes.c_int

    init_fn = lib.EVP_EncryptInit_ex if encrypt else lib.EVP_DecryptInit_ex
    upd_fn = lib.EVP_EncryptUpdate if encrypt else lib.EVP_DecryptUpdate
    fin_fn = lib.EVP_EncryptFinal_ex if encrypt else lib.EVP_DecryptFinal_ex

    init_fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    init_fn.restype = ctypes.c_int
    upd_fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
    upd_fn.restype = ctypes.c_int
    fin_fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    fin_fn.restype = ctypes.c_int

    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        cipher = lib.EVP_aes_256_gcm()
        if init_fn(ctx, cipher, None, None, None) != 1:
            raise ValueError("EVP init(cipher) failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, len(iv), None) != 1:
            raise ValueError("EVP set ivlen failed")
        if init_fn(ctx, None, None, key, iv) != 1:
            raise ValueError("EVP init(key, iv) failed")
        out_len = ctypes.c_int(0)
        if aad:
            if upd_fn(ctx, None, ctypes.byref(out_len), aad, len(aad)) != 1:
                raise ValueError("EVP AAD update failed")

        out_buf = ctypes.create_string_buffer(len(data) + 16)
        n1 = ctypes.c_int(0)
        if data:
            if upd_fn(ctx, out_buf, ctypes.byref(n1), data, len(data)) != 1:
                raise ValueError("EVP data update failed")

        if not encrypt:
            if len(tag) != 16:
                raise ValueError("AES-GCM auth tag must be 16 bytes")
            tag_c = ctypes.create_string_buffer(tag, 16)
            if lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_c) != 1:
                raise ValueError("EVP set tag failed")

        tail_buf = ctypes.create_string_buffer(16)
        n2 = ctypes.c_int(0)
        if fin_fn(ctx, tail_buf, ctypes.byref(n2)) != 1:
            raise ValueError("AES-GCM auth tag verification failed")

        out_bytes = out_buf.raw[: n1.value] + tail_buf.raw[: n2.value]
        if encrypt:
            tag_out = ctypes.create_string_buffer(16)
            if lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_out) != 1:
                raise ValueError("EVP get tag failed")
            return out_bytes, tag_out.raw[:16]
        return out_bytes, tag
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def aes256_gcm_encrypt(key: bytes, plaintext: bytes, *, aad: bytes = b"", iv: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    """Encrypt with AES-256-GCM; returns `(iv, ciphertext, tag)`."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM key must be 32 bytes")
    nonce = iv if iv is not None else secrets.token_bytes(12)
    if len(nonce) != 12:
        raise ValueError("AES-256-GCM IV must be 12 bytes")
    if sys.platform == "win32":
        ct, tag = _bcrypt_aes_gcm(encrypt=True, key=key, iv=nonce, data=plaintext, aad=aad)
    else:
        ct, tag = _openssl_aes_gcm(encrypt=True, key=key, iv=nonce, data=plaintext, aad=aad)
    return nonce, ct, tag


def aes256_gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, *, aad: bytes = b"") -> bytes:
    """Decrypt with AES-256-GCM and verify 16-byte authentication tag."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM key must be 32 bytes")
    if len(iv) != 12 or len(tag) != 16:
        raise ValueError("Invalid IV or auth tag length")
    if sys.platform == "win32":
        pt, _ = _bcrypt_aes_gcm(encrypt=False, key=key, iv=iv, data=ciphertext, aad=aad, tag=tag)
    else:
        pt, _ = _openssl_aes_gcm(encrypt=False, key=key, iv=iv, data=ciphertext, aad=aad, tag=tag)
    return pt


# ---------------------------------------------------------------------------
# CredentialVault (100% compatible with production credentials.vault.json)
# ---------------------------------------------------------------------------


class CredentialVault:
    """Encrypted credential store compatible with Super Teams `credentials.vault.json`."""

    def __init__(self, data_dir: Path | str, *, master_key_bytes: bytes | None = None) -> None:
        self.data_dir = Path(data_dir)
        self.vault_path = self.data_dir / "credentials.vault.json"
        self.master_key: bytes | None = (
            bytes(master_key_bytes)
            if isinstance(master_key_bytes, (bytes, bytearray)) and len(master_key_bytes) == 32
            else None
        )
        self.entries: dict[str, dict[str, Any]] = {}
        self._load()
        self._verify_integrity_fail_closed()

    def _can_use_dpapi_master(self) -> bool:
        return self.master_key is not None and len(self.master_key) == 32

    def _load(self) -> None:
        if not self.vault_path.is_file():
            return
        if not is_path_safe_no_reparse(self.vault_path):
            raise RuntimeError("credentials.vault.json 存在不安全的符号链接或目录联结")
        try:
            parsed = json.loads(self.vault_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise RuntimeError(f"凭证库损坏，拒绝静默覆盖（Fail-Closed）: {exc}") from exc
        if isinstance(parsed, dict) and isinstance(parsed.get("entries"), dict):
            self.entries = {
                str(k): v for k, v in parsed["entries"].items() if isinstance(v, dict)
            }

    def _verify_integrity_fail_closed(self) -> None:
        for ref, item in list(self.entries.items()):
            if item.get("scheme") == "stayy-dpapi-aes256gcm":
                if not self._can_use_dpapi_master():
                    raise RuntimeError(
                        "发现 DPAPI 托管加密密钥，但缺少主密钥句柄，拒绝打开凭证库 (Fail-Closed)"
                    )
                dec = self._decrypt_dpapi_gcm(ref, item)
                if not dec:
                    raise RuntimeError(
                        f"DPAPI 托管条目 {ref} 解密或认证标签校验失败，拒绝加载或覆盖凭证库"
                    )

    def _decrypt_dpapi_gcm(self, cred_ref: str, item: dict[str, Any]) -> str:
        if not self._can_use_dpapi_master():
            return ""
        iv_b64 = item.get("iv")
        tag_b64 = item.get("tag")
        payload_b64 = item.get("payload")
        if not (isinstance(iv_b64, str) and isinstance(tag_b64, str) and isinstance(payload_b64, str)):
            return ""
        try:
            iv = base64.b64decode(iv_b64)
            tag = base64.b64decode(tag_b64)
            ct = base64.b64decode(payload_b64)
            aad = f"stayy-st-vault-v2|{cred_ref}".encode("utf-8")
            assert self.master_key is not None
            pt = aes256_gcm_decrypt(self.master_key, iv, ct, tag, aad=aad)
            return pt.decode("utf-8")
        except Exception:
            return ""

    def _decrypt_legacy_gcm(self, item: dict[str, Any]) -> str:
        iv_b64 = item.get("iv")
        tag_b64 = item.get("tag")
        payload_b64 = item.get("payload")
        if not (isinstance(iv_b64, str) and isinstance(tag_b64, str) and isinstance(payload_b64, str)):
            return ""
        try:
            key = derive_local_vault_key(self.data_dir)
            iv = base64.b64decode(iv_b64)
            tag = base64.b64decode(tag_b64)
            ct = base64.b64decode(payload_b64)
            pt = aes256_gcm_decrypt(key, iv, ct, tag, aad=b"")
            return pt.decode("utf-8")
        except Exception:
            return ""

    def _persist(self, *, scrub_backup: bool = False) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        restrict_directory_to_current_user(self.data_dir)
        body = json.dumps({"version": 2, "entries": self.entries}, ensure_ascii=False, indent=2)
        tmp = self.data_dir / f"credentials.vault.json.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        bak = self.data_dir / "credentials.vault.json.bak"

        def _write_secure(path: Path, text: str) -> None:
            if sys.platform != "win32":
                fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    os.write(fd, text.encode("utf-8"))
                finally:
                    os.close(fd)
            else:
                path.write_text(text, encoding="utf-8")
                restrict_file_to_current_user(path)

        _write_secure(tmp, body)
        if scrub_backup:
            try:
                _write_secure(bak, body)
            except OSError:
                try:
                    if bak.is_file():
                        bak.unlink()
                except OSError:
                    pass
        elif self.vault_path.is_file():
            try:
                _write_secure(bak, self.vault_path.read_text(encoding="utf-8"))
            except OSError:
                pass
        atomic_replace_with_retry(tmp, self.vault_path)
        restrict_file_to_current_user(self.vault_path)

    def set_secret(self, cred_ref: str, plain_text: str) -> None:
        ref = str(cred_ref or "").strip()
        if not ref:
            return
        clean = str(plain_text or "").strip()
        if not clean:
            self.delete_secret(ref)
            return
        had_existing = ref in self.entries
        if had_existing and self.get_secret(ref) == clean:
            return
        if self._can_use_dpapi_master():
            assert self.master_key is not None
            aad = f"stayy-st-vault-v2|{ref}".encode("utf-8")
            iv, ct, tag = aes256_gcm_encrypt(self.master_key, clean.encode("utf-8"), aad=aad)
            self.entries[ref] = {
                "scheme": "stayy-dpapi-aes256gcm",
                "iv": base64.b64encode(iv).decode("ascii"),
                "tag": base64.b64encode(tag).decode("ascii"),
                "payload": base64.b64encode(ct).decode("ascii"),
                "updatedAt": int(time.time() * 1000),
            }
        else:
            key = derive_local_vault_key(self.data_dir)
            iv, ct, tag = aes256_gcm_encrypt(key, clean.encode("utf-8"), aad=b"")
            self.entries[ref] = {
                "scheme": "aes-256-gcm",
                "iv": base64.b64encode(iv).decode("ascii"),
                "tag": base64.b64encode(tag).decode("ascii"),
                "payload": base64.b64encode(ct).decode("ascii"),
                "updatedAt": int(time.time() * 1000),
            }
        self._persist(scrub_backup=had_existing)

    def get_secret(self, cred_ref: str) -> str:
        ref = str(cred_ref or "").strip()
        if not ref:
            return ""
        item = self.entries.get(ref)
        if not isinstance(item, dict):
            return ""
        scheme = str(item.get("scheme") or "")
        if scheme == "stayy-dpapi-aes256gcm":
            return self._decrypt_dpapi_gcm(ref, item)
        if scheme == "aes-256-gcm":
            return self._decrypt_legacy_gcm(item)
        return ""

    def delete_secret(self, cred_ref: str) -> None:
        ref = str(cred_ref or "").strip()
        if ref and ref in self.entries:
            del self.entries[ref]
            self._persist(scrub_backup=True)

    def has_secret(self, cred_ref: str) -> bool:
        return bool(self.get_secret(cred_ref))


__all__ = [
    "CredentialVault",
    "aes256_gcm_decrypt",
    "aes256_gcm_encrypt",
    "derive_local_vault_key",
    "ensure_or_load_vault_master_key",
    "protect_bytes_dpapi",
    "unprotect_bytes_dpapi",
]
