"""Stayy 纯 Python 原生 8 大 AI 专区空间清理目录规范、策略阈值与语义安全护栏。"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import os
import re
import sys
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

if sys.platform == "win32":

    class _CAT_GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", ctypes.c_ulong),
            ("Data2", ctypes.c_ushort),
            ("Data3", ctypes.c_ushort),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    _cat_shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    _cat_ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    _cat_shell32.SHGetKnownFolderPath.argtypes = [
        ctypes.POINTER(_CAT_GUID),
        wintypes.DWORD,
        wintypes.HANDLE,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _cat_shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    _cat_ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    _cat_ole32.CoTaskMemFree.restype = None

# 8 大内置 AI 专区标识
VALID_ZONE_SLUGS: frozenset[str] = frozenset(
    {
        "antigravity",
        "gpt-codex",
        "deepseek-harness",
        "claude-code",
        "ai-toolchains",
        "ai-ides",
        "local-ai-ecosystem",
        "system-drives",
    }
)

# 允许的两阶段冻结清理模式
ALLOWED_AUTOMATION_MODES: frozenset[str] = frozenset(
    {"DailySafe", "ScheduledTemp", "CustomSelection"}
)

# 默认策略阈值常量
DEFAULT_TEMP_MIN_AGE_DAYS = 3
DEFAULT_PACKAGE_CACHE_MIN_AGE_DAYS = 14
DEFAULT_WORKSPACE_MIN_AGE_DAYS = 7
DEFAULT_WORKSPACE_MIN_SIZE_MB = 200
DEFAULT_LOW_SPACE_ALERT_GB = 30
HARD_ACTIVE_FLOOR_HOURS = 72
MAX_PLAN_ENTRIES = 5000

# 大体积清理二次确认阈值：直接清理总字节 > 2 GiB 或文件数 > 20,000
LARGE_CLEANUP_BYTES_THRESHOLD = 2 * 1024 * 1024 * 1024
LARGE_CLEANUP_FILES_THRESHOLD = 20_000

# 标准 Electron 离线缓存 12 子目录集（仅扫缓存，绝不触碰登录态与数据库）
ELECTRON_CACHE_12: tuple[str, ...] = (
    "Cache",
    "CachedData",
    "Code Cache",
    "GPUCache",
    "GrShaderCache",
    "ShaderCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "blob_storage",
    os.path.join("Service Worker", "CacheStorage"),
    os.path.join("Crashpad", "reports"),
    os.path.join("Crashpad", "pending"),
)

# Antigravity IDE 8 项离线缓存集
ELECTRON_IDE_CACHE_8: tuple[str, ...] = (
    "Cache",
    "CachedData",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    os.path.join("Crashpad", "reports"),
    os.path.join("Crashpad", "pending"),
)

# Electron Partitions 6 子目录集
PARTITION_CACHE_6: tuple[str, ...] = (
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    os.path.join("Service Worker", "CacheStorage"),
)

# 工作区约定临时目录集合
WORKSPACE_SCRATCH_DIR_NAMES: frozenset[str] = frozenset(
    {
        "_tmp",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".parcel-cache",
        ".turbo",
    }
)

# 工作区遍历时需要跳过的只读/依赖/硬保护目录名
WORKSPACE_SKIP_WALK_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        ".git",
        ".venv",
        "venv",
        "runtime",
        "runtimes",
        "_缓存",
        "_文件中心",
        "store",
        "pnpm-home",
    }
)

HIGH_CONFIDENCE_DIR_RE = re.compile(
    r"^(clean-windows|e2e-isolated-.*|fixtures-.*|native-e2e-.*|stage-qa.*|build-tmp.*|tmp-stage.*)$",
    re.IGNORECASE,
)

# 语义护栏敏感文件名与敏感后缀（绝不允许进入待删集）
SENSITIVE_EXACT_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".ssh",
        ".env",
        "id_rsa",
        "id_ed25519",
        "credentials.json",
        "cookies",
        "login data",
        "local state",
        "comfyui",
    }
)

SENSITIVE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pem",
        ".key",
        ".pfx",
        ".p12",
        ".ppk",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".kdbx",
        ".sqlite-wal",
        ".sqlite-shm",
        ".sqlite-journal",
        ".sqlite3-wal",
        ".sqlite3-shm",
        ".db-wal",
        ".db-shm",
    }
)

# Windows 文件属性常量
FILE_ATTRIBUTE_READONLY = 0x00000001
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
CLOUD_PLACEHOLDER_MASK = (
    FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_RECALL_ON_OPEN
    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)


@dataclass(frozen=True)
class ZoneDefinition:
    """单个 AI 空间清理专区的静态元数据定义。"""

    slug: str
    id: str
    display_name: str
    process_names: tuple[str, ...]
    is_read_only_zone: bool = False


ZONE_DEFINITIONS: tuple[ZoneDefinition, ...] = (
    ZoneDefinition(
        slug="antigravity",
        id="Antigravity",
        display_name="Antigravity 专区",
        process_names=("Antigravity", "Antigravity IDE", "language_server"),
        is_read_only_zone=False,
    ),
    ZoneDefinition(
        slug="gpt-codex",
        id="GptCodex",
        display_name="GPT / Codex 专区",
        process_names=(
            "ChatGPT",
            "codex",
            "codex-code-mode-host",
            "codex-computer-use-swift",
        ),
        is_read_only_zone=False,
    ),
    ZoneDefinition(
        slug="deepseek-harness",
        id="DeepSeekHarness",
        display_name="DeepSeek Harness 专区",
        process_names=("DeepSeek Harness", "dsh", "dsh-desktop"),
        is_read_only_zone=False,
    ),
    ZoneDefinition(
        slug="claude-code",
        id="ClaudeCode",
        display_name="Claude Code / Desktop（只读诊断）",
        process_names=("claude", "Claude"),
        is_read_only_zone=True,
    ),
    ZoneDefinition(
        slug="ai-toolchains",
        id="AiToolchains",
        display_name="AI 工具链与模型雷达",
        process_names=(
            "uv",
            "pip",
            "npm",
            "pnpm",
            "bun",
            "ollama",
            "ollama app",
            "LM Studio",
        ),
        is_read_only_zone=False,
    ),
    ZoneDefinition(
        slug="ai-ides",
        id="AiIdes",
        display_name="AI IDE 专区（Cursor / Windsurf / Trae）",
        process_names=("Cursor", "Windsurf", "Trae"),
        is_read_only_zone=False,
    ),
    ZoneDefinition(
        slug="local-ai-ecosystem",
        id="LocalAiEcosystem",
        display_name="本地 AI 生态与虚拟盘雷达（只读）",
        process_names=("Docker Desktop", "com.docker.backend", "vmmem", "vmmemWSL"),
        is_read_only_zone=True,
    ),
    ZoneDefinition(
        slug="system-drives",
        id="SystemDrives",
        display_name="C 盘与全盘智能体检",
        process_names=(),
        is_read_only_zone=False,
    ),
)

ZONE_BY_SLUG: dict[str, ZoneDefinition] = {z.slug: z for z in ZONE_DEFINITIONS}


@dataclass
class CleanerSandboxRoots:
    """路径与环境依赖注入容器：默认绑定当前主机，测试可在 `tmp_path` 完全隔离运行。"""

    user_home: Path | None = None
    roaming: Path | None = None
    local_app: Path | None = None
    downloads: Path | None = None
    system_drive: Path | None = None
    windows_dir: Path | None = None
    program_data: Path | None = None
    stayy_inbox_dir: Path | None = None
    custom_codex_cache_root: Path | None = None
    extra_workspace_roots: tuple[Path, ...] = ()
    temp_min_age_days: int = DEFAULT_TEMP_MIN_AGE_DAYS
    workspace_min_age_days: int = DEFAULT_WORKSPACE_MIN_AGE_DAYS
    workspace_min_size_mb: int = DEFAULT_WORKSPACE_MIN_SIZE_MB
    # 测试专用故障注入与外部行为替换钩子
    simulate_access_denied_paths: frozenset[str] = field(default_factory=frozenset)
    running_processes_fn: Callable[[], dict[str, int]] | None = None
    recycle_fn: Callable[[Path], tuple[bool, str]] | None = None
    scan_delay_sec: float = 0.0
    large_bytes_threshold: int = LARGE_CLEANUP_BYTES_THRESHOLD
    large_files_threshold: int = LARGE_CLEANUP_FILES_THRESHOLD
    check_system_drives: bool = True


def _resolve_windows_downloads_dir(user_home: Path) -> Path:
    """解析 Windows 真实下载目录（支持用户将 Downloads 迁移至非系统盘）。"""
    if sys.platform == "win32":
        try:
            u = uuid.UUID("{374DE290-123F-4565-9164-39C4925E467B}")
            guid = _CAT_GUID(
                u.time_low,
                u.time_mid,
                u.time_hi_version,
                (ctypes.c_ubyte * 8).from_buffer_copy(u.bytes[8:]),
            )
            p_path = ctypes.c_void_p()
            hr = _cat_shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(p_path))
            if hr == 0:
                try:
                    raw_val = ctypes.wstring_at(p_path.value) if p_path.value else ""
                finally:
                    if p_path.value:
                        _cat_ole32.CoTaskMemFree(p_path)
                if raw_val:
                    res = Path(raw_val)
                    if res.is_dir():
                        return res
        except Exception:
            pass
    return user_home / "Downloads"


@dataclass(frozen=True)
class ResolvedCleanerRoots:
    """标准化解析后的各系统目录基准。"""

    user_home: Path
    roaming: Path
    local_app: Path
    downloads: Path
    system_drive: Path
    windows_dir: Path
    program_data: Path
    stayy_inbox_dir: Path | None
    custom_codex_cache_root: Path | None
    extra_workspace_roots: tuple[Path, ...]
    temp_min_age_days: int
    workspace_min_age_days: int
    workspace_min_size_mb: int
    simulate_access_denied_norm: frozenset[str]
    running_processes_fn: Callable[[], dict[str, int]] | None
    recycle_fn: Callable[[Path], tuple[bool, str]] | None
    scan_delay_sec: float
    large_bytes_threshold: int
    large_files_threshold: int
    check_system_drives: bool


def resolve_cleaner_roots(
    *,
    sandbox: CleanerSandboxRoots | None = None,
    local_app_data: Path | None = None,
    project_dir: Path | None = None,
) -> ResolvedCleanerRoots:
    """将沙盒配置或主机环境变量解析为确定性路径基准。"""
    sb = sandbox or CleanerSandboxRoots()
    user_home = sb.user_home or Path.home()
    if sb.roaming is not None:
        roaming = sb.roaming
    else:
        raw_ap = os.getenv("APPDATA")
        roaming = Path(raw_ap) if raw_ap else (user_home / "AppData" / "Roaming")
    if sb.local_app is not None:
        local_app = sb.local_app
    elif local_app_data is not None:
        local_app = local_app_data
    else:
        raw_la = os.getenv("LOCALAPPDATA")
        local_app = Path(raw_la) if raw_la else (user_home / "AppData" / "Local")
    downloads = sb.downloads or _resolve_windows_downloads_dir(user_home)

    if sb.system_drive is not None:
        sys_drive = sb.system_drive
    else:
        sd = (os.getenv("SystemDrive") or "C:").rstrip("\\/") + "\\"
        sys_drive = Path(sd) if sys.platform == "win32" else Path("/")

    if sb.windows_dir is not None:
        win_dir = sb.windows_dir
    else:
        win_dir = Path(os.getenv("WINDIR") or r"C:\Windows") if sys.platform == "win32" else Path("/usr")

    if sb.program_data is not None:
        prog_data = sb.program_data
    else:
        prog_data = Path(os.getenv("ProgramData") or r"C:\ProgramData") if sys.platform == "win32" else Path("/var")

    inbox_dir = sb.stayy_inbox_dir
    if inbox_dir is None and project_dir is not None:
        inbox_dir = Path(project_dir) / "inbox"

    denied_norm = frozenset(
        os.path.normcase(os.path.abspath(str(p))) for p in sb.simulate_access_denied_paths if str(p).strip()
    )
    return ResolvedCleanerRoots(
        user_home=user_home,
        roaming=roaming,
        local_app=local_app,
        downloads=downloads,
        system_drive=sys_drive,
        windows_dir=win_dir,
        program_data=prog_data,
        stayy_inbox_dir=inbox_dir,
        custom_codex_cache_root=sb.custom_codex_cache_root,
        extra_workspace_roots=tuple(sb.extra_workspace_roots),
        temp_min_age_days=max(1, min(90, int(sb.temp_min_age_days or DEFAULT_TEMP_MIN_AGE_DAYS))),
        workspace_min_age_days=max(3, min(180, int(sb.workspace_min_age_days or DEFAULT_WORKSPACE_MIN_AGE_DAYS))),
        workspace_min_size_mb=max(20, min(5000, int(sb.workspace_min_size_mb or DEFAULT_WORKSPACE_MIN_SIZE_MB))),
        simulate_access_denied_norm=denied_norm,
        running_processes_fn=sb.running_processes_fn,
        recycle_fn=sb.recycle_fn,
        scan_delay_sec=max(0.0, float(sb.scan_delay_sec or 0.0)),
        large_bytes_threshold=max(1, int(sb.large_bytes_threshold or LARGE_CLEANUP_BYTES_THRESHOLD)),
        large_files_threshold=max(1, int(sb.large_files_threshold or LARGE_CLEANUP_FILES_THRESHOLD)),
        check_system_drives=bool(sb.check_system_drives),
    )


def is_semantic_sensitive_name(name: str) -> bool:
    """语义安全护栏：拦截源码仓库、私钥、凭据、SQLite 数据库与浏览器登录态。"""
    low = (name or "").strip().lower()
    if not low:
        return False
    if low in SENSITIVE_EXACT_NAMES:
        return True
    if low.startswith(".env.") and low not in {".env.example", ".env.sample", ".env.template"}:
        return True
    for ext in SENSITIVE_EXTENSIONS:
        if low.endswith(ext):
            return True
    return False


def is_semantic_sensitive_path(path: Path) -> bool:
    """检查路径的末尾若干段是否命中语义保护资产。"""
    try:
        for part in path.parts[-6:]:
            if is_semantic_sensitive_name(part):
                return True
    except Exception:
        return True
    return False


def make_candidate_id(zone_slug: str, path: Path | str, action_type: str) -> str:
    """生成跨扫描稳定且不含宿主机明文路径的候选项唯一标识。"""
    norm = os.path.normcase(os.path.abspath(str(path)))
    digest = hashlib.sha1(f"{zone_slug}|{action_type}|{norm}".encode("utf-8")).hexdigest()[:12]
    return f"cand-{zone_slug}-{digest}"


def format_bytes_compact(size_bytes: int) -> str:
    """格式化字节容量为易读紧凑文本。"""
    val = float(max(0, int(size_bytes)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.1f} {unit}" if val >= 10 else f"{val:.2f} {unit}"
        val /= 1024.0
    return "0 B"


def normalize_path_key(path: Path | str) -> str:
    """生成用于安全前缀比较的规范化路径键（兼容 `C:\\` 与 `/` 根路径，不产生双斜杠失效）。"""
    norm = os.path.normcase(os.path.abspath(str(path)))
    if len(norm) > 1 and not (len(norm) == 3 and norm[1] == ":" and norm[2] in ("\\", "/")):
        norm = norm.rstrip("\\/")
    return norm


def is_norm_path_under(norm_path: str, norm_roots: frozenset[str]) -> bool:
    """判断规范化路径是否等于或位于任一规范化保护根目录下（精确兼容根路径）。"""
    if not norm_roots or not norm_path:
        return False
    for root in norm_roots:
        if not root:
            continue
        if norm_path == root:
            return True
        prefix = root if root.endswith(os.sep) else (root + os.sep)
        if norm_path.startswith(prefix):
            return True
    return False


def build_hard_protected_roots(roots: ResolvedCleanerRoots) -> frozenset[str]:
    """构建全局红区硬保护目录规范化集合（含红区自身联接真实目标，绝不允许任何动作删改）。"""
    protected = [
        roots.user_home / ".gemini" / "antigravity" / "conversations",
        roots.user_home / ".gemini" / "antigravity" / "scratch",
        roots.user_home / ".gemini" / "config",
        roots.user_home / ".dsh" / "profiles",
        roots.user_home / ".dsh" / "dsh-runtimes",
        roots.user_home / ".codex",
        roots.user_home / ".claude",
        roots.user_home / ".ssh",
    ]
    extra_real: list[Path] = []
    for base_p in protected:
        try:
            if os.path.lexists(base_p):
                extra_real.append(Path(os.path.realpath(base_p)))
        except OSError:
            pass
    # 若 ~/.codex 下存在指向外部目录的联接/符号链接，也将真实目标纳入硬保护
    codex_dir = roots.user_home / ".codex"
    if codex_dir.is_dir():
        try:
            with os.scandir(codex_dir) as it:
                for ent in it:
                    try:
                        st = ent.stat(follow_symlinks=False)
                        attrs = getattr(st, "st_file_attributes", 0)
                        if ent.is_symlink() or (attrs & FILE_ATTRIBUTE_REPARSE_POINT):
                            real_t = Path(os.path.realpath(ent.path))
                            extra_real.append(real_t)
                    except OSError:
                        continue
        except OSError:
            pass
    return frozenset(normalize_path_key(p) for p in (*protected, *extra_real))


def is_under_protected_roots(path: Path, protected_norm: frozenset[str]) -> bool:
    """判断路径是否位于红区硬保护目录或其子路径内。"""
    return is_norm_path_under(normalize_path_key(path), protected_norm)
