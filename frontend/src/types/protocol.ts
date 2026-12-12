export interface AgentSpec {
  id: string;
  name: string;
  store: string;
  kind?: string;
  vendor?: string;
  description?: string;
  badge?: string;
  accent?: string;
  installed?: boolean;
  configured?: boolean;
  running?: boolean;
  read_only_enforced?: boolean;
}

export interface MediaRef {
  media_id?: string;
  media_ticket?: string;
  name?: string;
  size?: number;
  is_image?: boolean;
  path?: string;
  upload_id?: string;
}

export interface HistoryItem {
  id?: string;
  role: 'user' | 'assistant' | string;
  text?: string;
  model?: string;
  duration_sec?: number;
  steps?: string[];
  attachments?: MediaRef[];
  images?: MediaRef[];
  files?: MediaRef[];
  ts?: number;
}

export interface InflightState {
  msg_id: string;
  slot?: string;
  model?: string;
  text?: string;
  status?: string;
  steps?: string[];
  started_ms?: number;
}

export interface SlotsOverview {
  running: Array<{
    slot: string;
    conversation_id?: string;
    store?: string;
    title?: string;
    status?: string;
  }>;
  unread: Array<{
    slot: string;
    conversation_id?: string;
    store?: string;
    title?: string;
    preview?: string;
    ts?: number;
  }>;
}

export interface ConvItem {
  conversation_id: string;
  store: string;
  title?: string;
  preview?: string;
  workspace?: string;
  updated_ms?: number;
  updated_human?: string;
  running?: boolean;
  source_label?: string;
}

export interface DesktopMonitor {
  id: string;
  label?: string;
  width?: number;
  height?: number;
  primary?: boolean;
}

export interface DesktopWindowInfo {
  hwnd: number;
  title: string;
  process?: string;
  pid?: number;
  minimized?: boolean;
  active?: boolean;
}

export interface CursorState {
  screen_w?: number;
  screen_h?: number;
  x_ratio?: number;
  y_ratio?: number;
}

export interface IdeAction {
  action_token?: string;
  label?: string;
  conversation_id?: string;
  context_summary?: string;
  truncated?: boolean;
  verified?: boolean;
}

export interface WorkspaceGitChange {
  path: string;
  status?: string;
  index_status?: string;
  worktree_status?: string;
  staged?: boolean;
  unstaged?: boolean;
  untracked?: boolean;
}

export interface WorkspaceDirEntry {
  name: string;
  rel_path: string;
  is_dir?: boolean;
  size?: number;
}

export interface WorkspaceGitCommit {
  sha: string;
  short_sha: string;
  subject: string;
  author?: string;
  rel_time?: string;
}

export interface WorkspaceSearchMatch {
  path: string;
  line: number;
  col?: number;
  preview: string;
}

export interface WorkspaceSearchResult {
  ok: boolean;
  query: string;
  mode?: string;
  error?: string;
  files?: Array<{ path: string; name: string; size?: number }>;
  matches?: WorkspaceSearchMatch[];
  scanned_files?: number;
  truncated?: boolean;
}

export interface WorkspaceData {
  workspace?: string;
  git?: {
    is_git?: boolean;
    branch?: string;
    ahead?: number;
    behind?: number;
    changes?: WorkspaceGitChange[];
    recent_commits?: WorkspaceGitCommit[];
  };
  dir?: {
    rel_dir?: string;
    entries?: WorkspaceDirEntry[];
  };
}

export interface PcSysData {
  system?: {
    cpu_pct?: number;
    ram_pct?: number;
    ram_used_gb?: number;
    ram_total_gb?: number;
    battery_pct?: number | null;
    charging?: boolean;
    disk_free_gb?: number;
    ports?: Array<{ port: number; process?: string; pid?: number }>;
  };
  clipboard?: {
    ok?: boolean;
    text?: string;
    length?: number;
    disabled?: boolean;
  };
}

export interface ServerCapabilities {
  remote_desktop?: { enabled?: boolean; loupe?: boolean; trackpad?: boolean };
  remote_clipboard?: { enabled?: boolean };
  remote_task_runner?: { enabled?: boolean };
  remote_git_write?: { enabled?: boolean; hooks_disabled?: boolean };
  remote_terminal?: { enabled?: boolean; backend?: string };
  history_pagination?: { enabled?: boolean };
  [key: string]: { enabled?: boolean; [k: string]: unknown } | undefined;
}

export interface TaskCatalogItem {
  id: string;
  label: string;
  description?: string;
  cwd_rel?: string;
  timeout_sec?: number;
  command_preview?: string;
}

export interface TaskRunState {
  run_id: string;
  task_id: string;
  label: string;
  status: 'running' | 'succeeded' | 'failed' | 'cancelled' | 'timeout' | string;
  exit_code: number | null;
  reason?: string;
  started_ms?: number;
  finished_ms?: number;
  truncated?: boolean;
  output: string;
}

export interface GitActionResult {
  ok: boolean;
  action: 'stage' | 'unstage' | 'discard' | 'commit' | string;
  paths?: string[];
  commit_sha?: string;
  message?: string;
  error_code?: string;
}

export interface MissionControlSnapshot {
  agents?: AgentSpec[];
  running_chats?: Array<{
    slot: string;
    conversation_id?: string;
    store?: string;
    title?: string;
    status?: string;
    model?: string;
    started_ms?: number;
  }>;
  running_tasks?: Array<{
    run_id: string;
    task_id: string;
    label: string;
    status: string;
    started_ms?: number;
  }>;
  terminal_count?: number;
  pending_approvals?: Array<{
    event_key?: string;
    conversation_id?: string;
    label?: string;
    context_summary?: string;
    verified?: boolean;
    mode?: string;
    auto_invoke?: boolean;
    detected_ms?: number;
  }>;
  unread_items?: Array<{
    slot: string;
    conversation_id?: string;
    store?: string;
    title?: string;
    preview?: string;
    ts?: number;
  }>;
  notify_channels?: string[];
  capabilities?: ServerCapabilities;
  timestamp_ms?: number;
}

export interface BackendStatus {
  ide_available?: boolean;
  codex_available?: boolean;
  [key: string]: unknown;
}

export interface BeaconEnvelope {
  v: number;
  salt: string;
  nonce: string;
  ct: string;
  mac: string;
  iter?: number;
  updated_ms?: number;
}

export interface DecryptedBeaconPayload {
  host_id?: string;
  host_label?: string;
  nonce?: string;
  tailscale_url?: string;
  named_tunnel_url?: string;
  tunnel_url?: string;
  backup_tunnel_urls?: string[];
  lan_url?: string;
  ts?: number;
}

export type EndpointKind = 'tailscale' | 'named_tunnel' | 'tunnel' | 'lan' | 'direct';

export interface HostEndpoints {
  tailscaleUrl?: string;
  namedTunnelUrl?: string;
  tunnelUrl?: string;
  backupTunnelUrls?: string[];
  lanUrl?: string;
  directUrl?: string;
}

export interface HostProfile {
  hostId: string;
  hostLabel: string;
  token: string;
  endpoints: HostEndpoints;
  lastWorkingUrl?: string;
  lastEndpointKind?: EndpointKind | '';
  lastConnectedAt?: number;
}

export interface PingIdentityResult {
  ok: boolean;
  origin: string;
  hostId: string;
  hostLabel: string;
  rttMs: number;
  kind: EndpointKind;
  protocolVersion?: number;
}

export interface ConnectionCandidate {
  origin: string;
  kind: EndpointKind;
}

export interface TwoPhaseResolution {
  winner: PingIdentityResult;
  rejectedMismatches: Array<{ origin: string; actualHostId: string; expectedHostId: string }>;
  blockedCandidates: Array<{ origin: string; reason: string }>;
  allReachable: PingIdentityResult[];
}

export interface UploadProgressState {
  name: string;
  size: number;
  pct: number;
  previewUrl: string;
  hostId?: string;
  slot?: string;
}

export interface LoupeAnchorRatio {
  xr: number;
  yr: number;
  wx: number;
  wy: number;
}

export interface DesktopTelemetry {
  capture_p50_ms?: number;
  capture_p95_ms?: number;
  e2e_p50_ms?: number;
  e2e_p95_ms?: number;
  fps?: number;
  avg_kb?: number;
  sample_count?: number;
  ack_count?: number;
  total_frames?: number;
  dropped_frames?: number;
  adaptive_profile?: {
    tier?: string;
    max_width?: number;
    quality?: number;
    interval_sec?: number;
  };
}

export interface BeforeInstallPromptEvent extends Event {
  prompt(): Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed'; platform: string }>;
}

declare global {
  interface Navigator {
    standalone?: boolean;
    connection?: EventTarget & {
      effectiveType?: string;
      type?: string;
      rtt?: number;
      saveData?: boolean;
    };
  }
  interface SpeechRecognitionConstructor {
    new (): SpeechRecognitionInstance;
    available?: (opts: { langs: string[]; processLocally?: boolean }) => Promise<string>;
  }
  interface Window {
    SpeechRecognition?: SpeechRecognitionConstructor;
    webkitSpeechRecognition?: SpeechRecognitionConstructor;
  }
  interface SpeechRecognitionInstance {
    lang: string;
    interimResults: boolean;
    processLocally?: boolean;
    onstart: (() => void) | null;
    onresult: ((ev: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void) | null;
    onend: (() => void) | null;
    onerror: ((ev?: { error?: string }) => void) | null;
    start(): void;
    stop(): void;
    abort?: () => void;
  }
}
