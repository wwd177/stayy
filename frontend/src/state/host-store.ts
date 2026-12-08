import type { EndpointKind, HostEndpoints, HostProfile } from '../types/protocol';

export const HOSTS_CATALOG_KEY = 'stayy_hosts_v2';
export const HOST_NAMESPACE_PREFIX = 'stayy_h:';

const LEGACY_LOCAL_KEYS = [
  'stayy_token',
  'stayy_last_tunnel',
  'stayy_draft',
  'stayy_slot_drafts_v1',
  'stayy_pinned_convs_v1',
] as const;

export interface HostCatalogState {
  activeHostId: string;
  hosts: Record<string, HostProfile>;
}

export interface UpsertHostPatch {
  hostId: string;
  hostLabel?: string;
  token?: string;
  endpoints?: Partial<HostEndpoints>;
  lastWorkingUrl?: string;
  lastEndpointKind?: EndpointKind | '';
  lastConnectedAt?: number;
}

export function hostNamespacePrefix(hostId: string): string {
  return `${HOST_NAMESPACE_PREFIX}${encodeURIComponent(hostId.trim())}:`;
}

export function hostStorageKey(hostId: string, suffix: string): string {
  const clean = String(hostId || '').trim();
  if (!clean) return '';
  return `${hostNamespacePrefix(clean)}${suffix}`;
}

function sanitizeBackupUrlList(raw: unknown, primaryTunnelUrl = ''): string[] {
  if (!Array.isArray(raw)) return [];
  const priLow = String(primaryTunnelUrl || '').trim().replace(/\/$/, '').toLowerCase();
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const clean = item.trim().replace(/\/$/, '');
    if (!clean) continue;
    const low = clean.toLowerCase();
    if (low === priLow || seen.has(low)) continue;
    seen.add(low);
    out.push(clean);
    if (out.length >= 4) break;
  }
  return out;
}

function cleanEndpoints(raw: unknown): HostEndpoints {
  const src = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const out: HostEndpoints = {};
  const fields: Array<'tailscaleUrl' | 'namedTunnelUrl' | 'tunnelUrl' | 'lanUrl' | 'directUrl'> = [
    'tailscaleUrl',
    'namedTunnelUrl',
    'tunnelUrl',
    'lanUrl',
    'directUrl',
  ];
  for (const key of fields) {
    const val = typeof src[key] === 'string' ? src[key].trim().replace(/\/$/, '') : '';
    if (val) out[key] = val;
  }
  const backups = sanitizeBackupUrlList(src.backupTunnelUrls, out.tunnelUrl || '');
  if (backups.length > 0) {
    out.backupTunnelUrls = backups;
  }
  return out;
}

function normalizeHostProfile(hostId: string, raw: unknown): HostProfile {
  const rec = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  return {
    hostId,
    hostLabel: String(rec.hostLabel || '').trim() || `Host (${hostId.slice(0, 6)})`,
    token: typeof rec.token === 'string' ? rec.token : '',
    endpoints: cleanEndpoints(rec.endpoints),
    lastWorkingUrl: typeof rec.lastWorkingUrl === 'string' ? rec.lastWorkingUrl.trim().replace(/\/$/, '') : '',
    lastEndpointKind:
      typeof rec.lastEndpointKind === 'string' ? (rec.lastEndpointKind as EndpointKind | '') : '',
    lastConnectedAt: Number.isFinite(Number(rec.lastConnectedAt)) ? Number(rec.lastConnectedAt) : 0,
  };
}

export function readHostCatalog(): HostCatalogState {
  try {
    const raw = localStorage.getItem(HOSTS_CATALOG_KEY);
    if (!raw) return { activeHostId: '', hosts: {} };
    const parsed = JSON.parse(raw) as { activeHostId?: unknown; hosts?: Record<string, unknown> } | null;
    if (!parsed || typeof parsed !== 'object') return { activeHostId: '', hosts: {} };
    const hosts: Record<string, HostProfile> = {};
    if (parsed.hosts && typeof parsed.hosts === 'object') {
      for (const [hid, rawProf] of Object.entries(parsed.hosts)) {
        const cleanId = String(hid || '').trim();
        if (!cleanId) continue;
        hosts[cleanId] = normalizeHostProfile(cleanId, rawProf);
      }
    }
    const rawActive = typeof parsed.activeHostId === 'string' ? parsed.activeHostId.trim() : '';
    const activeHostId = rawActive && hosts[rawActive] ? rawActive : '';
    return { activeHostId, hosts };
  } catch {
    return { activeHostId: '', hosts: {} };
  }
}

export function writeHostCatalog(catalog: HostCatalogState): void {
  try {
    localStorage.setItem(HOSTS_CATALOG_KEY, JSON.stringify(catalog));
  } catch {
    // Ignore storage quota errors
  }
}

export function listHostProfiles(): HostProfile[] {
  const cat = readHostCatalog();
  return Object.values(cat.hosts).sort((a, b) => {
    const dt = (b.lastConnectedAt || 0) - (a.lastConnectedAt || 0);
    if (dt !== 0) return dt;
    return a.hostLabel.localeCompare(b.hostLabel);
  });
}

export function getHostProfile(hostId: string): HostProfile | null {
  const clean = String(hostId || '').trim();
  if (!clean) return null;
  const cat = readHostCatalog();
  return cat.hosts[clean] || null;
}

export function getActiveHostId(): string {
  return readHostCatalog().activeHostId;
}

export function setActiveHostId(hostId: string): void {
  const clean = String(hostId || '').trim();
  const cat = readHostCatalog();
  cat.activeHostId = clean && cat.hosts[clean] ? clean : '';
  writeHostCatalog(cat);
}

export function getActiveHostProfile(): HostProfile | null {
  const cat = readHostCatalog();
  if (!cat.activeHostId) return null;
  return cat.hosts[cat.activeHostId] || null;
}

export function upsertHostProfile(patch: UpsertHostPatch, makeActive = true): HostProfile {
  const cleanId = String(patch.hostId || '').trim();
  if (!cleanId) {
    throw new Error('upsertHostProfile requires non-empty hostId');
  }
  const cat = readHostCatalog();
  const existing = cat.hosts[cleanId] || normalizeHostProfile(cleanId, {});

  const mergedEndpoints: HostEndpoints = { ...existing.endpoints };
  if (patch.endpoints) {
    for (const key of ['tailscaleUrl', 'namedTunnelUrl', 'tunnelUrl', 'lanUrl', 'directUrl'] as const) {
      if (Object.prototype.hasOwnProperty.call(patch.endpoints, key)) {
        const val = String(patch.endpoints[key] || '').trim().replace(/\/$/, '');
        if (val) mergedEndpoints[key] = val;
        else delete mergedEndpoints[key];
      }
    }
    if (Object.prototype.hasOwnProperty.call(patch.endpoints, 'backupTunnelUrls')) {
      const backups = sanitizeBackupUrlList(patch.endpoints.backupTunnelUrls, mergedEndpoints.tunnelUrl || '');
      if (backups.length > 0) mergedEndpoints.backupTunnelUrls = backups;
      else delete mergedEndpoints.backupTunnelUrls;
    } else if (mergedEndpoints.backupTunnelUrls) {
      const filtered = sanitizeBackupUrlList(mergedEndpoints.backupTunnelUrls, mergedEndpoints.tunnelUrl || '');
      if (filtered.length > 0) mergedEndpoints.backupTunnelUrls = filtered;
      else delete mergedEndpoints.backupTunnelUrls;
    }
  }

  const updated: HostProfile = {
    hostId: cleanId,
    hostLabel:
      patch.hostLabel !== undefined && patch.hostLabel.trim()
        ? patch.hostLabel.trim()
        : existing.hostLabel,
    token: patch.token !== undefined ? patch.token : existing.token,
    endpoints: mergedEndpoints,
    lastWorkingUrl:
      patch.lastWorkingUrl !== undefined
        ? patch.lastWorkingUrl.trim().replace(/\/$/, '')
        : existing.lastWorkingUrl || '',
    lastEndpointKind:
      patch.lastEndpointKind !== undefined ? patch.lastEndpointKind : existing.lastEndpointKind || '',
    lastConnectedAt:
      patch.lastConnectedAt !== undefined ? patch.lastConnectedAt : existing.lastConnectedAt || 0,
  };

  cat.hosts[cleanId] = updated;
  if (makeActive) cat.activeHostId = cleanId;
  writeHostCatalog(cat);
  return updated;
}

export function clearHostToken(hostId: string): void {
  const cleanId = String(hostId || '').trim();
  if (!cleanId) return;
  const cat = readHostCatalog();
  const existing = cat.hosts[cleanId];
  if (!existing) return;
  existing.token = '';
  writeHostCatalog(cat);
}

function purgeStoragePrefix(storage: Storage, prefix: string): void {
  const toDelete: string[] = [];
  for (let i = 0; i < storage.length; i++) {
    const k = storage.key(i);
    if (k && k.startsWith(prefix)) toDelete.push(k);
  }
  for (const k of toDelete) {
    storage.removeItem(k);
  }
}

export function removeHostProfile(hostId: string): void {
  const cleanId = String(hostId || '').trim();
  if (!cleanId) return;
  const cat = readHostCatalog();
  delete cat.hosts[cleanId];
  if (cat.activeHostId === cleanId) {
    const remaining = Object.keys(cat.hosts);
    cat.activeHostId = remaining.length ? remaining[0] : '';
  }
  writeHostCatalog(cat);

  const prefix = hostNamespacePrefix(cleanId);
  try {
    purgeStoragePrefix(localStorage, prefix);
  } catch {
    // Ignore storage error
  }
  try {
    purgeStoragePrefix(sessionStorage, prefix);
  } catch {
    // Ignore storage error
  }
}

export function loadHostSlotDrafts(hostId: string): Record<string, string> {
  const key = hostStorageKey(hostId, 'slot_drafts');
  if (!key) return {};
  try {
    const raw = localStorage.getItem(key);
    const parsed = raw ? (JSON.parse(raw) as unknown) : null;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, string>;
    }
  } catch {
    // Ignore storage error
  }
  return {};
}

export function saveHostSlotDrafts(hostId: string, drafts: Record<string, string>): void {
  const key = hostStorageKey(hostId, 'slot_drafts');
  if (!key) return;
  try {
    localStorage.setItem(key, JSON.stringify(drafts || {}));
  } catch {
    // Ignore storage quota errors
  }
}

export function loadHostPinnedConvs(hostId: string): Set<string> {
  const key = hostStorageKey(hostId, 'pinned_convs');
  if (!key) return new Set<string>();
  try {
    const raw = JSON.parse(localStorage.getItem(key) || '[]') as unknown;
    if (Array.isArray(raw)) {
      return new Set(raw.filter((x): x is string => typeof x === 'string' && Boolean(x.trim())));
    }
  } catch {
    // Ignore storage error
  }
  return new Set<string>();
}

export function saveHostPinnedConvs(hostId: string, pinnedIds: Set<string> | string[]): void {
  const key = hostStorageKey(hostId, 'pinned_convs');
  if (!key) return;
  try {
    const arr = Array.isArray(pinnedIds) ? pinnedIds : Array.from(pinnedIds);
    localStorage.setItem(key, JSON.stringify(arr));
  } catch {
    // Ignore storage error
  }
}

export function loadHostActiveConv(hostId: string): { cid?: string; store?: string } | null {
  const key = hostStorageKey(hostId, 'active_conv');
  if (!key) return null;
  try {
    const parsed = JSON.parse(sessionStorage.getItem(key) || 'null') as { cid?: string; store?: string } | null;
    if (parsed && typeof parsed === 'object') return parsed;
  } catch {
    // Ignore storage error
  }
  return null;
}

export function saveHostActiveConv(hostId: string, conv: { cid: string; store: string }): void {
  const key = hostStorageKey(hostId, 'active_conv');
  if (!key) return;
  try {
    sessionStorage.setItem(key, JSON.stringify(conv));
  } catch {
    // Ignore storage error
  }
}

export function clearHostActiveConv(hostId: string): void {
  const key = hostStorageKey(hostId, 'active_conv');
  if (!key) return;
  try {
    sessionStorage.removeItem(key);
  } catch {
    // Ignore storage error
  }
}

function clearLegacyGlobalKeys(): void {
  try {
    for (const k of LEGACY_LOCAL_KEYS) {
      localStorage.removeItem(k);
    }
  } catch {
    // Ignore storage error
  }
  try {
    sessionStorage.removeItem('stayy_active_conv_v1');
  } catch {
    // Ignore storage error
  }
}

/**
 * Migrate legacy unscoped storage keys once into the first verified `hostId` namespace,
 * then immediately purge the global legacy keys so no subsequent host can inherit them.
 */
export function migrateLegacyStorageToHost(
  hostId: string,
  opts?: { token?: string; lastTunnel?: string; hostLabel?: string }
): boolean {
  const cleanId = String(hostId || '').trim();
  if (!cleanId) return false;

  const cat = readHostCatalog();
  const hasExistingHosts = Object.keys(cat.hosts).length > 0;
  if (hasExistingHosts) {
    clearLegacyGlobalKeys();
    return false;
  }

  let legacyToken = String(opts?.token || '').trim();
  let legacyTunnel = String(opts?.lastTunnel || '').trim();
  let legacyDrafts: Record<string, string> = {};
  let legacyPins: string[] = [];
  let legacySingleDraft = '';
  let legacyActive: { cid?: string; store?: string } | null = null;

  try {
    legacyToken = legacyToken || (localStorage.getItem('stayy_token') || '').trim();
    legacyTunnel = legacyTunnel || (localStorage.getItem('stayy_last_tunnel') || '').trim();
    legacySingleDraft = localStorage.getItem('stayy_draft') || '';
    const parsedDrafts = JSON.parse(localStorage.getItem('stayy_slot_drafts_v1') || '{}');
    if (parsedDrafts && typeof parsedDrafts === 'object' && !Array.isArray(parsedDrafts)) {
      legacyDrafts = parsedDrafts as Record<string, string>;
    }
    const parsedPins = JSON.parse(localStorage.getItem('stayy_pinned_convs_v1') || '[]');
    if (Array.isArray(parsedPins)) {
      legacyPins = parsedPins.filter((x): x is string => typeof x === 'string' && Boolean(x.trim()));
    }
  } catch {
    // Ignore storage read errors
  }

  try {
    const parsedAct = JSON.parse(sessionStorage.getItem('stayy_active_conv_v1') || 'null');
    if (parsedAct && typeof parsedAct === 'object') {
      legacyActive = parsedAct as { cid?: string; store?: string };
    }
  } catch {
    // Ignore storage error
  }

  if (legacySingleDraft && !legacyDrafts['default-chat']) {
    legacyDrafts['default-chat'] = legacySingleDraft;
  }

  const migratedAny = Boolean(
    legacyToken ||
      legacyTunnel ||
      Object.keys(legacyDrafts).length ||
      legacyPins.length ||
      (legacyActive && legacyActive.cid)
  );

  const endpoints: Partial<HostEndpoints> = {};
  if (legacyTunnel) endpoints.tunnelUrl = legacyTunnel.replace(/\/$/, '');

  upsertHostProfile(
    {
      hostId: cleanId,
      hostLabel: opts?.hostLabel,
      token: legacyToken,
      endpoints,
      lastWorkingUrl: endpoints.tunnelUrl || '',
      lastConnectedAt: Date.now(),
    },
    true
  );

  if (Object.keys(legacyDrafts).length) saveHostSlotDrafts(cleanId, legacyDrafts);
  if (legacyPins.length) saveHostPinnedConvs(cleanId, legacyPins);
  if (legacyActive && legacyActive.cid) {
    saveHostActiveConv(cleanId, { cid: String(legacyActive.cid), store: String(legacyActive.store || '') });
  }

  clearLegacyGlobalKeys();
  return migratedAny;
}
