import { getActiveHostProfile, getHostProfile } from '../state/host-store';
import { state } from '../state/store';
import type {
  BeaconEnvelope,
  ConnectionCandidate,
  DecryptedBeaconPayload,
  EndpointKind,
  HostEndpoints,
} from '../types/protocol';
import {
  collectHostCandidates,
  isEndpointCoolingDown,
  probeEndpointIdentity,
  resolveTwoPhaseEndpoint,
} from './connector';

export function b64uToBytes(str: string): Uint8Array<ArrayBuffer> {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function decryptBeaconEnvelope(
  env: BeaconEnvelope,
  secretToken: string
): Promise<DecryptedBeaconPayload> {
  if (!env || Number(env.v) !== 1 || !window.crypto || !window.crypto.subtle) {
    throw new Error('BEACON_UNSUPPORTED');
  }
  const salt = b64uToBytes(env.salt);
  const nonce = b64uToBytes(env.nonce);
  const ct = b64uToBytes(env.ct);
  const expectedMac = b64uToBytes(env.mac);
  const iters = Number(env.iter) || 100000;

  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secretToken.trim()),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const derived = new Uint8Array(
    await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: iters, hash: 'SHA-256' }, baseKey, 512)
  );
  const encKeyBytes = derived.slice(0, 32);
  const macKeyBytes = derived.slice(32, 64);

  const tagPrefix = new TextEncoder().encode('STAYY-BEACON-V1');
  const macInput = new Uint8Array(tagPrefix.length + salt.length + nonce.length + ct.length);
  macInput.set(tagPrefix, 0);
  macInput.set(salt, tagPrefix.length);
  macInput.set(nonce, tagPrefix.length + salt.length);
  macInput.set(ct, tagPrefix.length + salt.length + nonce.length);

  const macKey = await crypto.subtle.importKey(
    'raw',
    macKeyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const valid = await crypto.subtle.verify('HMAC', macKey, expectedMac, macInput);
  if (!valid) throw new Error('BEACON_MAC_MISMATCH');

  const streamKey = await crypto.subtle.importKey(
    'raw',
    encKeyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const pt = new Uint8Array(ct.length);
  const blocks = Math.ceil(ct.length / 32);
  for (let idx = 0; idx < blocks; idx++) {
    const blkIn = new Uint8Array(20);
    blkIn.set(nonce, 0);
    new DataView(blkIn.buffer).setUint32(16, idx, false);
    const ks = new Uint8Array(await crypto.subtle.sign('HMAC', streamKey, blkIn));
    const start = idx * 32;
    const end = Math.min(start + 32, ct.length);
    for (let j = start; j < end; j++) pt[j] = ct[j] ^ ks[j - start];
  }
  return JSON.parse(new TextDecoder().decode(pt)) as DecryptedBeaconPayload;
}

export async function probePing(baseUrl: string, timeoutMs = 3500): Promise<boolean> {
  const res = await probeEndpointIdentity(baseUrl, timeoutMs);
  return Boolean(res && res.ok);
}

export async function fetchJsonWithTimeout<T = unknown>(
  url: string,
  timeoutMs = 6500,
  headers: Record<string, string> = {}
): Promise<T> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(url, {
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      headers,
      signal: ctrl.signal,
    });
    if (!r.ok) throw new Error(`HTTP_${r.status}`);
    return (await r.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

export interface ResolvedBeaconResult {
  origin: string;
  kind: EndpointKind | '';
  hostId: string;
  hostLabel: string;
  endpoints: HostEndpoints;
}

const PAGE_BEACON_HOST_KEY = 'stayy_page_beacon_host_id';

function readStoredPageBeaconHostId(): string {
  try {
    return (localStorage.getItem(PAGE_BEACON_HOST_KEY) || '').trim();
  } catch {
    return '';
  }
}

function rememberPageBeaconHostId(hostId: string): void {
  const clean = String(hostId || '').trim();
  if (!clean) return;
  try {
    localStorage.setItem(PAGE_BEACON_HOST_KEY, clean);
  } catch {
    // Ignore storage error
  }
}

export async function resolveRemoteHostEndpoint(forceFresh = false): Promise<ResolvedBeaconResult> {
  const rawActiveProf = state.activeHostId ? getHostProfile(state.activeHostId) : getActiveHostProfile();
  // Never reuse a cached host profile or endpoint if its stored token differs from the active token (prevents cross-host key leak)
  const activeProf =
    rawActiveProf && (!state.token || !rawActiveProf.token || rawActiveProf.token === state.token)
      ? rawActiveProf
      : null;
  const profileEndpoints: HostEndpoints = activeProf ? { ...activeProf.endpoints } : {};
  const profileCandidates = collectHostCandidates(
    profileEndpoints,
    forceFresh ? '' : activeProf?.lastWorkingUrl || ''
  );

  // Fast path: ALWAYS try this host's own verified endpoints first (on reconnect too!),
  // so another host added onto this PWA shell won't probe the host shell's foreign beacon and wipe its key.
  if (activeProf && profileCandidates.length > 0 && state.expectedHostId) {
    const hasOnlyQuickTunnel = profileCandidates.every((c) => c.kind === 'tunnel');
    const allCoolingDown = profileCandidates.every((c) => isEndpointCoolingDown(c.origin));
    const fastTimeoutMs = forceFresh
      ? allCoolingDown
        ? 1200
        : hasOnlyQuickTunnel
          ? 2400
          : 2800
      : 3200;
    try {
      const fastRes = await resolveTwoPhaseEndpoint({
        candidates: profileCandidates,
        expectedHostId: state.expectedHostId,
        timeoutMs: fastTimeoutMs,
      });
      return {
        origin: fastRes.winner.origin,
        kind: fastRes.winner.kind,
        hostId: fastRes.winner.hostId,
        hostLabel: fastRes.winner.hostLabel,
        endpoints: profileEndpoints,
      };
    } catch {
      // Fall through to beacon check ONLY if the page beacon belongs to this expected host
    }
  }

  const knownPageBeaconHostId = readStoredPageBeaconHostId();
  const targetExpectedHostId = String(state.expectedHostId || '').trim();
  const pageBeaconBelongsToForeignHost = Boolean(
    targetExpectedHostId &&
      knownPageBeaconHostId &&
      knownPageBeaconHostId !== targetExpectedHostId
  );
  // If host B has its own verified endpoints but all of them are currently unreachable, never try host A's beacon.json
  if (pageBeaconBelongsToForeignHost) {
    throw new Error('BEACON_NOT_FOUND');
  }

  let sawMacMismatch = false;
  let sawHostMismatch = false;
  let sawMixedBlocked = false;

  const tryEnvelopePromise = (envPromise: Promise<BeaconEnvelope>): Promise<ResolvedBeaconResult> =>
    envPromise
      .then(async (env) => {
        if (!env || !env.ct) throw new Error('EMPTY');
        const dec = await decryptBeaconEnvelope(env, state.token);
        const decHostId = String(dec.host_id || state.expectedHostId || '').trim();
        if (dec.host_id) {
          rememberPageBeaconHostId(String(dec.host_id));
        }
        if (targetExpectedHostId && decHostId && decHostId !== targetExpectedHostId) {
          throw new Error('HOST_ID_MISMATCH');
        }
        const decTunnelUrl = dec.tunnel_url ? String(dec.tunnel_url).trim().replace(/\/$/, '') : undefined;
        const decBackupUrls = Array.isArray(dec.backup_tunnel_urls)
          ? dec.backup_tunnel_urls
              .map((u) => String(u || '').trim().replace(/\/$/, ''))
              .filter((u, idx, arr) => Boolean(u) && u !== (decTunnelUrl || '') && arr.indexOf(u) === idx)
              .slice(0, 4)
          : [];
        const beaconEndpoints: HostEndpoints = {
          tailscaleUrl: dec.tailscale_url ? String(dec.tailscale_url).trim().replace(/\/$/, '') : undefined,
          namedTunnelUrl: dec.named_tunnel_url ? String(dec.named_tunnel_url).trim().replace(/\/$/, '') : undefined,
          tunnelUrl: decTunnelUrl,
          ...(decBackupUrls.length > 0 ? { backupTunnelUrls: decBackupUrls } : {}),
          lanUrl: dec.lan_url ? String(dec.lan_url).trim().replace(/\/$/, '') : undefined,
        };
        const mergedEndpoints: HostEndpoints = {
          ...profileEndpoints,
          ...(beaconEndpoints.tailscaleUrl ? { tailscaleUrl: beaconEndpoints.tailscaleUrl } : {}),
          ...(beaconEndpoints.namedTunnelUrl ? { namedTunnelUrl: beaconEndpoints.namedTunnelUrl } : {}),
          ...(beaconEndpoints.tunnelUrl ? { tunnelUrl: beaconEndpoints.tunnelUrl } : {}),
          ...(beaconEndpoints.lanUrl ? { lanUrl: beaconEndpoints.lanUrl } : {}),
        };
        if (decBackupUrls.length > 0) {
          mergedEndpoints.backupTunnelUrls = decBackupUrls;
        } else if (
          beaconEndpoints.tunnelUrl &&
          profileEndpoints.tunnelUrl &&
          beaconEndpoints.tunnelUrl !== profileEndpoints.tunnelUrl
        ) {
          delete mergedEndpoints.backupTunnelUrls;
        }
        const prevLastWorking = activeProf?.lastWorkingUrl || '';
        const prevLastLow = prevLastWorking.replace(/\/$/, '').toLowerCase();
        const isInFreshQuickSet =
          prevLastLow === (beaconEndpoints.tunnelUrl || '').toLowerCase() ||
          decBackupUrls.some((u) => u.toLowerCase() === prevLastLow);
        const isStaleQuickTunnelLast =
          forceFresh &&
          Boolean(prevLastWorking) &&
          prevLastLow.includes('.trycloudflare.com') &&
          !isInFreshQuickSet;
        const candidates: ConnectionCandidate[] = [
          ...collectHostCandidates(mergedEndpoints, isStaleQuickTunnelLast ? '' : prevLastWorking),
        ];
        if (!candidates.length) throw new Error('EMPTY');

        const resolved = await resolveTwoPhaseEndpoint({
          candidates,
          expectedHostId: decHostId,
          timeoutMs: 4500,
        });
        return {
          origin: resolved.winner.origin,
          kind: resolved.winner.kind,
          hostId: resolved.winner.hostId,
          hostLabel: resolved.winner.hostLabel || String(dec.host_label || '').trim(),
          endpoints: mergedEndpoints,
        };
      })
      .catch((e: unknown) => {
        const msg = String((e && typeof e === 'object' && 'message' in e ? (e as Error).message : e) || '');
        if (msg === 'BEACON_MAC_MISMATCH') sawMacMismatch = true;
        else if (msg === 'HOST_ID_MISMATCH') sawHostMismatch = true;
        else if (msg === 'MIXED_CONTENT_BLOCKED') sawMixedBlocked = true;
        throw e;
      });

  const sourcePromises: Array<Promise<ResolvedBeaconResult>> = [];
  if (state.beaconRepo && state.beaconRepo.includes('/')) {
    const [owner, repo] = state.beaconRepo.split('/');
    sourcePromises.push(
      tryEnvelopePromise(
        fetchJsonWithTimeout<BeaconEnvelope>(
          `https://${owner.toLowerCase()}.github.io/${repo}/beacon.json?_t=${Date.now()}`,
          7500
        )
      )
    );
  }
  sourcePromises.push(tryEnvelopePromise(fetchJsonWithTimeout<BeaconEnvelope>(`./beacon.json?_t=${Date.now()}`, 7500)));

  if (state.beaconRepo) {
    const beaconBranch = (document.documentElement.getAttribute('data-beacon-branch') || 'gh-pages').trim() || 'gh-pages';
    const branchPath = beaconBranch.split('/').map(encodeURIComponent).join('/');
    sourcePromises.push(
      tryEnvelopePromise(
        fetchJsonWithTimeout<BeaconEnvelope>(
          `https://raw.githubusercontent.com/${state.beaconRepo}/${branchPath}/beacon.json?_t=${Date.now()}`,
          7500
        )
      )
    );
    sourcePromises.push(
      tryEnvelopePromise(
        fetchJsonWithTimeout<{ content?: string }>(
          `https://api.github.com/repos/${state.beaconRepo}/contents/beacon.json?ref=${encodeURIComponent(beaconBranch)}&_t=${Date.now()}`,
          7500,
          { Accept: 'application/vnd.github.v3+json' }
        ).then((meta) => JSON.parse(atob(String(meta.content || '').replace(/\s+/g, ''))) as BeaconEnvelope)
      )
    );
  }

  try {
    return await Promise.any(sourcePromises);
  } catch {
    // Throw strict error codes; NEVER fall back blindly with credentials!
    if (sawMacMismatch) throw new Error('BEACON_MAC_MISMATCH');
    if (sawHostMismatch) throw new Error('HOST_ID_MISMATCH');
    if (sawMixedBlocked) throw new Error('MIXED_CONTENT_BLOCKED');
    throw new Error('BEACON_NOT_FOUND');
  }
}

export async function resolveRemoteTunnelUrl(forceFresh = false): Promise<string> {
  const res = await resolveRemoteHostEndpoint(forceFresh);
  return res.origin;
}
