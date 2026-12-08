import type {
  ConnectionCandidate,
  EndpointKind,
  HostEndpoints,
  PingIdentityResult,
  TwoPhaseResolution,
} from '../types/protocol';

const ENDPOINT_PRIORITY: Record<EndpointKind, number> = {
  tailscale: 0,
  named_tunnel: 1,
  tunnel: 2,
  direct: 3,
  lan: 4,
};

interface EndpointCooldownEntry {
  untilMs: number;
  failCount: number;
}

const endpointCooldownMap = new Map<string, EndpointCooldownEntry>();

export function markEndpointFailure(origin: string, baseCooldownMs = 15000, nowMs = Date.now()): void {
  const norm = normalizeEndpointOrigin(origin);
  if (!norm) return;
  const prev = endpointCooldownMap.get(norm);
  const failCount = prev && prev.untilMs > nowMs - 60000 ? prev.failCount + 1 : 1;
  const duration = Math.min(45000, Math.round(baseCooldownMs * Math.pow(1.5, Math.min(failCount - 1, 4))));
  endpointCooldownMap.set(norm, { untilMs: nowMs + duration, failCount });
}

export function clearEndpointFailure(origin: string): void {
  const norm = normalizeEndpointOrigin(origin);
  if (!norm) return;
  endpointCooldownMap.delete(norm);
}

export function isEndpointCoolingDown(origin: string, nowMs = Date.now()): boolean {
  const norm = normalizeEndpointOrigin(origin);
  if (!norm) return false;
  const entry = endpointCooldownMap.get(norm);
  if (!entry) return false;
  if (entry.untilMs <= nowMs) {
    endpointCooldownMap.delete(norm);
    return false;
  }
  return true;
}

export function resetEndpointCooldowns(): void {
  endpointCooldownMap.clear();
}

function effectiveEndpointRank(origin: string, kind: EndpointKind, nowMs: number): number {
  const cooldownPenalty = isEndpointCoolingDown(origin, nowMs) ? 100 : 0;
  return cooldownPenalty + ENDPOINT_PRIORITY[kind];
}

export function normalizeEndpointOrigin(rawUrl: string): string {
  const raw = String(rawUrl || '').trim();
  if (!raw || /[\s\x00-\x1f\x7f]/.test(raw)) return '';
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return '';
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
  if (parsed.username || parsed.password || parsed.search || parsed.hash) return '';
  if (!parsed.hostname) return '';
  return parsed.origin;
}

export function classifyEndpointKind(origin: string, hint?: EndpointKind): EndpointKind {
  let host = '';
  try {
    host = new URL(origin).hostname.toLowerCase();
  } catch {
    host = '';
  }
  if (host.endsWith('.ts.net')) return 'tailscale';
  if (host.endsWith('.trycloudflare.com')) return 'tunnel';
  if (hint) return hint;
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.startsWith('127.') ||
    host.startsWith('10.') ||
    host.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
  ) {
    return 'lan';
  }
  return origin.startsWith('https://') ? 'direct' : 'lan';
}

export function collectHostCandidates(
  endpoints: Partial<HostEndpoints> | null | undefined,
  lastWorkingUrl = ''
): ConnectionCandidate[] {
  const out: ConnectionCandidate[] = [];
  const push = (raw: string | undefined, hint: EndpointKind) => {
    if (!raw) return;
    const norm = normalizeEndpointOrigin(raw);
    if (!norm) return;
    out.push({ origin: norm, kind: classifyEndpointKind(norm, hint) });
  };
  if (endpoints) {
    push(endpoints.tailscaleUrl, 'tailscale');
    push(endpoints.namedTunnelUrl, 'named_tunnel');
    push(endpoints.tunnelUrl, 'tunnel');
    if (Array.isArray(endpoints.backupTunnelUrls)) {
      for (const bUrl of endpoints.backupTunnelUrls) {
        push(bUrl, 'tunnel');
      }
    }
    push(endpoints.directUrl, 'direct');
    push(endpoints.lanUrl, 'lan');
  }
  if (lastWorkingUrl) {
    const normLast = normalizeEndpointOrigin(lastWorkingUrl);
    if (normLast) {
      out.push({ origin: normLast, kind: classifyEndpointKind(normLast) });
    }
  }
  return out;
}

export function filterAllowedCandidates(
  candidates: ConnectionCandidate[],
  pageProtocol = typeof location !== 'undefined' ? location.protocol : 'http:'
): { allowed: ConnectionCandidate[]; blocked: Array<{ origin: string; reason: string }> } {
  const bestByOrigin = new Map<string, ConnectionCandidate>();
  const blocked: Array<{ origin: string; reason: string }> = [];
  const isHttpsPage = String(pageProtocol || '').toLowerCase() === 'https:';

  for (const cand of candidates) {
    const norm = normalizeEndpointOrigin(cand.origin);
    if (!norm) continue;
    const effKind = classifyEndpointKind(norm, cand.kind);
    if (isHttpsPage && !norm.startsWith('https://')) {
      blocked.push({ origin: norm, reason: 'mixed_content_blocked' });
      continue;
    }
    const prev = bestByOrigin.get(norm);
    if (!prev || ENDPOINT_PRIORITY[effKind] < ENDPOINT_PRIORITY[prev.kind]) {
      bestByOrigin.set(norm, { origin: norm, kind: effKind });
    }
  }

  const allowed = Array.from(bestByOrigin.values()).sort(
    (a, b) => ENDPOINT_PRIORITY[a.kind] - ENDPOINT_PRIORITY[b.kind] || a.origin.localeCompare(b.origin)
  );
  return { allowed, blocked };
}

/**
 * Phase 1 zero-credential endpoint identity probe (`GET /ping`).
 * Strictly sends NO Authorization header, NO cookies (`credentials: 'omit'`), and NO token query params.
 */
export async function probeEndpointIdentity(
  baseOrigin: string,
  timeoutMs = 3500,
  kindHint?: EndpointKind,
  externalSignal?: AbortSignal
): Promise<PingIdentityResult | null> {
  const normOrigin = normalizeEndpointOrigin(baseOrigin);
  if (!normOrigin) return null;
  if (externalSignal?.aborted) return null;
  const ctrl = new AbortController();
  const onExternalAbort = () => ctrl.abort();
  if (externalSignal) {
    externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const startedAt = typeof performance !== 'undefined' && typeof performance.now === 'function' ? performance.now() : Date.now();
  try {
    const res = await fetch(`${normOrigin}/ping?_t=${Date.now()}`, {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      signal: ctrl.signal,
    });
    if (!res.ok) return null;
    const data = (await res.json()) as {
      ok?: boolean;
      service?: string;
      host_id?: string;
      host_label?: string;
      protocol_version?: number;
    };
    const hostId = typeof data?.host_id === 'string' ? data.host_id.trim() : '';
    if (!data || data.ok !== true || data.service !== 'stayy' || !hostId) {
      return null;
    }
    const finishedAt =
      typeof performance !== 'undefined' && typeof performance.now === 'function' ? performance.now() : Date.now();
    const rttMs = Math.max(1, Math.round(finishedAt - startedAt));
    return {
      ok: true,
      origin: normOrigin,
      hostId,
      hostLabel: typeof data.host_label === 'string' ? data.host_label.trim() : '',
      rttMs,
      kind: classifyEndpointKind(normOrigin, kindHint),
      protocolVersion: Number(data.protocol_version || 1),
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}

export async function resolveTwoPhaseEndpoint(options: {
  candidates: ConnectionCandidate[];
  expectedHostId?: string;
  pageProtocol?: string;
  timeoutMs?: number;
}): Promise<TwoPhaseResolution> {
  const { allowed, blocked } = filterAllowedCandidates(options.candidates, options.pageProtocol);
  if (allowed.length === 0) {
    if (blocked.length > 0) throw new Error('MIXED_CONTENT_BLOCKED');
    throw new Error('NO_REACHABLE_ENDPOINT');
  }

  const probeTimeout = Math.max(800, Number(options.timeoutMs || 3500));
  const graceMs = Math.min(320, Math.max(120, Math.floor(probeTimeout / 4)));
  const probeNowMs = Date.now();
  const expected = String(options.expectedHostId || '').trim();
  const allReachable: PingIdentityResult[] = [];
  const matched: PingIdentityResult[] = [];
  const rejectedMismatches: Array<{ origin: string; actualHostId: string; expectedHostId: string }> = [];
  const settled = new Array<boolean>(allowed.length).fill(false);
  const controllers = allowed.map(() => new AbortController());

  return await new Promise<TwoPhaseResolution>((resolve, reject) => {
    let finished = false;
    let settledCount = 0;
    let graceTimer: ReturnType<typeof setTimeout> | null = null;

    const finalize = () => {
      if (finished) return;
      finished = true;
      if (graceTimer) {
        clearTimeout(graceTimer);
        graceTimer = null;
      }
      controllers.forEach((c) => {
        try {
          c.abort();
        } catch {
          // Ignore abort errors
        }
      });
      if (matched.length === 0) {
        if (rejectedMismatches.length > 0) {
          reject(new Error('HOST_ID_MISMATCH'));
        } else {
          reject(new Error('NO_REACHABLE_ENDPOINT'));
        }
        return;
      }
      matched.sort(
        (a, b) =>
          effectiveEndpointRank(a.origin, a.kind, probeNowMs) -
            effectiveEndpointRank(b.origin, b.kind, probeNowMs) ||
          a.rttMs - b.rttMs ||
          a.origin.localeCompare(b.origin)
      );
      resolve({
        winner: matched[0],
        rejectedMismatches,
        blockedCandidates: blocked,
        allReachable,
      });
    };

    const canResolveEarly = (): boolean => {
      if (matched.length === 0) return false;
      let bestMatchedRank = Infinity;
      for (const item of matched) {
        const r = effectiveEndpointRank(item.origin, item.kind, probeNowMs);
        if (r < bestMatchedRank) bestMatchedRank = r;
      }
      // Resolve immediately once every strictly higher-priority (and non-cooling-down) candidate has settled
      for (let i = 0; i < allowed.length; i++) {
        if (!settled[i] && effectiveEndpointRank(allowed[i].origin, allowed[i].kind, probeNowMs) < bestMatchedRank) {
          return false;
        }
      }
      return true;
    };

    allowed.forEach((cand, idx) => {
      void probeEndpointIdentity(cand.origin, probeTimeout, cand.kind, controllers[idx].signal).then((res) => {
        if (finished) return;
        settled[idx] = true;
        settledCount++;
        if (res) {
          allReachable.push(res);
          if (expected && res.hostId !== expected) {
            rejectedMismatches.push({
              origin: res.origin,
              actualHostId: res.hostId,
              expectedHostId: expected,
            });
          } else {
            matched.push(res);
          }
        }

        if (settledCount >= allowed.length || canResolveEarly()) {
          finalize();
          return;
        }
        if (matched.length > 0 && !graceTimer) {
          graceTimer = setTimeout(finalize, graceMs);
        }
      });
    });
  });
}
