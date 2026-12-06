import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  classifyEndpointKind,
  filterAllowedCandidates,
  normalizeEndpointOrigin,
  probeEndpointIdentity,
  resolveTwoPhaseEndpoint,
} from '../../src/net/connector';

describe('Phase 1 zero-credential connector & two-phase endpoint resolution', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('normalizes safe http/https origins and rejects userinfo, query params, and unsafe schemes', () => {
    expect(normalizeEndpointOrigin('https://dev.tail123.ts.net/sub/path')).toBe('https://dev.tail123.ts.net');
    expect(normalizeEndpointOrigin('http://192.168.1.5:8766/')).toBe('http://192.168.1.5:8766');
    expect(normalizeEndpointOrigin('javascript:alert(1)')).toBe('');
    expect(normalizeEndpointOrigin('https://user:pass@evil.example')).toBe('');
    expect(normalizeEndpointOrigin('https://dev.tail123.ts.net?token=secret')).toBe('');
    expect(normalizeEndpointOrigin('https://dev.tail123.ts.net#hash')).toBe('');
    expect(classifyEndpointKind('https://box.tail99.ts.net')).toBe('tailscale');
    expect(classifyEndpointKind('https://abc.trycloudflare.com')).toBe('tunnel');
    expect(classifyEndpointKind('http://192.168.1.8:8766')).toBe('lan');
  });

  it('blocks all http/ws candidates on HTTPS pages and sorts allowed origins by priority', () => {
    const res = filterAllowedCandidates(
      [
        { origin: 'http://192.168.1.10:8766', kind: 'lan' },
        { origin: 'https://abc.trycloudflare.com', kind: 'tunnel' },
        { origin: 'https://stayy.example.com', kind: 'named_tunnel' },
        { origin: 'https://pc.tail1.ts.net', kind: 'tailscale' },
      ],
      'https:'
    );

    expect(res.blocked).toEqual([{ origin: 'http://192.168.1.10:8766', reason: 'mixed_content_blocked' }]);
    expect(res.allowed.map((c) => c.kind)).toEqual(['tailscale', 'named_tunnel', 'tunnel']);
  });

  it('sends strictly zero credentials during Phase 1 /ping probes', async () => {
    const capturedCalls: Array<{ url: string; init?: RequestInit }> = [];
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      capturedCalls.push({ url: String(input), init });
      return new Response(
        JSON.stringify({
          ok: true,
          service: 'stayy',
          host_id: 'host-alpha-01',
          host_label: 'Alpha PC',
          protocol_version: 2,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }) as typeof fetch;

    const probed = await probeEndpointIdentity('https://alpha.tail1.ts.net', 2000);
    expect(probed).not.toBeNull();
    expect(probed?.hostId).toBe('host-alpha-01');
    expect(probed?.hostLabel).toBe('Alpha PC');
    expect(probed?.kind).toBe('tailscale');

    expect(capturedCalls).toHaveLength(1);
    const call = capturedCalls[0];
    expect(call.url).toMatch(/^https:\/\/alpha\.tail1\.ts\.net\/ping\?_t=\d+$/);
    expect(call.url).not.toContain('token=');
    expect(call.url).not.toContain('key=');
    expect(call.url).not.toContain('ticket=');
    expect(call.init?.credentials).toBe('omit');
    expect(call.init?.referrerPolicy).toBe('no-referrer');
    expect(call.init?.headers).toBeUndefined();
  });

  it('rejects host_id mismatches and selects the highest-priority valid endpoint', async () => {
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith('https://wrong.tail1.ts.net/ping')) {
        return new Response(
          JSON.stringify({ ok: true, service: 'stayy', host_id: 'host-wrong', host_label: 'Wrong' }),
          { status: 200 }
        );
      }
      if (url.startsWith('https://right-named.example.com/ping')) {
        return new Response(
          JSON.stringify({ ok: true, service: 'stayy', host_id: 'host-right', host_label: 'Right' }),
          { status: 200 }
        );
      }
      if (url.startsWith('https://right-quick.trycloudflare.com/ping')) {
        return new Response(
          JSON.stringify({ ok: true, service: 'stayy', host_id: 'host-right', host_label: 'Right' }),
          { status: 200 }
        );
      }
      return new Response('', { status: 404 });
    }) as typeof fetch;

    const resolved = await resolveTwoPhaseEndpoint({
      expectedHostId: 'host-right',
      pageProtocol: 'https:',
      candidates: [
        { origin: 'https://wrong.tail1.ts.net', kind: 'tailscale' },
        { origin: 'https://right-quick.trycloudflare.com', kind: 'tunnel' },
        { origin: 'https://right-named.example.com', kind: 'named_tunnel' },
        { origin: 'http://192.168.1.9:8766', kind: 'lan' },
      ],
    });

    expect(resolved.winner.origin).toBe('https://right-named.example.com');
    expect(resolved.winner.hostId).toBe('host-right');
    expect(resolved.rejectedMismatches).toEqual([
      {
        origin: 'https://wrong.tail1.ts.net',
        actualHostId: 'host-wrong',
        expectedHostId: 'host-right',
      },
    ]);
    expect(resolved.blockedCandidates).toEqual([
      { origin: 'http://192.168.1.9:8766', reason: 'mixed_content_blocked' },
    ]);
  });

  it('throws HOST_ID_MISMATCH or MIXED_CONTENT_BLOCKED instead of blindly returning unverified origins', async () => {
    globalThis.fetch = vi.fn(async () => {
      return new Response(
        JSON.stringify({ ok: true, service: 'stayy', host_id: 'host-other', host_label: 'Other' }),
        { status: 200 }
      );
    }) as typeof fetch;

    await expect(
      resolveTwoPhaseEndpoint({
        expectedHostId: 'host-expected',
        pageProtocol: 'https:',
        candidates: [{ origin: 'https://other.tail1.ts.net', kind: 'tailscale' }],
      })
    ).rejects.toThrow('HOST_ID_MISMATCH');

    await expect(
      resolveTwoPhaseEndpoint({
        expectedHostId: 'host-expected',
        pageProtocol: 'https:',
        candidates: [{ origin: 'http://192.168.1.9:8766', kind: 'lan' }],
      })
    ).rejects.toThrow('MIXED_CONTENT_BLOCKED');
  });
});
