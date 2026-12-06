import { beforeEach, describe, expect, it } from 'vitest';
import {
  clearHostActiveConv,
  clearHostToken,
  getActiveHostProfile,
  getHostProfile,
  HOSTS_CATALOG_KEY,
  hostStorageKey,
  listHostProfiles,
  loadHostActiveConv,
  loadHostPinnedConvs,
  loadHostSlotDrafts,
  migrateLegacyStorageToHost,
  removeHostProfile,
  saveHostActiveConv,
  saveHostPinnedConvs,
  saveHostSlotDrafts,
  setActiveHostId,
  upsertHostProfile,
} from '../../src/state/host-store';

describe('Multi-Host host_id namespace isolation & one-shot migration', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
  });

  it('strictly isolates tokens, endpoints, drafts, pinned convs, and active conv across host_ids', () => {
    upsertHostProfile(
      {
        hostId: 'host-alpha',
        hostLabel: 'Alpha PC',
        token: 'tok-alpha',
        endpoints: { tailscaleUrl: 'https://alpha.tail1.ts.net' },
        lastConnectedAt: 1000,
      },
      true
    );
    upsertHostProfile(
      {
        hostId: 'host-beta',
        hostLabel: 'Beta Studio',
        token: 'tok-beta',
        endpoints: { namedTunnelUrl: 'https://beta.example.com' },
        lastConnectedAt: 2000,
      },
      false
    );

    saveHostSlotDrafts('host-alpha', { 'default-chat': 'alpha secret draft' });
    saveHostSlotDrafts('host-beta', { 'default-chat': 'beta secret draft' });
    saveHostPinnedConvs('host-alpha', new Set(['conv-a1']));
    saveHostPinnedConvs('host-beta', new Set(['conv-b1', 'conv-b2']));
    saveHostActiveConv('host-alpha', { cid: 'conv-a1', store: 'ide' });
    saveHostActiveConv('host-beta', { cid: 'conv-b2', store: 'cli' });

    expect(getActiveHostProfile()?.hostId).toBe('host-alpha');
    expect(loadHostSlotDrafts('host-alpha')).toEqual({ 'default-chat': 'alpha secret draft' });
    expect(loadHostSlotDrafts('host-beta')).toEqual({ 'default-chat': 'beta secret draft' });
    expect(Array.from(loadHostPinnedConvs('host-alpha'))).toEqual(['conv-a1']);
    expect(Array.from(loadHostPinnedConvs('host-beta'))).toEqual(['conv-b1', 'conv-b2']);
    expect(loadHostActiveConv('host-alpha')).toEqual({ cid: 'conv-a1', store: 'ide' });
    expect(loadHostActiveConv('host-beta')).toEqual({ cid: 'conv-b2', store: 'cli' });

    clearHostToken('host-alpha');
    expect(getHostProfile('host-alpha')?.token).toBe('');
    expect(getHostProfile('host-beta')?.token).toBe('tok-beta');

    setActiveHostId('host-beta');
    expect(getActiveHostProfile()?.hostId).toBe('host-beta');

    clearHostActiveConv('host-alpha');
    expect(loadHostActiveConv('host-alpha')).toBeNull();
    expect(loadHostActiveConv('host-beta')).toEqual({ cid: 'conv-b2', store: 'cli' });
  });

  it('removes a host profile cleanly and purges all of its namespaced localStorage & sessionStorage keys', () => {
    upsertHostProfile({ hostId: 'host-a', hostLabel: 'A', token: 'tok-a' }, true);
    upsertHostProfile({ hostId: 'host-b', hostLabel: 'B', token: 'tok-b' }, false);
    saveHostSlotDrafts('host-a', { s1: 'draft-a' });
    saveHostSlotDrafts('host-b', { s1: 'draft-b' });
    saveHostPinnedConvs('host-a', ['c-a']);
    saveHostActiveConv('host-a', { cid: 'c-a', store: 'cli' });
    saveHostActiveConv('host-b', { cid: 'c-b', store: 'cli' });

    expect(localStorage.getItem(hostStorageKey('host-a', 'slot_drafts'))).toContain('draft-a');

    removeHostProfile('host-a');
    expect(getHostProfile('host-a')).toBeNull();
    expect(localStorage.getItem(hostStorageKey('host-a', 'slot_drafts'))).toBeNull();
    expect(localStorage.getItem(hostStorageKey('host-a', 'pinned_convs'))).toBeNull();
    expect(sessionStorage.getItem(hostStorageKey('host-a', 'active_conv'))).toBeNull();

    expect(listHostProfiles().map((p) => p.hostId)).toEqual(['host-b']);
    expect(loadHostSlotDrafts('host-b')).toEqual({ s1: 'draft-b' });
    expect(loadHostActiveConv('host-b')).toEqual({ cid: 'c-b', store: 'cli' });
  });

  it('migrates legacy global storage keys once to the first verified hostId and purges global keys', () => {
    localStorage.setItem('stayy_token', 'legacy-tok-999');
    localStorage.setItem('stayy_last_tunnel', 'https://legacy.trycloudflare.com');
    localStorage.setItem('stayy_slot_drafts_v1', JSON.stringify({ 'default-chat': 'legacy draft' }));
    localStorage.setItem('stayy_pinned_convs_v1', JSON.stringify(['c-legacy']));
    sessionStorage.setItem('stayy_active_conv_v1', JSON.stringify({ cid: 'c-legacy', store: 'ide' }));

    const migratedFirst = migrateLegacyStorageToHost('host-first', { hostLabel: 'First PC' });
    expect(migratedFirst).toBe(true);

    // Old unscoped keys MUST be gone
    expect(localStorage.getItem('stayy_token')).toBeNull();
    expect(localStorage.getItem('stayy_last_tunnel')).toBeNull();
    expect(localStorage.getItem('stayy_slot_drafts_v1')).toBeNull();
    expect(localStorage.getItem('stayy_pinned_convs_v1')).toBeNull();
    expect(sessionStorage.getItem('stayy_active_conv_v1')).toBeNull();

    const p1 = getHostProfile('host-first');
    expect(p1?.token).toBe('legacy-tok-999');
    expect(p1?.endpoints.tunnelUrl).toBe('https://legacy.trycloudflare.com');
    expect(loadHostSlotDrafts('host-first')).toEqual({ 'default-chat': 'legacy draft' });
    expect(Array.from(loadHostPinnedConvs('host-first'))).toEqual(['c-legacy']);
    expect(loadHostActiveConv('host-first')).toEqual({ cid: 'c-legacy', store: 'ide' });

    // A second host MUST NOT re-consume any stray legacy keys
    localStorage.setItem('stayy_token', 'stray-should-not-leak');
    const migratedSecond = migrateLegacyStorageToHost('host-second', { hostLabel: 'Second PC' });
    expect(migratedSecond).toBe(false);
    expect(localStorage.getItem('stayy_token')).toBeNull();
    expect(getHostProfile('host-second')).toBeNull();
    expect(localStorage.getItem(HOSTS_CATALOG_KEY)).toBeTruthy();
  });
});
