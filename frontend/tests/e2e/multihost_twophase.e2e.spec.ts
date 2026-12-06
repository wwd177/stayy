import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { expect, test } from '@playwright/test';
import {
  startPagesMockServer,
  startStayyTestServer,
  V2_STATIC_DIR,
  type PagesMockServer,
  type StayyTestServer,
} from './helpers/server';

test.describe('Phase 1 Two-Phase Zero-Credential Connection & Multi-Host Isolation E2E', () => {
  test('Phase 1 /ping sends zero credentials, rejects wrong host_id endpoint, and connects only to verified host', async ({
    page,
  }) => {
    const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'stayy-p1-twophase-'));
    const stageDir = path.join(tmpRoot, 'stage');
    await fs.mkdir(stageDir, { recursive: true });

    let pages: PagesMockServer | null = null;
    let hostA: StayyTestServer | null = null;
    let hostB: StayyTestServer | null = null;

    try {
      pages = await startPagesMockServer(stageDir);
      hostA = await startStayyTestServer({
        staticDir: V2_STATIC_DIR,
        allowOrigins: [pages.origin],
        hostLabel: 'Alpha-Workstation',
        token: 'phase1-alpha-secret-token-001',
      });
      hostB = await startStayyTestServer({
        staticDir: V2_STATIC_DIR,
        allowOrigins: [pages.origin],
        hostLabel: 'Beta-WrongTarget',
        token: 'phase1-beta-secret-token-002',
      });
      expect(hostA.info.host_id).not.toBe(hostB.info.host_id);

      // Build Host A's beacon with high-priority namedTunnelUrl MISPOINTING to Host B,
      // and valid lanUrl pointing to Host A. Phase 1 must reject Host B zero-credential and pick Host A.
      await hostA.buildPagesBundle({
        staticDir: V2_STATIC_DIR,
        stageDir,
        namedTunnelUrl: hostB.baseUrl,
        tunnelUrl: '',
        lanUrl: hostA.baseUrl,
      });

      const pingRequests: Array<{ url: string; headers: Record<string, string> }> = [];
      const hostBNonPingRequests: string[] = [];
      const wsUrls: string[] = [];

      page.on('request', (req) => {
        const u = req.url();
        const hdrs = req.headers();
        if (u.includes('/ping')) {
          pingRequests.push({ url: u, headers: hdrs });
        } else if (u.startsWith(hostB!.baseUrl)) {
          hostBNonPingRequests.push(u);
        }
      });
      page.on('websocket', (ws) => {
        wsUrls.push(ws.url());
      });

      const pageErrors: string[] = [];
      page.on('pageerror', (err) => pageErrors.push(err.message));

      await page.route('https://**', async (route) => {
        const u = route.request().url();
        if (u.includes('github.io') || u.includes('githubusercontent.com') || u.includes('api.github.com')) {
          await route.abort('failed');
          return;
        }
        await route.continue();
      });

      await page.goto(pages.baseUrl, { waitUntil: 'domcontentloaded' });
      await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
      await page.locator('#tokenInput').fill(hostA.info.token);
      await page.locator('#saveTokenBtn').click();
      await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 15000 });

      // Assert every Phase 1 /ping request carried ZERO credentials
      expect(pingRequests.some((r) => r.url.startsWith(hostA!.baseUrl))).toBe(true);
      expect(pingRequests.some((r) => r.url.startsWith(hostB!.baseUrl))).toBe(true);
      for (const pReq of pingRequests) {
        expect(pReq.headers['authorization']).toBeUndefined();
        expect(pReq.headers['cookie']).toBeUndefined();
        expect(pReq.url).not.toContain('token=');
        expect(pReq.url).not.toContain('key=');
        expect(pReq.url).not.toContain(hostA.info.token);
      }

      // Host B MUST receive zero non-/ping HTTP requests and zero WebSocket attempts!
      expect(hostBNonPingRequests).toEqual([]);
      expect(wsUrls.some((u) => u.startsWith(hostB.wsOrigin))).toBe(false);
      expect(wsUrls.some((u) => u.startsWith(hostA.wsOrigin))).toBe(true);

      await page.locator('#msgInput').fill('Two-phase hello Alpha');
      await page.locator('#sendBtn').click();
      await expect(page.locator('#chatScroll')).toContainText('E2E Echo: Two-phase hello Alpha', {
        timeout: 10000,
      });
      expect(pageErrors).toEqual([]);
    } finally {
      await pages?.close();
      await Promise.all([hostA?.stop(), hostB?.stop()]);
      await fs.rm(tmpRoot, { recursive: true, force: true });
    }
  });

  test('Multi-Host UI probes zero-credential and isolates drafts, messages, and profiles cleanly across hosts', async ({
    page,
  }) => {
    let hostA: StayyTestServer | null = null;
    let hostB: StayyTestServer | null = null;

    try {
      hostA = await startStayyTestServer({
        staticDir: V2_STATIC_DIR,
        hostLabel: 'Alpha-Workstation',
        token: 'phase1-alpha-cookie-2026',
      });
      hostB = await startStayyTestServer({
        staticDir: V2_STATIC_DIR,
        allowOrigins: [hostA.baseUrl],
        hostLabel: 'Beta-Studio',
        token: 'phase1-beta-token-2026',
      });

      const pageErrors: string[] = [];
      const consoleErrors: string[] = [];
      page.on('pageerror', (err) => pageErrors.push(err.message));
      page.on('console', (msg) => {
        if (msg.type() === 'error') consoleErrors.push(msg.text());
      });

      const pingToB: Array<{ url: string; headers: Record<string, string> }> = [];
      page.on('request', (req) => {
        if (req.url().startsWith(`${hostB!.baseUrl}/ping`)) {
          pingToB.push({ url: req.url(), headers: req.headers() });
        }
      });

      // 1. Login on Host A (same-origin Cookie flow), send a message, leave an unsent draft
      await page.goto(hostA.baseUrl, { waitUntil: 'domcontentloaded' });
      await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
      await page.locator('#tokenInput').fill(hostA.info.token);
      await page.locator('#saveTokenBtn').click();
      await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 10000 });

      await page.locator('#msgInput').fill('Msg-On-Alpha');
      await page.locator('#sendBtn').click();
      await expect(page.locator('#chatScroll')).toContainText('E2E Echo: Msg-On-Alpha', { timeout: 10000 });

      await page.locator('#msgInput').fill('Draft belonging to Alpha');

      // 2. Open Settings -> probe Host B zero-credential -> save & switch
      await page.locator('#menuBtn').click();
      await page.locator('#drawerSettingsBtn').click();
      await expect(page.locator('#settingsModal.show')).toBeVisible();
      await expect(page.locator('#settingsStatusCard')).toContainText('Alpha-Workstation');
      await expect(page.locator('#hostList')).toContainText('Alpha-Workstation');

      await page.locator('#addHostToggleBtn').click();
      await expect(page.locator('#addHostForm.show')).toBeVisible();
      await page.locator('#hostLabelInput').fill('Beta-Studio');
      await page.locator('#hostNamedInput').fill(hostB.baseUrl);
      await page.locator('#hostTokenInput').fill(hostB.info.token);

      await page.locator('#hostProbeBtn').click();
      await expect(page.locator('#hostProbeResult.ok')).toContainText('Beta-Studio', { timeout: 10000 });
      expect(pingToB.length).toBeGreaterThanOrEqual(1);
      for (const req of pingToB) {
        expect(req.headers['authorization']).toBeUndefined();
        expect(req.headers['cookie']).toBeUndefined();
        expect(req.url).not.toContain(hostB.info.token);
      }

      // Click Save & Switch -> must drop Alpha draft/messages and connect cleanly to Host B
      await page.locator('#hostSaveBtn').click();
      await expect(page.locator('#settingsModal.show')).toHaveCount(0, { timeout: 10000 });
      await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 10000 });

      await expect(page.locator('#msgInput')).toHaveValue('');
      await expect(page.locator('#chatScroll')).not.toContainText('Msg-On-Alpha');

      // 3. Send a message on Host B and keep a separate unsent draft on Host B
      await page.locator('#msgInput').fill('Msg-On-Beta');
      await page.locator('#sendBtn').click();
      await expect(page.locator('#chatScroll')).toContainText('E2E Echo: Msg-On-Beta', { timeout: 10000 });
      await page.locator('#msgInput').fill('Draft belonging to Beta');

      // 4. Open Settings and switch back to Alpha-Workstation
      await page.locator('#menuBtn').click();
      await page.locator('#drawerSettingsBtn').click();
      await expect(page.locator('#settingsModal.show')).toBeVisible();
      await expect(page.locator('#settingsStatusCard')).toContainText('Beta-Studio');

      const alphaCard = page.locator('#hostList .host-card', { hasText: 'Alpha-Workstation' });
      await alphaCard.locator('.host-switch-btn').click();
      await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 10000 });

      // Alpha draft & chat history MUST be restored intact with ZERO Beta contamination
      await expect(page.locator('#msgInput')).toHaveValue('Draft belonging to Alpha');
      await expect(page.locator('#chatScroll')).toContainText('E2E Echo: Msg-On-Alpha', { timeout: 10000 });
      await expect(page.locator('#chatScroll')).not.toContainText('Msg-On-Beta');

      expect(pageErrors).toEqual([]);
      expect(consoleErrors).toEqual([]);
    } finally {
      await Promise.all([hostA?.stop(), hostB?.stop()]);
    }
  });
});
