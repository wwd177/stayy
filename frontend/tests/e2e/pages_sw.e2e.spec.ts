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

interface ViteManifestEntry {
  file: string;
  css?: string[];
  isEntry?: boolean;
}

test.describe('GitHub Pages /stayy/ subpath, Vite assets, and SW lifecycle E2E', () => {
  let tmpRoot: string;
  let stageDir: string;
  let pages: PagesMockServer;
  let stayy: StayyTestServer;

  test.beforeEach(async () => {
    tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'stayy-pages-e2e-'));
    stageDir = path.join(tmpRoot, 'stage');
    await fs.mkdir(stageDir, { recursive: true });
    pages = await startPagesMockServer(stageDir);
    stayy = await startStayyTestServer({
      staticDir: V2_STATIC_DIR,
      allowOrigins: [pages.origin],
    });
    await stayy.buildPagesBundle({
      staticDir: V2_STATIC_DIR,
      stageDir,
    });
  });

  test.afterEach(async () => {
    await pages.close();
    await stayy.stop();
    await fs.rm(tmpRoot, { recursive: true, force: true });
  });

  async function abortRemoteGithubLookups(page: Parameters<typeof test>[0] extends never ? never : import('@playwright/test').Page): Promise<void> {
    await page.route('https://**', async (route) => {
      const url = route.request().url();
      if (url.includes('github.io') || url.includes('githubusercontent.com') || url.includes('api.github.com')) {
        await route.abort('failed');
        return;
      }
      await route.continue();
    });
  }

  test('redirects /stayy to /stayy/, serves all Vite manifest assets with 200+MIME, and registers /stayy/ SW', async ({
    page,
    request,
  }) => {
    const manifestPath = path.join(V2_STATIC_DIR, '.vite', 'manifest.json');
    const manifest = JSON.parse(await fs.readFile(manifestPath, 'utf-8')) as Record<string, ViteManifestEntry>;
    const entryValues = Object.values(manifest);
    expect(entryValues.length).toBeGreaterThan(0);

    // 1. Subpath 301 redirect check without trailing slash
    const noSlashResp = await request.get(`${pages.origin}/stayy`, { maxRedirects: 0 });
    expect(noSlashResp.status()).toBe(301);
    expect(noSlashResp.headers()['location']).toBe('/stayy/');

    // 2. Verify all Vite manifest entries + CSS return HTTP 200 with exact JS/CSS MIME types
    const jsAssets: string[] = [];
    for (const item of entryValues) {
      const jsResp = await request.get(`${pages.baseUrl}${item.file}`);
      expect(jsResp.status()).toBe(200);
      expect(jsResp.headers()['content-type']).toContain('javascript');
      jsAssets.push(item.file);
      for (const cssFile of item.css || []) {
        const cssResp = await request.get(`${pages.baseUrl}${cssFile}`);
        expect(cssResp.status()).toBe(200);
        expect(cssResp.headers()['content-type']).toContain('text/css');
      }
    }
    expect(jsAssets.some((f) => f.startsWith('assets/'))).toBe(true);

    // 3. Load /stayy (following redirect), connect using token + local ./beacon.json, verify SW scope
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));
    await abortRemoteGithubLookups(page);

    await page.goto(`${pages.origin}/stayy`);
    expect(page.url()).toBe(pages.baseUrl);
    await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
    await page.locator('#tokenInput').fill(stayy.info.token);
    await page.locator('#saveTokenBtn').click();
    await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 15000 });

    const swRegInfo = await page.evaluate(async () => {
      const reg = await navigator.serviceWorker.ready;
      const waitCtrl = async () => {
        if (navigator.serviceWorker.controller) return true;
        return new Promise<boolean>((resolve) => {
          navigator.serviceWorker.addEventListener('controllerchange', () => resolve(true), { once: true });
          setTimeout(() => resolve(Boolean(navigator.serviceWorker.controller)), 5000);
        });
      };
      const hasCtrl = await waitCtrl();
      return {
        scope: reg.scope,
        activeScript: reg.active?.scriptURL || '',
        hasCtrl,
      };
    });
    expect(swRegInfo.scope).toBe(pages.baseUrl);
    expect(swRegInfo.activeScript).toBe(`${pages.baseUrl}sw.js`);
    expect(swRegInfo.hasCtrl).toBe(true);
    expect(pageErrors).toEqual([]);
  });

  test('SW v1->v2 failure keeps v1 alive offline, recovers when 404 clears, and guards unsent draft on upgrade', async ({
    page,
    context,
  }) => {
    await abortRemoteGithubLookups(page);

    // Phase 1: Start on previous Vite shell build and verify offline reload succeeds
    const prevStaticSrc = path.join(tmpRoot, 'static_v2_prev');
    await fs.cp(V2_STATIC_DIR, prevStaticSrc, { recursive: true });
    const prevHtmlPath = path.join(prevStaticSrc, 'index.html');
    const prevHtml = await fs.readFile(prevHtmlPath, 'utf-8');
    await fs.writeFile(prevHtmlPath, `${prevHtml}\n<!-- stayy-sw-prev-release -->\n`, 'utf-8');

    const v1Stage = path.join(tmpRoot, 'stage_v1');
    const v2Stage = path.join(tmpRoot, 'stage_v2');
    await stayy.buildPagesBundle({ staticDir: prevStaticSrc, stageDir: v1Stage });
    await stayy.buildPagesBundle({ staticDir: V2_STATIC_DIR, stageDir: v2Stage });
    pages.setStageDir(v1Stage);

    await page.goto(pages.baseUrl, { waitUntil: 'domcontentloaded' });
    await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
    await page.locator('#tokenInput').fill(stayy.info.token);
    await page.locator('#saveTokenBtn').click();
    await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 15000 });

    await page.evaluate(async () => {
      await navigator.serviceWorker.ready;
      if (!navigator.serviceWorker.controller) {
        await new Promise<void>((resolve) => {
          navigator.serviceWorker.addEventListener('controllerchange', () => resolve(), { once: true });
          setTimeout(resolve, 4000);
        });
      }
    });

    // Reload once so `hadController === true` in client bootstrap
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 15000 });
    const v1CachesBefore = await page.evaluate(() => caches.keys());
    expect(v1CachesBefore.length).toBe(1);
    const v1CacheName = v1CachesBefore[0];

    // Confirm offline reload works under v1 SW
    await context.setOffline(true);
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.locator('#msgInput')).toBeVisible();
    await context.setOffline(false);

    // Phase 2: Switch server to v2 bundle, break one v2 JS asset with 404 -> v2 install must fail & keep v1
    const v2Manifest = JSON.parse(
      await fs.readFile(path.join(V2_STATIC_DIR, '.vite', 'manifest.json'), 'utf-8')
    ) as Record<string, ViteManifestEntry>;
    const brokenJsRel = Object.values(v2Manifest)[0].file;
    pages.setStageDir(v2Stage);
    pages.setFailAsset(brokenJsRel);

    await page.evaluate(async () => {
      const reg = await navigator.serviceWorker.getRegistration();
      if (!reg) throw new Error('missing SW registration');
      try {
        await reg.update();
      } catch {
        // Expected on broken v2 install
      }
      await new Promise((r) => setTimeout(r, 600));
    });

    const cachesDuringFail = await page.evaluate(() => caches.keys());
    expect(cachesDuringFail).toContain(v1CacheName);

    // #18: Even after an ONLINE navigation while broken V2 is on origin, V1 SW cache must NOT be overwritten
    // with V2 HTML (would break script/asset pairing offline when V2 JS fails 404).
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.locator('#msgInput')).toBeVisible();

    // Confirm offline STILL serves intact V1 HTML+scripts after that online navigation
    await context.setOffline(true);
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.locator('#msgInput')).toBeVisible();
    await page.locator('#msgInput').fill('offline-intact-after-online-nav');
    await expect(page.locator('#msgInput')).toHaveValue('offline-intact-after-online-nav');
    expect(pageErrors).toEqual([]);
    await context.setOffline(false);

    // Phase 3: Restore the v2 JS asset (HTTP 200), put an unsent draft in #msgInput, trigger update
    pages.setFailAsset(null);
    await page.evaluate(() => {
      (window as unknown as { __e2eAliveToken?: string }).__e2eAliveToken = 'no-reload-marker';
    });
    const msgInput = page.locator('#msgInput');
    await msgInput.fill('草稿保护内容-禁止自动刷新');

    await page.evaluate(async () => {
      const reg = await navigator.serviceWorker.getRegistration();
      if (!reg) throw new Error('missing SW registration');
      await reg.update();
    });

    // Wait for controllerchange + swUpdatePill.show triggered by v2 SW activation while draft exists
    await expect(page.locator('#swUpdatePill.show')).toBeVisible({ timeout: 10000 });
    const markerAfterUpgrade = await page.evaluate(
      () => (window as unknown as { __e2eAliveToken?: string }).__e2eAliveToken
    );
    expect(markerAfterUpgrade).toBe('no-reload-marker');
    await expect(msgInput).toHaveValue('草稿保护内容-禁止自动刷新');

    const cachesAfterRecover = await page.evaluate(() => caches.keys());
    expect(cachesAfterRecover.some((c) => c !== v1CacheName)).toBe(true);
  });
});
