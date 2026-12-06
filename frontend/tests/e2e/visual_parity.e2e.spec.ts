import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { expect, test, type Page } from '@playwright/test';
import { LEGACY_STATIC_DIR, startStayyTestServer, V2_STATIC_DIR, type StayyTestServer } from './helpers/server';

const VISUAL_OUT_DIR = process.env.STAYY_VISUAL_OUT_DIR || path.join(os.tmpdir(), 'stayy-e2e-visual-parity');

async function captureSuiteForVariant(
  page: Page,
  srv: StayyTestServer,
  variant: 'legacy' | 'v2',
  vpName: 'mobile' | 'desktop',
  viewport: { width: number; height: number }
): Promise<void> {
  await page.setViewportSize(viewport);
  await page.goto(srv.baseUrl, { waitUntil: 'domcontentloaded' });
  await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
  await page.locator('#tokenInput').fill(srv.info.token);
  await page.locator('#saveTokenBtn').click();
  await expect(page.locator('#authModal.show')).toHaveCount(0, { timeout: 10000 });
  await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 10000 });

  // 1. Home / conversation view
  await page.locator('#msgInput').fill(`视觉对比测试 (${variant}/${vpName})`);
  await page.locator('#sendBtn').click();
  await expect(page.locator('#chatScroll')).toContainText(`E2E Echo: 视觉对比测试 (${variant}/${vpName})`, {
    timeout: 10000,
  });

  const homeMetrics = await page.evaluate(() => {
    const doc = document.documentElement;
    const tb = document.getElementById('topbar')?.getBoundingClientRect();
    const cc = document.getElementById('composerCard')?.getBoundingClientRect();
    return {
      overflow: doc.scrollWidth - doc.clientWidth,
      tbW: tb?.width || 0,
      tbH: tb?.height || 0,
      ccW: cc?.width || 0,
      ccH: cc?.height || 0,
    };
  });
  expect(homeMetrics.overflow).toBeLessThanOrEqual(2);
  expect(homeMetrics.tbW).toBeGreaterThan(200);
  expect(homeMetrics.tbH).toBeGreaterThan(30);
  expect(homeMetrics.ccW).toBeGreaterThan(200);
  expect(homeMetrics.ccH).toBeGreaterThan(30);

  const chatShot = path.join(VISUAL_OUT_DIR, `${variant}_${vpName}_chat.png`);
  await page.screenshot({ path: chatShot });
  expect((await fs.stat(chatShot)).size).toBeGreaterThan(1000);

  // 2. Drawer + Settings view
  await page.locator('#menuBtn').click();
  await expect(page.locator('#sidebarDrawer.show')).toBeVisible();
  const drawerBox = await page.locator('#sidebarDrawer').boundingBox();
  expect(drawerBox && drawerBox.width).toBeGreaterThan(200);

  const drawerShot = path.join(VISUAL_OUT_DIR, `${variant}_${vpName}_drawer.png`);
  await page.screenshot({ path: drawerShot });
  expect((await fs.stat(drawerShot)).size).toBeGreaterThan(1000);

  await page.locator('#drawerSettingsBtn').click();
  await expect(page.locator('#settingsModal.show')).toBeVisible();
  const settingsShot = path.join(VISUAL_OUT_DIR, `${variant}_${vpName}_settings.png`);
  await page.screenshot({ path: settingsShot });
  expect((await fs.stat(settingsShot)).size).toBeGreaterThan(1000);
  await page.locator('#closeSettingsBtn').click();
  await expect(page.locator('#settingsModal.show')).toHaveCount(0);

  // 3. Remote desktop modal
  await page.locator('#plusBtn').click();
  await page.locator('#popLiveDeskBtn').click();
  await expect(page.locator('#deskModal.show')).toBeVisible();
  await expect
    .poll(
      async () =>
        page.locator('#deskImg').evaluate((el) => {
          const img = el as HTMLImageElement;
          return img.complete && img.naturalWidth > 0 ? img.naturalWidth : 0;
        }),
      { timeout: 10000 }
    )
    .toBe(160);

  const deskBox = await page.locator('#deskModal').boundingBox();
  const deskImgBox = await page.locator('#deskImg').boundingBox();
  expect(deskBox && deskBox.width).toBeGreaterThan(250);
  expect(deskImgBox && deskImgBox.width).toBeGreaterThan(100);

  const deskShot = path.join(VISUAL_OUT_DIR, `${variant}_${vpName}_desk.png`);
  await page.screenshot({ path: deskShot });
  expect((await fs.stat(deskShot)).size).toBeGreaterThan(1000);
  await page.locator('#closeDeskBtn').click();
}

test.describe('Legacy vs V2 Visual Parity Capture & Layout Invariants', () => {
  let legacySrv: StayyTestServer;
  let v2Srv: StayyTestServer;

  test.beforeAll(async () => {
    await fs.mkdir(VISUAL_OUT_DIR, { recursive: true });
    legacySrv = await startStayyTestServer({ staticDir: LEGACY_STATIC_DIR });
    v2Srv = await startStayyTestServer({ staticDir: V2_STATIC_DIR });
  });

  test.afterAll(async () => {
    await Promise.all([legacySrv?.stop(), v2Srv?.stop()]);
  });

  test('captures mobile (390x844) parity views for legacy and v2', async ({ browser }) => {
    for (const [variant, srv] of [
      ['legacy', legacySrv],
      ['v2', v2Srv],
    ] as const) {
      const ctx = await browser.newContext();
      try {
        const page = await ctx.newPage();
        await captureSuiteForVariant(page, srv, variant, 'mobile', { width: 390, height: 844 });
      } finally {
        await ctx.close();
      }
    }
  });

  test('captures desktop (1280x800) parity views for legacy and v2', async ({ browser }) => {
    for (const [variant, srv] of [
      ['legacy', legacySrv],
      ['v2', v2Srv],
    ] as const) {
      const ctx = await browser.newContext();
      try {
        const page = await ctx.newPage();
        await captureSuiteForVariant(page, srv, variant, 'desktop', { width: 1280, height: 800 });
      } finally {
        await ctx.close();
      }
    }
  });
});
