import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { expect, test, type Page } from '@playwright/test';
import { startStayyTestServer, V2_STATIC_DIR, type StayyTestServer } from './helpers/server';

const CRAFT_OUT_DIR = process.env.STAYY_E2E_OUT_DIR || path.join(os.tmpdir(), 'stayy-e2e-ui-craft');

async function authenticate(page: Page, server: StayyTestServer): Promise<void> {
  await page.goto(server.baseUrl, { waitUntil: 'domcontentloaded' });
  await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
  await page.locator('#tokenInput').fill(server.info.token);
  await page.locator('#saveTokenBtn').click();
  await expect(page.locator('#authModal.show')).toHaveCount(0, { timeout: 10000 });
  await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 10000 });
}

test.describe('Stayy V2.1 UI Craft & Ergonomics E2E', () => {
  let server: StayyTestServer;

  test.beforeEach(async () => {
    await fs.mkdir(CRAFT_OUT_DIR, { recursive: true });
    server = await startStayyTestServer({ staticDir: V2_STATIC_DIR, initGitRepo: true });
  });

  test.afterEach(async () => {
    await server.stop();
  });

  test('verifies themes, syntax highlighting, copy SVG retention, Command Palette (Ctrl+K), slash filter, and zero overflow', async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    const consoleErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });

    await page.setViewportSize({ width: 390, height: 844 });
    await authenticate(page, server);

    // 1. Default Obsidian Hero check: 3 single-row core chips + zero horizontal overflow
    expect(await page.evaluate(() => document.documentElement.dataset.resolvedTheme)).toBe('obsidian');
    await page.waitForTimeout(260);
    await page.screenshot({ path: path.join(CRAFT_OUT_DIR, 'mobile_obsidian_hero.png') });

    const heroChipMetrics = await page.evaluate(() => {
      const chips = Array.from(document.querySelectorAll('#emptyHero .hero-quick-chip'));
      const tops = chips.map((c) => Math.round(c.getBoundingClientRect().top));
      return {
        count: chips.length,
        singleRow: tops.length > 0 && Math.max(...tops) - Math.min(...tops) <= 2,
      };
    });
    expect(heroChipMetrics.count).toBe(3);
    expect(heroChipMetrics.singleRow).toBe(true);

    const heroOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(heroOverflow).toBeLessThanOrEqual(2);

    // Capture AI Hub & More views on 390x844 mobile for visual hierarchy inspection
    await page.locator('#tabAssistant').click();
    await page.waitForTimeout(380);
    await page.screenshot({ path: path.join(CRAFT_OUT_DIR, 'mobile_assistant_hub.png') });
    await page.locator('#tabMore').click();
    await page.waitForTimeout(380);
    await page.screenshot({ path: path.join(CRAFT_OUT_DIR, 'mobile_more_page.png') });
    await page.locator('#tabHome').click();
    await page.waitForTimeout(200);

    // 2. Slash menu live filtering (`/de` filters down to `/desk`) & unclipped hit-testing (FE-P0-02)
    const msgInput = page.locator('#msgInput');
    await msgInput.fill('/de');
    await expect(page.locator('#slashMenu.show')).toBeVisible();
    const slashHit = await page.evaluate(() => {
      const menu = document.getElementById('slashMenu')!;
      const outer = document.querySelector('.composer-outer') as HTMLElement;
      const rect = menu.getBoundingClientRect();
      const hit = document.elementFromPoint(rect.left + 20, rect.top + 12);
      return {
        outerOverflowY: getComputedStyle(outer).overflowY,
        insideMenu: Boolean(hit && menu.contains(hit)),
      };
    });
    expect(slashHit.outerOverflowY).toBe('visible');
    expect(slashHit.insideMenu).toBe(true);
    const visibleSlashCmds = await page.locator('#slashMenu .slash-item').evaluateAll((els) =>
      els.filter((e) => (e as HTMLElement).style.display !== 'none').map((e) => e.textContent || '')
    );
    expect(visibleSlashCmds.some((t) => t.includes('/desk'))).toBe(true);
    expect(visibleSlashCmds.some((t) => t.includes('/clean'))).toBe(false);

    // 3. Syntax highlighted closed code blocks, compact code line-height, hidden duplicate toolbar button, & intact copy SVG
    await msgInput.fill('[E2E_MARKDOWN]');
    await page.locator('#sendBtn').click();
    await expect(page.locator('#chatScroll .code-card .tok-keyword').first()).toBeVisible({ timeout: 10000 });

    const codeLineHeightPx = await page.locator('#chatScroll .code-card pre').first().evaluate((el) => {
      return parseFloat(getComputedStyle(el).lineHeight);
    });
    expect(codeLineHeightPx).toBeLessThanOrEqual(23);
    await expect(page.locator('#qClipSysBtn')).toBeHidden();
    await expect(page.locator('#qCheckIdeBtn')).toBeHidden();

    // iOS 26 Dynamic Island anti-blur invariants: solid opaque topbar (zero backdrop-filter),
    // zero gradient behind topbar on .app-stage, fixed top guard, and >=75px standalone clearance.
    const topAntiBlur = await page.evaluate(() => {
      const tb = document.getElementById('topbar')!;
      const stg = document.getElementById('appStage')!;
      const guard = document.querySelector('.ios-top-black-guard') as HTMLElement;
      tb.classList.add('is-scrolled');
      const tbStyle = getComputedStyle(tb);
      const stgStyle = getComputedStyle(stg);
      const guardStyle = getComputedStyle(guard);
      document.documentElement.classList.add('ios-standalone');
      const standalonePadTop = parseFloat(getComputedStyle(tb).paddingTop);
      document.documentElement.classList.remove('ios-standalone');
      tb.classList.remove('is-scrolled');
      return {
        tbBg: tbStyle.backgroundColor,
        tbBlur: tbStyle.backdropFilter || 'none',
        stgBgImg: stgStyle.backgroundImage,
        guardPos: guardStyle.position,
        standalonePadTop,
      };
    });
    expect(topAntiBlur.tbBg).toBe('rgb(9, 10, 13)');
    expect(topAntiBlur.tbBlur).toBe('none');
    expect(topAntiBlur.stgBgImg).toBe('none');
    expect(topAntiBlur.guardPos).toBe('fixed');
    expect(topAntiBlur.standalonePadTop).toBeGreaterThanOrEqual(75);

    const copyMsgBtn = page.locator('#chatScroll .copy-msg-btn').first();
    await expect(copyMsgBtn.locator('svg')).toHaveCount(1);
    await copyMsgBtn.click();
    await expect(copyMsgBtn).toHaveClass(/copied/);
    await expect(copyMsgBtn.locator('svg')).toHaveCount(1);

    await page.waitForTimeout(220);
    await page.screenshot({ path: path.join(CRAFT_OUT_DIR, 'mobile_obsidian_chat.png') });

    // 4. Command Palette (Ctrl+K & #cmdPaletteBtn): search and switch to light theme
    await page.keyboard.press('Control+k');
    await expect(page.locator('#cmdPaletteModal.show')).toBeVisible();
    await page.locator('#cmdPaletteInput').fill('瓷白');
    await expect(page.locator('#cmdPaletteList .cmd-palette-item').first()).toContainText('瓷白浅色');
    await page.waitForTimeout(180);
    await page.screenshot({ path: path.join(CRAFT_OUT_DIR, 'mobile_cmd_palette.png') });
    await page.locator('#cmdPaletteInput').press('Enter');

    await expect(page.locator('#cmdPaletteModal.show')).toHaveCount(0);
    expect(await page.evaluate(() => document.documentElement.dataset.resolvedTheme)).toBe('light');
    expect(await page.locator('meta[name="theme-color"]').getAttribute('content')).toBe('#f5f6f8');
    await page.waitForTimeout(220);
    await page.screenshot({ path: path.join(CRAFT_OUT_DIR, 'mobile_light_chat.png') });

    // 5. Settings modal appearance & density controls -> switch back to obsidian via settings UI
    await page.locator('#menuBtn').click();
    await page.locator('#drawerSettingsBtn').click();
    await expect(page.locator('#settingsModal.show')).toBeVisible();
    await page.locator('#themeSegGroup .seg-opt[data-theme-opt="obsidian"]').click();
    await page.locator('#densitySegGroup .seg-opt[data-density-opt="relaxed"]').click();
    expect(await page.evaluate(() => document.documentElement.dataset.resolvedTheme)).toBe('obsidian');
    expect(await page.evaluate(() => document.documentElement.dataset.density)).toBe('relaxed');
    await page.waitForTimeout(260);
    await page.screenshot({ path: path.join(CRAFT_OUT_DIR, 'mobile_settings.png') });
    await page.locator('#closeSettingsBtn').click();

    // 6. Remote desktop header single-row polish on 390px mobile
    await page.locator('#cmdPaletteBtn').click();
    await expect(page.locator('#cmdPaletteModal.show')).toBeVisible();
    await page.locator('#cmdPaletteInput').fill('桌面');
    await page.locator('#cmdPaletteInput').press('Enter');
    await expect(page.locator('#deskModal.show')).toBeVisible({ timeout: 5000 });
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
    await page.waitForTimeout(240);
    await page.screenshot({ path: path.join(CRAFT_OUT_DIR, 'mobile_desk.png') });
    await page.locator('#closeDeskBtn').click();

    // 7. Desktop 1280x800 check
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.waitForTimeout(240);
    const deskOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(deskOverflow).toBeLessThanOrEqual(2);
    await page.screenshot({ path: path.join(CRAFT_OUT_DIR, 'desktop_obsidian_chat.png') });

    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
  });
});
