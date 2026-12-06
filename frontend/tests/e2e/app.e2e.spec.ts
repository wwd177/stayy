import { expect, test, type ConsoleMessage, type Page } from '@playwright/test';
import { startStayyTestServer, type StayyTestServer } from './helpers/server';

function makeChunkTestPng(minBytes: number): Buffer {
  // Valid 1x1 PNG followed by harmless trailing bytes inside an upload blob; triggers multi-chunk upload_progress
  const validPng = Buffer.from(
    '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c636060f8cf000001050101a7e8f35d0000000049454e44ae426082',
    'hex'
  );
  if (minBytes <= validPng.length) return validPng;
  return Buffer.concat([validPng, Buffer.alloc(minBytes - validPng.length, 0x41)]);
}

async function loginAndConnect(page: Page, stayy: StayyTestServer): Promise<void> {
  await page.goto(stayy.baseUrl, { waitUntil: 'domcontentloaded' });
  await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
  await page.locator('#tokenInput').fill(stayy.info.token);
  await page.locator('#saveTokenBtn').click();
  await expect(page.locator('#authModal.show')).toHaveCount(0, { timeout: 10000 });
  await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 10000 });
}

test.describe('Stayy v2 Candidate App E2E', () => {
  let stayy: StayyTestServer;

  test.beforeEach(async () => {
    stayy = await startStayyTestServer();
  });

  test.afterEach(async () => {
    await stayy.stop();
  });

  test('auth login, hello handshake, strict CSP, and sandboxed Canvas preview', async ({ page }) => {
    const browser = page.context().browser();
    console.log(`[E2E] Browser: ${browser?.browserType().name()} ${browser?.version()}`);

    const pageErrors: string[] = [];
    const unexpectedErrors: string[] = [];
    let allowCspConsole = false;

    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('console', (msg: ConsoleMessage) => {
      if (msg.type() !== 'error') return;
      const text = msg.text();
      if (allowCspConsole && /Content Security Policy|script-src|inline script/i.test(text)) return;
      unexpectedErrors.push(text);
    });

    const receivedTypes: string[] = [];
    page.on('websocket', (ws) => {
      ws.on('framereceived', (frame) => {
        try {
          const parsed = JSON.parse(String(frame.payload));
          if (parsed?.type) receivedTypes.push(String(parsed.type));
        } catch {
          // Ignore non-JSON frames
        }
      });
    });

    await loginAndConnect(page, stayy);
    await expect.poll(() => receivedTypes.includes('hello'), { timeout: 10000 }).toBe(true);

    // Bidirectional CSP check 1: inject inline <script> dynamically -> must fire securitypolicyviolation & not run
    allowCspConsole = true;
    const cspResult = await page.evaluate(() => {
      return new Promise<{ violated: string; xssRan: boolean }>((resolve) => {
        let violated = '';
        const handler = (ev: SecurityPolicyViolationEvent) => {
          violated = ev.violatedDirective || ev.effectiveDirective || 'csp-violation';
        };
        document.addEventListener('securitypolicyviolation', handler, { once: true });
        const sc = document.createElement('script');
        sc.textContent = 'window.__xss_ran = true;';
        document.body.appendChild(sc);
        setTimeout(() => {
          document.removeEventListener('securitypolicyviolation', handler);
          resolve({
            violated,
            xssRan: Boolean((window as unknown as { __xss_ran?: boolean }).__xss_ran),
          });
        }, 120);
      });
    });
    allowCspConsole = false;
    expect(cspResult.violated).toContain('script-src');
    expect(cspResult.xssRan).toBe(false);

    // Bidirectional CSP check 2: trigger markdown stream containing previewable HTML with inline <script>
    await page.locator('#msgInput').fill('[E2E_MARKDOWN]');
    await page.locator('#sendBtn').click();
    const previewBtn = page.locator('.preview-canvas-btn').first();
    await expect(previewBtn).toBeVisible({ timeout: 10000 });
    await previewBtn.click();

    await expect(page.locator('#canvasModal.show')).toBeVisible();
    const sandboxAttr = await page.locator('#canvasFrame').getAttribute('sandbox');
    expect(sandboxAttr).toBe('');
    const srcdoc = await page.locator('#canvasFrame').getAttribute('srcdoc');
    expect(srcdoc).toContain("script-src 'none'");
    expect(srcdoc).not.toContain('<script');

    await expect(page.frameLocator('#canvasFrame').locator('h1')).toHaveText('Canvas Preview OK');
    const canvasXss = await page.evaluate(
      () => Boolean((window as unknown as { __canvas_xss?: boolean }).__canvas_xss)
    );
    expect(canvasXss).toBe(false);

    await page.keyboard.press('Escape');
    await expect(page.locator('#canvasModal.show')).toHaveCount(0);

    expect(pageErrors).toEqual([]);
    expect(unexpectedErrors).toEqual([]);
  });

  test('streaming markdown rendering, zero ?token= media URLs, and 401 ticket refresh convergence', async ({ page }) => {
    const pageErrors: string[] = [];
    const unexpectedErrors: string[] = [];
    let allowMedia401Console = false;

    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('console', (msg) => {
      if (msg.type() !== 'error') return;
      const text = msg.text();
      if (allowMedia401Console && /401|Failed to load resource/i.test(text)) return;
      unexpectedErrors.push(text);
    });

    const sentTicketReqs: string[] = [];
    page.on('websocket', (ws) => {
      ws.on('framesent', (frame) => {
        try {
          const parsed = JSON.parse(String(frame.payload));
          if (parsed?.type === 'request_media_ticket' && parsed.media_id) {
            sentTicketReqs.push(String(parsed.media_id));
          }
        } catch {
          // Ignore non-JSON frames
        }
      });
    });

    await loginAndConnect(page, stayy);

    // Part A: streaming GFM table, task list, and >24 line collapsible code card
    await page.locator('#msgInput').fill('[E2E_MARKDOWN]');
    await page.locator('#sendBtn').click();

    await expect(page.locator('#chatScroll .table-wrap table tbody tr')).toHaveCount(1, { timeout: 10000 });
    await expect(page.locator('#chatScroll li.md-task-item .md-task.checked')).toHaveCount(1);
    await expect(page.locator('#chatScroll li.md-task-item .md-task:not(.checked)')).toHaveCount(1);

    const collapsedCard = page.locator('#chatScroll .code-card.collapsed').first();
    await expect(collapsedCard).toBeVisible();
    await collapsedCard.locator('.code-expand-bar').click();
    await expect(page.locator('#chatScroll .code-card.collapsed')).toHaveCount(0);
    await expect(page.locator('#chatScroll')).toContainText('val_28 = 28 * 2');

    // Part B: media /dl/ ticket recovery on 401 without ?token= leakage or retry loops
    const dlRequests: string[] = [];
    let staleTicketRejected = false;
    await page.route('**/dl/**', async (route) => {
      const reqUrl = route.request().url();
      dlRequests.push(reqUrl);
      if (!staleTicketRejected) {
        staleTicketRejected = true;
        await route.fulfill({ status: 401, contentType: 'application/octet-stream', body: '' });
        return;
      }
      await route.continue();
    });

    allowMedia401Console = true;
    await page.locator('#msgInput').fill('[E2E_IMAGE]');
    await page.locator('#sendBtn').click();

    const chatImg = page.locator('#chatScroll img.chat-img').first();
    await expect(chatImg).toBeVisible({ timeout: 10000 });
    await expect
      .poll(
        async () =>
          chatImg.evaluate((el) => {
            const img = el as HTMLImageElement;
            return img.complete && img.naturalWidth > 0 ? img.naturalWidth : 0;
          }),
        { timeout: 10000 }
      )
      .toBe(64);
    allowMedia401Console = false;

    expect(dlRequests.length).toBeGreaterThanOrEqual(2);
    for (const u of dlRequests) {
      expect(u).toContain('/dl/');
      expect(u).toContain('ticket=');
      expect(u).not.toContain('token=');
    }
    expect(sentTicketReqs.length).toBe(1);

    expect(pageErrors).toEqual([]);
    expect(unexpectedErrors).toEqual([]);
  });

  test('incremental conversation_loaded preserves DOM and upload progress/done/error flows work', async ({ page }) => {
    const pageErrors: string[] = [];
    const unexpectedErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('console', (msg) => {
      if (msg.type() === 'error') unexpectedErrors.push(msg.text());
    });

    const uploadFrames: Array<{ type: string; upload_id?: string }> = [];
    page.on('websocket', (ws) => {
      ws.on('framereceived', (frame) => {
        try {
          const parsed = JSON.parse(String(frame.payload));
          if (typeof parsed?.type === 'string' && parsed.type.startsWith('upload_')) {
            uploadFrames.push({ type: parsed.type, upload_id: parsed.upload_id });
          }
        } catch {
          // Ignore non-JSON frames
        }
      });
    });

    await loginAndConnect(page, stayy);

    await page.locator('#msgInput').fill('第一条持久化消息');
    await page.locator('#sendBtn').click();
    await expect(page.locator('#chatScroll')).toContainText('E2E Echo: 第一条持久化消息', { timeout: 10000 });

    // First conversation_loaded sync establishes renderedHistoryConvKey / renderedHistoryOrder baseline
    await stayy.pushIncrementalHistory('增量首轮基线消息', 'e2e-inc-base');
    await expect(page.locator('#chatScroll')).toContainText('增量首轮基线消息', { timeout: 10000 });

    const firstRowId = await page.evaluate(() => {
      const firstRow = document.querySelector('#chatScroll .msg-row');
      (window as unknown as { __e2eFirstRow?: Element | null }).__e2eFirstRow = firstRow;
      return firstRow?.id || '';
    });
    expect(firstRowId).not.toBe('');

    await stayy.pushIncrementalHistory('增量同步追加消息内容 OK', 'e2e-inc-msg-99');
    await expect(page.locator('#chatScroll')).toContainText('增量同步追加消息内容 OK', { timeout: 10000 });

    const sameDomNode = await page.evaluate((id) => {
      const win = window as unknown as { __e2eFirstRow?: Element | null };
      const cur = document.getElementById(id);
      return Boolean(cur && cur === win.__e2eFirstRow);
    }, firstRowId);
    expect(sameDomNode).toBe(true);

    // Real multi-chunk upload (>384KB): verify upload_progress + upload_done + badge rendered
    const bigBuf = makeChunkTestPng(450 * 1024);
    await page.locator('#filePicker').setInputFiles({
      name: 'chunk_test.png',
      mimeType: 'image/png',
      buffer: bigBuf,
    });
    await expect(page.locator('#attStrip')).toContainText('chunk_test.png', { timeout: 10000 });
    await expect.poll(() => uploadFrames.some((f) => f.type === 'upload_progress')).toBe(true);
    await expect.poll(() => uploadFrames.some((f) => f.type === 'upload_done')).toBe(true);

    // Trigger real server-side upload_error via force_upload_fail.bin and assert active upload is cleared
    await page.locator('#filePicker').setInputFiles({
      name: 'force_upload_fail.bin',
      mimeType: 'application/octet-stream',
      buffer: Buffer.alloc(1024, 0x55),
    });
    await expect.poll(() => uploadFrames.some((f) => f.type === 'upload_error')).toBe(true);
    await expect(page.locator('#attStrip .att-badge.uploading')).toHaveCount(0, { timeout: 5000 });
    await expect(page.locator('#attStrip')).toContainText('chunk_test.png');

    expect(pageErrors).toEqual([]);
    expect(unexpectedErrors).toEqual([]);
  });

  test('IME composition guard, Escape handling, isolated drawer/target tabs, and remote desktop recovery', async ({
    page,
  }) => {
    const pageErrors: string[] = [];
    const unexpectedErrors: string[] = [];
    let allowDesk401Console = false;

    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('console', (msg) => {
      if (msg.type() !== 'error') return;
      if (allowDesk401Console && /401|Failed to load resource/i.test(msg.text())) return;
      unexpectedErrors.push(msg.text());
    });

    const sentTicketReqs: string[] = [];
    page.on('websocket', (ws) => {
      ws.on('framesent', (frame) => {
        try {
          const parsed = JSON.parse(String(frame.payload));
          if (parsed?.type === 'request_media_ticket' && parsed.media_id) {
            sentTicketReqs.push(String(parsed.media_id));
          }
        } catch {
          // Ignore non-JSON frames
        }
      });
    });

    await page.setViewportSize({ width: 1280, height: 800 });
    await loginAndConnect(page, stayy);

    // 1. IME composition Enter on #msgInput must NOT send message
    const msgInput = page.locator('#msgInput');
    await msgInput.focus();
    await msgInput.fill('正在拼音选词');
    await msgInput.evaluate((el) => {
      el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', isComposing: true, bubbles: true, cancelable: true }));
    });
    await expect(msgInput).toHaveValue('正在拼音选词');
    await expect(page.locator('#chatScroll .msg-row.user')).toHaveCount(0);

    // Clear draft, send normal searchable message, then verify in-chat search IME Enter + Escape
    await msgInput.fill('SearchUniqueMarker');
    await page.locator('#sendBtn').click();
    await expect(page.locator('#chatScroll')).toContainText('E2E Echo: SearchUniqueMarker', { timeout: 10000 });

    await page.locator('#chatSearchToggleBtn').click();
    await expect(page.locator('#inChatSearchBar.show')).toBeVisible();
    const searchInput = page.locator('#inChatSearchInput');
    await searchInput.fill('SearchUniqueMarker');
    const countBefore = await page.locator('#inChatSearchCount').textContent();
    await searchInput.evaluate((el) => {
      el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', isComposing: true, bubbles: true, cancelable: true }));
    });
    expect(await page.locator('#inChatSearchCount').textContent()).toBe(countBefore);
    await searchInput.press('Escape');
    await expect(page.locator('#inChatSearchBar.show')).toHaveCount(0);

    // 2. Sidebar .drawer-tab[data-f] vs Workspace .new-target-tab independence
    await page.locator('#menuBtn').click();
    await expect(page.locator('#sidebarDrawer.show')).toBeVisible();
    await page.locator('#drawerSearchToggleBtn').click();
    await page.locator('.drawer-tab[data-f="codex"]').click();
    await expect(page.locator('.drawer-tab[data-f="codex"]')).toHaveClass(/active/);
    await page.keyboard.press('Escape');
    await expect(page.locator('#sidebarDrawer.show')).toHaveCount(0);

    await page.locator('#composerTargetBtn').click();
    await expect(page.locator('#wsPickerModal.show')).toBeVisible();
    await page.locator('.new-target-tab[data-t="cli"]').click();
    await expect(page.locator('.new-target-tab[data-t="cli"]')).toHaveClass(/active/);
    await page.keyboard.press('Escape');
    await expect(page.locator('#wsPickerModal.show')).toHaveCount(0);
    await expect(page.locator('.drawer-tab[data-f="codex"]')).toHaveClass(/active/);

    // 3. Remote desktop frame load + dImg.onerror auto-recovery via request_media_ticket
    await page.locator('#plusBtn').click();
    await page.locator('#popLiveDeskBtn').click();
    await expect(page.locator('#deskModal.show')).toBeVisible();
    const deskImg = page.locator('#deskImg');
    await expect
      .poll(
        async () =>
          deskImg.evaluate((el) => {
            const img = el as HTMLImageElement;
            return img.complete && img.naturalWidth > 0 ? img.naturalWidth : 0;
          }),
        { timeout: 10000 }
      )
      .toBe(160);

    let rejectNextDeskDl = true;
    await page.route('**/dl/**', async (route) => {
      if (rejectNextDeskDl) {
        rejectNextDeskDl = false;
        await route.fulfill({ status: 401, contentType: 'application/octet-stream', body: '' });
        return;
      }
      await route.continue();
    });

    allowDesk401Console = true;
    const reqCountBefore = sentTicketReqs.length;
    await page.locator('#refreshDeskBtn').click();
    await expect.poll(() => sentTicketReqs.length - reqCountBefore, { timeout: 10000 }).toBeGreaterThanOrEqual(1);
    await expect
      .poll(
        async () =>
          deskImg.evaluate((el) => {
            const img = el as HTMLImageElement;
            return img.complete && img.naturalWidth > 0 ? img.naturalWidth : 0;
          }),
        { timeout: 10000 }
      )
      .toBe(160);
    allowDesk401Console = false;
    await expect(page.locator('#deskTs')).not.toContainText('画面加载失败');

    await page.locator('#closeDeskBtn').click();
    await expect(page.locator('#deskModal.show')).toHaveCount(0);

    expect(pageErrors).toEqual([]);
    expect(unexpectedErrors).toEqual([]);
  });
});
