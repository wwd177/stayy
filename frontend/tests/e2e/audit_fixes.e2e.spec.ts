import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { expect, test } from '@playwright/test';
import {
  LEGACY_STATIC_DIR,
  startPagesMockServer,
  startStayyTestServer,
  V2_STATIC_DIR,
  type PagesMockServer,
  type StayyTestServer,
} from './helpers/server';

test.describe('Stayy V2.1 Bug Audit E2E Regression Suite (#04, #05, #06, #13, #15, #17)', () => {
  test('#04 slot attachments stay bound to their conversation and do not leak across slots', async ({ page }) => {
    const stayy = await startStayyTestServer({ staticDir: V2_STATIC_DIR });
    const sentChatPayloads: Array<Record<string, unknown>> = [];
    try {
      const apiSub = path.join(stayy.info.tmp_root, 'api_sessions', 'deepseek_api');
      await fs.mkdir(apiSub, { recursive: true });
      await fs.writeFile(
        path.join(apiSub, 'conv-a.json'),
        JSON.stringify({
          session_id: 'conv-a',
          store: 'deepseek_api',
          title: 'Conv Alpha Slot',
          messages: [{ role: 'user', text: 'Alpha init prompt' }],
        }),
        'utf-8'
      );
      await fs.writeFile(
        path.join(apiSub, 'conv-b.json'),
        JSON.stringify({
          session_id: 'conv-b',
          store: 'deepseek_api',
          title: 'Conv Beta Slot',
          messages: [{ role: 'user', text: 'Beta init prompt' }],
        }),
        'utf-8'
      );

      page.on('websocket', (ws) => {
        ws.on('framesent', (frame) => {
          try {
            const parsed = JSON.parse(String(frame.payload)) as Record<string, unknown>;
            if (parsed.type === 'chat') sentChatPayloads.push(parsed);
          } catch {
            // Ignore non-JSON frames
          }
        });
      });

      await page.goto(stayy.baseUrl, { waitUntil: 'domcontentloaded' });
      await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
      await page.locator('#tokenInput').fill(stayy.info.token);
      await page.locator('#saveTokenBtn').click();
      await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 15000 });

      // Select Conv Alpha from drawer, upload attachment strictly on Alpha
      await page.locator('#menuBtn').click();
      const convA = page.locator('#convList .conv-item', { hasText: 'Conv Alpha Slot' }).first();
      await expect(convA).toBeVisible({ timeout: 10000 });
      await convA.click();
      await expect(page.locator('#chatScroll')).toContainText('Alpha init prompt', { timeout: 10000 });

      await page.locator('#filePicker').setInputFiles({
        name: 'slot-a-secret.txt',
        mimeType: 'text/plain',
        buffer: Buffer.from('attachment belonging strictly to A'),
      });
      await expect(page.locator('#attStrip')).toContainText('slot-a-secret.txt', { timeout: 10000 });
      await expect(page.locator('#attStrip .att-badge.uploading')).toHaveCount(0, { timeout: 10000 });

      // Switch to Conv Beta from drawer -> Beta must NOT inherit Alpha's attachment
      await page.locator('#menuBtn').click();
      const convB = page.locator('#convList .conv-item', { hasText: 'Conv Beta Slot' }).first();
      await expect(convB).toBeVisible({ timeout: 10000 });
      await convB.click();
      await expect(page.locator('#chatScroll')).toContainText('Beta init prompt', { timeout: 10000 });

      await expect(page.locator('#attStrip')).not.toContainText('slot-a-secret.txt');
      await page.locator('#msgInput').fill('Message strictly for Beta');
      await page.locator('#sendBtn').click();
      await expect.poll(() => sentChatPayloads.length, { timeout: 5000 }).toBeGreaterThanOrEqual(1);
      expect(sentChatPayloads[0].attachments).toEqual([]);

      // Switch back to Conv Alpha -> Alpha's attachment MUST still be intact
      await page.locator('#menuBtn').click();
      await expect(convA).toBeVisible({ timeout: 10000 });
      await convA.click();
      await expect(page.locator('#attStrip')).toContainText('slot-a-secret.txt', { timeout: 10000 });
    } finally {
      await stayy.stop();
    }
  });

  test('#05 Host B disconnect on Host A Pages shell never reads Host A beacon or wipes Host B token', async ({
    page,
  }) => {
    const tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'stayy-audit05-'));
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
        hostLabel: 'Alpha-Beacon-Owner',
        token: 'audit05-alpha-token-001',
      });
      hostB = await startStayyTestServer({
        staticDir: V2_STATIC_DIR,
        allowOrigins: [pages.origin],
        hostLabel: 'Beta-Remote-Peer',
        token: 'audit05-beta-token-002',
      });

      await hostA.buildPagesBundle({
        staticDir: V2_STATIC_DIR,
        stageDir,
        tunnelUrl: hostA.baseUrl,
        lanUrl: hostA.baseUrl,
      });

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

      const rememberedBeaconHost = await page.evaluate(() => localStorage.getItem('stayy_page_beacon_host_id'));
      expect(rememberedBeaconHost).toBe(hostA.info.host_id);

      // Add & switch to Host B from Alpha's permanent Pages origin
      await page.locator('#menuBtn').click();
      await page.locator('#drawerSettingsBtn').click();
      await expect(page.locator('#settingsModal.show')).toBeVisible();
      await page.locator('#addHostToggleBtn').click();
      await page.locator('#hostLabelInput').fill('Beta-Remote-Peer');
      await page.locator('#hostNamedInput').fill(hostB.baseUrl);
      await page.locator('#hostTokenInput').fill(hostB.info.token);
      await page.locator('#hostSaveBtn').click();
      await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 15000 });

      const beaconReqCountBeforeStop = pages.getRequestedPaths().filter((p) => p.endsWith('beacon.json')).length;

      // Drop Host B & wait for reconnect cycle
      await hostB.stop();
      await page.waitForTimeout(1600);

      const beaconReqCountAfterStop = pages.getRequestedPaths().filter((p) => p.endsWith('beacon.json')).length;
      expect(beaconReqCountAfterStop).toBe(beaconReqCountBeforeStop);

      const storedCatalog = await page.evaluate(() => localStorage.getItem('stayy_hosts_v2') || '');
      expect(storedCatalog).toContain(hostB.info.token);
      const authDesc = await page.locator('#authModalDesc').textContent();
      expect(authDesc || '').not.toContain('密钥无效');
      await expect(page.locator('#authModal.show')).toHaveCount(0);
    } finally {
      await pages?.close();
      await Promise.all([hostA?.stop(), hostB?.stop()]);
      await fs.rm(tmpRoot, { recursive: true, force: true });
    }
  });

  test('#06 gateway restart resets nav_seq & #13 load_older_history survives silent refresh', async ({ page }) => {
    const stayy = await startStayyTestServer({ staticDir: V2_STATIC_DIR });
    const olderReqs: Array<Record<string, unknown>> = [];
    let connSeq = 0;

    try {
      await page.routeWebSocket(/\/ws/, (ws) => {
        connSeq += 1;
        const curConn = connSeq;
        if (curConn === 1) {
          ws.send(
            JSON.stringify({
              type: 'hello',
              server_boot_id: 'boot-gen-1',
              nav_seq: 12,
              active_slot: 'cli:paginated-conv',
              capabilities: { history_pagination: { enabled: true } },
            })
          );
          const tailMsgs = Array.from({ length: 20 }, (_, i) => ({
            id: `m-${40 + i}`,
            role: i % 2 === 0 ? 'user' : 'assistant',
            text: `Hist-Msg-${40 + i}`,
          }));
          ws.send(
            JSON.stringify({
              type: 'conversation_loaded',
              server_boot_id: 'boot-gen-1',
              nav_seq: 12,
              slot: 'cli:paginated-conv',
              conversation_id: 'paginated-conv',
              store: 'cli',
              title: 'Paginated E2E',
              window_start: 40,
              total_messages: 60,
              has_more: true,
              history: tailMsgs,
            })
          );
          ws.onMessage((raw) => {
            try {
              const msg = JSON.parse(String(raw)) as Record<string, unknown>;
              if (msg.type === 'chat') {
                ws.close();
                return;
              }
              if (msg.type === 'load_older_history') {
                olderReqs.push(msg);
                const olderMsgs = Array.from({ length: 20 }, (_, i) => ({
                  id: `m-${20 + i}`,
                  role: i % 2 === 0 ? 'user' : 'assistant',
                  text: `Hist-Msg-${20 + i}`,
                }));
                ws.send(
                  JSON.stringify({
                    type: 'older_history_loaded',
                    slot: 'cli:paginated-conv',
                    conversation_id: 'paginated-conv',
                    store: 'cli',
                    window_start: 20,
                    total_messages: 60,
                    has_more: true,
                    history: olderMsgs,
                  })
                );
                // Immediately follow with a silent background tail update (window_start=40)
                setTimeout(() => {
                  ws.send(
                    JSON.stringify({
                      type: 'conversation_loaded',
                      server_boot_id: 'boot-gen-1',
                      nav_seq: 13,
                      slot: 'cli:paginated-conv',
                      conversation_id: 'paginated-conv',
                      store: 'cli',
                      silent: true,
                      window_start: 40,
                      total_messages: 61,
                      has_more: true,
                      history: [
                        ...tailMsgs,
                        { id: 'm-60', role: 'assistant', text: 'Hist-Msg-60-Tail' },
                      ],
                    })
                  );
                }, 120);
              }
            } catch {
              // Ignore non-JSON ping frames
            }
          });
        } else {
          ws.send(
            JSON.stringify({
              type: 'hello',
              server_boot_id: 'boot-gen-2',
              nav_seq: 1,
              active_slot: 'cli:after-restart',
              capabilities: { history_pagination: { enabled: true } },
            })
          );
          ws.send(
            JSON.stringify({
              type: 'conversation_loaded',
              server_boot_id: 'boot-gen-2',
              nav_seq: 1,
              slot: 'cli:after-restart',
              conversation_id: 'after-restart',
              store: 'cli',
              title: 'Restarted Session',
              window_start: 0,
              total_messages: 1,
              has_more: false,
              history: [{ id: 'after-1', role: 'assistant', text: 'Loaded cleanly after boot restart' }],
            })
          );
        }
      });

      await page.goto(stayy.baseUrl, { waitUntil: 'domcontentloaded' });
      await expect(page.locator('.load-more-btn')).toBeVisible({ timeout: 10000 });
      await expect(page.locator('#chatScroll')).toContainText('Hist-Msg-59');

      await page.locator('.load-more-btn').click();
      await expect.poll(() => olderReqs.length, { timeout: 8000 }).toBeGreaterThanOrEqual(1);
      expect(olderReqs[0].before_index).toBe(40);

      // Expanded older message must appear AND survive silent tail refresh (which delivers Hist-Msg-60-Tail)
      await expect(page.locator('#chatScroll')).toContainText('Hist-Msg-20', { timeout: 10000 });
      await expect(page.locator('#chatScroll')).toContainText('Hist-Msg-60-Tail', { timeout: 10000 });
      await expect(page.locator('#chatScroll')).toContainText('Hist-Msg-20');
      await expect(page.locator('.msg-row')).toHaveCount(41);
      await expect(page.locator('.load-more-btn')).toBeVisible();

      // Trigger restart deterministically only after silent-refresh DOM state has been verified
      await page.locator('#msgInput').fill('trigger-boot-restart');
      await page.locator('#sendBtn').click();

      // After WS closes cleanly and reconnects with new server_boot_id='boot-gen-2' & lower nav_seq=1:
      await expect(page.locator('#chatScroll')).toContainText('Loaded cleanly after boot restart', {
        timeout: 15000,
      });
    } finally {
      await stayy.stop();
    }
  });

  test('#15 host switch clears prompt ArrowUp history & #17 removing host logs out without auto-reconnect', async ({
    page,
  }) => {
    const hostA = await startStayyTestServer({
      staticDir: V2_STATIC_DIR,
      hostLabel: 'Alpha-PC',
      token: 'audit15-alpha-token',
    });
    const hostB = await startStayyTestServer({
      staticDir: V2_STATIC_DIR,
      allowOrigins: [hostA.baseUrl],
      hostLabel: 'Beta-PC',
      token: 'audit15-beta-token',
    });

    try {
      await page.goto(hostA.baseUrl, { waitUntil: 'domcontentloaded' });
      await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
      await page.locator('#tokenInput').fill(hostA.info.token);
      await page.locator('#saveTokenBtn').click();
      await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 10000 });

      const msgInput = page.locator('#msgInput');
      await msgInput.fill('alpha-secret-recall-cmd');
      await page.locator('#sendBtn').click();
      await expect(page.locator('#chatScroll')).toContainText('E2E Echo: alpha-secret-recall-cmd', {
        timeout: 10000,
      });

      await msgInput.focus();
      await page.keyboard.press('ArrowUp');
      await expect(msgInput).toHaveValue('alpha-secret-recall-cmd');
      await msgInput.fill('');

      // Switch to Host B -> ArrowUp must NOT recall Host A's prompt
      await page.locator('#menuBtn').click();
      await page.locator('#drawerSettingsBtn').click();
      await page.locator('#addHostToggleBtn').click();
      await page.locator('#hostLabelInput').fill('Beta-PC');
      await page.locator('#hostNamedInput').fill(hostB.baseUrl);
      await page.locator('#hostTokenInput').fill(hostB.info.token);
      await page.locator('#hostSaveBtn').click();
      await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 10000 });

      await msgInput.focus();
      await page.keyboard.press('ArrowUp');
      await expect(msgInput).toHaveValue('');

      // Open settings, remove Beta-PC -> auto-switches to Alpha-PC; remove Alpha-PC (last host) -> POST /api/auth/logout & stops reconnect
      const logoutCalls: number[] = [];
      let wsCreatedAfterLogout = 0;
      let trackAfterLogout = false;
      page.on('request', (req) => {
        if (req.url().endsWith('/api/auth/logout') && req.method() === 'POST') {
          logoutCalls.push(1);
        }
      });
      page.on('websocket', () => {
        if (trackAfterLogout) wsCreatedAfterLogout += 1;
      });

      await page.locator('#menuBtn').click();
      await page.locator('#drawerSettingsBtn').click();
      const betaCard = page.locator('#hostList .host-card', { hasText: 'Beta-PC' });
      await betaCard.locator('.host-del-btn').click();
      await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 10000 });

      // Remove remaining active Alpha-PC (same-origin) -> logout must fire & auto-reconnect suppressed
      await page.locator('#menuBtn').click();
      await page.locator('#drawerSettingsBtn').click();
      trackAfterLogout = true;
      const alphaCard = page.locator('#hostList .host-card', { hasText: 'Alpha-PC' });
      await alphaCard.locator('.host-del-btn').click();

      await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
      await expect.poll(() => logoutCalls.length, { timeout: 5000 }).toBeGreaterThanOrEqual(1);
      await page.waitForTimeout(1200);
      expect(wsCreatedAfterLogout).toBe(0);
    } finally {
      await Promise.all([hostA.stop(), hostB.stop()]);
    }
  });

  test('#01 delayed clear_history ack during Codex->Antigravity switch queues send to new Antigravity slot', async ({
    page,
  }) => {
    const stayy = await startStayyTestServer({ staticDir: V2_STATIC_DIR });
    const sentChats: Array<Record<string, unknown>> = [];
    let releaseClear: (() => void) | null = null;
    let seenClearReqId = '';

    try {
      await page.routeWebSocket(/\/ws/, (ws) => {
        ws.send(
          JSON.stringify({
            type: 'hello',
            server_boot_id: 'boot-mode-1',
            nav_seq: 1,
            active_slot: 'codex:old-codex-1',
            capabilities: {
              history_pagination: { enabled: true },
              super_teams: { enabled: true, embedded: false },
              ai_cleaner: { enabled: true, bundled: false },
            },
          })
        );
        ws.send(
          JSON.stringify({
            type: 'conversations_list',
            server_boot_id: 'boot-mode-1',
            nav_seq: 1,
            active_slot: 'codex:old-codex-1',
            conversations: [
              {
                slot: 'codex:old-codex-1',
                conversation_id: 'old-codex-1',
                store: 'codex',
                title: 'Old Codex Thread',
              },
            ],
          })
        );
        ws.send(
          JSON.stringify({
            type: 'conversation_loaded',
            server_boot_id: 'boot-mode-1',
            nav_seq: 1,
            slot: 'codex:old-codex-1',
            conversation_id: 'old-codex-1',
            store: 'codex',
            title: 'Old Codex Thread',
            history: [{ id: 'cx-1', role: 'assistant', text: 'Codex ready' }],
          })
        );

        ws.onMessage((raw) => {
          try {
            const msg = JSON.parse(String(raw)) as Record<string, unknown>;
            if (msg.type === 'new_conversation') {
              seenClearReqId = String(msg.req_id || '');
              releaseClear = () => {
                ws.send(
                  JSON.stringify({
                    type: 'clear_history',
                    req_id: seenClearReqId,
                    server_boot_id: 'boot-mode-1',
                    nav_seq: 2,
                    slot: 'ide:new-agy-1',
                    conversation_id: 'new-agy-1',
                    store: 'ide',
                    target_store: 'ide',
                    title: 'Antigravity 新对话',
                    history: [],
                  })
                );
              };
            } else if (msg.type === 'chat') {
              sentChats.push(msg);
            }
          } catch {
            // Ignore non-JSON frames
          }
        });
      });

      await page.goto(stayy.baseUrl, { waitUntil: 'domcontentloaded' });
      await expect(page.locator('#chatScroll')).toContainText('Codex ready', { timeout: 10000 });

      // Switch from Codex to Antigravity via AI Assistant Hub while server holds clear_history ack
      await page.locator('#menuBtn').click();
      await page.locator('#drawerNavAssistant').click();
      await page.locator('#aiHubRoot .ai-mode-btn[data-aimode="ide"]').click();
      await expect.poll(() => Boolean(releaseClear), { timeout: 5000 }).toBe(true);

      // Immediately compose & send before clear_history ack arrives -> must wait cleanly, NEVER hit codex:old-codex-1
      await page.locator('#msgInput').fill('after-switch-msg');
      await page.locator('#sendBtn').click();
      await page.waitForTimeout(180);
      expect(sentChats).toHaveLength(0);

      // Release server clear_history confirmation -> queued send dispatches strictly to ide:new-agy-1
      releaseClear!();
      await expect.poll(() => sentChats.length, { timeout: 5000 }).toBe(1);
      expect(sentChats[0].slot).toBe('ide:new-agy-1');
      expect(sentChats[0].text).toBe('after-switch-msg');
    } finally {
      await stayy.stop();
    }
  });

  test('#07 legacy gateway capability negotiation shows explicit upgrade guidance', async ({ page }) => {
    const stayy = await startStayyTestServer({ staticDir: V2_STATIC_DIR });
    const olderRequests: number[] = [];

    try {
      await page.routeWebSocket(/\/ws/, (ws) => {
        ws.send(
          JSON.stringify({
            type: 'hello',
            server_boot_id: 'boot-legacy-gw',
            nav_seq: 1,
            active_slot: 'cli:leg-1',
            capabilities: {
              remote_desktop: { enabled: true, loupe: true, trackpad: true },
            },
          })
        );
        ws.send(
          JSON.stringify({
            type: 'conversation_loaded',
            server_boot_id: 'boot-legacy-gw',
            nav_seq: 1,
            slot: 'cli:leg-1',
            conversation_id: 'leg-1',
            store: 'cli',
            window_start: 20,
            total_messages: 40,
            has_more: true,
            history: Array.from({ length: 20 }, (_, i) => ({
              id: `leg-${20 + i}`,
              role: i % 2 === 0 ? 'user' : 'assistant',
              text: `Legacy-Msg-${20 + i}`,
            })),
          })
        );
        ws.onMessage((raw) => {
          try {
            const msg = JSON.parse(String(raw)) as Record<string, unknown>;
            if (msg.type === 'load_older_history') olderRequests.push(1);
          } catch {
            // Ignore non-JSON frames
          }
        });
      });

      await page.goto(stayy.baseUrl, { waitUntil: 'domcontentloaded' });
      const loadMoreBtn = page.locator('.load-more-btn');
      await expect(loadMoreBtn).toBeVisible({ timeout: 10000 });
      await expect(loadMoreBtn).toBeDisabled();
      await expect(loadMoreBtn).toContainText('升级');
      expect(olderRequests).toHaveLength(0);

      await page.locator('#menuBtn').click();
      await page.locator('#drawerNavAssistant').click();
      await expect(page.locator('#hubOpenSuperTeamsBtn')).toContainText('需升级网关');
      await expect(page.locator('#hubOpenAiCleanerBtn')).toContainText('需升级网关');

      await page.locator('#hubOpenSuperTeamsBtn').click();
      await expect(page.locator('#superTeamsModal')).toContainText('不支持');
      await expect(page.locator('#superTeamsModal')).toContainText('升级');
      await page.locator('#closeSuperTeamsBtn').click();

      await page.locator('#hubOpenAiCleanerBtn').click();
      await expect(page.locator('#aiCleanerModal')).toContainText('不支持');
      await expect(page.locator('#aiCleanerModal')).toContainText('升级');
    } finally {
      await stayy.stop();
    }
  });

  test('#10 direct-mode /sw.js caches Vite shell assets and reloads offline', async ({ page, context }) => {
    const stayy = await startStayyTestServer({ staticDir: V2_STATIC_DIR });
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    try {
      await page.goto(stayy.baseUrl, { waitUntil: 'domcontentloaded' });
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

      await page.reload({ waitUntil: 'domcontentloaded' });
      await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 15000 });

      const cacheKeys = await page.evaluate(() => caches.keys());
      expect(cacheKeys.some((k) => k.startsWith('stayy-direct-shell-'))).toBe(true);

      await context.setOffline(true);
      await page.reload({ waitUntil: 'domcontentloaded' });
      await expect(page.locator('#msgInput')).toBeVisible({ timeout: 10000 });
      await page.locator('#msgInput').fill('direct-offline-shell-ok');
      await expect(page.locator('#msgInput')).toHaveValue('direct-offline-shell-ok');
      expect(pageErrors).toEqual([]);
    } finally {
      await context.setOffline(false);
      await stayy.stop();
    }
  });

  test('#02+#08 legacy V1 fallback shell resets nav_seq on reboot and isolates per-slot attachments', async ({
    page,
  }) => {
    // Part A (#08): real legacy static server verifying attachment isolation across slots on V1 UI
    const stayyAttach = await startStayyTestServer({ staticDir: LEGACY_STATIC_DIR });
    const sentChats: Array<Record<string, unknown>> = [];
    page.on('websocket', (ws) => {
      ws.on('framesent', ({ payload }) => {
        if (typeof payload !== 'string') return;
        try {
          const parsed = JSON.parse(payload) as Record<string, unknown>;
          if (parsed.type === 'chat') sentChats.push(parsed);
        } catch {
          // Ignore non-JSON frames
        }
      });
    });

    try {
      const apiSub = path.join(stayyAttach.info.tmp_root, 'api_sessions', 'deepseek_api');
      await fs.mkdir(apiSub, { recursive: true });
      await fs.writeFile(
        path.join(apiSub, 'conv-a.json'),
        JSON.stringify({
          session_id: 'conv-a',
          store: 'deepseek_api',
          title: 'Legacy Conv Alpha',
          workspace: stayyAttach.info.tmp_root,
          updated_ms: Date.now() - 1000,
          messages: [{ role: 'user', text: 'Alpha V1 ready', ts: Date.now() - 1000 }],
        }),
        'utf-8'
      );
      await fs.writeFile(
        path.join(apiSub, 'conv-b.json'),
        JSON.stringify({
          session_id: 'conv-b',
          store: 'deepseek_api',
          title: 'Legacy Conv Beta',
          workspace: stayyAttach.info.tmp_root,
          updated_ms: Date.now(),
          messages: [{ role: 'user', text: 'Beta V1 ready', ts: Date.now() }],
        }),
        'utf-8'
      );

      await page.goto(stayyAttach.baseUrl, { waitUntil: 'domcontentloaded' });
      await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
      await page.locator('#tokenInput').fill(stayyAttach.info.token);
      await page.locator('#saveTokenBtn').click();
      await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 15000 });

      await page.locator('#menuBtn').click();
      const convA = page.locator('#convList .conv-item', { hasText: 'Legacy Conv Alpha' }).first();
      await expect(convA).toBeVisible({ timeout: 10000 });
      await convA.click();
      await expect(page.locator('#chatScroll')).toContainText('Alpha V1 ready', { timeout: 10000 });

      await page.locator('#filePicker').setInputFiles({
        name: 'v1-alpha-only.txt',
        mimeType: 'text/plain',
        buffer: Buffer.from('v1 alpha secret payload\n', 'utf-8'),
      });
      await expect(page.locator('#attStrip .att-badge:not(.uploading)')).toHaveCount(1, { timeout: 10000 });

      // Switch to Beta -> Alpha's attachment MUST NOT stay attached or leak in Beta's send
      await page.locator('#menuBtn').click();
      const convB = page.locator('#convList .conv-item', { hasText: 'Legacy Conv Beta' }).first();
      await expect(convB).toBeVisible({ timeout: 10000 });
      await convB.click();
      await expect(page.locator('#chatScroll')).toContainText('Beta V1 ready', { timeout: 10000 });
      await expect(page.locator('#attStrip .att-badge')).toHaveCount(0);

      await page.locator('#msgInput').fill('beta-plain-v1');
      await page.locator('#sendBtn').click();
      await expect.poll(() => sentChats.length, { timeout: 5000 }).toBe(1);
      expect(sentChats[0].slot).toBe('deepseek_api:conv-b');
      expect(sentChats[0].attachments || []).toEqual([]);

      // Switching back to Alpha restores Alpha's attachment cleanly
      await page.locator('#menuBtn').click();
      await expect(convA).toBeVisible({ timeout: 10000 });
      await convA.click();
      await expect(page.locator('#attStrip .att-badge:not(.uploading)')).toHaveCount(1, { timeout: 10000 });
    } finally {
      await stayyAttach.stop();
    }

    // Part B (#02): gateway restart on V1 resets lastAppliedNavSeq so lower nav_seq frames apply
    const stayyReboot = await startStayyTestServer({ staticDir: LEGACY_STATIC_DIR });
    let connNum = 0;
    try {
      await page.routeWebSocket(/\/ws/, (ws) => {
        connNum += 1;
        if (connNum === 1) {
          ws.send(
            JSON.stringify({
              type: 'hello',
              server_boot_id: 'v1-boot-1',
              nav_seq: 15,
              active_slot: 'cli:v1-s1',
              capabilities: {},
            })
          );
          ws.send(
            JSON.stringify({
              type: 'conversation_loaded',
              server_boot_id: 'v1-boot-1',
              nav_seq: 15,
              slot: 'cli:v1-s1',
              conversation_id: 'v1-s1',
              store: 'cli',
              history: [{ id: 'v1-m1', role: 'assistant', text: 'V1 initial boot text' }],
            })
          );
          setTimeout(() => ws.close(), 200);
        } else {
          ws.send(
            JSON.stringify({
              type: 'hello',
              server_boot_id: 'v1-boot-2',
              nav_seq: 1,
              active_slot: 'cli:v1-s2',
              capabilities: {},
            })
          );
          ws.send(
            JSON.stringify({
              type: 'conversation_loaded',
              server_boot_id: 'v1-boot-2',
              nav_seq: 2,
              slot: 'cli:v1-s2',
              conversation_id: 'v1-s2',
              store: 'cli',
              history: [{ id: 'v1-m2', role: 'assistant', text: 'V1 loaded cleanly after boot restart' }],
            })
          );
        }
      });

      await page.goto(stayyReboot.baseUrl, { waitUntil: 'domcontentloaded' });
      await expect(page.locator('#chatScroll')).toContainText('V1 loaded cleanly after boot restart', {
        timeout: 15000,
      });
    } finally {
      await stayyReboot.stop();
    }
  });
});
