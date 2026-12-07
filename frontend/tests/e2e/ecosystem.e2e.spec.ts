import { expect, test } from '@playwright/test';
import { V2_STATIC_DIR, startStayyTestServer } from './helpers/server';

async function attachMockEcosystemWs(page: import('@playwright/test').Page) {
  const sentClientFrames: Array<Record<string, unknown>> = [];

  await page.routeWebSocket(/\/ws/, (ws) => {
    ws.send(
      JSON.stringify({
        type: 'hello',
        server_boot_id: 'e2e-eco-boot-1',
        nav_seq: 1,
        active_slot: 'cli:e2e-slot',
        capabilities: {
          remote_desktop: { enabled: true, loupe: true, trackpad: true },
          history_pagination: { enabled: true },
          super_teams: { enabled: true, embedded: true },
          ai_cleaner: { enabled: true, bundled: true },
        },
        ecosystem: {
          super_teams: { configured: true, online: true, busy_count: 1 },
          ai_cleaner: { installed: true, appVersion: '3.5.0', scanning: false, cumulative_freed_bytes: 1073741824 },
        },
      })
    );

    ws.onMessage((raw) => {
      const msg = JSON.parse(String(raw)) as Record<string, unknown>;
      sentClientFrames.push(msg);

      if (msg.type === 'ai_cleaner_overview') {
        ws.send(
          JSON.stringify({
            type: 'ai_cleaner_overview',
            ok: true,
            installed: true,
            bundled: true,
            appVersion: '3.5.0',
            scanning: false,
            activeScanId: '',
            activeZone: null,
            cumulativeFreedBytes: 1073741824,
            cumulativeRecycledBytes: 2048,
            zones: [
              {
                slug: 'antigravity',
                id: 'Antigravity',
                displayName: 'Antigravity',
                isReadOnlyZone: false,
                detected: true,
                running: true,
                runningProcessCount: 1,
                runningProcesses: ['Antigravity.exe'],
              },
              {
                slug: 'claude-code',
                id: 'ClaudeCode',
                displayName: 'Claude Code',
                isReadOnlyZone: false,
                detected: true,
                running: false,
                runningProcessCount: 0,
                runningProcesses: [],
              },
            ],
            lastFullScan: null,
            zoneScans: {},
            history: [],
          })
        );
      } else if (msg.type === 'ai_cleaner_scan') {
        ws.send(JSON.stringify({ type: 'ai_cleaner_scan_started', scan_id: 'e2e-scan-1', zone: msg.zone || null }));
        ws.send(
          JSON.stringify({
            type: 'ai_cleaner_scan_result',
            ok: true,
            scan_id: 'e2e-scan-1',
            zone: msg.zone || null,
            scan: {
              scan_id: 'e2e-scan-1',
              scope: msg.zone ? 'zone' : 'full',
              zone: msg.zone || null,
              schemaVersion: '1.0',
              appVersion: '3.5.0',
              generatedAt: '2026-12-04T12:10:00Z',
              readOnly: true,
              status: 'ok',
              exitCode: 0,
              recycleBin: { available: true, bytes: 4096, items: 1, formatted: '4.00 KB' },
              summary: {
                safeOnlineBytes: 1048576,
                recycleCandidateBytes: 2097152,
                offlineCacheBytes: 0,
                diagnosticBytes: 5242880,
                reclaimableBytesExclDiagnostic: 3145728,
              },
              zones: [
                {
                  slug: 'claude-code',
                  id: 'ClaudeCode',
                  displayName: 'Claude Code',
                  isReadOnlyZone: false,
                  detected: true,
                  status: 'ok',
                  accessDeniedCount: 0,
                  ioErrorCount: 0,
                  elapsedMs: 30,
                  errorMessage: '',
                  running: false,
                  runningProcessCount: 0,
                  safeOnlineBytes: 1048576,
                  recycleCandidateBytes: 2097152,
                  offlineCacheBytes: 0,
                  diagnosticBytes: 5242880,
                  candidates: [],
                },
              ],
            },
          })
        );
      } else if (msg.type === 'ai_cleaner_daily_plan') {
        ws.send(
          JSON.stringify({
            type: 'ai_cleaner_daily_plan_result',
            ok: true,
            empty: false,
            plan_id: 'e2e-plan-1',
            mode: msg.mode || 'DailySafe',
            ttlSec: 90,
            totalBytes: 2048,
            totalFormatted: '2.00 KB',
            rows: [
              {
                id: 1,
                title: 'Safe Temp Cache',
                pathLabel: '...\\temp\\e2e',
                sizeBytes: 2048,
                sizeFormatted: '2.00 KB',
                fileCount: 2,
                action: 'SweepExpiredFiles',
              },
            ],
          })
        );
      } else if (msg.type === 'ai_cleaner_daily_apply') {
        ws.send(
          JSON.stringify({
            type: 'ai_cleaner_daily_apply_result',
            ok: true,
            status: 'ok',
            okCount: 1,
            skippedCount: 0,
            errorCount: 0,
            totalFreedBytes: 2048,
            totalFreedFormatted: '2.00 KB',
            message: '已完成安全清理：成功 1 项，释放 2.00 KB',
          })
        );
      } else if (msg.type === 'st_workspaces') {
        ws.send(
          JSON.stringify({
            type: 'st_workspaces',
            ok: true,
            workspaces: [{ id: 'ws-e2e-1', label: 'stayy' }],
          })
        );
      } else if (msg.type === 'st_chat_create') {
        ws.send(
          JSON.stringify({
            type: 'st_chat_manage_result',
            action: 'create',
            ok: true,
            chat: {
              id: 'chat-e2e-2',
              type: 'group',
              name: msg.name || '新群',
              pinned: false,
              readOnly: true,
              unread: 0,
              updatedAt: 1733300001000,
              groupMode: 'roundtable',
              memberIds: ['a-1'],
              maxRounds: 2,
              workspaceId: 'ws-e2e-1',
              workspaceLabel: 'stayy',
              messageCount: 1,
              lastPreview: '',
              pinboardVersion: 0,
              taskCount: 0,
              openTaskCount: 0,
              busy: false,
              activeRunToken: '',
            },
          })
        );
      } else if (msg.type === 'st_snapshot_diff') {
        ws.send(
          JSON.stringify({
            type: 'st_snapshot_diff_result',
            ok: true,
            chat_id: msg.chat_id,
            snapshot_id: msg.snapshot_id,
            snapshot: {
              id: 'snap-e2e-1',
              chatId: 'chat-e2e-1',
              totalAdded: 1,
              totalRemoved: 1,
              reverted: false,
              partiallyReverted: false,
              files: [
                {
                  relPath: 'demo.ts',
                  status: 'modified',
                  added: 1,
                  removed: 1,
                  reversible: true,
                  itemReverted: false,
                  diffText: '--- a/demo.ts\n+++ b/demo.ts\n@@ -1 +1 @@\n-old\n+<img src=x onerror=alert(1)>',
                },
              ],
            },
          })
        );
      } else if (msg.type === 'st_state') {
        ws.send(
          JSON.stringify({
            type: 'st_state',
            ok: true,
            configured: true,
            embedded: true,
            online: true,
            mode: 'online',
            stayy_write_allowed: false,
            userName: 'E2E 主持人',
            agents: [
              {
                id: 'a-1',
                name: 'Astra 红队',
                role: '只读审校',
                avatarText: 'A',
                avatarBg: '#10a37f',
                adapter: 'openai_api',
                enabled: true,
                model: 'gpt-5.4',
                thinkingEffort: 'high',
                readOnlySafe: true,
                isBuiltin: true,
                isApiAdapter: true,
                hasApiKey: true,
                ready: true,
              },
            ],
            chats: [
              {
                id: 'chat-e2e-1',
                type: 'group',
                name: '生态联动评审群',
                pinned: true,
                readOnly: false,
                unread: 0,
                updatedAt: 1733300000000,
                groupMode: 'dual_core',
                memberIds: ['a-1'],
                leadAgentId: 'a-1',
                reviewerAgentId: '',
                maxRounds: 2,
                workspaceLabel: 'stayy',
                messageCount: 1,
                lastPreview: '请确认架构方案',
                pinboardVersion: 1,
                taskCount: 1,
                openTaskCount: 1,
                busy: false,
                activeRunToken: '',
              },
            ],
          })
        );
      } else if (msg.type === 'st_chat_detail') {
        ws.send(
          JSON.stringify({
            type: 'st_chat_detail',
            ok: true,
            online: true,
            chat: {
              id: 'chat-e2e-1',
              type: 'group',
              name: '生态联动评审群',
              pinned: true,
              readOnly: false,
              unread: 0,
              updatedAt: 1733300000000,
              groupMode: 'dual_core',
              memberIds: ['a-1'],
              leadAgentId: 'a-1',
              reviewerAgentId: '',
              maxRounds: 2,
              workspaceLabel: 'stayy',
              messageCount: 1,
              lastPreview: '请确认架构方案',
              pinboardVersion: 1,
              taskCount: 1,
              openTaskCount: 1,
              busy: false,
              activeRunToken: '',
              pinboard: { version: 1, content: '共享黑板契约 v1', updatedAt: 1733299000000, updatedBy: 'E2E' },
              tasks: [{ id: 't1', title: '确认测试门禁', status: 'todo', assigneeId: 'a-1', sourceMsgId: '', createdAt: 1, updatedAt: 1 }],
              messages: [
                {
                  id: 'msg-1',
                  role: 'assistant',
                  senderName: 'Astra 红队',
                  agentId: 'a-1',
                  avatarText: 'A',
                  avatarBg: '#10a37f',
                  adapter: 'codex',
                  content: '红队核验通过，请查收报告。',
                  streaming: false,
                  readOnlyUsed: true,
                  timestamp: 1733298000000,
                  fileChanges: {
                    snapshotId: 'snap-e2e-1',
                    totalAdded: 1,
                    totalRemoved: 1,
                    reverted: false,
                    partiallyReverted: false,
                    files: [
                      {
                        relPath: 'demo.ts',
                        status: 'modified',
                        added: 1,
                        removed: 1,
                      },
                    ],
                  },
                },
              ],
              totalMessages: 1,
              hasMore: false,
              oldestMessageId: 'msg-1',
            },
          })
        );
      }
    });
  });

  return sentClientFrames;
}

test.describe('Stayy V2.2 Ecosystem Modals (Desktop + 390x844 Mobile)', () => {
  for (const vp of [
    { name: 'desktop', width: 1280, height: 800 },
    { name: 'mobile-iphone', width: 390, height: 844 },
  ]) {
    test(`opens Super Teams & AI Cleaner cleanly via Bento/Hub/Slash with zero overflow (${vp.name})`, async ({ page }) => {
      await page.setViewportSize({ width: vp.width, height: vp.height });

      const pageErrors: string[] = [];
      const consoleErrors: string[] = [];
      page.on('pageerror', (err) => pageErrors.push(err.message));
      page.on('console', (m) => {
        if (m.type() === 'error') consoleErrors.push(m.text());
      });

      const srv = await startStayyTestServer({ staticDir: V2_STATIC_DIR });
      try {
        const sentFrames = await attachMockEcosystemWs(page);
        await page.goto(`${srv.baseUrl}/?token=${srv.info.token}`, { waitUntil: 'domcontentloaded' });
        await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 15000 });

        // 1. Verify More page keeps pure 2x4 (8-card) main Bento grid while Built-in Teams & Space Cleaner sit in quiet #moreEcoSection
        await page.locator('#tabMore').click();
        await expect(page.locator('#moreGrid .more-card')).toHaveCount(8);
        await expect(page.locator('#moreEcoSection')).toContainText('团队群聊');
        await expect(page.locator('#moreEcoSection')).toContainText('空间清理');
        await page.locator('#moreOpenSuperTeamsBtn').click();
        await expect(page.locator('#superTeamsModal.show')).toBeVisible();
        await expect(page.locator('#stConnBadge')).toContainText('原生内置 · 在线');
        await expect(page.locator('#stWakeBtn')).toHaveCount(0);
        await expect(page.locator('#stFocusBtn')).toHaveCount(0);
        await expect(page.locator('#superTeamsBody')).toContainText('生态联动评审群');
        await expect(page.locator('#superTeamsBody')).toContainText('红队核验通过');

        // Inspect Diff drawer & verify XSS escaping + layered Escape close + zero overflow
        await page.locator('.st-fc-diff-btn').first().click();
        await expect(page.locator('#superTeamsSubDrawer')).toBeVisible();
        await expect(page.locator('#superTeamsSubDrawer')).toContainText('demo.ts');
        expect(await page.locator('#superTeamsSubDrawer img').count()).toBe(0);
        // Escape should close ONLY the sub-drawer while keeping Super Teams modal open
        await page.keyboard.press('Escape');
        await expect(page.locator('#superTeamsSubDrawer')).toHaveCount(0);
        await expect(page.locator('#superTeamsModal.show')).toBeVisible();

        // Bring back assistant conclusion to main chat composer & verify modal closes to Home
        await page.locator('.st-bring-back-btn').first().click();
        await expect(page.locator('#superTeamsModal.show')).toHaveCount(0);
        await expect(page.locator('#msgInput')).toHaveValue(/红队核验通过/);
        await page.locator('#msgInput').fill('');

        // Re-open Super Teams -> verify workspace jump to Stayy native #wsModal
        await page.locator('#tabMore').click();
        await page.locator('#moreOpenSuperTeamsBtn').click();
        await expect(page.locator('#superTeamsModal.show')).toBeVisible();
        await page.locator('#stOpenStayyWsBtn').click();
        await expect(page.locator('#superTeamsModal.show')).toHaveCount(0);
        await expect(page.locator('#wsModal.show')).toBeVisible();
        await page.locator('#closeWsBtn').click();
        await expect(page.locator('#wsModal.show')).toHaveCount(0);

        // Re-open Super Teams -> Members tab & Create Group modal (in Porcelain Light theme too)
        await page.evaluate(() => {
          document.documentElement.setAttribute('data-resolved-theme', 'light');
        });
        await page.locator('#moreOpenSuperTeamsBtn').click();
        await expect(page.locator('#superTeamsModal.show')).toBeVisible();
        await page.locator('#stTab_members').click();
        await expect(page.locator('#superTeamsBody')).toContainText('Astra 红队');
        await page.locator('#stNewGroupBtn').click();
        await expect(page.locator('#stCreateChatWs')).toContainText('stayy');
        await page.locator('#stCreateChatName').fill('E2E 新群');
        await page.locator('#stSubmitCreateChatBtn').click();

        const overflowSt = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
        expect(overflowSt).toBe(true);

        await page.locator('#closeSuperTeamsBtn').click();
        await expect(page.locator('#superTeamsModal.show')).toHaveCount(0);
        expect(sentFrames.some((f) => f.type === 'st_subscribe')).toBe(true);
        expect(sentFrames.some((f) => f.type === 'st_unsubscribe')).toBe(true);

        // 2. Verify Assistant Hub puts secondary extension tools BELOW main skills as compact rows
        await page.locator('#tabAssistant').click();
        const hubOrdering = await page.evaluate(() => {
          const skills = Array.from(document.querySelectorAll('#aiHubRoot .ai-skill-card'));
          const lastSkill = skills[skills.length - 1];
          const stBtn = document.getElementById('hubOpenSuperTeamsBtn');
          if (!lastSkill || !stBtn) return { ok: false, stHeight: 999 };
          const sRect = lastSkill.getBoundingClientRect();
          const tRect = stBtn.getBoundingClientRect();
          return { ok: tRect.top >= sRect.bottom - 2, stHeight: tRect.height };
        });
        expect(hubOrdering.ok).toBe(true);
        expect(hubOrdering.stHeight).toBeLessThanOrEqual(76);

        await page.locator('#hubOpenAiCleanerBtn').click();
        await expect(page.locator('#aiCleanerModal.show')).toBeVisible();
        await expect(page.locator('#aiCleanerBody')).toContainText('1.00 GB');
        await page.locator('#aiCleanerDailyPlanBtn').click();
        await expect(page.locator('#aiCleanerPlanCard')).toContainText('Safe Temp Cache');
        await page.locator('#aiCleanerPlanApplyBtn').click();
        await page.locator('#aiCleanerPlanConfirmApplyBtn').click();
        await expect(page.locator('#aiCleanerApplyResultCard')).toContainText('已完成安全清理');

        await page.locator('#aiCleanerFullScanBtn').click();
        await expect(page.locator('#aiCleanerBody')).toContainText('只读空间雷达');

        const overflowAic = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
        expect(overflowAic).toBe(true);

        // AI Cleaner -> Stayy Main Chat redacted analysis handoff
        await page.locator('#aiCleanerAskStayyBtn').click();
        await expect(page.locator('#aiCleanerModal.show')).toHaveCount(0);
        await expect(page.locator('#msgInput')).toHaveValue(/AI 清理助手/);
        await page.locator('#msgInput').fill('');
        await page.evaluate(() => {
          document.documentElement.setAttribute('data-resolved-theme', 'obsidian');
        });

        // 3. Slash shortcuts /teams & /cleaner from Chat composer
        await page.locator('#tabHome').click();
        await page.locator('#msgInput').fill('/teams');
        await page.locator('#sendBtn').click();
        await expect(page.locator('#superTeamsModal.show')).toBeVisible();
        await page.locator('#closeSuperTeamsBtn').click();

        await page.locator('#msgInput').fill('/cleaner');
        await page.locator('#sendBtn').click();
        await expect(page.locator('#aiCleanerModal.show')).toBeVisible();
        await page.locator('#closeAiCleanerBtn').click();

        // 4. Sidebar native drawer mode toggle (#drawerModeSeg: 单人对话 | 团队群聊) + direct cleaner nav
        await page.locator('#menuBtn').click();
        await expect(page.locator('#sidebarDrawer.show')).toBeVisible();
        await expect(page.locator('#drawerModeSeg')).toHaveAttribute('data-no-drawer-pan', '1');
        await page.locator('#drawerModeTeamsBtn').click();
        await expect(page.locator('#drawerModeTeamsBtn.active')).toBeVisible();
        await expect(page.locator('#convList')).toContainText('生态联动评审群');
        await page.locator('#convList .conv-item').first().click();
        await expect(page.locator('#superTeamsModal.show')).toBeVisible();
        await page.locator('#closeSuperTeamsBtn').click();

        expect(pageErrors).toEqual([]);
        expect(consoleErrors).toEqual([]);
      } finally {
        await srv.stop();
      }
    });
  }
});
