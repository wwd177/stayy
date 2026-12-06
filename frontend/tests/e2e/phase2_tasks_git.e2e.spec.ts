import { expect, test } from '@playwright/test';
import { startStayyTestServer, type StayyTestServer, V2_STATIC_DIR } from './helpers/server';

async function authenticateSameOrigin(page: import('@playwright/test').Page, server: StayyTestServer) {
  await page.goto(server.baseUrl, { waitUntil: 'domcontentloaded' });
  await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
  await page.locator('#tokenInput').fill(server.info.token);
  await page.locator('#saveTokenBtn').click();
  await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 15000 });
}

async function openWsModalViaPlus(page: import('@playwright/test').Page) {
  await page.locator('#plusBtn').click();
  await expect(page.locator('#popDiffBtn')).toBeVisible({ timeout: 4000 });
  await page.locator('#popDiffBtn').click();
  await expect(page.locator('#wsModal.show')).toBeVisible({ timeout: 5000 });
}

test.describe('Phase 2 Whitelisted Task Runner & Controlled Git Write E2E', () => {
  test('renders read-only locked state when Phase 2 capabilities are disabled by default', async ({ page }) => {
    const server = await startStayyTestServer({
      staticDir: V2_STATIC_DIR,
      initGitRepo: true,
    });
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    try {
      await authenticateSameOrigin(page, server);
      await openWsModalViaPlus(page);
      await expect(page.locator('#wsBody')).toContainText('只读视图');
      await expect(page.locator('#gitCommitBtn')).toHaveCount(0);

      await page.locator('#wsTabTasks').click();
      await expect(page.locator('#wsBody')).toContainText('远程任务运行器默认关闭');
      expect(pageErrors).toEqual([]);
    } finally {
      await server.stop();
    }
  });

  test('runs & cancels whitelisted tasks and executes stage -> commit workflow with hooks disabled', async ({ page }) => {
    const server = await startStayyTestServer({
      staticDir: V2_STATIC_DIR,
      initGitRepo: true,
      enableTaskRunner: true,
      enableGitWrite: true,
    });
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    try {
      const initialState = await server.getState();
      const headBefore = String(initialState.git_head_sha || '');
      expect(headBefore.length).toBeGreaterThanOrEqual(6);

      await authenticateSameOrigin(page, server);
      await openWsModalViaPlus(page);

      // 1) Task Runner: run fast echo task & verify streaming output + exit code 0
      await page.locator('#wsTabTasks').click();
      await expect(page.locator('.task-run-btn[data-task-id="echo-check"]')).toBeVisible({ timeout: 6000 });
      await page.locator('.task-run-btn[data-task-id="echo-check"]').click();

      await expect(page.locator('#taskLogOutput')).toContainText('TASK_LINE_1', { timeout: 6000 });
      await expect(page.locator('#taskLogOutput')).toContainText('TASK_DONE', { timeout: 6000 });
      await expect(page.locator('#taskStatusBadge')).toContainText('已完成 (0)', { timeout: 6000 });

      // 2) Start long-sleep task and stop it via Stop button -> status becomes 已取消
      await page.locator('.task-run-btn[data-task-id="long-sleep"]').click();
      await expect(page.locator('#taskLogOutput')).toContainText('SLEEP_STARTED', { timeout: 6000 });
      await expect(page.locator('#stopTaskRunBtn')).toBeVisible({ timeout: 4000 });
      await page.locator('#stopTaskRunBtn').click();
      await expect(page.locator('#taskStatusBadge')).toContainText('已取消', { timeout: 6000 });

      // 3) Controlled Git Write: stage all -> commit -> workspace clean & zero hooks fired
      await page.locator('#wsTabGit').click();
      await expect(page.locator('#gitStageAllBtn')).toBeEnabled({ timeout: 6000 });
      await page.locator('#gitStageAllBtn').click();
      await expect(page.locator('#gitStagedCount')).toHaveText('2', { timeout: 6000 });

      await page.locator('#gitCommitMsgInput').fill('feat: e2e controlled commit');
      await expect(page.locator('#gitCommitBtn')).toBeEnabled();
      await page.locator('#gitCommitBtn').click();

      await expect(page.locator('#wsBody')).toContainText('工作区干净，无未提交变更', { timeout: 8000 });

      const afterState = await server.getState();
      expect(String(afterState.git_head_sha || '')).not.toBe(headBefore);
      expect(String(afterState.git_status_porcelain || '')).toBe('');
      expect(afterState.hook_triggered).toBe(false);
      expect(pageErrors).toEqual([]);
    } finally {
      await server.stop();
    }
  });
});
