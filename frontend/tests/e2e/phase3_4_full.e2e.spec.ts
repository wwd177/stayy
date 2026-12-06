import { expect, test } from '@playwright/test';
import { startStayyTestServer, type StayyTestServer, V2_STATIC_DIR } from './helpers/server';

async function authenticateSameOrigin(page: import('@playwright/test').Page, server: StayyTestServer) {
  await page.goto(server.baseUrl, { waitUntil: 'domcontentloaded' });
  await expect(page.locator('#authModal.show')).toBeVisible({ timeout: 10000 });
  await page.locator('#tokenInput').fill(server.info.token);
  await page.locator('#saveTokenBtn').click();
  await expect(page.locator('#connDot.online')).toBeVisible({ timeout: 15000 });
}

test.describe('Phase 2 Tier 3, Phase 3 & Phase 4 Full End-to-End Suite', () => {
  test('verifies Mission Control, R-005 Voice Consent, ConPTY/PTY Terminal, Binary Live Stream & Dev Hotkeys', async ({
    page,
  }) => {
    const server = await startStayyTestServer({
      staticDir: V2_STATIC_DIR,
      enableTaskRunner: true,
      enableTerminal: true,
    });
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    try {
      await authenticateSameOrigin(page, server);

      // 1. Mission Control dashboard renders when navigating to Assistant Hub
      await page.locator('#tabAssistant').click();
      await expect(page.locator('#missionControlBox')).toBeVisible({ timeout: 8000 });
      await expect(page.locator('#missionControlBox')).toContainText('Mission Control');

      // 2. R-005 Voice Privacy Consent + Local TTS toggle in Settings
      await expect(page.locator('#topSettingsBtn')).toBeVisible({ timeout: 5000 });
      await page.locator('#topSettingsBtn').click();
      await expect(page.locator('#settingsModal.show')).toBeVisible({ timeout: 5000 });
      await expect(page.locator('#voiceConsentStatusLbl')).toContainText('未授权');

      await page.locator('#voiceConsentActionBtn').click();
      await expect(page.locator('#voiceConsentModal.show')).toBeVisible({ timeout: 4000 });
      await expect(page.locator('#voiceConsentConfirmBtn')).toBeDisabled();

      await page.locator('#voiceConsentAgreeCheck').check();
      await expect(page.locator('#voiceConsentConfirmBtn')).toBeEnabled();
      await page.locator('#voiceConsentConfirmBtn').click();
      await expect(page.locator('#voiceConsentModal.show')).toHaveCount(0);
      await expect(page.locator('#voiceConsentStatusLbl')).toContainText('已明确授权');

      await page.locator('#voiceConsentActionBtn').click();
      await expect(page.locator('#voiceConsentStatusLbl')).toContainText('未授权');

      await page.locator('#ttsToggleBtn').click();
      await expect(page.locator('#ttsToggleBtn')).toContainText('播报：开');
      await page.locator('#closeSettingsBtn').click();

      // Switch back to Home tab for workspace & desktop checks
      await page.locator('#tabHome').click();

      // 3. Phase 2 Tier 3 Interactive Terminal (> _ 终端)
      await page.locator('#plusBtn').click();
      await page.locator('#popDiffBtn').click();
      await expect(page.locator('#wsModal.show')).toBeVisible({ timeout: 5000 });

      await page.locator('#wsTabTerm').click();
      await expect(page.locator('#termAckOpenBtn')).toBeVisible({ timeout: 5000 });
      await page.locator('#termAckOpenBtn').click();
      await expect(page.locator('#termInput')).toBeVisible({ timeout: 10000 });

      await page.locator('#termInput').fill('echo STAYY_E2E_TERM_OK');
      await page.locator('#termSendBtn').click();
      await expect(page.locator('#termOutputBox')).toContainText('STAYY_E2E_TERM_OK', { timeout: 12000 });

      await page.locator('#termCloseBtn').click();
      await expect(page.locator('#termAckOpenBtn')).toBeVisible({ timeout: 5000 });
      await page.locator('#closeWsBtn').click();
      await expect(page.locator('#wsModal.show')).toHaveCount(0);

      // 4. Phase 4 Binary Live Screen (STF1 -> blob:) + Telemetry Badge + Dev Hotkeys
      await page.locator('#plusBtn').click();
      await page.locator('#popLiveDeskBtn').click();
      await expect(page.locator('#deskModal.show')).toBeVisible({ timeout: 5000 });

      await expect(page.locator('.desk-hkbtn[data-dhk="ctrl+shift+p"]')).toBeVisible();
      await expect(page.locator('.desk-hkbtn[data-dhk="ctrl+s"]')).toBeVisible();
      await expect(page.locator('.desk-hkbtn[data-dhk="ctrl+f"]')).toBeVisible();
      await expect(page.locator('.desk-kbtn[data-dkey="home"]')).toBeVisible();
      await expect(page.locator('.desk-kbtn[data-dkey="end"]')).toBeVisible();

      // Dispatch a dev hotkey and verify backend receives it
      await page.locator('.desk-hkbtn[data-dhk="ctrl+shift+p"]').click();
      await expect
        .poll(async () => {
          const st = await server.getState();
          const inputs = (st.desktop_inputs as Array<{ action?: string; key?: string }>) || [];
          return inputs.some((x) => x.action === 'hotkey' && x.key === 'ctrl+shift+p');
        })
        .toBe(true);

      // Toggle live screen -> receives STF1 binary frame -> blob: img + P50/P95 badge
      await page.locator('#toggleLiveBtn').click();
      await expect
        .poll(
          async () =>
            page.locator('#deskImg').evaluate((el) => {
              const img = el as HTMLImageElement;
              return img.src.startsWith('blob:') && img.complete && img.naturalWidth > 0 ? img.naturalWidth : 0;
            }),
          { timeout: 12000 }
        )
        .toBe(160);
      await expect(page.locator('#deskLatencyBadge')).toBeVisible({ timeout: 5000 });
      await expect(page.locator('#deskLatencyBadge')).toContainText('P50');

      await page.locator('#closeDeskBtn').click();
      await expect(page.locator('#deskModal.show')).toHaveCount(0);

      expect(pageErrors).toEqual([]);
    } finally {
      await server.stop();
    }
  });
});
