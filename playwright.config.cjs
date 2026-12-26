const { defineConfig } = require('@playwright/test');

const webPort = Number.parseInt(process.env.VEER_WEB_E2E_PORT || '41739', 10);
const webURL = `http://127.0.0.1:${webPort}`;
const workersSetting = process.env.VEER_WEB_E2E_WORKERS || '';
const workers = workersSetting ? (/^\d+$/.test(workersSetting) ? Number(workersSetting) : workersSetting) : (process.env.CI ? 2 : 1);

module.exports = defineConfig({
  testDir: './internal/app/web_e2e',
  // Every test opens its own page against a static server, so tests run in
  // any order: on CI over two workers (more load the runner's four cores
  // enough to make clicks that race a page's own redraws miss), here one at
  // a time. VEER_WEB_E2E_WORKERS sets a count or a share of the cores
  // ('50%'). Side by side the longest tests (about 16 s alone) can pass
  // 30 s, so parallel runs give each test 60 s; assertions keep their 5 s.
  fullyParallel: true,
  timeout: workers === 1 ? 30000 : 60000,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers,
  reporter: 'line',
  outputDir: 'test-results/playwright',
  use: {
    baseURL: webURL,
    browserName: 'chromium',
    channel: process.env.VEER_PLAYWRIGHT_CHANNEL || undefined,
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure'
  },
  projects: [
    {
      name: 'desktop-chromium',
      use: {
        locale: 'zh-CN',
        viewport: { width: 1440, height: 1000 }
      }
    },
    {
      name: 'mobile-chromium',
      use: {
        locale: 'en-US',
        viewport: { width: 375, height: 812 },
        isMobile: true,
        hasTouch: true
      }
    }
  ],
  webServer: {
    command: 'node internal/app/web_e2e/server.cjs',
    url: webURL,
    reuseExistingServer: !process.env.CI,
    timeout: 15000
  }
});
