// The page printed in docs/PLUGIN-AI.md. AI models and `veer plugin init`
// copy it, so what is wrong here is wrong in every plugin made from it.
const { expect, test } = require('@playwright/test');
const { browserErrors, expectNoPageOverflow, expectReadableThemes, guidePlugin, localeOf, openPlugin } = require('./fixtures.cjs');

const refused = 'control handler onResourceApply failed: item bad: not allowed';

// The store of a host, and a plugin that refuses the name "bad" once it is stored.
async function openGuidePage(page, testInfo) {
  const records = [];
  let next = 1;
  const applied = () => records.filter((record) => record.enabled && record.data.name !== 'bad').map((record) => record.data.name);
  const opened = await openPlugin(page, testInfo, guidePlugin(), ({ kind, method, name, key, body }) => {
    if (kind === 'actions' && name === 'status') return { result: { applied: applied() } };
    if (kind !== 'resources' || name !== 'items') return undefined;
    if (method === 'GET') return { records: records.map((record) => ({ ...record })), total: records.length };
    if (method === 'DELETE') {
      records.splice(records.findIndex((record) => record.key === key), 1);
      return { deleted: true };
    }
    const record = { key: 'r' + next++, enabled: body.enabled !== false, data: body.data };
    records.push(record);
    return record.data.name === 'bad' ? { status: 500, json: { error: refused } } : record;
  }, localeOf(testInfo));
  const text = (zh, en) => localeOf(testInfo) === 'zh-CN' ? zh : en;
  return { ...opened, records, text };
}

test('the page of the plugin guide adds, lists and deletes', async ({ page }, testInfo) => {
  const { frame, records, text } = await openGuidePage(page, testInfo);
  await expect(frame.getByText(text('还没有条目。', 'No items yet.'))).toBeVisible();
  const input = frame.getByLabel(text('名称', 'Name'));
  const add = frame.getByRole('button', { name: text('添加', 'Add'), exact: true });

  await input.fill('first');
  await add.click();
  await expect(frame.locator('tbody tr')).toHaveText([/first/]);
  await expect(input).toHaveValue('');
  await expect(frame.getByText(text('已应用 1 条。', 'Applied: 1'))).toBeVisible();

  // Text from outside stays text.
  await input.fill('<b>x</b>');
  await add.click();
  await expect(frame.locator('tbody tr')).toHaveCount(2);
  await expect(frame.locator('tbody b')).toHaveCount(0);
  await expectNoPageOverflow(page);
  await expectReadableThemes(page, frame.locator('main'));

  // What is stored although it could not be applied shows up as well.
  await input.fill('bad');
  await add.click();
  await expect(frame.locator('tbody tr')).toHaveCount(3);
  await expect(input).toHaveValue('bad');
  await expect(page.getByText(/item bad: not allowed/).first()).toBeVisible();
  browserErrors.set(page, browserErrors.get(page).filter((entry) => !/status of 500/.test(entry)));

  await frame.locator('tbody tr').filter({ hasText: 'bad' }).getByRole('button', { name: text('删除', 'Delete'), exact: true }).click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(frame.locator('tbody tr')).toHaveCount(2);
  expect(records.map((record) => record.data.name)).toEqual(['first', '<b>x</b>']);
  expect(browserErrors.get(page)).toEqual([]);
});

test('the page of the plugin guide follows the language and the read-only mode, and keeps what was typed', async ({ page }, testInfo) => {
  const { frame, records, text } = await openGuidePage(page, testInfo);
  records.push({ key: 'a', enabled: true, data: { name: 'first' } }, { key: 'b', enabled: false, data: { name: 'second' } });
  const input = frame.locator('input');
  await input.fill('half a na');
  // The next read of the page itself brings the rows.
  await expect(frame.locator('tbody tr')).toHaveCount(2, { timeout: 10000 });
  await expect(frame.locator('.veer-status')).toHaveText([text('启用', 'On'), text('停用', 'Off')]);
  await expect(input).toBeFocused();

  await page.evaluate((locale) => window.VeerApp.setLocale(locale), text('en-US', 'zh-CN'));
  await expect(frame.getByRole('heading', { name: text('Items', '条目'), exact: true })).toBeVisible();
  await expect(frame.locator('.veer-status')).toHaveText([text('On', '启用'), text('Off', '停用')]);
  await expect(input).toHaveValue('half a na');

  await page.evaluate(() => window.VeerApp.setReadOnly(true));
  await expect(input).toBeDisabled();
  for (const button of await frame.locator('main button').all()) await expect(button).toBeDisabled();
  await page.evaluate(() => window.VeerApp.setReadOnly(false));
  await expect(input).toBeEnabled();
  expect(browserErrors.get(page)).toEqual([]);
});
