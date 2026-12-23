// The drawers that edit rules, sites and port ranges: what was saved must
// survive opening, and the fields must take what is typed.
const { expect, test } = require('@playwright/test');
const { openDashboard, holdPolling, navigatePage } = require('./fixtures.cjs');

const interfaces = [
  { name: 'br-lan', kind: 'bridge', addrs: ['10.0.0.1', '2001:db8:1::1'] },
  { name: 'lo', kind: 'device', addrs: ['127.0.0.1'] },
  { name: 'wan0', kind: 'device', addrs: ['192.0.2.2'] }
];

const editors = [
  {
    name: 'rule', tab: 'rules', load: 'loadRules', form: 'rule', listen: 'in_ip', iface: 'in_interface',
    pickers: ['#inInterfacePicker', '#outInterfacePicker'], address: '#inIP', text: '#ruleRemark', textField: 'remark',
    item: (id, iface, ip) => ({ id, remark: 'entry-' + id, in_interface: iface, in_ip: ip, in_port: 8000 + id, out_interface: 'br-lan', out_ip: '10.0.0.9', out_port: 80, protocol: 'tcp', enabled: true, status: 'running' })
  },
  {
    name: 'site', tab: 'sites', load: 'loadSites', form: 'site', listen: 'listen_ip', iface: 'listen_interface',
    pickers: ['#siteListenIfacePicker'], address: '#siteListenIP', text: '#siteDomain', textField: 'domain',
    item: (id, iface, ip) => ({ id, domain: 'entry-' + id + '.test', listen_interface: iface, listen_ip: ip, backend_ip: '10.0.0.9', backend_http_port: 80, backend_https_port: 0, enabled: true, status: 'running' })
  },
  {
    name: 'port range', tab: 'ranges', load: 'loadRanges', form: 'range', listen: 'in_ip', iface: 'in_interface',
    pickers: ['#rangeInInterfacePicker', '#rangeOutInterfacePicker'], address: '#rangeInIP', text: '#rangeRemark', textField: 'remark',
    item: (id, iface, ip) => ({ id, remark: 'entry-' + id, in_interface: iface, in_ip: ip, start_port: 1000 * id, end_port: 1000 * id + 9, out_interface: 'br-lan', out_ip: '10.0.0.9', out_start_port: 1000 * id, protocol: 'tcp', enabled: true, status: 'running' })
  }
];

async function openEditorPage(page, testInfo, editor, items) {
  await openDashboard(page, testInfo);
  const writes = [];
  await page.route('**/api/interfaces', (route) => route.fulfill({ json: interfaces }));
  await page.route('**/api/rules/validate', (route) => route.fulfill({ json: { valid: true, ...route.request().postDataJSON() } }));
  await page.route('**/api/' + editor.tab, (route) => {
    if (route.request().method() === 'GET') return route.fulfill({ json: items });
    writes.push({ method: route.request().method(), body: route.request().postDataJSON() });
    return route.fulfill({ json: route.request().postDataJSON() });
  });
  await navigatePage(page, editor.tab);
  await page.evaluate(async (load) => { await window.VeerApp.loadInterfaces(); await window.VeerApp[load](); }, editor.load);
  await holdPolling(page);
  const row = (id) => page.locator('#tab-' + editor.tab + ' tr[data-resource-id="' + id + '"]');
  return {
    writes,
    drawer: page.locator('#resourceDrawer'),
    submit: page.locator('#' + editor.form + 'SubmitBtn'),
    address: page.locator(editor.address),
    chosen: () => page.locator(editor.address).evaluate((el) => el.options[el.selectedIndex].textContent),
    edit: (id) => row(id).locator('.quick-edit').click(),
    clone: async (id) => {
      await row(id).locator('.action-dropdown-trigger').click();
      await row(id).locator('[class*="btn-clone"]').click();
    },
    close: () => page.locator('#closeResourceDrawer').click()
  };
}

for (const editor of editors) {
  test('editing a ' + editor.name + ' keeps its listen address', async ({ page }, testInfo) => {
    const ui = await openEditorPage(page, testInfo, editor, [
      editor.item(1, 'wan0', '192.0.2.2'), editor.item(2, 'br-lan', '10.0.0.1'), editor.item(3, 'wan0', '198.51.100.7'),
      editor.item(4, 'wan0', '10.0.0.1'), editor.item(5, '', '127.0.0.9')
    ]);
    // The list still holds the addresses of the interface that was edited before.
    await ui.edit(2);
    await expect(ui.address).toHaveValue('10.0.0.1');
    await ui.close();
    await ui.edit(1);
    await expect(ui.address).toHaveValue('192.0.2.2');
    const text = editor.textField === 'domain' ? 'renamed.test' : 'renamed';
    await page.locator(editor.text).fill(text);
    await ui.submit.click();
    await expect(ui.drawer).toBeHidden();
    expect(ui.writes).toHaveLength(1);
    expect(ui.writes[0].method).toBe('PUT');
    expect(ui.writes[0].body).toMatchObject({ id: 1, [editor.textField]: text, [editor.iface]: 'wan0', [editor.listen]: '192.0.2.2' });

    // The address left the host: it stays, and says so. Looking at the
    // interface field, or new data from the host, does not change it.
    await ui.edit(3);
    await expect(ui.address).toHaveValue('198.51.100.7');
    expect(await ui.chosen()).toMatch(/198\.51\.100\.7.*(当前不在本机|not on this host now)/);
    await page.locator(editor.pickers[0]).focus();
    await page.locator(editor.text).focus();
    await page.evaluate(() => window.VeerApp.loadInterfaces());
    await expect(ui.address).toHaveValue('198.51.100.7');
    await ui.close();
    await expect(ui.drawer).toBeHidden();

    // The address of another interface names that interface; one the host does not list says nothing.
    await ui.edit(4);
    await expect(ui.address).toHaveValue('10.0.0.1');
    expect(await ui.chosen()).toBe('10.0.0.1 (br-lan)');
    await ui.close();
    await ui.edit(5);
    await expect(ui.address).toHaveValue('127.0.0.9');
    expect(await ui.chosen()).toBe('127.0.0.9');
    await ui.close();

    // A copy listens where the original does.
    await ui.edit(2);
    await ui.close();
    await ui.clone(3);
    await expect(ui.address).toHaveValue('198.51.100.7');
    await ui.submit.click();
    await expect(ui.drawer).toBeHidden();
    expect(ui.writes[1]).toMatchObject({ method: 'POST', body: { [editor.iface]: 'wan0', [editor.listen]: '198.51.100.7' } });
  });

  test('another interface for a ' + editor.name + ' asks for an address, a new one starts empty', async ({ page }, testInfo) => {
    const ui = await openEditorPage(page, testInfo, editor, [editor.item(1, 'wan0', '192.0.2.2')]);
    const picker = page.locator(editor.pickers[0]);
    await ui.edit(1);
    await picker.fill('br-lan');
    await page.locator(editor.text).focus();
    await expect(ui.address).toHaveValue('');
    expect(await ui.chosen()).toMatch(/请选择地址|Pick an address/);
    await ui.submit.click();
    await expect(ui.address).toHaveAttribute('aria-invalid', 'true');
    expect(ui.writes).toEqual([]);
    // Back on its interface the address is there again.
    await picker.fill('wan0');
    await page.locator(editor.text).focus();
    await expect(ui.address).toHaveValue('192.0.2.2');
    await picker.fill('br-lan');
    await ui.address.selectOption('10.0.0.1');
    await ui.submit.click();
    await expect(ui.drawer).toBeHidden();
    expect(ui.writes.map((write) => write.body)).toEqual([expect.objectContaining({ [editor.iface]: 'br-lan', [editor.listen]: '10.0.0.1' })]);

    await page.locator('#createResourceBtn').click();
    await expect(ui.drawer).toBeVisible();
    for (const field of editor.pickers) await expect(page.locator(field)).toHaveValue('');
    await expect(ui.address).toHaveValue('0.0.0.0');
    await expect(ui.address.locator('option')).toHaveCount(6);
  });
}

test('a new egress NAT does not start with the interfaces of the last one', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.route('**/api/interfaces', (route) => route.fulfill({ json: interfaces }));
  await page.route('**/api/egress-nats', (route) => route.fulfill({ json: [{ id: 1, parent_interface: 'br-lan', child_interface: '', out_interface: 'wan0', out_source_ip: '192.0.2.2', protocol: 'tcp+udp', nat_type: 'symmetric', enabled: true, status: 'running' }] }));
  await navigatePage(page, 'egress-nats');
  await page.evaluate(async () => { await window.VeerApp.loadInterfaces(); await window.VeerApp.loadEgressNATs(); });
  await holdPolling(page);
  const pickers = ['#egressNATParentPicker', '#egressNATOutPicker'].map((id) => page.locator(id));
  await page.locator('#egressNATsBody .quick-edit').click();
  await expect(pickers[0]).toHaveValue(/^br-lan/);
  await expect(pickers[1]).toHaveValue(/^wan0/);
  await page.locator('#closeResourceDrawer').click();
  await page.locator('#createResourceBtn').click();
  for (const picker of pickers) await expect(picker).toHaveValue('');
});

test('an interface field takes a name that starts with the name of another interface', async ({ page }, testInfo) => {
  test.slow();
  await openDashboard(page, testInfo);
  const host = [...interfaces, { name: 'br-lan2', kind: 'bridge', addrs: ['10.0.2.1', '2001:db8:2::1'] }];
  await page.route('**/api/interfaces', (route) => route.fulfill({ json: host }));
  await page.route('**/api/host-network', (route) => route.fulfill({ json: { host: {}, interfaces: host.map((iface) => ({
    name: iface.name, kind: iface.kind, addresses: iface.addrs.map((ip) => (ip.includes(':') ? { family: 'ipv6', ip, cidr: ip.replace(/::1$/, '::/64'), prefix_len: 64 } : { family: 'ipv4', ip, cidr: ip + '/24', prefix_len: 24 }))
  })) } }));
  await page.evaluate(async () => { await window.VeerApp.loadInterfaces(); await window.VeerApp.loadHostNetwork(); });
  await holdPolling(page);
  const forms = {
    rules: ['#inInterfacePicker', '#outInterfacePicker'],
    sites: ['#siteListenIfacePicker'],
    ranges: ['#rangeInInterfacePicker', '#rangeOutInterfacePicker'],
    'egress-nats': ['#egressNATParentPicker', '#egressNATOutPicker'],
    'ipv6-assignments': ['#ipv6ParentPicker', '#ipv6TargetPicker'],
    'managed-networks': ['#managedNetworkUplinkPicker', '#managedNetworkIPv6ParentPicker']
  };
  for (const [tab, pickers] of Object.entries(forms)) {
    await navigatePage(page, tab);
    await page.locator('#createResourceBtn').click();
    if (tab === 'managed-networks') await page.locator('#managedNetworkIPv6Enabled').dispatchEvent('click');
    for (const id of pickers) {
      const picker = page.locator(id);
      await page.locator('#closeResourceDrawer').focus();
      await picker.fill('');
      await picker.pressSequentially('br-lan2');
      await expect(picker, id).toHaveValue('br-lan2');
      await picker.press('Backspace');
      await expect(picker, id).toHaveValue('br-lan');
      await picker.pressSequentially('29');
      // No such interface: the text stays, to be corrected.
      await page.locator('#closeResourceDrawer').focus();
      await expect(picker, id).toHaveValue('br-lan29');
      await picker.press('End');
      await picker.press('Backspace');
      await expect(picker, id).toHaveValue('br-lan2');
      // Leaving the field writes the interface out.
      await page.locator('#closeResourceDrawer').focus();
      await expect(picker, id).toHaveValue(/^br-lan2 \[bridge\] \(10\.0\.2\.1/);
    }
    await page.locator('#closeResourceDrawer').click();
    await page.locator('#confirmSubmitBtn').click();
    await expect(page.locator('#resourceDrawer')).toBeHidden();
  }
});

test('an interface the host does not have now is not replaced by one with a similar name', async ({ page }, testInfo) => {
  for (const editor of editors) {
    const ui = await openEditorPage(page, testInfo, editor, [editor.item(1, 'wan', '192.0.2.2')]);
    await ui.edit(1);
    const picker = page.locator(editor.pickers[0]);
    await picker.focus();
    await page.locator(editor.text).fill('renamed.test');
    await expect(picker).toHaveValue('wan');
    await ui.submit.click();
    await expect(ui.drawer).toBeHidden();
    expect(ui.writes[0].body).toMatchObject({ [editor.iface]: 'wan', [editor.listen]: '192.0.2.2' });
  }
});
