const { expect, test } = require('@playwright/test');
const fs = require('node:fs');
const path = require('node:path');
const vpnShares = require('../../../plugins/vpn_core/ui/share');
const { contrastIssues, brightDarkSurfaces } = require('./contrast.cjs');

const {
  pluginCatalog,
  signedInView,
  signedOutView,
  browserErrors,
  installDashboardFixtures,
  holdPolling,
  redrawLikeAPoll,
  openDashboard,
  expectReadableThemes,
  expectNoPageOverflow,
  countPluginFrameRequests,
  pacePluginFrameRequests,
  staleLocaleStrings,
  navigatePage,
  bundledPluginEntry,
  clickFar
} = require('./fixtures.cjs');

// A block's buttons sit right under its own fields and start at the same left edge.
async function expectActionsFollowFields(block) {
  const box = await block.evaluate((el) => {
    const shown = (list) => [...list].filter((n) => n.getClientRects().length);
    const fields = shown(el.querySelectorAll('.veer-field')).map((f) => f.getBoundingClientRect());
    const button = shown(el.querySelectorAll('.vpn-actions button'))[0].getBoundingClientRect();
    return {left:button.left - Math.min(...fields.map((f) => f.left)), gap:button.top - Math.max(...fields.map((f) => f.bottom))};
  });
  expect(Math.abs(box.left), 'buttons start where the fields start').toBeLessThanOrEqual(1);
  expect(box.gap, 'buttons follow their fields').toBeGreaterThanOrEqual(0);
  expect(box.gap, 'buttons follow their fields').toBeLessThanOrEqual(48);
}

// A plugin page's one-shot feedback is a host notification. The host keeps at most five
// at once and refuses more, so a check clears the stack for the next one.
async function seeToast(page, ...parts) {
  for (const part of parts) await expect(page.locator('#toastStack')).toContainText(part);
  await page.evaluate(() => document.getElementById('toastStack').replaceChildren());
}

test('VPN WAN saves drafts and encrypted core configurations through the real UI bridge', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  await openDashboard(page, testInfo);
  // About 140 frame requests: the steps between two pauses send fewer than 50.
  await countPluginFrameRequests(page);
  // This walk-through finds controls by their Chinese names; the English page has its own test.
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  const profile = {slot:2, addresses:['10.77.0.1/32'], peers:[{public_key:Buffer.alloc(32,2).toString('base64'), allowed_ips:['0.0.0.0/0']}],
    remote_routes:[]};
  const records = {saved:{key:'saved', data:profile, enabled:true}};
  let savedApplied=true;
  const actions = [];
  const coreConfigs = {};
  const methods = ['list','get','create','update'];
  const coreActions = ['core_status','core_install','core_select','core_rollback','core_remove'];
  const healthActions=['health_status','health_settings','health_check'], healthRequests=[], healthValues={};
  // What settings() in plugins/vpn_core/src/health.rs returns for a WAN with none.
  const healthDefaults={enabled:false,url:'https://www.gstatic.com/generate_204',resolver_ip:'1.1.1.1',interval_seconds:60,timeout_ms:5000,expected_status:204};
  let healthFailure=false, healthPolls=0;
  const cores = {id:'mihomo', directory:'/opt/veer/plugins.veer-state/cores/vpn_core/mihomo/linux-amd64', versions:[]};
  let installationPolls=0;
  const plugin = {id:'vpn_core', name:'VPN WAN', kind:'pipeline', stability:'lab', version:'0.6.1', status:'active', enabled:true,
    resources:[{id:'profiles', methods}, {id:'status', methods:['list','get']}],
    actions:['set_key','set_core_config','core_form','apply','teardown','delete_profile','inspect','upstream_interfaces','core_logs','steering_get',...coreActions,...healthActions].map(id => ({id})),
    ui:{entry:'index.html', page:'vpn', page_title:'VPN', resources:[{resource:'profiles', methods}, {resource:'status', methods:['list']}],
      actions:['set_key','set_core_config','core_form','apply','teardown','delete_profile','inspect','upstream_interfaces','core_logs','steering_get',...coreActions,...healthActions]}, asset_base_path:'/api/plugins/vpn_core/assets/', runtime:{mode:'control'}};
  await page.route('**/api/plugins', route => route.fulfill({json:{...pluginCatalog, plugins:[...pluginCatalog.plugins, plugin]}}));
  await page.route('**/api/plugins/vpn_core/**', async route => {
    const url = new URL(route.request().url());
    const endpoint = url.pathname.split('/vpn_core/')[1];
    if (endpoint.startsWith('assets/')) {
      const asset=endpoint.slice('assets/'.length);
      if (!['index.html','app.js','i18n.js','model.js','share.js','qr.js','style.css'].includes(asset)) return route.fulfill({status:404});
      return route.fulfill({contentType:asset.endsWith('.css')?'text/css':asset.endsWith('.js')?'application/javascript':'text/html; charset=utf-8', body:fs.readFileSync(path.resolve(__dirname, '../../../plugins/vpn_core/ui',asset), 'utf8')});
    }
    // The saved outlet is applied: its card shows runtime facts and offers a health check.
    if (endpoint === 'resources/status') return route.fulfill({json:{records:records.saved && savedApplied?[{key:'saved', data:{phase:'applied', interface:'vwgsaved',
      local_interface:'veerwg2', wan_id:'wg_saved', handoff_mode:'segmented_veth', dataplane:'bpf', boundary_gso:true, profile_revision:1}}]:[]}});
    if (endpoint === 'resources/profiles' && route.request().method() === 'GET') return route.fulfill({json:{records:Object.values(records)}});
    if (endpoint === 'resources/profiles') {
      const {key, ...record} = route.request().postDataJSON();
      if (records[key]) return route.fulfill({status:409, json:{error:'record key already exists'}});
      records[key] = {key, ...record};
      return route.fulfill({status:201, json:records[key]});
    }
    if (endpoint.startsWith('resources/profiles/')) {
      const key = endpoint.split('/').pop();
      if (route.request().method() === 'PUT') records[key] = {key, ...route.request().postDataJSON()};
      return route.fulfill({json:records[key]});
    }
    if (endpoint.startsWith('actions/')) {
      const id=endpoint.split('/').pop();
      const payload=route.request().postDataJSON().payload;
      if(id==='delete_profile') {actions.push({id,payload});delete records[payload.key];delete healthValues[payload.key];return route.fulfill({json:{result:{phase:'deleted'}}});}
      // Uplink suggestions and runtime facts are read-only: they do not count as page actions.
      if(id==='upstream_interfaces') return route.fulfill({json:{result:{items:[{name:'vmbr0',kind:'bridge',up:true,addresses:['192.168.10.1/24']},
        {name:'ppp0',kind:'ppp',up:true,addresses:['192.0.2.9/32','2001:db8::9/128']},
        {name:'veerwg2',kind:'vpn',up:true,addresses:['10.77.0.1/32'],exit:'saved',driver:'wireguard'}]}}});
      // The applied exit is an egress target of the dataplane: its card shows the target's state.
      if(id==='steering_get') return route.fulfill({json:{result:{plan:{interfaces:[],bypass:[],rules:[]},exits:savedApplied?[{key:'saved',egress_id:64002,interface:'veerwg2'}]:[],
        targets:savedApplied?[{egress_id:64002,record_key:'saved',out_interface:'veerwg2',status:'running',bytes_in:0,bytes_out:0,active_flows:3}]:[],interfaces:[],missing:[],active:false,steer_interfaces:[]}}});
      if(id==='inspect') return route.fulfill({json:{result:payload.key==='saved'?{phase:'configured', driver:'wireguard', interface:'vwgsaved', local_interface:'veerwg2',
        wan_id:'wg_saved', handoff_mode:'segmented_veth', dataplane:'bpf', boundary_gso:true, traffic:{rx_bytes:3221225472, tx_bytes:1048576, rx_packets:1, tx_packets:1},
        public_key:profile.peers[0].public_key, peers:[{public_key:profile.peers[0].public_key, endpoint:'192.0.2.7:51820', latest_handshake:Math.floor(Date.now()/1000)-30, rx_bytes:3221225472, tx_bytes:1048576}]}:{phase:'down'}}});
      if(healthActions.includes(id)) {
        Object.keys(records).forEach(key=>{healthValues[key] ||= {key,settings:{...healthDefaults},state:'unknown',result:null};});
        if(id==='health_status') {
          if(healthValues.saved?.state==='checking' && ++healthPolls>=3)healthValues.saved={...healthValues.saved,state:healthFailure?'unhealthy':'healthy',result:{latency_ms:37,checked_at:Date.now(),reason:healthFailure?'timeout':'',message:healthFailure?'检测超时':'VPN 链路可用',consecutive_failures:healthFailure?1:0}};
          return route.fulfill({json:{result:{items:Object.values(healthValues)}}});
        }
        healthRequests.push({id,payload});
        if(id==='health_settings')healthValues[payload.key]={...healthValues[payload.key],settings:payload.settings,state:'stale'};
        if(id==='health_check'){healthValues[payload.key].state='checking';healthPolls=0;}
        return route.fulfill({json:{result:healthValues[payload.key]}});
      }
      if(id==='core_form') {
        const name=records[payload.key]?.data.config_secret || 'core_'+payload.key;
        return route.fulfill({json:{result:coreConfigs[name]?vpnShares.metadata(coreConfigs[name]):{mode:'empty'}}});
      }
      if(id==='set_core_config') {
        actions.push({id,...route.request().postDataJSON()});
        const name=payload.name || 'core_'+payload.key;
        if(payload.format==='links') {
          coreConfigs[name]=vpnShares.create(payload.driver,payload.value||coreConfigs[name]?.links,payload.selected,payload.options,payload.via);
          return route.fulfill({json:{result:{stored:true,form:vpnShares.metadata(coreConfigs[name])}}});
        }
        coreConfigs[name]=JSON.parse(payload.value);
        return route.fulfill({json:{result:{stored:true}}});
      }
      if(id==='core_status') {
        if(cores.install && cores.install.state==='downloading' && ++installationPolls>=2) {
          cores.version='v1.19.33';cores.versions=[{version:cores.version}];cores.install={state:'ready',downloaded_bytes:1048576};
        }
        return route.fulfill({json:{status:'completed',result:cores}});
      }
      if(id==='core_install') {
        actions.push({id,...route.request().postDataJSON()});
        cores.install={state:'downloading',downloaded_bytes:0};installationPolls=0;
        return route.fulfill({json:{status:'completed',result:cores}});
      }
      if(id==='core_rollback') {
        actions.push({id,...route.request().postDataJSON()});
        [cores.version,cores.previous]=[cores.previous,cores.version];
        return route.fulfill({json:{status:'completed',result:cores}});
      }
      actions.push({id:endpoint.split('/').pop(), ...route.request().postDataJSON()});
      return route.fulfill({json:{plugin_id:'vpn_core', action_id:endpoint.split('/').pop(), status:'completed'}});
    }
    return route.fulfill({status:404, json:{error:'unknown fixture'}});
  });
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await navigatePage(page, 'plugin-vpn');
  const frame = page.frameLocator('#tab-plugin-vpn .plugin-page-frame');
  await expect(page.locator('#tab-plugin-vpn h1')).toHaveText('VPN');
  await expect(frame.locator('h1')).toHaveCount(0);
  await expect(frame.locator('.vpn-outlet')).toHaveCount(1);
  // One applied outlet: the KPI strip counts it ready.
  await expect(frame.locator('.vpn-kpis')).toContainText('1 / 1');
  // The card reads runtime facts, not just the saved draft.
  await expect(frame.locator('.vpn-outlet')).toContainText('发送 1.0 MiB · 接收 3.0 GiB');
  await expect(frame.locator('.vpn-outlet')).toContainText(/\d+秒钟前/);
  await expect(frame.locator('.vpn-state-target')).toContainText('出口目标运行中3 个活动连接');
  await frame.getByRole('button',{name:'详情',exact:true}).click();
  await expect(frame.locator('.vpn-details')).toContainText('192.0.2.7:51820');
  await expect(frame.locator('.vpn-details pre')).toBeHidden();
  await frame.getByRole('button',{name:'收起详情',exact:true}).click();
  // Teardown and delete wait behind More.
  await expect(frame.getByRole('button',{name:'拆除',exact:true})).toBeHidden();
  await frame.getByRole('button',{name:'更多',exact:true}).click();
  await expect(frame.getByRole('button',{name:'拆除',exact:true})).toBeVisible();
  await frame.getByRole('button',{name:'更多',exact:true}).click();
  await page.evaluate(() => window.VeerApp.setTheme('dark'));
  await expect(frame.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expect(frame.locator('.vpn-health')).toHaveCount(0);
  await expect(frame.getByLabel('检测地址',{exact:true})).toHaveCount(0);
  await frame.getByRole('button',{name:'健康检测',exact:true}).click();
  await expect.poll(()=>healthRequests.length).toBe(1);
  expect(healthRequests[0]).toEqual({id:'health_check',payload:{key:'saved'}});
  expect(actions).toHaveLength(0);
  await expect(frame.locator('.vpn-outlet')).toContainText('检测中');
  await expect(frame.locator('.vpn-outlet')).toContainText('链路可用');
  await expect(frame.locator('.vpn-outlet')).toContainText('37 ms');
  healthFailure=true;
  await frame.getByRole('button',{name:'健康检测',exact:true}).click();
  await expect(frame.locator('.vpn-outlet')).toContainText('链路异常');
  await expect(frame.locator('.vpn-outlet')).toContainText('检测超时');
  await expectNoPageOverflow(page);
  await expectReadableThemes(page, frame.locator('body'));
  await page.screenshot({path:testInfo.outputPath('vpn-health.png'),fullPage:true});
  await expect(frame.getByLabel('代理核心 JSON 配置')).toHaveCount(0);
  // From here on the outlet is torn down, so the editor may switch its type.
  savedApplied=false;
  await clickFar(frame.getByRole('button', {name:'编辑', exact:true}));
  await expect(frame.getByLabel('本机 WireGuard 地址', {exact:true})).toHaveValue('10.77.0.1/32');
  await expect(frame.getByLabel('实际出站接口', {exact:true})).toHaveCount(0);
  await expect(frame.getByLabel('内部 WAN 地址', {exact:true})).toBeHidden();
  await expect(frame.getByLabel('出口标识', {exact:true})).toHaveValue('saved');
  await frame.getByLabel('WireGuard 私钥', {exact:true}).fill(Buffer.alloc(32,1).toString('base64'));
  await frame.getByRole('button', {name:'保存草稿', exact:true}).click();
  await expect(frame.getByLabel('WireGuard 私钥', {exact:true})).toHaveValue('');
  expect(actions).toEqual([{id:'set_key',payload:{key:'saved',value:Buffer.alloc(32,1).toString('base64')}}]);
  await frame.getByRole('button', {name:'保存并应用', exact:true}).click();
  await expect.poll(() => actions.map(a => a.id)).toEqual(['set_key','apply']);
  await frame.getByRole('button', {name:'Mihomo', exact:true}).click();
  await expect(frame.getByLabel('出站 IP',{exact:true})).toHaveCount(0);
  await expect(frame.getByLabel('本机 WireGuard 地址', {exact:true})).toHaveCount(0);
  await expect(frame.getByLabel('WireGuard 私钥', {exact:true})).toHaveCount(0);
  await expect(frame.getByLabel('内部 WAN 地址', {exact:true})).toBeHidden();
  await expect(frame.getByLabel('节点分享链接或 Base64')).toBeVisible();
  await expect(frame.getByLabel('Mihomo 配置（JSON 或 YAML）', {exact:true})).toBeHidden();
  await pacePluginFrameRequests(page);
  // The uplink field suggests the host's interfaces but still accepts any name.
  // The applied exits are offered too, but never the exit being edited.
  await expect(frame.getByLabel('实际出站接口', {exact:true})).toHaveAttribute('list','vpn-upstreams');
  await expect(frame.locator('#vpn-upstreams option')).toHaveCount(2);
  await expect(frame.locator('#vpn-upstreams option').first()).toHaveAttribute('label','vmbr0 · 192.168.10.1/24 · 已启用');
  await frame.getByLabel('实际出站接口', {exact:true}).fill('vmbr0');
  await clickFar(frame.getByText('分流与高级配置',{exact:true}));
  await frame.getByLabel('核心配置方式').selectOption('native');
  await expect(frame.getByLabel('节点分享链接或 Base64')).toBeHidden();
  const coreJSON=JSON.stringify({proxies:[{password:'core-secret'}],rules:['MATCH,DIRECT']});
  await frame.getByLabel('Mihomo 配置（JSON 或 YAML）', {exact:true}).fill(coreJSON);
  await frame.getByRole('button', {name:'保存草稿', exact:true}).click();
  await expect(frame.getByLabel('Mihomo 配置（JSON 或 YAML）', {exact:true})).toHaveValue('');
  expect(actions.at(-1)).toEqual({id:'set_core_config',payload:{key:'saved',name:'core_mihomo_saved',value:coreJSON}});
  await expect.poll(()=>records.saved.data.driver).toBe('mihomo');
  expect(records.saved.data.upstream_interface).toBe('vmbr0');
  expect(records.saved.data.config_secret).toBe('core_mihomo_saved');
  for(const field of ['addresses','peers','listen_port','remote_routes']) expect(records.saved.data[field]).toBeUndefined();
  await expect(frame.locator('body')).not.toContainText('core-secret');
  await frame.getByRole('button', {name:'保存并应用', exact:true}).click();
  await expect.poll(() => actions.map(a => a.id)).toEqual(['set_key','apply','set_core_config','apply']);
  await frame.getByRole('tab',{name:'核心管理',exact:true}).click();
  await expect(frame.locator('.vpn-core-version')).toHaveText('尚未安装');
  // Nothing installed: the card says so, and there is no version list or version buttons.
  await expect(frame.locator('.vpn-core-options .vpn-type').first()).toContainText('未安装');
  await expect(frame.getByRole('combobox',{name:'已安装核心版本'})).toBeHidden();
  for (const name of ['设为默认','回滚上一版本','删除版本']) await expect(frame.getByRole('button',{name,exact:true})).toHaveCount(0);
  await frame.getByRole('button',{name:'安装 / 更新',exact:true}).click();
  await expect(frame.getByRole('combobox',{name:'已安装核心版本'})).toHaveValue('v1.19.33');
  expect(actions.at(-1)).toEqual({id:'core_install',payload:{driver:'mihomo',version:'',sha256:''}});
  await expect(frame.locator('body')).toContainText('安装成功');
  await expect(frame.locator('.vpn-core-options .vpn-type').first()).toContainText('v1.19.33');
  // Rollback shows only once there is a version to go back to.
  await expect(frame.getByRole('button',{name:'回滚上一版本',exact:true})).toHaveCount(0);
  cores.previous='v1.19.32';cores.versions.push({version:cores.previous});
  await frame.locator('.vpn-core-summary').getByRole('button',{name:'刷新',exact:true}).click();
  await frame.getByRole('button',{name:'回滚上一版本',exact:true}).click();
  await expect(frame.locator('.vpn-core-version')).toHaveText('v1.19.32');
  expect(actions.at(-1).id).toBe('core_rollback');
  await expectNoPageOverflow(page);
  expect(await frame.locator('body').evaluate(el => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
  await expectReadableThemes(page, frame.locator('body'));
  await page.screenshot({path:testInfo.outputPath('vpn-cores.png')});
  await frame.getByRole('tab',{name:/^出口/}).click();
  await clickFar(frame.getByRole('button',{name:'收起编辑',exact:true}));
  await expect.poll(() => page.locator('#tab-plugin-vpn iframe').evaluate(el => el.getBoundingClientRect().height)).toBeLessThan(850);
  await expectReadableThemes(page, frame.locator('body'));
  await page.screenshot({path:testInfo.outputPath('vpn-outlets.png'), fullPage:true});
  await page.locator('#tab-plugin-vpn .plugin-header-actions').getByRole('button',{name:'新建出口',exact:true}).click();
  await expect(frame.getByLabel('本机 WireGuard 地址',{exact:true})).toHaveValue('');
  await frame.getByRole('button',{name:'保存草稿',exact:true}).click();
  await seeToast(page, 'WireGuard 地址');
  await clickFar(frame.getByText('导入 WireGuard 配置',{exact:true}));
  const beforeImport=actions.length;
  await frame.getByLabel('WireGuard 配置文件').fill('[Interface]\nPostUp = touch /tmp/untrusted');
  await frame.getByRole('button',{name:'导入到表单',exact:true}).click();
  await seeToast(page, '脚本钩子');
  expect(actions.length).toBe(beforeImport);
  const privateKey=Buffer.alloc(32,1).toString('base64'),psk=Buffer.alloc(32,3).toString('base64');
  await frame.getByLabel('WireGuard 配置文件').fill('[Interface]\nPrivateKey = '+privateKey+'\nAddress = 10.77.1.1/32\n[Peer]\nPublicKey = '+Buffer.alloc(32,2).toString('base64')+'\nPresharedKey = '+psk+'\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n');
  await frame.getByRole('button',{name:'导入到表单',exact:true}).click();
  await expect(frame.getByLabel('本机 WireGuard 地址',{exact:true})).toHaveValue('10.77.1.1/32');
  await frame.getByRole('button',{name:'保存草稿',exact:true}).click();
  await expect(frame.getByLabel('WireGuard 私钥')).toHaveValue('');
  await expect(frame.getByLabel('Peer 预共享密钥')).toHaveValue('');
  expect(actions.slice(beforeImport).map(a=>a.id)).toEqual(['set_key','set_key']);
  expect(actions.at(-1).payload).toEqual({key:'vpn1',name:'psk_vpn1_0',value:psk});
  expect(records.vpn1.data.peers[0].preshared_key_secret).toBe('psk_vpn1_0');
  expect(JSON.stringify(records.vpn1.data)).not.toContain(psk);
  expect(JSON.stringify(records.vpn1.data)).not.toContain(privateKey);
  await expectReadableThemes(page, frame.locator('body'));
  await page.screenshot({path:testInfo.outputPath('vpn-wireguard-form.png')});
  await frame.getByRole('button',{name:'sing-box',exact:true}).click();
  await expect(frame.getByLabel('本机 WireGuard 地址',{exact:true})).toHaveCount(0);
  await expect(frame.getByLabel('内部 WAN 地址',{exact:true})).toBeHidden();
  await expect(frame.getByLabel('Mihomo 配置（JSON 或 YAML）',{exact:true})).toHaveCount(0);
  // Another applied exit is offered last: picking it chains this exit behind it.
  await expect(frame.locator('#vpn-upstreams option')).toHaveCount(3);
  await expect(frame.locator('#vpn-upstreams option').last()).toHaveAttribute('label','veerwg2 · VPN 出口 saved · 10.77.0.1/32 · 已启用');
  await frame.getByLabel('实际出站接口',{exact:true}).fill('ppp0');
  // The outbound IP suggestions follow the chosen uplink, without prefixes.
  await expect(frame.locator('#vpn-upstream-ips option')).toHaveCount(2);
  await expect(frame.locator('#vpn-upstream-ips option').first()).toHaveAttribute('value','192.0.2.9');
  await expect(frame.getByLabel('出站 IP',{exact:true})).toHaveValue('');
  const interfaceBox=await frame.getByLabel('实际出站接口',{exact:true}).boundingBox(), ipBox=await frame.getByLabel('出站 IP',{exact:true}).boundingBox();
  if(testInfo.project.name.startsWith('desktop')) expect(Math.abs(interfaceBox.y-ipBox.y)).toBeLessThan(2);
  await frame.getByLabel('出站 IP',{exact:true}).fill('192.0.2.9/24');
  await frame.getByRole('button',{name:'保存草稿',exact:true}).click();
  await seeToast(page, '出站 IP');
  await frame.getByLabel('出站 IP',{exact:true}).fill('192.0.2.9');
  await expect(frame.getByLabel('sing-box 配置（JSON）',{exact:true})).toBeHidden();
  await expect(frame.getByLabel('直连网段')).toBeHidden();
  await frame.getByLabel('节点分享链接或 Base64').fill('trojan://test-secret@host.example:0');
  const beforeInvalid=actions.length;
  await frame.getByRole('button',{name:'保存草稿',exact:true}).click();
  await seeToast(page, '端口');expect(actions.length).toBe(beforeInvalid);
  const shareList='ss://'+Buffer.from('aes-128-gcm:share-secret').toString('base64url')+'@192.0.2.2:8388#first\n'+
    'anytls://second-secret@node.example?security=tls&sni=example.com&insecure=0&allowInsecure=0&type=tcp&headerType=none#second';
  await frame.getByLabel('节点分享链接或 Base64').fill(Buffer.from(shareList).toString('base64'));
  await frame.getByRole('button',{name:'识别节点',exact:true}).click();
  await expect(frame.getByLabel('使用节点').locator('option')).toHaveCount(2);
  await frame.getByLabel('使用节点').selectOption('1');
  // A proxy chain: the selected node is reached through a front node dialed from the uplink.
  const firstHop=frame.getByLabel('链式代理：第一跳',{exact:true}), secondHop=frame.getByLabel('链式代理：第二跳',{exact:true});
  await expect(firstHop).toHaveValue('');
  await expect(firstHop.locator('option[value="1"]')).toHaveJSProperty('disabled',true);
  await firstHop.selectOption('0');
  await expect(frame.locator('.vpn-via-path')).toHaveText('连接顺序：ppp0 → first → second → 目标');
  await pacePluginFrameRequests(page);
  // Two nodes leave no candidate for a second hop.
  await expect(secondHop).toBeHidden();
  await clickFar(frame.getByText('分流与高级配置',{exact:true}));
  await frame.getByLabel('直连网段').fill('10.0.0.0/8');
  await frame.getByLabel('直连域名').fill('example.com');
  // Transparent-proxy switches: the DNS split and the IPv6 list show only when they apply.
  const tproxy=frame.locator('.vpn-tproxy'), split=tproxy.locator('.vpn-dns-split');
  await expect(tproxy.getByText('透明代理',{exact:true})).toBeVisible();
  await expect(split).toBeHidden();
  await expect(tproxy.getByLabel('IPv6',{exact:true}).locator('option[value="block_listed"]')).toHaveJSProperty('disabled',true);
  await expect(tproxy.getByLabel('IPv6 屏蔽名单',{exact:true})).toBeHidden();
  await frame.getByLabel('下游 DNS').selectOption('on');
  await expect(split).toBeVisible();
  await tproxy.getByLabel('IPv6',{exact:true}).selectOption('block_listed');
  await tproxy.getByLabel('IPv6 屏蔽名单',{exact:true}).fill('netflix.com');
  await tproxy.getByRole('checkbox',{name:'屏蔽 QUIC（UDP 443）',exact:true}).check();
  await tproxy.getByRole('checkbox',{name:'记住节点选择',exact:true}).check();
  await split.getByLabel('直连解析名单',{exact:true}).fill('example.cn');
  await expect(split.getByLabel('直连 DNS',{exact:true})).toHaveAttribute('placeholder','223.5.5.5');
  await split.getByLabel('直连 DNS',{exact:true}).fill('119.29.29.29');
  await frame.locator('.vpn-proxy-advanced').getByLabel('代理 DNS',{exact:true}).fill('https://dns.google/dns-query');
  await expectNoPageOverflow(page);
  await frame.locator('.vpn-tproxy').screenshot({path:testInfo.outputPath('vpn-tproxy.png')});
  await frame.getByRole('button',{name:'保存草稿',exact:true}).click();
  await expect.poll(()=>records.vpn1.data.driver).toBe('sing_box');
  expect(records.vpn1.data.upstream_interface).toBe('ppp0');
  expect(records.vpn1.data.upstream_ip).toBe('192.0.2.9');
  expect(records.vpn1.data.config_secret).toBe('core_sing_box_vpn1');
  expect(actions.at(-1).payload.format).toBe('links');expect(actions.at(-1).payload.selected).toBe(1);
  expect(actions.at(-1).payload.via).toEqual([0]);expect(coreConfigs.core_sing_box_vpn1.via).toEqual([0]);
  expect(actions.at(-1).payload.options.direct_cidrs).toEqual(['10.0.0.0/8']);
  expect(actions.at(-1).payload.options.dns_hijack).toBe(true);
  expect(actions.at(-1).payload.options).toMatchObject({block_quic:true,persist_selection:true,ipv6_mode:'block_listed',ipv6_block:['netflix.com'],
    dns_direct:['example.cn'],direct_dns:'119.29.29.29',proxy_dns:'https://dns.google/dns-query'});
  expect(actions.at(-1).payload.options.dns_follow_rules).toBeUndefined();
  await expect(frame.getByLabel('节点分享链接或 Base64')).toHaveValue('');
  await expect(frame.locator('body')).not.toContainText('share-secret');
  await expect(frame.locator('body')).not.toContainText('second-secret');
  expect(JSON.stringify(records.vpn1)).not.toContain('secret@');
  for(const field of ['addresses','peers','listen_port','remote_routes']) expect(records.vpn1.data[field]).toBeUndefined();
  await expectReadableThemes(page, frame.locator('body'));
  await page.screenshot({path:testInfo.outputPath('vpn-sing-box-form.png')});
  await clickFar(frame.getByRole('button',{name:'收起编辑',exact:true}));
  await frame.locator('.vpn-outlet').filter({has:frame.getByRole('heading',{name:'vpn1',exact:true})}).getByRole('button',{name:'编辑',exact:true}).click();
  await expect(frame.getByLabel('使用节点')).toHaveValue('1');
  await expect(frame.getByLabel('链式代理：第一跳',{exact:true})).toHaveValue('0');
  await expect(frame.getByLabel('出站 IP',{exact:true})).toHaveValue('192.0.2.9');
  await expect(frame.getByLabel('直连网段')).toBeHidden();
  await clickFar(frame.getByText('分流与高级配置',{exact:true}));
  await expect(frame.getByLabel('直连网段')).toHaveValue('10.0.0.0/8');
  // The switches read back from the saved form.
  await expect(tproxy.getByRole('checkbox',{name:'屏蔽 QUIC（UDP 443）',exact:true})).toBeChecked();
  await expect(tproxy.getByLabel('IPv6 屏蔽名单',{exact:true})).toHaveValue('netflix.com');
  await expect(split.getByLabel('直连 DNS',{exact:true})).toHaveValue('119.29.29.29');
  await pacePluginFrameRequests(page);
  // Selecting the front node itself drops it from the chain.
  await frame.getByLabel('使用节点').selectOption('0');
  await expect(frame.getByLabel('链式代理：第一跳',{exact:true})).toHaveValue('');
  // No chain, no path line; how a chain dials is behind the "?" of its first hop.
  await expect(frame.locator('.vpn-via-path')).toBeHidden();
  await expect(frame.locator('.vpn-via .veer-tip')).toHaveAttribute('aria-label', /第一跳直接从实际出站接口连接/);
  await frame.getByRole('button',{name:'保存草稿',exact:true}).click();
  await expect.poll(()=>coreConfigs.core_sing_box_vpn1.selected).toBe(0);
  expect(actions.at(-1).payload.value).toBe('');expect(actions.at(-1).payload.via).toEqual([]);
  await frame.getByText('高级设置与 JSON',{exact:true}).click();
  await frame.getByRole('button',{name:'读取当前表单 JSON',exact:true}).click();
  const rawProfile=JSON.parse(await frame.getByLabel('VPN 出口 JSON').inputValue());rawProfile.mtu=1400;
  await frame.getByLabel('VPN 出口 JSON').fill(JSON.stringify(rawProfile));
  await frame.getByRole('button',{name:'将 JSON 更新到表单',exact:true}).click();
  await expect(frame.getByLabel('使用节点')).toHaveValue('0');
  await expect(frame.getByLabel('内部 WAN 地址',{exact:true})).toBeVisible();
  await frame.getByLabel('内部 WAN 地址',{exact:true}).fill('10.90.0.1/24');
  await frame.getByRole('button',{name:'保存草稿',exact:true}).click();
  await seeToast(page, '/32 或 /128');
  await frame.getByLabel('内部 WAN 地址',{exact:true}).fill('10.90.0.1/32');
  await frame.getByRole('button',{name:'保存草稿',exact:true}).click();
  await expect.poll(()=>records.vpn1.data.addresses).toEqual(['10.90.0.1/32']);
  await clickFar(frame.getByRole('button',{name:'外部 TUN',exact:true}));
  await expect(frame.getByLabel('实际出站接口',{exact:true})).toHaveCount(0);
  await expect(frame.getByLabel('sing-box 配置（JSON）',{exact:true})).toHaveCount(0);
  await expect(frame.getByLabel('WireGuard 私钥',{exact:true})).toHaveCount(0);
  await frame.getByLabel('TUN 接口',{exact:true}).fill('tun0');
  await frame.getByLabel('TUN 归属标记',{exact:true}).fill('external-provider');
  await frame.getByRole('button',{name:'保存草稿',exact:true}).click();
  await expect.poll(()=>records.vpn1.data.driver).toBe('tun');
  expect(records.vpn1.data.tun_interface).toBe('tun0');
  expect(records.vpn1.data.tun_alias).toBe('external-provider');
  for(const field of ['addresses','upstream_interface','upstream_ip','config_secret','peers']) expect(records.vpn1.data[field]).toBeUndefined();
  await expect(frame.getByLabel('出站 IP',{exact:true})).toHaveCount(0);
  await expectNoPageOverflow(page);
  await expectReadableThemes(page, frame.locator('body'));
  await page.screenshot({path:testInfo.outputPath('vpn-external-tun-form.png')});
  const card=frame.locator('.vpn-outlet').filter({has:frame.getByRole('heading',{name:'vpn1',exact:true})});
  await card.getByRole('button',{name:'更多',exact:true}).click();
  await card.getByRole('button',{name:'删除',exact:true}).click();
  await expect(page.locator('#confirmMessage')).toContainText('共用的核心程序会保留');
  await page.locator('#confirmCancelBtn').click();
  expect(records.vpn1).toBeDefined();
  await card.getByRole('button',{name:'删除',exact:true}).click();
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(()=>records.vpn1).toBeUndefined();
  await expect(card).toHaveCount(0);await expect(frame.locator('.vpn-editor')).toBeHidden();
  expect(actions.at(-1)).toEqual({id:'delete_profile',payload:{key:'vpn1'}});
  // A proxy exit chained behind another applied exit names that exit on its card.
  savedApplied=true;
  records.chain={key:'chain',revision:1,data:{driver:'sing_box',slot:3,mtu:1420,upstream_interface:'veerwg2',config_secret:'core_sing_box_chain'},enabled:true};
  await page.locator('#tab-plugin-vpn .plugin-header-actions').getByRole('button',{name:'刷新出口',exact:true}).click();
  const chained=frame.locator('.vpn-outlet').filter({has:frame.getByRole('heading',{name:'chain',exact:true})});
  await expect(chained).toContainText('veerwg2 · 经出口 saved');
  await expectReadableThemes(page, frame.locator('body'));
  await page.screenshot({path:testInfo.outputPath('vpn-chained-card.png'),fullPage:true});
});

test('VPN page edits listeners, drives the control API, serves WireGuard clients and steers devices', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  await openDashboard(page, testInfo);
  // About 135 frame requests: each section below sends fewer than 50.
  await countPluginFrameRequests(page);
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  const vpnQR = require('../../../plugins/vpn_core/ui/qr');
  const key = (n) => Buffer.alloc(32, n).toString('base64');
  const records = {
    hk:{key:'hk', revision:1, enabled:true, data:{driver:'mihomo', slot:1, mtu:1420, upstream_interface:'eth0', config_secret:'core_mihomo_hk', controller:true}},
    srv:{key:'srv', revision:1, enabled:true, data:{driver:'wireguard', role:'server', listen_port:51820, mtu:1420, addresses:['10.66.0.1/24'], endpoint_host:'vpn.example.com',
      client_dns:[], client_allowed_ips:['0.0.0.0/0','::/0'], masquerade:true, peers:[]}},
    svc:{key:'svc', revision:1, enabled:true, data:{driver:'sing_box', role:'service', config_secret:'core_sing_box_svc', controller:false}}
  };
  // A subscription with Proxy/Auto groups resets the applied node to the first one.
  const statuses = {hk:{phase:'applied', local_interface:'veervpn1', profile_revision:1, controller:true, node:{name:'hk-1', type:'ss'}},
    srv:{phase:'applied', role:'server', driver:'wireguard', interface:'vwgsrv', listen_port:51820, profile_revision:1},
    svc:{phase:'applied', role:'service', driver:'sing_box', controller:false, profile_revision:1}};
  // What core_form returns: listeners come back without their credentials, which only show as has_*.
  const forms = {};
  forms.hk = {mode:'links', driver:'mihomo', nodes:[{name:'hk-1', type:'ss'}, {name:'hk-2', type:'trojan'}], selected:0, via:[], options:{},
    inbounds:[{tag:'socks-in-1', type:'socks', listen:'192.168.1.1', port:1080, users:[{name:'alice', has_password:true}], udp:true}], overlay_bytes:0};
  const redact = (list) => list.map((item) => {
    const out = JSON.parse(JSON.stringify(item));
    if (out.password) {delete out.password;out.has_password = true;}
    (out.users || []).forEach((u) => ['uuid','password'].forEach((f) => {if (u[f]) {delete u[f];u['has_' + f] = true;}}));
    // A blank credential keeps the saved one, as the plugin does.
    (out.users || []).forEach((u) => {if (u.name === 'alice') u.has_password = true;});
    ['tls','wireguard'].forEach((section) => ['key','private_key'].forEach((f) => {if (out[section] && out[section][f]) {delete out[section][f];out[section]['has_' + f] = true;}}));
    return out;
  });
  let groups = [{name:'PROXY', type:'Selector', now:'AUTO', all:['AUTO','hk-1','hk-2']}, {name:'AUTO', type:'URLTest', now:'hk-2', all:['hk-1','hk-2']}];
  // What inspect reports for a core with strategy groups: PROXY's choice, through AUTO, down to the node.
  const liveNode = () => {
    const types = {'hk-1':'ss', 'hk-2':'trojan'}, path = [];
    let name = 'PROXY';
    while (groups.some(g => g.name === name)) {path.push(name);name = groups.find(g => g.name === name).now;}
    return {name, type:types[name], group:'PROXY', path, live:true};
  };
  let connections = [{id:'c1', upload:100, download:200, chains:['hk-1','PROXY'], metadata:{network:'tcp', sourceIP:'192.168.1.20', sourcePort:'50000', host:'example.com', destinationPort:'443'}},
    {id:'c2', upload:300, download:400, chains:['hk-2','PROXY'], metadata:{network:'udp', sourceIP:'192.168.1.21', sourcePort:'50001', destinationIP:'1.1.1.1', destinationPort:'53'}}];
  let plan = {interfaces:[], bypass:[], rules:[]};
  const target = {egress_id:64001, record_key:'hk', out_interface:'veervpn1', status:'running', bytes_in:2048, bytes_out:4096, active_flows:3,
    tcp_listener:{port:39122, status:'running', active_connections:2}};
  const steeringView = () => ({plan, exits:[{key:'hk', egress_id:64001, interface:'veervpn1'}], targets:[target], interfaces:[{name:'br-lan', kind:'bridge', up:true}, {name:'eth1', kind:'ether', up:false}],
    missing:[], active:plan.rules.length>0, steer_interfaces:plan.interfaces});
  const clientKey = key(9), clientConfig = '[Interface]\nPrivateKey = ' + key(8) + '\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = ' + key(7) + '\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\n';
  let readOnly = '0';
  const actions = [];
  const ids = ['set_key','set_core_config','core_form','apply','teardown','delete_profile','inspect','upstream_interfaces','core_logs','health_status','health_check',
    'wg_peer_add','wg_peer_remove','wg_peer_config','wg_peer_forget_key','steering_get','steering_apply','steering_stats','core_check','core_api','core_api_call','core_status','core_install'];
  const methods = ['list','get','create','update'];
  const plugin = {id:'vpn_core', name:'VPN WAN', kind:'pipeline', stability:'lab', version:'0.14.0', status:'active', enabled:true,
    resources:[{id:'profiles', methods}, {id:'status', methods:['list','get']}], actions:ids.map(id => ({id})),
    ui:{entry:'index.html', page:'vpn', page_title:'VPN', resources:[{resource:'profiles', methods}, {resource:'status', methods:['list']}], actions:ids},
    asset_base_path:'/api/plugins/vpn_core/assets/', runtime:{mode:'control'}};
  await page.route('**/api/plugins', route => route.fulfill({json:{...pluginCatalog, plugins:[...pluginCatalog.plugins, plugin]}}));
  await page.route('**/api/plugins/vpn_core/**', route => {
    const url = new URL(route.request().url()), endpoint = url.pathname.split('/vpn_core/')[1], headers = {'X-Veer-Read-Only':readOnly};
    const reply = (json) => route.fulfill({json, headers});
    if (endpoint.startsWith('assets/')) {
      const file = path.resolve(__dirname, '../../../plugins/vpn_core/ui', endpoint.slice('assets/'.length));
      return route.fulfill({contentType:file.endsWith('.css')?'text/css':file.endsWith('.js')?'application/javascript':'text/html; charset=utf-8', body:fs.readFileSync(file, 'utf8')});
    }
    if (endpoint === 'resources/status') return reply({records:Object.keys(statuses).map(key => ({key, data:statuses[key]}))});
    if (endpoint === 'resources/profiles' && route.request().method() === 'POST') {
      const {key, ...record} = route.request().postDataJSON();
      actions.push({id:'create', key});records[key] = {key, revision:1, ...record};
      return reply(records[key]);
    }
    if (endpoint === 'resources/profiles') return reply({records:Object.values(records)});
    if (endpoint.startsWith('resources/profiles/')) {
      const k = endpoint.split('/').pop();
      if (route.request().method() === 'PUT') {
        actions.push({id:'put', key:k});records[k] = {key:k, revision:(records[k]?.revision || 0) + 1, ...route.request().postDataJSON()};
        if (statuses[k]) statuses[k].profile_revision = records[k].revision;
      }
      return reply(records[k]);
    }
    const id = endpoint.split('/').pop(), payload = route.request().postDataJSON().payload;
    const reads = ['core_form','inspect','upstream_interfaces','health_status','steering_get','steering_stats','core_api','wg_peer_config','core_status'];
    if (!reads.includes(id)) actions.push({id, payload});
    // Like the host, return the plugin's result for runtime_query actions only.
    const queries = [...reads, 'core_check', 'core_logs'], answer = (json) => reply(queries.includes(id) ? json : {...json, result:undefined});
    switch (id) {
      case 'health_status': return answer({result:{items:[]}});
      case 'upstream_interfaces': return answer({result:{items:[{name:'eth0', kind:'ether', up:true, addresses:['192.0.2.9/24']}]}});
      case 'core_status': return answer({result:{versions:[]}});
      // A host without zip core packages cannot install Xray.
      case 'core_install': return route.fulfill({status:400, json:{error:'[core_format_unsupported] This host cannot unpack zip core packages; update Veer'}, headers});
      case 'core_form': return answer({result:forms[payload.key] || {mode:'empty'}});
      case 'set_core_config': {
        const before = forms[payload.key] || {mode:'links', driver:payload.driver, nodes:[], selected:0, via:[], options:{}, inbounds:[], overlay_bytes:0};
        forms[payload.key] = {...before, inbounds:redact(payload.inbounds || before.inbounds), overlay_bytes:payload.overlay == null ? before.overlay_bytes : payload.overlay.length};
        return answer({result:{stored:true, form:forms[payload.key]}});
      }
      case 'core_check': return answer({result:{checked:true, ok:false, driver:'mihomo', message:'proxy hk-1: unsupported cipher', checked_at:Date.now()}});
      case 'inspect':
        if (payload.key === 'srv') return answer({result:{role:'server', driver:'wireguard', interface:'vwgsrv', listen_port:51820, addresses:['10.66.0.1/24'], masquerade:true,
          endpoint_host:'vpn.example.com', phase:'applied', public_key:key(7), traffic:{rx_bytes:4096, tx_bytes:8192},
          peers:records.srv.data.peers.map(p => ({public_key:p.public_key, endpoint:'198.51.100.7:40000', latest_handshake:Math.floor(Date.now()/1000) - 20, rx_bytes:1024, tx_bytes:2048, name:p.name, allowed_ips:p.allowed_ips, has_key:!!p.key_secret}))}});
        if (payload.key === 'svc') return answer({result:{phase:'applied', role:'service', driver:'sing_box', controller:false, process:{state:'running', pid:4242, starts:1, started_at:Date.now() - 60000}}});
        return answer({result:{phase:'applied', driver:'mihomo', interface:'veertun1', local_interface:'veervpn1', handoff_mode:'direct', dataplane:'bpf', boundary_gso:true, process:{state:'running', pid:4141, starts:1, started_at:Date.now() - 60000}, node:liveNode()}});
      case 'core_api': case 'core_api_call': {
        const route = payload.path.join('/');
        if (payload.method === 'GET' && route === 'version') return answer({result:{status:200, data:{version:'v1.19.33', meta:true}, truncated:false}});
        if (payload.method === 'GET' && route === 'group') return answer({result:{status:200, data:{proxies:groups}, truncated:false}});
        if (payload.method === 'GET' && route === 'connections') return answer({result:{status:200, data:{downloadTotal:1048576, uploadTotal:2048, connections}, truncated:false}});
        if (payload.method === 'GET' && /^proxies\/[^/]+\/delay$/.test(route)) return answer({result:{status:200, data:{delay:87}, truncated:false}});
        if (payload.method === 'PUT' && route === 'proxies/PROXY') {groups = groups.map(g => g.name === 'PROXY' ? {...g, now:payload.body.name} : g);return answer({result:{status:204, data:null, truncated:false}});}
        if (payload.method === 'DELETE' && route.startsWith('connections')) {connections = route === 'connections' ? [] : connections.filter(c => 'connections/' + c.id !== route);return answer({result:{status:204, data:null, truncated:false}});}
        // A change the core refuses comes back as an error, as the plugin reports it.
        if (id === 'core_api_call') return route.fulfill({status:500, json:{error:'[core_api_failed] Control API answered HTTP 404'}, headers});
        return answer({result:{status:404, data:null, truncated:false}});
      }
      case 'wg_peer_add': {
        const peer = {name:payload.name, public_key:clientKey, allowed_ips:['10.66.0.2/32'], keepalive:0, preshared_key_secret:'', key_secret:'wgc_srv_1'};
        records.srv.data.peers.push(peer);records.srv.revision++;statuses.srv.profile_revision = records.srv.revision;
        return answer({result:{peer:{name:peer.name, public_key:peer.public_key, allowed_ips:peer.allowed_ips, has_key:true}, applied:true}});
      }
      case 'wg_peer_config': return answer({result:{name:'phone', config:clientConfig, has_private_key:true, complete:true}});
      case 'wg_peer_forget_key': records.srv.data.peers.forEach(p => {if (p.public_key === payload.public_key) p.key_secret = '';});return answer({result:{forgotten:true, applied:true}});
      case 'wg_peer_remove': records.srv.data.peers = records.srv.data.peers.filter(p => p.public_key !== payload.public_key);return answer({result:{removed:true, applied:true}});
      case 'steering_get': return answer({result:steeringView()});
      case 'steering_apply':
        plan = {...payload.plan, rules:payload.plan.rules.map((r, i) => ({...r, id:r.id || 'r' + (i + 1), group:i + 1, remark:r.remark || ''})), next_group:payload.plan.rules.length + 1};
        return answer({result:steeringView()});
      case 'steering_stats': return answer({result:{flow_cache:'new_flows', rules:[], targets:[target], at:Date.now()}});
    }
    return route.fulfill({status:404, json:{error:'unknown fixture'}});
  });
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await navigatePage(page, 'plugin-vpn');
  const frame = page.frameLocator('#tab-plugin-vpn .plugin-page-frame');
  const card = (name) => frame.locator('.vpn-outlet').filter({has:frame.getByRole('heading', {name, exact:true})});
  await expect(frame.locator('.vpn-outlet')).toHaveCount(3);
  // An applied exit shows the dataplane's egress target; a service and a server show their own facts.
  await expect(card('hk').locator('.vpn-state-target')).toHaveText('出口目标运行中3 个活动连接 · 其中内核处理 TCP 2 个');
  await expect(card('svc')).toContainText('sing-box · 仅服务');
  await expect(card('svc')).toContainText('按本机路由');
  await expect(card('svc').locator('.vpn-state-target')).toHaveCount(0);
  await expect(card('srv')).toContainText('vwgsrv');
  await expect(card('srv')).toContainText('51820');
  await expect(card('svc').getByRole('button', {name:'控制 API', exact:true})).toHaveCount(0);
  // The node is the one the strategy groups chose, not the first node of the apply.
  const nodeCell = card('hk').locator('.vpn-metadata > div').filter({has:frame.locator('dt', {hasText:/^节点$/})}).locator('dd');
  await expect(nodeCell).toHaveText('hk-2 · trojan · 策略组 PROXY → AUTO');

  await pacePluginFrameRequests(page);
  // Listeners: saved credentials stay blank and are kept; a new VLESS REALITY listener gets generated keys.
  await card('hk').getByRole('button', {name:'编辑', exact:true}).click();
  await expect(frame.getByRole('button', {name:'Xray', exact:true})).toBeVisible();
  await expect(frame.getByRole('button', {name:'仅服务', exact:true})).toHaveAttribute('aria-pressed', 'false');
  await expect(frame.getByLabel('控制 API', {exact:true})).toBeChecked();
  await expect(frame.getByLabel('TCP 由内核处理', {exact:true})).not.toBeChecked();
  await frame.getByLabel('TCP 由内核处理', {exact:true}).check();
  const listeners = frame.locator('.vpn-inbound');
  await expect(listeners).toHaveCount(1);
  await expect(listeners.first().getByLabel('用户名', {exact:true})).toHaveValue('alice');
  await expect(listeners.first().getByLabel('密码', {exact:true})).toHaveAttribute('placeholder', '已保存，留空保持');
  await expect(listeners.first().getByLabel('密码', {exact:true})).toHaveValue('');
  await frame.getByRole('button', {name:'添加监听', exact:true}).click();
  const vless = listeners.nth(1);
  await vless.getByLabel('协议', {exact:true}).selectOption('vless');
  await vless.getByLabel('端口', {exact:true}).fill('8443');
  await vless.locator('.vpn-user').getByRole('button', {name:'生成', exact:true}).click();
  await expect(vless.getByLabel('UUID', {exact:true})).toHaveValue(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  await vless.getByLabel('传输加密', {exact:true}).selectOption('reality');
  await expect(vless.getByLabel('传输方式', {exact:true})).toHaveCount(0);
  await vless.getByLabel('服务器名（SNI）', {exact:true}).fill('www.example.com');
  await vless.getByLabel('REALITY 私钥', {exact:true}).locator('..').getByRole('button', {name:'生成', exact:true}).click();
  await expect(vless.getByLabel('REALITY 私钥', {exact:true})).toHaveValue(/^[A-Za-z0-9_-]{43}$/);
  await expect(vless.locator('.vpn-public')).toContainText(/公钥（填入客户端）：[A-Za-z0-9_-]{43}$/);
  const uuid = await vless.getByLabel('UUID', {exact:true}).inputValue(), realityKey = await vless.getByLabel('REALITY 私钥', {exact:true}).inputValue();
  const publicKey = await vless.locator('.vpn-public').textContent();
  await clickFar(frame.getByText('分流与高级配置', {exact:true}));
  const overlay = '{"log":{"level":"warning"}}';
  await frame.getByLabel('专家覆盖（JSON）', {exact:true}).fill(overlay);
  await frame.getByRole('button', {name:'保存草稿', exact:true}).click();
  await expect.poll(() => actions.filter(a => a.id === 'set_core_config').length).toBe(1);
  const saved = actions.find(a => a.id === 'set_core_config').payload;
  expect(saved).toEqual({key:'hk', name:'core_mihomo_hk', format:'links', driver:'mihomo', value:'', selected:0, via:[], options:saved.options, overlay,
    inbounds:[{type:'socks', listen:'192.168.1.1', port:1080, tag:'socks-in-1', users:[{name:'alice'}], udp:true},
      {type:'vless', listen:'', port:8443, users:[{name:'user1', uuid}], tls:{mode:'reality', server_name:'www.example.com', handshake:'', short_ids:[], private_key:realityKey}}]});
  await expect.poll(() => records.hk.data.kernel_tcp).toBe(true);
  expect(records.hk.data.controller).toBe(true);
  // The saved form comes back redacted: the new credentials are kept too.
  await expect(vless.getByLabel('UUID', {exact:true})).toHaveValue('');
  await expect(vless.getByLabel('UUID', {exact:true})).toHaveAttribute('placeholder', '已保存，留空保持');
  await expect(vless.getByLabel('REALITY 私钥', {exact:true})).toHaveAttribute('placeholder', '已保存，留空保持');
  // The public key shown at generation stays for the clients until the page closes.
  await expect(vless.locator('.vpn-public')).toHaveText(publicKey);
  // Skipped optional parts leave nothing behind.
  await expect(frame.locator('.vpn-page')).not.toContainText('null');
  await expect(frame.locator('.vpn-proxy-advanced')).toContainText('已保存 ' + overlay.length + ' 字节的覆盖');
  await expect(frame.locator('body')).not.toContainText(realityKey);
  // The core's own check runs on the saved configuration.
  await frame.getByRole('button', {name:'检查配置', exact:true}).click();
  await seeToast(page, '配置检查未通过：proxy hk-1: unsupported cipher');
  await expectNoPageOverflow(page);
  await expectReadableThemes(page, frame.locator('body'));
  await frame.locator('.vpn-editor').screenshot({path:testInfo.outputPath('vpn-listeners.png')});
  await clickFar(frame.getByRole('button', {name:'收起编辑', exact:true}));

  await pacePluginFrameRequests(page);
  // Control API: groups with their choice, switching a selector, a delay test and connections.
  await card('hk').getByRole('button', {name:'控制 API', exact:true}).click();
  const api = frame.locator('.vpn-api');
  await expect(api).toContainText('v1.19.33');
  // PROXY lists AUTO among its choices: tell the groups apart by type.
  const proxy = api.locator('.vpn-api-group').filter({hasText:'Selector'}), auto = api.locator('.vpn-api-group').filter({hasText:'URLTest'});
  await expect(proxy).toContainText('Selector · 当前 AUTO');
  await expect(auto.getByRole('button', {name:'切换', exact:true})).toBeHidden();
  await expect(api).toContainText('2 个连接 · 累计上传 2.0 KiB · 下载 1.0 MiB');
  await proxy.getByLabel('PROXY 的节点', {exact:true}).selectOption('hk-1');
  await proxy.getByRole('button', {name:'切换', exact:true}).click();
  await expect(proxy).toContainText('Selector · 当前 hk-1');
  expect(actions.at(-1)).toEqual({id:'core_api_call', payload:{key:'hk', method:'PUT', path:['proxies','PROXY'], body:{name:'hk-1'}}});
  // The card follows the switch at once, not at the next 15 s refresh.
  await expect(nodeCell).toHaveText('hk-1 · ss · 策略组 PROXY');
  await proxy.getByRole('button', {name:'测延迟', exact:true}).click();
  await expect(proxy.locator('.vpn-api-delay')).toHaveText('87 ms');
  await api.locator('.vpn-api-conn').filter({hasText:'example.com:443'}).getByRole('button', {name:'断开', exact:true}).click();
  await expect(api).toContainText('1 个连接');
  expect(actions.at(-1)).toEqual({id:'core_api_call', payload:{key:'hk', method:'DELETE', path:['connections','c1']}});
  await expectNoPageOverflow(page);
  await expectReadableThemes(page, frame.locator('body'));
  await api.screenshot({path:testInfo.outputPath('vpn-control-api.png')});

  await pacePluginFrameRequests(page);
  // WireGuard server clients: add one, show its configuration and QR code, forget its key, remove it.
  await card('srv').getByRole('button', {name:'客户端', exact:true}).click();
  const details = frame.locator('.vpn-details').filter({hasText:'srv 的客户端'});
  await expect(details).toContainText('还没有客户端。');
  await details.getByLabel('客户端名称', {exact:true}).fill('phone');
  await details.getByRole('button', {name:'添加客户端', exact:true}).click();
  await expect.poll(() => actions.filter(a => a.id === 'wg_peer_add').map(a => a.payload)).toEqual([{key:'srv', name:'phone'}]);
  const shown = details.locator('.vpn-client-config');
  await expect(shown.locator('pre')).toHaveText(clientConfig);
  await expect(shown).toContainText('配置包含客户端私钥');
  await expect(details).not.toContainText('null');
  // The QR code is the symbol qr.js encodes for this configuration.
  await expect(shown.locator('svg.vpn-qr path')).toHaveAttribute('d', vpnQR.path(vpnQR.encode(clientConfig).modules));
  const qrBox = await shown.locator('svg.vpn-qr').boundingBox();
  expect(qrBox.width).toBeGreaterThan(150);
  const phone = details.locator('.vpn-client').filter({hasText:'phone'});
  await expect(phone).toContainText('10.66.0.2/32');
  await expect(phone).toContainText('私钥由本机保存');
  await expect(card('srv')).toContainText('1 个');
  await details.screenshot({path:testInfo.outputPath('vpn-wireguard-clients.png')});
  // The server's editor shows only server fields and keeps the clients its actions added; it takes the place of the clients.
  await card('srv').getByRole('button', {name:'编辑', exact:true}).click();
  await expect(details).toBeHidden();
  await expect(frame.getByRole('button', {name:'WireGuard 服务端', exact:true})).toHaveAttribute('aria-pressed', 'true');
  await expect(frame.getByLabel('监听端口（UDP）', {exact:true})).toHaveValue('51820');
  await expect(frame.getByLabel('服务端地址', {exact:true})).toHaveValue('10.66.0.1/24');
  await expect(frame.getByLabel('客户端连接地址', {exact:true})).toHaveValue('vpn.example.com');
  await expect(frame.getByLabel('出口位置', {exact:true})).toBeHidden();
  await expect(frame.getByLabel('本机 WireGuard 地址', {exact:true})).toHaveCount(0);
  await frame.getByLabel('客户端 DNS', {exact:true}).fill('1.1.1.1, 2606:4700:4700::1111');
  const beforeServer = actions.length;
  await frame.getByRole('button', {name:'保存草稿', exact:true}).click();
  await expect.poll(() => records.srv.data.client_dns).toEqual(['1.1.1.1','2606:4700:4700::1111']);
  expect(actions.slice(beforeServer).map(a => a.id)).toEqual(['put']);
  expect(records.srv.data).toMatchObject({role:'server', listen_port:51820, masquerade:true, peers:[{name:'phone', public_key:clientKey, key_secret:'wgc_srv_1'}]});
  expect(records.srv.data.slot).toBeUndefined();
  await clickFar(frame.getByRole('button', {name:'收起编辑', exact:true}));
  await expect(frame.locator('.vpn-editor')).toBeHidden();
  await card('srv').getByRole('button', {name:'客户端', exact:true}).click();
  await expect(phone).toContainText('私钥由本机保存');
  await expectNoPageOverflow(page);
  await expectReadableThemes(page, frame.locator('body'));
  await phone.getByRole('button', {name:'忘记私钥', exact:true}).click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(phone).toContainText('客户端自带私钥');
  await expect(shown).toBeHidden();
  expect(actions.at(-1)).toEqual({id:'wg_peer_forget_key', payload:{key:'srv', public_key:clientKey}});
  await phone.getByRole('button', {name:'删除客户端', exact:true}).click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(details).toContainText('还没有客户端。');
  expect(actions.at(-1)).toEqual({id:'wg_peer_remove', payload:{key:'srv', public_key:clientKey}});

  await pacePluginFrameRequests(page);
  // Steering: LAN interfaces, a MAC rule to the exit, bypass destinations, then per-rule and per-exit counters.
  await frame.getByRole('tab', {name:'分流', exact:true}).click();
  await expect(frame.getByRole('checkbox', {name:'eth1', exact:true})).not.toBeChecked();
  await frame.getByRole('checkbox', {name:'br-lan', exact:true}).check();
  await frame.getByRole('button', {name:'添加规则', exact:true}).click();
  const rule = frame.locator('.vpn-steer-rule').first();
  await expect(rule.getByLabel('出口', {exact:true})).toHaveValue('hk');
  await rule.getByLabel('值', {exact:true}).fill('aa:bb:cc:dd:ee:ff');
  await rule.getByLabel('备注', {exact:true}).fill('laptop');
  await frame.getByLabel('直连目标', {exact:true}).fill('192.168.0.0/16\n10.0.0.0/8');
  await frame.getByRole('button', {name:'应用分流', exact:true}).click();
  await expect.poll(() => actions.filter(a => a.id === 'steering_apply').map(a => a.payload)).toEqual([{plan:{interfaces:['br-lan'], bypass:['192.168.0.0/16','10.0.0.0/8'],
    rules:[{match:'mac', value:'aa:bb:cc:dd:ee:ff', action:'exit', enabled:true, exit:'hk', ipv6:'block', remark:'laptop'}]}}]);
  const stats = frame.locator('.vpn-stats');
  await expect(stats.locator('table')).toHaveCount(1);
  await expect(stats.locator('table')).toContainText('hk');
  await expect(stats.locator('table')).toContainText('4.0 KiB');
  await expect(frame.locator('.vpn-page')).toContainText('分流在这些接口上生效：br-lan');
  await expect(frame.locator('.vpn-page')).not.toContainText('null');
  await expectNoPageOverflow(page);
  await expectReadableThemes(page, frame.locator('body'));
  await frame.locator('.vpn-flow').first().screenshot({path:testInfo.outputPath('vpn-steering.png')});
  await stats.screenshot({path:testInfo.outputPath('vpn-steering-stats.png')});

  await pacePluginFrameRequests(page);
  // Xray is offered in the core panel; an old host explains why it cannot install it.
  await frame.getByRole('tab', {name:'核心管理', exact:true}).click();
  await frame.locator('.vpn-core-options .vpn-type').filter({hasText:'Xray'}).click();
  await expect(frame.locator('.vpn-core-layout h2')).toHaveText('Xray');
  await frame.getByRole('button', {name:'安装 / 更新', exact:true}).click();
  await seeToast(page, '主机不支持安装此核心', '更新 Veer 后再安装 Xray');
  expect(actions.at(-1)).toEqual({id:'core_install', payload:{driver:'xray', version:'', sha256:''}});
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 400/.test(entry)));

  await pacePluginFrameRequests(page);
  // A new Xray service: listeners only, no slot, no WAN and no control API.
  await frame.getByRole('tab', {name:/^出口/}).click();
  await page.locator('#tab-plugin-vpn .plugin-header-actions').getByRole('button', {name:'新建出口', exact:true}).click();
  await frame.getByRole('button', {name:'Xray', exact:true}).click();
  await frame.getByRole('button', {name:'仅服务', exact:true}).click();
  await expect(frame.getByLabel('出口位置', {exact:true})).toBeHidden();
  await expect(frame.getByLabel('控制 API', {exact:true})).toHaveCount(0);
  await expect(frame.locator('.vpn-editor')).toContainText('实际出站接口（可选）');
  await frame.getByRole('button', {name:'保存草稿', exact:true}).click();
  await seeToast(page, '请导入节点或添加至少一个监听');
  await frame.getByRole('button', {name:'添加监听', exact:true}).click();
  const mixed = frame.locator('.vpn-inbound').first();
  await expect(mixed.getByLabel('协议', {exact:true})).toHaveValue('mixed');
  await expect(mixed.getByLabel('协议', {exact:true}).locator('option')).toHaveText(['SOCKS5','HTTP','Mixed (SOCKS5 + HTTP)','Shadowsocks','VMess','VLESS','Trojan','WireGuard']);
  await mixed.getByLabel('端口', {exact:true}).fill('1080');
  const password = await mixed.getByLabel('密码', {exact:true}).inputValue();
  expect(password).toMatch(/^[A-Za-z0-9_-]{24}$/);
  await frame.getByRole('button', {name:'保存草稿', exact:true}).click();
  await expect.poll(() => records.vpn2?.data).toEqual({driver:'xray', role:'service', config_secret:'core_xray_vpn2'});
  expect(actions.filter(a => a.id === 'set_core_config').at(-1).payload).toMatchObject({key:'vpn2', name:'core_xray_vpn2', format:'links', driver:'xray', value:'',
    inbounds:[{type:'mixed', listen:'', port:1080, users:[{name:'user1', password}], udp:true}]});
  await expect(card('vpn2')).toContainText('Xray · 仅服务');
  await clickFar(frame.getByRole('button', {name:'收起编辑', exact:true}));

  // Read-only mode: every write control locks with the hint; reads, checks and control API reads stay.
  await pacePluginFrameRequests(page);
  readOnly = '1';
  await page.route('**/api/tags', route => route.fulfill({json:[], headers:{'X-Veer-Read-Only':'1'}}));
  await page.evaluate(() => window.VeerApp.authFetch('/api/tags'));
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.readOnly)).toBe(true);
  const writes = actions.length;
  await frame.getByRole('tab', {name:'分流', exact:true}).click();
  await expect(frame.getByRole('button', {name:'应用分流', exact:true})).toBeDisabled();
  await expect(frame.getByRole('button', {name:'应用分流', exact:true})).toHaveAttribute('title', /veer readonly off/);
  await expect(frame.getByRole('button', {name:'添加规则', exact:true})).toBeEnabled();
  await frame.getByRole('button', {name:'刷新统计', exact:true}).click();
  await frame.getByRole('tab', {name:/^出口/}).click();
  await card('hk').getByRole('button', {name:'控制 API', exact:true}).click();
  await expect(proxy.getByRole('button', {name:'切换', exact:true})).toBeDisabled();
  await expect(api.getByRole('button', {name:'断开全部连接', exact:true})).toBeDisabled();
  await expect(api.getByRole('button', {name:'断开', exact:true})).toBeDisabled();
  await expect(proxy.getByRole('button', {name:'测延迟', exact:true})).toBeEnabled();
  await card('srv').getByRole('button', {name:'客户端', exact:true}).click();
  await expect(details.getByRole('button', {name:'添加客户端', exact:true})).toBeDisabled();
  await card('hk').getByRole('button', {name:'编辑', exact:true}).click();
  await expect(frame.getByRole('button', {name:'保存草稿', exact:true})).toBeDisabled();
  await expect(frame.getByRole('button', {name:'添加监听', exact:true})).toBeEnabled();
  await frame.getByRole('button', {name:'检查配置', exact:true}).click();
  await seeToast(page, '配置检查未通过');
  // Only the configuration check went out, and the host lets it through in read-only mode.
  expect(actions.slice(writes).map(a => a.id)).toEqual(['core_check']);
  await frame.locator('.vpn-editor').screenshot({path:testInfo.outputPath('vpn-read-only-editor.png')});
});


test('VPN control API refreshes connections in place, shows automatic groups read-only and backs off', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  await openDashboard(page, testInfo);
  await countPluginFrameRequests(page);
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  const ids = ['core_form','inspect','upstream_interfaces','health_status','steering_get','steering_stats','core_status','core_api','core_api_call'];
  const methods = ['list','get','create','update'];
  const plugin = {id:'vpn_core', name:'VPN WAN', kind:'pipeline', stability:'lab', version:'0.16.0', status:'active', enabled:true,
    resources:[{id:'profiles', methods}, {id:'status', methods:['list','get']}], actions:ids.map(id => ({id})),
    ui:{entry:'index.html', page:'vpn', page_title:'VPN', resources:[{resource:'profiles', methods}, {resource:'status', methods:['list']}], actions:ids},
    asset_base_path:'/api/plugins/vpn_core/assets/', runtime:{mode:'control'}};
  const profile = {key:'hk', revision:1, enabled:true, data:{driver:'mihomo', slot:1, mtu:1420, upstream_interface:'eth0', config_secret:'core_mihomo_hk', controller:true}};
  const groups = [{name:'PROXY', type:'Selector', now:'hk-1', all:['hk-1','hk-2','hk-3']}, {name:'AUTO', type:'URLTest', now:'hk-2', all:['hk-1','hk-2']}];
  const connections = [{id:'c1', upload:100, download:200, chains:['hk-1','PROXY'], metadata:{network:'tcp', sourceIP:'192.168.1.20', sourcePort:'50000', host:'example.com', destinationPort:'443'}}];
  let connectionCalls = 0, connectionsFail = false, lastPage = null;
  await page.route('**/api/plugins', route => route.fulfill({json:{...pluginCatalog, plugins:[...pluginCatalog.plugins, plugin]}}));
  await page.route('**/api/plugins/vpn_core/**', route => {
    const endpoint = new URL(route.request().url()).pathname.split('/vpn_core/')[1];
    if (endpoint.startsWith('assets/')) {
      const file = path.resolve(__dirname, '../../../plugins/vpn_core/ui', endpoint.slice('assets/'.length));
      return route.fulfill({contentType:file.endsWith('.css')?'text/css':file.endsWith('.js')?'application/javascript':'text/html; charset=utf-8', body:fs.readFileSync(file, 'utf8')});
    }
    if (endpoint === 'resources/profiles') return route.fulfill({json:{records:[profile]}});
    if (endpoint === 'resources/status') return route.fulfill({json:{records:[{key:'hk', data:{phase:'applied', local_interface:'veervpn1', profile_revision:1, controller:true}}]}});
    const id = endpoint.split('/').pop(), payload = route.request().postDataJSON().payload;
    const answer = (result) => route.fulfill({json:{result}});
    switch (id) {
      case 'health_status': return answer({items:[]});
      case 'core_status': return answer({versions:[]});
      case 'upstream_interfaces': return answer({items:[{name:'eth0', kind:'ether', up:true, addresses:['192.0.2.9/24']}]});
      case 'core_form': return answer({mode:'empty'});
      case 'inspect': return answer({phase:'applied', driver:'mihomo', interface:'veertun1', local_interface:'veervpn1', process:{state:'running', pid:4141, starts:1, started_at:Date.now() - 60000}});
      case 'steering_get': return answer({plan:{interfaces:[], bypass:[], rules:[]}, exits:[], targets:[], interfaces:[], missing:[], active:false, steer_interfaces:[]});
      case 'steering_stats': return answer({rules:[], targets:[], at:Date.now()});
      case 'core_api': case 'core_api_call': {
        const target = payload.path.join('/');
        if (target === 'version') return answer({status:200, data:{version:'v1.19.33'}, truncated:false});
        if (target === 'group') return answer({status:200, data:{proxies:groups}, truncated:false});
        if (target === 'rules') return answer({status:200, data:{rules:[{type:'Match', payload:'', proxy:'PROXY'}], total:1, matched:1, offset:0, partial:false}, truncated:false});
        if (target === 'connections') {
          connectionCalls++;lastPage = payload;
          // What the plugin reports when the core stops answering.
          if (connectionsFail) return route.fulfill({status:500, json:{error:'[core_api_timeout] The core\'s control API did not answer in time'}});
          return answer({status:200, data:{uploadTotal:2048, downloadTotal:1048576, connections, total:1200, matched:1200, offset:0, partial:false}, truncated:false});
        }
        if (/^proxies\/[^/]+\/delay$/.test(target)) return answer({status:200, data:{delay:target.includes('hk-2') ? 42 : 87}, truncated:false});
        return answer({status:404, data:null, truncated:false});
      }
    }
    return route.fulfill({status:404, json:{error:'unknown fixture'}});
  });
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await navigatePage(page, 'plugin-vpn');
  const frame = page.frameLocator('#tab-plugin-vpn .plugin-page-frame');
  await frame.locator('.vpn-outlet').getByRole('button', {name:'控制 API', exact:true}).click();
  const api = frame.locator('.vpn-api');
  await expect(api).toContainText('v1.19.33');
  const proxy = api.locator('.vpn-api-group').filter({hasText:'PROXY'}), auto = api.locator('.vpn-api-group').filter({hasText:'AUTO'});

  // An automatic group is the core's choice: no select, no switch, chips that are
  // labels, and an explicit test of its current node.
  await expect(proxy.locator('.vpn-api-mode')).toHaveText('手动选择');
  await expect(auto.locator('.vpn-api-mode')).toHaveText('自动选择 · 只读');
  await expect(auto.getByRole('combobox')).toHaveCount(0);
  await expect(auto.getByRole('button', {name:'切换', exact:true})).toHaveCount(0);
  await expect(auto.locator('.vpn-chip')).toHaveCount(2);
  await expect(auto.locator('button.vpn-chip')).toHaveCount(0);
  await expect(proxy.locator('button.vpn-chip')).toHaveCount(3);
  await expect(auto).toContainText('核心当前选用 hk-2');
  await auto.getByRole('button', {name:'测当前节点', exact:true}).click();
  await expect(auto.locator('.vpn-api-delay')).toHaveText('42 ms');
  await expect(auto.locator('.vpn-chip').filter({hasText:'hk-2'}).locator('.vpn-chip-delay')).toHaveText('42 ms');

  // The plugin pages the core's list; the page says how much it shows.
  await expect(api).toContainText('1200 个连接');
  await expect(api).toContainText('只显示前 1 个（共 1200 个）');
  expect(lastPage).toMatchObject({limit:50, filter:'', sort:'traffic'});

  // The 2 s refresh rebuilds the connection list only: a picked node, the
  // groups and the filter being typed (with its focus) survive it.
  const select = proxy.getByLabel('PROXY 的节点', {exact:true}), filter = api.getByLabel('筛选', {exact:true});
  await select.selectOption('hk-3');
  const selectEl = await select.elementHandle(), groupsEl = await api.locator('.vpn-api-groups').elementHandle(), filterEl = await filter.elementHandle();
  await filter.click();
  await filter.pressSequentially('exa');
  const before = connectionCalls;
  await expect.poll(() => connectionCalls, {timeout:10000}).toBeGreaterThanOrEqual(before + 2);
  expect(await selectEl.evaluate((el) => el.isConnected && el.value)).toBe('hk-3');
  expect(await groupsEl.evaluate((el) => el.isConnected)).toBe(true);
  expect(await filterEl.evaluate((el) => el.isConnected && el === el.ownerDocument.activeElement && el.value)).toBe('exa');
  expect(lastPage.filter).toBe('exa');
  await expect(api).toContainText('1200 个连接匹配筛选');
  // A delay result lands in place too.
  await proxy.getByRole('button', {name:'测延迟', exact:true}).click();
  await expect(proxy.locator('.vpn-api-delay')).toHaveText('87 ms');
  expect(await selectEl.evaluate((el) => el.isConnected && el.value)).toBe('hk-3');

  // Failed refreshes back off (2 s, then 4 s, then 8 s) and say so; the groups stay.
  await pacePluginFrameRequests(page);
  connectionsFail = true;
  const note = api.locator('.vpn-api-poll');
  await expect(note).toHaveText('刷新失败（连续 1 次），4 秒后重试。', {timeout:5000});
  const failedAt = connectionCalls;
  await expect(api).toContainText('核心控制 API 没有及时应答');
  await expect(note).toHaveText('刷新失败（连续 2 次），8 秒后重试。', {timeout:7000});
  expect(connectionCalls).toBe(failedAt + 1);
  expect(await selectEl.evaluate((el) => el.isConnected && el.value)).toBe('hk-3');
  await expectReadableThemes(page, frame.locator('body'));
  await api.screenshot({path:testInfo.outputPath('vpn-control-api-backoff.png')});
  // An explicit refresh that works resumes the 2 s refresh.
  connectionsFail = false;
  await api.getByRole('button', {name:'刷新', exact:true}).click();
  await expect(note).toBeHidden();
  await expect(api).toContainText('1200 个连接');
  await expectNoPageOverflow(page);
  // The two refused refreshes above.
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
});

test('VPN connection list rounds rates and lines up its columns across rows', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  await openDashboard(page, testInfo);
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  const ids = ['core_form','inspect','upstream_interfaces','health_status','steering_get','steering_stats','core_status','core_api','core_api_call'];
  const methods = ['list','get','create','update'];
  const plugin = {id:'vpn_core', name:'VPN WAN', kind:'pipeline', stability:'lab', version:'0.19.0', status:'active', enabled:true,
    resources:[{id:'profiles', methods}, {id:'status', methods:['list','get']}], actions:ids.map(id => ({id})),
    ui:{entry:'index.html', page:'vpn', page_title:'VPN', resources:[{resource:'profiles', methods}, {resource:'status', methods:['list']}], actions:ids},
    asset_base_path:'/api/plugins/vpn_core/assets/', runtime:{mode:'control'}};
  const profile = {key:'hk', revision:1, enabled:true, data:{driver:'mihomo', slot:1, mtu:1420, upstream_interface:'eth0', config_secret:'core_mihomo_hk', controller:true}};
  // Real-looking rows of different lengths; each refresh adds bytes that do not
  // divide by the ~2 s between refreshes, so every rate is a fraction.
  const rows = [
    {id:'c1', step:[215, 333], chains:['DIRECT'], rule:'Match', payload:'', metadata:{network:'udp', sourceIP:'192.168.1.20', sourcePort:'5353', destinationIP:'1.1.1.1', destinationPort:'53'}},
    {id:'c2', step:[3171, 1048573], chains:['🇭🇰 香港 IEPL 专线 01', '🚀 节点选择', 'PROXY'], rule:'RuleSet', payload:'geosite-geolocation-!cn-very-long-rule-provider-name-for-wrapping-checks',
      metadata:{network:'tcp', sourceIP:'192.168.1.101', sourcePort:'51234', host:'rr4---sn-a5mekn6s.googlevideo.example.com', destinationPort:'443'}},
    {id:'c3', step:[0, 7], chains:['hk-2', 'AUTO'], rule:'DomainSuffix', payload:'example.com', metadata:{network:'tcp', sourceIP:'192.168.1.7', sourcePort:'40000', host:'example.com', destinationPort:'443'}},
    {id:'c4', step:[99999, 555555], chains:['hk-1', 'PROXY'], rule:'GeoIP', payload:'CN', metadata:{network:'tcp', sourceIP:'fd00::1234', sourcePort:'60001', destinationIP:'2400:3200::1', destinationPort:'8443'}}];
  let polls = 0;
  const connections = () => rows.map((r) => ({id:r.id, upload:1000 + r.step[0] * polls, download:5000 + r.step[1] * polls, chains:r.chains, rule:r.rule, rulePayload:r.payload, metadata:r.metadata}));
  await page.route('**/api/plugins', route => route.fulfill({json:{...pluginCatalog, plugins:[...pluginCatalog.plugins, plugin]}}));
  await page.route('**/api/plugins/vpn_core/**', route => {
    const endpoint = new URL(route.request().url()).pathname.split('/vpn_core/')[1];
    if (endpoint.startsWith('assets/')) {
      const file = path.resolve(__dirname, '../../../plugins/vpn_core/ui', endpoint.slice('assets/'.length));
      return route.fulfill({contentType:file.endsWith('.css')?'text/css':file.endsWith('.js')?'application/javascript':'text/html; charset=utf-8', body:fs.readFileSync(file, 'utf8')});
    }
    if (endpoint === 'resources/profiles') return route.fulfill({json:{records:[profile]}});
    if (endpoint === 'resources/status') return route.fulfill({json:{records:[{key:'hk', data:{phase:'applied', local_interface:'veervpn1', profile_revision:1, controller:true}}]}});
    const id = endpoint.split('/').pop(), payload = route.request().postDataJSON().payload;
    const answer = (result) => route.fulfill({json:{result}});
    switch (id) {
      case 'health_status': return answer({items:[]});
      case 'core_status': return answer({versions:[]});
      case 'upstream_interfaces': return answer({items:[]});
      case 'core_form': return answer({mode:'empty'});
      case 'inspect': return answer({phase:'applied', driver:'mihomo', interface:'veertun1', local_interface:'veervpn1', process:{state:'running', pid:4141, starts:1, started_at:Date.now() - 60000}});
      case 'steering_get': return answer({plan:{interfaces:[], bypass:[], rules:[]}, exits:[], targets:[], interfaces:[], missing:[], active:false, steer_interfaces:[]});
      case 'steering_stats': return answer({rules:[], targets:[], at:Date.now()});
      case 'core_api': case 'core_api_call': {
        const target = payload.path.join('/');
        if (target === 'version') return answer({status:200, data:{version:'v1.19.33'}, truncated:false});
        if (target === 'group') return answer({status:200, data:{proxies:[{name:'PROXY', type:'Selector', now:'hk-1', all:['hk-1','hk-2']}]}, truncated:false});
        if (target === 'rules') return answer({status:200, data:{rules:[], total:0, matched:0, offset:0, partial:false}, truncated:false});
        if (target === 'connections') {
          polls++;
          const open = connections(), sum = (k) => open.reduce((n, c) => n + c[k], 0);
          return answer({status:200, data:{uploadTotal:sum('upload'), downloadTotal:sum('download'), connections:open, total:open.length, matched:open.length, offset:0, partial:false}, truncated:false});
        }
        return answer({status:404, data:null, truncated:false});
      }
    }
    return route.fulfill({status:404, json:{error:'unknown fixture'}});
  });
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await navigatePage(page, 'plugin-vpn');
  const frame = page.frameLocator('#tab-plugin-vpn .plugin-page-frame');
  await frame.locator('.vpn-outlet').getByRole('button', {name:'控制 API', exact:true}).click();
  const table = frame.getByRole('table', {name:'连接', exact:true});
  await expect(table.locator('.vpn-api-conn')).toHaveCount(4);
  // A phone stacks each row: the header row is only shown with the columns.
  const desktop = testInfo.project.name.startsWith('desktop');
  if (desktop) await expect(table.getByRole('columnheader')).toHaveText(['目标', '来源、链路与规则', '流量与速率', '操作']);
  else await expect(table.locator('.vpn-api-conn-head')).toBeHidden();
  // The first refresh after opening has a previous reading: every row shows its rate.
  await expect(table.locator('.vpn-api-traffic')).toHaveText(Array(4).fill(/速率 ↑/), {timeout:10000});
  const traffic = await table.locator('.vpn-api-traffic').allInnerTexts(), text = traffic.join('\n');
  // Whole bytes per second, at most one decimal above; never a raw float.
  for (const cell of traffic) expect(cell).not.toMatch(/\d\.\d{2,}/);
  expect(text).toMatch(/速率 ↑ \d{2,3} B\/s ↓ \d{2,3} B\/s/);
  expect(text).toMatch(/速率 ↑ \d+\.\d KiB\/s ↓ \d+\.\d KiB\/s/);
  expect(text).toMatch(/速率 ↑ 0 B\/s ↓ \d B\/s/);
  await expect(frame.locator('.vpn-api').getByText(/个连接 · 累计上传/)).toHaveText(/速率 ↑ \d+(\.\d)? (B|KiB)\/s ↓ \d+(\.\d)? (B|KiB|MiB)\/s$/);
  await expect(frame.locator('.vpn-api').getByText(/个连接 · 累计上传/)).not.toHaveText(/\d\.\d{2,}/);
  // Every column starts at the same x in the header and in every row, and a
  // long route wraps inside its column instead of pushing the traffic out.
  const layout = await table.evaluate((el) => {
    const rows = [...el.querySelectorAll('.vpn-api-conn-head, .vpn-api-conn')].filter((row) => row.getClientRects().length);
    const lefts = [0, 1, 2, 3].map((i) => rows.map((row) => row.children[i].getBoundingClientRect().left));
    const widths = rows.map((row) => row.children[2].getBoundingClientRect().width);
    const route = el.querySelector('[role=row]:nth-child(3) .vpn-api-route').getBoundingClientRect();
    return {lefts, widths, overflow:el.scrollWidth - el.clientWidth, routeHeight:route.height, rowCount:rows.length};
  });
  expect(layout.rowCount).toBe(desktop ? 5 : 4);
  for (const column of layout.lefts) expect(Math.max(...column) - Math.min(...column)).toBeLessThan(1);
  expect(Math.max(...layout.widths) - Math.min(...layout.widths)).toBeLessThan(1);
  expect(layout.overflow).toBeLessThanOrEqual(1);
  expect(layout.routeHeight).toBeGreaterThan(30);
  await expect(table.locator('.vpn-api-traffic').first()).toHaveCSS('font-variant-numeric', 'tabular-nums');
  await table.screenshot({path:testInfo.outputPath('vpn-connections-aligned.png')});
  await expectNoPageOverflow(page);
});

test('VPN rule sets and local cores go through the plugin file areas', async ({ page }, testInfo) => {
  test.setTimeout(120000);
  await openDashboard(page, testInfo);
  await countPluginFrameRequests(page);
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  const ids = ['set_key','set_core_config','core_form','apply','inspect','upstream_interfaces','health_status','steering_get','steering_stats','core_status','core_install','core_import',
    'ruleset_source_save','ruleset_source_delete','ruleset_update'];
  const methods = ['list','get','create','update'];
  const areas = [
    {area:'cores', description:'core uploads', max_bytes:268435456, max_files:4, extensions:[], verify_action:'file_verify', ui:['list','put','delete']},
    {area:'rulesets', description:'rule sets', max_bytes:134217728, max_files:128, extensions:['.mrs','.yaml','.yml','.txt','.list','.srs','.json','.dat','.mmdb'], verify_action:'file_verify', ui:['list','get','put','delete']}];
  const plugin = {id:'vpn_core', name:'VPN WAN', kind:'pipeline', stability:'lab', version:'0.17.0', status:'active', enabled:true,
    resources:[{id:'profiles', methods}, {id:'status', methods:['list','get']}, {id:'ruleset_sources', methods:['list','get']}], actions:ids.map(id => ({id})), control:{files:areas},
    ui:{entry:'index.html', page:'vpn', page_title:'VPN', resources:[{resource:'profiles', methods}, {resource:'status', methods:['list']}, {resource:'ruleset_sources', methods:['list']}], actions:ids},
    asset_base_path:'/api/plugins/vpn_core/assets/', runtime:{mode:'control'}};
  const records = {hk:{key:'hk', revision:1, enabled:true, data:{driver:'mihomo', slot:1, mtu:1420, upstream_interface:'eth0', config_secret:'core_mihomo_hk', controller:false}}};
  const forms = {hk:{mode:'links', driver:'mihomo', nodes:[{name:'hk-1', type:'ss'}, {name:'hk-2', type:'trojan'}], selected:0, via:[], options:{}, inbounds:[], overlay_bytes:0,
    groups:[{name:'AUTO', type:'url-test', proxies:['hk-1','hk-2']}], rule_sets:[{file:'cn.mrs', target:'DIRECT', behavior:'domain'}]}};
  const now = '2026-12-16T08:00:00.123456789Z';
  const stored = {rulesets:new Map([['cn.mrs', Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 1, 2, 3])], ['GeoSite.dat', Buffer.from([0x0a, 1, 2])]]), cores:new Map()};
  const info = (area, name) => ({area, name, bytes:stored[area].get(name).length, sha256:'ab'.repeat(32), updated_at:now});
  const actions = [], uploads = [];
  // GeoSite.dat comes from a URL whose last download failed.
  const sources = {'GeoSite.dat':{name:'GeoSite.dat', url_display:'https://rules.example/geosite.dat', via_exit:'', interval_hours:24, state:'error',
    last_checked_at:Date.now() - 3600e3, last_updated_at:Date.now() - 2 * 86400e3, last_error:'[ruleset_fetch_failed] Download failed: i/o timeout', restarted:[]}};
  const deliveries = [{reloaded:['hk']}, {reloaded:['hk'], restarted:['jp']}, {restarted:['hk', 'jp']},
    {reloaded:['jp'], refused:[{key:'hk', error:'reload rule-set cn-ip: unsupported version: 9', started_at:1}]}];
  // sing-box is installed with an older version kept; Mihomo is not; Xray's install failed.
  const coreStates = {sing_box:{version:'1.14.9', previous:'1.14.8', versions:[{version:'1.14.9'}, {version:'1.14.8'}]},
    xray:{versions:[], install:{state:'failed', error:'no asset for linux-amd64'}}};
  await page.route('**/api/plugins', route => route.fulfill({json:{...pluginCatalog, plugins:[...pluginCatalog.plugins, plugin]}}));
  await page.route('**/api/plugins/vpn_core/**', route => {
    const request = route.request(), endpoint = new URL(request.url()).pathname.split('/vpn_core/')[1];
    if (endpoint.startsWith('assets/')) {
      const file = path.resolve(__dirname, '../../../plugins/vpn_core/ui', endpoint.slice('assets/'.length));
      return route.fulfill({contentType:file.endsWith('.css')?'text/css':file.endsWith('.js')?'application/javascript':'text/html; charset=utf-8', body:fs.readFileSync(file, 'utf8')});
    }
    if (endpoint === 'resources/profiles') return route.fulfill({json:{records:Object.values(records)}});
    if (endpoint === 'resources/status') return route.fulfill({json:{records:[{key:'hk', data:{phase:'applied', local_interface:'veervpn1', profile_revision:1}}]}});
    if (endpoint === 'resources/ruleset_sources') return route.fulfill({json:{records:Object.values(sources).map(data => ({key:data.name.toLowerCase(), data:{...data, url:'__redacted__'}}))}});
    if (endpoint.startsWith('resources/profiles/')) {
      const k = endpoint.split('/').pop();
      if (request.method() === 'PUT') records[k] = {key:k, revision:records[k].revision + 1, ...request.postDataJSON()};
      return route.fulfill({json:records[k]});
    }
    if (endpoint.startsWith('files/')) {
      const [, area, name] = endpoint.split('/').map(decodeURIComponent), def = areas.find(a => a.area === area);
      if (!name) {
        const files = [...stored[area].keys()].sort().map(n => info(area, n));
        return route.fulfill({json:{...def, verified:true, bytes:files.reduce((sum, f) => sum + f.bytes, 0), files}});
      }
      const reject = (error) => route.fulfill({status:422, json:{error, code:'plugin_file_rejected'}});
      if (request.method() === 'PUT') {
        const body = request.postDataBuffer() || Buffer.alloc(0);
        uploads.push({area, name, text:body.toString('utf8')});
        // What file_verify answers for content that does not match its name.
        if (name.endsWith('.srs') && !body.subarray(0, 3).equals(Buffer.from('SRS'))) return reject('[ruleset_invalid] bad.srs is not a sing-box binary rule set');
        stored[area].set(name, body);
        return route.fulfill({json:info(area, name)});
      }
      if (request.method() === 'DELETE') {
        if (name === 'cn.mrs') return reject('[ruleset_in_use] cn.mrs is used by outlet hk');
        stored[area].delete(name);
        return route.fulfill({status:204, body:''});
      }
      const body = stored[area].get(name);
      return body ? route.fulfill({body, contentType:'application/octet-stream', headers:{'X-Veer-File-Sha256':'ab'.repeat(32)}}) : route.fulfill({status:404, json:{error:'file not found'}});
    }
    const id = endpoint.split('/').pop(), payload = request.postDataJSON().payload;
    const reads = ['core_form','inspect','upstream_interfaces','health_status','steering_get','steering_stats','core_status'];
    if (!reads.includes(id)) actions.push({id, payload});
    const answer = (result) => route.fulfill({json:{result:reads.includes(id) ? result : undefined}});
    switch (id) {
      case 'health_status': return answer({items:[]});
      case 'core_status': return answer(coreStates[payload.driver] || {versions:[]});
      case 'upstream_interfaces': return answer({items:[{name:'eth0', kind:'ether', up:true, addresses:['192.0.2.9/24']}]});
      case 'core_form': return answer(forms[payload.key] || {mode:'empty'});
      case 'inspect': return answer({phase:'applied', driver:'mihomo', interface:'veertun1', local_interface:'veervpn1', process:{state:'running', pid:4141, starts:1, started_at:Date.now() - 60000}});
      case 'steering_get': return answer({plan:{interfaces:[], bypass:[], rules:[]}, exits:[], targets:[], interfaces:[], missing:[], active:false, steer_interfaces:[]});
      case 'steering_stats': return answer({rules:[], targets:[], at:Date.now()});
      case 'core_install':
        if (payload.proxy) (coreStates[payload.driver] ||= {versions:[]}).download_proxy = {proxy:payload.proxy, proxy_username:payload.proxy_username, has_proxy_password:!!payload.proxy_password};
        return answer({});
      case 'set_core_config': case 'core_import': case 'set_key': case 'apply': return answer({});
      case 'ruleset_source_save': {
        const prev = sources[payload.name] || {state:'never', last_checked_at:0, last_updated_at:0, restarted:[]};
        const url = payload.url || prev.url;
        sources[payload.name] = {...prev, name:payload.name, url, url_display:url.split('?')[0] + (url.includes('?') ? '?…' : ''), via_exit:payload.via_exit, interval_hours:payload.interval_hours,
          proxy:payload.proxy || '', proxy_username:payload.proxy_username || '', proxy_password:'__redacted__', has_proxy_password:!!payload.proxy && (!!payload.proxy_password || !!prev.has_proxy_password)};
        return answer({});
      }
      case 'ruleset_update': {
        // Each download is new content with what it did to the outlets; after the last one the file stays the same.
        const at = Date.now(), next = deliveries.shift();
        Object.assign(sources[payload.name], {state:'ready', last_checked_at:at, changed:!!next, last_error:''}, next ? {last_updated_at:at, reloaded:[], restarted:[], refused:[], ...next} : {});
        stored.rulesets.set(payload.name, Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 9]));
        return answer({});
      }
      case 'ruleset_source_delete': delete sources[payload.name]; return answer({});
    }
    return route.fulfill({status:404, json:{error:'unknown fixture'}});
  });
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await navigatePage(page, 'plugin-vpn');
  const frame = page.frameLocator('#tab-plugin-vpn .plugin-page-frame');

  // The rule-set tab lists what the area holds; nothing polls it.
  await frame.getByRole('tab', {name:'规则集', exact:true}).click();
  const panel = frame.locator('section.vpn-panel').filter({has:frame.getByRole('heading', {name:'规则集与地理数据', exact:true})});
  const item = (name) => panel.locator('.vpn-ruleset-item').filter({hasText:name});
  await expect(item('cn.mrs')).toContainText('Mihomo 二进制规则集');
  await expect(item('GeoSite.dat')).toContainText('GeoSite 域名库');
  await expect(panel).toContainText('2 / 128 个文件');
  // A local file streams up under a name the area accepts.
  await panel.locator('input[type=file]').setInputFiles({name:'my rules.list', mimeType:'text/plain', buffer:Buffer.from('+.example.com\n')});
  await expect(item('my-rules.list')).toContainText('Mihomo 文本规则集');
  expect(uploads.at(-1)).toEqual({area:'rulesets', name:'my-rules.list', text:'+.example.com\n'});
  await seeToast(page, '已上传 my-rules.list');
  // The plugin's verdict on a file is shown in the page's words.
  await panel.locator('input[type=file]').setInputFiles({name:'bad.srs', mimeType:'application/octet-stream', buffer:Buffer.from('nope')});
  await seeToast(page, '文件内容和扩展名不符');
  await expect(item('bad.srs')).toHaveCount(0);
  // Online editing reads the text and writes it back whole.
  await item('my-rules.list').getByRole('button', {name:'编辑', exact:true}).click();
  const content = panel.getByLabel('内容', {exact:true});
  await expect(content).toHaveValue('+.example.com\n');
  await content.fill('+.example.com\n+.example.org\n');
  await panel.getByRole('button', {name:'保存', exact:true}).click();
  await expect.poll(() => uploads.at(-1)).toEqual({area:'rulesets', name:'my-rules.list', text:'+.example.com\n+.example.org\n'});
  await expect(content).toBeHidden();
  // A binary rule set has no editor, but shows where the core finds it.
  await expect(item('cn.mrs').getByRole('button', {name:'编辑', exact:true})).toHaveCount(0);
  await item('cn.mrs').getByRole('button', {name:'如何引用', exact:true}).click();
  await expect(panel.locator('.vpn-ruleset-path code')).toHaveText('./veer-rulesets/cn.mrs');
  await expect(panel.locator('.vpn-snippet')).toContainText('RULE-SET,cn.mrs,DIRECT');
  await panel.getByRole('button', {name:'关闭', exact:true}).click();
  // A remote rule set shows where it comes from and how its last download went.
  await expect(item('GeoSite.dat').locator('.vpn-ruleset-source')).toContainText('更新失败');
  await expect(item('GeoSite.dat')).toContainText('https://rules.example/geosite.dat');
  await expect(item('GeoSite.dat')).toContainText('本机路由（直连） · 每 24 小时更新');
  await expect(item('GeoSite.dat').locator('.vpn-error')).toContainText('下载规则集失败');
  await expect(item('GeoSite.dat').getByRole('button', {name:'远端设置', exact:true})).toBeVisible();
  await expect(item('my-rules.list').getByRole('button', {name:'设置远端', exact:true})).toBeVisible();
  // A new remote rule set downloads through an outlet, on a schedule; saving can update at once.
  await panel.getByRole('button', {name:'添加远端规则集', exact:true}).click();
  const source = panel.locator('.vpn-ruleset-source-editor');
  await expect(source).toContainText('添加远端规则集');
  await expectActionsFollowFields(source);
  await source.getByLabel('文件名', {exact:true}).fill('cn-ip.mrs');
  await source.getByLabel('下载地址', {exact:true}).fill('https://rules.example/cn-ip.mrs?token=s3cret');
  await expect(source.getByLabel('下载线路', {exact:true}).locator('option')).toHaveText(['本机路由（直连）', '经出口 hk']);
  await source.getByLabel('下载线路', {exact:true}).selectOption('hk');
  await source.getByLabel('更新间隔（小时）', {exact:true}).fill('200');
  await source.getByRole('button', {name:'保存并立即更新', exact:true}).click();
  await seeToast(page, '更新间隔请填 0–168');
  await source.getByLabel('更新间隔（小时）', {exact:true}).fill('12');
  await expectNoPageOverflow(page);
  await source.screenshot({path:testInfo.outputPath('vpn-rule-set-source.png')});
  await source.getByRole('button', {name:'保存并立即更新', exact:true}).click();
  await expect.poll(() => actions.filter(a => a.id.startsWith('ruleset_')).map(a => [a.id, a.payload])).toEqual([
    ['ruleset_source_save', {name:'cn-ip.mrs', url:'https://rules.example/cn-ip.mrs?token=s3cret', via_exit:'hk', interval_hours:12}],
    ['ruleset_update', {name:'cn-ip.mrs'}]]);
  await expect(source).toBeHidden();
  await seeToast(page, '已更新 cn-ip.mrs，出口 hk 已加载新规则，没有重启。');
  await expect(item('cn-ip.mrs').locator('.vpn-ruleset-source')).toContainText('已同步');
  await expect(item('cn-ip.mrs')).toContainText('https://rules.example/cn-ip.mrs?…');
  await expect(item('cn-ip.mrs')).not.toContainText('s3cret');
  await expect(item('cn-ip.mrs')).toContainText('经出口 hk · 每 12 小时更新');
  await expect(item('cn-ip.mrs')).toContainText('出口 hk 已加载这次更新的规则，没有重启。');
  await expect(item('cn-ip.mrs')).not.toContainText('这次更新重启了出口');
  // Some outlets load new content while they run, others restart for it.
  const updateNow = item('cn-ip.mrs').getByRole('button', {name:'立即更新', exact:true});
  await updateNow.click();
  await seeToast(page, '已更新 cn-ip.mrs：出口 hk 已加载新规则，出口 jp 已重启载入新文件。');
  await expect(item('cn-ip.mrs')).toContainText('出口 hk 已加载这次更新的规则，没有重启。');
  await expect(item('cn-ip.mrs')).toContainText('这次更新重启了出口 jp。');
  await updateNow.click();
  await seeToast(page, '已更新 cn-ip.mrs，出口 hk, jp 已重启载入新文件。');
  await pacePluginFrameRequests(page);
  // One that does not take the content keeps its earlier rules; the card says so and why.
  await updateNow.click();
  await seeToast(page, '出口 hk 没有接受新内容，继续使用原来的规则');
  const refused = item('cn-ip.mrs').locator('.vpn-error');
  await expect(refused).toContainText('出口没有接受新内容');
  await expect(refused).toContainText('hk: reload rule-set cn-ip: unsupported version: 9');
  await expect(item('cn-ip.mrs')).toContainText('出口 jp 已加载这次更新的规则');
  await expectNoPageOverflow(page);
  await item('cn-ip.mrs').screenshot({path:testInfo.outputPath('vpn-rule-set-refused.png')});
  // The same content again: the toast says so; what the core refused is still so.
  await updateNow.click();
  await seeToast(page, 'cn-ip.mrs 已检查，内容没有变化。');
  await expect(item('cn-ip.mrs')).not.toContainText('已加载这次更新的规则');
  await expect(refused).toHaveCount(1);
  // Its settings keep the stored URL when the field stays empty.
  await item('cn-ip.mrs').getByRole('button', {name:'远端设置', exact:true}).click();
  await expect(source.getByLabel('文件名', {exact:true})).toHaveJSProperty('readOnly', true);
  await expect(source.getByLabel('下载地址', {exact:true})).toHaveAttribute('placeholder', '留空保持 https://rules.example/cn-ip.mrs?…');
  await source.getByLabel('更新间隔（小时）', {exact:true}).fill('0');
  await source.getByRole('button', {name:'仅保存', exact:true}).click();
  await expect.poll(() => actions.at(-1)).toEqual({id:'ruleset_source_save', payload:{name:'cn-ip.mrs', url:'', via_exit:'hk', interval_hours:0}});
  await expect(item('cn-ip.mrs')).toContainText('仅手动更新');
  await pacePluginFrameRequests(page);
  // A proxy on the way: its login shows with the address, and the saved password stays out of the page.
  const proxyOf = (box) => ({url:box.getByLabel('经代理下载（可空）', {exact:true}), user:box.getByLabel('代理用户名（可空）', {exact:true}), password:box.getByLabel('代理密码（可空，加密保存）', {exact:true})});
  const sourceProxy = proxyOf(source);
  await item('cn-ip.mrs').getByRole('button', {name:'远端设置', exact:true}).click();
  await expect(sourceProxy.url).toHaveValue('');
  await expect(sourceProxy.user).toBeHidden();
  await expect(sourceProxy.password).toBeHidden();
  await sourceProxy.url.fill('socks5://192.168.1.2:1080');
  await sourceProxy.user.fill('someone');
  await sourceProxy.password.fill('pa ss');
  await expectActionsFollowFields(source);
  await expectNoPageOverflow(page);
  await source.screenshot({path:testInfo.outputPath('vpn-rule-set-proxy.png')});
  await source.getByRole('button', {name:'仅保存', exact:true}).click();
  await expect.poll(() => actions.at(-1)).toEqual({id:'ruleset_source_save', payload:{name:'cn-ip.mrs', url:'', via_exit:'hk', interval_hours:0, proxy:'socks5://192.168.1.2:1080', proxy_username:'someone', proxy_password:'pa ss'}});
  await expect(item('cn-ip.mrs')).toContainText('经出口 hk · 经代理 socks5://192.168.1.2:1080 · 仅手动更新');
  await item('cn-ip.mrs').getByRole('button', {name:'远端设置', exact:true}).click();
  await expect(sourceProxy.user).toHaveValue('someone');
  await expect(sourceProxy.password).toHaveValue('');
  await expect(sourceProxy.password).toHaveAttribute('placeholder', '已保存，留空不修改');
  await sourceProxy.url.fill('');
  await expect(sourceProxy.user).toBeHidden();
  await source.getByRole('button', {name:'仅保存', exact:true}).click();
  await expect.poll(() => actions.at(-1)).toEqual({id:'ruleset_source_save', payload:{name:'cn-ip.mrs', url:'', via_exit:'hk', interval_hours:0, proxy:''}});
  await expect(item('cn-ip.mrs')).not.toContainText('经代理');
  await pacePluginFrameRequests(page);
  // Deleting asks first; a rule set in use stays, with the reason.
  await item('cn.mrs').getByRole('button', {name:'删除', exact:true}).click();
  await expect(page.locator('#confirmMessage')).toContainText('cn.mrs');
  await page.locator('#confirmSubmitBtn').click();
  await seeToast(page, '规则集正在使用');
  await expect(item('cn.mrs')).toHaveCount(1);
  await expectNoPageOverflow(page);
  await panel.screenshot({path:testInfo.outputPath('vpn-rule-sets.png')});
  await pacePluginFrameRequests(page);

  // Cores: each card shows its state and default version; the page opens on an installed core.
  await frame.getByRole('tab', {name:'核心管理', exact:true}).click();
  const coreCards = frame.locator('.vpn-core-options .vpn-type');
  await expect(coreCards.nth(0)).toContainText('未安装');
  await expect(coreCards.nth(1).locator('.vpn-core-option-state')).toHaveText(/^已安装\s*1\.14\.9$/);
  await expect(coreCards.nth(2)).toContainText('安装失败');
  await expect(coreCards.nth(1)).toHaveAttribute('aria-pressed', 'true');
  await expect(frame.locator('.vpn-core-layout h2')).toHaveText('sing-box');
  await expect(frame.locator('.vpn-core-version')).toHaveText('1.14.9');
  // Installed versions are a block of their own, with their buttons right under the list.
  const versionsBlock = frame.locator('.vpn-core-versions');
  await expect(versionsBlock.getByRole('combobox', {name:'已安装核心版本', exact:true})).toHaveValue('1.14.9');
  for (const name of ['设为默认','回滚上一版本','删除版本']) await expect(versionsBlock.getByRole('button',{name,exact:true})).toBeVisible();
  await expectActionsFollowFields(versionsBlock);
  // Install online and upload are two equal choices; neither is folded away.
  const installBlock = frame.locator('.vpn-core-install');
  await expect(installBlock.getByRole('tab', {name:'在线安装', exact:true})).toHaveAttribute('aria-selected', 'true');
  await expect(installBlock.getByRole('tab', {name:'上传本地核心', exact:true})).toBeVisible();
  await expectActionsFollowFields(installBlock);
  await expectNoPageOverflow(page);
  await frame.locator('.vpn-core-layout').screenshot({path:testInfo.outputPath('vpn-core-installed.png')});
  // A core with nothing installed has no version list and no version buttons.
  await coreCards.nth(0).click();
  await expect(frame.locator('.vpn-core-layout h2')).toHaveText('Mihomo');
  await expect(frame.locator('.vpn-core-version')).toHaveText('尚未安装');
  await expect(versionsBlock).toBeHidden();
  for (const name of ['设为默认','回滚上一版本','删除版本']) await expect(frame.getByRole('button',{name,exact:true})).toHaveCount(0);
  await frame.locator('.vpn-core-layout').screenshot({path:testInfo.outputPath('vpn-core-empty.png')});
  // A download may leave through an applied outlet; a local core uploads and installs.
  const via = installBlock.getByLabel('下载线路', {exact:true});
  await expect(via.locator('option')).toHaveText(['本机路由（直连）', '经出口 hk']);
  await via.selectOption('hk');
  await frame.getByRole('button', {name:'安装 / 更新', exact:true}).click();
  await expect.poll(() => actions.filter(a => a.id === 'core_install').at(-1)?.payload).toEqual({driver:'mihomo', version:'', sha256:'', via_exit:'hk'});
  // Or through a proxy, which the plugin keeps for the next one.
  const coreProxy = proxyOf(installBlock);
  await expect(coreProxy.password).toBeHidden();
  await via.selectOption('');
  await coreProxy.url.fill('http://192.168.1.2:3128');
  await coreProxy.user.fill('someone');
  await coreProxy.password.fill('pa ss');
  await expectActionsFollowFields(installBlock);
  await expectNoPageOverflow(page);
  await installBlock.screenshot({path:testInfo.outputPath('vpn-core-proxy.png')});
  await frame.getByRole('button', {name:'安装 / 更新', exact:true}).click();
  await expect.poll(() => actions.filter(a => a.id === 'core_install').at(-1)?.payload).toEqual({driver:'mihomo', version:'', sha256:'', proxy:'http://192.168.1.2:3128', proxy_username:'someone', proxy_password:'pa ss'});
  await expect(coreProxy.password).toHaveValue('');
  await expect(coreProxy.password).toHaveAttribute('placeholder', '已保存，留空不修改');
  await expect(coreProxy.user).toHaveValue('someone');
  await installBlock.getByRole('tab', {name:'上传本地核心', exact:true}).click();
  await expect(frame.getByRole('button', {name:'安装 / 更新', exact:true})).toBeHidden();
  await expectActionsFollowFields(installBlock);
  await frame.getByLabel('核心文件', {exact:true}).setInputFiles({name:'mihomo-linux-amd64-v1.19.33.gz', mimeType:'application/gzip', buffer:Buffer.from([0x1f, 0x8b, 8, 0])});
  await frame.getByLabel('版本号', {exact:true}).fill('v1.19.33-local');
  await frame.getByRole('button', {name:'上传并安装', exact:true}).click();
  await expect.poll(() => actions.filter(a => a.id === 'core_import').at(-1)?.payload).toEqual({driver:'mihomo', name:'mihomo-linux-amd64-v1.19.33.gz', version:'v1.19.33-local', member:''});
  expect(uploads.at(-1)).toMatchObject({area:'cores', name:'mihomo-linux-amd64-v1.19.33.gz'});
  await seeToast(page, 'mihomo-linux-amd64-v1.19.33.gz 已上传');
  await frame.locator('.vpn-core-layout').screenshot({path:testInfo.outputPath('vpn-core-upload.png')});
  await pacePluginFrameRequests(page);

  // The outlet editor picks uploaded files for rule-set routing; no paths to type.
  await frame.getByRole('tab', {name:/^出口/}).click();
  await frame.locator('.vpn-outlet').getByRole('button', {name:'编辑', exact:true}).click();
  // The editor rebuilds its sections while it loads the outlet: open one once it has loaded.
  await expect(frame.locator('.vpn-editor h2')).toHaveText('编辑出口 · hk');
  await clickFar(frame.getByText('分流与高级配置', {exact:true}));
  const rules = frame.locator('.vpn-ruleset-rules'), rows = rules.locator('.vpn-ruleset-rule');
  await expect(rows).toHaveCount(1);
  await expect(rows.first().getByLabel('规则集', {exact:true})).toHaveValue('cn.mrs');
  await expect(rows.first().getByLabel('内容类型', {exact:true}).locator('option')).toHaveText(['域名 (domain)', 'IP 网段 (ipcidr)']);
  // Mihomo reads Mihomo files only; strategy groups and their nodes are targets.
  await expect(rows.first().getByLabel('规则集', {exact:true}).locator('option')).toHaveText(['GeoSite.dat', 'cn-ip.mrs', 'cn.mrs', 'my-rules.list']);
  await expect(rows.first().getByLabel('去向', {exact:true}).locator('option')).toHaveText(['代理（默认去向）', '直连', '拒绝', '策略组 AUTO', '节点 hk-1', '节点 hk-2']);
  await rules.getByRole('button', {name:'添加规则', exact:true}).click();
  const geo = rows.nth(1);
  await geo.getByLabel('规则集', {exact:true}).selectOption('GeoSite.dat');
  await geo.getByLabel('分类 / 代码', {exact:true}).fill('category-ads-all');
  await geo.getByLabel('去向', {exact:true}).selectOption('REJECT');
  // DNS lists take uploaded rule sets of this core by name, once.
  await frame.getByLabel('下游 DNS').selectOption('on');
  const split = frame.locator('.vpn-dns-split'), insert = split.getByLabel('插入规则集…', {exact:true});
  await expect(insert.locator('option')).toHaveText(['插入规则集…', 'cn-ip.mrs', 'cn.mrs', 'my-rules.list']);
  await insert.selectOption('cn.mrs');
  await insert.selectOption('cn.mrs');
  await expect(split.getByLabel('直连解析名单', {exact:true})).toHaveValue('rule-set:cn.mrs');
  await expect(insert).toHaveValue('');
  await split.getByRole('checkbox', {name:'直连规则的域名也用直连 DNS', exact:true}).check();
  await expectNoPageOverflow(page);
  await rules.screenshot({path:testInfo.outputPath('vpn-rule-set-routing.png')});
  await frame.getByRole('button', {name:'保存草稿', exact:true}).click();
  await expect.poll(() => actions.filter(a => a.id === 'set_core_config').length).toBe(1);
  expect(actions.find(a => a.id === 'set_core_config').payload.rule_sets).toEqual([
    {file:'cn.mrs', target:'DIRECT', behavior:'domain'}, {file:'GeoSite.dat', target:'REJECT', value:'category-ads-all'}]);
  expect(actions.find(a => a.id === 'set_core_config').payload.options).toMatchObject({dns_hijack:true, dns_direct:['rule-set:cn.mrs'], dns_follow_rules:true, direct_dns:'223.5.5.5'});
  await expectReadableThemes(page, frame.locator('body'));
  // The rejected upload and the refused delete above.
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 422/.test(entry)));
});

test('VPN subscription refresh says what it rebuilt; a list that fails to load keeps a banner with a retry', async ({ page }, testInfo) => {
  test.setTimeout(90000);
  await openDashboard(page, testInfo);
  await countPluginFrameRequests(page);
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  const ids = ['core_form','inspect','upstream_interfaces','health_status','steering_get','steering_stats','core_status','sub_list','sub_save','sub_refresh','sub_delete','sub_apply_to_profile'];
  const methods = ['list','get','create','update'];
  const plugin = {id:'vpn_core', name:'VPN WAN', kind:'pipeline', stability:'lab', version:'0.19.0', status:'active', enabled:true,
    resources:[{id:'profiles', methods}, {id:'status', methods:['list','get']}], actions:ids.map(id => ({id})),
    ui:{entry:'index.html', page:'vpn', page_title:'VPN', resources:[{resource:'profiles', methods}, {resource:'status', methods:['list']}], actions:ids},
    asset_base_path:'/api/plugins/vpn_core/assets/', runtime:{mode:'control'}};
  const records = {hk:{key:'hk', revision:1, enabled:true, data:{driver:'mihomo', slot:1, mtu:1420, upstream_interface:'eth0', config_secret:'core_mihomo_hk', controller:false}}};
  const sub = {key:'corp', name:'Corp', node_count:2, format:'links', state:'ready', has_url:true, last_error:''};
  // The refreshes: new nodes that restart hk, nothing new, then a DNS failure through the exit.
  const outcomes = [{nodes_changed:true, restarted:['hk'], updated:['hk'], unchanged:[]}, {nodes_changed:false, restarted:[], updated:[], unchanged:['hk']}, null];
  const dnsError = 'dial: lookup sub.example.test: 1.1.1.1:53: server misbehaving (SERVFAIL, EDE 10 RRSIGs Missing); 8.8.8.8:53: i/o timeout';
  const saves = [];
  // The list fails on the first load and again when its tab is opened a second time.
  let listFailures = 2;
  await page.route('**/api/plugins', route => route.fulfill({json:{...pluginCatalog, plugins:[...pluginCatalog.plugins, plugin]}}));
  await page.route('**/api/plugins/vpn_core/**', route => {
    const request = route.request(), endpoint = new URL(request.url()).pathname.split('/vpn_core/')[1];
    if (endpoint.startsWith('assets/')) {
      const file = path.resolve(__dirname, '../../../plugins/vpn_core/ui', endpoint.slice('assets/'.length));
      return route.fulfill({contentType:file.endsWith('.css')?'text/css':file.endsWith('.js')?'application/javascript':'text/html; charset=utf-8', body:fs.readFileSync(file, 'utf8')});
    }
    if (endpoint === 'resources/profiles') return route.fulfill({json:{records:Object.values(records)}});
    if (endpoint === 'resources/status') return route.fulfill({json:{records:[{key:'hk', data:{phase:'applied', local_interface:'veervpn1', profile_revision:1}}]}});
    const id = endpoint.split('/').pop();
    const answer = (result) => route.fulfill({json:{result}});
    switch (id) {
      case 'health_status': return answer({items:[]});
      case 'core_status': return answer({versions:[]});
      case 'upstream_interfaces': return answer({items:[]});
      case 'core_form': return answer({mode:'empty'});
      case 'inspect': return answer({phase:'applied', driver:'mihomo'});
      case 'steering_get': return answer({plan:{interfaces:[], bypass:[], rules:[]}, exits:[], targets:[], interfaces:[], missing:[], active:false, steer_interfaces:[]});
      case 'steering_stats': return answer({rules:[], targets:[], at:Date.now()});
      case 'sub_list':
        // The host wraps the plugin's error; the page still explains its code.
        if (listFailures-- > 0) return route.fulfill({status:500, json:{error:'control handler onAction failed: [sub_not_found] subscription store is busy'}});
        return answer({items:[sub]});
      case 'sub_save':
        saves.push(request.postDataJSON().payload);
        Object.assign(sub, {proxy:saves.at(-1).proxy || '', proxy_username:saves.at(-1).proxy_username || '', has_proxy_password:!!saves.at(-1).proxy_password});
        return route.fulfill({json:{}});
      case 'sub_refresh': {
        const outcome = outcomes.shift();
        if (!outcome) {
          sub.last_error = '[sub_fetch_failed] ' + dnsError;
          return route.fulfill({status:500, json:{error:'control handler onAction failed: [sub_fetch_failed] ' + dnsError}});
        }
        sub.last_sync = {at:Date.now(), ...outcome};
        return route.fulfill({json:{}});
      }
    }
    return route.fulfill({status:404, json:{error:'unknown fixture'}});
  });
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await navigatePage(page, 'plugin-vpn');
  const frame = page.frameLocator('#tab-plugin-vpn .plugin-page-frame');
  const toasts = page.locator('#toastStack');
  await expect(frame.locator('.vpn-outlet')).toHaveCount(1);
  // The list fails: a lasting banner on that tab, explained, with a retry; no toast for it.
  await frame.getByRole('tab', {name:'订阅', exact:true}).click();
  const banner = frame.locator('.vpn-notice');
  await expect(banner).toBeVisible();
  await expect(banner).toContainText('找不到订阅或尚未拉取节点');
  await expect(banner).toContainText('原始信息：subscription store is busy');
  await expect(banner).not.toContainText('control handler');
  await expect(toasts).not.toContainText('subscription store is busy');
  // It belongs to its tab: other tabs do not show it.
  await frame.getByRole('tab', {name:/^出口/}).click();
  await expect(banner).toBeHidden();
  await frame.getByRole('tab', {name:'订阅', exact:true}).click();
  await expect(banner).toBeVisible();
  await expectReadableThemes(page, banner);
  await banner.getByRole('button', {name:'重试', exact:true}).click();
  await expect(banner).toBeHidden();
  const card = frame.locator('.vpn-sub-card:visible');
  await expect(card).toHaveCount(1);
  // Each refresh says what it did to the outlets, and the card keeps the last result.
  const refresh = card.getByRole('button', {name:'刷新订阅', exact:true});
  await refresh.click();
  await seeToast(page, '订阅已更新并重建，出口 hk 已重启。');
  await expect(card).toContainText('订阅已更新并重建，出口 hk 已重启。');
  await refresh.click();
  await seeToast(page, '订阅内容无变化，未重建、未重启。');
  await expect(card).toContainText('上次刷新');
  await expect(card).toContainText('订阅内容无变化，未重建、未重启。');
  // A failed refresh is a toast with the explanation and the real upstream errors; the card keeps its lasting error.
  await refresh.click();
  for (const part of ['拉取订阅失败', 'SERVFAIL, EDE 10 RRSIGs Missing', '8.8.8.8:53: i/o timeout']) await expect(toasts).toContainText(part);
  await expect(toasts).not.toContainText('control handler');
  await seeToast(page);
  await expect(card.locator('.vpn-error')).toContainText('拉取订阅失败');
  await expect(banner).toBeHidden();
  await expectNoPageOverflow(page);
  // A proxy for the download: the card names it, the password stays out of the page.
  await card.getByRole('button', {name:'编辑', exact:true}).click();
  const editor = frame.locator('.vpn-sub-card:visible').filter({has:frame.getByLabel('订阅标识', {exact:true})});
  const proxy = editor.getByLabel('经代理下载（可空）', {exact:true}), password = editor.getByLabel('代理密码（可空，加密保存）', {exact:true});
  await expect(password).toBeHidden();
  await proxy.fill('http://192.168.1.2:3128');
  await editor.getByLabel('代理用户名（可空）', {exact:true}).fill('someone');
  await password.fill('pa ss');
  await expectNoPageOverflow(page);
  await editor.screenshot({path:testInfo.outputPath('vpn-subscription-proxy.png')});
  await editor.getByRole('button', {name:'保存订阅', exact:true}).click();
  await expect.poll(() => saves.length).toBe(1);
  expect(saves[0]).toMatchObject({key:'corp', proxy:'http://192.168.1.2:3128', proxy_username:'someone', proxy_password:'pa ss'});
  await expect(editor).toHaveCount(0);
  await expect(card).toContainText('经代理 http://192.168.1.2:3128');
  await card.getByRole('button', {name:'编辑', exact:true}).click();
  await expect(password).toHaveAttribute('placeholder', '已保存，留空不修改');
  await editor.getByRole('button', {name:'取消', exact:true}).click();
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
});

test('VPN page follows the host locale without losing edits', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.evaluate(() => window.VeerApp.setLocale('en-US'));
  const methods = ['list','get','create','update'], actions = ['core_form','health_status','health_check','core_status','steering_get','steering_stats'];
  const profile = {slot:1, addresses:['10.77.0.1/32'], peers:[{public_key:Buffer.alloc(32,2).toString('base64'), allowed_ips:['0.0.0.0/0']}], remote_routes:[]};
  const plugin = {id:'vpn_core', name:'VPN WAN', kind:'pipeline', stability:'lab', version:'0.9.0', status:'active', enabled:true,
    resources:[{id:'profiles', methods}, {id:'status', methods:['list','get']}], actions:actions.map(id => ({id})),
    ui:{entry:'index.html', page:'vpn', page_title:'VPN', resources:[{resource:'profiles', methods}, {resource:'status', methods:['list']}], actions},
    asset_base_path:'/api/plugins/vpn_core/assets/', runtime:{mode:'control'}};
  await page.route('**/api/plugins', route => route.fulfill({json:{...pluginCatalog, plugins:[...pluginCatalog.plugins, plugin]}}));
  await page.route('**/api/plugins/vpn_core/**', route => {
    const endpoint = new URL(route.request().url()).pathname.split('/vpn_core/')[1];
    if (endpoint.startsWith('assets/')) {
      const file = path.resolve(__dirname, '../../../plugins/vpn_core/ui', endpoint.slice('assets/'.length));
      return route.fulfill({contentType:file.endsWith('.css')?'text/css':file.endsWith('.js')?'application/javascript':'text/html; charset=utf-8', body:fs.readFileSync(file, 'utf8')});
    }
    if (endpoint === 'resources/profiles') return route.fulfill({json:{records:[{key:'home', data:profile, enabled:true}]}});
    if (endpoint === 'resources/status') return route.fulfill({json:{records:[{key:'home', data:{phase:'applied'}}]}});
    // The runtime's Chinese message is only a fallback: the page localizes the reason code.
    if (endpoint === 'actions/health_status') return route.fulfill({json:{result:{items:[{key:'home', settings:{enabled:false}, state:'unhealthy',
      result:{reason:'http_status', status_code:503, message:'检测目标返回 HTTP 503', latency_ms:12, checked_at:Date.now(), consecutive_failures:2}}]}}});
    if (endpoint === 'actions/core_status') return route.fulfill({json:{result:{versions:[]}}});
    if (endpoint === 'actions/steering_get') return route.fulfill({json:{result:{plan:{interfaces:['br-lan'], bypass:[], rules:[{id:'r1', match:'mac', value:'aa:bb:cc:dd:ee:ff', action:'exit', exit:'home', ipv6:'block', enabled:true, group:1}]},
      exits:[{key:'home', egress_id:64001, interface:'veerwg1'}], targets:[{egress_id:64001, record_key:'home', status:'pending', bytes_in:0, bytes_out:0, active_flows:0}],
      interfaces:[{name:'br-lan', kind:'bridge', up:true}], missing:['lan9'], unsteered:['tap300', 'tap301'], active:true, steer_interfaces:['br-lan']}}});
    if (endpoint === 'actions/steering_stats') return route.fulfill({json:{result:{flow_cache:'new_flows', rules:[], targets:[{egress_id:64001, record_key:'home', status:'up', bytes_in:100, bytes_out:4096, active_flows:2}], at:Date.now()}}});
    return route.fulfill({status:404, json:{error:'unknown fixture'}});
  });
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await navigatePage(page, 'plugin-vpn');
  const frame = page.frameLocator('#tab-plugin-vpn .plugin-page-frame');
  const header = page.locator('#tab-plugin-vpn .plugin-header-actions');
  // Hidden panels count too: they keep their text when shown later.
  const chinese = () => frame.locator('body').evaluate((body) => {
    const cjk = /[㐀-鿿＀-￯]/, found = [];
    body.querySelectorAll('*').forEach((el) => {
      if (el.closest('script, style')) return;
      ['aria-label', 'placeholder', 'title'].forEach((attr) => { if (cjk.test(el.getAttribute(attr) || '')) found.push(el.tagName + '@' + attr + ': ' + el.getAttribute(attr)); });
      el.childNodes.forEach((child) => { if (child.nodeType === Node.TEXT_NODE && cjk.test(child.textContent)) found.push(el.tagName + ': ' + child.textContent.trim()); });
    });
    return found;
  });

  await expect(frame.locator('.vpn-outlet')).toContainText('The check target returned HTTP 503 · 2 consecutive failures');
  await expect(header.getByRole('button', {name:'New outlet', exact:true})).toBeVisible();
  expect(await chinese()).toEqual([]);
  await frame.getByRole('button', {name:'Edit', exact:true}).click();
  await frame.getByLabel('Local WireGuard address', {exact:true}).fill('10.77.0.9/32');
  await frame.getByText('Advanced settings and JSON', {exact:true}).click();
  await expect(frame.locator('.vpn-editor h2')).toHaveText('Edit outlet · home');
  expect(await chinese()).toEqual([]);
  await expectNoPageOverflow(page);
  expect(await frame.locator('body').evaluate(el => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
  await page.screenshot({path:testInfo.outputPath('vpn-editor-en.png'), fullPage:true});

  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  await expect(frame.locator('.vpn-editor h2')).toHaveText('编辑出口 · home');
  await expect(frame.getByLabel('本机 WireGuard 地址', {exact:true})).toHaveValue('10.77.0.9/32');
  await expect(frame.getByLabel('出口位置', {exact:true})).toBeVisible();
  await expect(frame.locator('.vpn-outlet')).toContainText('检测目标返回 HTTP 503 · 连续失败 2 次');
  await expect(header.getByRole('button', {name:'新建出口', exact:true})).toBeVisible();

  await page.evaluate(() => window.VeerApp.setLocale('en-US'));
  await expect(frame.getByLabel('Local WireGuard address', {exact:true})).toHaveValue('10.77.0.9/32');
  await expect(header.getByRole('button', {name:'Refresh outlets', exact:true})).toBeVisible();
  expect(await chinese()).toEqual([]);
  await frame.getByRole('tab', {name:'Cores', exact:true}).click();
  await expect(frame.locator('.vpn-core-version')).toHaveText('Not installed');
  await expect(frame.locator('.vpn-status-line')).toHaveText('No version is installed yet. Install an official release online, or upload a local core file.');
  expect(await chinese()).toEqual([]);
  await expectNoPageOverflow(page);
  await expectReadableThemes(page, frame.locator('body'));
  await page.screenshot({path:testInfo.outputPath('vpn-cores-en.png'), fullPage:true});
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  await expect(frame.locator('.vpn-core-version')).toHaveText('尚未安装');
  await expect(frame.getByRole('tab', {name:'核心管理', exact:true})).toBeVisible();

  // The new panels speak English too: server role, listeners, steering and the egress target.
  await page.evaluate(() => window.VeerApp.setLocale('en-US'));
  await frame.getByRole('tab', {name:/^Outlets/}).click();
  await expect(frame.locator('.vpn-state-target')).toHaveText('Egress targetPending0 active flows');
  // An applied exit changes its role only after a teardown: the other roles are off and the editor says why.
  await expect(frame.getByRole('button', {name:'WireGuard server', exact:true})).toBeDisabled();
  await expect(frame.locator('.vpn-type-lock')).toContainText('tear it down');
  await header.getByRole('button', {name:'New outlet', exact:true}).click();
  await page.locator('#confirmSubmitBtn').click();
  await frame.getByRole('button', {name:'WireGuard server', exact:true}).click();
  await expect(frame.getByLabel('Listen port (UDP)', {exact:true})).toHaveValue('51820');
  expect(await chinese()).toEqual([]);
  // Only defaults so far: another type replaces them without asking.
  await frame.getByRole('button', {name:'Mihomo', exact:true}).click();
  await expect(page.locator('#confirmMessage')).toBeHidden();
  await frame.getByRole('button', {name:'Add listener', exact:true}).click();
  await frame.locator('.vpn-inbound').getByLabel('Protocol', {exact:true}).selectOption('trojan');
  await expect(frame.locator('.vpn-inbound')).toContainText('Server name (SNI)');
  expect(await chinese()).toEqual([]);
  await clickFar(frame.getByRole('tab', {name:'Steering', exact:true}));
  await expect(frame.locator('.vpn-flow').first()).toContainText('These interfaces do not exist: lan9');
  await expect(frame.locator('.vpn-flow').first()).toContainText('devices without a rule of their own use the default uplink: tap300, tap301');
  await expect(frame.locator('.vpn-stats th').nth(2)).toHaveText('Sent');
  await expect(frame.locator('.vpn-stats tbody td').nth(2)).toHaveText('100 B');
  expect(await chinese()).toEqual([]);
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  await expect(frame.locator('.vpn-stats th').nth(2)).toHaveText('发出');
  await expect(frame.locator('.vpn-stats tbody td').nth(2)).toHaveText('100 B');
  await expect(frame.locator('.vpn-inbound')).toContainText('服务器名（SNI）');
});

// Plugins are installed on the host (veer plugin); the panel has no
// installation controls, even for a catalog that says remote installs are on.
test('the panel has no plugin installation controls and plugin pages stay accessible', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await navigatePage(page, 'plugins');
  await expect(page.locator('#addPluginBtn')).toHaveCount(0);
  await expect(page.locator('#applyPluginUpdateBtn')).toHaveCount(0);
  await expect(page.locator('#managePluginsAdvancedBtn')).toBeVisible();
  await page.locator('#managePluginsAdvancedBtn').click();
  await expect(page.locator('#pluginManagerNav')).not.toContainText(/Add Plugin|添加插件/);
  await expect(page.locator('#pluginManagerBody')).not.toContainText(/Publishers|发布者/);
  await page.locator('#closePluginManagerBtn').click();
  await navigatePage(page, 'plugin-firewall');
  await expect(page.frameLocator('#tab-plugin-firewall .plugin-page-frame').locator('h1')).toHaveText('Firewall fixture');

  await page.route('**/api/plugins', async (route) => {
    const catalog = JSON.parse(JSON.stringify(pluginCatalog));
    catalog.runtime.remote_install_enabled = true;
    catalog.runtime.exec_enabled = false;
    await route.fulfill({status: 200, contentType: 'application/json', body: JSON.stringify(catalog)});
  });
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await navigatePage(page, 'plugins');
  await page.locator('#managePluginsAdvancedBtn').click();
  await expect(page.locator('#pluginManagerModal')).toBeVisible();
  await expect(page.locator('#pluginManagerBody input[type="file"]')).toHaveCount(0);
  await expect(page.locator('#pluginManagerNav')).not.toContainText(/Add Plugin|添加插件/);
  await expect(page.locator('#pluginManagerBody')).not.toContainText(/Publishers|发布者|Repositories|插件源/);
  await page.locator('#closePluginManagerBtn').click();
  await page.unroute('**/api/plugins');
});

test('a page of the advanced plugin management has a way back to the overview', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.route('**/api/plugin-audit?**', (route) => route.fulfill({ json: [] }));
  await page.route('**/api/plugin-event-dead-letters**', (route) => route.fulfill({ json: [] }));
  await page.route('**/api/plugin-secrets**', (route) => route.fulfill({ json: [] }));
  await navigatePage(page, 'plugins');
  await page.locator('#managePluginsAdvancedBtn').click();
  const nav = page.locator('#pluginManagerNav');
  const title = page.locator('#pluginManagerTitle');
  const text = (key) => page.evaluate((name) => window.VeerApp.t(name), key);
  const entries = page.locator('#pluginManagerBody .plugin-manager-menu-item');
  await expect(entries).toHaveCount(3);
  await expect(nav).toBeHidden();
  const overview = await text('plugins.manager.advanced');
  const back = nav.getByRole('button', { name: await text('plugins.manager.back'), exact: true });
  for (const [view, key] of [['secrets', 'plugins.secrets.title'], ['audit', 'plugins.audit.title'], ['dead-letters', 'plugins.deadLetters.title']]) {
    const entry = page.locator('[data-manager-view="' + view + '"]');
    await entry.click();
    await expect(title).toHaveText(await text(key));
    await expect(nav.getByRole('button')).toHaveCount(1);
    await expect(back).toBeFocused();
    await back.click();
    await expect(title).toHaveText(overview);
    await expect(nav).toBeHidden();
    // Back where one left off, for the keyboard too.
    await expect(entry).toBeFocused();
  }
  await expectNoPageOverflow(page);
  await page.locator('#closePluginManagerBtn').click();
});

test('Patchbay resource lists, drawers, filtering and hash navigation work without losing edits', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const rules = [
    { id: 1, remark: 'web-production', in_interface: 'eth0', in_ip: '203.0.113.10', in_port: 443, out_interface: 'br0', out_ip: '10.0.0.12', out_port: 8443, protocol: 'tcp', enabled: true, status: 'running' },
    { id: 2, remark: 'ipv6-monitoring', in_interface: 'eth0', in_ip: '2001:db8:1234:abcd:1111:2222:3333:4444', in_port: 19999, out_interface: 'br0', out_ip: '2001:db8:ffff:abcd:aaaa:bbbb:cccc:dddd', out_port: 19999, protocol: 'tcp', enabled: false, status: 'stopped' },
    { id: 3, remark: 'mail-service', in_interface: 'eth0', in_ip: '203.0.113.10', in_port: 587, out_interface: 'br0', out_ip: '10.0.0.25', out_port: 587, protocol: 'tcp', enabled: true, status: 'error', runtime_error: 'Port 587 is already in use' }
  ];
  const writes = [];
  await page.route('**/api/interfaces', (route) => route.fulfill({ json: [{ name: 'eth0', addrs: ['203.0.113.10'] }, { name: 'br0', addrs: ['10.0.0.1'] }] }));
  await page.route('**/api/rules/validate', (route) => route.fulfill({ json: { valid: true, ...route.request().postDataJSON() } }));
  await page.route('**/api/rules', (route) => {
    if (route.request().method() === 'PUT') {
      const payload = route.request().postDataJSON();
      writes.push(payload);
      Object.assign(rules.find((rule) => rule.id === payload.id), payload);
      return route.fulfill({ json: payload });
    }
    return route.fulfill({ json: rules });
  });
  await page.evaluate(async () => { await window.VeerApp.loadInterfaces(); await window.VeerApp.loadRules(); window.VeerApp.stopPolling(); });
  await expect(page.locator('#rulesBody tr')).toHaveCount(3);
  await expect(page.locator('#ruleForm')).toBeHidden();
  await expect(page.locator('#rulesBody .patch-route')).toHaveCount(3);
  await expect(page.locator('#rulesBody')).toContainText('Port 587 is already in use');
  await expectNoPageOverflow(page);
  // Nothing filtered: no line says so, and no empty line is kept for it.
  await expect(page.locator('#tab-rules .table-meta-row')).toBeHidden();
  await page.screenshot({ path: testInfo.outputPath('patchbay-list-light.png'), fullPage: true });
  await page.evaluate(() => window.VeerApp.setTheme('dark'));
  expect(await contrastIssues(page.locator('body'))).toEqual([]);
  await page.screenshot({ path: testInfo.outputPath('patchbay-list-dark.png'), fullPage: true });
  await page.locator('#rulesBody .action-dropdown-trigger').first().click();
  expect(await contrastIssues(page.locator('body'))).toEqual([]);
  await page.keyboard.press('Escape');
  await page.locator('#tab-rules .status-chip').last().click();
  await expect(page.locator('#rulesBody tr')).toHaveCount(1);
  await expect(page.locator('#rulesBody')).toContainText('ipv6-monitoring');
  await page.locator('#tab-rules .status-chip').first().click();
  await page.locator('#rulesBody tr').first().locator('.quick-edit').click();
  await expect(page.locator('#resourceDrawer')).toBeVisible();
  await expect(page.locator('#ruleRemark')).toHaveValue('web-production');
  await expect(page.locator('#mainContent')).toHaveAttribute('inert', '');
  await page.locator('#ruleRemark').fill('web-updated');
  await page.keyboard.press('Escape');
  await expect(page.locator('#confirmModal')).toBeVisible();
  await page.locator('#confirmCancelBtn').click();
  await expect(page.locator('#ruleRemark')).toHaveValue('web-updated');
  // The transparent-source warning is a quiet notice with a close cross; closed, the
  // same warning stays away while the form re-checks it, and comes back on a new one.
  await page.evaluate(() => document.querySelectorAll('#resourceDrawer details').forEach((el) => { el.open = true; }));
  const transparent = page.locator('#ruleTransparent');
  const transparentWarning = page.locator('#ruleTransparentWarning');
  await expect(transparentWarning).toBeHidden();
  await transparent.check();
  await expect(transparentWarning).toBeVisible();
  await expect(transparentWarning).toHaveAttribute('data-tone', 'info');
  await expect(transparentWarning.locator('.ui-notice-body')).not.toHaveText('');
  await expectReadableThemes(page, page.locator('#resourceDrawer'));
  await transparentWarning.getByRole('button', { name: /关闭提示|Dismiss/ }).click();
  await expect(transparentWarning).toBeHidden();
  await transparent.uncheck();
  await transparent.check();
  await expect(transparentWarning).toBeHidden();
  await page.locator('#outIP').fill('198.51.100.7');
  await expect(transparentWarning).toBeVisible();
  await expect(transparentWarning).toHaveAttribute('data-tone', 'warn');
  await page.locator('#outIP').fill('10.0.0.12');
  await transparent.uncheck();
  await expect(transparentWarning).toBeHidden();
  await page.screenshot({ path: testInfo.outputPath('patchbay-edit-drawer.png'), fullPage: true });
  await page.locator('#ruleSubmitBtn').click();
  await expect(page.locator('#resourceDrawer')).toBeHidden();
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ id: 1, remark: 'web-updated', in_port: 443, out_port: 8443 });
  await expect(page.locator('#rulesBody')).toContainText('web-updated');
  await navigatePage(page, 'sites');
  await expect(page).toHaveURL(/#sites$/);
  await page.goBack();
  await expect(page.locator('#tab-rules')).toBeVisible();
  await page.keyboard.press('Control+k');
  await page.locator('#commandSearch').fill('web-updated');
  await expect(page.locator('#commandResults [role="option"]')).toHaveCount(1);
  await page.keyboard.press('Enter');
  await expect(page.locator('#ruleRemark')).toHaveValue('web-updated');
  await page.locator('#closeResourceDrawer').click();
  await expect(page.locator('#resourceDrawer')).toBeHidden();
  expect(writes).toHaveLength(1);
  await expectNoPageOverflow(page);
});

test.afterEach(async ({ page }) => {
  expect(browserErrors.get(page) || [], 'browser console and page errors').toEqual([]);
});

test('Patchbay preserves every resource editor and isolates network leases and devices', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.evaluate(() => {
    const app = window.VeerApp;
    app.stopPolling();
    app.hostSummary = { name: 'router-lab', os: 'linux', arch: 'amd64', kernel_release: '6.8-test', uptime_seconds: 90000 };
    app.state.sites.data = [{ id: 11, domain: 'example.test', listen_ip: '203.0.113.10', backend_ip: '10.0.0.2', backend_http_port: 0, backend_https_port: 8443, enabled: true }];
    app.state.ranges.data = [{ id: 12, in_ip: '203.0.113.10', start_port: 8000, end_port: 8010, out_ip: '10.0.0.2', out_start_port: 9000, protocol: 'udp', enabled: true }];
    app.state.managedNetworks.data = [{ id: 13, name: 'lan-one', bridge: 'br0', bridge_mode: 'existing', ipv4_cidr: '10.0.0.1/24', enabled: true }, { id: 14, name: 'lan-two', bridge: 'br1', bridge_mode: 'existing', ipv4_cidr: '10.1.0.1/24', enabled: true }];
    app.state.egressNATs.data = [{ id: 15, parent_interface: 'br0', child_interface: 'tap100', out_interface: 'eth0', out_source_ip: '203.0.113.10', enabled: true }];
    app.state.ipv6Assignments.data = [{ id: 16, parent_interface: 'eth0', target_interface: 'br0', parent_prefix: '2001:db8::/48', assigned_prefix: '2001:db8:0:1::/64', enabled: true }];
    app.state.managedNetworkReservations.data = [{ id: 21, managed_network_id: 13, mac_address: '02:00:00:00:00:01', ipv4_address: '10.0.0.11', remark: 'only-first-network' }, { id: 22, managed_network_id: 14, mac_address: '02:00:00:00:00:02', ipv4_address: '10.1.0.12', remark: 'only-second-network' }];
    app.state.managedNetworkReservationCandidates.data = [{ managed_network_id: 13, child_interface: 'tap100', mac_address: '02:00:00:00:00:03', suggested_ipv4: '10.0.0.13', status: 'ready' }, { managed_network_id: 14, child_interface: 'tap200', mac_address: '02:00:00:00:00:04', suggested_ipv4: '10.1.0.14', status: 'ready' }];
    app.patchbay.configs.forEach((cfg) => app[cfg.render]());
    app.refreshManagedNetworkReservationNetworkOptions();
  });
  const snapshots = await page.evaluate(() => {
    const app = window.VeerApp;
    return Object.fromEntries([['sites','sites'], ['ranges','ranges'], ['managed-networks','managedNetworks'], ['egress-nats','egressNATs'], ['ipv6-assignments','ipv6Assignments'], ['managed-network-reservations','managedNetworkReservations'], ['managed-network-reservation-candidates','managedNetworkReservationCandidates']].map(([endpoint, state]) => [endpoint, app.state[state].data]));
  });
  for (const [endpoint, data] of Object.entries(snapshots)) await page.route('**/api/' + endpoint, (route) => route.fulfill({ json: data }));
  for (const [tab, form] of [['sites','site'], ['ranges','range'], ['managed-networks','managedNetwork'], ['egress-nats','egressNAT'], ['ipv6-assignments','ipv6Assignment']]) {
    await navigatePage(page, tab);
    await page.locator('#tab-' + tab + ' .quick-edit').first().click();
    await expect(page.locator('#' + form + 'Form')).toBeVisible();
    await expect(page.locator('#' + form + 'SubmitBtn')).toBeVisible();
    for (const theme of ['light', 'dark']) {
      await page.evaluate((theme) => window.VeerApp.setTheme(theme), theme);
      expect(await contrastIssues(page.locator('#resourceDrawer')), form + ' ' + theme).toEqual([]);
      if (theme === 'dark') expect(await brightDarkSurfaces(page.locator('#resourceDrawer'))).toEqual([]);
    }
    if (tab === 'sites') {
      await expect(page.locator('#siteBackendHTTP')).toHaveValue('0');
      await expect(page.locator('#siteBackendHTTP').locator('xpath=ancestor::fieldset')).toBeVisible();
      await expect(page.locator('#resourceDrawer .drawer-preview:visible')).toContainText('8443');
      await expect(page.locator('#resourceDrawer .drawer-preview:visible')).not.toContainText('80 / 8443');
    }
    await expectNoPageOverflow(page);
    await page.locator('#closeResourceDrawer').click();
    await expect(page.locator('#resourceDrawer')).toBeHidden();
  }
  await navigatePage(page, 'managed-networks');
  await page.getByRole('button', { name: 'lan-one', exact: true }).click();
  await page.locator('#networkDetail-tab-leases').click();
  await expect(page.locator('#managedNetworkReservationsBody')).toContainText('only-first-network');
  await expect(page.locator('#managedNetworkReservationsBody')).not.toContainText('only-second-network');
  await page.locator('#addNetworkReservationBtn').click();
  await expect(page.locator('#managedNetworkReservationManagedNetworkId')).toHaveValue('13');
  await page.locator('#closeResourceDrawer').click();
  await page.locator('#networkDetail-tab-devices').click();
  await expect(page.locator('#managedNetworkReservationCandidatesBody')).toContainText('tap100');
  await expect(page.locator('#managedNetworkReservationCandidatesBody')).not.toContainText('tap200');
  await page.screenshot({ path: testInfo.outputPath('network-detail.png'), fullPage: true });
  await expectNoPageOverflow(page);
});

test('bundled plugin pages share host actions and themes at desktop and 375px', async ({ page }, testInfo) => {
  test.slow();
  const plugins = ['router_wizard', 'wan_core', 'lan_core', 'pppoe_client', 'vtolocal', 'packet_observer', 'dns_core', 'qos', 'multiwan', 'ddns', 'upnp'].map((id) => {
    const root = path.resolve(__dirname, '../../../plugins', id);
    const manifest = JSON.parse(fs.readFileSync(path.join(root, 'plugin.json'), 'utf8'));
    const ui = manifest.control.register.ui;
    return { ...manifest, status: 'active', enabled: true, ui, resources: ui.resources.map((entry) => ({ id: entry.resource, methods: entry.methods })), actions: manifest.control.register.actions, control: { ...manifest.control, resource_access: ui.resource_access }, asset_base_path: '/api/plugins/' + id + '/assets/', runtime: { mode: 'control' } };
  });
  await openDashboard(page, testInfo);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins } }));
  await page.route('**/api/plugins/*/**', (route) => {
    const url = new URL(route.request().url());
    const parts = url.pathname.split('/');
    if (parts[4] === 'assets') {
      const file = path.resolve(__dirname, '../../../plugins', parts[3], 'ui', ...parts.slice(5));
      return route.fulfill({ contentType: file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html; charset=utf-8', body: fs.readFileSync(file, 'utf8') });
    }
    return route.fulfill({ json: parts.length > 6 ? { key: parts[6], data: {}, enabled: true } : { records: [], result: {}, status: 'completed' } });
  });
  await page.evaluate(async () => { await window.VeerApp.loadPlugins(); window.VeerApp.stopPolling(); });
  for (const plugin of plugins) {
    const tab = 'plugin-' + plugin.ui.page;
    await navigatePage(page, tab);
    const panel = page.locator('#tab-' + tab);
    const iframe = page.frameLocator('#tab-' + tab + ' iframe');
    await expect(iframe.locator('main')).toBeVisible();
    await expect(iframe.locator('h1')).toHaveCount(0);
    await expect(panel.locator('.plugin-header-actions .primary-button')).toHaveCount(1);
    await expect.poll(() => iframe.locator('body').evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
    await expectNoPageOverflow(page);
    for (const theme of ['dark', 'light']) {
      await page.evaluate((theme) => window.VeerApp.setTheme(theme), theme);
      await expect(iframe.locator('html')).toHaveAttribute('data-theme', theme);
      expect(await contrastIssues(iframe.locator('body')), plugin.id + ' ' + theme).toEqual([]);
      if (theme === 'dark') expect(await brightDarkSurfaces(iframe.locator('body')), plugin.id).toEqual([]);
      await page.screenshot({ path: testInfo.outputPath(plugin.id + '-' + theme + '.png'), fullPage: true });
    }
  }
  await page.setViewportSize({ width: page.viewportSize().width, height: 430 });
  if (page.viewportSize().width < 860) await page.locator('#sidebarToggle').click();
  await expect(page.locator('#themeMenuButton')).toBeInViewport();
  await expect(page.locator('#logoutBtn')).toBeInViewport();
  await expect(page.locator('.sidebar-brand')).toBeInViewport();
  expect(await page.locator('.sidebar nav').evaluate((nav) => nav.scrollHeight > nav.clientHeight)).toBe(true);
  await page.screenshot({ path: testInfo.outputPath('sidebar-short.png'), fullPage: true });
});

test('LAN traffic card totals the member ports and starts over when the port set changes', async ({ page }, testInfo) => {
  const manifest = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../plugins/lan_core/plugin.json'), 'utf8'));
  const ui = manifest.control.register.ui;
  const plugin = { ...manifest, status: 'active', enabled: true, ui, resources: ui.resources.map((entry) => ({ id: entry.resource, methods: entry.methods })), actions: manifest.control.register.actions, control: { ...manifest.control, resource_access: ui.resource_access }, asset_base_path: '/api/plugins/lan_core/assets/', runtime: { mode: 'control' } };
  // Each answer is 5 s after the one before and every port has moved on at
  // its own rate, so it does not matter how often the page asks. The bridge
  // device stands still: the dataplane takes packets from the ports and
  // sends to them without it.
  const KiB = 1024;
  const start = { lanp0: [1024 * KiB, 30720 * KiB], lanp1: [512 * KiB, 2048 * KiB], tap100: [7 * 1024 * 1024 * KiB, 9 * 1024 * 1024 * KiB] };
  const rate = { lanp0: [256 * KiB, 1536 * KiB], lanp1: [128 * KiB, 256 * KiB], tap100: [0, 1024 * KiB] };
  const link = (name, rx, tx) => ({ name, ifindex: 1, up: true, oper_state: 'up', statistics: { rx_packets: Math.floor(rx / 1000), tx_packets: Math.floor(tx / 1000), rx_bytes: rx, tx_bytes: tx, rx_errors: 0, tx_errors: 0, rx_dropped: 0, tx_dropped: 0 } });
  const members = ['lanp0', 'lanp1'];
  let asked = 0;
  let last = null;
  const trafficStats = () => {
    const tick = asked++;
    const ports = members.map((name) => link(name, start[name][0] + tick * 5 * rate[name][0], start[name][1] + tick * 5 * rate[name][1]));
    const statistics = {};
    for (const field of Object.keys(ports[0].statistics)) statistics[field] = ports.reduce((sum, port) => sum + port.statistics[field], 0);
    last = { available: true, profile_key: 'default', sampled_at_ms: 1700000000000 + tick * 5000, counter_scope: 'linux_link', bridge: link('br-lan', 4096, 8192), ports, total: { scope: 'member_ports', ports: members.slice(), statistics } };
    return last;
  };
  const bytes = (value) => {
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let index = 0;
    while (value >= 1024 && index < units.length - 1) { value /= 1024; index++; }
    return value.toFixed(index === 0 || value >= 100 ? 0 : (value >= 10 ? 1 : 2)) + ' ' + units[index];
  };
  await openDashboard(page, testInfo);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins: [plugin] } }));
  await page.route('**/api/plugins/*/**', (route) => {
    const parts = new URL(route.request().url()).pathname.split('/');
    if (parts[4] === 'assets') return route.fulfill({ contentType: 'text/html; charset=utf-8', body: fs.readFileSync(path.resolve(__dirname, '../../../plugins', parts[3], 'ui', ...parts.slice(5)), 'utf8') });
    if (parts[4] === 'actions' && parts[5] === 'traffic_stats') return route.fulfill({ json: { result: trafficStats(), status: 'completed' } });
    const profile = { key: 'default', data: { lan_id: 'default', bridge: 'br-lan', ports: ['lanp0', 'lanp1'], addresses: ['192.168.50.1/24'] }, enabled: true };
    if (parts.length > 6) return route.fulfill({ json: parts[5] === 'profiles' ? profile : { key: parts[6], data: {}, enabled: true } });
    return route.fulfill({ json: { records: parts[3] === 'lan_core' && parts[5] === 'profiles' ? [profile] : [], result: {}, status: 'completed' } });
  });
  await page.evaluate(async () => { await window.VeerApp.loadPlugins(); window.VeerApp.stopPolling(); });
  await navigatePage(page, 'plugin-lan');
  const iframe = page.frameLocator('#tab-plugin-lan iframe');
  await expect(iframe.locator('main')).toBeVisible();
  const tile = (label) => iframe.locator('.veer-stat', { hasText: label }).locator('span').nth(1);
  const upload = tile(/（RX）|\(RX\)/);
  const download = tile(/（TX）|\(TX\)/);
  const sent = tile(/累计发送|Transmitted/);
  const shown = () => expect.poll(async () => (await sent.textContent()) === bytes(last.total.statistics.tx_bytes)).toBe(true);
  await expect.poll(() => asked).toBeGreaterThan(0);
  await shown();
  // From here the page samples only when the test says so: its 5 s timer
  // skips a hidden document, and becoming visible is what makes it ask.
  const body = iframe.locator('body');
  await body.evaluate(() => Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (window.__lanShown ? 'visible' : 'hidden') }));
  const sample = async () => {
    const before = asked;
    await body.evaluate(() => { window.__lanShown = true; document.dispatchEvent(new Event('visibilitychange')); window.__lanShown = false; });
    await expect.poll(() => asked).toBeGreaterThan(before);
    await shown();
  };
  await sample();
  await sample();
  // 256 + 128 KiB/s up and 1536 + 256 KiB/s down: neither is one port's
  // rate, and the bridge's would be 0 B/s.
  await expect(upload).toHaveText('384 KiB/s');
  await expect(download).toHaveText('1.75 MiB/s');
  await expect(tile(/累计接收|Received/)).toHaveText(bytes(last.total.statistics.rx_bytes));
  await expect(iframe.locator('.lan-traffic-table tbody tr')).toHaveCount(2);

  // A port that joins brings counters of gigabytes with it. They are no
  // traffic of the last 5 s: the total starts a new series.
  members.push('tap100');
  await sample();
  await expect(sent).toHaveText(/GiB$/);
  await expect(upload).toHaveText('—');
  await expect(download).toHaveText('—');
  await expect(iframe.locator('.lan-traffic-table tbody tr')).toHaveCount(3);
  await sample();
  await expect(upload).toHaveText('384 KiB/s');
  await expect(download).toHaveText('2.75 MiB/s');
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('lan-traffic.png'), fullPage: true });
});

test('LAN page offers this router as DNS only where DNS Core serves the bridge and shows the local DNS state', async ({ page }, testInfo) => {
  const manifest = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../../plugins/lan_core/plugin.json'), 'utf8'));
  const ui = manifest.control.register.ui;
  const plugin = { ...manifest, status: 'active', enabled: true, ui, resources: ui.resources.map((entry) => ({ id: entry.resource, methods: entry.methods })), actions: manifest.control.register.actions, control: { ...manifest.control, resource_access: ui.resource_access }, asset_base_path: '/api/plugins/lan_core/assets/', runtime: { mode: 'control' } };
  // What dns_local_status answers for br-lan; the other bridges are not served.
  const unlisted = (name) => ({ available: false, managed: false, bound: false, code: 'not_listed', reason: name + " is not one of DNS Core's listen interfaces.", ipv4: [], ipv6: [] });
  let served = unlisted('br-lan');
  const profile = { key: 'default', enabled: true, data: { lan_id: 'default', bridge: 'br-lan', ports: ['lanp0'], addresses: ['192.168.50.1/24'], dhcpv4_enabled: true, dns_mode: 'auto', dns_servers: [] } };
  const wanDNS = { mode: 'auto', source: 'wan_core', servers: ['10.0.0.53', '2001:db8:53::53'] };
  const status = { key: 'default', enabled: true, data: { phase: 'applied', lan_id: 'default', bridge: 'br-lan', bridge_addresses: ['192.168.50.1/24'], dns: wanDNS } };
  // The local state the next apply_network reports.
  let localAfterApply = { state: 'active', code: '', reason: '', ipv4: ['192.168.50.1'], ipv6: ['2001:db8:60::1'], backup: false, pending_since_ms: null };
  const asked = [];
  const applied = [];
  const saved = [];
  await openDashboard(page, testInfo);
  await countPluginFrameRequests(page);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins: [plugin] } }));
  await page.route('**/api/plugins/*/**', (route) => {
    const request = route.request();
    const parts = new URL(request.url()).pathname.split('/').map(decodeURIComponent);
    if (parts[4] === 'assets') return route.fulfill({ contentType: 'text/html; charset=utf-8', body: fs.readFileSync(path.resolve(__dirname, '../../../plugins', parts[3], 'ui', ...parts.slice(5)), 'utf8') });
    if (parts[4] === 'actions') {
      const payload = (request.postDataJSON() || {}).payload || {};
      if (parts[5] === 'dns_local_status') {
        asked.push(payload);
        const bridges = {};
        for (const name of payload.bridges || [payload.bridge]) bridges[name] = name === 'br-lan' ? served : unlisted(name);
        return route.fulfill({ json: { result: { provider: true, state: 'running', bridges }, status: 'completed' } });
      }
      if (parts[5] === 'apply_network') {
        applied.push(payload);
        profile.data = { ...payload };
        status.data.dns = payload.dns_mode === 'local'
          ? { mode: 'local', source: localAfterApply.state === 'fallback' ? 'wan_core' : 'dns_core', servers: localAfterApply.state === 'fallback' ? wanDNS.servers : localAfterApply.ipv4.concat(localAfterApply.ipv6), local: localAfterApply }
          : wanDNS;
        return route.fulfill({ json: { result: {}, status: 'completed' } });
      }
      return route.fulfill({ json: { result: { available: false }, status: 'completed' } });
    }
    if (request.method() === 'PUT' || request.method() === 'POST') {
      const body = request.postDataJSON();
      saved.push(body.data);
      profile.data = { ...body.data };
      return route.fulfill({ json: { key: 'default', data: profile.data, enabled: true } });
    }
    if (parts.length > 6) return route.fulfill({ json: parts[5] === 'profiles' ? profile : (parts[5] === 'status' ? status : { key: parts[6], data: {}, enabled: true }) });
    const list = parts[3] !== 'lan_core' ? [] : (parts[5] === 'profiles' ? [profile] : (parts[5] === 'status' ? [status] : []));
    return route.fulfill({ json: { records: list, result: {}, status: 'completed' } });
  });
  await page.evaluate(async () => { await window.VeerApp.loadPlugins(); window.VeerApp.stopPolling(); });
  await navigatePage(page, 'plugin-lan');
  const iframe = page.frameLocator('#tab-plugin-lan iframe');
  await expect(iframe.locator('main')).toBeVisible();
  const dnsMode = iframe.locator('.lan-service-section select');
  const option = dnsMode.locator('option[value="local"]');
  const note = iframe.locator('.lan-dns-note');
  const cardButton = iframe.locator('.lan-dns-local-button');

  // DNS Core does not listen on br-lan: the option is off, the form and the
  // card say why and where to fix it.
  await expect.poll(() => asked.length).toBeGreaterThan(0);
  expect(asked[0].bridges).toContain('br-lan');
  await expect(option).toHaveJSProperty('disabled', true);
  await expect(note).toContainText(/br-lan/);
  await expect(note).toContainText(/DNS 页|DNS page/);
  await expect(cardButton).toBeDisabled();
  await expect(iframe.locator('.lan-dns-local-row')).toContainText(/br-lan/);

  // A bridge name typed into the form is asked about once it settles.
  const before = asked.length;
  const bridgeInput = iframe.locator('input[placeholder="br-lan"]');
  await bridgeInput.fill('br-guest');
  await expect.poll(() => asked.length).toBe(before + 1);
  expect(asked[asked.length - 1].bridges).toEqual(['br-guest', 'br-lan']);
  await expect(note).toContainText(/br-guest/);

  // Once it does, the option can be picked, with the backup switch and the
  // notes on renewal and bypassing.
  served = { available: true, managed: true, bound: true, code: '', reason: '', ipv4: ['192.168.50.1'], ipv6: ['2001:db8:60::1'] };
  await bridgeInput.fill('br-lan');
  await expect(option).toHaveJSProperty('disabled', false);
  await expect(cardButton).toBeEnabled();
  await dnsMode.selectOption('local');
  const backup = iframe.locator('.lan-check-field', { hasText: /同时下发上游 DNS 作为备用|upstream DNS as a backup/ });
  await expect(backup).toBeVisible();
  await expect(note).toContainText(/续租|renew/);
  await backup.locator('input').check();
  await expect(note).toContainText(/绕过|拦截和本地名称|blocking and local names/);
  await pacePluginFrameRequests(page);
  const header = page.locator('#tab-plugin-lan .plugin-header-actions button');
  // A stored profile is applied by the plugin on its own, so the page only applies.
  await expect(header).toHaveCount(1);
  await expect(iframe.getByRole('button', { name: /保存配置|Save Profile/ })).toHaveCount(0);

  // Back to auto in the form; the card button applies local in one click.
  await dnsMode.selectOption('auto');
  await expect(backup).toBeHidden();
  await pacePluginFrameRequests(page);
  await cardButton.click();
  await expect.poll(() => applied.length).toBe(1);
  expect(applied[0].dns_mode).toBe('local');
  expect(applied[0].dns_local_backup).toBe(true);
  expect(applied[0].bridge).toBe('br-lan');
  expect(saved).toEqual([]);
  const card = iframe.locator('.lan-output-card').first();
  await expect(card.locator('.lan-dns-local-stat')).toContainText(/生效中|Active/);
  await expect(card).toContainText('2001:db8:60::1');
  await expect(cardButton).toHaveCount(0);
  await expect(dnsMode).toHaveValue('local');

  // The other two states, as the plugin reports them.
  for (const [state, label, reason] of [
    ['pending', /等待 DNS Core|Waiting for DNS Core/, 'Waiting for DNS Core to listen on 192.168.50.1 port 53 on br-lan.'],
    ['fallback', /已退回上游|Fell back to upstream/, 'DNS Core is not listening on 192.168.50.1 port 53 on br-lan after 30 s: bind: address already in use.']
  ]) {
    localAfterApply = { state, code: 'not_bound', reason, ipv4: state === 'pending' ? ['192.168.50.1'] : [], ipv6: [], backup: false, pending_since_ms: 1700000000000 };
    const applies = applied.length;
    await pacePluginFrameRequests(page);
    await header.filter({ hasText: /更新网络|Update Network|应用网络|Apply Network/ }).click();
    await expect.poll(() => applied.length).toBe(applies + 1);
    await expect(card.locator('.lan-dns-local-stat')).toContainText(label);
    await expect(card.locator('.lan-dns-local-state')).toContainText(label);
    await expect(card.locator('.lan-dns-local-state')).toContainText(state === 'fallback' ? 'address already in use' : 'br-lan');
  }
  // A stored local profile keeps the option even when DNS Core stops serving.
  served = unlisted('br-lan');
  const asks = asked.length;
  await pacePluginFrameRequests(page);
  await iframe.locator('.lan-actions button', { hasText: /刷新状态|Refresh Status/ }).click();
  await expect.poll(() => asked.length).toBeGreaterThan(asks);
  await expect(note).toContainText(/br-lan/);
  await expect(option).toHaveJSProperty('disabled', false);
  await expect(dnsMode).toHaveValue('local');
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('lan-local-dns.png'), fullPage: true });
});

// In two halves: ten pages, each with every enabled button clicked, take about 35 s on a phone viewport.
for (const [part, first] of [['', 0], [', the other five', 5]]) test('bundled plugin pages turn off their write buttons in read-only mode' + part, async ({ page }, testInfo) => {
  test.setTimeout(70000);
  const ids = ['router_wizard', 'wan_core', 'lan_core', 'pppoe_client', 'vtolocal', 'packet_observer', 'firewall', 'vpn_core', 'dns_core', 'qos'];
  // What the host still runs in read-only mode: runtime queries and actions
  // that declare read_only "plugin". Anything else is a refused write.
  const allowed = {};
  const plugins = ids.map((id) => {
    const root = path.resolve(__dirname, '../../../plugins', id);
    const manifest = JSON.parse(fs.readFileSync(path.join(root, 'plugin.json'), 'utf8'));
    const ui = manifest.control.register.ui;
    const actions = manifest.control.register.actions || [];
    allowed[id] = new Set(actions.filter((action) => action.runtime_update === 'runtime_query' || action.read_only === 'plugin').map((action) => action.id));
    const byId = new Map(actions.map((action) => [action.id, action]));
    return { ...manifest, status: 'active', enabled: true, ui, resources: ui.resources.map((entry) => ({ id: entry.resource, methods: entry.methods })), actions: ui.actions.map((actionId) => ({ id: actionId, runtime_update: (byId.get(actionId) || {}).runtime_update || '', read_only: (byId.get(actionId) || {}).read_only || '' })), control: { ...manifest.control, resource_access: ui.resource_access }, asset_base_path: '/api/plugins/' + id + '/assets/', runtime: { mode: 'control' } };
  });
  expect([...allowed.router_wizard]).toContain('refresh_status');
  expect([...allowed.vpn_core]).toContain('health_check');
  expect([...allowed.pppoe_client]).toContain('debug_stats');
  const visited = plugins.slice(first, first + 5);
  expect(visited).toHaveLength(5);
  let flag = '1';
  const refused = [];
  await openDashboard(page, testInfo);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins }, headers: { 'X-Veer-Read-Only': flag } }));
  await page.route('**/api/plugins/*/**', (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const parts = url.pathname.split('/');
    if (parts[4] === 'assets') {
      const file = path.resolve(__dirname, '../../../plugins', parts[3], 'ui', ...parts.slice(5));
      return route.fulfill({ contentType: file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html; charset=utf-8', body: fs.readFileSync(file, 'utf8') });
    }
    if (request.method() !== 'GET' && !(parts[4] === 'actions' && allowed[parts[3]] && allowed[parts[3]].has(parts[5]))) {
      refused.push(request.method() + ' ' + url.pathname);
      return route.fulfill({ status: 423, json: { code: 'read_only', error: 'read-only' }, headers: { 'X-Veer-Read-Only': flag } });
    }
    // The firewall page reads list results (interfaces, events): no result at all suits it.
    const result = parts[3] === 'firewall' ? null : {};
    return route.fulfill({ json: parts.length > 6 ? { key: parts[6], data: {}, enabled: true } : { records: [], result, status: 'completed' }, headers: { 'X-Veer-Read-Only': flag } });
  });
  await page.evaluate(async () => { await window.VeerApp.loadPlugins(); window.VeerApp.stopPolling(); });
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.readOnly)).toBe(true);
  const hint = /veer readonly off/;
  const disabledOn = {};
  for (const plugin of visited) {
    const tab = 'plugin-' + plugin.ui.page;
    await navigatePage(page, tab);
    const panel = page.locator('#tab-' + tab);
    const iframe = page.frameLocator('#tab-' + tab + ' iframe');
    await expect(iframe.locator('button:visible').first()).toBeVisible();
    // Each page turns off at least one write button and says why.
    await expect.poll(() => iframe.locator('button:disabled[title*="veer readonly off"]').count(), plugin.id).toBeGreaterThan(0);
    // The page header mirrors the disabled write action with its hint.
    const header = panel.locator('.plugin-header-actions button');
    if (plugin.id !== 'firewall') await expect(header.filter({ hasText: /./ }).and(page.locator('[title*="veer readonly off"]')).first(), plugin.id).toBeDisabled();
    for (let i = 0; i < await header.count(); i++) {
      const title = await header.nth(i).getAttribute('title') || '';
      if (hint.test(title)) await expect(header.nth(i), plugin.id).toBeDisabled();
    }
    disabledOn[plugin.id] = await iframe.locator('button:disabled').count();
    // Every button still enabled reads or edits a draft: clicking each one
    // sends nothing the host would refuse. The "?" tips only show help.
    const buttons = iframe.locator('button:enabled:not(.veer-tip)');
    const count = await buttons.count();
    for (let i = 0; i < count; i++) {
      const button = buttons.nth(i);
      if (!await button.isVisible().catch(() => false) || !await button.isEnabled().catch(() => false)) continue;
      await button.click({ timeout: 2000 }).catch(() => {});
      if (await page.locator('#confirmModal').isVisible()) await page.locator('#confirmCancelBtn').click();
    }
    for (let i = 0; i < await header.count(); i++) {
      if (await header.nth(i).isEnabled() && await header.nth(i).isVisible()) await header.nth(i).click();
      if (await page.locator('#confirmModal').isVisible()) await page.locator('#confirmCancelBtn').click();
    }
    await page.waitForTimeout(300);
    expect(refused, plugin.id).toEqual([]);
    if (plugin.id === 'vtolocal' || plugin.id === 'vpn_core') await page.screenshot({ path: testInfo.outputPath(plugin.id + '-read-only.png'), fullPage: true });
  }
  // Turning read-only mode off gives the buttons back without a reload.
  flag = '0';
  await page.route('**/api/tags', (route) => route.fulfill({ json: [], headers: { 'X-Veer-Read-Only': '0' } }));
  await page.evaluate(() => window.VeerApp.authFetch('/api/tags'));
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.readOnly)).toBe(false);
  for (const plugin of visited) {
    const tab = 'plugin-' + plugin.ui.page;
    await navigatePage(page, tab);
    const panel = page.locator('#tab-' + tab);
    const iframe = page.frameLocator('#tab-' + tab + ' iframe');
    await expect.poll(() => iframe.locator('[title*="veer readonly off"]').count(), plugin.id).toBe(0);
    await expect(panel.locator('.plugin-header-actions button[title*="veer readonly off"]')).toHaveCount(0);
    expect(await iframe.locator('button:disabled').count(), plugin.id).toBeLessThan(disabledOn[plugin.id]);
  }
});

// The DNS page against a mocked plugin API: records live in `records`,
// the status action answers from `dnsStatus`, every write is logged.
function dnsPluginEntry() {
  return bundledPluginEntry('dns_core');
}

const dnsStatus = {
  status: {
    state: 'running',
    listeners: [
      { interface: 'br-lan', address: '192.168.1.1', port: 53, listening: true, error: '' },
      { interface: 'br-lan', address: 'fd00:1::1', port: 53, listening: true, error: '' },
      { interface: 'br-guest', address: '192.168.20.1', port: 53, listening: true, error: '' }
    ],
    upstreams: ['223.5.5.5:53', '119.29.29.29:53'],
    strategy: 'order',
    groups: [],
    rules: 1,
    hosts: 2,
    problems: [],
    restarts: 0
  },
  stats: {
    uptime_ms: 86400000, queries: 18432, udp: 18300, tcp: 132, local: 1210, cache_hits: 14022, cache_misses: 3200,
    forwarded: 3200, coalesced: 41, failed: 3, timeouts: 7, malformed: 0, dropped: 0, bogus: 0, tcp_retries: 2, inflight: 0, clients: 0,
    cache: { entries: 2841, capacity: 10000, evictions: 0 },
    blocked: 1204,
    upstreams: [
      { server: '223.5.5.5:53', sent: 3200, answered: 3150, failed: 2, timeouts: 4, average_ms: 11.6, last_ms: 9.8, demoted: true },
      { server: '119.29.29.29:53', sent: 3200, answered: 3180, failed: 1, timeouts: 3, average_ms: 18.4, last_ms: 21.2, demoted: false }
    ],
    rules: [{ key: 'ads', action: 'block', entries: 120002, hits: 1204 }]
  },
  lists: {
    ads: { state: 'error', entries: 120001, exceptions: 1, skipped: 2, bytes: 3200000, fetched_at: 1765500000000, checked_at: 1765590000000, next_at: 1765590300000, error: 'HTTP 503', failures: 1, etag: '"v1"', last_modified: '', url_hash: '0', revision: 3 }
  }
};
dnsStatus.stats.groups = [
  { key: 'default', strategy: 'order', interface: '', upstreams: dnsStatus.stats.upstreams },
  { key: 'office', strategy: 'race', interface: 'wg0', upstreams: [{ server: '10.8.0.1:53', sent: 40, answered: 40, failed: 0, timeouts: 0, average_ms: 31.2, last_ms: 30.1, demoted: false }] }
];

test('DNS page shows the server, saves settings and local names and runs lookups', async ({ page }, testInfo) => {
  const english = testInfo.project.name.startsWith('mobile');
  const text = (zh, en) => english ? en : zh;
  const records = {
    settings: { default: { key: 'default', enabled: true, data: { enabled: true, listen_interfaces: ['br-lan', 'br-guest'], port: 53, cache_entries: 10000, min_ttl: 0, max_ttl: 86400, negative_max_ttl: 600, local_ttl: 60 } } },
    upstreams: {
      default: { key: 'default', enabled: true, data: { servers: ['223.5.5.5', '119.29.29.29:53'], strategy: 'order', timeout_ms: 2000 } },
      office: { key: 'office', enabled: true, data: { servers: ['10.8.0.1'], strategy: 'race', timeout_ms: 2000, interface: 'wg0' } }
    },
    rules: {
      ads: { key: 'ads', enabled: true, data: { name: 'Ads', action: 'block', domains: ['ads.example'], url: 'https://lists.example/hosts.txt', interval_hours: 24, interface: '' } }
    },
    hosts: {
      'nas.lan': { key: 'nas.lan', enabled: true, data: { name: 'nas.lan', addresses: ['192.168.1.10', 'fd00:1::10'], enabled: true } },
      'printer.lan': { key: 'printer.lan', enabled: false, data: { name: 'printer.lan', addresses: ['192.168.1.20'], enabled: false } }
    }
  };
  const writes = [];
  const actions = [];
  const lookups = {
    'nas.lan': { name: 'nas.lan', type: 'A', source: 'hosts', server: null, rcode: 'NOERROR', answers: [{ type: 'A', ttl: 60, data: '192.168.1.10' }], elapsed_ms: 0 },
    'example.com': { name: 'example.com', type: 'AAAA', source: 'upstream', server: '223.5.5.5:53', upstream: 'default', rcode: 'NOERROR', answers: [{ type: 'AAAA', ttl: 300, data: '2606:2800:21f:cb07:6820:80da:af6b:8b2c' }], elapsed_ms: 12.4 },
    'ads.example': { name: 'ads.example', type: 'A', source: 'blocked', server: null, rule: 'ads', rcode: 'NOERROR', answers: [{ type: 'A', ttl: 60, data: '0.0.0.0' }], elapsed_ms: 0 }
  };
  await openDashboard(page, testInfo);
  await countPluginFrameRequests(page);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins: [...pluginCatalog.plugins, dnsPluginEntry()] } }));
  await page.route('**/api/plugins/dns_core/**', (route) => {
    const request = route.request();
    const parts = new URL(request.url()).pathname.split('/').slice(4).map(decodeURIComponent);
    if (parts[0] === 'assets') return route.fulfill({ contentType: 'text/html; charset=utf-8', body: fs.readFileSync(path.resolve(__dirname, '../../../plugins/dns_core/ui', ...parts.slice(1)), 'utf8') });
    if (parts[0] === 'resources') {
      const [, resource, key] = parts;
      const method = request.method();
      if (method === 'GET') return route.fulfill({ json: { records: Object.values(records[resource] || {}) } });
      const body = method === 'DELETE' ? null : request.postDataJSON();
      writes.push({ method, resource, key: key || body.key, body });
      if (method === 'DELETE') {
        delete records[resource][key];
        return route.fulfill({ json: {} });
      }
      const recordKey = key || body.key;
      records[resource][recordKey] = { key: recordKey, enabled: body.enabled !== false, data: body.data };
      return route.fulfill({ json: records[resource][recordKey] });
    }
    const id = parts[1];
    const payload = request.postDataJSON().payload;
    if (id !== 'status') actions.push({ id, payload });
    if (id === 'status') return route.fulfill({ json: { result: dnsStatus } });
    if (id === 'lookup') {
      if (!lookups[payload.name]) return route.fulfill({ status: 400, json: { error: '"' + payload.name + '" is not a host name' } });
      return route.fulfill({ json: { result: lookups[payload.name] } });
    }
    // An apply action answers without a result.
    return route.fulfill({ json: { status: 'completed' } });
  });
  await page.evaluate(async () => { await window.VeerApp.loadPlugins(); window.VeerApp.stopPolling(); });
  await navigatePage(page, 'plugin-dns');
  const panel = page.locator('#tab-plugin-dns');
  const frame = page.frameLocator('#tab-plugin-dns iframe');

  // The KPI strip and the status cards come from the status action.
  const kpis = frame.locator('main > .veer-stack > .veer-grid');
  await expect(kpis.locator('.veer-status')).toHaveText(text('运行', 'Running'));
  await expect(kpis.locator('.veer-status')).toHaveAttribute('data-tone', 'live');
  await expect(kpis).toContainText('18,432');
  await expect(kpis).toContainText('81.4%');
  await expect(kpis).toContainText('2,841 / 10,000');
  // Weighted over every group's upstreams: default 15.0 ms plus office's 31.2 ms.
  await expect(kpis).toContainText('15.1 ms');
  await expect(kpis).toContainText('1,204');
  const listening = frame.locator('section').filter({ hasText: text('监听', 'Listening') }).filter({ has: frame.locator('table') }).first();
  await expect(listening).toContainText('fd00:1::1');
  await expect(listening).toContainText('192.168.20.1');
  const upstreamStats = frame.locator('section').filter({ hasText: text('上游统计', 'Upstream Statistics') });
  await expect(upstreamStats).toContainText('119.29.29.29:53');
  await expect(upstreamStats).toContainText('18.4 ms');
  await expect(upstreamStats).toContainText('3,180');
  // A server that kept queries waiting is tagged as moved back.
  const demotedTag = upstreamStats.locator('.dns-demoted');
  await expect(demotedTag).toHaveCount(1);
  await expect(demotedTag).toHaveText(text('暂时排后', 'Moved back'));
  await expect(demotedTag).toHaveAttribute('title', text('这台服务器没有及时回答，所以一段时间内先问其他服务器。', 'This server did not answer in time, so the other servers are asked first for a while.'));
  await expect(upstreamStats.locator('tr').filter({ hasText: '223.5.5.5:53' }).locator('.dns-demoted')).toHaveCount(1);
  await expect(upstreamStats.getByRole('button', { name: text('刷新状态', 'Refresh Status') })).toBeVisible();
  // Every group has a table of its own.
  await expect(upstreamStats.locator('table')).toHaveCount(2);
  await expect(upstreamStats).toContainText(text('组 office · wg0', 'Group office · wg0'));
  await expect(upstreamStats).toContainText('31.2 ms');
  // The listening card only shows state: no buttons but its "?".
  await expect(listening.locator('button:not(.veer-tip)')).toHaveCount(0);

  // Settings: the form starts from the record; a value out of range is
  // refused before anything is sent.
  const settings = frame.locator('section').filter({ hasText: text('监听接口', 'Listen Interfaces') });
  const interfaces = settings.getByLabel(text('监听接口', 'Listen Interfaces'));
  await expect(interfaces).toHaveValue('br-lan, br-guest');
  await expect(settings.getByLabel(text('端口', 'Port'), { exact: true })).toHaveValue('53');
  const saveSettings = panel.locator('.plugin-header-actions').getByRole('button', { name: text('保存设置', 'Save Settings') });
  await settings.getByLabel(text('端口', 'Port'), { exact: true }).fill('70000');
  await saveSettings.click();
  await expect(page.locator('#toastStack')).toContainText(text('端口必须是 1 到 65535 之间的整数。', 'Port must be a whole number from 1 to 65535.'));
  expect(writes).toEqual([]);
  await interfaces.fill('br-lan br-guest,br-iot');
  await settings.getByLabel(text('端口', 'Port'), { exact: true }).fill('5353');
  await settings.getByLabel(text('缓存条数', 'Cache Entries')).fill('20000');
  await settings.getByLabel(text('最小 TTL（秒）', 'Min TTL (s)')).fill('30');
  await settings.getByLabel(text('本地名称 TTL（秒）', 'Local TTL (s)')).fill('');
  await saveSettings.click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toEqual({ method: 'PUT', resource: 'settings', key: 'default', body: { data: { enabled: true, listen_interfaces: ['br-lan', 'br-guest', 'br-iot'], port: 5353, cache_entries: 20000, min_ttl: 30, max_ttl: 86400, negative_max_ttl: 600, local_ttl: 60, block_response: 'zero', stale_seconds: 0, prefetch: false, follow_exits: false }, enabled: true } });
  await expect(settings.getByLabel(text('本地名称 TTL（秒）', 'Local TTL (s)'))).toHaveValue('60');

  // Local names: the table lists the records; a new one is saved under a
  // key made from its name.
  await pacePluginFrameRequests(page);
  const hosts = frame.locator('section').filter({ has: frame.getByRole('button', { name: text('添加名称', 'Add Name'), exact: true }) });
  await expect(hosts.locator('tbody tr')).toHaveCount(2);
  await expect(hosts.locator('tbody tr').nth(1)).toContainText(text('停用', 'Disabled'));
  await hosts.getByRole('button', { name: text('添加名称', 'Add Name') }).click();
  await hosts.getByLabel(text('名称', 'Name'), { exact: true }).fill('*.dev.lan');
  await hosts.getByLabel(text('地址（逗号或空格分隔）', 'Addresses (comma or space separated)')).fill('192.168.1.30, fd00:1::30');
  await hosts.getByRole('button', { name: text('保存', 'Save'), exact: true }).click();
  await expect.poll(() => writes.length).toBe(2);
  expect(writes[1]).toEqual({ method: 'POST', resource: 'hosts', key: 'wildcard.dev.lan', body: { key: 'wildcard.dev.lan', data: { name: '*.dev.lan', addresses: ['192.168.1.30', 'fd00:1::30'], enabled: true }, enabled: true } });
  await expect(hosts.locator('tbody tr')).toHaveCount(3);
  await expect(hosts.locator('tbody')).toContainText('*.dev.lan');

  // Rule sets: the table shows the subscription's state and hits; a new
  // forward rule set names its group; a list can be updated at once.
  await pacePluginFrameRequests(page);
  const rules = frame.locator('section').filter({ has: frame.getByRole('button', { name: text('添加规则集', 'Add Rule Set'), exact: true }) });
  const adsRow = rules.locator('tbody tr').filter({ hasText: 'Ads' });
  await expect(adsRow).toContainText('1 + 120,001');
  await expect(adsRow).toContainText(text('失败：HTTP 503', 'Failed: HTTP 503'));
  await expect(adsRow).toContainText('1,204');
  await adsRow.getByRole('button', { name: text('立即更新', 'Update Now') }).click();
  await expect.poll(() => actions.filter((action) => action.id === 'refresh_lists').map((action) => action.payload)).toEqual([{ key: 'ads' }]);
  await rules.getByRole('button', { name: text('添加规则集', 'Add Rule Set') }).click();
  const groupLabel = text('上游组', 'Upstream Group');
  await expect(rules.getByLabel(groupLabel)).toBeHidden();
  await rules.getByLabel(text('名称', 'Name'), { exact: true }).fill('Corp');
  await rules.getByLabel(text('动作', 'Action')).selectOption('forward');
  await expect(rules.getByLabel(groupLabel)).toHaveValue('office');
  await rules.getByLabel(text('域名（每行一个）', 'Domains (one per line)')).fill('corp.example\n=git.corp.example\n');
  await rules.getByRole('button', { name: text('保存', 'Save'), exact: true }).click();
  await expect.poll(() => writes.length).toBe(3);
  expect(writes[2]).toEqual({ method: 'POST', resource: 'rules', key: 'corp', body: { key: 'corp', data: { name: 'Corp', action: 'forward', clients: [], domains: ['corp.example', '=git.corp.example'], url: '', file: '', category: '', interval_hours: 24, interface: '', proxy: '', proxy_username: '', enabled: true, upstream: 'office' }, enabled: true } });
  await expect(rules.locator('tbody tr')).toHaveCount(2);
  await expect(rules.locator('tbody tr').filter({ hasText: 'Corp' })).toContainText(text('分流 → office', 'Forward → office'));

  // Upstream groups besides default.
  const groups = frame.locator('section').filter({ has: frame.getByRole('button', { name: text('添加上游组', 'Add Group'), exact: true }) });
  await expect(groups.locator('tbody tr')).toHaveCount(1);
  await groups.getByRole('button', { name: text('添加上游组', 'Add Group') }).click();
  await groups.getByLabel(text('组名', 'Group Key')).fill('default');
  await groups.getByRole('button', { name: text('保存', 'Save'), exact: true }).click();
  await expect(groups.locator('.dns-note.is-error')).toContainText('default');
  await groups.getByLabel(text('组名', 'Group Key')).fill('lab');
  await groups.getByLabel(text('服务器（每行一个）', 'Servers (one per line)')).fill('10.9.0.1');
  await groups.getByLabel(text('出口接口（可空）', 'Interface (optional)')).fill('wg1');
  await groups.getByRole('button', { name: text('保存', 'Save'), exact: true }).click();
  await expect.poll(() => writes.length).toBe(4);
  expect(writes[3]).toEqual({ method: 'POST', resource: 'upstreams', key: 'lab', body: { key: 'lab', data: { servers: ['10.9.0.1'], strategy: 'race', timeout_ms: 2000, interface: 'wg1', through_exit: false, bootstrap: [], proxy: '', proxy_username: '' }, enabled: true } });
  await expect(groups.locator('tbody tr')).toHaveCount(2);

  // Lookups say where the answer came from; an error stays in the card.
  await pacePluginFrameRequests(page);
  const lookup = frame.locator('section').filter({ hasText: text('解析测试', 'Lookup Test') });
  await lookup.getByLabel(text('名字', 'Name'), { exact: true }).fill('nas.lan');
  await lookup.getByRole('button', { name: text('解析', 'Look Up'), exact: true }).click();
  await expect(lookup).toContainText(text('本地名称', 'Local names'));
  await expect(lookup).toContainText('NOERROR');
  await expect(lookup.locator('tbody')).toContainText('192.168.1.10');
  await lookup.getByLabel(text('名字', 'Name'), { exact: true }).fill('example.com');
  await lookup.getByLabel(text('类型', 'Type')).selectOption('AAAA');
  await lookup.getByRole('button', { name: text('解析', 'Look Up'), exact: true }).click();
  await expect(lookup).toContainText(text('上游 · 223.5.5.5:53', 'Upstream · 223.5.5.5:53'));
  await expect(lookup.locator('tbody')).toContainText('2606:2800:21f:cb07:6820:80da:af6b:8b2c');
  await expect(lookup).toContainText('12.4 ms');
  // A blocked name names its rule set.
  await lookup.getByLabel(text('名字', 'Name'), { exact: true }).fill('ads.example');
  await lookup.getByLabel(text('类型', 'Type')).selectOption('A');
  await lookup.getByRole('button', { name: text('解析', 'Look Up'), exact: true }).click();
  await expect(lookup).toContainText(text('已拦截 · Ads', 'Blocked · Ads'));
  await expect(lookup.locator('tbody')).toContainText('0.0.0.0');
  expect(actions.filter((action) => action.id === 'lookup').map((action) => action.payload)).toEqual([{ name: 'nas.lan', type: 'A' }, { name: 'example.com', type: 'AAAA' }, { name: 'ads.example', type: 'A' }]);
  // A viewport as tall as the page paints all of the frame at once.
  await expect(page.locator('#toastStack > *')).toHaveCount(0, { timeout: 10000 });
  const viewport = page.viewportSize();
  await page.setViewportSize({ width: viewport.width, height: await page.evaluate(() => document.documentElement.scrollHeight) });
  await page.screenshot({ path: testInfo.outputPath('dns-core.png'), fullPage: true });
  await page.setViewportSize(viewport);
  await lookup.getByLabel(text('名字', 'Name'), { exact: true }).fill('bad..name');
  await lookup.getByRole('button', { name: text('解析', 'Look Up'), exact: true }).click();
  await expect(lookup.locator('.dns-note.is-error')).toHaveText('"bad..name" is not a host name');
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 400/.test(entry)));

  // Flushing the cache sends the apply action.
  await upstreamStats.getByRole('button', { name: text('清空缓存', 'Flush Cache') }).click();
  await expect.poll(() => actions.filter((action) => action.id === 'flush_cache').length).toBe(1);

  await expect.poll(() => frame.locator('body').evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
  await expectNoPageOverflow(page);
  await expectReadableThemes(page, frame.locator('body'));
});

// The QoS page against a mocked plugin API: WAN Core and LAN Core status
// records for the form, the stats action answers from `qosReading`.
test('Multi-WAN, DDNS and UPnP pages read query results and write through the host', async ({ page }, testInfo) => {
  test.slow();
  const english = testInfo.project.name.startsWith('mobile');
  const text = (zh, en) => english ? en : zh;
  const writes = [];
  const actions = [];
  const fiber = { name: 'Fiber', enabled: true, interface: 'eth1', wan_id: '', source_ip: '', slot: 1, weight: 10, tier: 1, ipv6_mode: 'off', ipv6_lan_prefix: '', ipv6_prefix: '', probe_mode: 'ping', probe_targets: ['223.5.5.5'], probe_port: 443, expected_status: 0, resolver_ip: '', remark: '' };
  const records = {
    multiwan: { settings: {}, rules: {}, wans: { fiber: { key: 'fiber', enabled: true, data: fiber } } },
    ddns: { profiles: { home: { key: 'home', enabled: true, data: { name: 'Home', provider: 'cloudflare', domain: 'home.example.com', ip_version: 'ipv4', source_mode: 'interface', interface: 'eth1', wan_id: '' } } } },
    upnp: { settings: {} }
  };
  // Query actions answer with a result; apply actions answer without one.
  const results = {
    multiwan: {
      check_record: { ok: true },
      status: { enabled: true, active: true, healthy_wans: 1, enabled_wans: 1, active_tier: 1, active_rules: 0, total_rules: 0, steer_interfaces: ['br-lan'], warnings: [], events: [],
        wans: [{ key: 'fiber', name: 'Fiber', interface: 'eth1', egress_id: 63001, tier: 1, weight: 10, share_percent: 100, ring_slots: 256, role: 'active', probe_mode: 'ping', probe_targets: ['223.5.5.5'], health: { ewma_rtt_ms: 12 }, tcp_latency: { samples: 40, late: 2, median_us: 9400, p90_us: 81000 } }] }
    },
    ddns: {
      status: { summary: { total: 7, enabled: 7, synced: 5, error: 2, waiting: 0 }, profiles: [{ key: 'home', state: 'synced', fqdn: 'home.example.com', credential_configured: true, current_ipv4: '203.0.113.7', last_ipv4: '203.0.113.7', resolved_interface: 'eth1', last_update_at: 1765590000000, last_error: '' }], history: [] },
      interfaces: { wans: [], interfaces: [] }
    },
    upnp: {
      status: { status: { state: 'running', wan_ip: '203.0.113.7', max_mappings: 64, warnings: [] }, stats: { soap_requests: 9, mappings_rejected: 1 },
        mappings: [{ key: 'tcp-51413', protocol: 'TCP', external_port: 51413, internal_ip: '192.168.1.20', internal_port: 51413, description: 'qBittorrent', permanent: true, remaining_seconds: 0, lan_interface: 'br-lan' }] }
    }
  };
  const ids = Object.keys(records);
  await openDashboard(page, testInfo);
  await countPluginFrameRequests(page);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins: [...pluginCatalog.plugins, ...ids.map(bundledPluginEntry)] } }));
  for (const pluginId of ids) {
    await page.route('**/api/plugins/' + pluginId + '/**', (route) => {
      const request = route.request();
      const parts = new URL(request.url()).pathname.split('/').slice(4).map(decodeURIComponent);
      if (parts[0] === 'assets') return route.fulfill({ contentType: 'text/html; charset=utf-8', body: fs.readFileSync(path.resolve(__dirname, '../../../plugins', pluginId, 'ui', ...parts.slice(1)), 'utf8') });
      if (parts[0] === 'resources') {
        const [, resource, key] = parts;
        const method = request.method();
        if (method === 'GET') return route.fulfill({ json: { records: Object.values(records[pluginId][resource] || {}) } });
        const body = method === 'DELETE' ? null : request.postDataJSON();
        writes.push({ plugin: pluginId, method, resource, key: key || body.key, body });
        if (method === 'DELETE') {
          delete records[pluginId][resource][key];
          return route.fulfill({ json: {} });
        }
        const recordKey = key || body.key;
        records[pluginId][resource][recordKey] = { key: recordKey, enabled: body.enabled !== false, data: body.data };
        return route.fulfill({ json: records[pluginId][resource][recordKey] });
      }
      const id = parts[1];
      const payload = request.postDataJSON().payload;
      if (results[pluginId][id]) return route.fulfill({ json: { plugin_id: pluginId, action_id: id, status: 'completed', runtime_update: 'runtime_query', result: results[pluginId][id] } });
      actions.push({ plugin: pluginId, id, payload });
      return route.fulfill({ json: { plugin_id: pluginId, action_id: id, status: 'completed', runtime_update: 'runtime_apply' } });
    });
  }
  await page.evaluate(async () => { await window.VeerApp.loadPlugins(); window.VeerApp.stopPolling(); });

  // Multi-WAN: the status result fills the KPI strip and the member table.
  await navigatePage(page, 'plugin-multiwan');
  const mwan = page.frameLocator('#tab-plugin-multiwan iframe');
  const mwanKpis = mwan.locator('main > .veer-stack > .veer-grid');
  await expect(mwanKpis.locator('.veer-stat').filter({ hasText: text('运行状态', 'Status') }).locator('.veer-stat-value')).toHaveText(text('运行中', 'Active'));
  await expect(mwanKpis.locator('.veer-stat').filter({ hasText: text('健康 / 启用 WAN', 'Healthy / Enabled WANs') }).locator('.veer-stat-value')).toHaveText('1 / 1');
  await expect(mwan.locator('tr').filter({ hasText: 'Fiber (fiber)' })).toHaveCount(1);
  await expect(mwan.locator('tr').filter({ hasText: 'Fiber (fiber)' })).toContainText(text('客户端建连 9.4 ms · 九成在 81 ms 内', 'clients connect in 9.4 ms · nine in ten within 81 ms'));
  await expect(mwan.locator('main')).not.toContainText('[object ');
  // The editors stay closed until asked for; the switches are checkboxes and
  // the choices send their codes, not their labels.
  const editors = mwan.locator('.mwan-editor');
  await expect(editors).toHaveCount(2);
  await expect(editors.nth(0)).toBeHidden();
  await expect(editors.nth(1)).toBeHidden();
  await mwan.getByRole('button', { name: text('添加 WAN', 'Add WAN') }).click();
  const wanEditor = editors.nth(0);
  await expect(wanEditor).toBeVisible();
  await expect(wanEditor.locator('input[type="checkbox"]')).toBeChecked();
  const wanField = (zh, en) => wanEditor.locator('.veer-field').filter({ hasText: text(zh, en) }).locator('input, select');
  await wanField('成员标识', 'Member Key').fill('wan2');
  await wanField('出口网卡', 'Egress Interface').fill('eth2');
  await wanField('出口槽位', 'Egress Slot').fill('2');
  await wanField('IPv6 出口模式', 'IPv6 Egress Mode').selectOption('route');
  await wanField('探测目标', 'Probe Targets').fill('1.1.1.1, 8.8.8.8');
  await wanEditor.getByRole('button', { name: text('保存', 'Save'), exact: true }).click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toMatchObject({ plugin: 'multiwan', method: 'POST', resource: 'wans', key: 'wan2', body: { enabled: true, data: { name: 'wan2', enabled: true, interface: 'eth2', slot: 2, ipv6_mode: 'route', probe_mode: 'ping', probe_targets: ['1.1.1.1', '8.8.8.8'] } } });
  await expect(wanEditor).toBeHidden();
  await mwan.getByRole('button', { name: text('立即全部探测', 'Probe All Now') }).click();
  await expect.poll(() => actions.length).toBe(1);
  expect(actions[0]).toEqual({ plugin: 'multiwan', id: 'probe_now', payload: {} });
  await expect(page.locator('#toastStack')).toContainText(text('已下发健康探测任务。', 'Health probes dispatched.'));
  // Deleting asks through the host dialog first.
  await mwan.locator('tr').filter({ hasText: 'Fiber (fiber)' }).getByRole('button', { name: text('删除', 'Delete') }).click();
  await expect(page.locator('#confirmMessage')).toContainText('fiber');
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => writes.length).toBe(2);
  expect(writes[1]).toEqual({ plugin: 'multiwan', method: 'DELETE', resource: 'wans', key: 'fiber', body: null });
  await pacePluginFrameRequests(page);

  // DDNS: the summary comes from the status result.
  await navigatePage(page, 'plugin-ddns');
  const ddns = page.frameLocator('#tab-plugin-ddns iframe');
  await expect(ddns.locator('.veer-stat').filter({ hasText: text('任务数', 'Profiles') }).locator('.veer-stat-value')).toHaveText('7');
  await expect(ddns.locator('.veer-stat').filter({ hasText: text('已同步', 'Synced') }).locator('.veer-stat-value')).toHaveText('5');
  // Table cells that hold pills and buttons render them, not their names.
  await expect(ddns.locator('tr').filter({ hasText: 'home.example.com' }).locator('.veer-status').first()).toBeVisible();
  await expect(ddns.locator('main')).not.toContainText('[object ');
  await pacePluginFrameRequests(page);

  // UPnP: state, address and mappings come from the status result; revoking
  // asks through the host dialog and sends the mapping's key.
  await navigatePage(page, 'plugin-upnp');
  const upnp = page.frameLocator('#tab-plugin-upnp iframe');
  await expect(upnp.locator('main')).toContainText(text('运行中', 'Running'));
  await expect(upnp.locator('main')).toContainText('203.0.113.7');
  const mapping = upnp.locator('tr').filter({ hasText: 'qBittorrent' });
  await expect(mapping).toContainText('192.168.1.20:51413');
  await expect(upnp.locator('main')).not.toContainText('[object ');
  await mapping.getByRole('button', { name: text('撤销', 'Revoke') }).click();
  await expect(page.locator('#confirmMessage')).toContainText('51413');
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => actions.length).toBe(2);
  expect(actions[1]).toEqual({ plugin: 'upnp', id: 'revoke_mapping', payload: { key: 'tcp-51413' } });
});

test('QoS page shows the shapers and live counters and saves the lines', async ({ page }, testInfo) => {
  const english = testInfo.project.name.startsWith('mobile');
  const text = (zh, en) => english ? en : zh;
  const root = path.resolve(__dirname, '../../../plugins/qos');
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'plugin.json'), 'utf8'));
  const ui = manifest.control.register.ui;
  const byId = new Map(manifest.control.register.actions.map((action) => [action.id, action]));
  const plugin = { ...manifest, status: 'active', enabled: true, ui, resources: ui.resources.map((entry) => ({ id: entry.resource, methods: entry.methods })), actions: ui.actions.map((id) => ({ id, runtime_update: byId.get(id).runtime_update, read_only: byId.get(id).read_only || '' })), control: { ...manifest.control, resource_access: ui.resource_access }, asset_base_path: '/api/plugins/qos/assets/', runtime: { mode: 'control' } };
  const settings = { key: 'default', enabled: true, data: { enabled: true, lines: [{ wan: 'wan', interface: null, upload_kbps: 19000, download_kbps: 95000, link: 'auto', overhead: null, mpu: null, link_layer: null, ack_filter: 'auto' }], lan_shares: {} } };
  const wanStatus = [
    { key: 'wan', enabled: true, data: { usable: true, real_interface: 'eth0', driver: 'pppoe' } },
    { key: 'wan2', enabled: true, data: { usable: false, real_interface: 'eth1', driver: 'dhcp' } }
  ];
  const lanStatus = [
    { key: 'guest', enabled: true, data: { phase: 'applied', bridge: 'br-guest' } },
    { key: 'lan', enabled: true, data: { phase: 'applied', bridge: 'br-lan' } }
  ];
  const status = {
    enabled: true,
    interfaces: [
      { interface: 'eth0', role: 'upload', line: 'wan', lines: ['wan'], state: 'active', bandwidth_kbps: 19000, link: 'pppoe', message: '' },
      { interface: 'br-lan', role: 'download', lan: 'lan', state: 'active', bandwidth_kbps: 47500, link: 'pppoe', message: '' },
      { interface: 'br-guest', role: 'download', lan: 'guest', state: 'conflict', bandwidth_kbps: 47500, link: 'pppoe', message: 'net.qdisc.replace: br-guest has a root qdisc fq_codel 8001: that this plugin did not set; refusing to replace it' }
    ],
    warnings: [{ code: 'xdp_engine', message: 'the XDP forwarding engine is in kernel_engine_order' }]
  };
  // Each reading adds 2.5 MB on eth0 and 5 MB on br-lan over 2 s: 10 and 20 Mbit/s.
  let reading = 0;
  const qosReading = () => {
    reading += 1;
    const item = (name, bytes, drops, flow_mode) => ({ interface: name, kind: 'cake', handle: '8001:', options: { flow_mode }, stats: { bytes: bytes * reading, packets: 100 * reading, drops: drops * reading, backlog_bytes: 3000, cake: { tins: [{ avg_delay_us: 1200, peak_delay_us: 4800, ecn_marked_packets: 2 * reading }] } } });
    return { status, interfaces: [item('br-lan', 5000000, 4, 'dual-dsthost'), item('eth0', 2500000, 0, 'triple-isolate')], sampled_at_ms: 1765600000000 + 2000 * reading };
  };
  const writes = [];
  await openDashboard(page, testInfo);
  await countPluginFrameRequests(page);
  // The page lists WAN Core's and LAN Core's status: the catalog must have them.
  const provider = (id, name) => ({ id, name, version: '1.8.0', kind: 'control', status: 'active', enabled: true, resources: [{ id: 'status', methods: ['list', 'get'] }], actions: [], runtime: { mode: 'control' } });
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins: [...pluginCatalog.plugins, provider('wan_core', 'WAN Core'), provider('lan_core', 'LAN Core'), plugin] } }));
  await page.route('**/api/plugins/*/**', (route) => {
    const request = route.request();
    const parts = new URL(request.url()).pathname.split('/').map(decodeURIComponent);
    if (parts[4] === 'assets') return route.fulfill({ contentType: 'text/html; charset=utf-8', body: fs.readFileSync(path.resolve(root, 'ui', ...parts.slice(5)), 'utf8') });
    if (parts[3] === 'qos' && parts[4] === 'actions') return route.fulfill({ json: { result: qosReading(), status: 'completed' } });
    if (request.method() === 'PUT' || request.method() === 'POST') {
      const body = request.postDataJSON();
      writes.push({ method: request.method(), path: parts.slice(3).join('/'), body });
      settings.data = body.data;
      return route.fulfill({ json: settings });
    }
    const list = parts[3] === 'wan_core' ? wanStatus : (parts[3] === 'lan_core' ? lanStatus : (parts[5] === 'settings' ? [settings] : []));
    return route.fulfill({ json: { records: list } });
  });
  await page.evaluate(async () => { await window.VeerApp.loadPlugins(); window.VeerApp.stopPolling(); });
  await navigatePage(page, 'plugin-qos');
  const panel = page.locator('#tab-plugin-qos');
  const frame = page.frameLocator('#tab-plugin-qos iframe');

  // Status: one row per interface, the conflict and the XDP engine called out.
  const shapers = frame.locator('section').filter({ hasText: text('整形器', 'Shapers') }).filter({ has: frame.locator('table') }).first();
  await expect(shapers.locator('tbody tr')).toHaveCount(3);
  await expect(shapers.locator('tbody tr').first()).toContainText('eth0');
  await expect(shapers.locator('tbody tr').first()).toContainText('19.0 Mbit/s');
  // Who the rate is shared between, from the options in force; nothing while not shaped.
  await expect(shapers.locator('tbody tr').first().locator('td').nth(4)).toHaveText(text('按连接', 'Connection'));
  await expect(shapers.locator('tbody tr').nth(1).locator('td').nth(4)).toHaveText(text('按设备', 'Device'));
  await expect(shapers.locator('tbody tr').nth(2).locator('td').nth(4)).toHaveText('—');
  await expect(shapers.locator('tbody tr').nth(2).locator('.veer-status')).toHaveAttribute('data-tone', 'error');
  await expect(shapers).toContainText('refusing to replace it');
  await expect(frame.locator('.qos-note')).toHaveCount(2);
  await expect(frame.locator('.qos-note').first()).toContainText('XDP');
  await expect(frame.locator('.qos-note.is-error')).toContainText('br-guest');
  // Notices are quiet lines: the tone is a dot, the colours are the page's own in
  // both themes, and a closed one stays closed while the status redraws.
  const xdpNote = frame.locator('.qos-note').filter({ hasText: 'XDP' });
  await expect(xdpNote).toHaveAttribute('data-tone', 'warn');
  await expect(frame.locator('.qos-note.is-error')).toHaveAttribute('data-tone', 'danger');
  const noteLook = await xdpNote.evaluate((el) => {
    const probe = document.createElement('div');
    probe.style.cssText = 'color: var(--veer-muted); background: var(--veer-surface-soft)';
    document.body.appendChild(probe);
    const want = getComputedStyle(probe), got = getComputedStyle(el);
    const out = [got.color, got.backgroundColor, want.color, want.backgroundColor];
    probe.remove();
    return out;
  });
  expect(noteLook.slice(0, 2)).toEqual(noteLook.slice(2));
  await expectReadableThemes(page, frame.locator('body'));
  await xdpNote.getByRole('button', { name: text('关闭提示', 'Dismiss'), exact: true }).click();
  await expect(xdpNote).toBeHidden();
  // Live: rates from two readings of the counters.
  const live = frame.locator('section').filter({ hasText: text('实时', 'Live') }).filter({ has: frame.locator('table') }).first();
  await expect(live.locator('tbody tr').filter({ hasText: 'br-lan' })).toContainText('20.0 Mbit/s', { timeout: 10000 });
  await expect(live.locator('tbody tr').filter({ hasText: 'eth0' })).toContainText('10.0 Mbit/s');
  await expect(live.locator('tbody tr').filter({ hasText: 'br-lan' })).toContainText('1.2 ms');
  await expect(xdpNote).toBeHidden();
  await expect(frame.locator('.qos-note.is-error')).toBeVisible();
  await expect(frame.locator('main > .veer-stack > .veer-grid')).toContainText('30.0 Mbit/s');

  // Settings: a row per WAN Core line, shares for the two LANs.
  const form = frame.locator('section').filter({ has: frame.locator('.qos-line') }).first();
  const lines = form.locator('.qos-line');
  await expect(lines).toHaveCount(2);
  await expect(lines.nth(0).getByLabel(text('上行（Mbit/s）', 'Upload (Mbit/s)'))).toHaveValue('19');
  await expect(lines.nth(0).getByLabel(text('下行（Mbit/s）', 'Download (Mbit/s)'))).toHaveValue('95');
  await expect(lines.nth(1)).toContainText(text('当前不可用', 'Not usable now'));
  await expect(form.locator('.qos-title-row').filter({ has: frame.locator('h3') }).first().locator('.veer-tip')).toHaveAttribute('aria-label', text(/填实测速率的 90%–95%/, /Enter 90%–95% of the measured rate/));
  const save = panel.locator('.plugin-header-actions').getByRole('button', { name: text('保存设置', 'Save Settings') });
  // Out of range: refused before anything is sent.
  await lines.nth(1).getByLabel(text('上行（Mbit/s）', 'Upload (Mbit/s)')).fill('0.01');
  await save.click();
  await expect(page.locator('#toastStack')).toContainText(text('必须是 0.1 到 10000 之间的数', 'must be a number from 0.1 to 10000'));
  expect(writes).toEqual([]);
  await lines.nth(1).getByLabel(text('上行（Mbit/s）', 'Upload (Mbit/s)')).fill('5');
  await lines.nth(1).getByLabel(text('下行（Mbit/s）', 'Download (Mbit/s)')).fill('50');
  await lines.nth(1).locator('.qos-line-grid select').selectOption('vdsl2');
  await lines.nth(1).locator('summary').click();
  await lines.nth(1).getByLabel(text('开销（字节）', 'Overhead (bytes)')).fill('26');
  await lines.nth(1).getByLabel(text('ACK 过滤', 'ACK Filter')).selectOption('on');
  await form.getByLabel('lan · br-lan (%)').fill('70');
  await save.click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes[0]).toEqual({ method: 'PUT', path: 'qos/resources/settings/default', body: { data: { enabled: true, lines: [
    { wan: 'wan', interface: null, upload_kbps: 19000, download_kbps: 95000, link: 'auto', overhead: null, mpu: null, link_layer: null, ack_filter: 'auto' },
    { wan: 'wan2', interface: null, upload_kbps: 5000, download_kbps: 50000, link: 'vdsl2', overhead: 26, mpu: null, link_layer: null, ack_filter: 'on' }
  ], lan_shares: { lan: 70 }, pace_limits: false }, enabled: true } });
  // An interface line for a deployment without WAN Core.
  await pacePluginFrameRequests(page);
  await form.getByRole('button', { name: text('添加接口线路', 'Add Interface Line') }).click();
  await expect(lines).toHaveCount(3);
  await lines.nth(2).getByLabel(text('出口接口', 'Egress Interface')).fill('eth2');
  await lines.nth(2).getByLabel(text('上行（Mbit/s）', 'Upload (Mbit/s)')).fill('8');
  await save.click();
  await expect.poll(() => writes.length).toBe(2);
  expect(writes[1].body.data.lines[2]).toEqual({ wan: null, interface: 'eth2', upload_kbps: 8000, download_kbps: 0, link: 'auto', overhead: null, mpu: null, link_layer: null, ack_filter: 'auto' });

  await expect(page.locator('#toastStack > *')).toHaveCount(0, { timeout: 10000 });
  const viewport = page.viewportSize();
  await page.setViewportSize({ width: viewport.width, height: await page.evaluate(() => document.documentElement.scrollHeight) });
  await page.screenshot({ path: testInfo.outputPath('qos.png'), fullPage: true });
  await page.setViewportSize(viewport);
  await expect.poll(() => frame.locator('body').evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
  await expectNoPageOverflow(page);
  await expectReadableThemes(page, frame.locator('body'));
});

test('sidebar tools preserve theme, language and logout behavior with keyboard and system changes', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.emulateMedia({ reducedMotion: 'no-preference', colorScheme: 'light' });
  if (page.viewportSize().width < 860) {
    await expect(page.locator('#mainSidebar')).toHaveAttribute('inert', '');
    await page.locator('#sidebarToggle').click();
    await expect(page.locator('#mainSidebar')).not.toHaveAttribute('inert', '');
  }
  const theme = page.locator('#themeMenuButton');
  await theme.focus();
  await page.keyboard.press('ArrowDown');
  await expect(page.locator('#themeMenu')).toBeVisible();
  await page.keyboard.press('End');
  await page.keyboard.press('Enter');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await expect(theme).toBeFocused();
  expect(await page.evaluate(() => localStorage.getItem('veer_theme'))).toBe('dark');
  expect(await contrastIssues(page.locator('body'))).toEqual([]);
  expect(await brightDarkSurfaces(page.locator('body'))).toEqual([]);
  await theme.click();
  await page.screenshot({ path: testInfo.outputPath('sidebar-theme-dark.png'), fullPage: true });
  await page.keyboard.press('Escape');
  await expect(page.locator('#themeMenu')).toBeHidden();
  await expect(theme).toBeFocused();
  await theme.click();
  await page.locator('#hostName').click();
  await expect(page.locator('#themeMenu')).toBeHidden();
  const originalLocale = await page.locator('html').getAttribute('lang');
  await page.locator('#localeToggle').click();
  await expect(page.locator('html')).toHaveAttribute('lang', originalLocale === 'en-US' ? 'zh-CN' : 'en-US');
  expect(await staleLocaleStrings(page), 'strings left in the previous locale').toEqual([]);
  await theme.click();
  await page.keyboard.press('Home');
  await page.keyboard.press('Enter');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  await page.emulateMedia({ colorScheme: 'dark' });
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  expect(await page.evaluate(() => localStorage.getItem('veer_theme'))).toBe('system');
  await page.locator('#logoutBtn').click();
  await expect(page.locator('#confirmModal')).toBeVisible();
  expect(await contrastIssues(page.locator('#confirmModal'))).toEqual([]);
  await page.locator('#confirmCancelBtn').click();
  await expect(page.locator('#app')).toBeVisible();
  await expect(page.locator('#tokenModal')).toBeHidden();
});

test('read-only mode shows only a lock beside the theme and language tools', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  if (page.viewportSize().width < 860) await page.locator('#sidebarToggle').click();
  const badge = page.locator('#readOnlyBadge');
  await expect(badge).toBeHidden();
  // An API response says read-only mode is on.
  await page.route('**/api/tags', (route) => route.fulfill({ json: [], headers: { 'X-Veer-Read-Only': '1' } }));
  await page.evaluate(() => window.VeerApp.authFetch('/api/tags'));
  await expect(badge).toBeVisible();
  // Icon only, named for assistive technology and explained on hover.
  await expect(badge).toHaveText('');
  await expect(badge.locator('svg')).toHaveCount(1);
  await expect(badge).toHaveAttribute('role', 'img');
  await expect(badge).toHaveAttribute('aria-label', testInfo.project.name.startsWith('mobile') ? 'Read-only' : '只读');
  expect(await badge.getAttribute('title')).toContain('veer readonly off');
  const row = await page.locator('.sidebar-tools').boundingBox();
  const box = await badge.boundingBox();
  const locale = await page.locator('#localeToggle').boundingBox();
  expect(box.x).toBeGreaterThan(locale.x + locale.width);
  expect(box.x + box.width).toBeLessThanOrEqual(row.x + row.width + 1);
  expect(Math.abs((box.y + box.height / 2) - (locale.y + locale.height / 2))).toBeLessThanOrEqual(2);
  // Drawn like the tools beside it: their size and ink, no fill of its own.
  expect(Math.round(box.width)).toBe(28);
  expect(Math.round(box.height)).toBe(Math.round(locale.height));
  const look = await page.evaluate(() => {
    const style = (id) => getComputedStyle(document.getElementById(id));
    return { color: style('readOnlyBadge').color, toolColor: style('localeToggle').color, background: style('readOnlyBadge').backgroundColor };
  });
  expect(look.color).toBe(look.toolColor);
  expect(look.background).toBe('rgba(0, 0, 0, 0)');
  await expectReadableThemes(page, page.locator('.sidebar-settings'));
  await page.evaluate(() => window.VeerApp.setTheme('light'));
  await page.locator('.sidebar-settings').screenshot({ path: testInfo.outputPath('sidebar-read-only.png') });
  await page.evaluate(() => window.VeerApp.setTheme('dark'));
  await page.locator('.sidebar-settings').screenshot({ path: testInfo.outputPath('sidebar-read-only-dark.png') });
  await page.evaluate(() => window.VeerApp.setTheme('light'));
  await page.route('**/api/tags', (route) => route.fulfill({ json: [], headers: { 'X-Veer-Read-Only': '0' } }));
  await page.evaluate(() => window.VeerApp.authFetch('/api/tags'));
  await expect(badge).toBeHidden();
});

test('disabling a plugin asks first and names the plugins that stop with it', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const plugins = [
    { id: 'wan_core', name: 'WAN Core', version: '1.8.2', kind: 'control', status: 'active', enabled: true },
    { id: 'pppoe_client', name: 'PPPoE Client', version: '1.13.10', kind: 'control', status: 'active', enabled: true, dependencies: [{ id: 'wan_core', version: '>=1.6.0' }] },
    { id: 'upnp', name: 'UPnP', version: '0.1.0', kind: 'control', status: 'active', enabled: true, dependencies: [{ id: 'wan_core', version: '>=1.4.0', optional: true }] }
  ];
  const writes = [];
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins } }));
  await page.route('**/api/plugins/*/state', (route) => {
    const id = route.request().url().split('/').at(-2);
    const { enabled } = route.request().postDataJSON();
    writes.push(id + ':' + enabled);
    Object.assign(plugins.find((plugin) => plugin.id === id), { enabled, status: enabled ? 'active' : 'disabled' });
    return route.fulfill({ json: { plugin_id: id, enabled } });
  });
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await holdPolling(page);
  await navigatePage(page, 'plugins');
  const toggle = page.locator('.btn-toggle-plugin[data-plugin-id="wan_core"]');
  const dialog = page.locator('#confirmModal');
  await toggle.click();
  await expect(page.locator('#confirmTitle')).toHaveText(/WAN Core/);
  await expect(page.locator('#confirmMessage')).toContainText(/(一起停止：|stop with it: )PPPoE Client$/);
  await expect(page.locator('#confirmSubmitBtn')).toHaveClass(/is-danger/);
  await expectReadableThemes(page, dialog);
  await page.locator('#confirmCancelBtn').click();
  await expect(dialog).toBeHidden();
  expect(writes).toEqual([]);
  await toggle.click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(toggle).toHaveClass(/btn-enable/);
  expect(writes).toEqual(['wan_core:false']);
  // Enabling takes nothing away: no question.
  await toggle.click();
  await expect(toggle).toHaveClass(/btn-disable/);
  await expect(dialog).toBeHidden();
  expect(writes).toEqual(['wan_core:false', 'wan_core:true']);
});

test('dashboard shell localizes cleanly and plugin details stay usable', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await navigatePage(page, 'plugins');
  await expect(page.locator('#pluginsBody tr')).toHaveCount(3);

  const unresolved = await page.evaluate(() => {
    const values = [];
    document.querySelectorAll('[data-i18n]').forEach((node) => {
      const key = node.getAttribute('data-i18n') || '';
      if (node.textContent.trim() === key) values.push(key);
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
      const key = node.getAttribute('data-i18n-placeholder') || '';
      if (node.getAttribute('placeholder') === key) values.push(key);
    });
    return values;
  });
  expect(unresolved).toEqual([]);
  const renderedTranslationKeys = await page.evaluate(() => {
    const locale = window.VeerApp.state.locale;
    const dictionary = window.VeerApp.translations[locale] || {};
    const text = document.body.innerText || '';
    return Object.keys(dictionary).filter((key) => text.includes(key));
  });
  expect(renderedTranslationKeys).toEqual([]);
  await expectNoPageOverflow(page);

  const trigger = page.locator('.plugin-detail-trigger[data-plugin-id="nf_counter"]');
  await trigger.scrollIntoViewIfNeeded();
  await trigger.click();
  const popover = page.locator('#pluginRuntimeTooltip');
  await expect(popover).toBeVisible();
  await expectReadableThemes(page, page.locator('body'));
  const overlap = await page.evaluate(() => {
    const triggerBox = document.querySelector('.plugin-detail-trigger[data-plugin-id="nf_counter"]').getBoundingClientRect();
    const popoverBox = document.getElementById('pluginRuntimeTooltip').getBoundingClientRect();
    return {
      overlaps: triggerBox.left < popoverBox.right && triggerBox.right > popoverBox.left && triggerBox.top < popoverBox.bottom && triggerBox.bottom > popoverBox.top,
      popover: { left: popoverBox.left, top: popoverBox.top, right: popoverBox.right, bottom: popoverBox.bottom },
      viewport: { width: window.innerWidth, height: window.innerHeight }
    };
  });
  expect(overlap.overlaps).toBe(false);
  expect(overlap.popover.left).toBeGreaterThanOrEqual(0);
  expect(overlap.popover.top).toBeGreaterThanOrEqual(0);
  expect(overlap.popover.right).toBeLessThanOrEqual(overlap.viewport.width);
  expect(overlap.popover.bottom).toBeLessThanOrEqual(overlap.viewport.height);
  // The state, Manage and the cross stand on the middle line of the name.
  const middles = await popover.locator('.popover-header').first().evaluate((header) => {
    const middle = (el) => { const box = el.getBoundingClientRect(); return box.top + box.height / 2; };
    const shown = [...header.querySelector('.popover-header-actions').children].filter((el) => el.getBoundingClientRect().height);
    return { heading: middle(header.querySelector('.popover-heading')), actions: shown.map(middle) };
  });
  expect(middles.actions.length).toBeGreaterThanOrEqual(3);
  for (const at of middles.actions) expect(Math.abs(at - middles.heading)).toBeLessThanOrEqual(1);

  const paused = await page.evaluate(() => window.VeerApp.runAutoRefresh() === null);
  expect(paused).toBe(true);
  await expect(popover).toBeVisible();

  await popover.locator('.plugin-detail-close').last().click();
  const resumed = await page.evaluate(async () => {
    const refresh = window.VeerApp.runAutoRefresh();
    if (!refresh) return false;
    await refresh;
    return true;
  });
  expect(resumed).toBe(true);
});

test('manual dashboard refresh reports successful completion', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const refreshButton = page.locator('#refreshNowBtn');
  await expect(refreshButton).toBeEnabled();
  await refreshButton.click();

  const message = await page.evaluate(() => window.VeerApp.t('toast.refreshed', {
    item: window.VeerApp.t('overview.title')
  }));
  await expect(page.locator('#toastStack')).toContainText(message);
  await expect(refreshButton).toBeEnabled();
});

test('diagnostics shows kernel memory and the eBPF CPU line on the kernel assignments card', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const runtime = {
    available: true, default_engine: 'auto', configured_order: ['tc'], traffic_stats: false, kernel_tc_flow_cache: true,
    active_rule_count: 2, active_range_count: 0, kernel_fallback_rule_count: 0, kernel_fallback_range_count: 0,
    transient_fallback_rule_count: 0, transient_fallback_range_count: 0, retry_pending: false, kernel_retry_count: 0,
    kernel_incremental_retry_count: 0, kernel_incremental_retry_fallback_count: 0, engines: []
  };
  const maps = [
    ['flows_v4', 25200000, 'tc'], ['nat_peers_v4', 13600000, 'tc'], ['nat_ports_v4', 12600000, 'tc'], ['rules_v4', 6200000, 'tc'],
    ['flows_v6', 4096, 'tc'], ['nat_ports_v6', 4096, 'tc'], ['fw_conntrack', 3100000, ''], ['dns_cache', 1100000, ''],
    ['tc_prog_chain', 584, 'tc'], ['stats', 300000, 'tc']
  ].sort((a, b) => b[1] - a[1]).map(([name, bytes, owner], i) => ({ name, id: i + 1, type: 'Hash', key_size: 16, value_size: 64, max_entries: 131072, bytes, owner }));
  let cpu = { bpf_stats_enabled: true, run_time_ns: 2000000000, run_count: 10000000, sampled_at_ns: 5000000000 };
  const memory = () => ({
    kernel_release: '6.12.0-1-amd64', accuracy: 'usage', total_bytes: 63000000, map_count: maps.length, map_bytes: 62200000,
    program_count: 40, program_bytes: 800000, program_translated_bytes: 500000, program_jited_bytes: 300000, scanned_fds: 180, maps, cpu
  });
  await page.route('**/api/kernel/runtime', (route) => route.fulfill({ json: runtime }));
  await page.route('**/api/kernel/memory', (route) => route.fulfill({ json: memory() }));
  await page.evaluate(() => window.VeerApp.stopPolling());
  await navigatePage(page, 'diagnostics');
  const card = page.locator('#kernelRuntimeSummary .kernel-runtime-card').nth(1);
  const zh = testInfo.project.name.startsWith('desktop');
  await expect(card).toContainText(zh ? '内核内存' : 'Kernel memory');
  await expect(card.locator('.kernel-memory-estimate')).toHaveCount(0);
  await expect(card.locator('.kernel-cpu-rate')).toContainText(zh ? 'eBPF 平均 200 ns' : 'eBPF average 200 ns/run');

  // A second sample 5 s later gives the share of one CPU and the run rate.
  cpu = { bpf_stats_enabled: true, run_time_ns: 2050000000, run_count: 10250000, sampled_at_ns: 10000000000 };
  await page.evaluate(() => window.VeerApp.loadKernelRuntime());
  await expect(card.locator('.kernel-cpu-rate')).toContainText('1.00%');
  await expect(card.locator('.kernel-cpu-rate')).toContainText('50.0k');
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('kernel-memory-card.png') });

  await card.locator('.kernel-memory-trigger').click();
  const panel = page.locator('.popover-sections').filter({ has: page.locator('.kernel-memory-maps') });
  await expect(panel).toBeVisible();
  await expect(panel.locator('.kernel-memory-maps dt')).toHaveCount(8);
  await expect(panel.locator('.kernel-memory-maps dt').first()).toContainText('flows_v4');
  await expect(panel.locator('.kernel-memory-other-maps')).not.toHaveAttribute('open', /.*/);
  await expect(panel).not.toContainText('eBPF CPU');
  await page.screenshot({ path: testInfo.outputPath('kernel-memory-panel.png') });
  await page.keyboard.press('Escape');

  // An older kernel with the statistic off: the estimate mark, no CPU line; the details name the sysctl.
  cpu = { bpf_stats_enabled: false };
  await page.route('**/api/kernel/memory', (route) => route.fulfill({ json: Object.assign(memory(), { accuracy: 'footprint', kernel_release: '5.15.0-203-generic' }) }));
  await page.evaluate(() => window.VeerApp.loadKernelRuntime());
  await expect(card.locator('.kernel-memory-estimate')).toBeVisible();
  await expect(card.locator('.kernel-cpu-rate')).toHaveCount(0);
  await expect(card).not.toContainText('eBPF');
  await expect(card).not.toContainText('bpf_stats_enabled');
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('kernel-memory-card-old-kernel.png') });
  await card.locator('.kernel-memory-trigger').click();
  const cpuNote = panel.locator('.kernel-memory-totals');
  await expect(cpuNote).toContainText(zh ? '未统计' : 'not counted');
  await expect(cpuNote).toContainText('kernel.bpf_stats_enabled');
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('kernel-memory-panel-old-kernel.png') });
});

test('diagnostics frames how full each map is by level, and a click leaves no ring around the last reconcile', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const engine = {
    name: 'tc', available: true, loaded: true, attachments_healthy: true, attachments: 8, active_entries: 2300, traffic_stats: true, last_reconcile_mode: 'steady', last_reconcile_ms: 12,
    rules_map_entries: 2300, rules_map_capacity: 16384, flows_map_entries: 150000, flows_map_capacity: 262144, nat_map_entries: 245000, nat_map_capacity: 262144
  };
  const runtime = { available: true, default_engine: 'auto', configured_order: ['tc'], traffic_stats: true, kernel_tc_flow_cache: true, engines: [engine] };
  await page.route('**/api/kernel/runtime', (route) => route.fulfill({ json: runtime }));
  await page.route('**/api/kernel/memory', (route) => route.fulfill({ json: { kernel_release: '6.12.0', accuracy: 'usage', total_bytes: 0, map_count: 0, map_bytes: 0, program_count: 0, program_bytes: 0, maps: [], cpu: { bpf_stats_enabled: false } } }));
  await page.evaluate(() => window.VeerApp.stopPolling());
  await navigatePage(page, 'diagnostics');
  const badges = page.locator('#kernelRuntimeTable .kernel-runtime-map-badge');
  await expect(badges).toHaveCount(3);
  await expect(badges.nth(2)).toContainText('93.5%');
  const look = await badges.evaluateAll((items) => items.map((item) => {
    const style = getComputedStyle(item);
    return { back: style.backgroundColor, text: getComputedStyle(item.querySelector('.kernel-runtime-map-badge-value')).color, inset: parseFloat(style.paddingLeft), left: item.getBoundingClientRect().left, right: item.getBoundingClientRect().right };
  }));
  expect(new Set(look.map((item) => item.back)).size, 'a colour for every level').toBe(3);
  expect(new Set(look.map((item) => item.text)).size).toBe(3);
  for (const item of look) {
    expect(item.back).not.toBe('rgba(0, 0, 0, 0)');
    expect(item.inset).toBeGreaterThanOrEqual(6);
  }
  // Under the pointer, and while its popover is open, a badge has a ring in its own colour.
  const ringed = () => badges.nth(0).evaluate((el) => getComputedStyle(el).borderTopColor === getComputedStyle(el).color);
  expect(await ringed()).toBe(false);
  await badges.nth(0).hover();
  expect(await ringed()).toBe(true);
  await badges.nth(0).click();
  await page.mouse.move(0, 0);
  await expect(badges.nth(0)).toHaveAttribute('aria-expanded', 'true');
  expect(await ringed()).toBe(true);
  await page.keyboard.press('Escape');

  const reconcile = page.locator('#kernelRuntimeTable .kernel-runtime-reconcile-badge');
  const ring = () => reconcile.evaluate((el) => (getComputedStyle(el).outlineStyle === 'none' ? 0 : parseFloat(getComputedStyle(el).outlineWidth)));
  await reconcile.click();
  await expect(reconcile).toBeFocused();
  expect(await ring()).toBe(0);
  // The keyboard still shows where it is.
  await page.keyboard.press('Shift+Tab');
  await page.keyboard.press('Tab');
  await expect(reconcile).toBeFocused();
  expect(await ring()).toBeGreaterThan(0);
  expect(await reconcile.evaluate((el) => parseFloat(getComputedStyle(el).borderRadius))).toBeLessThan(8);
  await page.keyboard.press('Escape');
  await expectNoPageOverflow(page);
});

test('diagnostics opens the last reconcile with the pointer and the keyboard like the other details', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const engine = (name, more) => ({ name, available: true, loaded: true, attachments_healthy: true, attachments: 8, active_entries: 12, last_reconcile_mode: 'steady', last_reconcile_ms: 12, ...more });
  const runtime = { available: true, default_engine: 'auto', configured_order: ['tc', 'xdp'], traffic_stats: false, kernel_tc_flow_cache: true, engines: [
    engine('tc'), engine('xdp', { last_reconcile_mode: 'rebuild', last_reconcile_error: 'attach xdp to eno1: device busy' })] };
  await page.route('**/api/kernel/runtime', (route) => route.fulfill({ json: runtime }));
  await page.route('**/api/kernel/memory', (route) => route.fulfill({ json: { kernel_release: '6.12.0', accuracy: 'usage', total_bytes: 0, map_count: 0, map_bytes: 0, program_count: 0, program_bytes: 0, maps: [], cpu: { bpf_stats_enabled: false } } }));
  await page.evaluate(() => window.VeerApp.stopPolling());
  await navigatePage(page, 'diagnostics');
  const reconcile = page.locator('#kernelRuntimeTable .kernel-runtime-reconcile-badge');
  const details = page.locator('#kernelRuntimeTable .kernel-runtime-detail-trigger');
  const popover = page.locator('#kernelRuntimeFloatingTooltip');
  await expect(reconcile).toHaveCount(2);
  const look = (item) => item.evaluate((el) => {
    const style = getComputedStyle(el);
    return { text: style.color, line: style.textDecorationColor, shift: style.transform, frame: [style.borderTopWidth, style.paddingLeft, style.backgroundColor].join(' ') };
  });
  const press = async (item) => {
    await item.hover();
    await page.mouse.down();
    const { shift } = await look(item);
    await page.mouse.up();
    return shift;
  };
  const down = await press(details.first());
  expect(down).not.toBe('none');
  await page.keyboard.press('Escape');

  for (const [index, error] of [[0, false], [1, true]]) {
    const item = reconcile.nth(index);
    await page.mouse.move(0, 0);
    const rest = await look(item);
    expect(rest.frame, 'text, not a box').toBe('0px 0px rgba(0, 0, 0, 0)');
    expect(rest.line).not.toBe(rest.text);
    await item.hover();
    const over = await look(item);
    expect(over.line, 'the line is as strong as the text').toBe(over.text);
    expect(over.text === rest.text, 'an error stays red').toBe(error);
    expect(await press(item)).toBe(down);
    // The click keeps the popover open, and the trigger marked, once the pointer has left.
    await page.mouse.move(0, 0);
    await expect(popover).toHaveClass(/is-pinned/);
    expect(await look(item)).toEqual(over);
    // Escape closes it for good, also after a click on its text took the focus from the trigger.
    await popover.locator('.popover-title').click();
    await page.mouse.move(0, 0);
    await page.keyboard.press('Escape');
    await expect(popover).toBeHidden();
    await expect(item).toBeFocused();
    expect(await look(item)).toEqual(rest);
    await item.blur();
  }

  // From the keyboard the focus shows a preview; Enter and the space bar keep it open and close it again.
  await reconcile.first().focus();
  await expect(popover).toBeVisible();
  await expect(popover).not.toHaveClass(/is-pinned/);
  for (const key of ['Enter', 'Space']) {
    await page.keyboard.press(key);
    await expect(popover).toHaveClass(/is-pinned/);
    await expect(popover).toContainText('12ms');
    await expect(reconcile.first()).toHaveAttribute('aria-expanded', 'true');
    await page.keyboard.press(key);
    await expect(popover).toBeHidden();
    await expect(reconcile.first()).toHaveAttribute('aria-expanded', 'false');
  }
});

test('diagnostics keeps the detail buttons at the bottom right of their cards', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const runtime = {
    available: true, default_engine: 'auto', configured_order: ['tc'], traffic_stats: false, kernel_tc_flow_cache: true,
    active_rule_count: 2, active_range_count: 0, kernel_map_profile: 'medium', engines: [],
    kernel_capabilities: { os: 'linux', arch: 'amd64', kernel_release: '6.12.0-1-amd64', tc: { available: true }, tcx_attach: { available: true } }
  };
  const memory = {
    kernel_release: '6.12.0-1-amd64', accuracy: 'usage', total_bytes: 63000000, map_count: 1, map_bytes: 62200000, program_count: 40,
    program_bytes: 800000, program_translated_bytes: 500000, program_jited_bytes: 300000, scanned_fds: 180,
    maps: [{ name: 'flows_v4', id: 1, type: 'Hash', key_size: 20, value_size: 104, max_entries: 131072, bytes: 62200000, owner: 'tc' }],
    cpu: { bpf_stats_enabled: false }
  };
  await page.route('**/api/kernel/runtime', (route) => route.fulfill({ json: runtime }));
  await page.route('**/api/kernel/memory', (route) => route.fulfill({ json: memory }));
  await page.evaluate(() => window.VeerApp.stopPolling());
  await navigatePage(page, 'diagnostics');
  const cards = page.locator('#kernelRuntimeSummary .kernel-runtime-card');
  const triggers = ['.kernel-runtime-status-trigger', '.kernel-memory-trigger'];

  // Distances from each button to the content edge of its own card.
  const corner = (index) => cards.nth(index).evaluate((card, selector) => {
    const button = card.querySelector(selector).getBoundingClientRect();
    const box = card.getBoundingClientRect();
    const style = getComputedStyle(card);
    return {
      right: box.right - parseFloat(style.paddingRight) - button.right,
      bottom: box.bottom - parseFloat(style.paddingBottom) - button.bottom,
      top: box.top,
      line: button.bottom
    };
  }, triggers[index]);
  const widths = testInfo.project.name.startsWith('desktop') ? [1440, 1080, 1000, 700] : [375];
  for (const width of widths) {
    await page.setViewportSize({ width, height: 1000 });
    // No CPU line and a short card, then a status card that is the taller one: the line stays shared.
    for (const order of [['tc'], ['tc', 'xdp', 'userspace']]) {
      runtime.configured_order = order;
      await page.evaluate(() => window.VeerApp.loadKernelRuntime());
      await expect(cards.nth(0).locator(triggers[0])).toBeVisible();
      await expect(cards.nth(1).locator(triggers[1])).toBeVisible();
      const [status, kernelMemory] = [await corner(0), await corner(1)];
      for (const at of [status, kernelMemory]) {
        expect(Math.abs(at.right), `right edge at ${width}px`).toBeLessThanOrEqual(1);
        expect(Math.abs(at.bottom), `bottom edge at ${width}px`).toBeLessThanOrEqual(1);
      }
      if (width >= 680) {
        expect(Math.abs(status.top - kernelMemory.top), `one row at ${width}px`).toBeLessThanOrEqual(1);
        expect(Math.abs(status.line - kernelMemory.line), `one line at ${width}px`).toBeLessThanOrEqual(1);
      }
    }
    await expectNoPageOverflow(page);
    await page.locator('#kernelRuntimeSummary').screenshot({ path: testInfo.outputPath(`detail-buttons-${width}.png`) });
  }
});

test('diagnostics counts the traffic steered to a plugin exit', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const zh = testInfo.project.name.startsWith('desktop');
  // The LAN's traffic matches the Egress NAT and is steered to the VPN exit: it counts for the exit only.
  const targetID = 0xffff0000 + 64001;
  const items = [
    {
      egress_nat_id: 3, parent_interface: 'vmbr1', child_interface: '', out_interface: 'eno1', out_source_ip: '', protocol: 'tcp+udp+icmp', nat_type: 'symmetric',
      active_conns: 0, nat_table_size: 0, total_conns: 0, speed_in: 0, speed_out: 0, bytes_in: 0, bytes_out: 0
    },
    {
      egress_nat_id: targetID, egress_id: 64001, plugin_id: 'vpn_core', remark: 'VPN exit-hk', parent_interface: '', child_interface: '',
      out_interface: 'veervpn1', out_source_ip: '', protocol: '', nat_type: '',
      active_conns: 30, nat_table_size: 12, total_conns: 1840, speed_in: 1572864, speed_out: 20971520, bytes_in: 734003200, bytes_out: 8589934592
    }
  ];
  await page.route('**/api/kernel/runtime', (route) => route.fulfill({ json: { available: true, default_engine: 'auto', configured_order: ['tc'], traffic_stats: true, engines: [] } }));
  await page.route('**/api/kernel/memory', (route) => route.fulfill({ json: {} }));
  await page.route('**/api/egress-nats/stats?*', (route) => route.fulfill({ json: { page: 1, page_size: 20, total: items.length, sort_asc: true, items } }));
  await page.route('**/api/stats/current-conns', (route) => route.fulfill({ json: {
    rules: [], ranges: [], sites: [], egress_nats: [{ egress_nat_id: 3, current_conns: 0 }, { egress_nat_id: targetID, current_conns: 42, egress_id: 64001 }]
  } }));
  await page.evaluate(() => window.VeerApp.stopPolling());
  await navigatePage(page, 'diagnostics');
  await page.evaluate(() => window.VeerApp.loadEgressNATStats());
  const section = page.locator('#egressNATStatsSection');
  const row = section.locator('tbody tr').filter({ hasText: 'veervpn1' });
  await expect(row).toHaveCount(1);
  await page.locator('#refreshCurrentConnsBtn').click();
  const cells = row.locator('td');
  await expect(cells).toHaveCount(13);
  await expect(cells.nth(0)).toHaveText('vpn_core');
  await expect(cells.nth(0).locator('span')).toHaveAttribute('title', zh ? '插件 vpn_core 的出口目标 64001 · VPN exit-hk' : 'Egress target 64001 of the vpn_core plugin · VPN exit-hk');
  await expect(cells.nth(7)).toHaveText('42');
  await expect(cells.nth(8)).toHaveText('1840');
  const shown = await page.evaluate((item) => [item.speed_in, item.speed_out].map(window.VeerApp.formatSpeed).concat([item.bytes_in, item.bytes_out].map(window.VeerApp.formatBytes)), items[1]);
  for (const [index, text] of shown.entries()) await expect(cells.nth(9 + index)).toHaveText(text);
  await expect(section.locator('tbody tr').filter({ hasText: 'eno1' }).locator('td').nth(7)).toHaveText('0');
  // Thirteen columns never run into each other, in both languages; on a phone they are a card's fields.
  for (const locale of ['zh-CN', 'en-US']) {
    await page.evaluate((next) => window.VeerApp.setLocale(next), locale);
    const overflowing = await section.locator('#egressNATStatsTable').evaluate((table) => [...table.querySelectorAll('thead th, tbody tr:last-child td')]
      .filter((cell) => cell.scrollWidth > cell.clientWidth + 1).map((cell) => cell.cellIndex + ' ' + cell.textContent.trim()));
    expect(overflowing, locale).toEqual([]);
    await expectNoPageOverflow(page);
    await section.screenshot({ path: testInfo.outputPath('egress-target-stats-' + locale + '.png') });
  }
});

test('diagnostics notes the module build Veer runs after a kernel upgrade', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const release = '7.0.14-29-pve';
  const headers = `kernel headers for ${release} not found in /lib/modules/${release}/build (install proxmox-headers-${release})`;
  let helper = {
    name: 'veer_kfuncs', compiled: true, loaded: false, available: false, module_installed: false, kernel_release: release,
    module_path: `/opt/veer/kernel/${release}/veer_kfuncs.ko`, other_module_releases: ['6.17.13-3-pve'], dkms_version: '1.3.0-5c1e9a07',
    reason: `no veer_kfuncs.ko for running kernel ${release}; Veer is building it in the background`,
    rebuild_command: '/opt/veer/veer kfuncs build',
    auto_build: { kernel_release: release, origin: 'boot', state: 'building', source: '5c1e9a07' }
  };
  const runtime = () => ({
    available: true, default_engine: 'auto', configured_order: ['tc'], traffic_stats: false, kernel_tc_flow_cache: true,
    active_rule_count: 0, active_range_count: 0, kernel_fallback_rule_count: 0, kernel_fallback_range_count: 0,
    transient_fallback_rule_count: 0, transient_fallback_range_count: 0, retry_pending: false, kernel_retry_count: 0,
    kernel_incremental_retry_count: 0, kernel_incremental_retry_fallback_count: 0, engines: [],
    kernel_capabilities: { os: 'linux', arch: 'amd64', kernel_release: release },
    kernel_helper_module: helper
  });
  await page.route('**/api/kernel/runtime', (route) => route.fulfill({ json: runtime() }));
  await page.route('**/api/kernel/memory', (route) => route.fulfill({ json: {
    kernel_release: release, accuracy: 'usage', total_bytes: 0, map_count: 0, map_bytes: 0, program_count: 0, program_bytes: 0,
    scanned_fds: 0, maps: [], cpu: { bpf_stats_enabled: false }
  } }));
  await page.evaluate(() => window.VeerApp.stopPolling());
  await navigatePage(page, 'diagnostics');
  const zh = testInfo.project.name.startsWith('desktop');
  const note = page.locator('#kernelRuntimeSummary .kernel-runtime-note').filter({ hasText: release });
  await expect(note).toHaveCount(1);
  await expect(note).toContainText(zh ? '正在后台编译' : 'building it in the background');
  await expect(note).not.toContainText('/opt/veer/veer kfuncs build');
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('kernel-helper-building.png') });

  // Failed for want of headers: the reason and the command to run by hand,
  // also with no module installed for any other kernel (DKMS opted in).
  helper = Object.assign({}, helper, {
    other_module_releases: [], reason: `no veer_kfuncs.ko for running kernel ${release}; the automatic build failed: ${headers}`,
    auto_build: { kernel_release: release, origin: 'boot', state: 'failed', source: '5c1e9a07', headers_missing: true, reason: headers }
  });
  await page.evaluate(() => window.VeerApp.loadKernelRuntime());
  await expect(note).toContainText(headers);
  await expect(note).toContainText('/opt/veer/veer kfuncs build');
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('kernel-helper-failed.png') });

  // Loaded after the hot restart: no note.
  helper = Object.assign({}, helper, { loaded: true, available: true, module_installed: true, reason: '',
    auto_build: { kernel_release: release, origin: 'boot', state: 'built', source: '5c1e9a07' } });
  await page.evaluate(() => window.VeerApp.loadKernelRuntime());
  await expect(note).toHaveCount(0);
});

test('devices page shows rates from two samples, connections and host names as text', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const zh = testInfo.project.name.startsWith('desktop');
  const MiB = 1024 * 1024;
  const hostile = '<img src=x onerror="window.devicePwned=1">phone';
  let sample = 0;
  const list = () => {
    const at = 1765000000000 + sample * 5000;
    const grow = sample;
    return {
      enabled: true, capacity: 4095, sampled_at_ms: at, connections_sampled_at_ms: at,
      devices: [
        { mac: '02:00:00:00:00:0b', hostname: '', reservation: { interface: 'br-lan', address: '192.168.1.20', remark: 'printer' }, addresses: ['192.168.1.20'], interface: 'br-lan', port: 'lan1', online: true, sources: ['table', 'reservation'], upload_bytes: 4096 + grow * 5 * 2048, download_bytes: 8192 + grow * 5 * 10240, connections: 3, tcp_latency: { samples: 0, late: 0 } },
        { mac: '02:00:00:00:00:0c', hostname: 'tv', addresses: [], interface: 'br-lan', port: '', online: false, sources: ['lease'], upload_bytes: 0, download_bytes: 0 },
        { mac: '02:00:00:00:00:0a', hostname: hostile, addresses: ['192.168.1.10', '2001:db8:1::a', 'fe80::a'], interface: 'br-lan', port: 'lan0', online: true, sources: ['table', 'lease', 'neighbour'], upload_bytes: 6 * MiB + grow * 5 * 2 * MiB, download_bytes: 9 * MiB + grow * 5 * 3 * MiB, connections: 12, tcp_latency: { samples: 40, late: 2, median_us: 23400, p90_us: 81000 } }
      ]
    };
  };
  let off = false;
  const countReads = [];
  // The sidebar badge: the fixture's empty list on the first load.
  const navCount = page.locator('#tab-devices-button .nav-count');
  await expect(navCount).toHaveText('0');
  await page.route(/\/api\/devices(\?|$)/, (route) => {
    const connections = new URL(route.request().url()).searchParams.get('connections');
    // Only the badge's read on another page skips the connection scan.
    if (connections === null) { countReads.push(route.request().url()); return route.fulfill({ json: { enabled: true, capacity: 4095, sampled_at_ms: 1, devices: list().devices.slice(0, 2) } }); }
    expect(connections).toBe('1');
    return route.fulfill({ json: off ? { enabled: false, capacity: 0, sampled_at_ms: 0, devices: list().devices.map((d) => Object.assign({}, d, { upload_bytes: 0, download_bytes: 0, connections: undefined })) } : list() });
  });
  await page.evaluate(() => window.VeerApp.stopPolling());
  await navigatePage(page, 'devices');
  const panel = page.locator('#tab-devices');
  await expect(panel).toBeVisible();
  await expect(page).toHaveURL(/#devices$/);
  await expect(page.locator('#pageTitle')).toHaveText(zh ? '终端' : 'Devices');
  const rows = page.locator('#devicesBody tr');
  await expect(rows).toHaveCount(3);
  await expect(navCount).toHaveText('3');
  // One sample: no rate yet.
  await expect(rows.first().locator('td.device-rate').first()).toHaveText('-');

  // By address, and the header says so.
  const byAddress = page.locator('#devicesTable th[data-sort="address"]');
  await expect(byAddress).toHaveAttribute('aria-sort', 'ascending');
  await expect(byAddress).toHaveClass(/sort-asc/);
  const order = () => rows.evaluateAll((items) => items.map((item) => item.dataset.mac.slice(-2)));
  expect(await order()).toEqual(['0a', '0b', '0c']);
  const reset = page.locator('#clearDevicesFilter');
  await expect(reset).toBeHidden();

  sample = 1;
  await page.evaluate(() => window.VeerApp.loadDevices());
  // Rates do not move the rows. The host name is text, never markup.
  expect(await order()).toEqual(['0a', '0b', '0c']);
  const first = rows.first();
  await expect(first).toHaveAttribute('data-mac', '02:00:00:00:00:0a');
  await expect(first.locator('.device-name')).toHaveText(hostile);
  await expect(page.locator('#devicesBody img')).toHaveCount(0);
  expect(await page.evaluate(() => window.devicePwned)).toBeUndefined();
  await expect(first.locator('td.device-rate').nth(0)).toHaveText('2.0 MB/s');
  await expect(first.locator('td.device-rate').nth(1)).toHaveText('3.0 MB/s');
  await expect(first.locator('.device-more')).toHaveText('+2');
  await expect(first.locator('td.device-connections .mono')).toHaveText('12');
  const latency = first.locator('td.device-connections .device-sub');
  await expect(latency).toHaveText(zh ? '握手 23 ms' : 'opens in 23 ms');
  await expect(latency).toHaveAttribute('title', zh
    ? '最近一两分钟 40 个 TCP 连接：一半在 23 ms 内建立，九成在 81 ms 内。 另有 2 个用了 1 秒以上。'
    : '40 TCP connections in the last minute or two: half opened within 23 ms, nine in ten within 81 ms. 2 more took a second or longer.');
  const printer = rows.nth(1);
  await expect(printer.locator('.device-name')).toHaveText('printer');
  await expect(printer.locator('td.device-rate').nth(0)).toHaveText('2.0 KB/s');
  await expect(printer.locator('td.device-connections')).toHaveText('3');
  // A lease-only device is not counted.
  const tv = rows.nth(2);
  await expect(tv.locator('td.device-rate').nth(0)).toHaveText('-');
  await expect(tv.locator('td.device-connections')).toHaveText('-');
  await expect(tv.locator('.badge')).toHaveText(zh ? '离线' : 'Offline');
  const kpis = page.locator('#devicesKpis .kpi-value');
  await expect(kpis.nth(0)).toHaveText('2 / 3');
  await expect(kpis.nth(3)).toHaveText('15');
  await expect(page.locator('#devicesNotice')).toBeHidden();
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('devices-page.png'), fullPage: true });

  // Search and a column sort.
  await page.locator('#devicesSearchInput').fill('lan1');
  await expect(rows).toHaveCount(1);
  await page.locator('#clearDevicesFilter').click();
  await expect(rows).toHaveCount(3);
  const byConnections = page.locator('#devicesTable th[data-sort="connections"]');
  await byConnections.click();
  await expect(rows.first()).toHaveAttribute('data-mac', '02:00:00:00:00:0c');
  await expect(byAddress).toHaveAttribute('aria-sort', 'none');
  // The third click goes back to the order by address.
  await byConnections.click();
  expect(await order()).toEqual(['0a', '0b', '0c']);
  await expect(byConnections).toHaveAttribute('aria-sort', 'descending');
  await byConnections.click();
  await expect(byConnections).toHaveAttribute('aria-sort', 'none');
  await expect(byAddress).toHaveAttribute('aria-sort', 'ascending');
  // Turning that around is a change of the view, which Reset View takes back.
  await expect(reset).toBeHidden();
  await byAddress.click();
  await expect(byAddress).toHaveAttribute('aria-sort', 'descending');
  expect(await order()).toEqual(['0c', '0b', '0a']);
  await reset.click();
  await expect(byAddress).toHaveAttribute('aria-sort', 'ascending');
  await expect(reset).toBeHidden();

  // The table off: the notice, and no rate, total or connection.
  off = true;
  await page.evaluate(() => window.VeerApp.loadDevices());
  const notice = page.locator('#devicesNotice');
  await expect(notice).toBeVisible();
  await expect(notice).toHaveText(zh ? '终端表未开启，速率、累计流量和连接数暂不可用；在“设置”里打开“按终端统计”并重启后即可查看。' : 'The device table is off, so rates, totals and connections are unavailable. Turn on "Per-device accounting" under Settings and restart to see them.');
  await expect(notice).not.toContainText('device_table');
  // A quiet hint: as wide as its text, in the page's neutral colours.
  const look = await notice.evaluate((el) => {
    const style = getComputedStyle(el);
    const probe = document.createElement('div');
    probe.style.cssText = 'color: var(--ink-2); background: var(--surface-2)';
    document.body.appendChild(probe);
    const want = getComputedStyle(probe);
    const out = { color: style.color, background: style.backgroundColor, wantColor: want.color, wantBackground: want.backgroundColor, width: el.getBoundingClientRect().width, parent: el.parentElement.getBoundingClientRect().width };
    probe.remove();
    return out;
  });
  expect([look.color, look.background]).toEqual([look.wantColor, look.wantBackground]);
  if (testInfo.project.name.startsWith('desktop')) expect(look.width).toBeLessThan(look.parent);
  await expectReadableThemes(page, page.locator('#tab-devices'));
  await page.screenshot({ path: testInfo.outputPath('devices-page-table-off-dark.png'), fullPage: true });
  await page.evaluate(() => window.VeerApp.setTheme('light'));
  await expect(page.locator('#devicesBody td.device-connections')).toHaveText(['-', '-', '-']);
  await expect(kpis.nth(1)).toHaveText('—');
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('devices-page-table-off.png'), fullPage: true });
  // The cross puts the notice away, and it stays away when the page refreshes.
  const closeNotice = notice.getByRole('button', { name: zh ? '关闭提示' : 'Dismiss', exact: true });
  await expect(closeNotice).toHaveText('');
  await closeNotice.click();
  await expect(notice).toBeHidden();
  await page.evaluate(() => window.VeerApp.loadDevices());
  await expect(kpis.nth(1)).toHaveText('—');
  await expect(notice).toBeHidden();

  // The page has its own address.
  await page.evaluate(() => { window.location.hash = '#rules'; });
  await expect(page.locator('#tab-rules')).toBeVisible();
  // Elsewhere a full refresh reads the badge without the connection scan.
  await page.evaluate(() => window.VeerApp.refreshDashboard({}));
  await expect(navCount).toHaveText('2');
  expect(countReads.length).toBeGreaterThan(0);
  await page.evaluate(() => { window.location.hash = '#devices'; });
  await expect(panel).toBeVisible();
});

test('devices page limits, blocks, unblocks, clears and reserves, and turns off in read-only mode', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const zh = testInfo.project.name.startsWith('desktop');
  const L = (cn, en) => (zh ? cn : en);
  const devices = {
    '02:00:00:00:00:0a': { mac: '02:00:00:00:00:0a', hostname: 'laptop', addresses: ['192.168.1.10', 'fe80::a'], interface: 'br-lan', port: 'lan0', online: true, lease: { interface: 'br-lan', address: '192.168.1.10', expires_at: '2027-01-15T08:00:00Z' }, sources: ['table', 'neighbour', 'lease'], upload_bytes: 0, download_bytes: 0, upload_kbps: 0, download_kbps: 0, blocked: false, connections: 4 },
    '02:00:00:00:00:0b': { mac: '02:00:00:00:00:0b', hostname: 'printer', addresses: ['192.168.1.20'], interface: 'br-lan', port: 'lan1', online: true, reservation: { interface: 'br-lan', address: '192.168.1.20', remark: 'printer' }, sources: ['table', 'neighbour', 'reservation'], upload_bytes: 0, download_bytes: 0, upload_kbps: 0, download_kbps: 0, blocked: false, connections: 0 },
    '02:00:00:00:00:0d': { mac: '02:00:00:00:00:0d', hostname: 'iot', addresses: ['10.10.0.5'], interface: 'br-guest', port: '', online: true, sources: ['table', 'neighbour'], upload_bytes: 0, download_bytes: 0, upload_kbps: 0, download_kbps: 0, blocked: false, connections: 1 },
    '02:00:00:00:00:0e': { mac: '02:00:00:00:00:0e', name: 'Front door', hostname: 'camera', addresses: ['192.168.50.7'], interface: 'br-home', port: 'lan3', online: true, sources: ['table', 'neighbour'], upload_bytes: 0, download_bytes: 0, upload_kbps: 0, download_kbps: 0, blocked: false, connections: 1 }
  };
  let readOnly = '0';
  let sample = 0;
  const writes = [];
  // br-home belongs to a LAN plugin that takes reservations for its DHCPv4.
  const lanPlugin = { id: 'lan_core', name: 'LAN Core', version: '1.7.0', kind: 'control', status: 'active', enabled: true, resources: [], actions: [], services: [{ id: 'lan.adapter', version: '1.1.0', actions: ['set_reservation'], resources: ['dhcpv4_plans'] }] };
  let refuseReservation = true;
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins: pluginCatalog.plugins.filter((item) => item.id !== 'lan_core').concat(lanPlugin) } }));
  await page.route('**/api/plugins/lan_core/resources/dhcpv4_plans?*', (route) => route.fulfill({ json: { records: [{ key: 'home', enabled: true, data: { bridge: 'br-home', enabled: true } }] } }));
  await page.route('**/api/plugins/lan_core/actions/set_reservation', (route) => {
    if (refuseReservation) return route.fulfill({ status: 500, json: { error: '192.168.50.7 is already reserved for 02:00:00:00:00:0f' } });
    writes.push({ method: route.request().method(), body: route.request().postDataJSON() });
    devices['02:00:00:00:00:0e'].reservation = { interface: 'br-home', address: '192.168.50.7', remark: 'camera' };
    return route.fulfill({ json: { status: 'ok' } });
  });
  await page.route('**/api/managed-networks', (route) => route.fulfill({ json: [{ id: 3, name: 'LAN', bridge: 'br-lan', enabled: true, ipv4_enabled: true }] }));
  await page.route(/\/api\/devices(\?|$)/, (route) => {
    sample += 1;
    return route.fulfill({ json: { enabled: true, capacity: 4095, sampled_at_ms: 1765000000000 + sample * 5000, devices: Object.values(devices) }, headers: { 'X-Veer-Read-Only': readOnly } });
  });
  await page.route(/\/api\/devices\/[^/]+\/policy$/, (route) => {
    const request = route.request();
    const mac = decodeURIComponent(new URL(request.url()).pathname.split('/')[3]);
    const device = devices[mac];
    const body = request.method() === 'PUT' ? request.postDataJSON() : null;
    writes.push({ method: request.method(), mac, body });
    const wasBlocked = device.blocked;
    Object.assign(device, body || { upload_kbps: 0, download_kbps: 0, blocked: false });
    return route.fulfill({ json: Object.assign({}, device, body && body.blocked && !wasBlocked ? { evicted: 5 } : {}) });
  });
  await page.route('**/api/managed-network-reservations', (route) => {
    writes.push({ method: route.request().method(), body: route.request().postDataJSON() });
    devices['02:00:00:00:00:0a'].reservation = { interface: 'br-lan', address: '192.168.1.10', remark: 'laptop' };
    return route.fulfill({ status: 201, json: { id: 9 } });
  });
  await page.evaluate(async () => { await window.VeerApp.loadPlugins(); window.VeerApp.stopPolling(); });
  await navigatePage(page, 'devices');
  const row = (mac) => page.locator(`#devicesBody tr[data-mac="${mac}"]`);
  const laptop = row('02:00:00:00:00:0a');
  await expect(laptop).toBeVisible();
  const menuOf = async (target) => {
    await target.locator('.action-dropdown-trigger').click();
    const items = target.locator('.action-dropdown-menu button');
    await expect(items.first()).toBeVisible();
    return items;
  };
  const closeMenu = () => page.keyboard.press('Escape');

  // The actions: reservation only on a network that takes it, none when one exists.
  await expect(await menuOf(laptop)).toHaveText([L('命名', 'Rename'), L('限速', 'Limit'), L('断流', 'Block'), L('固定 IP', 'Reserve IP')]);
  // Only what cuts something off has a colour.
  const colours = await laptop.locator('.action-dropdown-menu button').evaluateAll((items) => items.map((item) => getComputedStyle(item).color));
  const danger = await cssColour(page, '--danger');
  expect(colours.map((colour) => colour === danger)).toEqual([false, false, true, false]);
  await closeMenu();
  await expect(await menuOf(row('02:00:00:00:00:0b'))).toHaveText([L('命名', 'Rename'), L('限速', 'Limit'), L('断流', 'Block')]);
  await closeMenu();
  await expect(await menuOf(row('02:00:00:00:00:0d'))).toHaveText([L('命名', 'Rename'), L('限速', 'Limit'), L('断流', 'Block')]);
  await closeMenu();

  // A limit in Mbit/s goes out as kbit/s; a bad value stays in the dialog.
  const dialog = page.locator('#deviceLimitModal');
  await (await menuOf(laptop)).filter({ hasText: L('限速', 'Limit') }).click();
  await expect(dialog).toBeVisible();
  await expect(page.locator('#deviceLimitTarget')).toHaveText('laptop (02:00:00:00:00:0a)');
  await expect(page.locator('#deviceLimitUpload')).toBeFocused();
  await page.locator('#deviceLimitUpload').fill('abc');
  await page.locator('#deviceLimitSubmitBtn').click();
  await expect(page.locator('#deviceLimitError')).toHaveText(L('请输入数字', 'Enter a number'));
  expect(writes).toHaveLength(0);
  await page.locator('#deviceLimitUpload').fill('2.5');
  await expect(page.locator('#deviceLimitError')).toBeHidden();
  await page.locator('#deviceLimitDownload').fill('10');
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('devices-limit-dialog.png') });
  await page.locator('#deviceLimitDownload').press('Enter');
  await expect(dialog).toBeHidden();
  expect(writes.pop()).toEqual({ method: 'PUT', mac: '02:00:00:00:00:0a', body: { upload_kbps: 2500, download_kbps: 10000, blocked: false } });
  await expect(laptop.locator('.device-status .badge-warning')).toHaveText(L('限速 ↑2.5 ↓10 Mbit/s', 'Limited ↑2.5 ↓10 Mbit/s'));
  // Escape closes the dialog without a write.
  await (await menuOf(laptop)).filter({ hasText: L('限速', 'Limit') }).click();
  await expect(page.locator('#deviceLimitUpload')).toHaveValue('2.5');
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  expect(writes).toHaveLength(0);

  // Block: a confirmation that names the scope, the limits kept, the eviction reported.
  await (await menuOf(laptop)).filter({ hasText: L('断流', 'Block') }).click();
  await expect(page.locator('#confirmModal')).toBeVisible();
  await expect(page.locator('#confirmMessage')).toContainText('IPv6');
  await expect(page.locator('#confirmMessage')).toContainText('(02:00:00:00:00:0a)');
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes.pop()).toEqual({ method: 'PUT', mac: '02:00:00:00:00:0a', body: { upload_kbps: 2500, download_kbps: 10000, blocked: true } });
  await expect(page.locator('.toast-success').last()).toContainText(L('移除 5 个连接条目', 'removed 5 connection entries'));
  await expect(laptop.locator('.device-status .badge-error')).toHaveText(L('已断流', 'Blocked'));
  await expect(await menuOf(laptop)).toHaveText([L('命名', 'Rename'), L('限速', 'Limit'), L('恢复', 'Unblock'), L('清除策略', 'Clear policy'), L('固定 IP', 'Reserve IP')]);
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('devices-blocked.png'), fullPage: true });

  // Unblock keeps the limits; clear deletes the policy.
  await laptop.locator('.action-dropdown-menu button').filter({ hasText: L('恢复', 'Unblock') }).click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes.pop()).toEqual({ method: 'PUT', mac: '02:00:00:00:00:0a', body: { upload_kbps: 2500, download_kbps: 10000, blocked: false } });
  await expect(laptop.locator('.device-status .badge-error')).toHaveCount(0);
  await (await menuOf(laptop)).filter({ hasText: L('清除策略', 'Clear policy') }).click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes.pop()).toEqual({ method: 'DELETE', mac: '02:00:00:00:00:0a', body: null });
  await expect(laptop.locator('.device-status .badge')).toHaveCount(1);

  // Reserve the lease address on the managed network.
  await (await menuOf(laptop)).filter({ hasText: L('固定 IP', 'Reserve IP') }).click();
  await expect(page.locator('#confirmMessage')).toContainText('192.168.1.10');
  await expect(page.locator('#confirmMessage')).toContainText('LAN');
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes.pop()).toEqual({ method: 'POST', body: { managed_network_id: 3, mac_address: '02:00:00:00:00:0a', ipv4_address: '192.168.1.10', remark: 'laptop' } });
  await expect(await menuOf(laptop)).toHaveText([L('命名', 'Rename'), L('限速', 'Limit'), L('断流', 'Block')]);
  await closeMenu();

  // On a LAN plugin's network the plugin takes it; a refusal is shown and changes nothing.
  // The remark is the host name: the name given here can be taken back, a copy of it would stay.
  const camera = row('02:00:00:00:00:0e');
  for (const refused of [true, false]) {
    refuseReservation = refused;
    await (await menuOf(camera)).filter({ hasText: L('固定 IP', 'Reserve IP') }).click();
    await expect(page.locator('#confirmMessage')).toContainText('192.168.50.7');
    await expect(page.locator('#confirmMessage')).toContainText('LAN home');
    await page.locator('#confirmSubmitBtn').click();
    if (refused) await expect(page.locator('.toast-error').last()).toContainText('already reserved');
  }
  // The browser reports the refused request itself.
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
  await expect.poll(() => writes.length).toBe(1);
  expect(writes.pop()).toEqual({ method: 'POST', body: { payload: { lan_id: 'home', mac_address: '02:00:00:00:00:0e', ipv4_address: '192.168.50.7', remark: 'camera' } } });
  await expect(await menuOf(camera)).toHaveText([L('命名', 'Rename'), L('限速', 'Limit'), L('断流', 'Block')]);
  await closeMenu();

  // Read-only: every menu off, with the reason.
  readOnly = '1';
  await page.evaluate(() => window.VeerApp.loadDevices());
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.readOnly)).toBe(true);
  const triggers = page.locator('#devicesBody .action-dropdown-trigger');
  await expect(triggers).toHaveCount(4);
  for (let i = 0; i < 4; i += 1) {
    await expect(triggers.nth(i)).toBeDisabled();
    await expect(triggers.nth(i)).toHaveAttribute('title', L('只读模式下不能修改', 'Read-only mode: changes are off'));
  }
  readOnly = '0';
  await page.evaluate(() => window.VeerApp.loadDevices());
  await expect(triggers.first()).toBeEnabled();
});

test('devices page deletes an offline record, cleans up offline devices and sets the automatic cleanup', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const zh = testInfo.project.name.startsWith('desktop');
  const L = (cn, en) => (zh ? cn : en);
  const base = { interface: 'br-lan', port: '', upload_bytes: 0, download_bytes: 0, upload_kbps: 0, download_kbps: 0, blocked: false };
  let devices = [
    Object.assign({}, base, { mac: '02:00:00:00:00:0a', hostname: 'laptop', addresses: ['192.168.1.10'], port: 'lan0', online: true, sources: ['table', 'neighbour'], connections: 4, removable: false }),
    Object.assign({}, base, { mac: '02:00:00:00:00:0b', hostname: 'guest-phone', addresses: [], online: false, sources: ['table'], removable: true }),
    Object.assign({}, base, { mac: '02:00:00:00:00:0c', hostname: 'tablet', addresses: [], online: false, sources: ['table', 'lease'], lease: { interface: 'br-lan', address: '192.168.1.50', expires_at: '2027-01-15T08:00:00Z' }, removable: true }),
    Object.assign({}, base, { mac: '02:00:00:00:00:0d', hostname: 'tv', addresses: [], online: false, sources: ['table'], blocked: true, removable: false }),
    Object.assign({}, base, { mac: '02:00:00:00:00:0e', hostname: 'random', addresses: [], online: false, sources: ['table'], removable: true })
  ];
  let days = 30;
  let readOnly = '0';
  let failSettings = false;
  const writes = [];
  const listJSON = () => ({ enabled: true, capacity: 4095, sampled_at_ms: 1765000000000, devices, cleanup: { auto_cleanup_days: days, removable: devices.filter((d) => d.removable).length } });
  await page.route('**/api/managed-networks', (route) => route.fulfill({ json: [] }));
  await page.route(/\/api\/devices(\?|$)/, (route) => route.fulfill({ json: listJSON(), headers: { 'X-Veer-Read-Only': readOnly } }));
  await page.route(/\/api\/devices\/[^/?]+$/, (route) => {
    const request = route.request();
    const name = decodeURIComponent(new URL(request.url()).pathname.split('/')[3]);
    const body = request.method() === 'GET' ? null : request.postDataJSON();
    writes.push({ method: request.method(), name, body });
    if (name === 'settings') {
      if (failSettings) return route.fulfill({ status: 500, json: { error: 'store device settings: disk I/O error' } });
      days = body.auto_cleanup_days;
      return route.fulfill({ json: { auto_cleanup_days: days } });
    }
    if (name === 'cleanup') {
      const removed = devices.filter((d) => d.removable).map((d) => d.mac);
      devices = devices.filter((d) => !d.removable);
      return route.fulfill({ json: { removed, count: removed.length } });
    }
    devices = devices.filter((d) => d.mac !== name);
    return route.fulfill({ json: { removed: [name], count: 1 } });
  });
  await page.evaluate(() => window.VeerApp.stopPolling());
  await navigatePage(page, 'devices');
  const row = (mac) => page.locator(`#devicesBody tr[data-mac="${mac}"]`);
  await expect(row('02:00:00:00:00:0a')).toBeVisible();
  const menuOf = async (target) => {
    await target.locator('.action-dropdown-trigger').click();
    const items = target.locator('.action-dropdown-menu button');
    await expect(items.first()).toBeVisible();
    return items;
  };

  // The tools sit in the page header: a labelled select and one quiet button.
  const heading = page.locator('.page-heading-actions');
  const setting = heading.locator('#devicesAutoCleanup');
  const clean = heading.getByRole('button', { name: L('清理离线', 'Clean Up Offline'), exact: true });
  await expect(clean).toBeVisible();
  await expect(clean).toBeEnabled();
  await expect(setting).toHaveValue('30');
  await expect(setting).toHaveAccessibleName(new RegExp('^' + L('离线自动清理', 'Auto clean-up')));
  await expect(setting.locator('option')).toHaveText([L('关闭', 'Off'), L('7 天', '7 days'), L('14 天', '14 days'), L('30 天', '30 days'), L('60 天', '60 days'), L('90 天', '90 days'), L('180 天', '180 days'), L('365 天', '365 days')]);
  const look = await page.evaluate(() => {
    const button = document.getElementById('cleanOfflineDevicesBtn');
    const select = document.getElementById('devicesAutoCleanup');
    const style = (el) => { const s = getComputedStyle(el); return { height: el.getBoundingClientRect().height, background: s.backgroundColor, radius: s.borderTopLeftRadius }; };
    return { button: style(button), select: style(select) };
  });
  expect(look.select.height).toBe(look.button.height);
  expect(look.select.radius).toBe(look.button.radius);
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('devices-cleanup-tools.png'), fullPage: true });

  // Delete sits last in the menu, only on removable rows, and keeps the row height.
  const heights = async () => page.locator('#devicesBody tr').evaluateAll((rows) => Object.fromEntries(rows.map((r) => [r.dataset.mac, Math.round(r.getBoundingClientRect().height)])));
  const before = await heights();
  await expect(await menuOf(row('02:00:00:00:00:0b'))).toHaveText([L('命名', 'Rename'), L('限速', 'Limit'), L('断流', 'Block'), L('删除', 'Delete')]);
  await page.keyboard.press('Escape');
  await expect(await menuOf(row('02:00:00:00:00:0a'))).toHaveText([L('命名', 'Rename'), L('限速', 'Limit'), L('断流', 'Block')]);
  await page.keyboard.press('Escape');
  await expect(await menuOf(row('02:00:00:00:00:0d'))).toHaveText([L('命名', 'Rename'), L('限速', 'Limit'), L('恢复', 'Unblock'), L('清除策略', 'Clear policy')]);
  await page.keyboard.press('Escape');

  // A cancelled confirmation writes nothing; a confirmed one deletes the record.
  const remove = (await menuOf(row('02:00:00:00:00:0b'))).filter({ hasText: L('删除', 'Delete') });
  await expect(remove).toHaveCSS('color', await page.evaluate(() => { const p = document.createElement('i'); p.style.color = 'var(--danger)'; document.body.appendChild(p); const c = getComputedStyle(p).color; p.remove(); return c; }));
  await remove.click();
  await expect(page.locator('#confirmModal')).toBeVisible();
  await expect(page.locator('#confirmTitle')).toHaveText(L('删除终端记录', 'Delete device record'));
  await expect(page.locator('#confirmMessage')).toContainText('guest-phone');
  await expect(page.locator('#confirmMessage')).not.toContainText(L('租约', 'lease'));
  await page.locator('#confirmCancelBtn').click();
  await expect(page.locator('#confirmModal')).toBeHidden();
  expect(writes).toHaveLength(0);
  await (await menuOf(row('02:00:00:00:00:0b'))).filter({ hasText: L('删除', 'Delete') }).click();
  await expect(page.locator('#confirmSubmitBtn')).toHaveText(L('删除', 'Delete'));
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes.pop()).toEqual({ method: 'DELETE', name: '02:00:00:00:00:0b', body: null });
  await expect(page.locator('.toast-success').last()).toContainText(L('已删除 guest-phone 的记录', 'Deleted the record of guest-phone'));
  await expect(row('02:00:00:00:00:0b')).toHaveCount(0);
  const after = await heights();
  delete before['02:00:00:00:00:0b'];
  expect(after).toEqual(before);
  // A device still holding a lease says it stays listed until the lease ends.
  await (await menuOf(row('02:00:00:00:00:0c'))).filter({ hasText: L('删除', 'Delete') }).click();
  await expect(page.locator('#confirmMessage')).toContainText(L('DHCP 租约到期前', 'DHCP lease expires'));
  await page.locator('#confirmCancelBtn').click();
  expect(writes).toHaveLength(0);

  // Clean up offline: the count of the last list, the lease note, one write.
  await clean.click();
  await expect(page.locator('#confirmTitle')).toHaveText(L('清理离线终端', 'Clean up offline devices'));
  await expect(page.locator('#confirmMessage')).toContainText(L('删除 2 台离线终端', 'records of 2 offline devices'));
  await expect(page.locator('#confirmMessage')).toContainText(L('其中 1 台', '1 of them'));
  await expect(page.locator('#confirmSubmitBtn')).toHaveText(L('清理', 'Clean Up'));
  await page.screenshot({ path: testInfo.outputPath('devices-cleanup-confirm.png') });
  await page.locator('#confirmSubmitBtn').click();
  await expect.poll(() => writes.length).toBe(1);
  expect(writes.pop()).toEqual({ method: 'POST', name: 'cleanup', body: {} });
  await expect(page.locator('.toast-success').last()).toContainText(L('已清理 2 台离线终端的记录', 'Cleaned up the records of 2 offline devices'));
  await expect(page.locator('#devicesBody tr')).toHaveCount(2);
  // Nothing left to clean: the button goes, the setting stays.
  await expect(clean).toBeHidden();
  await expect(setting).toBeVisible();

  // The setting saves on change; "off" is 0.
  await setting.selectOption('7');
  await expect.poll(() => writes.length).toBe(1);
  expect(writes.pop()).toEqual({ method: 'PUT', name: 'settings', body: { auto_cleanup_days: 7 } });
  await expect(page.locator('.toast-success').last()).toContainText(L('离线超过 7 天', 'offline for more than 7 days'));
  // A failed save says so and puts the stored value back.
  failSettings = true;
  await setting.selectOption('90');
  await expect.poll(() => writes.length).toBe(1);
  expect(writes.pop()).toEqual({ method: 'PUT', name: 'settings', body: { auto_cleanup_days: 90 } });
  await expect(page.locator('.toast-error').last()).toContainText('disk I/O error');
  await expect(setting).toHaveValue('7');
  failSettings = false;
  // The browser logs that 500; nothing else.
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 500/.test(entry)));
  await setting.selectOption('0');
  await expect.poll(() => writes.length).toBe(1);
  expect(writes.pop()).toEqual({ method: 'PUT', name: 'settings', body: { auto_cleanup_days: 0 } });
  await expect(page.locator('.toast-success').last()).toContainText(L('已关闭离线自动清理', 'Auto clean-up is off'));
  await page.evaluate(() => window.VeerApp.loadDevices());
  await expect(setting).toHaveValue('0');

  // Read-only: both tools off with the reason; nothing is written.
  devices.push(Object.assign({}, base, { mac: '02:00:00:00:00:0f', hostname: 'old', addresses: [], online: false, sources: ['table'], removable: true }));
  readOnly = '1';
  await page.evaluate(() => window.VeerApp.loadDevices());
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.readOnly)).toBe(true);
  await expect(clean).toBeVisible();
  await expect(clean).toBeDisabled();
  await expect(clean).toHaveAttribute('title', L('只读模式下不能修改', 'Read-only mode: changes are off'));
  await expect(setting).toBeDisabled();
  await expectReadableThemes(page, page.locator('.page-heading'));
  await page.evaluate(() => window.VeerApp.setTheme('light'));
  readOnly = '0';
  await page.evaluate(() => window.VeerApp.loadDevices());
  await expect(clean).toBeEnabled();
  await expect(setting).toBeEnabled();
  expect(writes).toHaveLength(0);

  // Only the devices page shows them.
  await navigatePage(page, 'rules');
  const tools = page.locator('#devicesTools, #pluginsTools, #diagnosticsTools');
  await expect(tools).toHaveCount(3);
  for (const id of ['devicesTools', 'pluginsTools', 'diagnosticsTools']) await expect(page.locator('#' + id)).toBeHidden();
  for (const [tab, id] of [['devices', 'devicesTools'], ['plugins', 'pluginsTools'], ['diagnostics', 'diagnosticsTools']]) {
    await navigatePage(page, tab);
    for (const other of ['devicesTools', 'pluginsTools', 'diagnosticsTools']) await expect(page.locator('#' + other))[other === id ? 'toBeVisible' : 'toBeHidden']();
  }
});

// Every page stacks the same way: the heading, then the KPI strip (the resource pages and
// Devices) or the content, with the same gaps; every strip has the same cells, and only one
// led by the throughput hero widens its first column.
test('every page keeps one rhythm from the heading through the KPI strip to the list', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  // Diagnostics loads these on its first visit.
  await page.route('**/api/kernel/runtime', (route) => route.fulfill({ json: {
    available: true, default_engine: 'auto', configured_order: ['tc'], traffic_stats: false, kernel_tc_flow_cache: true,
    active_rule_count: 0, active_range_count: 0, kernel_fallback_rule_count: 0, kernel_fallback_range_count: 0,
    transient_fallback_rule_count: 0, transient_fallback_range_count: 0, retry_pending: false, kernel_retry_count: 0,
    kernel_incremental_retry_count: 0, kernel_incremental_retry_fallback_count: 0, engines: []
  } }));
  await page.route('**/api/kernel/memory', (route) => route.fulfill({ json: {
    kernel_release: '6.12.0-1-amd64', accuracy: 'usage', total_bytes: 0, map_count: 0, map_bytes: 0, program_count: 0, program_bytes: 0,
    scanned_fds: 0, maps: [], cpu: { bpf_stats_enabled: false }
  } }));
  await page.evaluate(() => window.VeerApp.stopPolling());
  const wide = page.viewportSize().width >= 860;
  const tabs = ['rules', 'sites', 'ranges', 'managed-networks', 'egress-nats', 'ipv6-assignments', 'devices', 'plugins', 'diagnostics'];
  const withKpis = new Set(tabs.slice(0, 7));
  let firstLook = null;
  for (const tab of tabs) {
    await navigatePage(page, tab);
    await expect(page.locator('#tab-' + tab)).toBeVisible();
    const strips = page.locator('.kpi-strip:visible');
    if (withKpis.has(tab)) await expect(strips.locator(':scope > .kpi')).toHaveCount(4);
    else await expect(strips).toHaveCount(0);
    const layout = await page.evaluate((tab) => {
      const shown = (el) => !el.hidden && el.getClientRects().length > 0;
      const box = (el) => el.getBoundingClientRect();
      const overview = document.getElementById('overviewPanel');
      const blocks = [document.querySelector('.page-heading')]
        .concat(shown(overview) ? [overview] : [], [...document.getElementById('tab-' + tab).children].filter(shown));
      const stripOf = (el) => (el.matches('.kpi-strip') ? el : el.querySelector(':scope > .kpi-strip'));
      const strip = blocks.map(stripOf).find(Boolean);
      const kpis = strip ? [...strip.children] : [];
      const look = (kpi) => {
        const value = getComputedStyle(kpi.querySelector(':scope > .kpi-value'));
        const label = getComputedStyle(kpi.querySelector(':scope > .kpi-head > .kpi-label'));
        const cell = getComputedStyle(kpi);
        return [value.fontFamily, value.fontSize, value.fontWeight, label.fontSize, cell.paddingTop, cell.paddingBottom, cell.rowGap].join(' ');
      };
      return {
        gaps: blocks.slice(1).map((el, i) => ({
          block: el.id || el.className,
          afterStrip: !!stripOf(blocks[i]),
          gap: Math.round(box(el).top - box(blocks[i]).bottom)
        })),
        cells: kpis.map((kpi) => ({
          children: [...kpi.children].map((el) => el.getAttribute('class')).join(','),
          label: !!kpi.querySelector(':scope > .kpi-head > .kpi-label:first-child'),
          hero: kpi.classList.contains('kpi-hero'),
          top: Math.round(box(kpi).top),
          width: Math.round(box(kpi).width),
          look: look(kpi)
        }))
      };
    }, tab);
    // 28px under the heading on every page, 24px from a KPI strip to what follows it.
    expect(layout.gaps[0].gap, tab + ' under the heading').toBe(28);
    for (const entry of layout.gaps.filter((item) => item.afterStrip)) expect(entry.gap, tab + ' above ' + entry.block).toBe(24);
    if (!withKpis.has(tab)) continue;
    expect(layout.gaps.some((item) => item.afterStrip), tab + ' list below the strip').toBe(true);
    for (const cell of layout.cells) {
      expect(cell.children, tab).toMatch(/^kpi-head,kpi-value(,sparkline\b.*)?$/);
      expect(cell.label, tab).toBe(true);
      firstLook = firstLook || cell.look;
      expect(cell.look, tab).toBe(firstLook);
    }
    const widths = layout.cells.map((cell) => cell.width);
    if (wide && layout.cells[0].hero) {
      expect(widths[0], tab).toBeGreaterThan(widths[1] * 1.5);
      expect(Math.max(...widths.slice(1)) - Math.min(...widths.slice(1)), tab).toBeLessThanOrEqual(1);
    } else {
      expect(Math.max(...widths) - Math.min(...widths), tab + ' even columns').toBeLessThanOrEqual(1);
    }
    const rows = new Set(layout.cells.map((cell) => cell.top)).size;
    expect(rows, tab + ' rows').toBe(wide ? 1 : 2);
    if (tab === 'devices') expect(layout.cells.some((cell) => cell.hero), 'devices has no throughput hero').toBe(false);
  }
});

// The list pages: rows as high as each other, whole headers, nothing to scroll sideways, and no
// control or line that has nothing to say.
test('lists keep even rows and whole headers, fit a phone and show no idle controls', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.evaluate(() => window.VeerApp.stopPolling());
  const wide = page.viewportSize().width >= 860, dropReads = [];
  page.on('request', (request) => { if (request.url().includes('/api/diagnostics/drops')) dropReads.push(request.url()); });
  const rule = { enabled: true, status: 'running', transparent: false, protocol: 'tcp', in_interface: 'pppoe0', in_ip: '0.0.0.0', out_interface: '', effective_engine: 'kernel', effective_kernel_engine: 'tc', tag: '' };
  const rules = [
    { ...rule, id: 1, remark: 'NAS HTTPS', tag: 'nas', in_port: 5001, out_ip: '192.168.1.20', out_port: 5001, transparent: true },
    { ...rule, id: 2, remark: 'WireGuard', protocol: 'udp', in_port: 51820, out_ip: '192.168.1.2', out_port: 51820 },
    { ...rule, id: 3, remark: '', tag: 'cam', in_port: 8554, out_ip: '192.168.1.60', out_port: 554, status: 'error', last_error: 'listen tcp 0.0.0.0:8554: bind: address already in use', effective_engine: 'userspace' },
    { ...rule, id: 4, remark: 'Old web server', in_port: 8080, out_ip: '192.168.1.99', out_port: 80, enabled: false, status: 'stopped' }
  ];
  const device = { interface: 'br-lan', port: 'lan1', online: true, sources: ['table'], upload_bytes: 5e9, download_bytes: 4e11, connections: 184 };
  const devices = [
    { ...device, mac: '02:00:00:00:00:01', hostname: 'desktop-7950x', addresses: ['192.168.1.101', 'fe80::1'], tcp_latency: { samples: 40, late: 0, median_us: 12400, p90_us: 30000 } },
    { ...device, mac: '02:00:00:00:00:02', hostname: 'living-room-tv', addresses: ['192.168.1.120'], download_kbps: 50000 },
    { ...device, mac: '02:00:00:00:00:03', hostname: '', addresses: ['192.168.1.133'], connections: 0 },
    { ...device, mac: '02:00:00:00:00:04', hostname: 'printer', addresses: [], port: '', online: false, connections: 0 }
  ];
  const stats = { total_conns: 48210, rejected_conns: 0, speed_in: 1150000, speed_out: 8900000, bytes_in: 3.1e10, bytes_out: 4.12e11 };
  await page.route('**/api/rules', (route) => route.fulfill({ json: rules }));
  await page.route(/\/api\/devices(\?|$)/, (route) => route.fulfill({ json: { enabled: true, capacity: 4095, sampled_at_ms: 1765000000000, connections_sampled_at_ms: 1765000000000, devices } }));
  await page.route('**/api/rules/stats?*', (route) => route.fulfill({ json: { page: 1, page_size: 20, total: 2, sort_asc: true, items: rules.slice(0, 2).map((item) => ({ rule_id: item.id, ...stats })) } }));
  await page.route('**/api/kernel/runtime', (route) => route.fulfill({ json: { available: true, default_engine: 'auto', configured_order: ['tc'], traffic_stats: true, engines: [] } }));
  await page.route('**/api/kernel/memory', (route) => route.fulfill({ json: {} }));
  const tables = { rules: '#rulesTable', devices: '#devicesTable', plugins: '#pluginsTable', diagnostics: '#ruleStatsTable' };
  for (const locale of ['zh-CN', 'en-US']) {
    await page.evaluate((next) => window.VeerApp.setLocale(next), locale);
    for (const [tab, table] of Object.entries(tables)) {
      const where = tab + ' ' + locale;
      await navigatePage(page, tab);
      await page.evaluate(() => window.VeerApp.refreshActiveTab());
      await expect(page.locator(table + ' tbody tr').nth(1)).toBeVisible();
      const look = await page.locator(table).evaluate((el) => {
        const box = (node) => node.getBoundingClientRect(), scroll = el.closest('.table-scroll'), card = box(el.closest('section'));
        const cut = (node) => node.scrollWidth > node.clientWidth + 1;
        return {
          heights: [...el.tBodies[0].rows].map((row) => box(row).height),
          heads: [...el.tHead.rows[0].cells].filter((cell) => cell.getClientRects().length && cut(cell)).map((cell) => cell.textContent),
          over: scroll.scrollWidth - scroll.clientWidth,
          past: [...el.tBodies[0].querySelectorAll('td, td *')].filter((node) => node.getClientRects().length && box(node).right > card.right).map((node) => node.className || node.tagName),
          labels: [...el.tBodies[0].rows[0].cells].map((cell) => cell.dataset.label || '')
        };
      });
      if (wide) expect(Math.max(...look.heights) - Math.min(...look.heights), where + ' row heights').toBeLessThanOrEqual(1);
      expect(look.heads, where + ' headers cut off').toEqual([]);
      expect(look.over, where + ' scrolls sideways').toBe(0);
      expect(look.past, where + ' leaves its card').toEqual([]);
      // A phone's card names its fields in the page's language.
      if (tab === 'diagnostics') expect(look.labels[3], where).toBe(locale === 'zh-CN' ? '连接数' : 'Conns');
      await expectNoPageOverflow(page);
      await expect(page.locator('#tab-' + tab + ' .table-pagination:visible'), where + ' pager for one page').toHaveCount(0);
      await expect(page.locator('#tab-' + tab + ' .table-meta-row:visible'), where + ' filter line').toHaveCount(0);
    }
  }
  await expect(page.locator('#dropsCard')).toHaveCount(0);
  expect(dropReads).toEqual([]);

  // A filter says how much it leaves, beside the search box where there is room.
  await navigatePage(page, 'rules');
  await page.locator('#rulesSearchInput').fill('nas');
  const meta = page.locator('#rulesFilterMeta');
  await expect(meta).toBeVisible();
  await expect(meta).toContainText('1');
  if (wide) {
    const [line, search] = [await meta.boundingBox(), await page.locator('#rulesSearchInput').boundingBox()];
    expect(line.x).toBeGreaterThan(search.x + search.width);
    expect(line.y + line.height).toBeLessThanOrEqual(search.y + search.height);
  }
  // Another language says the same.
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  await expect(meta).toHaveText('显示 1 / 4 项');
  await page.locator('#rulesSearchInput').fill('');
  await expect(meta).toBeHidden();

  // Lists sort from the keyboard too, and say how they are sorted.
  await navigatePage(page, 'devices');
  const heads = page.locator('#devicesTable th[data-sort="connections"]');
  await expect(heads).toHaveAttribute('aria-sort', 'none');
  await heads.focus();
  await page.keyboard.press('Enter');
  await expect(heads).toHaveAttribute('aria-sort', 'ascending');
  await page.keyboard.press(' ');
  await expect(heads).toHaveAttribute('aria-sort', 'descending');
  await expect(heads).toBeFocused();
  await expect(page.locator('#devicesTable tbody tr').first()).toContainText('184');

  // A full IPv6 address and a long port name keep apart, and between a phone and a wide screen the
  // routes, the states and the row menus stay in view.
  devices[1].addresses = ['2001:db8:85a3:1201:1111:2222:3333:4444', 'fe80::2'];
  devices[1].port = 'enxaabbccddeeff';
  rules[1].out_ip = '2001:db8:85a3:1201:1111:2222:3333:4444';
  rules[3] = { ...rules[3], in_interface: 'vmbr0', in_ip: '203.0.113.200', in_port: 25565, out_interface: 'vmbr1', out_ip: '192.168.100.200', out_port: 25565 };
  await page.evaluate(() => window.VeerApp.setLocale('en-US'));
  for (const width of wide ? [1440, 1366, 1280, 1200, 1024, 860] : [390, 360]) {
    await page.setViewportSize({ width, height: 900 });
    for (const [tab, table] of [['rules', '#rulesTable'], ['devices', '#devicesTable']]) {
      await navigatePage(page, tab);
      await page.evaluate(() => window.VeerApp.refreshActiveTab());
      await expect(page.locator(table)).toContainText('2001:db8:85a3:1201:1111:2222:3333:4444');
      const cut = await page.locator(table).evaluate((el) => {
        const scroll = el.closest('.table-scroll'), cross = [];
        for (const row of el.tBodies[0].rows) {
          // Every line of a text that wraps counts for itself.
          const boxes = [...row.querySelectorAll('.port-interface, .port-address, .port-number, .traffic-rate, .device-interface > span, .device-addresses > span')]
            .flatMap((node) => [...node.getClientRects()]);
          boxes.forEach((a, i) => boxes.slice(i + 1).forEach((b) => { if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 4) cross.push(row.textContent); }));
        }
        return { over: scroll.scrollWidth - scroll.clientWidth, cross };
      });
      expect(cut, tab + ' at ' + width).toEqual({ over: 0, cross: [] });
      await expectNoPageOverflow(page);
    }
  }
});

test('background load failures stay visible and recover outside the active tab', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.route('**/api/rules', async (route) => {
    await route.fulfill({
      status: 503,
      contentType: 'application/json; charset=utf-8',
      body: JSON.stringify({ error: 'fixture sync failure' })
    });
  });

  await page.evaluate(() => window.VeerApp.loadRules());
  const syncLabel = page.locator('#lastSyncLabel');
  await expect(syncLabel).toHaveClass(/is-error/);
  await expect(syncLabel).toBeEnabled();
  await expect(syncLabel).toHaveAttribute('title', '');
  await expect(page.locator('#toastStack')).toContainText('fixture sync failure');

  await syncLabel.click();
  const syncPopover = page.locator('#overviewSyncPopover');
  await expect(syncPopover).toBeVisible();
  await expect(syncPopover).toContainText('/api/rules');
  await expect(syncPopover).toContainText('fixture sync failure');
  const placement = await page.evaluate(() => {
    const trigger = document.getElementById('lastSyncLabel').getBoundingClientRect();
    const popover = document.getElementById('overviewSyncPopover').getBoundingClientRect();
    return {
      overlaps: trigger.left < popover.right && trigger.right > popover.left && trigger.top < popover.bottom && trigger.bottom > popover.top,
      left: popover.left,
      top: popover.top,
      right: popover.right,
      bottom: popover.bottom,
      width: window.innerWidth,
      height: window.innerHeight
    };
  });
  expect(placement.overlaps).toBe(false);
  expect(placement.left).toBeGreaterThanOrEqual(0);
  expect(placement.top).toBeGreaterThanOrEqual(0);
  expect(placement.right).toBeLessThanOrEqual(placement.width);
  expect(placement.bottom).toBeLessThanOrEqual(placement.height);
  await syncPopover.locator('.overview-sync-popover-header button').click();
  await expect(syncPopover).toBeHidden();

  await navigatePage(page, 'sites');
  await page.unroute('**/api/rules');
  await page.evaluate(async () => {
    const app = window.VeerApp;
    Object.values(app.state.requestFailures).forEach((failure) => {
      failure.at = Date.now() - 5000;
    });
    await app.runAutoRefresh();
  });
  await expect(syncLabel).not.toHaveClass(/is-error/);
  await expect(syncLabel).toHaveAttribute('title', /.+/);

  browserErrors.set(page, []);
});

test('sync failure details support an immediate retry', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.evaluate(() => window.VeerApp.stopPolling());
  let requestCount = 0;
  let markRetryStarted;
  let releaseRetry;
  const retryStarted = new Promise((resolve) => { markRetryStarted = resolve; });
  await page.route('**/api/rules', async (route) => {
    requestCount += 1;
    if (requestCount > 1) {
      markRetryStarted();
      await new Promise((resolve) => { releaseRetry = resolve; });
      await route.fulfill({
        status: 200,
        contentType: 'application/json; charset=utf-8',
        body: JSON.stringify([])
      });
      return;
    }
    await route.fulfill({
      status: 503,
      contentType: 'application/json; charset=utf-8',
      body: JSON.stringify({ error: 'retry fixture failure' })
    });
  });

  await page.evaluate(() => window.VeerApp.loadRules());
  const syncLabel = page.locator('#lastSyncLabel');
  await syncLabel.click();
  const syncPopover = page.locator('#overviewSyncPopover');
  await expect(syncPopover).toBeVisible();

  await syncPopover.locator('.overview-sync-popover-actions button').click();
  await retryStarted;
  const retryButton = syncPopover.locator('.overview-sync-popover-actions button');
  await expect(syncPopover).toBeVisible();
  await expect(retryButton).toBeDisabled();
  await expect(retryButton).toHaveClass(/is-busy/);
  releaseRetry();
  await expect(syncPopover).toBeHidden();
  await expect(syncLabel).not.toHaveClass(/is-error/);
  const recoveredText = await page.evaluate(() => window.VeerApp.t('overview.syncRestored'));
  await expect(page.locator('#toastStack')).toContainText(recoveredText);
  await expectNoPageOverflow(page);
  await page.unroute('**/api/rules');

  browserErrors.set(page, []);
});

test('non-replayable plugin failures show guidance without a retry action', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const resourcePath = '/api/plugins/example/resources/config/default';
  await page.route('**' + resourcePath, async (route) => {
    await route.fulfill({
      status: 503,
      contentType: 'application/json; charset=utf-8',
      body: JSON.stringify({ error: 'plugin resource unavailable' })
    });
  });

  await page.evaluate(async (path) => {
    try {
      await window.VeerApp.apiCall('GET', path);
    } catch (_) {}
  }, resourcePath);

  await page.locator('#lastSyncLabel').click();
  const syncPopover = page.locator('#overviewSyncPopover');
  await expect(syncPopover).toBeVisible();
  await expect(syncPopover).toContainText('plugin resource unavailable');
  await expect(syncPopover.locator('.overview-sync-popover-actions')).toHaveCount(0);
  const manualHint = await page.evaluate(() => window.VeerApp.t('overview.syncFailuresManualHint'));
  await expect(syncPopover).toContainText(manualHint);
  await syncPopover.locator('.overview-sync-popover-header button').click();
  await page.unroute('**' + resourcePath);

  browserErrors.set(page, []);
});

test('in-flight polling waits for an opened floating layer before applying data', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await navigatePage(page, 'plugins');
  await page.evaluate(() => window.VeerApp.stopPolling());
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.pollRefreshInFlight === null)).toBe(true);

  let releaseResponse;
  let markRequestStarted;
  const requestStarted = new Promise((resolve) => { markRequestStarted = resolve; });
  await page.route('**/api/plugins', async (route) => {
    markRequestStarted();
    await new Promise((resolve) => { releaseResponse = resolve; });
    await route.fulfill({
      status: 200,
      contentType: 'application/json; charset=utf-8',
      body: JSON.stringify(pluginCatalog)
    });
  });

  await page.evaluate(() => {
    window.__inflightPoll = window.VeerApp.runAutoRefresh();
  });
  await requestStarted;

  const trigger = page.locator('.plugin-detail-trigger[data-plugin-id="nf_counter"]');
  await trigger.click();
  const popover = page.locator('#pluginRuntimeTooltip');
  await expect(popover).toBeVisible();

  releaseResponse();
  await page.waitForTimeout(250);
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.pollRefreshInFlight !== null)).toBe(true);
  await page.evaluate(() => window.dispatchEvent(new Event('resize')));
  await expect(popover).toBeVisible();
  await expect(trigger).toHaveAttribute('aria-expanded', 'true');

  await popover.locator('.plugin-detail-close').last().click();
  await expect(popover).toBeHidden();
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.pollRefreshInFlight === null)).toBe(true);
  await page.unroute('**/api/plugins');
});

// The 5 s refresh holds while a person uses a menu, popover, modal or field,
// and a response already under way waits for them; what a refresh redraws
// once it runs leaves them open. Polling is stopped and driven by hand.
const pollPaused = (page) => page.evaluate(() => window.VeerApp.runAutoRefresh() === null);
const pollRuns = (page) => page.evaluate(async () => {
  const refresh = window.VeerApp.runAutoRefresh();
  if (!refresh) return false;
  await refresh;
  return true;
});
async function openThemeMenu(page) {
  if (page.viewportSize().width < 860 && await page.locator('#mainSidebar').getAttribute('inert') !== null) await page.locator('#sidebarToggle').click();
  await page.locator('#themeMenuButton').click();
  await expect(page.locator('#themeMenu')).toBeVisible();
}
async function closeThemeMenu(page) {
  await page.keyboard.press('Escape');
  await expect(page.locator('#themeMenu')).toBeHidden();
  if (page.viewportSize().width < 860) {
    await page.keyboard.press('Escape');
    await expect(page.locator('#mainSidebar')).toHaveAttribute('inert', '');
  }
}

test('background polling keeps menus, the palette, modals and fields open on host tabs', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  // More than one page of rules: only then the list has a page size to choose.
  const rules = Array.from({ length: 11 }, (_, i) => ({ id: i + 1, remark: 'web-production', in_interface: 'eth0', in_ip: '203.0.113.10', in_port: 443 + i, out_interface: 'br0', out_ip: '10.0.0.12', out_port: 8443, protocol: 'tcp', enabled: true, status: 'running' }));
  await page.route('**/api/rules', (route) => route.fulfill({ json: rules }));
  await page.evaluate(() => window.VeerApp.loadRules());
  await expect(page.locator('#rulesBody tr')).toHaveCount(10);
  await holdPolling(page);
  const themeMenu = page.locator('#themeMenu');

  // The theme menu over the rules page.
  await openThemeMenu(page);
  expect(await pollPaused(page)).toBe(true);
  await redrawLikeAPoll(page);
  await expect(themeMenu).toBeVisible();
  await closeThemeMenu(page);
  expect(await pollRuns(page)).toBe(true);

  // A row's action menu.
  await page.locator('#rulesBody .action-dropdown-trigger').first().click();
  const rowMenu = page.locator('#rulesBody .action-dropdown.open .action-dropdown-menu');
  await expect(rowMenu).toBeVisible();
  const danger = await cssColour(page, '--danger');
  expect(await rowMenu.locator('button').evaluateAll((items, red) => items.filter((item) => getComputedStyle(item).color === red).map((item) => item.className), danger)).toEqual([expect.stringContaining('btn-delete')]);
  expect(await pollPaused(page)).toBe(true);
  await page.keyboard.press('Escape');
  await expect(rowMenu).toHaveCount(0);

  // A list on the page (the table redraw rebuilds it, so the refresh waits).
  const pageSize = page.locator('#tab-rules .pagination-size-select');
  await pageSize.focus();
  expect(await pollPaused(page)).toBe(true);
  await expect(pageSize).toBeFocused();
  // All rows on one page: no page buttons, and the size stays to choose.
  await pageSize.selectOption('50');
  await expect(page.locator('#rulesBody tr')).toHaveCount(11);
  await expect(page.locator('#tab-rules .pagination-btn')).toHaveCount(0);
  await expect(pageSize).toBeFocused();
  await pageSize.selectOption('10');
  await expect(page.locator('#rulesBody tr')).toHaveCount(10);
  await expect(page.locator('#tab-rules .pagination-btn')).toHaveCount(2);
  await pageSize.blur();
  expect(await pollRuns(page)).toBe(true);

  // The command palette.
  await page.locator('body').click({ position: { x: 1, y: 1 } });
  await page.keyboard.press('Control+K');
  const palette = page.locator('#commandPalette');
  await expect(palette).toBeVisible();
  await page.locator('#commandPalette input').blur();
  expect(await pollPaused(page)).toBe(true);
  await redrawLikeAPoll(page);
  await expect(palette).toBeVisible();
  await page.keyboard.press('Escape');
  if (await palette.isVisible()) await page.locator('#commandPalette').click({ position: { x: 2, y: 2 } });
  await expect(palette).toBeHidden();

  // A modal: the plugin manager.
  await page.route('**/api/plugins', async (route) => {
    const catalog = JSON.parse(JSON.stringify(pluginCatalog));
    catalog.runtime.remote_install_enabled = true;
    catalog.runtime.exec_enabled = false;
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(catalog) });
  });
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await navigatePage(page, 'plugins');
  await page.locator('#managePluginsAdvancedBtn').click();
  const manager = page.locator('#pluginManagerModal');
  await expect(manager).toBeVisible();
  await page.evaluate(() => document.activeElement && document.activeElement.blur());
  expect(await pollPaused(page)).toBe(true);
  await redrawLikeAPoll(page);
  await expect(manager).toBeVisible();
  await page.locator('#closePluginManagerBtn').click();
  await expect(manager).toBeHidden();
  await page.unroute('**/api/plugins');

  // A refresh under way when the theme menu opens: its answer waits.
  let releaseResponse;
  let markRequestStarted;
  const requestStarted = new Promise((resolve) => { markRequestStarted = resolve; });
  await page.route('**/api/plugins', async (route) => {
    markRequestStarted();
    await new Promise((resolve) => { releaseResponse = resolve; });
    await route.fulfill({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(pluginCatalog) });
  });
  await page.evaluate(() => { window.__inflightPoll = window.VeerApp.runAutoRefresh(); });
  await requestStarted;
  await openThemeMenu(page);
  releaseResponse();
  await page.waitForTimeout(250);
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.pollRefreshInFlight !== null)).toBe(true);
  await expect(themeMenu).toBeVisible();
  await closeThemeMenu(page);
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.pollRefreshInFlight === null)).toBe(true);
  await page.unroute('**/api/plugins');
});

test('background polling on a plugin tab keeps the theme menu, the page\'s lists and menus, and modals open', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await holdPolling(page);
  await navigatePage(page, 'plugin-firewall');
  const panel = page.locator('#tab-plugin-firewall');
  const frameElement = panel.locator('iframe.plugin-page-frame');
  const frame = page.frameLocator('#tab-plugin-firewall iframe.plugin-page-frame');
  await expect(frame.locator('#fixtureSelect')).toBeVisible();

  // The theme menu: a plugin-list redraw used to activate the tab again and
  // close it (and the phone sidebar).
  await openThemeMenu(page);
  expect(await pollPaused(page)).toBe(true);
  await redrawLikeAPoll(page);
  await expect(page.locator('#themeMenu')).toBeVisible();
  await expect(panel).toBeVisible();
  await closeThemeMenu(page);
  expect(await pollRuns(page)).toBe(true);

  // A list in the page: the frame reports it in use; the redraw leaves the
  // page as it is (no reload), focus and value included.
  const select = frame.locator('#fixtureSelect');
  await select.selectOption('b');
  await select.focus();
  await expect(frameElement).toHaveAttribute('data-interacting', '1');
  expect(await pollPaused(page)).toBe(true);
  await redrawLikeAPoll(page);
  await expect(select).toBeFocused();
  await expect(select).toHaveValue('b');

  // A menu open in the page, with focus on its button.
  const menuButton = frame.locator('#fixtureMenuButton');
  await menuButton.click();
  await expect(frame.locator('#fixtureMenu')).toBeVisible();
  await expect(frameElement).toHaveAttribute('data-interacting', '1');
  expect(await pollPaused(page)).toBe(true);
  await redrawLikeAPoll(page);
  await expect(frame.locator('#fixtureMenu')).toBeVisible();
  await menuButton.click();
  await expect(frame.locator('#fixtureMenu')).toBeHidden();
  await expect(frameElement).toHaveAttribute('data-interacting', '');
  expect(await pollRuns(page)).toBe(true);

  // A modal the page asked for.
  await frame.locator('#confirm').click();
  const confirm = page.locator('#confirmModal');
  await expect(confirm).toBeVisible();
  expect(await pollPaused(page)).toBe(true);
  await redrawLikeAPoll(page);
  await expect(confirm).toBeVisible();
  await page.locator('#confirmCancelBtn').click();
  await expect(confirm).toBeHidden();
  expect(await pollRuns(page)).toBe(true);
  await expect(panel).toBeVisible();
});

// A click is a press and a release on the same element. A refresh that ends
// between the two must not move or rebuild the tab under the pointer, or the
// browser has nothing left to click.
test('a sidebar click survives a refresh that ends while the button is down', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await holdPolling(page);
  const phone = page.viewportSize().width < 860;
  const tabButton = (tab) => page.locator('.tabs .tab[data-tab="' + tab + '"]');
  const order = () => page.evaluate(() => Array.from(document.querySelectorAll('.tabs > *')).map((el) => el.dataset.tab || el.className.split(' ').pop()));
  const press = async (tab, part, meanwhile) => {
    if (phone && await page.locator('#mainSidebar').getAttribute('inert') !== null) await page.locator('#sidebarToggle').click();
    const target = tabButton(tab).locator(part);
    await target.hover();
    await page.mouse.down();
    await meanwhile();
    await page.mouse.up();
    await expect(page.locator('#tab-' + tab), tab + ' opens').toBeVisible();
    await expect(tabButton(tab)).toHaveAttribute('aria-selected', 'true');
  };
  let catalog = pluginCatalog;
  await page.route('**/api/plugins', (route) => route.fulfill({ json: catalog }));

  // Plugin and host tabs, pressed on the label or the count, several ticks in a row.
  for (let tick = 0; tick < 2; tick++) {
    await press('plugin-firewall', '.nav-label', () => redrawLikeAPoll(page));
    await press('plugins', '.nav-count', () => redrawLikeAPoll(page));
    await press('rules', '.nav-label', () => redrawLikeAPoll(page));
  }

  // A refresh with nothing new writes nothing into the sidebar.
  await page.evaluate(() => {
    window.__tabWrites = [];
    new MutationObserver((records) => records.forEach((record) => window.__tabWrites.push(record.type + ' ' + String(record.target.className || record.target.nodeName).trim())))
      .observe(document.querySelector('.tabs'), { childList: true, characterData: true, subtree: true });
  });
  const writes = () => page.evaluate(() => window.__tabWrites.splice(0));
  const before = await order();
  expect(before.indexOf('plugin-firewall')).toBe(before.indexOf('nav-group-runtime') - 1);
  await redrawLikeAPoll(page);
  expect(await writes()).toEqual([]);

  // One more plugin with a page: its tab appears in its place and the count
  // follows, while the tab being pressed stays where it is.
  const page2 = JSON.parse(JSON.stringify(pluginCatalog.plugins.find((item) => item.ui && item.ui.page === 'firewall')));
  Object.assign(page2, { id: 'second_page', name: 'Second' });
  Object.assign(page2.ui, { page: 'second', page_title: 'Second' });
  catalog = { ...pluginCatalog, plugins: [...pluginCatalog.plugins, page2] };
  const count = tabButton('plugins').locator('.nav-count'), plugins = Number(await count.textContent());
  await press('plugin-firewall', '.nav-label', () => redrawLikeAPoll(page));
  await expect(count).toHaveText(String(plugins + 1));
  await expect(tabButton('plugin-second')).toHaveText('Second');
  expect(await order()).toEqual([...before.slice(0, before.indexOf('nav-group-runtime')), 'plugin-second', ...before.slice(before.indexOf('nav-group-runtime'))]);
  expect([...new Set(await writes())].sort()).toEqual(['characterData #text', 'childList tab plugin-page-tab', 'childList tabs']);

  // The count changes under the pointer; a new title only changes the label.
  catalog = pluginCatalog;
  await press('plugins', '.nav-count', () => redrawLikeAPoll(page));
  await expect(count).toHaveText(String(plugins));
  await expect(tabButton('plugin-second')).toHaveCount(0);
  await writes();
  catalog = JSON.parse(JSON.stringify(pluginCatalog));
  catalog.plugins.find((item) => item.ui && item.ui.page === 'firewall').ui.page_title = 'Packet filter';
  await press('plugin-firewall', '.nav-label', () => redrawLikeAPoll(page));
  await expect(tabButton('plugin-firewall')).toHaveText('Packet filter');
  expect(await writes()).toEqual(['characterData #text']);
  expect(await order()).toEqual(before);
});

test('plugin page renders Netfilter placement and resizes in both directions', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await navigatePage(page, 'plugin-firewall');

  const panel = page.locator('#tab-plugin-firewall');
  await expect(panel).toBeVisible();
  await expect(panel.locator('.plugin-link-card')).toBeVisible();
  await expect(panel.locator('.plugin-link-row')).toContainText('host / ipv4 / forward / filter');
  await expect(panel.locator('.plugin-link-step')).toHaveCount(2);
  await expect(panel.locator('.plugin-link-path')).toContainText('nf_dropper');
  await expect(panel.locator('.plugin-link-path')).toContainText('nf_counter');
  // Rows of different kinds share the columns: a second row with a longer kind
  // label keeps the names and paths where the first row has them.
  const linkColumns = await panel.locator('.plugin-link-list').evaluate((list) => {
    const extra = list.querySelector('.plugin-link-row').cloneNode(true);
    extra.querySelector('.plugin-link-kind').textContent = 'Interface Chain · ingress / egress';
    list.appendChild(extra);
    const rows = [...list.querySelectorAll('.plugin-link-row')];
    const lefts = [1, 2].map((i) => rows.map((row) => row.children[i].getBoundingClientRect().left));
    extra.remove();
    return lefts;
  });
  for (const column of linkColumns) expect(Math.max(...column) - Math.min(...column)).toBeLessThan(1);
  await expectNoPageOverflow(page);

  const frame = panel.locator('.plugin-page-frame');
  const frameBody = page.frameLocator('#tab-plugin-firewall .plugin-page-frame');
  await expect(frameBody.locator('#shrink')).toBeVisible();
  await expect.poll(async () => (await frame.boundingBox()).height).toBeGreaterThan(450);
  const expandedHeight = (await frame.boundingBox()).height;

  await frameBody.locator('#shrink').click();
  await expect.poll(async () => (await frame.boundingBox()).height).toBeLessThan(300);
  const compactHeight = (await frame.boundingBox()).height;
  expect(compactHeight).toBeLessThan(expandedHeight);

  await frameBody.locator('#grow').click();
  await expect.poll(async () => (await frame.boundingBox()).height).toBeGreaterThan(450);
});

test('plugin page confirmation uses the parent overlay and returns the result', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await navigatePage(page, 'plugin-firewall');

  const frame = page.frameLocator('#tab-plugin-firewall .plugin-page-frame');
  await frame.locator('#confirm').click();
  const confirm = page.locator('#confirmModal');
  await expect(confirm).toBeVisible();
  await expect(page.locator('#confirmTitle')).toHaveText('Plugin confirmation');
  await expect(page.locator('#confirmMessage')).toHaveText('Confirm from sandbox');
  await expect(page.locator('#confirmSubmitBtn')).toHaveClass(/is-danger/);

  await page.locator('#confirmCancelBtn').click();
  await expect(confirm).toBeHidden();
  await expect.poll(() => frame.locator('body').evaluate(() => window.fixtureConfirmResult)).toBe(false);
});

test('plugin header mirrors button state and notifications cannot escape the active page', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await navigatePage(page, 'plugin-firewall');
  const frame = page.frameLocator('#tab-plugin-firewall iframe');
  const action = page.locator('#tab-plugin-firewall .plugin-header-actions button');
  await expect(action).toHaveText('Fixture action');
  await expect(frame.locator('#fixtureHeaderAction')).toBeHidden();
  await action.click();
  await expect(page.locator('#toastStack')).toContainText('Netfilter Counter: Header action completed');
  await frame.locator('#fixtureHeaderAction').evaluate((button) => { button.disabled = true; button.textContent = 'Busy'; });
  await expect(action).toHaveText('Busy');
  await expect(action).toBeDisabled();
  await frame.locator('#fixtureHeaderAction').evaluate((button) => { button.disabled = false; button.textContent = 'Ready'; });
  await expect(action).toBeEnabled();
  await expect(action).toHaveText('Ready');
  await navigatePage(page, 'rules');
  const accepted = await frame.locator('body').evaluate(() => window.VeerPluginHost.notify('must stay hidden'));
  expect(accepted).toBe(false);
  await expect(page.locator('#toastStack')).not.toContainText('must stay hidden');
  await navigatePage(page, 'plugin-firewall');
  await expect(action).toHaveText('Ready');
  await page.evaluate(() => window.VeerApp.reloadPluginPageForTab('plugin-firewall'));
  await expect(action).toHaveText('Fixture action');
  await action.click();
  expect(await frame.locator('body').evaluate(() => window.fixtureHeaderClicks)).toBe(1);
  await navigatePage(page, 'plugins');
  await page.evaluate(() => {
    const app = window.VeerApp;
    const plugin = app.state.plugins.data.find((item) => item.id === 'nf_counter');
    delete plugin.ui.page;
    return app.openPluginUI('nf_counter');
  });
  const inline = page.frameLocator('#pluginUIFrame');
  await expect(inline.locator('h1')).toHaveText('Firewall fixture');
  expect(await inline.locator('body').evaluate(() => window.VeerPluginHost.notify('inline visible'))).toBe(true);
  await navigatePage(page, 'rules');
  expect(await inline.locator('body').evaluate(() => window.VeerPluginHost.notify('inline hidden'))).toBe(false);
  await expect(page.locator('#toastStack')).not.toContainText('inline hidden');
});

test('confirmation dialog stays above plugin management', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.evaluate(() => {
    const manager = document.getElementById('pluginManagerModal');
    manager.classList.add('active');
    manager.setAttribute('aria-hidden', 'false');
    window.VeerApp.confirmAction({ title: 'Confirm fixture', message: 'Layer check', confirmText: 'Confirm', cancelText: 'Cancel' });
  });

  const manager = page.locator('#pluginManagerModal');
  const confirm = page.locator('#confirmModal');
  await expect(manager).toBeVisible();
  await expect(confirm).toBeVisible();
  const layers = await page.evaluate(() => ({
    manager: Number.parseInt(getComputedStyle(document.getElementById('pluginManagerModal')).zIndex, 10),
    confirm: Number.parseInt(getComputedStyle(document.getElementById('confirmModal')).zIndex, 10)
  }));
  expect(layers.confirm).toBeGreaterThan(layers.manager);
  await page.locator('#confirmCancelBtn').click();
  await expect(confirm).toBeHidden();
});

// A rejected sign-in or an ended session is a 401 the browser logs by itself.
function allowUnauthorizedResponses(page) {
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/Failed to load resource: the server responded with a status of 401/.test(entry)));
}

async function openSignIn(page, testInfo, options) {
  const opts = options || {};
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const locale = testInfo.project.name.startsWith('mobile') ? 'en-US' : 'zh-CN';
  await installDashboardFixtures(page, locale);
  if (opts.storage) {
    await page.addInitScript((entries) => {
      if (window !== window.top) return;
      Object.entries(entries).forEach(([key, value]) => localStorage.setItem(key, value));
    }, opts.storage);
  }
  const state = { signedIn: null, logins: [], logouts: [] };
  await page.route('**/api/auth/session', (route) => route.fulfill({ json: state.signedIn || opts.signedOut || signedOutView() }));
  await page.route('**/api/auth/login', async (route) => {
    const body = route.request().postDataJSON();
    state.logins.push(body);
    const accepted = body.realm === 'system'
      ? body.username === 'root' && body.password === 'correct horse'
      : body.token === 'e2e-web-token' || body.token === 'legacy-e2e-token';
    if (!accepted) {
      await route.fulfill({ status: 401, json: { code: 'invalid_credentials', error: 'invalid credentials' } });
      return;
    }
    state.signedIn = body.realm === 'system' ? signedInView('root@system', 'system') : signedInView('token', 'token');
    await route.fulfill({ json: state.signedIn });
  });
  await page.route('**/api/auth/logout', async (route) => {
    state.logouts.push(route.request().headers());
    state.signedIn = null;
    await route.fulfill({ json: { ok: true } });
  });
  await page.goto('/');
  return state;
}

async function signInScreenshots(page, testInfo, name) {
  const widths = testInfo.project.name.startsWith('mobile') ? [390] : [1440, 390];
  const original = page.viewportSize();
  for (const width of widths) {
    await page.setViewportSize({ width, height: width < 600 ? 844 : 1000 });
    for (const theme of ['light', 'dark']) {
      await page.evaluate((value) => window.VeerApp.setTheme(value), theme);
      await expect(page.locator('html')).toHaveAttribute('data-theme', theme);
      expect(await contrastIssues(page.locator('#tokenModal')), name + ' ' + width + ' ' + theme).toEqual([]);
      if (theme === 'dark') expect(await brightDarkSurfaces(page.locator('#tokenModal'))).toEqual([]);
      await expectNoPageOverflow(page);
      await page.screenshot({ path: testInfo.outputPath(name + '-' + width + '-' + theme + '.png') });
    }
  }
  await page.setViewportSize(original);
  await page.evaluate(() => window.VeerApp.setTheme('light'));
}

test('sign-in form switches methods and signs in with a system account', async ({ page }, testInfo) => {
  const state = await openSignIn(page, testInfo);
  const modal = page.locator('#tokenModal');
  await expect(modal).toBeVisible();
  await expect(page.locator('#app')).toBeHidden();
  await expect(page.locator('#loginRealmSystem')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('#loginUsername')).toHaveValue('root');
  await expect(page.locator('#loginPassword')).toBeFocused();
  await expect(page.locator('#loginRealmNote')).toBeHidden();
  await signInScreenshots(page, testInfo, 'signin-system');

  await page.locator('#loginRealmToken').click();
  await expect(page.locator('#tokenInput')).toBeFocused();
  await expect(page.locator('#loginPassword')).toBeHidden();
  await expect(page.locator('#loginNotice')).toBeHidden();
  await page.locator('#loginRealmToken').focus();
  await page.keyboard.press('ArrowLeft');
  await expect(page.locator('#loginRealmSystem')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('#loginRealmSystem')).toBeFocused();
  await expect(page.locator('#loginPassword')).toBeVisible();

  await page.locator('#loginPassword').fill('wrong');
  await page.locator('#loginPassword').press('Enter');
  const invalid = await page.evaluate(() => window.VeerApp.t('auth.error.invalid'));
  await expect(page.locator('#loginError')).toHaveText(invalid);
  await expect(page.locator('#loginPassword')).toHaveValue('');
  expect(await contrastIssues(modal)).toEqual([]);

  await page.locator('#loginPassword').fill('correct horse');
  await page.locator('#tokenSubmit').click();
  await expect(page.locator('#app')).toBeVisible();
  await expect(modal).toBeHidden();
  await expect(page.locator('#masterVersion')).toHaveText('01234567');
  expect(state.logins.at(-1)).toEqual({ realm: 'system', username: 'root', password: 'correct horse' });
  if (page.viewportSize().width < 860) await page.locator('#sidebarToggle').click();
  await expect(page.locator('#sessionIdentityName')).toHaveText('root');
  await expect(page.locator('#sessionAvatar')).toHaveAttribute('data-initial', 'R');
  await expect(page.locator('#sessionIdentity')).toHaveAttribute('title', /root@system/);
  await page.screenshot({ path: testInfo.outputPath('signed-in-sidebar.png') });
  expect(await page.evaluate(() => Object.keys(localStorage).filter((key) => /token/i.test(key)))).toEqual([]);
  allowUnauthorizedResponses(page);
});

test('token sign-in warns about plain HTTP and says why system accounts are unavailable', async ({ page }, testInfo) => {
  const state = await openSignIn(page, testInfo, {
    signedOut: signedOutView({
      methods: {
        realms: ['system', 'token'],
        system: { enabled: true, available: false, reason: 'insecure_channel', default_user: 'root' },
        token: { enabled: true, available: true }
      },
      transport: { secure: false, loopback: false }
    })
  });
  await expect(page.locator('#tokenModal')).toBeVisible();
  await expect(page.locator('#loginRealmSystem')).toBeDisabled();
  await expect(page.locator('#loginRealmToken')).toHaveAttribute('aria-pressed', 'true');
  const reason = await page.evaluate(() => window.VeerApp.t('auth.systemUnavailable.insecure_channel'));
  await expect(page.locator('#loginRealmNote')).toHaveText(reason);
  const plaintext = await page.evaluate(() => window.VeerApp.t('auth.plaintextWarning'));
  await expect(page.locator('#loginNotice')).toHaveText(plaintext);
  await expect(page.locator('#tokenInput')).toBeFocused();
  await signInScreenshots(page, testInfo, 'signin-token-plain-http');

  await page.locator('#tokenInput').fill('e2e-web-token');
  await page.locator('#tokenInput').press('Enter');
  await expect(page.locator('#app')).toBeVisible();
  expect(state.logins).toEqual([{ realm: 'token', token: 'e2e-web-token' }]);
  if (page.viewportSize().width < 860) await page.locator('#sidebarToggle').click();
  const tokenName = await page.evaluate(() => window.VeerApp.t('auth.realm.token'));
  await expect(page.locator('#sessionIdentityName')).toHaveText(tokenName);
  const keySession = await page.evaluate(() => window.VeerApp.t('auth.realm.keySession'));
  await expect(page.locator('#sessionIdentityRealm')).toHaveText(keySession);
});

test('with only token sign-in turned on the form shows no method switch', async ({ page }, testInfo) => {
  await openSignIn(page, testInfo, {
    signedOut: signedOutView({
      methods: {
        realms: ['token'],
        system: { enabled: false, available: false, reason: 'disabled', default_user: 'root' },
        token: { enabled: true, available: true }
      },
      transport: { secure: false, loopback: false }
    })
  });
  await expect(page.locator('#tokenModal')).toBeVisible();
  await expect(page.locator('#loginRealmSwitch')).toBeHidden();
  await expect(page.locator('#loginRealmNote')).toBeHidden();
  await expect(page.locator('#loginTokenFields')).toBeVisible();
  await expect(page.locator('#loginNotice')).toBeVisible();
  await expect(page.locator('#tokenInput')).toBeFocused();
  await signInScreenshots(page, testInfo, 'signin-token-only');

  await page.locator('#tokenInput').fill('e2e-web-token');
  await page.locator('#tokenInput').press('Enter');
  await expect(page.locator('#app')).toBeVisible();
  if (page.viewportSize().width < 860) await page.locator('#sidebarToggle').click();
  await expect(page.locator('.sidebar-account')).toBeInViewport();
  await expect(page.locator('#logoutBtn')).toBeInViewport();
  for (const theme of ['light', 'dark']) {
    await page.evaluate((value) => window.VeerApp.setTheme(value), theme);
    await page.locator('.sidebar-settings').screenshot({ path: testInfo.outputPath('sidebar-account-token-' + theme + '.png') });
  }
  await page.evaluate(() => window.VeerApp.setTheme('light'));
});

test('a token saved by the previous panel becomes a session and leaves the browser', async ({ page }, testInfo) => {
  const state = await openSignIn(page, testInfo, { storage: { veer_token: 'legacy-e2e-token', forward_token: 'legacy-e2e-token' } });
  await expect(page.locator('#app')).toBeVisible();
  await expect(page.locator('#tokenModal')).toBeHidden();
  expect(state.logins).toEqual([{ realm: 'token', token: 'legacy-e2e-token' }]);
  expect(await page.evaluate(() => [localStorage.getItem('veer_token'), localStorage.getItem('forward_token')])).toEqual([null, null]);
});

test('a plugin switch after the session ended leaves the sign-in form alone', async ({ page }, testInfo) => {
  const state = await openSignIn(page, testInfo);
  await page.locator('#loginPassword').fill('correct horse');
  await page.locator('#loginPassword').press('Enter');
  await expect(page.locator('#app')).toBeVisible();
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins: [{ id: 'upnp', name: 'UPnP', version: '0.1.0', kind: 'control', status: 'disabled', enabled: false }] } }));
  await page.route('**/api/plugins/*/state', (route) => route.fulfill({ status: 401, headers: { 'X-Veer-Auth-Reason': 'session_idle' }, body: 'unauthorized' }));
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await holdPolling(page);
  await navigatePage(page, 'plugins');
  state.signedIn = null;
  await page.locator('.btn-toggle-plugin[data-plugin-id="upnp"]').click();
  await expect(page.locator('#tokenModal')).toBeVisible();
  await expect.poll(() => page.evaluate(() => window.VeerApp.isRowPending('plugin', 'upnp'))).toBe(false);
  await expect(page.locator('.toast-error')).toHaveCount(0);
  allowUnauthorizedResponses(page);
});

test('signing out and an expired session return to the sign-in form', async ({ page }, testInfo) => {
  const state = await openSignIn(page, testInfo);
  await page.locator('#loginPassword').fill('correct horse');
  await page.locator('#loginPassword').press('Enter');
  await expect(page.locator('#app')).toBeVisible();

  if (page.viewportSize().width < 860) await page.locator('#sidebarToggle').click();
  await page.locator('#logoutBtn').click();
  await expect(page.locator('#confirmModal')).toBeVisible();
  await page.locator('#confirmSubmitBtn').click();
  await expect(page.locator('#tokenModal')).toBeVisible();
  await expect(page.locator('#app')).toBeHidden();
  expect(state.logouts).toHaveLength(1);
  expect(state.logouts[0]['x-veer-csrf']).toBe('e2e-csrf');
  const signedOut = await page.evaluate(() => window.VeerApp.t('toast.loggedOut'));
  await expect(page.locator('#loginStatus')).toHaveText(signedOut);

  await page.locator('#loginPassword').fill('correct horse');
  await page.locator('#loginPassword').press('Enter');
  await expect(page.locator('#app')).toBeVisible();
  await page.route('**/api/rules', (route) => route.fulfill({ status: 401, headers: { 'X-Veer-Auth-Reason': 'session_idle' }, body: 'unauthorized' }));
  state.signedIn = null;
  await page.evaluate(() => window.VeerApp.runAutoRefresh());
  await expect(page.locator('#tokenModal')).toBeVisible();
  const idle = await page.evaluate(() => window.VeerApp.t('auth.sessionEnded.session_idle'));
  await expect(page.locator('#loginStatus')).toHaveText(idle);
  await expect(page.locator('#loginPassword')).toBeFocused();
  allowUnauthorizedResponses(page);
});

test('the tab title names the host first, then the page', async ({ page }, testInfo) => {
  // Several Veer tabs in one browser must stay apart: "<host> - <page> - Veer".
  await openSignIn(page, testInfo);
  await expect(page.locator('#tokenModal')).toBeVisible();
  // Signed out, only the address the browser used is known.
  await expect(page).toHaveTitle('127.0.0.1 - Veer');

  await page.locator('#loginPassword').fill('correct horse');
  await page.locator('#loginPassword').press('Enter');
  await expect(page.locator('#app')).toBeVisible();
  const titleFor = async () => 'pve-node-03 - ' + (await page.locator('#pageTitle').textContent()) + ' - Veer';
  await expect.poll(() => page.title()).toBe(await titleFor());

  const openSidebar = async () => {
    if (page.viewportSize().width < 860 && await page.locator('.sidebar-backdrop').isHidden()) await page.locator('#sidebarToggle').click();
  };
  await openSidebar();
  await page.locator('#tab-plugins-button').click();
  const plugins = await page.evaluate(() => window.VeerApp.t('tab.plugins'));
  await expect(page.locator('#pageTitle')).toHaveText(plugins);
  await expect(page).toHaveTitle('pve-node-03 - ' + plugins + ' - Veer');

  // A language change re-translates the page name and keeps the host.
  const other = testInfo.project.name.startsWith('mobile') ? 'zh-CN' : 'en-US';
  await page.evaluate((locale) => window.VeerApp.setLocale(locale), other);
  const translated = await page.evaluate(() => window.VeerApp.t('tab.plugins'));
  await expect(page).toHaveTitle('pve-node-03 - ' + translated + ' - Veer');

  // A tab whose session ended still names its host.
  await openSidebar();
  await page.locator('#logoutBtn').click();
  await page.locator('#confirmSubmitBtn').click();
  await expect(page.locator('#tokenModal')).toBeVisible();
  await expect(page).toHaveTitle('pve-node-03 - Veer');
});

test('firewall page edits ICMP and catch-all policies, sets and connection tracking through the real UI', async ({ page }, testInfo) => {
  test.setTimeout(60000);
  await openDashboard(page, testInfo);
  await page.evaluate(() => window.VeerApp.setLocale('zh-CN'));
  const root = path.resolve(__dirname, '../../../plugins/firewall');
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'plugin.json'), 'utf8'));
  const ui = manifest.control.register.ui;
  const plugin = { ...manifest, status: 'active', enabled: true, ui, resources: ui.resources.map((entry) => ({ id: entry.resource, methods: entry.methods })),
    actions: manifest.control.register.actions, asset_base_path: '/api/plugins/firewall/assets/', runtime: { mode: 'dataplane' } };
  const resources = {
    policies: {
      all: { key: 'all', enabled: true, data: { name: 'inbound', protocol: 'any', default_action: 'drop' } },
      ping: { key: 'ping', enabled: true, data: { name: 'ping', protocol: 'icmp', icmp_types: ['echo-request'], default_action: 'drop', sources: [{ set: 'office', action: 'allow' }] } },
      ssh: { key: 'ssh', enabled: true, data: { name: 'SSH', protocol: 'tcp', ports: ['22'], default_action: 'drop', tcp_new_only: true, sources: [{ cidr: '192.0.2.0/24', action: 'allow' }] } },
    },
    sets: {
      deny: { key: 'deny', enabled: true, data: { elements: [] } },
      office: { key: 'office', enabled: true, data: { elements: ['203.0.113.0/24', '2001:db8::/32'] } },
    },
    settings: {
      default: { key: 'default', enabled: true, data: { interfaces: ['eth0'], connection_tracking: true, blocklists: ['deny'], baseline: { bogon_sources: 'reserved', urpf: 'loose' } } },
    },
  };
  const counters = (pass, drop) => ({ pass, drop, trusted: 0, banned: 0, rate_limited: 0 });
  const status = {
    generation: 1, loaded: true, pending: null, draft_changed: false, last_error: '', interfaces: ['eth0'],
    policies: [{ key: 'all', counters: counters(0, 1200) }, { key: 'ping', counters: counters(3, 9) }, { key: 'ssh', counters: counters(40, 7) }],
    sets: [{ key: 'deny', id: 2 }, { key: 'office', id: 1 }],
    global: { established: 98321, related: 4, essential: 17, blocklist: 55, bogon: 3, urpf: 1, tcp_flags: 2, fragment: 0, ct_new: 812, ct_full: 0, ct_short: 0, set_add: 0, set_full: 0 },
    connection_tracking: { available: true, enabled: true },
    attachments: { error: '', reason: '', interfaces: [{ interface: 'eth0', attached: true, mode: 'driver', error: '', egress: true }] },
    drop_log: { logged: 2, lost: 0 },
  };
  const events = [
    { at_ms: Date.now() - 5000, reason: 'blocklist', interface: 'eth0', source: '198.51.100.7', source_port: 0, protocol: 'icmp', icmp_type: 8, icmp_code: 0, destination: '192.0.2.1', port: 0, set: 'deny' },
    { at_ms: Date.now() - 9000, reason: 'acl', interface: 'eth0', source: '203.0.113.9', source_port: 40000, protocol: 'tcp', destination: '192.0.2.1', port: 22, policy: 'ssh', policy_name: 'SSH' },
  ];
  const writes = [];
  const actions = [];
  // The catalog fixture's nf_counter page is also called firewall.
  const others = pluginCatalog.plugins.filter((item) => !(item.ui && item.ui.page === 'firewall'));
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins: [...others, plugin] } }));
  await page.route('**/api/plugins/firewall/**', (route) => {
    const url = new URL(route.request().url());
    const endpoint = url.pathname.split('/firewall/')[1];
    const method = route.request().method();
    if (endpoint.startsWith('assets/')) {
      return route.fulfill({ contentType: 'text/html; charset=utf-8', body: fs.readFileSync(path.join(root, 'ui', endpoint.slice('assets/'.length)), 'utf8') });
    }
    const resource = /^resources\/([a-z_]+)(?:\/([^/]+))?$/.exec(endpoint);
    if (resource) {
      const [, id, key] = resource;
      if (method === 'GET' && !key) return route.fulfill({ json: { records: Object.values(resources[id] || {}) } });
      if (method === 'GET') return route.fulfill({ json: resources[id][key] });
      const body = route.request().postDataJSON();
      const recordKey = key || body.key || id + '-new';
      writes.push({ method, resource: id, key: recordKey, data: body.data });
      resources[id][recordKey] = { key: recordKey, enabled: body.enabled !== false, data: body.data };
      return route.fulfill({ json: resources[id][recordKey] });
    }
    if (endpoint.startsWith('actions/')) {
      const id = endpoint.split('/').pop();
      const payload = route.request().postDataJSON().payload;
      const results = {
        status, check: { errors: [], warnings: [], token: '' }, interfaces: [{ name: 'eth0', kind: 'device', up: true, master: '', l3: false }],
        bans: { items: [], cursor: '', done: true, clock: true }, events,
        set_list: { items: [{ cidr: '203.0.113.0/24', kind: 'static', remaining_seconds: null }, { cidr: '198.51.100.7/32', kind: 'api', remaining_seconds: 60 }], cursor: '', done: true },
      };
      if (!(id in results)) actions.push({ id, payload });
      return route.fulfill({ json: { status: 'completed', result: results[id] || {} } });
    }
    return route.fulfill({ status: 404, json: { error: 'unknown fixture' } });
  });
  await page.evaluate(async () => { await window.VeerApp.loadPlugins(); window.VeerApp.stopPolling(); });
  await navigatePage(page, 'plugin-firewall');
  const frame = page.frameLocator('#tab-plugin-firewall iframe');
  await expect(frame.getByRole('heading', { name: '防火墙', exact: true })).toBeVisible();
  // Policies read as what they match; the catch-all and ICMP ones included.
  await expect(frame.locator('table').first()).toContainText('全部流量');
  await expect(frame.locator('table').first()).toContainText('icmp echo-request');
  await expect(frame.locator('table').first()).toContainText('tcp 22 (SYN)');
  // Status: the egress program and the global counters.
  await expect(frame.getByText('eth0: 已挂载（驱动模式），出向跟踪已挂载')).toBeVisible();
  await expect(frame.getByText('回包放行')).toBeVisible();
  await expect(frame.getByText('98321')).toBeVisible();
  // The drop log names the blocklist set and the ICMP type.
  await expect(frame.getByText('@deny')).toBeVisible();
  await expect(frame.getByText('icmp 8/0 192.0.2.1')).toBeVisible();

  // A new ICMP policy: the port field gives way to ICMP types.
  await frame.getByRole('button', { name: '新建策略', exact: true }).click();
  await frame.getByRole('combobox', { name: '协议', exact: true }).selectOption('icmp');
  await expect(frame.getByLabel(/^端口/)).toBeHidden();
  await frame.getByLabel(/^ICMP 类型/).fill('8, 3/4');
  await expect(frame.getByText('TCP 只判新连接')).toBeHidden();
  await frame.getByLabel('名称', { exact: true }).fill('icmp-in');
  await frame.getByRole('button', { name: '保存', exact: true }).click();
  await expect.poll(() => writes.filter((w) => w.resource === 'policies').length).toBe(1);
  const created = writes.find((w) => w.resource === 'policies').data;
  expect(created).toMatchObject({ name: 'icmp-in', protocol: 'icmp', icmp_types: ['8', '3/4'], default_action: 'drop' });
  expect(created.ports).toBeUndefined();

  // An applied set lists its runtime elements and adds more at once.
  await frame.locator('table').nth(1).getByRole('button', { name: '编辑', exact: true }).last().click();
  await expect(frame.getByText('198.51.100.7/32')).toBeVisible();
  await frame.getByLabel(/^加入元素/).fill('198.51.100.8, 2001:db8:9::/48');
  await frame.getByLabel(/^超时/).fill('600');
  await frame.getByRole('button', { name: '立即加入', exact: true }).click();
  await expect.poll(() => actions.filter((a) => a.id === 'set_add').length).toBe(1);
  expect(actions.find((a) => a.id === 'set_add').payload).toEqual({ set: 'office', elements: ['198.51.100.8', '2001:db8:9::/48'], timeout_seconds: 600 });

  // Settings keep tracking, the blocklist and the baseline.
  await expect(frame.getByText('连接跟踪', { exact: true })).toBeVisible();
  await frame.getByRole('combobox', { name: '反向路径检查', exact: true }).selectOption('strict');
  await frame.getByRole('button', { name: '保存设置', exact: true }).click();
  await expect.poll(() => writes.filter((w) => w.resource === 'settings').length).toBe(1);
  expect(writes.find((w) => w.resource === 'settings').data).toMatchObject({
    interfaces: ['eth0'], connection_tracking: true, blocklists: ['deny'],
    baseline: { bogon_sources: 'reserved', urpf: 'strict', invalid_tcp_flags: false, drop_fragments: false },
  });

  await expect.poll(() => frame.locator('body').evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
  await expectNoPageOverflow(page);
  for (const theme of ['dark', 'light']) {
    await page.evaluate((theme) => window.VeerApp.setTheme(theme), theme);
    await expect(frame.locator('html')).toHaveAttribute('data-theme', theme);
    expect(await contrastIssues(frame.locator('body')), 'firewall ' + theme).toEqual([]);
    if (theme === 'dark') expect(await brightDarkSurfaces(frame.locator('body')), 'firewall').toEqual([]);
    await page.screenshot({ path: testInfo.outputPath('firewall-' + theme + '.png'), fullPage: true });
  }
});

test('a build without sites and userspace forwarding leaves their pages out and says why a rule is not forwarded', async ({ page }, testInfo) => {
  const mobile = testInfo.project.name.startsWith('mobile');
  const siteRequests = [];
  await installDashboardFixtures(page, mobile ? 'en-US' : 'zh-CN');
  await page.route('**/api/auth/session', (route) => route.fulfill({ json: { ...signedInView('root@system', 'system'), missing_parts: ['userspace-forward', 'sites'] } }));
  await page.route('**/api/sites**', (route) => {
    siteRequests.push(route.request().url());
    return route.fulfill({ status: 501, json: { error: 'this build of veer has no sites: the HTTP and TLS proxy behind them was left out' } });
  });
  const rule = (id, more) => ({ id, in_interface: 'eth0', in_ip: '203.0.113.10', in_port: 8000 + id, out_interface: 'vmbr1', out_ip: '10.0.0.' + id, out_port: 80, protocol: 'tcp', remark: 'rule-' + id, tag: '', enabled: true, transparent: false, ...more });
  await page.route('**/api/rules', (route) => route.fulfill({ json: [
    rule(1, { status: 'running', effective_engine: 'kernel', effective_kernel_engine: 'tc', kernel_eligible: true }),
    rule(2, { status: 'error', effective_engine: 'none', kernel_eligible: true, fallback_reason: 'the table is full', runtime_error: 'not forwarded: the table is full (this build of veer has no userspace forwarding)' })
  ] }));
  await page.route('**/api/rules/stats**', (route) => route.fulfill({ json: { items: [], page: 1, page_size: 500, total: 0 } }));
  await page.route('**/api/kernel/**', (route) => route.fulfill({ json: {} }));
  await page.emulateMedia({ reducedMotion: 'reduce' });
  // The page a full build was left on.
  await page.addInitScript(() => { if (window === window.top) localStorage.setItem('veer_active_tab', 'sites'); });
  await page.goto('/#sites');
  await expect(page.locator('#masterVersion')).toHaveText('01234567');
  await expect(page.locator('#tab-rules')).toBeVisible();
  await expect(page.locator('#tab-sites')).toBeHidden();

  const row = page.locator('#rulesBody tr').filter({ hasText: 'rule-2' });
  await expect(row.locator('.resource-reason')).toHaveText(mobile ? 'Not forwarded: the table is full (this build has no userspace forwarding)' : '未转发：the table is full（当前版本没有用户态转发）');
  await expect(page.locator('#rulesBody tr').filter({ hasText: 'rule-1' }).locator('.resource-reason')).toHaveCount(0);

  if (mobile) await page.locator('#sidebarToggle').click();
  await expect(page.locator('#tab-ranges-button')).toBeVisible();
  await expect(page.locator('#tab-sites-button')).toBeHidden();
  if (mobile) await page.keyboard.press('Escape');
  await page.keyboard.press('Control+k');
  const commands = page.locator('#commandResults [role="option"]');
  await expect(commands.filter({ hasText: mobile ? 'Range Mapping' : '端口段' })).not.toHaveCount(0);
  await expect(commands.filter({ hasText: mobile ? /Site/ : /站点/ })).toHaveCount(0);
  await page.keyboard.press('Escape');

  await navigatePage(page, 'diagnostics');
  await expect(page.locator('#ruleStatsTable, #noRuleStats').first()).toBeAttached();
  await expect(page.locator('section[data-part="sites"]')).toBeHidden();
  await page.evaluate(() => window.VeerApp.refreshDashboard({ includeStats: true, includeContext: true }));
  expect(siteRequests).toEqual([]);

  // What the kernel can never carry is refused; the form says what to change.
  const reason = await page.evaluate(() => window.VeerApp.getValidationIssueSummary({ issues: [
    { scope: 'create', index: 1, field: 'in_interface', message: 'is required: this build of veer forwards in the kernel only' },
    { scope: 'create', index: 1, field: 'out_interface', message: 'is required: this build of veer forwards in the kernel only' }
  ] }));
  expect(reason).toBe(mobile ? 'Only the kernel forwards in this build: choose both the inbound and the outbound interface.' : '当前版本只由内核转发，入接口和出接口都要选定。');
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('kernel-only.png'), fullPage: true });
});

test('the live throughput adds up every page of the statistics', async ({ page }, testInfo) => {
  await installDashboardFixtures(page, testInfo.project.name.startsWith('mobile') ? 'en-US' : 'zh-CN');
  const speeds = [1, 2, 4, 8, 16].map((share, index) => ({ rule_id: index + 1, speed_in: share * 1000, speed_out: 0 }));
  const pages = [];
  await page.route('**/api/rules/stats**', (route) => {
    const number = Number(new URL(route.request().url()).searchParams.get('page'));
    pages.push(number);
    return route.fulfill({ json: { page: number, page_size: 2, total: speeds.length, sort_asc: true, items: speeds.slice(2 * (number - 1), 2 * number) } });
  });
  await page.goto('/#rules');
  const hero = page.locator('.kpi-hero');
  const total = await page.evaluate(() => window.VeerApp.formatSpeed(31000));
  await expect(hero).toContainText(total.split(' ')[0]);
  expect(pages.slice(0, 3)).toEqual([1, 2, 3]);
});

test('lists say that they are loading or could not be read, never that they are empty', async ({ page }, testInfo) => {
  const zh = !testInfo.project.name.startsWith('mobile');
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await installDashboardFixtures(page, zh ? 'zh-CN' : 'en-US');
  const lists = { rules: '/api/rules', sites: '/api/sites', ranges: '/api/ranges', 'managed-networks': '/api/managed-networks', 'egress-nats': '/api/egress-nats', 'ipv6-assignments': '/api/ipv6-assignments', devices: '/api/devices**', plugins: '/api/plugins' };
  let answer = 'hold';
  const held = [];
  for (const path of Object.values(lists)) {
    await page.route('**' + path, async (route) => {
      if (answer === 'hold') await new Promise((resolve) => held.push(resolve));
      if (answer === 'fail') return route.fulfill({ status: 503, json: { error: 'restarting' } });
      return route.fulfill({ json: path === '/api/plugins' ? { plugins: [] } : path.startsWith('/api/devices') ? { enabled: true, devices: [] } : [] });
    });
  }
  await page.goto('/');
  await expect(page.locator('#app')).toBeVisible();
  const hint = page.locator('#noRules');
  await expect(hint.locator('.empty-title')).toHaveText(zh ? '正在加载…' : 'Loading…');
  await expect(hint.getByRole('button')).toHaveCount(0);
  await expect(page.locator('.kpi:not(.kpi-hero) .kpi-value').filter({ hasText: /0/ })).toHaveCount(0);
  for (const [tab, id] of Object.entries({ 'managed-networks': 'noManagedNetworks', 'ipv6-assignments': 'noIPv6Assignments', devices: 'noDevices', rules: 'noRules' })) {
    await navigatePage(page, tab);
    await expect(page.locator('#' + id + ' .empty-title'), tab).toBeVisible();
    await expect(page.locator('#' + id + ' .empty-title'), tab).toHaveText(zh ? '正在加载…' : 'Loading…');
    await expect(page.locator('#tab-' + tab + ' table').first(), tab).toBeHidden();
  }

  answer = 'fail';
  held.splice(0).forEach((resolve) => resolve());
  for (const tab of Object.keys(lists)) {
    if (tab !== 'rules') await navigatePage(page, tab);
    const empty = page.locator('#tab-' + tab + ' .empty-hint').filter({ hasText: zh ? '没有读取成功' : 'could not be read' }).first();
    await expect(empty, tab).toBeVisible();
    await expect(empty.getByRole('button', { name: zh ? '重试' : 'Retry' }), tab).toBeVisible();
    await expect(empty.getByRole('button'), tab).toHaveCount(1);
    await expect(page.locator('.kpi:not(.kpi-hero) .kpi-value:visible').filter({ hasText: /0/ }), tab).toHaveCount(0);
  }
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('failed-list.png') });

  answer = 'ok';
  await navigatePage(page, 'rules');
  await page.evaluate(() => window.VeerApp.stopPolling());
  if (await hint.getByRole('button', { name: zh ? '重试' : 'Retry' }).isVisible()) await hint.getByRole('button', { name: zh ? '重试' : 'Retry' }).click();
  await expect(hint.locator('.empty-title')).toHaveText(zh ? '暂无转发规则' : 'No forwarding rules yet.');
  await expect(hint.locator('.empty-retry')).toBeHidden();
  await expect(page.locator('#emptyAddRuleBtn')).toBeVisible();
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !/status of 503|restarting/.test(entry)));
});

test('a tag filters its list with the pointer and the keyboard', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.evaluate(() => window.VeerApp.stopPolling());
  const common = { enabled: true, transparent: false, status: 'running', effective_engine: 'kernel', effective_kernel_engine: 'tc' };
  const lists = {
    rules: (id, tag) => ({ ...common, id, tag, in_interface: 'eth0', in_ip: '0.0.0.0', in_port: 80 + id, out_interface: '', out_ip: '10.0.0.2', out_port: 80, protocol: 'tcp', remark: 'rule ' + id }),
    sites: (id, tag) => ({ ...common, id, tag, domain: 'site' + id + '.example.com', listen_ip: '0.0.0.0', listen_interface: 'eth0', backend_ip: '10.0.0.2', backend_http_port: 80, backend_https_port: 443 }),
    ranges: (id, tag) => ({ ...common, id, tag, in_interface: 'eth0', in_ip: '0.0.0.0', start_port: id * 100, end_port: id * 100 + 9, out_interface: '', out_ip: '10.0.0.2', out_start_port: id * 100, protocol: 'tcp', remark: 'range ' + id })
  };
  for (const [tab, item] of Object.entries(lists)) {
    await page.route('**/api/' + tab, (route) => route.fulfill({ json: [item(1, 'games'), item(2, 'web'), item(3, 'web')] }));
    if (tab !== 'rules') await navigatePage(page, tab);
    await page.evaluate(() => window.VeerApp.refreshActiveTab());
    const tags = page.locator('#' + tab + 'Table .tag-badge');
    await expect(tags, tab).toHaveText(['games', 'web', 'web']);
    const web = page.locator('#' + tab + 'Table').getByRole('button', { name: 'web', exact: true }).first();
    for (const key of ['Enter', 'Space']) {
      await web.focus();
      await page.keyboard.press(key);
      await expect(tags, tab).toHaveText(['web', 'web']);
      await expect(web).toHaveAttribute('aria-pressed', 'true');
      await expect(web).toBeFocused();
      await page.keyboard.press(key);
      await expect(tags, tab).toHaveText(['games', 'web', 'web']);
      await expect(web).toHaveAttribute('aria-pressed', 'false');
      await expect(web).toBeFocused();
    }
    await web.hover();
    await page.mouse.down();
    expect(await web.evaluate((el) => getComputedStyle(el).transform), tab).not.toBe('none');
    await page.mouse.up();
    await expect(tags, tab).toHaveText(['web', 'web']);
  }
});

test('rows with IPv6 addresses, long remarks and long tags stay inside the list', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.evaluate(() => window.VeerApp.stopPolling());
  const v6 = '2001:db8:3272:d8d0:be24:11ff:fe5a:9c31', remark = 'HTTPS admin page of the NAS at home, reachable from outside', tag = 'minecraft-server-'.repeat(5);
  const common = { tag, enabled: true, transparent: false, status: 'running', effective_engine: 'kernel', effective_kernel_engine: 'tc' };
  await page.route('**/api/rules', (route) => route.fulfill({ json: [
    { ...common, id: 1, in_interface: 'enp3s0f1', in_ip: v6, in_port: 10000, out_interface: 'enp3s0f1', out_ip: v6, out_source_ip: v6, out_port: 65535, protocol: 'tcp+udp', remark },
    { ...common, id: 2, in_interface: 'eth0', in_ip: '0.0.0.0', in_port: 80, out_interface: '', out_ip: '10.0.0.2', out_port: 80, protocol: 'tcp', remark: 'web', tag: 'prod' }] }));
  await page.route('**/api/sites', (route) => route.fulfill({ json: [{ ...common, id: 1, domain: 'pve-node-03.lan.example.com', listen_ip: v6, listen_interface: 'enp3s0f1', backend_ip: v6, backend_http_port: 65535, backend_https_port: 65535, quic: true }] }));
  await page.route('**/api/ranges', (route) => route.fulfill({ json: [{ ...common, id: 1, in_interface: 'enp3s0f1', in_ip: v6, start_port: 10000, end_port: 65535, out_interface: 'enp3s0f1', out_ip: v6, out_start_port: 10000, protocol: 'tcp+udp', remark }] }));
  const widths = testInfo.project.name.startsWith('mobile') ? [320, 375, 430] : [700, 1024, 1280, 1366, 1440, 1920];
  for (const [tab, table] of [['rules', 'rulesTable'], ['sites', 'sitesTable'], ['ranges', 'rangesTable']]) {
    await navigatePage(page, tab);
    await page.evaluate(() => window.VeerApp.refreshActiveTab());
    await expect(page.locator('#' + table + ' .tag-badge').first()).toBeVisible();
    for (const width of widths) {
      await page.setViewportSize({ width, height: 900 });
      const row = await page.locator('#' + table).evaluate((table) => {
        const box = (el) => el.getBoundingClientRect();
        const tr = table.querySelector('tbody tr'), name = tr.querySelector('.resource-name');
        const inner = name.querySelector('.resource-name-content strong'), badge = name.querySelector('.tag-badge'), route = tr.querySelector('.resource-route');
        return { over: table.parentElement.scrollWidth - table.parentElement.clientWidth, remark: box(inner).width, past: box(badge).right - box(name).right,
          route: Math.max(...[...route.querySelectorAll('.port-label')].map((el) => box(el).right)) - box(route).right, title: badge.title };
      });
      const where = tab + ' at ' + width;
      expect(row.over, where + ' table scrolls sideways').toBeLessThanOrEqual(1);
      expect(row.remark, where + ' remark is readable').toBeGreaterThanOrEqual(50);
      expect(row.past, where + ' tag leaves its cell').toBeLessThanOrEqual(1);
      expect(row.route, where + ' route leaves its cell').toBeLessThanOrEqual(1);
      expect(row.title).toBe(tag);
      await expectNoPageOverflow(page);
    }
    if (tab === 'rules') await page.screenshot({ path: testInfo.outputPath('ipv6-rows.png') });
  }
});

// ---- dialogs by keyboard ----

const keyboardRule = { id: 1, remark: 'web-production', in_interface: 'eth0', in_ip: '203.0.113.10', in_port: 443, out_interface: 'br0', out_ip: '10.0.0.12', out_port: 8443, protocol: 'tcp', enabled: true, status: 'running' };

test('a confirmation follows the focused button, and a held key does not answer it', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const deletes = [];
  await page.route(/\/api\/rules(\?|$)/, (route) => {
    if (route.request().method() === 'DELETE') { deletes.push(route.request().url()); return route.fulfill({ json: {} }); }
    return route.fulfill({ json: deletes.length ? [] : [keyboardRule] });
  });
  await page.evaluate(() => window.VeerApp.loadRules());
  await holdPolling(page);
  const confirm = page.locator('#confirmModal');
  const trigger = page.locator('#rulesBody .action-dropdown-trigger');
  const menu = page.locator('#rulesBody .action-dropdown-menu');
  const openMenu = async () => {
    await trigger.focus();
    await page.keyboard.press('Enter');
    await expect(menu).toBeVisible();
    await menu.locator('.btn-delete').focus();
  };

  // Enter held down on the menu item opens the dialog and nothing more.
  await openMenu();
  await page.keyboard.down('Enter');
  await expect(confirm).toBeVisible();
  await page.keyboard.down('Enter');
  await page.keyboard.down('Enter');
  await page.keyboard.up('Enter');
  await expect(confirm).toBeVisible();
  expect(deletes).toEqual([]);

  // On Cancel, Enter cancels; the focus is back where the menu was opened.
  await expect(page.locator('#confirmSubmitBtn')).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.locator('#confirmCancelBtn')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(confirm).toBeHidden();
  await expect(trigger).toBeFocused();
  expect(deletes).toEqual([]);

  await openMenu();
  await page.keyboard.press('Enter');
  await expect(confirm).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(confirm).toBeHidden();
  await expect(trigger).toBeFocused();
  expect(deletes).toEqual([]);

  // Enter as the dialog opened confirms.
  await openMenu();
  await page.keyboard.press('Enter');
  await expect(confirm).toBeVisible();
  await page.keyboard.press('Enter');
  await expect(confirm).toBeHidden();
  await expect.poll(() => deletes.length).toBe(1);
  await expect(page.locator('#noRules')).toBeVisible();
});

test('Escape closes a menu and gives the focus back only when the menu had it', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.route(/\/api\/rules(\?|$)/, (route) => route.fulfill({ json: [keyboardRule] }));
  await page.evaluate(() => window.VeerApp.loadRules());
  await holdPolling(page);
  const trigger = page.locator('#rulesBody .action-dropdown-trigger');
  const menu = page.locator('#rulesBody .action-dropdown-menu');
  await trigger.click();
  await menu.locator('.btn-delete').focus();
  await page.keyboard.press('Escape');
  await expect(menu).toBeHidden();
  await expect(trigger).toBeFocused();

  await trigger.click();
  await expect(menu).toBeVisible();
  await page.locator('#rulesSearchInput').focus();
  await page.evaluate(() => window.VeerApp.closeDropdowns());
  await expect(menu).toBeHidden();
  await expect(page.locator('#rulesSearchInput')).toBeFocused();
});

test('Escape in a confirmation closes only the confirmation', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.route(/\/api\/rules(\?|$)/, (route) => route.fulfill({ json: [keyboardRule] }));
  const catalog = JSON.parse(JSON.stringify(pluginCatalog));
  catalog.runtime.remote_install_enabled = true;
  catalog.runtime.exec_enabled = false;
  await page.route('**/api/plugins', (route) => route.fulfill({ json: catalog }));
  await page.evaluate(async () => { await window.VeerApp.loadRules(); await window.VeerApp.loadPlugins(); });
  await holdPolling(page);
  const confirm = page.locator('#confirmModal');

  // Unsaved edits in the drawer.
  await page.locator('#rulesBody .quick-edit').click();
  const drawer = page.locator('#resourceDrawer');
  await expect(drawer).toBeVisible();
  await page.locator('#ruleRemark').fill('web-updated');
  for (let round = 0; round < 2; round += 1) {
    await page.keyboard.press('Escape');
    await expect(confirm).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(confirm).toBeHidden();
    await expect(drawer).toBeVisible();
    await expect(page.locator('#ruleRemark')).toHaveValue('web-updated');
  }
  // "Keep editing" by keyboard keeps them too; Enter as the question opened discards.
  await page.keyboard.press('Escape');
  await expect(confirm).toBeVisible();
  await page.keyboard.press('Tab');
  await page.keyboard.press('Enter');
  await expect(confirm).toBeHidden();
  await expect(page.locator('#ruleRemark')).toHaveValue('web-updated');
  await page.keyboard.press('Escape');
  await expect(confirm).toBeVisible();
  await page.keyboard.press('Enter');
  await expect(confirm).toBeHidden();
  await expect(drawer).toBeHidden();

  // A question over the plugin manager.
  await navigatePage(page, 'plugins');
  await page.locator('#managePluginsAdvancedBtn').click();
  const manager = page.locator('#pluginManagerModal');
  await expect(manager).toBeVisible();
  await page.evaluate(() => { window.VeerApp.confirmAction({ title: 'Rotate', message: 'Rotate the key?' }).then((answer) => { window.confirmAnswer = answer; }); });
  await expect(confirm).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(confirm).toBeHidden();
  await expect(manager).toBeVisible();
  expect(await page.evaluate(() => window.confirmAnswer)).toBe(false);
  await page.keyboard.press('Escape');
  await expect(manager).toBeHidden();
});

test('the rate limit dialog keeps the focus and returns it to the row', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const device = { mac: '02:00:00:00:00:0a', hostname: 'laptop', addresses: ['192.168.1.10'], interface: 'br-lan', port: 'lan0', online: true, sources: ['table'], upload_bytes: 0, download_bytes: 0, upload_kbps: 0, download_kbps: 0, blocked: false };
  let sample = 0;
  await page.route(/\/api\/devices(\?|$)/, (route) => route.fulfill({ json: { enabled: true, capacity: 4095, sampled_at_ms: 1765000000000 + 5000 * sample++, devices: [device] } }));
  await navigatePage(page, 'devices');
  await holdPolling(page);
  const dialog = page.locator('#deviceLimitModal');
  const trigger = page.locator('#devicesBody .action-dropdown-trigger');
  const open = async (action) => {
    await trigger.focus();
    await page.keyboard.press('Enter');
    await page.locator('#devicesBody [data-device-action="' + action + '"]').focus();
    await page.keyboard.press('Enter');
  };
  const focused = () => page.evaluate(() => document.activeElement.id);
  const order = ['deviceLimitUpload', 'deviceLimitDownload', 'deviceLimitCancelBtn', 'deviceLimitSubmitBtn'];

  await open('limit');
  await expect(dialog).toBeVisible();
  const seen = [];
  for (let i = 0; i < 6; i += 1) {
    seen.push(await focused());
    await page.keyboard.press('Tab');
  }
  expect(seen).toEqual([...order, ...order.slice(0, 2)]);
  await page.locator('#deviceLimitUpload').focus();
  await page.keyboard.press('Shift+Tab');
  expect(await focused()).toBe('deviceLimitSubmitBtn');
  await page.keyboard.press('Shift+Tab');
  expect(await focused()).toBe('deviceLimitCancelBtn');

  // A click on the text of the dialog takes the focus off the fields, not out of the dialog.
  await page.locator('#deviceLimitHint').click();
  await page.keyboard.press('Tab');
  expect(order).toContain(await focused());
  await page.locator('#deviceLimitHint').click();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();

  await open('block');
  await expect(page.locator('#confirmModal')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator('#confirmModal')).toBeHidden();
  await expect(trigger).toBeFocused();
});

test('a device gets a name and gives it back', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const L = (cn, en) => (testInfo.project.name.startsWith('desktop') ? cn : en);
  const base = { interface: 'br-lan', port: 'lan0', online: true, upload_bytes: 0, download_bytes: 0, upload_kbps: 0, download_kbps: 0, blocked: false, name: '' };
  // A static address: no lease, no host name. The other one calls itself something.
  const devices = [
    { ...base, mac: '02:00:00:00:00:0a', hostname: '', addresses: ['192.168.1.10'], sources: ['neighbour'] },
    { ...base, mac: '02:00:00:00:00:0b', hostname: 'android-1f2e', addresses: ['192.168.1.20'], sources: ['neighbour', 'lease'] }
  ];
  let sample = 0;
  let refuse = false;
  const writes = [];
  // Names need no device table.
  await page.route(/\/api\/devices(\?|$)/, (route) => route.fulfill({ json: { enabled: false, capacity: 0, sampled_at_ms: 1765000000000 + 5000 * sample++, devices } }));
  await page.route(/\/api\/devices\/[^/]+\/name$/, (route) => {
    const mac = decodeURIComponent(new URL(route.request().url()).pathname.split('/')[3]);
    const body = route.request().postDataJSON();
    writes.push({ method: route.request().method(), mac, body });
    if (refuse) return route.fulfill({ status: 503, json: { error: 'store is busy' } });
    const device = devices.find((item) => item.mac === mac);
    device.name = body.name;
    return route.fulfill({ json: device });
  });
  await navigatePage(page, 'devices');
  await holdPolling(page);
  const row = (mac) => page.locator(`#devicesBody tr[data-mac="${mac}"]`);
  const [camera, phone] = [row(devices[0].mac), row(devices[1].mac)];
  const dialog = page.locator('#deviceNameModal');
  const input = page.locator('#deviceNameInput');
  const open = async (target) => {
    await target.locator('.action-dropdown-trigger').click();
    await target.locator('[data-device-action="rename"]').click();
    await expect(input).toBeFocused();
  };
  await expect(camera.locator('.device-name')).toHaveText(L('未命名', 'Unnamed'));
  // On a phone as well the header says what the list goes by; there are no figures to sort by.
  await expect(page.locator('#devicesTable th[data-sort="address"]')).toBeVisible();
  await expect(page.locator('#devicesTable th[data-sort="address"]')).toHaveClass(/sort-asc/);
  for (const key of ['up', 'down', 'total', 'connections']) await expect(page.locator(`#devicesTable th[data-sort="${key}"]`)).toBeHidden();

  // The dialog says which device it is, by what does not change with the name.
  await open(camera);
  await expect(dialog.getByRole('dialog', { name: L('设备名称', 'Device name') })).toBeVisible();
  await expect(page.locator('#deviceNameTarget')).toHaveText('02:00:00:00:00:0a · 192.168.1.10');
  await expect(input).toHaveValue('');
  await expect(input).toHaveAttribute('placeholder', L('未命名', 'Unnamed'));
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('devices-name-dialog.png') });
  await input.fill('  门口 <b>摄像头</b> ');
  await input.press('Enter');
  await expect(dialog).toBeHidden();
  expect(writes.pop()).toEqual({ method: 'PUT', mac: '02:00:00:00:00:0a', body: { name: '门口 <b>摄像头</b>' } });
  await expect(camera.locator('.device-name')).toHaveText('门口 <b>摄像头</b>');
  await expect(page.locator('#devicesBody b')).toHaveCount(0);
  await expect(page.locator('.toast-success').last()).toHaveText(L('02:00:00:00:00:0a 已命名为 门口 <b>摄像头</b>', '02:00:00:00:00:0a is now called 门口 <b>摄像头</b>'));

  // A device with a host name: it stays in sight, and search finds both.
  await open(phone);
  await expect(input).toHaveAttribute('placeholder', 'android-1f2e');
  await input.fill('Ann');
  // Escape inside an input method's word belongs to that; after it, to the dialog.
  await input.dispatchEvent('keydown', { key: 'Escape', isComposing: true });
  await expect(dialog).toBeVisible();
  refuse = true;
  await page.locator('#deviceNameSubmitBtn').click();
  await expect(page.locator('#deviceNameError')).toContainText('store is busy');
  await expect(phone.locator('.device-name')).toHaveText('android-1f2e');
  refuse = false;
  await page.locator('#deviceNameSubmitBtn').click();
  await expect(dialog).toBeHidden();
  await expect(phone.locator('.device-name')).toHaveText('Ann');
  await expect(phone.locator('.device-name')).toHaveAttribute('title', 'Ann\nandroid-1f2e');
  for (const text of ['ann', '1f2e']) {
    await page.locator('#devicesSearchInput').fill(text);
    await expect(page.locator('#devicesBody tr')).toHaveCount(1);
    await expect(phone).toBeVisible();
  }
  await page.locator('#devicesSearchInput').fill('');

  // Empty takes the name back.
  writes.length = 0;
  await open(phone);
  await expect(input).toHaveValue('Ann');
  await input.fill(' ');
  await input.press('Enter');
  await expect(dialog).toBeHidden();
  expect(writes).toEqual([{ method: 'PUT', mac: '02:00:00:00:00:0b', body: { name: '' } }]);
  await expect(phone.locator('.device-name')).toHaveText('android-1f2e');
  await expect(page.locator('.toast-success').last()).toHaveText(L('已清除 02:00:00:00:00:0b 的名称', 'Removed the name of 02:00:00:00:00:0b'));

  // The device leaves the list meanwhile: the dialog says so and keeps the name.
  writes.length = 0;
  await open(phone);
  await input.fill('Bob');
  devices.pop();
  await page.evaluate(() => window.VeerApp.loadDevices());
  await expect(phone).toHaveCount(0);
  await input.press('Enter');
  await expect(page.locator('#deviceNameError')).toHaveText(L('未保存：这台设备已不在列表里。', 'Not saved: this device is no longer on the list.'));
  await expect(input).toHaveValue('Bob');
  expect(writes).toEqual([]);
  await input.press('Escape');
  await expect(dialog).toBeHidden();
  allowMissingFixtures(page, /status of 503/);
});

test('a rate limit save keeps to the dialog it came from, also when it fails', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const L = (cn, en) => (testInfo.project.name.startsWith('desktop') ? cn : en);
  const base = { interface: 'br-lan', port: 'lan0', online: true, sources: ['table'], upload_bytes: 0, download_bytes: 0, upload_kbps: 0, download_kbps: 0, blocked: false };
  const devices = [
    { ...base, mac: '02:00:00:00:00:0a', hostname: 'laptop', addresses: ['192.168.1.10'] },
    { ...base, mac: '02:00:00:00:00:0b', hostname: 'printer', addresses: ['192.168.1.20'] }
  ];
  let sample = 0;
  await page.route(/\/api\/devices(\?|$)/, (route) => route.fulfill({ json: { enabled: true, capacity: 4095, sampled_at_ms: 1765000000000 + 5000 * sample++, devices } }));
  // Every save waits for the test to answer it.
  const saves = [];
  await page.route(/\/api\/devices\/[^/]+\/policy$/, (route) => { saves.push(route); });
  const answer = async (ok) => {
    await expect.poll(() => saves.length).toBe(1);
    await saves.pop().fulfill(ok ? { json: {} } : { status: 503, json: { error: 'store is busy' } });
  };
  await navigatePage(page, 'devices');
  await holdPolling(page);
  const dialog = page.locator('#deviceLimitModal');
  const upload = page.locator('#deviceLimitUpload');
  const submit = page.locator('#deviceLimitSubmitBtn');
  const error = page.locator('#deviceLimitError');
  const open = async (name) => {
    const row = page.locator('#devicesBody tr', { hasText: name });
    await row.locator('.action-dropdown-trigger').click();
    await row.locator('[data-device-action="limit"]').click();
    await expect(upload).toBeFocused();
  };

  // Enter held down on the menu item opens the dialog and nothing more.
  const laptop = page.locator('#devicesBody tr', { hasText: 'laptop' });
  await laptop.locator('.action-dropdown-trigger').click();
  await laptop.locator('[data-device-action="limit"]').focus();
  await page.keyboard.down('Enter');
  await expect(dialog).toBeVisible();
  await page.keyboard.down('Enter');
  await page.keyboard.down('Enter');
  await page.keyboard.up('Enter');
  await expect(dialog).toBeVisible();
  await expect(submit).toBeEnabled();
  expect(saves).toHaveLength(0);

  // The dialog keeps the keyboard while the save runs and after it failed.
  await submit.focus();
  await page.keyboard.press('Enter');
  await expect(submit).toBeDisabled();
  await page.keyboard.press('Tab');
  await expect(upload).toBeFocused();
  await answer(false);
  await expect(error).toContainText('store is busy');
  await expect(submit).toBeEnabled();
  await expect(upload).toBeFocused();
  await submit.focus();
  await page.keyboard.press('Enter');
  await answer(false);
  await expect(submit).toBeFocused();
  await expect(error).toContainText('store is busy');
  await expect(page.locator('.toast-error')).toHaveCount(0);

  // Closed before the answer: a failure is told as a toast that names the device.
  await page.keyboard.press('Enter');
  await expect(submit).toBeDisabled();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await answer(false);
  await expect(page.locator('.toast-error')).toHaveText(L('未能保存 laptop 的限速：store is busy', 'The limit of laptop was not saved: store is busy'));
  await expect(dialog).toBeHidden();

  // By then the dialog of another device is open: it keeps what was typed.
  for (const ok of [false, true]) {
    await open('laptop');
    await page.keyboard.press('Enter');
    await expect(submit).toBeDisabled();
    await page.keyboard.press('Escape');
    await open('printer');
    await upload.fill('5');
    await answer(ok);
    await expect(page.locator(ok ? '.toast-success' : '.toast-error').last()).toContainText('laptop');
    await expect(laptop.locator('.action-dropdown-trigger')).toBeEnabled();
    await expect(dialog).toBeVisible();
    await expect(page.locator('#deviceLimitTarget')).toHaveText('printer (02:00:00:00:00:0b)');
    await expect(upload).toHaveValue('5');
    await expect(error).toBeHidden();
    await expect(submit).toBeEnabled();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
  }
  allowMissingFixtures(page, /status of 503/);
});

// ---- the automatic refresh ----

// A LAN plugin whose DHCPv4 takes reservations: the devices page asks it.
const lanCorePlugin = { id: 'lan_core', name: 'LAN Core', version: '1.7.0', kind: 'control', status: 'active', enabled: true, resources: [], actions: [], services: [{ id: 'lan.adapter', version: '1.1.0', actions: ['set_reservation'], resources: ['dhcpv4_plans'] }] };
const lanCorePlans = '/api/plugins/lan_core/resources/dhcpv4_plans';

// A colour token as computed styles spell it.
function cssColour(page, name) {
  return page.evaluate((token) => {
    const probe = document.body.appendChild(document.createElement('i'));
    probe.style.color = 'var(' + token + ')';
    const colour = getComputedStyle(probe).color;
    probe.remove();
    return colour;
  }, name);
}

// What a refresh meets that has no fixture: the browser logs the status.
function allowMissingFixtures(page, pattern) {
  browserErrors.set(page, (browserErrors.get(page) || []).filter((entry) => !pattern.test(entry)));
}

test('every request of an automatic refresh is marked as one, on every page', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins: pluginCatalog.plugins.concat(lanCorePlugin) } }));
  await page.route('**' + lanCorePlans + '?*', (route) => route.fulfill({ json: { records: [] } }));
  await page.route('**/api/kernel/**', (route) => route.fulfill({ json: {} }));
  const requests = [];
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith('/api/')) requests.push({ path, background: request.headers()['x-veer-background'] === '1' });
  });
  await page.evaluate(() => {
    window.__busy = 0;
    new MutationObserver(() => { window.__busy += 1; }).observe(document.getElementById('refreshNowBtn'), { attributes: true, attributeFilter: ['disabled'] });
  });
  const wanted = {
    rules: '/api/rules', sites: '/api/sites', ranges: '/api/ranges', 'managed-networks': '/api/managed-network-reservation-candidates', 'egress-nats': '/api/egress-nats',
    'ipv6-assignments': '/api/ipv6-assignments', devices: lanCorePlans, plugins: '/api/plugins', 'plugin-firewall': '/api/plugins', diagnostics: '/api/rules/stats', settings: '/api/settings/system'
  };
  const pages = await page.evaluate(() => Array.from(document.querySelectorAll('.tab')).map((tab) => tab.dataset.tab));
  expect(Object.keys(wanted).sort()).toEqual(pages.sort());

  for (const [tab, path] of Object.entries(wanted)) {
    if (tab !== 'rules') await navigatePage(page, tab);
    await holdPolling(page);
    await expect.poll(() => page.evaluate(() => window.VeerApp.state.activeRequests)).toBe(0);
    await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 50)));
    requests.length = 0;
    const busy = await page.evaluate(async () => {
      const app = window.VeerApp;
      // Nobody touched the page since its last request, the networks of the
      // devices page are due, and a load that failed elsewhere is retried.
      app.state.activityReportedAt = Date.now() + 1000;
      app.state.devices.reservationNetworksAt = 0;
      app.recordRequestFailure('GET', '/api/host-network', new Error('fixture failure'));
      app.state.requestFailures['GET /api/host-network'].at -= 5000;
      window.__busy = 0;
      const refresh = app.runAutoRefresh();
      if (!refresh) return 'paused';
      await refresh;
      return window.__busy;
    });
    expect(busy, tab + ': the refresh button stays as it is').toBe(0);
    expect(requests.map((request) => request.path), tab).toEqual(expect.arrayContaining([path, '/api/host-network']));
    expect(requests.filter((request) => !request.background).map((request) => request.path), tab + ': sent as activity').toEqual([]);
  }

  // A refresh that a person asks for is activity.
  requests.length = 0;
  await navigatePage(page, 'managed-networks');
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.activeRequests)).toBe(0);
  requests.length = 0;
  await page.evaluate(() => window.VeerApp.loadManagedNetworks());
  expect(requests.map((request) => request.path)).toContain('/api/managed-network-reservation-candidates');
  expect(requests.filter((request) => request.background)).toEqual([]);
  allowMissingFixtures(page, /status of 404/);
});

test('a refresh sent before a save does not bring the old values back', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await holdPolling(page);
  // Both lists answer with what they had when they were asked; the gate keeps that answer back.
  let gate = null;
  let rule = { ...keyboardRule };
  let days = 30;
  const asked = [];
  const answer = async (route, name, json) => {
    asked.push(name);
    if (gate) await gate.opens;
    await route.fulfill({ json });
  };
  await page.route(/\/api\/rules(\?|$)/, (route) => answer(route, 'rules', [rule]));
  await page.route(/\/api\/rules\/toggle/, (route) => {
    rule = { ...rule, enabled: !rule.enabled };
    return route.fulfill({ json: rule });
  });
  await page.route(/\/api\/devices(\?|$)/, (route) => answer(route, 'devices', { enabled: true, capacity: 4095, sampled_at_ms: 1765000000000, devices: [], cleanup: { auto_cleanup_days: days, removable: 0 } }));
  await page.route('**/api/devices/settings', (route) => {
    days = route.request().postDataJSON().auto_cleanup_days;
    return route.fulfill({ json: { auto_cleanup_days: days } });
  });
  const startRefresh = async (name) => {
    asked.length = 0;
    gate = {};
    gate.opens = new Promise((resolve) => { gate.open = resolve; });
    await page.evaluate(() => { window.VeerApp.runAutoRefresh(); });
    await expect.poll(() => asked).toEqual([name]);
    const { open } = gate;
    gate = null;
    return open;
  };
  const refreshEnds = () => expect.poll(() => page.evaluate(() => window.VeerApp.state.pollRefreshInFlight === null)).toBe(true);

  // On the way during the save, and held back by the search field until after it.
  await page.evaluate(() => window.VeerApp.loadRules());
  const shown = () => page.evaluate(() => window.VeerApp.state.rules.data.map((item) => item.enabled));
  for (const held of [false, true]) {
    const before = rule.enabled;
    const open = await startRefresh('rules');
    if (held) {
      await page.locator('#rulesSearchInput').focus();
      const answered = page.waitForResponse(/\/api\/rules(\?|$)/);
      open();
      await answered;
    }
    await page.evaluate(() => window.VeerApp.toggleItem('rule', 1));
    await expect.poll(shown).toEqual([!before]);
    if (held) await page.locator('#rulesSearchInput').blur();
    else open();
    await refreshEnds();
    expect(await shown()).toEqual([!before]);
    expect(asked).toEqual(['rules', 'rules', 'rules']);
  }

  // The setting of the devices page starts no request for the list.
  await navigatePage(page, 'devices');
  const setting = page.locator('#devicesAutoCleanup');
  await expect(setting).toHaveValue('30');
  await holdPolling(page);
  // The second time the browser's tab is hidden before the field is left.
  for (const [value, hidden] of [['7', false], ['14', true]]) {
    const open = await startRefresh('devices');
    await setting.focus();
    const answered = page.waitForResponse(/\/api\/devices(\?|$)/);
    open();
    await answered;
    await setting.selectOption(value);
    await expect(page.locator('.toast-success').last()).toContainText(value);
    if (hidden) await page.evaluate(() => window.VeerApp.stopPolling());
    else await setting.blur();
    await refreshEnds();
    await expect(setting).toHaveValue(value);
    expect(asked).toEqual(['devices', 'devices']);
  }

  // The refresh on coming back is not stopped by the timer that starts with it.
  asked.length = 0;
  await setting.blur();
  const running = await page.evaluate(() => {
    document.dispatchEvent(new Event('visibilitychange'));
    const { state } = window.VeerApp;
    clearInterval(state.pollerId);
    return !!state.pollRefreshCycle && !state.pollRefreshCycle.cancelled;
  });
  expect(running).toBe(true);
});

test('a failed load is retried on any page until it works', async ({ page }, testInfo) => {
  const zh = !testInfo.project.name.startsWith('mobile');
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await installDashboardFixtures(page, zh ? 'zh-CN' : 'en-US');
  let failing = true;
  await page.route(/\/api\/devices(\?|$)/, (route) => failing
    ? route.fulfill({ status: 503, json: { error: 'restarting' } })
    : route.fulfill({ json: { enabled: true, capacity: 4095, sampled_at_ms: 1765000000000, devices: [{ mac: '02:00:00:00:00:0a' }, { mac: '02:00:00:00:00:0b' }] } }));
  await page.route('**/api/kernel/**', (route) => route.fulfill({ json: {} }));
  await page.goto('/');
  const label = page.locator('#lastSyncLabel');
  await expect(label).toHaveClass(/is-error/);
  await holdPolling(page);
  // It keeps failing: the notice stays.
  const refresh = () => page.evaluate(async () => {
    const app = window.VeerApp;
    Object.values(app.state.requestFailures).forEach((failure) => { failure.at -= 5000; });
    await app.runAutoRefresh();
  });
  await refresh();
  await expect(label).toHaveClass(/is-error/);
  failing = false;
  await refresh();
  await expect(label).not.toHaveClass(/is-error/);
  await expect(page.locator('#tab-devices-button .nav-count')).toHaveText('2');
  allowMissingFixtures(page, /status of 503|restarting/);

  // Each loader asks the path it stands for again, whatever page is open:
  // otherwise that failure could never go away.
  const requests = [];
  page.on('request', (request) => requests.push(new URL(request.url()).pathname));
  const loaders = await page.evaluate(() => Object.entries(window.VeerApp.requestFailureLoaders));
  for (const [path, loader] of loaders) {
    requests.length = 0;
    await page.evaluate((name) => window.VeerApp[name](), loader);
    expect(requests, path).toContain(path);
  }
  allowMissingFixtures(page, /status of 404|missing E2E fixture/);
});

test('a failed plugin request goes away once the plugin is off, and stays while it runs', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  let listed = true;
  let answer = { status: 200, json: { records: [{ key: 'home', enabled: true, data: { bridge: 'br-home', enabled: true } }] } };
  const asked = [];
  await page.route('**/api/plugins', (route) => route.fulfill({ json: { ...pluginCatalog, plugins: pluginCatalog.plugins.concat(listed ? lanCorePlugin : { ...lanCorePlugin, status: 'disabled', enabled: false }) } }));
  await page.route('**' + lanCorePlans + '?*', (route) => { asked.push(route.request().url()); return route.fulfill(answer); });
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await navigatePage(page, 'devices');
  await holdPolling(page);
  await expect.poll(() => asked.length).toBe(1);
  const label = page.locator('#lastSyncLabel');
  const refresh = () => page.evaluate(async () => {
    window.VeerApp.state.devices.reservationNetworksAt = 0;
    await window.VeerApp.runAutoRefresh();
  });
  await expect(label).not.toHaveClass(/is-error/);

  // It is listed as running and does not answer.
  answer = { status: 503, json: { error: 'plugin data store is unavailable' } };
  await refresh();
  await expect(label).toHaveClass(/is-error/);
  await refresh();
  await expect(label).toHaveClass(/is-error/);

  // Turned off elsewhere: it is not asked again, and its failure is gone.
  listed = false;
  answer = { status: 404, json: { error: 'plugin not found' } };
  asked.length = 0;
  await refresh();
  expect(asked).toEqual([]);
  await expect(label).not.toHaveClass(/is-error/);

  // The same for a request of its own page, with the next plugin list.
  await page.evaluate((path) => window.VeerApp.apiCall('GET', path + '?limit=1').catch(() => {}), lanCorePlans);
  await expect(label).toHaveClass(/is-error/);
  await page.evaluate(() => window.VeerApp.loadPlugins());
  await expect(label).not.toHaveClass(/is-error/);
  allowMissingFixtures(page, /status of (404|503)|plugin data store is unavailable/);
});

// ---- lists before their first answer and in another language ----

test('every list follows a language switch at once', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const network = { id: 3, name: 'office', bridge: 'br-lan', bridge_mode: 'create', uplink_interface: 'eth0', enabled: true, ipv4_enabled: true, ipv4_cidr: '192.168.1.1/24', ipv4_runtime_status: 'running', ipv6_enabled: true, ipv6_parent_interface: 'eth0', ipv6_parent_prefix: '2001:db8::/48', ipv6_assignment_mode: 'prefix_64', ipv6_runtime_status: 'running', auto_egress_nat: true, child_interfaces: ['lan0'], child_interface_count: 1, remark: '' };
  const lists = {
    '**/api/managed-networks': [network, { ...network, id: 4, name: 'guest', bridge: 'br-guest', enabled: false }],
    '**/api/managed-network-reservations': [{ id: 1, managed_network_id: 3, managed_network_name: 'office', mac_address: '02:00:00:00:00:0a', ipv4_address: '192.168.1.10', remark: '' }],
    '**/api/ipv6-assignments': [{ id: 1, parent_interface: 'eth0', target_interface: 'lan0', parent_prefix: '2001:db8::/48', assigned_prefix: '2001:db8:0:1::/64', enabled: true, runtime_status: 'running', remark: '' }, { id: 2, parent_interface: 'eth0', target_interface: 'lan1', parent_prefix: '2001:db8::/48', assigned_prefix: '2001:db8:0:2::1/128', enabled: false, remark: '' }],
    '**/api/devices**': { enabled: true, capacity: 4095, sampled_at_ms: 1765000000000, devices: [{ mac: '02:00:00:00:00:0a', hostname: 'laptop', addresses: ['192.168.1.10'], interface: 'br-lan', online: true, sources: ['table'], upload_bytes: 0, download_bytes: 0, connections: 2 }, { mac: '02:00:00:00:00:0b', hostname: 'tv', addresses: [], interface: 'br-lan', online: false, sources: ['table'], upload_bytes: 0, download_bytes: 0, blocked: true }] }
  };
  for (const [path, json] of Object.entries(lists)) await page.route(path, (route) => route.fulfill({ json }));
  const tabs = { 'managed-networks': '#managedNetworksBody tr', 'ipv6-assignments': '#ipv6AssignmentsBody tr', devices: '#devicesBody tr' };
  for (const [tab, rows] of Object.entries(tabs)) {
    await navigatePage(page, tab);
    await expect(page.locator(rows)).toHaveCount(2);
  }
  await expect.poll(() => page.evaluate(() => window.VeerApp.state.activeRequests)).toBe(0);
  await holdPolling(page);
  const other = testInfo.project.name.startsWith('mobile') ? 'zh-CN' : 'en-US';
  const own = other === 'zh-CN' ? 'en-US' : 'zh-CN';

  // On the page itself, without another answer.
  for (const tab of Object.keys(tabs)) {
    await navigatePage(page, tab);
    await expect.poll(() => page.evaluate(() => window.VeerApp.state.activeRequests)).toBe(0);
    for (const locale of [other, own]) {
      await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
      expect(await staleLocaleStrings(page), tab + ' in ' + locale).toEqual([]);
    }
  }

  // Switched elsewhere: the page opens in the new language while its answers are still on the way.
  await navigatePage(page, 'rules');
  for (const path of Object.keys(lists)) await page.route(path, () => {});
  await page.evaluate((locale) => window.VeerApp.setLocale(locale), other);
  for (const [tab, rows] of Object.entries(tabs)) {
    await navigatePage(page, tab);
    await expect(page.locator(rows)).toHaveCount(2);
    expect(await staleLocaleStrings(page), tab + ' opened in ' + other).toEqual([]);
  }
});

test('the refresh button of a plugin page follows a language switch', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await navigatePage(page, 'plugin-firewall');
  // Seen on a page that has no buttons of its own there, and while a page starts.
  const button = page.locator('#tab-plugin-firewall .plugin-page-toolbar .btn-reload-plugin-page');
  await holdPolling(page);
  for (const [locale, label] of [['en-US', 'Refresh Plugins'], ['zh-CN', '刷新插件']]) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    await expect(button).toHaveText(label);
  }
});

test('the Devices page says which traffic its figures cover', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  await navigatePage(page, 'devices');
  for (const [locale, text] of [['en-US', 'their Internet traffic (IPv4 and IPv6), connections IPv4 only'], ['zh-CN', '上网流量（IPv4 和 IPv6），连接数只算 IPv4']]) {
    await page.evaluate((locale) => window.VeerApp.setLocale(locale), locale);
    await expect(page.locator('#pageDescription')).toContainText(text);
    await expect(page.locator('#pageDescription')).toBeVisible();
  }
  await expectNoPageOverflow(page);
});

test('the traffic statistics say that they are loading or could not be read, and keep what was read', async ({ page }, testInfo) => {
  const zh = !testInfo.project.name.startsWith('mobile');
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await installDashboardFixtures(page, zh ? 'zh-CN' : 'en-US');
  await page.route('**/api/kernel/**', (route) => route.fulfill({ json: { available: true, engines: [] } }));
  const items = {
    rules: [{ rule_id: 1, remark: 'web', total_conns: 7, speed_in: 1000, speed_out: 0, bytes_in: 4096, bytes_out: 0 }],
    sites: [{ site_id: 1, domain: 'example.com', total_conns: 7, speed_in: 1000, speed_out: 0, bytes_in: 4096, bytes_out: 0 }],
    ranges: [{ range_id: 1, remark: 'games', total_conns: 7, speed_in: 1000, speed_out: 0, bytes_in: 4096, bytes_out: 0 }],
    'egress-nats': [{ egress_nat_id: 1, parent_interface: 'br0', out_interface: 'eth0', total_conns: 7, speed_in: 1000, speed_out: 0, bytes_in: 4096, bytes_out: 0 }]
  };
  const cards = { rules: ['noRuleStats', 'ruleStatsBody'], sites: ['noSiteStats', 'siteStatsBody'], ranges: ['noRangeStats', 'rangeStatsBody'], 'egress-nats': ['noEgressNATStats', 'egressNATStatsBody'] };
  let answer = 'hold';
  const held = [];
  for (const name of Object.keys(items)) {
    await page.route('**/api/' + name + '/stats**', async (route) => {
      if (answer === 'hold') await new Promise((resolve) => held.push(resolve));
      if (answer === 'fail') return route.fulfill({ status: 500, json: { error: 'statistics are down' } });
      const list = answer === 'rows' ? items[name] : [];
      return route.fulfill({ json: name === 'sites' ? list : { items: list, page: 1, page_size: 20, total: list.length } });
    });
  }
  await page.goto('/#diagnostics');
  const empty = await page.evaluate(() => Object.fromEntries([['rules', 'rules'], ['sites', 'sites'], ['ranges', 'ranges'], ['egress-nats', 'egressNATs']].map(([name, key]) => [name, window.VeerApp.t('stats.' + key + '.empty')])));
  const title = (name) => page.locator('#' + cards[name][0] + ' .empty-title');
  for (const name of Object.keys(cards)) {
    await expect(title(name), name).toBeVisible();
    await expect(title(name), name).toHaveText(zh ? '正在加载…' : 'Loading…');
  }
  await holdPolling(page);

  answer = 'fail';
  held.splice(0).forEach((resolve) => resolve());
  for (const name of Object.keys(cards)) {
    await expect(title(name), name).toHaveText(zh ? /没有读取成功/ : /could not be read/);
    await expect(page.locator('#' + cards[name][0]).getByRole('button', { name: zh ? '重试' : 'Retry' }), name).toBeVisible();
  }
  await expectNoPageOverflow(page);
  await page.screenshot({ path: testInfo.outputPath('stats-failed.png'), fullPage: true });

  // Nothing to show is said once the list was read; each card asks for itself.
  answer = 'empty';
  for (const name of Object.keys(cards)) {
    await page.locator('#' + cards[name][0]).getByRole('button', { name: zh ? '重试' : 'Retry' }).click();
    await expect(title(name), name).toHaveText(empty[name]);
    await expect(page.locator('#' + cards[name][0] + ' .empty-retry'), name).toBeHidden();
  }
  // Every empty card has the room of an empty list, the text below its heading.
  for (const name of Object.keys(cards)) {
    const room = await page.locator('#' + cards[name][0]).evaluate((el) => {
      const card = el.closest('.rule-list');
      return { card: card.getBoundingClientRect().height, below: el.querySelector('.empty-title').getBoundingClientRect().top - card.querySelector('h2').getBoundingClientRect().bottom };
    });
    expect(room.card, name).toBeGreaterThan(140);
    expect(room.below, name).toBeGreaterThan(20);
  }
  await page.screenshot({ path: testInfo.outputPath('stats-empty.png'), fullPage: true });

  // A failure later leaves the figures.
  answer = 'rows';
  await page.evaluate(() => window.VeerApp.loadAllStats());
  answer = 'fail';
  await page.evaluate(() => window.VeerApp.loadAllStats());
  for (const [hint, body] of Object.values(cards)) {
    await expect(page.locator('#' + body + ' tr')).toHaveCount(1);
    await expect(page.locator('#' + hint)).toBeHidden();
  }
  allowMissingFixtures(page, /status of 500|statistics are down/);
});

test('the kernel card says that it could not be read and tries again', async ({ page }, testInfo) => {
  const zh = !testInfo.project.name.startsWith('mobile');
  let down = true;
  await openDashboard(page, testInfo);
  await page.route('**/api/kernel/memory', (route) => route.fulfill({ json: {} }));
  await page.route('**/api/kernel/runtime', (route) => down
    ? route.fulfill({ status: 500, json: { error: 'the runtime is starting' } })
    : route.fulfill({ json: { available: true, default_engine: 'auto', configured_order: ['tc'], traffic_stats: false, engines: [{ name: 'tc', available: true, loaded: true, active_entries: 2 }] } }));
  await navigatePage(page, 'diagnostics');
  await page.evaluate(() => window.VeerApp.loadKernelRuntime());
  const empty = page.locator('#noKernelRuntime');
  await expect(empty.locator('.empty-title')).toHaveText(zh ? /没有读取成功/ : /could not be read/);
  await expect(page.locator('#kernelRuntimeSummary')).toBeHidden();
  down = false;
  await empty.getByRole('button', { name: zh ? '重试' : 'Retry' }).click();
  await expect(empty).toBeHidden();
  await expect(page.locator('#kernelRuntimeBody tr')).toHaveCount(1);
  await expect(page.locator('#kernelRuntimeSummary')).toBeVisible();
  allowMissingFixtures(page, /status of 500|the runtime is starting/);
});

test('the host card has no green light before the host answers', async ({ page }, testInfo) => {
  await openDashboard(page, testInfo);
  const card = page.locator('.host-card');
  await expect(card).not.toHaveClass(/is-unread/);
  await page.route('**/api/host-network', (route) => route.fulfill({ status: 500, json: { error: 'the database file is locked' } }));
  await page.reload();
  await expect(card).toHaveClass(/is-unread/);
  const colour = await card.evaluate((el) => {
    const probe = document.body.appendChild(document.createElement('i'));
    probe.style.color = 'var(--live)';
    const green = getComputedStyle(probe).color;
    probe.remove();
    return { dot: getComputedStyle(el.querySelector('strong'), '::before').backgroundColor, green };
  });
  expect(colour.dot).not.toBe(colour.green);
  expect(colour.dot).toMatch(/^rgb/);
  allowMissingFixtures(page, /status of 500|database file is locked/);
});
