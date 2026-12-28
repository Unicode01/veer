'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const M=require('./ui/model.js');
const key=Buffer.alloc(32,1).toString('base64');

test('only sing-box forms save an optional source IP and reject CIDRs or malformed addresses',()=>{
  const fields={driver:'sing_box',slot:1,mtu:1420,upstream_interface:'eth0'};
  for(const ip of ['192.0.2.9','2001:db8::9'])assert.equal(M.profile({...fields,upstream_ip:' '+ip+' '},{},[],'home').upstream_ip,ip);
  for(const ip of ['192.0.2.9/24','300.1.1.1','node.example','fe80::1%eth0'])assert.throws(()=>M.profile({...fields,upstream_ip:ip},{},[],'home'),/出站 IP/);
  for(const driver of ['sing_box','mihomo','tun'])assert.equal(M.profile({...fields,driver,tun_interface:'tun0',tun_alias:'owner'}, {upstream_ip:'192.0.2.9'},[],'home').upstream_ip,undefined);
});
test('VPN forms allocate distinct slots and preserve existing advanced settings',()=>{
  assert.deepEqual(M.allocation([{key:'vpn1',data:{slot:1}}]),{key:'vpn2',slot:2});
  const fields={driver:'sing_box',slot:'2',mtu:'1420',addresses:'10.78.0.1/32',upstream_interface:'vmbr0'};
  const p=M.profile(fields,{max_restarts:5,config_secret:'custom'},[],'home');
  assert.equal(p.max_restarts,5);assert.equal(p.config_secret,'custom');assert.equal(p.upstream_interface,'vmbr0');
  assert.throws(()=>M.profile(fields,{},[{key:'other',data:{slot:2}}],'home'),/已被/);
  assert.throws(()=>M.profile({...fields,slot:'2oops'},{},[],'home'),/范围/);
  assert.throws(()=>M.profile({...fields,addresses:'999.1.1.1/32'},{},[],'home'),/有效/);
});

test('proxy forms allow automatic WAN addresses while WG requires its assigned address',()=>{
  for(const driver of ['mihomo','sing_box','tun']) {
    const fields={driver,slot:1,mtu:1420,addresses:'',upstream_interface:'vmbr0',tun_interface:'tun0',tun_alias:'owner'};
    const p=M.profile(fields,{addresses:['10.78.1.1/32']},[],'home');
    assert.equal(Object.hasOwn(p,'addresses'),false);
    assert.throws(()=>M.profile({...fields,addresses:'10.78.1.1/24'},{},[],'home'),/\/32/);
    assert.throws(()=>M.profile({...fields,addresses:'fd77::1/128'},{},[],'home'),/IPv4/);
  }
  assert.throws(()=>M.profile({driver:'wireguard',slot:1,mtu:1420,addresses:'',peers:[]},{},[],'home'),/WireGuard.*IPv4/);
});

test('VPN forms discard parameters belonging to another driver but preserve compatible advanced settings',()=>{
  const original={peers:[{}],listen_port:51820,remote_routes:['10.0.0.0/8'],tun_interface:'tun0',tun_alias:'external',core_path:'/usr/local/bin/sing-box',max_restarts:5};
  const proxy=M.profile({driver:'sing_box',slot:1,mtu:1420,upstream_interface:'eth0'},original,[],'home');
  for(const field of ['peers','listen_port','remote_routes','tun_interface','tun_alias']) assert.equal(Object.hasOwn(proxy,field),false);
  assert.equal(proxy.core_path,original.core_path);assert.equal(proxy.max_restarts,5);
  const tun=M.profile({driver:'tun',slot:1,mtu:1420,tun_interface:'tun0',tun_alias:'external'},proxy,[],'home');
  for(const field of ['core_path','max_restarts','upstream_interface']) assert.equal(Object.hasOwn(tun,field),false);
});
test('WG import separates credentials from profile data and reports unsupported DNS',()=>{
  const result=M.importWG('[Interface]\nPrivateKey = '+key+'\nAddress = 10.77.1.1/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = '+key+'\nPresharedKey = '+key+'\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n');
  assert.equal(result.privateKey,key);assert.equal(result.psks[0],key);assert.equal(result.warnings.length,1);
  assert.equal(result.profile.private_key,undefined);assert.equal(result.profile.peers[0].preshared_key,undefined);
  const p=M.profile({driver:'wireguard',slot:1,mtu:1420,addresses:'10.77.1.1/32',peers:[{...result.profile.peers[0],allowed_ips:'0.0.0.0/0, ::/0',psk:key}]},{},[],'home');
  assert.equal(p.peers[0].preshared_key_secret,'psk_home_0');assert.equal(p.peers[0].psk,undefined);
  // A typed key takes the name its peer has, or one no other peer has: not in
  // the form, nor in what is stored until this is.
  const peer=(n,psk,name)=>({original:name?{preshared_key_secret:name}:{},public_key:Buffer.alloc(32,n).toString('base64'),allowed_ips:'10.0.'+n+'.0/24',psk});
  const names=(peers,stored)=>M.profile({driver:'wireguard',slot:1,mtu:1420,addresses:'10.77.1.1/32',peers},{peers:(stored || []).map(name=>({preshared_key_secret:name}))},[],'home').peers.map(x=>x.preshared_key_secret);
  assert.deepEqual(names([peer(1,'','psk_home_1'),peer(2,key)],['psk_home_0','psk_home_1']),['psk_home_1','psk_home_2']);
  assert.deepEqual(names([peer(1,key,'psk_home_1'),peer(2,key),peer(3,'')]),['psk_home_1','psk_home_0',undefined]);
  assert.deepEqual(names([peer(1,'','psk_home_0'),peer(2,key,'psk_home_0')]),['psk_home_0','psk_home_1']);
  assert.deepEqual(names([peer(1,key,'psk_away_0')]),['psk_home_0']);
  const eight=[0,1,2,3,4,5,6,7].map(n=>'psk_home_'+n);
  assert.deepEqual(names([...eight.slice(1).map((name,i)=>peer(i+1,'',name)),peer(9,key)],eight),[...eight.slice(1),'psk_home_0']);
  // Two of eight share a name and both are typed again: without a name the key
  // would be stored as the private key of the outlet.
  const shared=[...eight.slice(1),'psk_home_7'];
  assert.deepEqual(names(shared.map((name,i)=>peer(i+1,i>5?key:'',name)),shared),[...eight.slice(1,7),'psk_home_0','psk_home_7']);
});
test('WG import rejects executable hooks, malformed sections and oversize input',()=>{
  for(const text of ['[Interface]\nPostUp = ip route add default dev wg0','[Interface]\nTable = 123','[Interface]\n[Interface]','Endpoint = 1.2.3.4:5','x'.repeat(131073)]) assert.throws(()=>M.importWG(text));
});

test('Xray is a core driver with exit and service roles but no control API',()=>{
  assert.deepEqual(M.cores,['mihomo','sing_box','xray']);assert.deepEqual(M.controllers,['mihomo','sing_box']);
  assert.deepEqual(M.roles('xray'),['exit','service']);assert.deepEqual(M.roles('wireguard'),['exit','server']);assert.deepEqual(M.roles('tun'),['exit']);
  const p=M.profile({driver:'xray',slot:1,mtu:1420,upstream_interface:'eth0',upstream_ip:'192.0.2.9',controller:true},{config_secret:'core_xray_home'},[],'home');
  assert.deepEqual(p,{config_secret:'core_xray_home',driver:'xray',slot:1,mtu:1420,upstream_interface:'eth0'});
  for(const driver of ['mihomo','sing_box']) {
    assert.equal(M.profile({driver,slot:1,mtu:1420,upstream_interface:'eth0'},{},[],'home').controller,true);
    assert.equal(M.profile({driver,slot:1,mtu:1420,upstream_interface:'eth0',controller:false},{},[],'home').controller,false);
  }
  // The kernel's TCP is an option of exits on these two cores, absent while off.
  const tcp=(driver,extra)=>M.profile({driver,slot:1,mtu:1420,upstream_interface:'eth0',tun_interface:'tun0',tun_alias:'mine',...extra},{kernel_tcp:true},[],'home');
  for(const driver of ['mihomo','sing_box']) {
    assert.equal(tcp(driver,{kernel_tcp:true}).kernel_tcp,true);
    assert.equal(Object.hasOwn(tcp(driver,{kernel_tcp:false}),'kernel_tcp'),false);
    assert.equal(Object.hasOwn(tcp(driver,{kernel_tcp:true,role:'service'}),'kernel_tcp'),false);
  }
  for(const driver of ['xray','tun']) assert.equal(Object.hasOwn(tcp(driver,{kernel_tcp:true}),'kernel_tcp'),false);
  assert.throws(()=>M.profile({driver:'tun',role:'service'},{},[],'home'),/角色/);
  assert.throws(()=>M.profile({driver:'wireguard',role:'service'},{},[],'home'),/角色/);
});

test('service profiles keep only core fields and take an optional uplink',()=>{
  const original={slot:3,mtu:1500,addresses:['10.78.0.3/32'],config_secret:'core_mihomo_svc',max_restarts:4,peers:[{}]};
  const p=M.profile({driver:'mihomo',role:'service',slot:3,mtu:1500,upstream_interface:'',controller:false},original,[],'svc');
  assert.deepEqual(p,{config_secret:'core_mihomo_svc',max_restarts:4,driver:'mihomo',role:'service',controller:false});
  assert.equal(M.profile({driver:'xray',role:'service',upstream_interface:' eth0 '},{},[],'svc').upstream_interface,'eth0');
  assert.equal(M.profile({driver:'sing_box',role:'service',upstream_interface:'eth0',upstream_ip:'192.0.2.9'},{},[],'svc').upstream_ip,'192.0.2.9');
  assert.throws(()=>M.profile({driver:'sing_box',role:'service',upstream_ip:'192.0.2.9'},{},[],'svc'),/出站接口/);
  // A service holds no slot: exits may reuse it, and new exits are allocated around exits only.
  const records=[{key:'svc',data:{driver:'mihomo',role:'service',slot:1}},{key:'srv',data:{driver:'wireguard',role:'server'}}];
  assert.equal(M.profile({driver:'sing_box',slot:1,mtu:1420,upstream_interface:'eth0'},{},records,'home').slot,1);
  assert.deepEqual(M.allocation(records),{key:'vpn1',slot:1});
  // Back to an exit: the role goes, the exit fields come back.
  const exit=M.profile({driver:'mihomo',slot:2,mtu:1420,upstream_interface:'eth0'},p,[],'svc');
  assert.equal(Object.hasOwn(exit,'role'),false);assert.equal(exit.slot,2);
});

test('WireGuard server profiles validate their fields and keep their clients',()=>{
  const fields={driver:'wireguard',role:'server',listen_port:'51820',mtu:'1420',addresses:'10.66.0.1/24, fd66::1/64',endpoint_host:'vpn.example.com',client_dns:'1.1.1.1',client_allowed_ips:'',masquerade:true};
  const clients=[{name:'phone',public_key:key,allowed_ips:['10.66.0.2/32'],key_secret:'wgc_home_1'}];
  const original={driver:'wireguard',role:'server',peers:clients,slot:1,remote_routes:['10.0.0.0/8']};
  const p=M.profile(fields,original,[],'home');
  assert.deepEqual(p,{driver:'wireguard',role:'server',peers:clients,listen_port:51820,mtu:1420,addresses:['10.66.0.1/24','fd66::1/64'],
    endpoint_host:'vpn.example.com',client_dns:['1.1.1.1'],client_allowed_ips:['0.0.0.0/0','::/0'],masquerade:true});
  // The page passes the clients it read last, newer than the editor's copy.
  assert.deepEqual(M.profile({...fields,server_peers:[]},original,[],'home').peers,[]);
  // An exit turned into a server starts without clients.
  assert.deepEqual(M.profile(fields,{driver:'wireguard',peers:[{public_key:key}]},[],'home').peers,[]);
  assert.equal(M.profile({...fields,endpoint_host:'[2001:db8::1]'},original,[],'home').endpoint_host,'2001:db8::1');
  assert.throws(()=>M.profile({...fields,listen_port:'0'},original,[],'home'),/监听端口/);
  for(const addresses of ['','10.66.0.1/32','fd66::1/127','10.66.0.1/24,10.67.0.1/24,10.68.0.1/24,10.69.0.1/24,10.70.0.1/24'])
    assert.throws(()=>M.profile({...fields,addresses},original,[],'home'),/服务端地址/);
  assert.throws(()=>M.profile({...fields,endpoint_host:'bad host'},original,[],'home'),/客户端连接地址/);
  assert.throws(()=>M.profile({...fields,client_dns:'dns.example'},original,[],'home'),/DNS/);
  assert.throws(()=>M.profile({...fields,client_allowed_ips:'10.0.0.0/33'},original,[],'home'),/客户端路由/);
});

test('uploaded rule sets are recognised by name like the plugin does and get usable names and snippets',()=>{
  assert.deepEqual(M.ruleFile('cn.mrs'),{kind:'provider',format:'mrs',driver:'mihomo',text:false});
  assert.deepEqual(M.ruleFile('Ads.YML'),{kind:'provider',format:'yaml',driver:'mihomo',text:true});
  assert.deepEqual(M.ruleFile('direct.list'),{kind:'provider',format:'text',driver:'mihomo',text:true});
  assert.deepEqual(M.ruleFile('geosite-cn.srs'),{kind:'ruleset',format:'binary',driver:'sing_box',text:false});
  assert.deepEqual(M.ruleFile('mine.json'),{kind:'ruleset',format:'source',driver:'sing_box',text:true});
  assert.deepEqual(M.ruleFile('geosite.dat'),{kind:'geo',name:'GeoSite.dat',driver:'mihomo',text:false});
  assert.equal(M.ruleFile('custom.dat'),null);
  assert.equal(M.ruleFile('.mrs'),null);
  assert.equal(M.fileName('中国 域名 (2025).mrs'),'2025-.mrs');
  assert.equal(M.fileName('../../etc/passwd'),'etc-passwd');
  assert.equal(M.fileName('a..b.yaml'),'a.b.yaml');
  const long=M.fileName('x'.repeat(100)+'.tar.gz');
  assert.ok(long.length<=64 && long.endsWith('.tar.gz'),long);
  assert.equal(M.rulesetPath('cn.mrs','mihomo'),'./veer-rulesets/cn.mrs');
  assert.equal(M.rulesetPath('ads.srs','sing_box'),'veer-rulesets/ads.srs');
  assert.match(M.rulesetSnippet('cn.mrs'),/path: \.\/veer-rulesets\/cn\.mrs\nrules:\n  - RULE-SET,cn\.mrs,DIRECT$/);
  assert.equal(JSON.parse(M.rulesetSnippet('ads.srs')).route.rule_set[0].path,'veer-rulesets/ads.srs');
  assert.match(M.rulesetSnippet('GeoIP.dat'),/^geodata-mode: true\n/);
  assert.equal(M.rulesetSnippet('nothing.bin'),'');
});

test('a node of a subscription does not pose as a target of rules', () => {
  const t=(key,params)=>key.split('.').pop()+(params?':'+params.name:'');
  const nodes=['HK','DIRECT','Auto','HK','GLOBAL','PASS'].map(name=>({name}));
  const targets=driver=>M.ruleTargets(driver,['Auto','Media'],nodes,t).slice(3).map(target=>target.join('='));
  assert.deepEqual(targets('mihomo'),['Auto=group:Auto','Media=group:Media','HK=node:HK']);
  assert.deepEqual(targets('sing_box'),['Auto=group:Auto','Media=group:Media','HK=node:HK','GLOBAL=node:GLOBAL','PASS=node:PASS']);
  // Without groups the core has one way out, whatever the nodes are called.
  assert.deepEqual(M.ruleTargets('mihomo',[],nodes,t).map(target=>target[0]),['PROXY','DIRECT','REJECT']);
});

test('the card names the live node of strategy groups and keeps the applied one otherwise', () => {
  const t=(key,params)=>key+':'+params.path;
  // A single node, a chain: as applied.
  assert.equal(M.nodeLabel({name:'second',type:'trojan'},t),'second · trojan');
  assert.equal(M.nodeLabel({name:'exit',type:'trojan',via:[{name:'front',type:'ss'}]},t),'exit · trojan · list.via:front');
  // Strategy groups: the node the core uses now and the groups that chose it.
  assert.equal(M.nodeLabel({name:'second #2',type:'trojan',group:'Proxy',path:['Proxy','Auto'],live:true},t),'second #2 · trojan · list.byGroup:Proxy → Auto');
  assert.equal(M.nodeLabel({name:'Balance',type:'load-balance',group:'Proxy',path:['Proxy'],live:true},t),'Balance · load-balance · list.byGroup:Proxy');
  assert.equal(M.nodeLabel(null,t),'');
  assert.equal(M.nodeLabel({name:'n'},t),'n');
  // The page reads it from inspect, in place, and again right after a switch.
  const app=fs.readFileSync(path.join(__dirname,'ui','app.js'),'utf8');
  assert.match(app,/if \(slot\.node && view && view\.node\) setText\(slot\.node,nodeText\(view\.node\)\);/);
  assert.match(app,/say\('api\.switched',\{group,node:name\}\);await reloadApiGroups\(key\);\n\s+\/\/[^\n]*\n\s+refreshRuntime\(\)\.catch\(\(\)=>\{\}\);/);
});
