(function () {
  'use strict';
  const F=window.VeerPluginHost, M=window.VPNConfig, S=window.VPNShare, I=window.VPNI18n, Q=window.VPNQR, h=F.h;
  let records=[], statuses={}, busy=false, original={}, currentDriver='wireguard', currentRole='exit', savedDriver='', editing=false;
  // The number of the last read of the outlets begun, and of the one on the page; whether there was one.
  let reads=0, shownRead=0, listed=false;
  let peers=[], dirty=false, rawDirty=false, coreDriver='mihomo', coreSequence=0, corePoll=null, statusPoll=null;
  let storedMode='empty', nodeNames=[], storedNodes=0, storedInbounds=[], inbounds=[], inboundsTouched=false, overlayBytes=0;
  let healthStates={}, healthPoll=null, coreStatus=null, runtime={}, runtimePoll=null, detailKey='', logsKey='', logsPoll=null, logsFilter='', logsAuto=false, logsCursor='', logsStdout='', logsStderr='', logsNodes=null;
  let steering=null, steerRules=[], steerSets=[], steerInterfaces=[], steerStats=null, targets=[], apiState=null, apiPoll=null, apiAuto=true, apiFilter='', apiDelayTimeout=5000, apiConnPrev=null, shownConfig=null;
  let subsList=[], subEditing=null, subApplying=null, subPreviewKey='';
  let ruleArea=null, ruleSetRules=[], ruleSetsTouched=false, formGroups=[], ruleEditing=null, viaSignature='';
  // Per-card runtime cells, updated in place so a poll never rebuilds buttons under the pointer.
  const expanded=new Set();
  // Locale: text built once is bound to its message (L) and refreshed when the host locale
  // changes; render functions pass translated strings (T) and are simply rerun.
  const T=(key,params) => I.t(key,params), L=(key,params) => () => T(key,params);
  const bound=[], dynamic=new Map();
  let scope=bound;
  function put(binding) { const text=binding.value();if(binding.prop==='text')binding.el.textContent=text;else binding.el.setAttribute(binding.prop,text); }
  function bind(el,prop,value) {
    if (typeof value==='function') {const binding={el,prop,value};scope.push(binding);put(binding);}
    else if (value!=null) {if(prop==='text')el.textContent=value;else el.setAttribute(prop,value);}
    return el;
  }
  function setMessage(el,key,params) { dynamic.set(el,{key,params});el.textContent=T(key,params);return el; }
  function setRaw(el,text) { dynamic.delete(el);el.textContent=text;return el; }
  const controlNodes=() => document.querySelectorAll('.vpn-page button,.vpn-page input,.vpn-page select,.vpn-page textarea');
  // Native replaceChildren would print a skipped (null) child as text.
  function refill(el,...list) { el.replaceChildren(...list.filter(x=>x!=null));return el; }
  // For what a poll or a reload draws: changes the nodes on the page in place
  // (the host's F.patch), so a click under way, the focus and a selection
  // outlive it. Handlers go on on… properties (F.button does). An older host
  // has no F.patch: there the part is rebuilt.
  function redraw(el,...list) { if(F.patch)F.patch(el,list);else refill(el,...list);return el; }
  function setText(el,text) { if(el.textContent!==text)el.textContent=text; }
  function node(tag, className, text) { return bind(h(tag,{className}),'text',text); }
  function input(label,value,type) {
    const el=h('input',{className:F.classes.input,attrs:{value:value == null ? '' : value,type:type || 'text',autocomplete:type==='password'?'new-password':'off'}});
    return bind(el,'aria-label',label);
  }
  function area(label) { return bind(h('textarea',{className:F.classes.input+' vpn-json',attrs:{spellcheck:'false'}}),'aria-label',label); }
  function option(value,label) { return bind(h('option',{attrs:{value}}),'text',label); }
  // Help text sits behind the host's "?" beside its label (a title on older hosts); the control keeps its own aria-label.
  function tip(text) { return F.tip?bind(F.tip(),'aria-label',text):bind(h('span',{className:'veer-tip',text:'?'}),'title',text); }
  // The dashboard scrolls, not the page: the host brings a part of it into view.
  function reveal(el,block) { if (F.scrollIntoView) F.scrollIntoView(el,{block});else el.scrollIntoView({block:block || 'nearest'}); }
  function label(text,help) { return h('span',{className:'vpn-label'},[node('span','',text),help?tip(help):null]); }
  function titleRow(tag,text,help,headClass) { return h('div',{className:'vpn-title-row'},[node(tag,headClass || 'vpn-section-title veer-section-title',text),help?tip(help):null]); }
  function field(label_,el,help,wide) { return h('label',{className:F.classes.field+(wide?' vpn-wide':'')},[label(label_,help),el]); }
  function checkbox(label,checked) { const el=h('input',{className:F.classes.input,attrs:{type:'checkbox'}});el.checked=!!checked;return bind(el,'aria-label',label); }
  function checkField(text,el,help) { return h('div',{className:F.classes.field+' vpn-check'},[h('div',{className:'vpn-check-line'},[h('label',{className:'vpn-check-row'},[el,node('span','',text)]),help?tip(help):null])]); }
  // A select whose options are rebuilt with the text of the current locale.
  function choice(label,options,value,change) {
    const el=h('select',{className:F.classes.input},options.map(([v,text])=>h('option',{attrs:{value:v},text})));
    el.value=value;el.setAttribute('aria-label',label);el.onchange=event=>change(event.currentTarget.value);
    return el;
  }
  // Generated credentials: crypto.getRandomValues also works on a plain-HTTP panel.
  const random=n => crypto.getRandomValues(new Uint8Array(n)), base64=bytes => btoa(String.fromCharCode(...bytes));
  function uuid() {
    const b=random(16);b[6]=(b[6]&0x0f)|0x40;b[8]=(b[8]&0x3f)|0x80;
    const x=Array.from(b,v=>v.toString(16).padStart(2,'0')).join('');
    return [x.slice(0,8),x.slice(8,12),x.slice(12,16),x.slice(16,20),x.slice(20)].join('-');
  }
  const password=() => base64(random(18)).replace(/\+/g,'-').replace(/\//g,'_');
  // A key pair for a WireGuard or REALITY listener; the public key is shown once, for the clients.
  async function x25519(url) {
    let pair;
    try {pair=await crypto.subtle.generateKey({name:'X25519'},true,['deriveBits']);} catch (_) {throw new Error(T('inbound.keyUnsupported'));}
    const raw=new Uint8Array(await crypto.subtle.exportKey('raw',pair.publicKey)), pkcs8=new Uint8Array(await crypto.subtle.exportKey('pkcs8',pair.privateKey));
    const encode=bytes => url?base64(bytes).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''):base64(bytes);
    return {private:encode(pkcs8.slice(-32)),public:encode(raw)};
  }
  // Feedback follows the host rules: what one action did, or why it failed, is a host
  // notification that closes by itself (say, notify, failed). The banner under the tabs
  // is only for a state that lasts: a list that could not be loaded, with a retry, until
  // a later load works. A card keeps its own lasting error; form checks name the field.
  function notify(text,tone,timeout) { return F.notify(text,timeout || (tone==='error' || tone==='warning'?8000:4000),tone || 'success'); }
  function say(key,params,tone) { return notify(T(key,params),tone); }
  // One line for a toast: the explanation, what to do and the original text (shortened).
  function errorLine(info) {
    const detail=info.detail.length>300?info.detail.slice(0,300)+'…':info.detail;
    // The titles are headings elsewhere and carry no full stop.
    const parts=[info.title,info.hint,detail?T('err.detail',{text:detail}):''].filter(Boolean);
    return parts.map((text,i)=>i===parts.length-1 || /[.!?\u2026\u3002\uff01\uff1f]$/.test(text)?text:T('err.sentence',{text})).join(I.locale()==='en-US'?' ':'');
  }
  function failed(error) { return notify(errorLine(errorInfo(F.errorText(error))),'error'); }
  const errorInfo=(text,code) => I.explain(text,code);
  // Lists that could not be loaded, by tab: the open tab's shows in the banner.
  const faults={};
  function openTab() { return !subPanel.hidden?'subscriptions':!corePanel.hidden?'cores':!steerPanel.hidden?'steering':!rulePanel.hidden?'rulesets':'outlets'; }
  function showFault() {
    const fault=faults[openTab()];
    if (!fault) {if(!noticeBox.hidden){notice.replaceChildren();noticeBox.hidden=true;F.requestResize();}return;}
    refill(notice,errorView(errorInfo(F.errorText(fault.error))),actions([bind(F.button('',()=>{fault.retry();},true),'text',T('action.retry'))]));
    noticeBox.hidden=false;F.requestResize();
  }
  function settled(tab) { if(faults[tab]){delete faults[tab];showFault();} }
  function load(tab,task) { return task().then(()=>settled(tab),error=>{faults[tab]={error,retry:()=>load(tab,task)};showFault();}); }
  function errorView(info,className) {
    return h('div',{className:'vpn-error'+(className?' '+className:''),attrs:{role:'alert'}},[
      node('p','vpn-error-title',info.title),info.facts?node('p','vpn-error-facts',info.facts):null,info.hint?node('p','vpn-error-hint',info.hint):null,
      info.detail?node('p','vpn-error-detail',T('err.detail',{text:info.detail})):null]);
  }
  async function run(task) {
    if (busy) return;
    busy=true; controlNodes().forEach(el => {el.disabled=true;});
    try { await task(); }
    catch (error) { failed(error); }
    finally { busy=false;controlNodes().forEach(el => {el.disabled=false;});builtBusy.splice(0).forEach(ref=>{const el=ref.deref();if(el)lockWrite(el);});lockWrites();lockTypes();keyInput.readOnly=editing;renderProxyMode();F.requestResize(); }
  }
  function button(text,task,secondary) { return bind(F.button('',() => run(task),secondary),'text',text); }
  // Read-only mode (VeerPluginHost.readOnly): the host refuses every change from
  // the panel, so the buttons that make one (or only start one) are off. Viewing,
  // editing a draft without saving, details, logs, health and configuration
  // checks, the core's control API reads and client configurations still work.
  const readOnly=() => F.readOnly===true;
  // Buttons built while something runs, off like the others. A redraw waits while the pointer is pressed,
  // so they may reach the page after that is over: run() lets them go wherever they are.
  const builtBusy=[];
  function lockWrite(el) {
    // Before the outlets are read nobody knows which ID and slot are free.
    const hint=readOnly()?'hint.readOnly':el.dataset.vpnNew && !listed?'hint.notListed':'';
    el.disabled=!!hint || busy;if(busy && !el.isConnected)builtBusy.push(new WeakRef(el));
    if(hint)el.title=T(hint);else if(['hint.readOnly','hint.notListed'].some(id=>el.title===T(id)))el.title='';
  }
  function lockWrites() { document.querySelectorAll('[data-vpn-write]').forEach(lockWrite); }
  function writeButton(text,task,secondary) { const el=button(text,task,secondary);el.dataset.vpnWrite='1';lockWrite(el);return el; }
  function danger(el) { el.classList.add('is-danger');return el; }
  function actions(children) { return h('div',{className:'vpn-actions'},children); }
  const count=node('span','vpn-count','0'), list=h('div',{className:'vpn-list'});
  const kpis=h('div',{className:F.classes.grid+' vpn-kpis'});
  function renderKpis() {
    const states=records.map(r=>(statuses[r.key] || {}).phase), ready=states.filter(p=>p==='applied' || p==='configured').length;
    // Whatever the list below shows in red: a failed start, an egress target that is down, a link that fails its check.
    const attention=records.filter((r,i)=>['error','failed'].includes(states[i]) || (targetFor(r.key) || {}).status==='down' || (healthStates[r.key] || {}).state==='unhealthy').length;
    let sent=0, received=0, known=false;
    Object.values(runtime).forEach(view=>{if(view && view.traffic){known=true;sent+=Number(view.traffic.tx_bytes) || 0;received+=Number(view.traffic.rx_bytes) || 0;}});
    redraw(kpis,F.stat(T('kpi.outlets'),String(records.length)),F.stat(T('kpi.ready'),ready+' / '+records.length),
      F.stat(T('kpi.attention'),String(attention)),F.stat(T('kpi.traffic'),known?T('kpi.trafficValue',{tx:bytes(sent).replace(' ','\u00a0'),rx:bytes(received).replace(' ','\u00a0')}):'—'));
    kpis.hidden=!records.length;
  }
  // The banner: the host's quiet notice look and a close button (which drops the open
  // tab's load failure until the next one).
  const notice=h('div',{className:'veer-notice-body vpn-notice-text'});
  const noticeClose=bind(bind(h('button',{className:'veer-notice-close',attrs:{type:'button'}}),'aria-label',L('notice.close')),'title',L('notice.close'));
  const noticeBox=h('div',{className:'veer-notice vpn-notice',attrs:{role:'status','aria-live':'polite','data-tone':'danger',hidden:true}},[notice,noticeClose]);
  noticeClose.addEventListener('click',()=>{delete faults[openTab()];showFault();});
  const outletPanel=h('section',{},[list]);
  const corePanel=h('section',{attrs:{hidden:true}});
  const steerPanel=h('section',{className:F.classes.stack,attrs:{hidden:true}});
  const editor=h('section',{className:F.classes.card+' vpn-panel vpn-editor',attrs:{hidden:true}});
  const editorTitle=setMessage(h('h2'),'editor.new');
  const keyInput=input(L('field.key'),''), addressInput=input(L('field.wgAddress'),''), wanAddressInput=input(L('field.wanAddress'),''), slotInput=input(L('field.slot'),1,'number');
  bind(addressInput,'placeholder',L('field.wgAddress.placeholder'));bind(wanAddressInput,'placeholder',L('field.wanAddress.placeholder'));
  const mtuInput=input(L('field.mtu'),1420,'number'), upstream=input(L('field.upstream'),'','text');
  const upstreamIP=bind(input(L('field.upstreamIP'),'','text'),'placeholder',L('field.upstreamIP.placeholder'));
  const upstreamList=h('datalist',{attrs:{id:'vpn-upstreams'}}), upstreamIPList=h('datalist',{attrs:{id:'vpn-upstream-ips'}});
  upstream.setAttribute('list','vpn-upstreams');upstreamIP.setAttribute('list','vpn-upstream-ips');
  upstream.classList.add(F.classes.mono);upstreamIP.classList.add(F.classes.mono);
  // A core with a control API (Mihomo, sing-box) and the fields of a WireGuard server.
  const controllerBox=checkbox(L('field.controller'),true), kernelTCPBox=checkbox(L('field.kernelTCP'),false);
  const serverPort=input(L('field.serverPort'),51820,'number'), serverAddresses=input(L('field.serverAddresses'),''), endpointHost=input(L('field.endpointHost'),'');
  const clientDNS=input(L('field.clientDNS'),''), clientAllowed=input(L('field.clientAllowed'),''), masquerade=checkbox(L('field.masquerade'),true);
  bind(serverAddresses,'placeholder',L('field.serverAddresses.placeholder'));bind(endpointHost,'placeholder',L('field.endpointHost.placeholder'));
  bind(clientAllowed,'placeholder',L('field.clientAllowed.placeholder'));clientDNS.placeholder='1.1.1.1';
  [serverAddresses,endpointHost,clientDNS,clientAllowed].forEach(el=>el.classList.add(F.classes.mono));
  let upstreams=[], upstreamsAt=0;
  function fillUpstreamIPs() {
    const chosen=upstreams.find(item=>item.name===upstream.value.trim());
    upstreamIPList.replaceChildren(...(chosen?chosen.addresses:[]).map(a=>h('option',{attrs:{value:a.split('/')[0]}})));
  }
  // Applied VPN exits are offered too (never the one being edited): choosing
  // one chains this exit behind it.
  function renderUpstreams() {
    const self=keyInput.value.trim();
    upstreamList.replaceChildren(...upstreams.filter(item=>!item.exit || item.exit!==self).map(item=>h('option',{attrs:{value:item.name,
      label:[item.name,...(item.exit?[T('field.upstream.exit',{key:item.exit})]:[]),item.addresses[0] || T('field.upstream.noAddress'),T(item.up?'field.upstream.up':'field.upstream.down')].join(' · ')}})));
    fillUpstreamIPs();
  }
  async function loadUpstreams() {
    // Suggestions only: the backend still validates whatever is typed.
    if (Date.now()-upstreamsAt>=30000) {
      try {
        const response=await F.action('upstream_interfaces',{});
        upstreams=(response && response.result && response.result.items) || [];upstreamsAt=Date.now();
      } catch (_) { upstreams=[]; }
    }
    renderUpstreams();
  }
  upstream.addEventListener('input',()=>{fillUpstreamIPs();if(nodeNames.length)renderVia();});
  const listenPort=input(L('field.listenPort'),0,'number'), privateKey=input(L('field.privateKey'),'','password');
  const routes=input(L('field.routes'),''), tunName=input(L('field.tunName'),''), tunAlias=input(L('field.tunAlias'),'');
  const coreConfig=area(L('field.coreConfig')), rawConfig=area(L('field.rawConfig')), importConfig=area(L('field.importConfig'));
  const shareLinks=area(L('field.shareLinks')), nodeSelect=bind(h('select',{className:F.classes.input}),'aria-label',L('field.node'));
  shareLinks.classList.add('vpn-links');bind(shareLinks,'placeholder',L('field.shareLinks.placeholder'));
  // Front hops of a proxy chain in dialing order: the first is dialed from the
  // uplink and the selected node is reached through the last (see share.js).
  const viaSelects=[0,1].map(i=>bind(h('select',{className:F.classes.input}),'aria-label',L(i?'field.via.second':'field.via.first')));
  const viaPath=h('span',{className:'vpn-field-help vpn-via-path'}), viaSecond=field(L('field.via.second'),viaSelects[1]);
  const viaPanel=h('div',{className:'vpn-via'},[h('div',{className:'vpn-fields'},[field(L('field.via.first'),viaSelects[0],L('field.via.help')),viaSecond]),viaPath]);
  function currentVia() {return viaSelects.map(select=>select.value).filter(v=>v!=='').map(Number);}
  function renderVia(via) {
    const selectedNode=Number(nodeSelect.value);
    via=(via || currentVia()).filter(i=>Number.isInteger(i) && i!==selectedNode && i<nodeNames.length).slice(0,S.MAX_VIA);
    viaSelects.forEach((select,i)=>{
      const others=via.filter((_,j)=>j!==i);
      select.replaceChildren(h('option',{attrs:{value:''},text:T('field.via.none')}),...nodeNames.map((n,k)=>{
        const el=h('option',{attrs:{value:String(k)},text:(k+1)+'. '+n.name+' · '+n.type});
        el.disabled=k===selectedNode || others.includes(k);
        return el;
      }));
      select.value=via[i]==null?'':String(via[i]);
    });
    viaPanel.hidden=nodeNames.length<2;
    viaSecond.hidden=!via.length || nodeNames.length<3;
    const target=nodeNames[selectedNode];
    // The chain in use stays in view; how chaining works is behind the "?".
    viaPath.textContent=via.length && target?T('field.via.path',{path:[upstream.value.trim() || T('field.via.uplink'),...via.map(i=>nodeNames[i].name),target.name,T('field.via.target')].join(' → ')}):'';
    viaPath.hidden=!viaPath.textContent;
    F.requestResize();
  }
  viaSelects.forEach(select=>select.addEventListener('change',()=>renderVia()));
  nodeSelect.addEventListener('change',()=>renderVia());
  const configMode=bind(h('select',{className:F.classes.input},[
    option('links',L('field.configMode.links')),option('native',L('field.configMode.native'))
  ]),'aria-label',L('field.configMode'));
  const directCIDRs=area(L('field.directCIDRs')), directDomains=area(L('field.directDomains')), bootstrapDNS=input(L('field.bootstrapDNS'),'223.5.5.5'), proxyDNS=input(L('field.proxyDNS'),'1.1.1.1');
  directCIDRs.classList.add('vpn-rule-input');directDomains.classList.add('vpn-rule-input');
  directCIDRs.placeholder='192.168.0.0/16\n10.0.0.0/8';directDomains.placeholder='example.com';
  const hijackDNS=bind(h('select',{className:F.classes.input},[
    option('off',L('field.hijackDNS.off')),option('on',L('field.hijackDNS.on'))
  ]),'aria-label',L('field.hijackDNS'));
  // Transparent-proxy switches (src/tproxy.rs): each core gets its own syntax; Xray has none of them.
  const blockQUIC=checkbox(L('field.blockQUIC')), persistSelection=checkbox(L('field.persistSelection')), dnsFollowRules=checkbox(L('field.dnsFollowRules'));
  const blockListedOption=option('block_listed',L('field.ipv6Mode.blockListed'));
  const ipv6Mode=bind(h('select',{className:F.classes.input},[
    option('',L('field.ipv6Mode.default')),option('ipv4_only',L('field.ipv6Mode.ipv4Only')),blockListedOption
  ]),'aria-label',L('field.ipv6Mode'));
  const ipv6Block=area(L('field.ipv6Block')), dnsDirect=area(L('field.dnsDirect')), directDNS=input(L('field.directDNS'),'');
  ipv6Block.classList.add('vpn-rule-input');dnsDirect.classList.add('vpn-rule-input');
  ipv6Block.placeholder='netflix.com\nrule-set:stream.mrs';dnsDirect.placeholder='example.cn\nrule-set:cn.mrs\ngeosite:cn';
  // Appends rule-set:<file> to a list; the choices are the uploaded rule sets this core reads.
  function ruleInsert(target) {
    const el=bind(h('select',{className:F.classes.input+' vpn-rule-insert'}),'aria-label',L('tproxy.insert'));
    el.addEventListener('change',()=>{
      const line='rule-set:'+el.value, lines=target.value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean);
      if (el.value && !lines.includes(line)) {target.value=[...lines,line].join('\n');dirty=true;}
      el.value='';
    });
    return el;
  }
  const ipv6Insert=ruleInsert(ipv6Block), dnsInsert=ruleInsert(dnsDirect);
  function fillRuleInserts() {
    const files=((ruleArea && ruleArea.files) || []).map(f=>f.name).filter(name=>{const k=M.ruleFile(name);return !!k && k.kind!=='geo' && k.driver===currentDriver;});
    [ipv6Insert,dnsInsert].forEach(el=>{
      el.replaceChildren(h('option',{attrs:{value:''},text:T('tproxy.insert')}),...files.map(name=>h('option',{attrs:{value:name},text:name})));
      el.value='';el.hidden=!files.length;
    });
  }
  const ipv6BlockField=h('div',{className:F.classes.field+' vpn-wide'});
  const dnsSplitBox=h('div',{className:'vpn-dns-split'});
  const tproxyBox=h('div',{className:'vpn-subsection vpn-tproxy'});
  const linksPanel=h('div',{className:'vpn-links-panel'}), nativePanel=h('div',{}), routingPanel=h('div',{}), inboundPanel=h('div',{className:'vpn-subsection'}), overlayPanel=h('div',{});
  // The expert overlay is merged into the generated configuration; the saved one never comes back.
  const overlayInput=area(L('field.overlay')), clearOverlay=checkbox(L('field.overlay.clear')), clearLinks=checkbox(L('field.clearLinks'));
  overlayInput.classList.add('vpn-rule-input');overlayInput.placeholder='{ }';
  // Rule-set routing of a managed Mihomo or sing-box outlet: the plugin writes
  // providers, paths and rules (src/files.rs); the page only picks files.
  const ruleRulesBox=h('div',{className:'vpn-subsection vpn-ruleset-rules',attrs:{hidden:true}});
  const fileArea=id=>(F.files && Array.isArray(F.files.areas))?F.files.areas.find(a=>a.area===id && Array.isArray(a.methods) && a.methods.includes('put')) || null:null;
  const ruleNames=a=>((a && Array.isArray(a.files))?a.files:[]).map(f=>f.name).join('/');
  // Read once when the editor opens. An answer that comes later draws the rows again only if they
  // were drawn from another list.
  let ruleRowsFor=null;
  function ruleAreaChanged() { if(ruleNames(ruleArea)!==ruleRowsFor)renderRuleRules(); }
  function refreshRuleArea() {
    if (!fileArea('rulesets') || !['mihomo','sing_box'].includes(currentDriver)) return;
    F.files.list('rulesets').then(a=>{ruleArea=a;ruleAreaChanged();}).catch(()=>{});
  }
  const ruleTargets=()=>M.ruleTargets(currentDriver,formGroups,nodeNames,T);
  function touchRules() { ruleSetsTouched=true;dirty=true; }
  function renderRuleRules() {
    ruleRowsFor=ruleNames(ruleArea);
    if (!fileArea('rulesets') || !['mihomo','sing_box'].includes(currentDriver)) {ruleRulesBox.replaceChildren();ruleRulesBox.hidden=true;return;}
    ruleRulesBox.hidden=false;
    const files=((ruleArea && ruleArea.files) || []).map(f=>f.name).filter(name=>{const k=M.ruleFile(name);return !!k && k.driver===currentDriver;});
    const rows=ruleSetRules.map((rule,i)=>{
      const names=!rule.file || files.includes(rule.file)?files:[rule.file,...files];
      if (!rule.file && names.length) rule.file=names[0];
      const fileSel=h('select',{className:F.classes.input},names.map(name=>{
        // A key each: the redraw after a choice drops the missing file, and the chosen option stays the chosen one.
        const el=h('option',{attrs:{value:name},text:files.includes(name)?name:name+' · '+T('ruleset.missing')});el.patchKey=name;return el;
      }));
      fileSel.value=rule.file || '';fileSel.setAttribute('aria-label',T('ruleset.rule.file'));
      const kind=M.ruleFile(rule.file), geo=!!kind && kind.kind==='geo';
      const behaviors=kind && kind.kind==='provider'?(kind.format==='mrs'?['domain','ipcidr']:['classical','domain','ipcidr']):[];
      if (behaviors.length && !behaviors.includes(rule.behavior)) rule.behavior=behaviors[0];
      if (!behaviors.length) delete rule.behavior;
      const value=h('input',{className:F.classes.input+' veer-mono',attrs:{type:'text',maxlength:64,autocomplete:'off',spellcheck:'false'}});
      value.value=rule.value || '';value.setAttribute('aria-label',T('ruleset.rule.value'));
      if (geo) value.placeholder=T(kind.name==='GeoSite.dat'?'ruleset.rule.value.geosite':kind.name==='GeoLite2-ASN.mmdb'?'ruleset.rule.value.asn':'ruleset.rule.value.geoip');
      const targets=ruleTargets();
      if (rule.target && !targets.some(t=>t[0]===rule.target)) targets.push([rule.target,rule.target]);
      const target=choice(T('ruleset.rule.target'),targets,rule.target || 'DIRECT',v=>{rule.target=v;touchRules();});
      rule.target=target.value;
      fileSel.onchange=event=>{rule.file=event.currentTarget.value;rule.value='';delete rule.behavior;touchRules();renderRuleRules();};
      value.oninput=event=>{rule.value=event.currentTarget.value.trim();touchRules();};
      return h('div',{className:'vpn-ruleset-rule'},[
        field(T('ruleset.rule.file'),fileSel),
        geo?field(T('ruleset.rule.value'),value,T('ruleset.rule.value.help')):null,
        behaviors.length?field(T('ruleset.rule.behavior'),choice(T('ruleset.rule.behavior'),behaviors.map(b=>[b,T('ruleset.behavior.'+b)]),rule.behavior,v=>{rule.behavior=v;touchRules();}),T('ruleset.rule.behavior.help')):null,
        field(T('ruleset.rule.target'),target),
        h('div',{className:'vpn-ruleset-remove'},[button(T('ruleset.rule.remove'),async()=>{ruleSetRules.splice(i,1);touchRules();renderRuleRules();},true)])
      ].filter(Boolean));
    });
    fillRuleInserts();
    redraw(ruleRulesBox,titleRow('h4',T('ruleset.rules.title'),T('ruleset.rules.help')),...rows,
      files.length?null:node('p','vpn-subtle',T('ruleset.rules.none',{name:M.drivers[currentDriver].name})),
      files.length?actions([button(T('ruleset.rules.add'),async()=>{ruleSetRules.push({file:files[0],target:'DIRECT'});touchRules();renderRuleRules();},true)]):null);
    F.requestResize();
  }
  const checkButton=button(L('proxy.check'),checkCore,true);
  function nodeOptions(nodes,selected,via) {
    nodeNames=nodes.map(n=>({name:n.name,type:n.type}));
    nodeSelect.replaceChildren(...nodeNames.map((n,i)=>h('option',{attrs:{value:String(i)},text:(i+1)+'. '+n.name+' · '+n.type})));
    if(!nodeNames.length)nodeSelect.appendChild(h('option',{attrs:{value:'0'},text:T('field.node.placeholder')}));
    nodeSelect.value=String(selected||0);
    renderVia(via || []);
  }
  function proxyOptions() {
    return S.options({direct_cidrs:directCIDRs.value,direct_domains:directDomains.value,dns_hijack:hijackDNS.value==='on',bootstrap_dns:bootstrapDNS.value.trim(),proxy_dns:proxyDNS.value.trim(),
      block_quic:blockQUIC.checked,persist_selection:persistSelection.checked,ipv6_mode:ipv6Mode.value,ipv6_block:ipv6Block.value,
      dns_direct:dnsDirect.value,direct_dns:directDNS.value.trim(),dns_follow_rules:dnsFollowRules.checked});
  }
  function proxyForm(form) {
    storedMode=form.mode||'empty';configMode.value=storedMode==='native'?'native':'links';
    storedNodes=storedMode==='links'?(form.nodes || []).length:0;
    nodeOptions(form.nodes||[],form.selected,form.via);
    const o=S.options(form.options);
    directCIDRs.value=o.direct_cidrs.join('\n');directDomains.value=o.direct_domains.join('\n');
    bootstrapDNS.value=o.bootstrap_dns;proxyDNS.value=o.proxy_dns;hijackDNS.value=o.dns_hijack?'on':'off';
    blockQUIC.checked=!!o.block_quic;persistSelection.checked=!!o.persist_selection;ipv6Mode.value=o.ipv6_mode||'';
    ipv6Block.value=(o.ipv6_block || []).join('\n');dnsDirect.value=(o.dns_direct || []).join('\n');
    directDNS.value=o.direct_dns && o.direct_dns!==o.bootstrap_dns?o.direct_dns:'';dnsFollowRules.checked=!!o.dns_follow_rules;
    storedInbounds=form.inbounds || [];inbounds=storedInbounds.map(item=>inboundRow(inboundState(item)));inboundsTouched=false;
    overlayBytes=form.overlay_bytes || 0;overlayInput.value='';clearOverlay.checked=false;clearLinks.checked=false;
    formGroups=(form.groups || []).map(g=>g && g.name).filter(Boolean);ruleSetRules=(form.rule_sets || []).map(r=>Object.assign({},r));ruleSetsTouched=false;
    renderLinks();renderInbounds();renderOverlay();renderProxyMode();renderRuleRules();refreshRuleArea();
  }
  function renderProxyMode() {
    const native=configMode.value==='native';linksPanel.hidden=native;nativePanel.hidden=!native;routingPanel.hidden=native;
    inboundPanel.hidden=native;overlayPanel.hidden=native;
    const hijack=hijackDNS.value==='on';
    proxyDNS.disabled=!hijack;
    tproxyBox.hidden=native || currentDriver==='xray';
    // Blocking by list answers the LAN's DNS: it needs the hijack.
    blockListedOption.disabled=!hijack && ipv6Mode.value!=='block_listed';
    ipv6BlockField.hidden=ipv6Mode.value!=='block_listed';
    dnsSplitBox.hidden=!hijack;
    directDNS.placeholder=bootstrapDNS.value.trim() || '223.5.5.5';
    F.requestResize();
  }
  configMode.addEventListener('change',()=>{dirty=true;renderProxyMode();});
  hijackDNS.addEventListener('change',renderProxyMode);
  ipv6Mode.addEventListener('change',renderProxyMode);
  bootstrapDNS.addEventListener('input',()=>{directDNS.placeholder=bootstrapDNS.value.trim() || '223.5.5.5';});
  shareLinks.addEventListener('input',()=>nodeOptions([],0));
  function renderLinks() {
    const service=currentRole==='service';
    refill(linksPanel,
      field(T('field.shareLinks'),shareLinks,T(service?'field.shareLinks.serviceHelp':'field.shareLinks.help')),
      actions([button(T('proxy.detect'),async()=>{
        nodeOptions(S.parse(shareLinks.value,currentDriver),0);dirty=true;
        say('proxy.detected',{count:nodeNames.length});
      },true)]),
      storedNodes?checkField(T('field.clearLinks'),clearLinks,T('field.clearLinks.help')):null,
      // With strategy groups the core starts from the primary group: the
      // single node and its chain are not used, so they are not offered.
      formGroups.length?groupModeNote():field(T('field.node'),nodeSelect,T('field.node.help')),
      formGroups.length?null:viaPanel
    );
    renderVia();
  }
  function groupModeNote() {
    return h('div',{className:'vpn-group-mode',attrs:{role:'note'}},[
      node('p','vpn-group-mode-title',T(formGroups.length>1?'field.node.groupedMany':'field.node.grouped',{name:formGroups[0],count:formGroups.length})),
      node('p','vpn-subtle',T('field.node.groupedHelp'))
    ]);
  }
  const overlayRuleType=h('select',{className:F.classes.input},['DOMAIN-SUFFIX','DOMAIN','DOMAIN-KEYWORD','IP-CIDR','RULE-SET'].map(v=>h('option',{attrs:{value:v},text:v})));
  const overlayRuleVal=h('input',{className:F.classes.input+' veer-mono',attrs:{type:'text'}});
  const overlayRuleTarget=h('input',{className:F.classes.input+' veer-mono',attrs:{type:'text',value:'DIRECT'}});
  function appendOverlayRule() {
    const val=overlayRuleVal.value.trim(), target=overlayRuleTarget.value.trim() || 'DIRECT', kind=overlayRuleType.value;
    if (!val) return;
    let obj={};
    try { obj=overlayInput.value.trim()?JSON.parse(overlayInput.value):{}; } catch (_) { obj={}; }
    if (!obj || typeof obj!=='object' || Array.isArray(obj)) obj={};
    if (currentDriver==='sing_box') {
      if (!obj.route || typeof obj.route!=='object') obj.route={};
      if (!Array.isArray(obj.route.rules)) obj.route.rules=[];
      const rule={action:'route',outbound:target.toLowerCase()==='direct'?'direct':target};
      if (kind==='DOMAIN') rule.domain=[val];
      else if (kind==='DOMAIN-SUFFIX') rule.domain_suffix=[val];
      else if (kind==='DOMAIN-KEYWORD') rule.domain_keyword=[val];
      else if (kind==='IP-CIDR') rule.ip_cidr=[val];
      else rule.rule_set=[val];
      obj.route.rules.unshift(rule);
    } else {
      if (!Array.isArray(obj.rules)) obj.rules=[];
      const line=kind==='IP-CIDR'?kind+','+val+','+target+',no-resolve':kind+','+val+','+target;
      obj.rules.unshift(line);
    }
    overlayInput.value=JSON.stringify(obj,null,2);overlayRuleVal.value='';dirty=true;
  }
  function renderOverlay() {
    const builder=h('div',{className:'vpn-rule-builder'},[
      field(T('overlay.ruleType'),overlayRuleType),
      field(T('overlay.ruleValue'),overlayRuleVal),
      field(T('overlay.ruleTarget'),overlayRuleTarget),
      button(T('overlay.addRule'),async()=>appendOverlayRule(),true)
    ]);
    refill(overlayPanel,
      node('h4','vpn-section-title veer-section-title',T('overlay.ruleBuilder')),
      builder,
      // What is saved stays in view; how an overlay merges is behind the "?".
      h('label',{className:F.classes.field},[label(T('field.overlay'),T('field.overlay.help')),overlayInput,overlayBytes?node('span','vpn-field-help',T('field.overlay.saved',{bytes:overlayBytes})):null]),
      overlayBytes?checkField(T('field.overlay.clear'),clearOverlay):null);
  }

  // Listeners (inbounds) of a managed core. Saved credentials never come back:
  // a blank field keeps the saved value of the listener with the same tag and
  // type (users by name), which the page shows as kept.
  const inboundTypes={socks:'SOCKS5',http:'HTTP',mixed:'Mixed (SOCKS5 + HTTP)',shadowsocks:'Shadowsocks',vmess:'VMess',vless:'VLESS',trojan:'Trojan',
    hysteria2:'Hysteria2',tuic:'TUIC',anytls:'AnyTLS',wireguard:'WireGuard'};
  const ssMethods=['2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305','aes-128-gcm','aes-256-gcm','chacha20-ietf-poly1305','xchacha20-ietf-poly1305'];
  const kinds={uuid:['vmess','vless','tuic'],password:['socks','http','mixed','trojan','hysteria2','tuic','anytls'],users:['socks','http','mixed','vmess','vless','trojan','hysteria2','tuic','anytls'],
    tls:['http','vmess','vless','trojan','hysteria2','tuic','anytls'],tlsRequired:['trojan','hysteria2','tuic','anytls'],reality:['vless','trojan'],ws:['vmess','vless','trojan'],udp:['socks','mixed','shadowsocks']};
  const supports=(driver,type)=>driver==='sing_box' || (driver==='mihomo'?type!=='wireguard':driver==='xray' && !['hysteria2','tuic','anytls'].includes(type));
  // Shadowsocks 2022 takes a base64 key of the cipher's size.
  const ssKey=method=>method.startsWith('2022-')?base64(random(method.includes('128')?16:32)):password();
  const inboundList=h('div',{});
  inboundList.addEventListener('input',()=>{inboundsTouched=true;});
  function inboundState(item) {
    const tls=item.tls || {}, wg=item.wireguard || {}, transport=item.transport || {};
    return {type:item.type || 'socks',tag:item.tag || '',listen:item.listen || '',port:item.port == null?'':String(item.port),remark:item.remark || '',
      method:item.method || ssMethods[0],password:'',udp:item.udp!==false,
      users:(item.users || []).map(u=>({name:u.name || '',uuid:'',password:'',flow:u.flow || '',has_uuid:!!u.has_uuid,has_password:!!u.has_password})),
      tls:{mode:tls.mode || 'none',server_name:tls.server_name || '',certificate:tls.certificate || '',key:'',handshake:tls.handshake || '',private_key:'',short_ids:(tls.short_ids || []).filter(Boolean).join(', '),public:{}},
      transport:{type:transport.type || 'tcp',path:transport.path || ''},
      wg:{private_key:'',public:{},address:(wg.address || []).join(', '),mtu:wg.mtu || 1420,peers:(wg.peers || []).map(p=>({name:p.name || '',public_key:p.public_key || '',allowed_ips:(p.allowed_ips || []).join(', ')}))},
      saved:{password:!!item.has_password,key:!!tls.has_key,private_key:!!tls.has_private_key,wg:!!wg.has_private_key}};
  }
  function inboundRow(v) { return {v,el:h('section',{className:'vpn-peer vpn-inbound'})}; }
  // A text input bound to one property of a listener's state.
  function linked(label,obj,name,type,placeholder) {
    const el=input(label,obj[name],type);
    if (placeholder) el.placeholder=placeholder;
    el.addEventListener('input',()=>{obj[name]=el.value;});
    return el;
  }
  function linkedArea(label,obj,name,placeholder) {
    const el=h('textarea',{className:F.classes.input+' vpn-pem',attrs:{spellcheck:'false','aria-label':label}});
    el.value=obj[name] || '';if(placeholder)el.placeholder=placeholder;
    el.addEventListener('input',()=>{obj[name]=el.value;});
    return el;
  }
  function generated(el,make) {
    return h('div',{className:'vpn-generate'},[el,button(T('inbound.generate'),async()=>{el.value=await make();el.dispatchEvent(new Event('input',{bubbles:true}));},true)]);
  }
  // A generated key pair fills the private key and shows its public key under the field.
  function keyPair(el,url,shown) {
    const help=node('span','vpn-field-help vpn-public',shown.value?T('inbound.publicKey',{key:shown.value}):'');
    return [generated(el,async()=>{const pair=await x25519(url);shown.value=pair.public;help.textContent=T('inbound.publicKey',{key:pair.public});return pair.private;}),help];
  }
  const kept=flag => flag?T('inbound.kept'):'';
  function renderInbound(row,index) {
    const v=row.v, again=() => renderInbound(row,index);
    const types=Object.keys(inboundTypes).filter(t=>supports(currentDriver,t) || t===v.type);
    const fields=[
      field(T('inbound.type'),choice(T('inbound.type'),types.map(t=>[t,inboundTypes[t]]),v.type,value=>{
        // Credentials are kept only for the same tag and type.
        v.type=value;v.saved={};v.users.forEach(u=>{u.has_uuid=u.has_password=false;});inboundsTouched=dirty=true;again();
      })),
      field(T('inbound.port'),linked(T('inbound.port'),v,'port','number')),
      field(T('inbound.listen'),linked(T('inbound.listen'),v,'listen','text','::'),T('inbound.listen.help')),
      field(T('inbound.tag'),linked(T('inbound.tag'),v,'tag','text',v.type+'-in-'+(index+1)),T('inbound.tag.help'))
    ];
    const extra=[];
    if (v.type==='wireguard') {
      const key=keyPair(linked(T('inbound.wgKey'),v.wg,'private_key','password',kept(v.saved.wg)),false,v.wg.public);
      fields.push(h('label',{className:F.classes.field},[label(T('inbound.wgKey'),T('inbound.wgKey.help')),...key]),
        field(T('inbound.wgAddress'),linked(T('inbound.wgAddress'),v.wg,'address','text','10.67.0.1/24')),field(T('field.mtu'),linked(T('field.mtu'),v.wg,'mtu','number')));
      extra.push(h('div',{className:'vpn-users'},[node('h4','vpn-subhead',T('inbound.wgPeers')),...v.wg.peers.map((p,i)=>h('div',{className:'vpn-user'},[
        field(T('inbound.wgPeerName'),linked(T('inbound.wgPeerName'),p,'name')),field(T('peer.publicKey.label'),linked(T('peer.publicKey.label'),p,'public_key')),
        field(T('peer.allowedIPs.label'),linked(T('peer.allowedIPs.label'),p,'allowed_ips','text','10.67.0.2/32')),
        button(T('inbound.removeUser'),async()=>{v.wg.peers.splice(i,1);inboundsTouched=dirty=true;again();},true)])),
        actions([button(T('inbound.addPeer'),async()=>{v.wg.peers.push({name:'',public_key:'',allowed_ips:''});inboundsTouched=dirty=true;again();},true)])]));
    } else if (v.type==='shadowsocks') {
      const secret=linked(T('inbound.password'),v,'password','text',kept(v.saved.password));
      fields.push(field(T('inbound.method'),choice(T('inbound.method'),ssMethods.map(m=>[m,m]),v.method,value=>{v.method=value;inboundsTouched=dirty=true;})),
        field(T('inbound.password'),generated(secret,()=>ssKey(v.method)),T('inbound.ss.help')));
    } else {
      extra.push(h('div',{className:'vpn-users'},[titleRow('h4',T('inbound.users'),['socks','http','mixed'].includes(v.type)?T('inbound.users.optional'):null,'vpn-subhead'),
        ...v.users.map((u,i)=>h('div',{className:'vpn-user'},[
          field(T('inbound.userName'),linked(T('inbound.userName'),u,'name','text','user'+(i+1))),
          kinds.uuid.includes(v.type)?field('UUID',generated(linked('UUID',u,'uuid','text',kept(u.has_uuid)),uuid)):null,
          kinds.password.includes(v.type)?field(T('inbound.password'),generated(linked(T('inbound.password'),u,'password','text',kept(u.has_password)),password)):null,
          v.type==='vless'?field('Flow',choice('Flow',[['',T('inbound.flow.none')],['xtls-rprx-vision','xtls-rprx-vision']],u.flow,value=>{u.flow=value;inboundsTouched=dirty=true;})):null,
          button(T('inbound.removeUser'),async()=>{v.users.splice(i,1);inboundsTouched=dirty=true;again();},true)])),
        actions([button(T('inbound.addUser'),async()=>{
          if(v.users.length>=32)throw new Error(T('inbound.maxUsers'));
          v.users.push({name:'',uuid:kinds.uuid.includes(v.type)?uuid():'',password:kinds.password.includes(v.type)?password():'',flow:''});inboundsTouched=dirty=true;again();
        },true)])]));
    }
    if (kinds.udp.includes(v.type)) {
      const udp=h('input',{className:F.classes.input,attrs:{type:'checkbox','aria-label':T('inbound.udp')}});udp.checked=v.udp!==false;
      udp.addEventListener('change',()=>{v.udp=udp.checked;});
      fields.push(checkField(T('inbound.udp'),udp));
    }
    if (kinds.tls.includes(v.type)) {
      const t=v.tls, modes=[...(kinds.tlsRequired.includes(v.type)?[]:[['none',T('inbound.tls.none')]]),['tls','TLS'],...(kinds.reality.includes(v.type)?[['reality','REALITY']]:[])];
      if (!modes.some(m=>m[0]===t.mode)) t.mode=modes[0][0];
      const tls=[field(T('inbound.tls'),choice(T('inbound.tls'),modes,t.mode,value=>{t.mode=value;inboundsTouched=dirty=true;again();}))];
      if (t.mode==='tls') tls.push(field(T('inbound.serverName'),linked(T('inbound.serverName'),t,'server_name','text','example.com')),
        field(T('inbound.certificate'),linkedArea(T('inbound.certificate'),t,'certificate','-----BEGIN CERTIFICATE-----'),T('inbound.certificate.help'),true),
        field(T('inbound.key'),linkedArea(T('inbound.key'),t,'key',kept(v.saved.key) || '-----BEGIN PRIVATE KEY-----'),T('inbound.key.help'),true));
      if (t.mode==='reality') tls.push(field(T('inbound.serverName'),linked(T('inbound.serverName'),t,'server_name','text','www.example.com'),T('inbound.reality.help')),
        field(T('inbound.handshake'),linked(T('inbound.handshake'),t,'handshake','text',(t.server_name || 'www.example.com')+':443')),
        h('label',{className:F.classes.field},[label(T('inbound.realityKey'),T('inbound.realityKey.help')),...keyPair(linked(T('inbound.realityKey'),t,'private_key','password',kept(v.saved.private_key)),true,t.public)]),
        field(T('inbound.shortIds'),linked(T('inbound.shortIds'),t,'short_ids','text','0123456789abcdef'),T('inbound.shortIds.help')));
      // REALITY runs over plain TCP.
      if (kinds.ws.includes(v.type) && t.mode!=='reality') {
        tls.push(field(T('inbound.transport'),choice(T('inbound.transport'),[['tcp','TCP'],['ws','WebSocket']],v.transport.type,value=>{v.transport.type=value;inboundsTouched=dirty=true;again();})));
        if (v.transport.type==='ws') tls.push(field(T('inbound.path'),linked(T('inbound.path'),v.transport,'path','text','/')));
      }
      extra.push(h('div',{className:'vpn-fields vpn-subfields'},tls));
    }
    row.el.replaceChildren(
      h('div',{className:'vpn-heading'},[node('h3','',T('inbound.heading',{index:index+1,type:inboundTypes[v.type] || v.type})),
        button(T('inbound.remove'),async()=>{inbounds=inbounds.filter(r=>r!==row);inboundsTouched=dirty=true;renderInbounds();},true)]),
      h('div',{className:'vpn-fields'},[...fields,field(T('inbound.remark'),linked(T('inbound.remark'),v,'remark'),null,true)]),...extra);
    F.requestResize();
  }
  function renderInbounds() {
    inbounds.forEach((row,i)=>renderInbound(row,i));
    inboundList.replaceChildren(...inbounds.map(row=>row.el));
    if (!inbounds.length) inboundList.appendChild(node('p','vpn-subtle',T('inbound.empty')));
    F.requestResize();
  }
  function addInbound() {
    if (inbounds.length>=16) throw new Error(T('inbound.max'));
    const type=supports(currentDriver,'mixed')?'mixed':'socks', v=inboundState({type});
    v.users=[{name:'user1',uuid:'',password:password(),flow:''}];
    inbounds.push(inboundRow(v));inboundsTouched=dirty=true;renderInbounds();
  }
  // The listener list for set_core_config; blank credentials stay out so the saved ones are kept.
  function collectInbounds() {
    const text=value => String(value == null?'':value).trim();
    const put=(o,name,value) => { if (text(value)) o[name]=text(value); };
    return inbounds.map((row,i)=>{
      const v=row.v, port=Number(v.port);
      if (!/^\d+$/.test(text(v.port)) || port<1 || port>65535) throw new Error(T('inbound.portInvalid',{index:i+1}));
      const item={type:v.type,listen:text(v.listen),port};
      put(item,'tag',v.tag);put(item,'remark',v.remark);
      if (v.type==='wireguard') {
        item.wireguard={address:M.list(v.wg.address),mtu:Number(v.wg.mtu) || 1420,peers:v.wg.peers.map(p=>({name:text(p.name),public_key:text(p.public_key),allowed_ips:M.list(p.allowed_ips)}))};
        put(item.wireguard,'private_key',v.wg.private_key);
        return item;
      }
      if (v.type==='shadowsocks') {item.method=v.method;put(item,'password',v.password);}
      else item.users=v.users.map(u=>{
        const out={name:text(u.name)};
        if (kinds.uuid.includes(v.type)) put(out,'uuid',u.uuid);
        if (kinds.password.includes(v.type)) put(out,'password',u.password);
        if (v.type==='vless' && u.flow) out.flow=u.flow;
        return out;
      });
      if (kinds.udp.includes(v.type)) item.udp=v.udp!==false;
      if (kinds.tls.includes(v.type)) {
        const t=v.tls;
        if (t.mode==='tls') {item.tls={mode:'tls',server_name:text(t.server_name),certificate:text(t.certificate)};put(item.tls,'key',t.key);}
        else if (t.mode==='reality') {item.tls={mode:'reality',server_name:text(t.server_name),handshake:text(t.handshake),short_ids:M.list(t.short_ids)};put(item.tls,'private_key',t.private_key);}
        else item.tls={mode:'none'};
      }
      if (kinds.ws.includes(v.type) && v.transport.type==='ws' && v.tls.mode!=='reality') item.transport={type:'ws',path:text(v.transport.path)};
      return item;
    });
  }
  // Runs the core's own check on the saved configuration (allowed in read-only mode).
  async function checkCore() {
    if (!editing) throw new Error(T('check.saveFirst'));
    const response=await F.action('core_check',{key:selected()}), r=response && response.result || {};
    if (!r.checked) say(r.reason==='timeout'?'check.timeout':r.reason==='files_unsupported'?'check.filesUnsupported':'check.tooLarge',null,'error');
    else if (r.ok) say('check.ok',{name:(M.drivers[r.driver] || {}).name || r.driver});
    else say('check.failed',{message:r.message || '—'},'error');
  }

  const peerList=h('div',{}), driverButtons={}, driverSpecific=h('div',{}), roleRow=h('div',{className:'vpn-roles'});
  const wgAdvanced=h('div',{className:'vpn-subsection vpn-fields',attrs:{hidden:true}},[
    field(L('field.wgListenPort'),listenPort,L('field.wgListenPort.help')),
    field(L('field.hostRoutes'),routes,L('field.hostRoutes.help'))
  ]);
  const proxyAdvanced=h('div',{className:'vpn-subsection vpn-fields',attrs:{hidden:true}},[
    field(L('field.wanAddress.optional'),wanAddressInput,L('field.wanAddress.help'),true)
  ]);
  const wgImport=h('details',{className:'vpn-advanced'},[
    h('summary',{},[node('span','',L('wg.import')),tip(L('wg.import.intro'))]),importConfig,
    button(L('wg.import.action'),async () => {
      const imported=M.importWG(importConfig.value);
      fill({...imported.profile,slot:Number(slotInput.value)},false);
      privateKey.value=imported.privateKey;
      peers.forEach((p,i) => {p.psk.value=imported.psks[i] || '';});
      importConfig.value='';wgImport.open=false;dirty=true;
      if (imported.warnings.length) notify(imported.warnings.join(' '),'warning');else say('wg.import.done');
    },true)
  ]);
  function addPeer(value,psk) {
    value=value || {allowed_ips:['0.0.0.0/0'],keepalive:25};
    const outer=scope, own=[];
    scope=own;
    try {
      const peer={bound:own,original:M.copy(value),public_key:input(L('peer.publicKey.label'),value.public_key),endpoint:input(L('peer.endpoint.label'),value.endpoint),
        allowed_ips:input(L('peer.allowedIPs.label'),(value.allowed_ips || []).join(', ')),keepalive:input(L('peer.keepalive.label'),value.keepalive == null?25:value.keepalive,'number'),psk:input(L('peer.psk.label'),psk || '','password')};
      const row=h('section',{className:'vpn-peer'},[
        h('div',{className:'vpn-heading'},[node('h3','',L('peer.title',{index:peers.length+1})),button(L('peer.remove'),async () => {peers=peers.filter(p=>p!==peer);row.remove();dirty=true;},true)]),
        h('div',{className:'vpn-fields'},[
          field(L('peer.publicKey'),peer.public_key,null,true),field(L('peer.endpoint'),peer.endpoint,L('peer.endpoint.help')),field(L('peer.allowedIPs'),peer.allowed_ips,L('peer.allowedIPs.help')),
          field(L('peer.keepalive'),peer.keepalive,L('peer.keepalive.help')),field(L('peer.psk'),peer.psk,()=>T(peer.original.preshared_key_secret?'peer.psk.keep':'peer.psk.new'))
        ])
      ]);
      peer.row=row;peers.push(peer);peerList.appendChild(row);
      return peer;
    } finally {scope=outer;}
  }
  function values() {
    const server=currentRole==='server';
    return {driver:currentDriver,role:currentRole,slot:slotInput.value,mtu:mtuInput.value,
      addresses:server?serverAddresses.value:currentDriver==='wireguard'?addressInput.value:wanAddressInput.value,upstream_interface:upstream.value,upstream_ip:upstreamIP.value,
      listen_port:server?serverPort.value:listenPort.value,remote_routes:routes.value,tun_interface:tunName.value,tun_alias:tunAlias.value,controller:controllerBox.checked,kernel_tcp:kernelTCPBox.checked,
      endpoint_host:endpointHost.value,client_dns:clientDNS.value,client_allowed_ips:clientAllowed.value,masquerade:masquerade.checked,
      peers:peers.map(p => ({original:p.original,public_key:p.public_key.value,endpoint:p.endpoint.value,allowed_ips:p.allowed_ips.value,keepalive:p.keepalive.value,psk:p.psk.value}))};
  }
  function selected() { return M.identifier(keyInput.value.trim()); }
  // A free exit slot for a profile that had none (a service or server turned into an exit).
  function freeSlot() { try {return M.allocation(records.filter(r=>r.key!==keyInput.value.trim())).slot;} catch (_) {return 1;} }
  function fill(value,replaceOriginal) {
    const driver=value.driver || 'wireguard';
    if (!M.drivers[driver]) throw new Error(T('error.unsupportedDriver'));
    for(const name of ['addresses','peers','remote_routes']) if(value[name]!=null && !Array.isArray(value[name]))throw new Error(T('error.mustBeArray',{name}));
    if (replaceOriginal!==false) original=M.copy(value);
    currentDriver=driver;currentRole=M.roles(driver).includes(M.role(value))?M.role(value):'exit';proxyForm({mode:'empty'});shareLinks.value='';
    const server=currentRole==='server';
    addressInput.value=driver==='wireguard' && !server?(value.addresses || []).join(', '):'';
    wanAddressInput.value=driver==='wireguard'?'':(value.addresses || []).join(', ');slotInput.value=value.slot || freeSlot();mtuInput.value=value.mtu || 1420;
    upstream.value=value.upstream_interface || '';listenPort.value=!server && value.listen_port || 0;routes.value=(value.remote_routes || []).join(', ');
    upstreamIP.value=value.upstream_ip || '';controllerBox.checked=value.controller!==false;kernelTCPBox.checked=value.kernel_tcp===true;
    serverPort.value=server && value.listen_port || 51820;serverAddresses.value=server?(value.addresses || []).join(', '):'';
    endpointHost.value=value.endpoint_host || '';clientDNS.value=(value.client_dns || []).join(', ');clientAllowed.value=(value.client_allowed_ips || []).join(', ');
    masquerade.checked=server?!!value.masquerade:true;
    tunName.value=value.tun_interface || '';tunAlias.value=value.tun_alias || '';
    peers=[];peerList.replaceChildren();(server?[]:value.peers || (currentDriver==='wireguard'?[{}]:[])).forEach(p=>addPeer(p));
    privateKey.value='';coreConfig.value='';rawDirty=false;rawConfig.value=JSON.stringify(value,null,2);
    renderDriver();F.requestResize();
  }
  // Exit, service or server: the roles the chosen driver can take.
  function renderRoles() {
    const roles=M.roles(currentDriver);
    roleRow.hidden=roles.length<2;
    roleRow.replaceChildren(...roles.map(id=>{
      const el=button('',async()=>{
        if (id===currentRole) return;
        const status=statuses[selected()];
        if (editing && status && !['down','deleted'].includes(status.phase)) throw new Error(T('error.teardownFirst'));
        currentRole=id;dirty=dirty || editing;
        if (id==='exit' && currentDriver==='wireguard' && !peers.length) addPeer();
        renderDriver();
      },true);
      el.className='vpn-type vpn-role';el.setAttribute('aria-pressed',String(id===currentRole));el.setAttribute('aria-label',T('role.'+id));
      el.append(node('strong','',T('role.'+id)),node('span','',T('role.'+id+'.description')));
      return el;
    }));
  }
  function renderDriver() {
    Object.keys(driverButtons).forEach(id => driverButtons[id].setAttribute('aria-pressed',String(id===currentDriver)));
    renderRoles();
    const exit=currentRole==='exit';
    wgImport.hidden=currentDriver!=='wireguard' || !exit;
    wgAdvanced.hidden=currentDriver!=='wireguard' || !exit;proxyAdvanced.hidden=currentDriver==='wireguard' || !exit;
    slotField.hidden=!exit;mtuField.hidden=currentRole==='service';
    driverSpecific.replaceChildren();
    if (currentDriver==='wireguard' && currentRole==='server') driverSpecific.appendChild(h('div',{className:'vpn-subsection'},[
      titleRow('h3',T('server.title'),T('server.intro')+'\n'+T('server.clientsHint')),
      h('div',{className:'vpn-fields'},[
        field(T('field.serverPort'),serverPort,T('field.serverPort.help')),field(T('field.serverAddresses'),serverAddresses,T('field.serverAddresses.help')),
        field(T('field.endpointHost'),endpointHost,T('field.endpointHost.help')),field(T('field.clientDNS'),clientDNS,T('field.clientDNS.help')),
        field(T('field.clientAllowed'),clientAllowed,T('field.clientAllowed.help')),checkField(T('field.masquerade'),masquerade,T('field.masquerade.help'))])
    ]));
    else if (currentDriver==='wireguard') driverSpecific.appendChild(h('div',{className:'vpn-subsection'},[
      titleRow('h3',T('wg.title'),T('wg.intro')),wgImport,
      h('div',{className:'vpn-fields'},[
        field(T('field.wgAddress'),addressInput,T('field.wgAddress.help')),
        field(T('field.localPrivateKey'),privateKey,T('field.localPrivateKey.help'))]),
      h('div',{className:'vpn-subsection'},[node('h3','vpn-section-title veer-section-title',T('wg.peers')),peerList,actions([button(T('peer.add'),async () => {if(peers.length>=8)throw new Error(T('error.maxPeers'));addPeer();dirty=true;},true)])])
    ]));
    else if (currentDriver==='tun') driverSpecific.appendChild(h('div',{className:'vpn-subsection'},[
      titleRow('h3',T('tun.title'),T('tun.intro')),
      h('div',{className:'vpn-fields'},[field(T('field.tunName'),tunName,T('field.tunName.help')),field(T('field.tunAliasShort'),tunAlias,T('field.tunAlias.help'))])
    ]));
    else {
      const name=M.drivers[currentDriver].name, service=currentRole==='service', yaml=currentDriver==='mihomo';
      coreConfig.setAttribute('aria-label',T(yaml?'field.nativeConfigYAML':'field.nativeConfig',{name}));
      driverSpecific.appendChild(h('div',{className:'vpn-subsection'},[
        titleRow('h3',T(service?'service.title':'proxy.title',{name}),T(service?'service.intro':'proxy.intro')),
        h('div',{className:'vpn-fields'},[
          field(T(service?'field.upstream.optional':'field.upstream'),upstream,T(service?'field.upstream.serviceHelp':'field.upstream.help'),currentDriver!=='sing_box'),upstreamList,upstreamIPList,
          currentDriver==='sing_box'?field(T('field.upstreamIP.optional'),upstreamIP,T('field.upstreamIP.help')):null,
          M.controllers.includes(currentDriver)?checkField(T('field.controller'),controllerBox,T('field.controller.help')):null,
          M.controllers.includes(currentDriver) && !service?checkField(T('field.kernelTCP'),kernelTCPBox,T('field.kernelTCP.help')):null
        ]),
        linksPanel,inboundPanel,
        h('details',{className:'vpn-advanced vpn-proxy-advanced'},[
          h('summary',{},[node('span','',T('proxy.advanced')),tip(T('proxy.routingIntro'))]),field(T('field.configMode'),configMode),routingPanel,overlayPanel,nativePanel
        ]),
        h('div',{className:'vpn-check-bar'},[actions([checkButton,tip(T('proxy.storageHint'))])])
      ]));
      renderLinks();
      inboundPanel.replaceChildren(titleRow('h3',T('inbound.title'),T('inbound.intro')),inboundList,
        actions([button(T('inbound.add'),async()=>addInbound(),true)]));
      renderInbounds();
      routingPanel.replaceChildren(
        h('div',{className:'vpn-fields'},[field(T('field.directCIDRs'),directCIDRs,T('field.directCIDRs.help')),field(T('field.directDomainsLong'),directDomains,T('field.directDomains.help')),
          field(T('field.bootstrapDNS'),bootstrapDNS,T('field.bootstrapDNS.help')),field(T('field.hijackDNS'),hijackDNS,T('field.hijackDNS.help')),field(T('field.proxyDNS'),proxyDNS,T('field.proxyDNS.help'))]),
        tproxyBox,ruleRulesBox
      );
      dnsSplitBox.replaceChildren(titleRow('h4',T('tproxy.dnsSplit'),T('tproxy.dnsSplit.help')),
        h('div',{className:'vpn-fields'},[
          h('div',{className:F.classes.field+' vpn-wide'},[label(T('field.dnsDirect'),T('field.dnsDirect.help')),dnsDirect,dnsInsert]),
          field(T('field.directDNS'),directDNS,T('field.directDNS.help')),
          checkField(T('field.dnsFollowRules'),dnsFollowRules,T('field.dnsFollowRules.help'))
        ]));
      ipv6BlockField.replaceChildren(label(T('field.ipv6Block'),T('field.ipv6Block.help')),ipv6Block,ipv6Insert);
      tproxyBox.replaceChildren(titleRow('h4',T('tproxy.title'),T('tproxy.help')),
        h('div',{className:'vpn-fields'},[
          checkField(T('field.blockQUIC'),blockQUIC,T('field.blockQUIC.help')),
          checkField(T('field.persistSelection'),persistSelection,T('field.persistSelection.help')),
          field(T('field.ipv6Mode'),ipv6Mode,T('field.ipv6Mode.help')),ipv6BlockField
        ]),dnsSplitBox);
      fillRuleInserts();
      renderRuleRules();
      renderOverlay();
      nativePanel.replaceChildren(field(T(yaml?'field.nativeConfigYAML':'field.nativeConfig',{name}),coreConfig,T(yaml?'field.nativeConfigYAML.help':'field.nativeConfig.help')));
      loadUpstreams();
      renderProxyMode();
    }
    lockTypes();
  }
  // A running outlet keeps its type and role: the other choices are off, and the editor says why.
  function lockTypes() {
    const status=editing?statuses[keyInput.value.trim()]:null, locked=!!(status && !['down','deleted'].includes(status.phase));
    typeLock.hidden=!locked;
    Object.keys(driverButtons).forEach(id=>{driverButtons[id].disabled=locked && id!==currentDriver;});
    roleRow.querySelectorAll('button').forEach(el=>{el.disabled=locked && el.getAttribute('aria-pressed')!=='true';});
  }
  async function openEditor(record) {
    const key=record?record.key:'';
    // Edit on the card of the outlet being edited closes the editor; New outlet goes back to an open new draft.
    if (panelKind==='editor' && (record?panelFor===key:!editing)) {
      if (!record) {reveal(editor);return;}
      if (dirty && !await F.confirm({title:T('confirm.discard.title'),message:T('confirm.discard.message'),confirmText:T('confirm.discard.confirm'),cancelText:T('confirm.discard.cancel')})) return;
      closePanel();return;
    }
    const seq=await switchPanel('editor',key);
    if (!seq) return;
    // The outlet as it is now: the card may be older.
    if (record) record=records.find(r=>r.key===key) || record;
    try {
      editing=!!record;savedDriver=record?(record.data.driver || 'wireguard'):'';keyInput.readOnly=editing;
      advanced.open=false;wgImport.open=false;importConfig.value='';
      const next=record ? {key:record.key,...record.data} : M.allocation(records);
      keyInput.value=next.key;
      fill(record ? record.data : {driver:'wireguard',slot:next.slot,mtu:1420,addresses:[],listen_port:0,peers:[{allowed_ips:['0.0.0.0/0'],keepalive:25}],remote_routes:[]});
      if(record && M.cores.includes(currentDriver)) {
        const response=await F.action('core_form',{key:record.key});
        // Another outlet was opened meanwhile: its form stays as it is.
        if (seq!==panelSeq) return;
        proxyForm(response.result||{mode:'empty'});
        if(storedMode==='native')driverSpecific.querySelector('details').open=true;
      }
    } catch (error) {
      if (seq===panelSeq) closePanel();
      throw error;
    }
    if (editing) setMessage(editorTitle,'editor.edit',{key:record.key});else setMessage(editorTitle,'editor.new');
    createOutletButton.classList.add('secondary');dirty=false;lockTypes();placePanel();reveal(editor);
  }
  const types=h('div',{className:'vpn-types'},Object.keys(M.drivers).map(id => {
    const driver=M.drivers[id];
    const el=button('',async () => {
      if (id===currentDriver) return;
      const status=statuses[selected()];
      if (editing && status && !['down','deleted'].includes(status.phase)) throw new Error(T('error.teardownFirst'));
      if (dirty && !await F.confirm({title:T('confirm.switch.title'),message:T('confirm.switch.message'),confirmText:T('confirm.switch.confirm'),cancelText:T('action.cancel')})) return;
      const slot=Number(slotInput.value)||1;
      fill({driver:id,slot,mtu:1420,peers:id==='wireguard'?[{allowed_ips:['0.0.0.0/0'],keepalive:25}]:undefined});
      // A new outlet only shows the defaults of the other type; a saved one has changed.
      dirty=editing;
    },true);
    el.className='vpn-type';bind(el,'aria-label',()=>driver.name);el.append(node('strong','',()=>driver.name),node('span','',()=>driver.description));driverButtons[id]=el;return el;
  }));
  const slotField=field(L('field.slot'),slotInput,L('field.slot.help')), mtuField=field(L('field.mtu'),mtuInput);
  const advanced=h('details',{className:'vpn-advanced'},[
    node('summary',null,L('editor.advanced')),h('div',{className:'vpn-fields'},[slotField,mtuField]),wgAdvanced,proxyAdvanced,
    // The record as JSON: the text, then its two buttons in one row under it.
    h('div',{className:'vpn-subsection vpn-raw-profile'},[field(L('field.rawConfig'),rawConfig,L('editor.rawJSON.help'),true),actions([
    button(L('editor.readJSON'),async () => {rawConfig.value=JSON.stringify(M.profile(values(),original,records,selected()),null,2);rawDirty=false;},true),
    button(L('editor.applyJSON'),async () => {
      const value=JSON.parse(rawConfig.value);if(!value || typeof value!=='object' || Array.isArray(value))throw new Error(T('error.profileObject'));
      const keep=M.cores.includes(currentDriver) && value.driver===currentDriver && value.config_secret===original.config_secret;
      const draft=keep?{storedMode,mode:configMode.value,nodes:nodeNames,stored:storedNodes,selected:Number(nodeSelect.value),via:currentVia(),options:proxyOptions(),links:shareLinks.value,native:coreConfig.value,
        inbounds,storedInbounds,touched:inboundsTouched,overlay:overlayInput.value,overlayBytes,rules:ruleSetRules,rulesTouched:ruleSetsTouched,groups:formGroups}:null;
      fill(value);
      if(draft) {
        proxyForm({mode:draft.storedMode,nodes:draft.nodes,selected:draft.selected,via:draft.via,options:draft.options,inbounds:draft.storedInbounds,overlay_bytes:draft.overlayBytes,
          rule_sets:draft.rules,groups:draft.groups.map(name=>({name}))});
        configMode.value=draft.mode;shareLinks.value=draft.links;coreConfig.value=draft.native;storedNodes=draft.stored;
        inbounds=draft.inbounds;inboundsTouched=draft.touched;ruleSetsTouched=draft.rulesTouched;renderRuleRules();overlayInput.value=draft.overlay;renderLinks();renderInbounds();renderProxyMode();
      }
      dirty=true;say('editor.jsonApplied',null,'info');
    },true)])])
  ]);
  rawConfig.addEventListener('input',()=>{rawDirty=true;});
  async function save(apply) {
    if (rawDirty) throw new Error(T('error.rawDirty'));
    const key=selected(), fields=values(), listOf=read=>Array.isArray(read)?read:(read && read.records) || [];
    // A new outlet does not take the place of a stored one, nor its keys, and a
    // server keeps its clients: both may have changed on another page meanwhile.
    const known=editing && currentRole!=='server'?records:listOf(await F.data.list('profiles')), latest=known.find(r=>r.key===key);
    // The list then has the one to edit instead.
    const taken=async()=>{await reload().catch(()=>{});return new Error(T('error.outletTaken',{name:key}));};
    if (!editing && latest) throw await taken();
    // The clients change through their own actions: keep the ones saved last.
    if (currentRole==='server' && latest && M.role(latest.data)==='server') fields.server_peers=latest.data.peers || [];
    const profile=M.profile(fields,original,known,key), text=coreConfig.value.trim(), managed=M.cores.includes(currentDriver);
    if (managed && !profile.config_secret && (!editing || savedDriver!==currentDriver))
      profile.config_secret='core_'+currentDriver+'_'+key;
    const links=shareLinks.value.trim(), overlay=overlayInput.value.trim();
    let imported=null, listeners=null, yaml=false;
    if(managed && configMode.value==='links') {
      listeners=inboundsTouched?collectInbounds():null;
      if(overlay) {let parsed=null;try {parsed=JSON.parse(overlay);}catch(_){}if(!parsed || typeof parsed!=='object' || Array.isArray(parsed))throw new Error(T('error.overlayJSON'));}
      if(links)imported=S.create(currentDriver,links,nodeSelect.value,proxyOptions(),currentVia());
      else {
        const nodes=storedMode==='links' && storedNodes>0 && !clearLinks.checked, listening=(listeners || (storedMode==='links'?storedInbounds:[])).length>0;
        if(!nodes && !listening)throw new Error(T(currentRole==='service'?'error.serviceEmpty':'error.linksRequired'));
        proxyOptions();
      }
    } else if(managed) {
      if(text) {
        let json=true;
        try {const parsed=JSON.parse(text);if(!parsed || typeof parsed!=='object' || Array.isArray(parsed))json=false;}catch(_){json=false;}
        // Mihomo also reads YAML; the plugin checks it.
        if(!json && currentDriver!=='mihomo')throw new Error(T('error.coreJSON'));
        yaml=!json;
      }
      else if(storedMode!=='native')throw new Error(T('error.nativeRequired'));
    }
    // Validate every local field before writing any credential or draft.
    if (privateKey.value.trim() && !/^[A-Za-z0-9+/]{43}=$/.test(privateKey.value.trim())) throw new Error(T('error.privateKey'));
    peers.forEach(p=>{if(p.psk.value.trim() && !/^[A-Za-z0-9+/]{43}=$/.test(p.psk.value.trim()))throw new Error(T('error.psk'));});
    // Refused, what was typed stays to be corrected; closing the editor clears it.
    const wireguard=currentDriver==='wireguard' && currentRole==='exit';
    if (wireguard) {
      if (privateKey.value.trim()) await F.action('set_key',{key,value:privateKey.value.trim()});
      for (let i=0;i<peers.length;i++) if (peers[i].psk.value.trim()) await F.action('set_key',{key,name:profile.peers[i].preshared_key_secret,value:peers[i].psk.value.trim()});
    } else if(managed && configMode.value==='links') {
      const payload={key,...(profile.config_secret?{name:profile.config_secret}:{}),format:'links',driver:currentDriver,value:links,selected:Number(nodeSelect.value),via:currentVia(),options:proxyOptions()};
      if(listeners)payload.inbounds=listeners;
      if(ruleSetsTouched)payload.rule_sets=ruleSetRules.map(r=>Object.assign({file:r.file,target:r.target || 'DIRECT'},r.value?{value:r.value}:{},r.behavior?{behavior:r.behavior}:{}));
      if(overlay)payload.overlay=overlay;else if(clearOverlay.checked)payload.overlay='';
      if(!links && clearLinks.checked)payload.clear_links=true;
      const publics=inbounds.map(row=>({type:row.v.type,wg:row.v.wg.public.value,reality:row.v.tls.public.value}));
      await F.action('set_core_config',payload);
      // The host returns no result for an apply action: read the redacted form back.
      const form=(await F.action('core_form',{key})).result;
      if(form && form.mode==='links') {
        proxyForm(form);
        // A public key shown once at generation stays until the page closes.
        if (listeners) {inbounds.forEach((row,i)=>{const p=publics[i];if(p && p.type===row.v.type){row.v.wg.public.value=p.wg;row.v.tls.public.value=p.reality;}});renderInbounds();}
      }
      else {storedMode='links';if(imported){nodeOptions(S.metadata(imported).nodes,imported.selected,imported.via);storedNodes=nodeNames.length;}}
    } else if(managed && text) {await F.action('set_core_config',{key,...(profile.config_secret?{name:profile.config_secret}:{}),...(yaml?{driver:currentDriver}:{}),value:text});storedMode='native';}
    const write=editing?F.data.upsert('profiles',key,profile,{enabled:true}):F.data.create('profiles',profile,{key,enabled:true});
    const record=Object.assign({key,data:profile,enabled:true},await write.catch(async error=>{
      throw !editing && error.status===409 && /already exists/.test(F.errorText(error))?await taken():error;
    }));
    privateKey.value='';coreConfig.value='';shareLinks.value='';overlayInput.value='';
    // Known at once; what was asked for before it was stored is older.
    records=records.some(r=>r.key===key)?records.map(r=>r.key===key?record:r):[...records,record];shownRead=reads+1;
    // The rows are those of the stored peers now: each keeps its preshared key.
    peers.forEach((p,i)=>{p.psk.value='';if(wireguard){p.original=M.copy(profile.peers[i]);p.bound.forEach(put);}});
    original=M.copy(profile);editing=true;savedDriver=currentDriver;keyInput.readOnly=true;dirty=false;
    if (apply) {
      await applyOutlet(key);
      return;
    }
    say(currentRole==='server'?'save.serverDraft':'save.draftOnly');
    await reload();
  }
  // Typed credentials and the overlay never outlive the editor.
  function clearSecrets() {
    privateKey.value='';coreConfig.value='';shareLinks.value='';importConfig.value='';overlayInput.value='';peers.forEach(p=>{p.psk.value='';});
    inbounds=[];inboundsTouched=false;inboundList.replaceChildren();
  }
  const typeLock=setMessage(h('p',{className:'vpn-pending vpn-type-lock',attrs:{hidden:true}}),'editor.typeLocked');
  editor.append(
    h('div',{className:'vpn-heading'},[editorTitle,button(L('editor.close'),async () => {
      if(dirty && !await F.confirm({title:T('confirm.discard.title'),message:T('confirm.discard.message'),confirmText:T('confirm.discard.confirm'),cancelText:T('confirm.discard.cancel')}))return;
      closePanel();
    },true)]),types,roleRow,typeLock,
    h('div',{className:'vpn-fields'},[field(L('field.key'),keyInput,L('field.key.help'))]),
    driverSpecific,advanced,
    h('div',{className:'vpn-savebar'},[actions([tip(L('editor.saveHint')),writeButton(L('editor.saveDraft'),()=>save(false),true),writeButton(L('editor.saveApply'),()=>save(true))])])
  );
  editor.addEventListener('input',()=>{dirty=true;});
  const detailPanel=h('section',{className:F.classes.card+' vpn-panel vpn-details',attrs:{hidden:true}}), detailOutput=h('pre',{className:'vpn-raw'}), detailBody=h('div',{className:'vpn-detail-body'});
  const detailTitle=setMessage(h('h2'),'details.title');
  detailPanel.append(h('div',{className:'vpn-heading'},[detailTitle,button(L('details.close'),async()=>closePanel(),true)]),detailBody,detailOutput);
  function pill(text,tone) { return h('span',{className:F.classes.status,attrs:{'data-tone':tone},text}); }
  const healthPhases={unknown:['health.unknown','off'],checking:['health.checking','off'],healthy:['health.healthy','live'],unhealthy:['health.unhealthy','error'],stale:['health.stale','warn'],unavailable:['health.unavailable','off']};
  // Results carry a reason code; the runtime's own text is the fallback for unknown reasons.
  function healthMessage(result) {
    const key='health.reason.'+result.reason;
    return result.reason && Object.prototype.hasOwnProperty.call(I.messages['zh-CN'],key)?T(key,{code:result.status_code}):result.message;
  }
  // A refresh that comes due while nobody sees the page is made up for once
  // when it is shown again.
  const unseen=new Set();
  function later(refresh,ms) { return setTimeout(()=>{if(document.hidden)unseen.add(refresh);else refresh();},ms); }
  document.addEventListener('visibilitychange',()=>{if(document.hidden)return;const due=[...unseen];unseen.clear();due.forEach(refresh=>refresh());});
  const pollHealth=()=>{refreshHealth().catch(failed);};
  // A background poll stays quiet on failure; the next one or a reload reports it.
  const pollRuntime=()=>{refreshRuntime().catch(scheduleRuntime);};
  const pollStatus=()=>{reload().catch(failed);};
  const pollCore=()=>{refreshCore().catch(failed);};
  async function refreshHealth() {
    clearTimeout(healthPoll);
    const response=await F.action('health_status',{});
    healthStates={};((response.result || {}).items || []).forEach(value=>{healthStates[value.key]=value;});
    records.forEach(r=>fillState(r.key));renderKpis();
    const values=Object.values(healthStates), checking=values.some(v=>v.state==='checking');
    if(checking || values.some(v=>v.settings.enabled))healthPoll=later(pollHealth,checking?1000:5000);
    F.requestResize();
  }
  function statusError(status) {
    const info=errorInfo(status.error,status.error_code==='unknown'?'':status.error_code);
    // A stopped core's supervisor facts read better localized than as the English detail.
    if (status.error_code==='core_exited' && status.process) {info.detail='';info.facts=T('err.process',{code:status.process.exit_code,starts:status.process.starts});}
    return info;
  }
  const phases={applied:['phase.ready','live'],configured:['phase.ready','live'],starting:['phase.starting','off'],failed:['phase.failed','error'],error:['phase.error','error'],down:['phase.stopped','off'],deleted:['phase.stopped','off']};
  // The egress target the dataplane made of an applied exit (steering sends devices to it).
  const targetPhases={running:['target.running','live'],pending:['target.pending','warn'],down:['target.down','error']};
  // Runtime facts come from inspect: counters, handshakes and the core process.
  // Rates are fractions of a second's bytes: whole bytes, one decimal above.
  function bytes(value) {
    const n=Math.max(0,Number(value) || 0), units=['B','KiB','MiB','GiB','TiB'];
    let i=0, v=n;
    while (v>=1024 && i<units.length-1) {v/=1024;i++;}
    return (i?v.toFixed(1):String(Math.round(v)))+' '+units[i];
  }
  function ago(ms) {
    const seconds=Math.round((Date.now()-ms)/1000), format=new Intl.RelativeTimeFormat(I.locale(),{numeric:'auto'});
    if (seconds<60) return format.format(-Math.max(seconds,0),'second');
    if (seconds<3600) return format.format(-Math.round(seconds/60),'minute');
    if (seconds<86400) return format.format(-Math.round(seconds/3600),'hour');
    return format.format(-Math.round(seconds/86400),'day');
  }
  function when(ms) {
    if (!ms) return node('span','',T('list.never'));
    return h('time',{attrs:{datetime:new Date(ms).toISOString(),title:new Date(ms).toLocaleString(I.locale())},text:ago(ms)});
  }
  function mono(text) { return h('span',{className:F.classes.mono,text:text == null || text === '' ? '—' : String(text)}); }
  // F.table turns every cell into text; mark address-like columns after the fact.
  // A column of free text (remarks, node names) wraps instead of pushing the figures out of view.
  function wrapFirst(table,more) { table.querySelectorAll('tbody tr').forEach(row=>[0,...(more || [])].forEach(c=>row.cells[c] && row.cells[c].classList.add(F.classes.cellWrap || 'veer-cell-wrap')));return h('div',{},[table]); }
  function monoColumns(table,columns) { table.querySelectorAll('tbody tr').forEach(row=>columns.forEach(c=>row.cells[c] && row.cells[c].classList.add(F.classes.mono))); return table; }
  // An upstream that is another applied exit's WAN boundary also names that exit.
  function upstreamCell(name) {
    const front=Object.keys(statuses).find(k=>statuses[k] && statuses[k].phase==='applied' && statuses[k].local_interface===name);
    return front?h('span',{},[mono(name),node('span','vpn-upstream-exit',' · '+T('list.upstreamExit',{key:front}))]):mono(name);
  }
  function handshake(view) {
    const times=(view && view.peers || []).map(p=>p.latest_handshake).filter(Boolean);
    return times.length?Math.max(...times)*1000:0;
  }
  function pathText(view) {
    return [T(view.boundary_gso?'list.gsoOn':'list.gsoOff'),T(view.handoff_mode==='direct'?'list.boundaryDirect':'list.boundaryVeth'),T(view.dataplane==='kfuncs'?'list.dataplaneKfuncs':'list.dataplaneBpf')].join(' · ');
  }
  function coreText(proc) {
    if (!proc) return '—';
    const state=T(['running','starting','restarting','stopped','exited','failed'].includes(proc.state)?'process.'+proc.state:'process.unknown');
    return proc.state==='running' && proc.started_at?T('list.coreSince',{state,since:ago(proc.started_at)}):state;
  }
  function pending(record,status) {
    // Status carries the profile revision of the last explicit apply.
    return !!(status.profile_revision && record.revision && record.revision>status.profile_revision);
  }
  function factsText(view,profile) {
    if (!view || !view.driver) return '';
    const parts=[];
    if (view.traffic) parts.push(T('list.traffic',{tx:bytes(view.traffic.tx_bytes),rx:bytes(view.traffic.rx_bytes)}));
    if (M.cores.includes(profile.driver)) parts.push(coreText(view.process));
    if (M.role(profile)==='exit') parts.push(pathText(view));
    return parts.join(' · ');
  }
  // An exit's egress target and its last health check: two cells of the facts above them, each a
  // state and what it measured. A running exit always has both, so neither moves the other.
  function fillState(key,card) {
    const slot=cardSlot(card || cardOf(key));
    if (!slot || !slot.target) return;
    const t=targetFor(key), health=healthStates[key], live=['applied','configured','starting'].includes((statuses[key] || {}).phase);
    const shown=live || !!t || !!health && !['unknown','unavailable'].includes(health.state);
    slot.target.hidden=slot.health.hidden=!shown;
    if (!shown) return;
    const show=(cell,phase,detail,error)=>redraw(cell.lastChild,phase?pill(T(phase[0]),phase[1]):node('span','','—'),
      detail?node('span','vpn-state-detail',detail):null,error?node('span','vpn-state-error',error):null);
    if (t) {
      // While the kernel cannot hand TCP to the core, it goes through the TUN.
      const tcp=t.status==='running' && t.tcp_listener, parts=[t.active_flows!=null?T('target.flows',{count:t.active_flows}):''];
      if (tcp && tcp.status==='running') parts.push(T('target.kernelTCP',{count:tcp.active_connections || 0}));
      show(slot.target,targetPhases[t.status] || ['target.unknown','off'],parts.filter(Boolean).join(' · '),
        (t.error?T('err.detail',{text:t.error}):'') || (tcp && tcp.status==='down'?T('target.kernelTCP.down',{error:tcp.error || ''}):''));
    }
    else show(slot.target);
    if (!health) {show(slot.health);return;}
    const result=health.result;
    let detail='', error='';
    if (result && ['healthy','unhealthy'].includes(health.state)) detail=result.latency_ms+' ms · '+new Date(result.checked_at).toLocaleTimeString(I.locale());
    if (result && health.state==='unhealthy') error=healthMessage(result)+(result.consecutive_failures>1?' · '+T('health.failures',{count:result.consecutive_failures}):'');
    show(slot.health,healthPhases[health.state] || healthPhases.unknown,detail,error);
  }
  function fillRuntime(key,card) {
    const slot=cardSlot(card || cardOf(key)), record=records.find(r=>r.key===key);
    if (!slot || !record) return;
    const view=runtime[key], text=factsText(view,record.data);
    setText(slot.facts,text);slot.facts.hidden=!text;
    if (slot.handshake) redraw(slot.handshake,view && view.peers?when(handshake(view)):node('span','','—'));
    if (slot.path) setText(slot.path,view && view.driver?pathText(view):'—');
    // inspect names the live node of a core with strategy groups.
    if (slot.node && view && view.node) setText(slot.node,nodeText(view.node));
  }
  function targetFor(key) {
    const exit=((steering || {}).exits || []).find(e=>e.key===key);
    return targets.find(t=>t.record_key===key || (exit && t.egress_id===exit.egress_id && !t.record_key));
  }
  function fillTargets() { records.forEach(r=>fillState(r.key));renderKpis(); }
  // Egress targets of the applied exits; a page without the steering actions shows none.
  async function refreshTargets() {
    const live=records.some(r=>M.role(r.data)==='exit' && statuses[r.key] && ['applied','configured'].includes(statuses[r.key].phase));
    if (live) {
      try {
        const r=(await F.action('steering_get',{})).result || {};
        steering={...(steering || {}),...r};targets=Array.isArray(r.targets)?r.targets:[];
      } catch (_) { targets=[]; }
    } else targets=[];
    fillTargets();
  }
  async function refreshRuntime() {
    clearTimeout(runtimePoll);
    const live=records.filter(r=>{const s=statuses[r.key];return s && ['applied','configured','starting','failed','error'].includes(s.phase);});
    const views=await Promise.all(live.map(r=>F.action('inspect',{key:r.key}).then(v=>[r.key,v.result || v]).catch(()=>[r.key,null])));
    runtime={};views.forEach(([key,view])=>{if(view)runtime[key]=view;});
    records.forEach(r=>fillRuntime(r.key));renderKpis();F.requestResize();
    // An older host rebuilds the panel: not under the focus.
    if (detailKey && runtime[detailKey] && (F.patch || !detailPanel.contains(document.activeElement))) renderDetails(detailKey);
    // Counters and handshakes age: refresh while the page is open.
    if (live.length) scheduleRuntime();
  }
  function scheduleRuntime() {
    clearTimeout(runtimePoll);
    runtimePoll=later(pollRuntime,15000);
  }
  const nodeText=n=>M.nodeLabel(n,T);
  function detailRows(rows) {
    return h('dl',{className:'vpn-metadata vpn-detail-facts'},rows.map(pair=>h('div',{},[node('dt','',pair[0]),h('dd',{},[pair[1] instanceof Node?pair[1]:mono(pair[1])])])));
  }
  function renderDetails(key) {
    const record=records.find(r=>r.key===key), kind=M.role(record && record.data);
    if (kind==='server') return renderClients(key);
    const view=runtime[key] || {}, status=statuses[key] || {}, wg=view.driver==='wireguard';
    if (kind==='service') {
      const proc=view.process || {};
      redraw(detailBody,detailRows([[T('details.core'),node('span','',coreText(view.process))],[T('details.pid'),proc.pid || '—'],[T('details.starts'),String(proc.starts || 0)],
        [T('field.upstream'),view.upstream_interface || T('list.hostRoutes')],[T('field.controller'),node('span','',T(view.controller?'list.on':'list.off'))]]));
      return;
    }
    const rows=[[T('details.tunnel'),view.interface],[T('list.interface'),view.local_interface],[T('details.wanID'),view.wan_id],[T('details.path'),node('span','',view.driver?pathText(view):'—')]];
    if (view.traffic) rows.push([T('details.traffic'),node('span','',T('list.traffic',{tx:bytes(view.traffic.tx_bytes),rx:bytes(view.traffic.rx_bytes)}))]);
    if (wg) rows.push([T('details.publicKey'),view.public_key]);
    if (view.process) rows.push([T('details.core'),node('span','',coreText(view.process))],[T('details.pid'),view.process.pid || '—'],[T('details.starts'),String(view.process.starts || 0)]);
    if (view.node) rows.push([T('list.node'),nodeText(view.node)]);
    if (status.egress_nat_source_ip) rows.push([T('details.assign'),node('span',F.classes.mono,T('details.assignValue',{interface:status.egress_nat_interface || view.local_interface,source:status.egress_nat_source_ip}))]);
    const parts=[detailRows(rows)];
    if (wg && (view.peers || []).length) {
      // The host table takes text; mark the address-like columns and give times their absolute value.
      const table=F.table([T('details.peer'),T('peer.endpoint'),T('list.handshake'),T('details.received'),T('details.sent')],
        view.peers.map(p=>[p.public_key.slice(0,10)+'…',p.endpoint,p.latest_handshake?ago(p.latest_handshake*1000):T('list.never'),bytes(p.rx_bytes),bytes(p.tx_bytes)]));
      table.querySelectorAll('tbody tr').forEach((row,i)=>{
        [0,1,3,4].forEach(c=>row.cells[c].classList.add(F.classes.mono));
        // A long host name takes a second line rather than push the figures out of view.
        row.cells[1].classList.add(F.classes.cellWrap || 'veer-cell-wrap');
        row.cells[0].title=view.peers[i].public_key;
        if (view.peers[i].latest_handshake) row.cells[2].title=new Date(view.peers[i].latest_handshake*1000).toLocaleString(I.locale());
      });
      parts.push(node('h3','vpn-section-title veer-section-title',T('details.peers')),table);
    }
    redraw(detailBody,...parts);
  }

  // Clients of a WireGuard server: added, configured (text and QR code) and removed by their own actions.
  const clientName=input(L('clients.name'),''), clientKey=input(L('clients.publicKey'),''), clientConfig=h('div',{className:'vpn-client-config',attrs:{hidden:true}});
  clientKey.classList.add(F.classes.mono);bind(clientKey,'placeholder',L('clients.publicKey.placeholder'));
  // The panel: the facts and the clients are drawn again by the poll, the form between them stays.
  let clientsView=null;
  // The profile is stored before it is applied: the clients are read again also
  // when that fails, or the next save would put the earlier ones back.
  async function peerChange(key,action) {
    try {await reloadAfter(action);} catch (error) {renderClients(key);throw error;}
  }
  function addClientButton(key) {
    return writeButton(T('clients.add'),async()=>{
      const payload={key}, name=clientName.value.trim(), publicKey=clientKey.value.trim();
      if (name) payload.name=name;
      if (publicKey) payload.public_key=publicKey;
      // The host returns no result for an apply action: the new client is
      // the peer the reloaded profile has and the old one did not.
      const peersOf=()=>{const r=records.find(x=>x.key===key);return r && r.data && Array.isArray(r.data.peers)?r.data.peers:[];};
      const before=new Set(peersOf().map(p=>p.public_key)), 
        // Another page may have added one as well; the last one is the newest.
        addedPeer=()=>peersOf().filter(p=>!before.has(p.public_key) && (publicKey?p.public_key===publicKey:!name || p.name===name)).pop();
      // Once the client is stored, adding it again would make a second one.
      const clear=()=>{clientName.value='';clientKey.value='';};
      try {await peerChange(key,F.action('wg_peer_add',payload).then(clear));}
      catch (error) {if (addedPeer()) clear();throw error;}
      const added=addedPeer() || {}, peer={name:added.name,public_key:added.public_key,has_key:!!added.key_secret};
      say('clients.added',{name:peer.name || name});
      // A generated key pair can be imported at once when the server runs.
      if (peer.has_key && statuses[key] && statuses[key].phase==='applied') await showClientConfig(key,peer.public_key);
      renderClients(key);
    });
  }
  function renderClients(key) {
    const record=records.find(r=>r.key===key), data=record?record.data:{}, view=runtime[key] || {};
    const live=new Map((view.peers || []).map(p=>[p.public_key,p]));
    const rows=[[T('details.tunnel'),view.interface || 'vwg'+key],[T('field.serverPort'),data.listen_port],[T('field.serverAddresses'),(data.addresses || []).join(', ')],
      [T('field.endpointHost'),data.endpoint_host || node('span','',T('clients.endpointUnset'))],[T('details.publicKey'),view.public_key || node('span','',T('clients.keyOnApply'))]];
    if (view.traffic) rows.push([T('details.traffic'),node('span','',T('list.traffic',{tx:bytes(view.traffic.tx_bytes),rx:bytes(view.traffic.rx_bytes)}))]);
    const fresh=!clientsView || clientsView.key!==key || clientsView.locale!==I.locale() || !detailBody.contains(clientsView.facts);
    if (fresh) {
      clientsView={key,locale:I.locale(),facts:h('div'),clients:h('div')};
      refill(detailBody,clientsView.facts,node('h3','vpn-section-title veer-section-title',T('clients.title')),
        h('div',{className:'vpn-fields'},[field(T('clients.name'),clientName,T('clients.name.help')),field(T('clients.publicKey'),clientKey,T('clients.publicKey.help'))]),actions([addClientButton(key)]),
        clientsView.clients,clientConfig);
    }
    const clients=(data.peers || []).map(p=>{
      const rp=live.get(p.public_key) || {};
      const forget=p.key_secret?writeButton(T('clients.forget'),async()=>{
        if (!await F.confirm({title:T('clients.forget.title',{name:p.name}),message:T('clients.forget.message'),confirmText:T('clients.forget'),cancelText:T('action.cancel'),danger:true})) return;
        await peerChange(key,F.action('wg_peer_forget_key',{key,public_key:p.public_key}));
        if (shownConfig && shownConfig.public_key===p.public_key) shownConfig=null;
        renderClients(key);
      },true):null;
      const remove=danger(writeButton(T('clients.remove'),async()=>{
        if (!await F.confirm({title:T('clients.remove.title',{name:p.name}),message:T('clients.remove.message'),confirmText:T('clients.remove'),cancelText:T('action.cancel'),danger:true})) return;
        await peerChange(key,F.action('wg_peer_remove',{key,public_key:p.public_key}));
        if (shownConfig && shownConfig.public_key===p.public_key) shownConfig=null;
        renderClients(key);say('clients.removed',{name:p.name});
      },true));
      const row=h('div',{className:'vpn-client'},[
        h('div',{className:'vpn-client-main'},[node('strong','',p.name || '—'),mono((p.allowed_ips || []).join(', ')),node('span','vpn-caption',T(p.key_secret?'clients.keyKept':'clients.keyClient'))]),
        h('div',{className:'vpn-client-facts'},[node('span','vpn-caption',T('list.handshake')),rp.latest_handshake?when(rp.latest_handshake*1000):node('span','',T('list.never')),
          rp.endpoint?mono(rp.endpoint):null,rp.rx_bytes!=null?node('span','vpn-caption',T('list.traffic',{tx:bytes(rp.tx_bytes),rx:bytes(rp.rx_bytes)})):null]),
        actions([button(T('clients.config'),()=>showClientConfig(key,p.public_key),true),forget,remove])
      ]);
      row.patchKey=p.public_key;
      return row;
    });
    redraw(clientsView.facts,detailRows(rows));
    redraw(clientsView.clients,clients.length?h('div',{className:'vpn-clients'},clients):node('p','vpn-subtle',T('clients.empty')));
    if (fresh || !shownConfig || shownConfig.key!==key) renderClientConfig();
  }
  async function showClientConfig(key,publicKey) {
    const response=await F.action('wg_peer_config',{key,public_key:publicKey});
    shownConfig={key,public_key:publicKey,...(response && response.result || {})};
    renderClientConfig();reveal(clientConfig);
  }
  function qrElement(text) {
    const ns='http://www.w3.org/2000/svg', q=Q.encode(text), n=q.size+8, svg=document.createElementNS(ns,'svg'), make=(tag,attrs)=>{
      const el=document.createElementNS(ns,tag);Object.keys(attrs).forEach(k=>el.setAttribute(k,String(attrs[k])));return el;
    };
    [['viewBox','0 0 '+n+' '+n],['class','vpn-qr'],['role','img'],['aria-label',T('clients.qr')],['shape-rendering','crispEdges']].forEach(([k,v])=>svg.setAttribute(k,v));
    svg.append(make('rect',{width:n,height:n,fill:'#fff'}),make('path',{d:Q.path(q.modules),fill:'#000'}));
    return svg;
  }
  function renderClientConfig() {
    const c=shownConfig && shownConfig.key===detailKey?shownConfig:null;
    clientConfig.hidden=!c;
    if (!c) {clientConfig.replaceChildren();return;}
    const noEndpoint=/^# Endpoint/m.test(c.config || '');
    refill(clientConfig,
      h('div',{className:'vpn-heading'},[node('h3','vpn-section-title veer-section-title',T('clients.configTitle',{name:c.name || ''})),button(T('clients.hide'),async()=>{shownConfig=null;renderClientConfig();},true)]),
      c.has_private_key?node('p','vpn-pending',T('clients.secretWarning')):node('p','vpn-field-help',T('clients.noPrivateKey')),
      noEndpoint?node('p','vpn-field-help',T('clients.endpointHint')):null,
      h('div',{className:'vpn-client-config-body'},[qrElement(c.config || ''),h('pre',{className:'vpn-raw',text:c.config || ''})]));
    F.requestResize();
  }
  function stopLogsPoll() { clearInterval(logsPoll); logsPoll=null; }
  // Cutting the front of a log moves every line of it and drops what is selected: in large steps, and
  // not while a person has text of it selected.
  const LOG_KEEP=32000, LOG_CUT=48000, LOG_CUT_HELD=200000;
  function logHeld() {
    const selection=getSelection();
    return !!logsNodes && !!selection && !selection.isCollapsed && [logsNodes.stdoutPre,logsNodes.stderrPre].some(el=>el.contains(selection.anchorNode));
  }
  function clipLogBuf(s) { return s.length>(logHeld()?LOG_CUT_HELD:LOG_CUT)?s.slice(s.length-LOG_KEEP):s; }
  function filterLogText(s) {
    const q=logsFilter.trim().toLowerCase();
    if (!q) return s;
    return String(s || '').split('\n').filter(l=>l.toLowerCase().includes(q)).join('\n');
  }
  function updateLogsDom() {
    if (!logsNodes) return;
    redraw(logsNodes.stdoutPre,document.createTextNode(filterLogText(logsStdout) || T('logs.empty')));
    redraw(logsNodes.stderrPre,document.createTextNode(filterLogText(logsStderr) || T('logs.empty')));
  }
  function applyLogsChunk(data, fullReset) {
    const out=String(data && data.stdout || ''), err=String(data && data.stderr || '');
    if (fullReset || data.reset || !logsCursor) {
      logsStdout=clipLogBuf(out);
      logsStderr=clipLogBuf(err);
    } else {
      if (out) logsStdout=clipLogBuf(logsStdout+out);
      if (err) logsStderr=clipLogBuf(logsStderr+err);
    }
    if (data && data.next) logsCursor=String(data.next);
    updateLogsDom();
  }
  async function fetchLogsIncremental(key, fullReset) {
    const payload=fullReset || !logsCursor?{key}:{key,since:logsCursor};
    const value=await F.action('core_logs',payload);
    if (logsKey!==key) return;
    applyLogsChunk(value && value.result || value || {}, fullReset);
  }
  function renderLogsView(key, data) {
    logsCursor='';logsStdout='';logsStderr='';
    const filterInput=h('input',{className:F.classes.input,attrs:{type:'text',value:logsFilter,placeholder:T('logs.filter')}});
    const autoBox=checkbox(T('logs.autoRefresh'));autoBox.checked=logsAuto;
    const stdoutPre=h('pre',{className:'vpn-logs-pre veer-mono'});
    const stderrPre=h('pre',{className:'vpn-logs-pre veer-mono'});
    logsNodes={stdoutPre,stderrPre};
    applyLogsChunk(data, true);
    filterInput.addEventListener('input',()=>{
      logsFilter=filterInput.value;
      updateLogsDom();
    });
    autoBox.addEventListener('change',()=>{
      logsAuto=autoBox.checked;stopLogsPoll();
      if (logsAuto && logsKey) logsPoll=setInterval(()=>{ if (document.visibilityState!=='hidden' && !detailPanel.hidden && logsKey) fetchLogsIncremental(logsKey,false).catch(()=>{}); },1000);
    });
    detailOutput.hidden=true;detailOutput.textContent='';
    refill(detailBody,h('div',{className:'vpn-logs-box'},[
      h('div',{className:'vpn-api-toolbar'},[filterInput,checkField(T('logs.autoRefresh'),autoBox),button(T('api.refresh'),()=>fetchLogsIncremental(key,false),true)]),
      node('h4','vpn-section-title veer-section-title',T('logs.stderr')),stderrPre,
      node('h4','vpn-section-title veer-section-title',T('logs.stdout')),stdoutPre
    ]));
    F.requestResize();
  }
  async function showDetails(key,logs) {
    const kind=logs?'logs':'details';
    if (panelKind===kind && panelFor===key) {closePanel();return;}
    const seq=await switchPanel(kind,key);
    if (!seq) return;
    let value;
    try {value=await F.action(logs?'core_logs':'inspect',{key});}
    catch (error) {if(seq===panelSeq)closePanel();throw error;}
    if (seq!==panelSeq) return;
    const record=records.find(r=>r.key===key);
    setMessage(detailTitle,logs?'details.logs':M.role(record && record.data)==='server'?'details.clients':'details.runtime',{key});
    if (detailKey!==key) shownConfig=null;
    if (logs) {
      stopLogsPoll();detailKey='';logsKey=key;
      renderLogsView(key, value && value.result || value || {});
      if (logsAuto) logsPoll=setInterval(()=>{ if (document.visibilityState!=='hidden' && !detailPanel.hidden && logsKey) fetchLogsIncremental(logsKey,false).catch(()=>{}); },1000);
    } else {
      stopLogsPoll();logsKey='';logsCursor='';logsNodes=null;detailKey=key;runtime[key]=value.result || value;detailOutput.hidden=true;detailOutput.textContent='';renderDetails(key);
    }
    placePanel();
    reveal(detailPanel);
  }

  // The core's control API (Mihomo, sing-box): reads and delay tests go
  // through core_api, changes through core_api_call. Never shows the secret.
  // Each part (toolbar, groups, connections, rules) has its own container:
  // the connection refresh rebuilds only the connection list, so an open
  // select, the filter and the timeout field keep their state. The plugin
  // pages the core's lists (filter, sort, limit) to fit one answer.
  const apiPanel=h('section',{className:F.classes.card+' vpn-panel vpn-api',attrs:{hidden:true}}), apiBody=h('div',{className:'vpn-detail-body'});
  const apiTitle=setMessage(h('h2'),'api.title',{key:''}), delayURL='https://www.gstatic.com/generate_204';
  // A refresh every 2 s; each failure in a row doubles the wait (at most
  // 60 s), and after 6 the refresh pauses until the user resumes it.
  const API_POLL_MS=2000, API_POLL_MAX_MS=60000, API_POLL_PAUSE_AFTER=6, API_CONN_LIMIT=50, API_RULE_LIMIT=100, API_CHIPS=64;
  let apiView=null, apiPollFailures=0, apiPollPaused=false, apiSort='traffic', apiFilterTimer=0, apiConnSeq=0, apiRuleSeq=0;
  const apiPollWait=() => Math.min(API_POLL_MAX_MS,API_POLL_MS*2**apiPollFailures);
  function stopApiPoll() { clearTimeout(apiPoll); unseen.delete(pollApiOnce); apiPoll=null; }
  function scheduleApiPoll() {
    stopApiPoll();
    if (!apiAuto || apiPollPaused || !apiState || apiPanel.hidden) return;
    apiPoll=later(pollApiOnce,apiPollWait());
  }
  async function pollApiOnce() {
    apiPoll=null;
    const key=apiState && apiState.key;
    if (!key || apiPanel.hidden) return;
    const ok=await refreshApiConnections(key,true).catch(()=>false);
    if (!apiState || apiState.key!==key) return;
    if (ok) apiPollFailures=0;
    else if (++apiPollFailures>=API_POLL_PAUSE_AFTER) apiPollPaused=true;
    renderApiPollNote();
    scheduleApiPoll();
  }
  function startApiPoll() { apiPollFailures=0;apiPollPaused=false;renderApiPollNote();scheduleApiPoll(); }
  function resumeApiPoll() { apiPollFailures=0;apiPollPaused=false;stopApiPoll();renderApiPollNote();pollApiOnce(); }
  apiPanel.append(h('div',{className:'vpn-heading'},[apiTitle,actions([button(L('api.refresh'),async()=>{await loadApi(apiState.key,panelSeq);startApiPoll();},true),
    button(L('api.close'),async()=>closePanel(),true)])]),apiBody);
  async function coreApi(key,method,path,extra) {
    const response=await F.action(method==='GET'?'core_api':'core_api_call',{key,method,path,...(extra || {})}), r=response && response.result || {};
    if (r.status>=400) throw new Error(T('api.status',{status:r.status}));
    return r;
  }
  const settle=promise=>promise.then(value=>({value}),error=>({error:F.errorText(error)}));
  // A button for a read (a delay test): it does not lock the page meanwhile.
  function readButton(text,task) { return bind(F.button('',()=>{task().catch(failed);},true),'text',text); }
  const apiFailed=text=>errorView(errorInfo(text));
  const apiTimeout=() => Math.min(10000,Math.max(1000,Number(apiDelayTimeout) || 5000));
  const fmtDelay=val=>val==null?'':val>0?Math.round(val)+' ms':T('api.delayFailed');
  const connPage=() => ({limit:API_CONN_LIMIT,filter:apiFilter.trim(),sort:apiSort});
  const rulePage=() => ({limit:API_RULE_LIMIT,filter:apiFilter.trim()});
  // Groups: Mihomo lists them at /group; others answer from /proxies, which
  // the plugin cuts down to the groups.
  async function apiGroups(key) {
    const listed=await coreApi(key,'GET',['group']).catch(()=>null), data=listed && !listed.truncated && listed.data;
    if (data && Array.isArray(data.proxies)) return data.proxies.filter(g=>g && Array.isArray(g.all));
    const all=await coreApi(key,'GET',['proxies'],{groups_only:true});
    if (all.truncated) throw new Error(T('api.tooLarge'));
    return Object.values((all.data || {}).proxies || {}).filter(g=>g && Array.isArray(g.all));
  }
  // Returns false when the core did not answer; a stale answer counts as one. A failed background
  // refresh leaves the last list where it is, with the reason above it.
  async function refreshApiConnections(key,background) {
    if (!apiState || apiState.key!==key) return false;
    const seq=++apiConnSeq, prev=apiState.connections && apiState.connections.value && apiState.connections.value.data, prevAt=apiState.connAt || 0;
    const connections=await settle(coreApi(key,'GET',['connections'],connPage()));
    if (!apiState || apiState.key!==key || seq!==apiConnSeq) return true;
    const nowAt=Date.now();
    if (prev && prevAt && nowAt>prevAt && !connections.error) {
      const prevMap=new Map((Array.isArray(prev.connections)?prev.connections:[]).map(c=>[String(c.id),c]));
      apiConnPrev={dt:(nowAt-prevAt)/1000, upTotal:Number(prev.uploadTotal || 0), downTotal:Number(prev.downloadTotal || 0), map:prevMap};
    }
    const kept=background && connections.error && apiState.connections && apiState.connections.value;
    apiState.connFailed=kept?connections.error:'';
    if (kept) {renderApiConnections();return false;}
    apiState.connections=connections;
    if (!connections.error) apiState.connAt=nowAt;
    renderApiConnections();
    return !connections.error;
  }
  async function refreshApiRules(key) {
    if (!apiState || apiState.key!==key) return;
    const seq=++apiRuleSeq, rules=await settle(coreApi(key,'GET',['rules'],rulePage()));
    if (!apiState || apiState.key!==key || seq!==apiRuleSeq) return;
    apiState.rules=rules;renderApiRules();
  }
  async function reloadApiGroups(key) {
    const groups=await settle(apiGroups(key));
    if (!apiState || apiState.key!==key) return;
    apiState.groups=groups;renderApiGroups();
  }
  function apiFilterChanged(value) {
    apiFilter=value;clearTimeout(apiFilterTimer);
    apiFilterTimer=setTimeout(()=>{
      if (!apiState) return;
      const key=apiState.key;
      refreshApiConnections(key).catch(()=>{});refreshApiRules(key).catch(()=>{});
    },300);
  }
  async function openApi(key) {
    if (panelKind==='api' && panelFor===key) {closePanel();return;}
    const seq=await switchPanel('api',key);
    if (!seq) return;
    try {await loadApi(key,seq);}
    catch (error) {if(seq===panelSeq)closePanel();throw error;}
    if (seq!==panelSeq) return;
    placePanel();startApiPoll();
    reveal(apiPanel);
  }
  async function loadApi(key,seq) {
    const [version,groups,connections,rules]=await Promise.all([
      settle(coreApi(key,'GET',['version'])),
      settle(apiGroups(key)),
      settle(coreApi(key,'GET',['connections'],connPage())),
      settle(coreApi(key,'GET',['rules'],rulePage()))
    ]);
    if (seq!==panelSeq) return;
    const same=!!(apiState && apiState.key===key);
    apiState={key,version,groups,connections,rules,connAt:Date.now(),delays:same?apiState.delays:{},picked:same?apiState.picked:{},testingGroup:same?apiState.testingGroup:''};
    if (!same) apiConnPrev=null;
    ++apiConnSeq;++apiRuleSeq;
    setMessage(apiTitle,'api.title',{key});
    // A refresh keeps the toolbar (and what is typed in it).
    if (same && apiView) {renderApiVersion();renderApiGroups();renderApiConnections();renderApiRules();}
    else renderApi();
  }
  function delayTone(ms) {
    if (typeof ms!=='number' || ms<=0) return 'error';
    return ms<150?'ok':ms<400?'warn':'error';
  }
  async function testNode(key,name) {
    try {
      const r=await coreApi(key,'GET',['proxies',name,'delay'],{query:{url:delayURL,timeout:apiTimeout()}});
      return r.data && typeof r.data.delay==='number'?r.data.delay:0;
    } catch (_) {return 0;}
  }
  // A delay result updates its chip and label in place.
  function apiSetDelay(group,name,ms) {
    if (!apiState) return;
    apiState.delays[group+'\n'+name]=ms;
    const refs=apiView && apiView.groupRefs.get(group);
    if (!refs) return;
    const span=refs.chips.get(name);
    if (span) {span.textContent=fmtDelay(ms);span.dataset.tone=delayTone(ms);span.hidden=false;}
    if (refs.delay && refs.shown()===name) refs.delay.textContent=fmtDelay(ms);
  }
  function markTesting(state,group,on) {
    state.testingGroup=on?group:'';
    const refs=apiState===state && apiView && apiView.groupRefs.get(group);
    if (refs) {refs.testAll.textContent=T(on?'api.testing':'api.testGroup');refs.testAll.disabled=on;}
  }
  async function batchDelayTest(key,group) {
    const state=apiState;
    if (!state || state.key!==key || state.testingGroup===group.name) return;
    markTesting(state,group.name,true);
    const timeout=apiTimeout();
    try {
      const bulk=await coreApi(key,'GET',['group',group.name,'delay'],{query:{url:delayURL,timeout}}).catch(()=>null);
      if (bulk && bulk.data && typeof bulk.data==='object' && !Array.isArray(bulk.data) && Object.keys(bulk.data).length) {
        group.all.forEach(name=>{
          const ms=bulk.data[name];
          if (apiState===state) apiSetDelay(group.name,name,typeof ms==='number' && ms>0?ms:0);
        });
      } else {
        // Fallback: bounded concurrency (8) per-node delay test.
        const queue=group.all.slice();
        const workers=Array.from({length:Math.min(8,queue.length)},async()=>{
          while (queue.length) {
            const name=queue.shift(), ms=await testNode(key,name);
            if (apiState===state) apiSetDelay(group.name,name,ms);
          }
        });
        await Promise.all(workers);
      }
    } finally {
      markTesting(state,group.name,false);
    }
  }
  async function switchNode(key,group,name) {
    await coreApi(key,'PUT',['proxies',group],{body:{name}});
    if (apiState) delete apiState.picked[group];
    say('api.switched',{group,node:name});await reloadApiGroups(key);
    // The card names the node the core uses now: read it again at once.
    refreshRuntime().catch(()=>{});
  }
  // A Selector is switched by hand; any other group (URLTest, Fallback,
  // LoadBalance...) is the core's own choice: no select, no switch, chips
  // that are not buttons, and an explicit test of its current node.
  function apiGroup(key,g) {
    const selector=/^selector$/i.test(g.type || ''), delays=apiState.delays, refs={chips:new Map(),delay:null,shown:()=>g.now || '',testAll:null};
    const mode=node('span','vpn-api-mode',T(selector?'api.mode.manual':'api.mode.auto'));
    mode.dataset.mode=selector?'manual':'auto';
    const head=h('div',{className:'vpn-api-name'},[h('div',{className:'vpn-api-title'},[node('strong','',g.name),mode]),
      node('span','vpn-caption',[g.type,g.now?T('api.current',{node:g.now}):''].filter(Boolean).join(' · '))]);
    const testing=apiState.testingGroup===g.name;
    const testAll=readButton(testing?T('api.testing'):T('api.testGroup'),()=>batchDelayTest(key,g));
    testAll.disabled=testing;refs.testAll=testAll;
    let control, buttons;
    if (selector) {
      const select=h('select',{className:F.classes.input},g.all.map(name=>h('option',{attrs:{value:name},text:name})));
      const picked=apiState.picked[g.name];
      select.value=picked && g.all.includes(picked)?picked:g.now || g.all[0] || '';
      select.setAttribute('aria-label',T('api.node',{group:g.name}));
      refs.shown=()=>select.value;
      const delay=node('span','vpn-api-delay',fmtDelay(delays[g.name+'\n'+select.value]));refs.delay=delay;
      select.addEventListener('change',()=>{apiState.picked[g.name]=select.value;delay.textContent=fmtDelay(apiState.delays[g.name+'\n'+select.value]);});
      const change=writeButton(T('api.switch'),()=>switchNode(key,g.name,select.value),true);
      const testOne=readButton(T('api.delay'),async()=>{const name=select.value;apiSetDelay(g.name,name,await testNode(key,name));});
      control=[select,delay];buttons=[testOne,testAll,change];
    } else {
      const delay=node('span','vpn-api-delay',fmtDelay(delays[g.name+'\n'+(g.now || '')]));refs.delay=delay;
      const current=h('div',{className:'vpn-api-auto'},[node('span','',g.now?T('api.autoNow',{node:g.now}):T('api.autoNone')),tip(T('api.autoHint'))]);
      const testNow=readButton(T('api.delayCurrent'),async()=>{if(g.now)apiSetDelay(g.name,g.now,await testNode(key,g.now));});
      testNow.hidden=!g.now;
      control=[current,delay];buttons=[testNow,testAll];
    }
    const chips=h('div',{className:'vpn-api-chips'},g.all.slice(0,API_CHIPS).map(name=>{
      const d=delays[g.name+'\n'+name], delaySpan=h('span',{className:'vpn-chip-delay',text:fmtDelay(d),attrs:{'data-tone':d==null?'':delayTone(d)}});
      delaySpan.hidden=d==null;refs.chips.set(name,delaySpan);
      const active=String(name===g.now);
      if (!selector) return h('span',{className:'vpn-chip is-static',attrs:{'data-active':active}},[document.createTextNode(name),delaySpan]);
      const chip=h('button',{className:'vpn-chip',attrs:{type:'button','data-active':active,'aria-pressed':active}},[document.createTextNode(name),delaySpan]);
      chip.dataset.vpnWrite='1';lockWrite(chip);
      chip.addEventListener('click',()=>run(()=>switchNode(key,g.name,name)));
      return chip;
    }));
    if (g.all.length>API_CHIPS) chips.append(node('span','vpn-subtle',T('api.moreNodes',{count:g.all.length-API_CHIPS})));
    apiView.groupRefs.set(g.name,refs);
    return h('div',{className:'vpn-api-group',attrs:{'data-mode':selector?'manual':'auto'}},[head,...control,actions(buttons),chips]);
  }
  function apiConnection(key,c) {
    const m=c.metadata || {}, target=(m.host || m.destinationIP || '?')+(m.destinationPort?':'+m.destinationPort:'');
    const close=writeButton(T('api.closeOne'),async()=>{await coreApi(key,'DELETE',['connections',String(c.id)]);await refreshApiConnections(key);},true);
    const ruleText=[c.rule,c.rulePayload].filter(Boolean).join(': ');
    const traffic=[node('span','','↑ '+bytes(c.upload)+' ↓ '+bytes(c.download))];
    if (apiConnPrev && apiConnPrev.dt>0) {
      const old=apiConnPrev.map.get(String(c.id));
      if (old) {
        const upR=Math.max(0,(Number(c.upload || 0)-Number(old.upload || 0))/apiConnPrev.dt);
        const downR=Math.max(0,(Number(c.download || 0)-Number(old.download || 0))/apiConnPrev.dt);
        traffic.push(node('span','vpn-caption',T('api.rate',{up:bytes(upR),down:bytes(downR)})));
      }
    }
    // One row of the table the list shares: its columns line up with every other row.
    const cell=(className,children)=>h('div',{className,attrs:{role:'cell'}},children);
    const row=h('div',{className:'vpn-api-conn',attrs:{role:'row'}},[cell('vpn-api-target',[mono(target)]),
      cell('vpn-api-route',[node('span','vpn-caption',[m.network,(m.sourceIP || '')+(m.sourcePort?':'+m.sourcePort:''),(c.chains || []).slice().reverse().join(' → '),ruleText?T('api.ruleMatch',{rule:ruleText}):''].filter(Boolean).join(' · '))]),
      cell('vpn-api-traffic',traffic),cell('vpn-api-close',[close])]);
    row.patchKey=String(c.id);
    return row;
  }
  // Sorted by traffic the rows trade places all the time: not while the
  // pointer is over the list or text in it is selected.
  function connectionsInPlace(open) {
    const box=apiView.connections, order=apiView.order, selection=getSelection();
    const held=matchMedia('(hover: hover)').matches && box.matches(':hover') || !!selection && !selection.isCollapsed && box.contains(selection.anchorNode);
    const place=c=>order.has(String(c.id))?order.get(String(c.id)):order.size;
    const rows=held?open.slice().sort((a,b)=>place(a)-place(b)):open;
    apiView.order=new Map(rows.map((c,i)=>[String(c.id),i]));
    return rows;
  }
  function apiConnectionHead() {
    return h('div',{className:'vpn-api-conn-head',attrs:{role:'row'}},['api.col.target','api.col.route','api.col.traffic','api.col.actions'].map(k=>h('div',{text:T(k),attrs:{role:'columnheader'}})));
  }
  function renderApiVersion() {
    const s=apiState, version=s.version.value && s.version.value.data;
    redraw(apiView.version,detailRows([[T('api.version'),s.version.error?node('span','',T('api.unavailable')):version && version.version || '—']]),s.version.error?apiFailed(s.version.error):null);
  }
  function renderApiGroups() {
    if (!apiView) return;
    const s=apiState;apiView.groupRefs=new Map();
    if (s.groups.error) refill(apiView.groups,apiFailed(s.groups.error));
    else if (!s.groups.value.length) refill(apiView.groups,node('p','vpn-subtle',T('api.noGroups')));
    else refill(apiView.groups,h('div',{className:'vpn-api-groups'},s.groups.value.map(g=>apiGroup(s.key,g))));
    F.requestResize();
  }
  // Only this part changes on each refresh, row by row.
  function renderApiConnections() {
    if (!apiView) return;
    const s=apiState, key=s.key;
    if (s.connections.error) {redraw(apiView.connections,apiFailed(s.connections.error));F.requestResize();return;}
    const r=s.connections.value, data=r.data || {}, open=Array.isArray(data.connections)?data.connections:[];
    if (r.truncated) {redraw(apiView.connections,node('p','vpn-subtle',T('api.tooLarge')));F.requestResize();return;}
    const total=Number(data.total!=null?data.total:open.length), matched=Number(data.matched!=null?data.matched:open.length);
    let totalRate='';
    if (apiConnPrev && apiConnPrev.dt>0) {
      const upR=Math.max(0,(Number(data.uploadTotal || 0)-apiConnPrev.upTotal)/apiConnPrev.dt);
      const downR=Math.max(0,(Number(data.downloadTotal || 0)-apiConnPrev.downTotal)/apiConnPrev.dt);
      totalRate=' · '+T('api.rate',{up:bytes(upR),down:bytes(downR)});
    }
    const parts=[s.connFailed?apiFailed(s.connFailed):null,node('p','vpn-subtle',T('api.connectionCount',{count:total,up:bytes(data.uploadTotal),down:bytes(data.downloadTotal)})+totalRate)];
    if (apiFilter.trim()) parts.push(node('p','vpn-subtle',T('api.connectionsMatched',{matched})));
    if (open.length<matched) parts.push(node('p','vpn-subtle',T('api.connectionsShown',{shown:open.length,matched})));
    if (open.length) parts.push(h('div',{className:'vpn-api-conns',attrs:{role:'table','aria-label':T('api.connections')}},[apiConnectionHead(),...connectionsInPlace(open).map(c=>apiConnection(key,c))]));
    if (total>0) parts.push(actions([danger(writeButton(T('api.closeAll'),async()=>{
      if (!await F.confirm({title:T('api.closeAll.title'),message:T('api.closeAll.message'),confirmText:T('api.closeAll'),cancelText:T('action.cancel'),danger:true})) return;
      await coreApi(key,'DELETE',['connections']);say('api.closed');await refreshApiConnections(key);
    },true))]));
    redraw(apiView.connections,...parts);F.requestResize();
  }
  function renderApiRules() {
    if (!apiView) return;
    const s=apiState;
    if (s.rules && s.rules.error) {redraw(apiView.rules,apiFailed(s.rules.error));F.requestResize();return;}
    const r=s.rules && s.rules.value || {}, data=r.data || {}, rules=Array.isArray(data.rules)?data.rules:[];
    if (r.truncated) {redraw(apiView.rules,node('p','vpn-subtle',T('api.tooLarge')));F.requestResize();return;}
    const total=Number(data.total!=null?data.total:rules.length), matched=Number(data.matched!=null?data.matched:rules.length);
    const parts=[node('p','vpn-subtle',total?T('api.ruleCount',{count:total}):T('api.noRules'))];
    if (apiFilter.trim() && total) parts.push(node('p','vpn-subtle',T('api.rulesMatched',{matched})));
    if (rules.length<matched) parts.push(node('p','vpn-subtle',T('api.rulesShown',{shown:rules.length,matched})));
    if (rules.length) parts.push(monoColumns(F.table([T('api.rules.type'),T('api.rules.payload'),T('api.rules.proxy')],rules.map(x=>[x.type || '',x.payload || '',x.proxy || ''])),[1]));
    redraw(apiView.rules,...parts);F.requestResize();
  }
  function renderApiPollNote() {
    if (!apiView) return;
    const note=apiView.pollNote;
    if (!apiAuto || (!apiPollFailures && !apiPollPaused)) {refill(note);note.hidden=true;F.requestResize();return;}
    note.hidden=false;
    if (apiPollPaused) {
      const resume=bind(F.button('',resumeApiPoll,true),'text',T('api.pollResume'));
      refill(note,node('span','',T('api.pollPaused',{count:apiPollFailures})),resume);
    } else {
      refill(note,node('span','',T('api.pollBackoff',{count:apiPollFailures,seconds:Math.round(apiPollWait()/1000)})));
    }
    F.requestResize();
  }
  // The whole panel: on opening it, and on a locale change.
  function renderApi() {
    if (!apiState) {apiView=null;return;}
    const timeoutInput=h('input',{className:F.classes.input+' veer-mono',attrs:{type:'number',min:1000,max:10000,step:500,value:String(apiDelayTimeout),style:'width:110px'}});
    timeoutInput.addEventListener('change',()=>{apiDelayTimeout=Math.min(10000,Math.max(1000,Number(timeoutInput.value) || 5000));timeoutInput.value=String(apiDelayTimeout);});
    const filterInput=h('input',{className:F.classes.input,attrs:{type:'search',value:apiFilter,placeholder:T('api.filter')}});
    filterInput.addEventListener('input',()=>apiFilterChanged(filterInput.value));
    const sortSelect=choice(T('api.sort'),[['traffic',T('api.sort.traffic')],['newest',T('api.sort.newest')],['core',T('api.sort.core')]],apiSort,value=>{
      apiSort=value;if (apiState) refreshApiConnections(apiState.key).catch(()=>{});
    });
    const autoBox=checkbox(T('api.autoRefresh'));autoBox.checked=apiAuto;
    autoBox.addEventListener('change',()=>{apiAuto=autoBox.checked;if(apiAuto)startApiPoll();else {stopApiPoll();renderApiPollNote();}});
    const status=h('div',{className:'vpn-api-poll',attrs:{role:'status'}});status.hidden=true;
    apiView={version:h('div'),groups:h('div'),pollNote:status,connections:h('div'),rules:h('div'),groupRefs:new Map(),order:new Map()};
    refill(apiBody,apiView.version,
      h('div',{className:'vpn-api-toolbar'},[field(T('api.timeout'),timeoutInput),field(T('api.filterLabel'),filterInput),field(T('api.sort'),sortSelect),checkField(T('api.autoRefresh'),autoBox)]),
      node('h3','vpn-section-title veer-section-title',T('api.groups')),apiView.groups,
      node('h3','vpn-section-title veer-section-title',T('api.connections')),apiView.pollNote,apiView.connections,
      node('h3','vpn-section-title veer-section-title',T('api.rules')),apiView.rules);
    renderApiVersion();renderApiGroups();renderApiConnections();renderApiRules();renderApiPollNote();
  }

  // The host hands no result of an apply to the page: what came of it is in
  // the status record, which reload() has just read.
  function appliedNotice(key) {
    const result=statuses[key] || {};
    if (['failed','error'].includes(result.phase)) notify(errorLine(statusError(result)),'error');
    else if (result.phase==='starting') say('save.starting',null,'info');
    else if (result.role==='server') say('save.serverApplied',{port:result.listen_port});
    else if (result.role==='service') say('save.serviceApplied');
    else if (result.egress_nat_interface && result.egress_nat_source_ip) say('save.appliedAssign',{interface:result.egress_nat_interface,source:result.egress_nat_source_ip});
    else say('save.applied');
  }
  // An action that fails may have changed the status as well.
  async function reloadAfter(action) {
    try {await action;upstreamsAt=0;} catch (error) {await reload();throw error;}
    await reload();
  }
  async function applyOutlet(key) {
    say('save.applying',null,'info');
    await reloadAfter(F.action('apply',{key}));
    appliedNotice(key);
  }
  // Draws the cards in place: a status that changed under a poll leaves the other cards, selected text
  // and a click under way alone. The open panel stays where it is among them.
  function drawCards(cards) {
    const open=panels.find(el=>el.parentNode===list), before=open?[...list.children].indexOf(open):0;
    if (F.patch) {F.patch(list,open?[...cards.slice(0,before),open,...cards.slice(before)]:cards);return;}
    [...list.children].forEach(el=>{if(el!==open)el.remove();});list.append(...cards);
  }
  const cardOf=key=>[...list.children].find(el=>el.dataset.key===key);
  // The parts of a card that the refreshes fill between two drawings.
  function cardSlot(card) {
    if (!card) return null;
    const part=name=>card.querySelector('.'+name);
    return {facts:part('vpn-facts'),target:part('vpn-state-target'),health:part('vpn-state-health'),handshake:part('vpn-fact-handshake'),path:part('vpn-fact-path'),node:part('vpn-fact-node')};
  }
  function renderList() {
    setText(count,String(records.length));renderKpis();list.className=records.length?'vpn-list':'';
    if (!records.length) {drawCards([h('div',{className:'veer-empty vpn-empty'},[
      node('div','vpn-icon','↗'),node('h2','',T('list.emptyTitle')),node('p','',T('list.emptyBody')),writeButton(T('list.create'),()=>openEditor(),true)
    ])]);placePanel();return;}
    drawCards(records.map(record=>{
      const profile=record.data, driver=M.drivers[profile.driver || 'wireguard'] || {name:profile.driver,short:'?'}, status=statuses[record.key] || {};
      const kind=M.role(profile), exit=kind==='exit', server=kind==='server', core=M.cores.includes(profile.driver);
      const phase=phases[status.phase] || ['phase.notApplied','off'];
      const name=server?status.interface || 'vwg'+record.key:status.local_interface || (profile.driver && profile.driver!=='wireguard'?'veervpn':'veerwg')+profile.slot;
      const wg=exit && (!profile.driver || profile.driver==='wireguard'), proxy=exit && core;
      const addresses=profile.addresses && profile.addresses.length?profile.addresses:status.wan_addresses || [];
      const peers=profile.peers || [], endpoints=peers.map(p=>p.endpoint).filter(Boolean);
      let rows;
      if (server) rows=[[T('details.tunnel'),mono(name)],[T('field.serverPort'),mono(profile.listen_port)],[T('field.serverAddresses'),mono((profile.addresses || []).join(', '))],
        [T('list.clients'),node('span','',T('list.clientCount',{count:peers.length}))]];
      else if (!exit) rows=[[T('field.upstream'),profile.upstream_interface?upstreamCell(profile.upstream_interface):node('span','',T('list.hostRoutes'))],
        [T('field.controller'),node('span','',T(M.controllers.includes(profile.driver) && profile.controller!==false?'list.on':'list.off'))]];
      else {
        rows=[[T('list.interface'),mono(name)],[T(wg?'field.wgAddress':'field.wanAddress'),addresses.length?mono(addresses.join(', ')):node('span','',T(wg?'list.notConfigured':'list.assignedOnApply'))]];
        if (wg) rows.push([T('list.peers'),endpoints.length===1 && peers.length===1?mono(endpoints[0]):node('span','',T('list.peerCount',{count:peers.length}))],
          [T('list.handshake'),h('span',{className:'vpn-fact-handshake'})]);
        else if (proxy) {
          const shown=(runtime[record.key] && runtime[record.key].node) || status.node;
          rows.push([T('field.upstream'),upstreamCell(profile.upstream_interface)],[T('list.node'),node('span','vpn-fact-node',shown?nodeText(shown):status.profile_revision?T('list.nativeConfig'):'—')]);
        }
        else rows.push([T('list.tunInterface'),mono(profile.tun_interface)],[T('details.path'),h('span',{className:'vpn-fact-path'})]);
      }
      const stateCell=(className,label)=>h('div',{className,attrs:{hidden:true}},[node('dt','',label),h('dd',{className:'vpn-state'})]);
      const metadata=h('dl',{className:'vpn-metadata'},[...rows.map(pair=>h('div',{},[node('dt','',pair[0]),h('dd',{},[pair[1]])])),
        exit?stateCell('vpn-state-target',T('target.label')):null,exit?stateCell('vpn-state-health',T('list.healthCheck')):null]);
      const stale=pending(record,status), applied=['applied','configured','starting'].includes(status.phase);
      const controlled=status.phase==='applied' && M.controllers.includes(profile.driver) && profile.controller!==false && status.controller!==false;
      const remove=writeButton(T('list.delete'),async()=>{
        if (!await F.confirm({title:T('confirm.delete.title',{key:record.key}),message:T('confirm.delete.message'),confirmText:T('list.delete'),cancelText:T('action.cancel'),danger:true}))return;
        try {await F.action('delete_profile',{key:record.key});} catch (error) {await reload();throw error;}
        if(panelFor===record.key || (panelKind==='editor' && editing && keyInput.value===record.key)) {dirty=false;closePanel();editing=false;original={};}
        await reload();say('list.deleted',{key:record.key});
      },true);
      const teardown=applied || status.phase==='error' || status.phase==='failed'?writeButton(T('list.teardown'),async()=>{
        if (!await F.confirm({title:T('confirm.teardown.title',{key:record.key}),message:T('confirm.teardown.message'),confirmText:T('list.teardown'),cancelText:T('action.cancel'),danger:true}))return;
        await reloadAfter(F.action('teardown',{key:record.key}));
      },true):null;
      [remove,teardown].forEach(b=>{if(b)danger(b);});
      // Rarely used and destructive actions stay one click away, not beside Edit.
      const moreRow=h('div',{className:'vpn-more-actions',attrs:{hidden:!expanded.has(record.key)}},[
        core?panelButton(T('list.coreLogs'),'logs',record.key,async()=>{
          if(panelKind==='logs' && panelFor===record.key) {closePanel();return;}
          if(await F.confirm({title:T('confirm.logs.title'),message:T('confirm.logs.message'),confirmText:T('confirm.logs.confirm'),cancelText:T('action.cancel')}))await showDetails(record.key,true);
        }):null,teardown,remove]);
      const more=F.button(T('list.more'),event=>{
        const el=event.currentTarget, row=el.closest('.vpn-outlet').querySelector('.vpn-more-actions');
        row.hidden=!row.hidden;if(row.hidden)expanded.delete(record.key);else expanded.add(record.key);
        el.setAttribute('aria-expanded',String(!row.hidden));F.requestResize();
      },true);
      more.setAttribute('aria-expanded',String(!moreRow.hidden));
      const card=h('article',{className:F.classes.card+' vpn-outlet',attrs:{'data-key':record.key}},[
        h('div',{className:'vpn-card-top'},[h('div',{className:'vpn-card-heading'},[node('div','vpn-icon',driver.short),h('div',{},[node('h3','',record.key),
          node('p','vpn-caption',exit?driver.name:driver.name+' · '+T(server?'role.server':'role.service'))])]),pill(T(phase[0]),phase[1])]),
        stale?node('p','vpn-pending',T('list.pendingChanges')):null,
        metadata,h('p',{className:'vpn-facts'}),
        status.error || status.error_code?errorView(statusError(status),'vpn-card-error'):null,
        h('div',{className:'vpn-card-footer'},[
          panelButton(T('list.edit'),'editor',record.key,()=>openEditor(record)),
          stale || !applied?writeButton(T('list.apply'),()=>applyOutlet(record.key),true):null,
          exit && applied?button(T('list.healthCheck'),async()=>{await F.action('health_check',{key:record.key});await refreshHealth();},true):null,
          server?panelButton(T('list.clients'),'details',record.key,()=>showDetails(record.key,false)):
            applied || status.phase==='failed' || status.phase==='error'?panelButton(T('list.details'),'details',record.key,()=>showDetails(record.key,false)):null,
          controlled?panelButton(T('list.controlApi'),'api',record.key,()=>openApi(record.key)):null,
          more
        ]),moreRow
      ]);
      // Filled before it is handed over, so that a card without news writes nothing.
      card.patchKey=record.key;fillRuntime(record.key,card);fillState(record.key,card);
      return card;
    }));
    records.forEach(record=>fillRuntime(record.key));fillTargets();placePanel();
  }

  // Panels below the outlets (editor, details or logs, control API): one at a time, under the row
  // of the card it belongs to (a new outlet's editor first), the card and its button marked open.
  let panelSeq=0, panelKind='', panelFor='', panelWidth=0, listShape='';
  const panels=[editor,detailPanel,apiPanel];
  const panelOf=kind=>kind==='editor'?editor:kind==='api'?apiPanel:detailPanel;
  function panelButton(text,kind,key,task) {
    const el=button(text,task,true);el.dataset.vpnPanel=kind;el.dataset.vpnKey=key;
    el.setAttribute('aria-expanded',String(panelKind===kind && panelFor===key));return el;
  }
  function placePanel() {
    const open=panelKind?panelOf(panelKind):null;
    panels.forEach(el=>{if(el!==open){el.hidden=true;if(el.isConnected)el.remove();}});
    list.querySelectorAll('[data-vpn-panel]').forEach(el=>el.setAttribute('aria-expanded',String(el.dataset.vpnPanel===panelKind && el.dataset.vpnKey===panelFor)));
    const cards=[...list.querySelectorAll(':scope > .vpn-outlet')];
    cards.forEach(el=>el.toggleAttribute('data-open',!!open && el.dataset.key===panelFor));
    const empty=list.querySelector(':scope > .vpn-empty');
    if (empty) empty.hidden=!!open;
    if (!open) {F.requestResize();return;}
    open.hidden=false;
    if (!open.isConnected) list.append(open);
    // A hidden list has no rows to place it by: switchTab() does it when the list shows again.
    if (outletPanel.hidden) return;
    // Cards on the wrong side of the panel move; the panel itself is never taken out of the page.
    const at=panelFor?cards.findIndex(el=>el.dataset.key===panelFor):-1;
    const columns=getComputedStyle(list).gridTemplateColumns.split(' ').length, split=at<0?0:(Math.floor(at/columns)+1)*columns;
    const isAfter=el=>!!(open.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING);
    cards.slice(0,split).forEach(el=>{if(isAfter(el))open.before(el);});
    cards.slice(split).reverse().forEach(el=>{if(!isAfter(el))open.after(el);});
    F.requestResize();
  }
  function closePanel() {
    ++panelSeq;
    if (panelKind==='api') {stopApiPoll();clearTimeout(apiFilterTimer);apiState=null;apiView=null;apiConnPrev=null;apiBody.replaceChildren();}
    if (panelKind==='details' || panelKind==='logs') {stopLogsPoll();detailKey='';logsKey='';logsNodes=null;shownConfig=null;detailOutput.textContent='';detailBody.replaceChildren();}
    if (panelKind==='editor') {clearSecrets();dirty=false;createOutletButton.classList.remove('secondary');}
    panelKind='';panelFor='';placePanel();
  }
  // Closes the open panel for another; 0 when the user keeps an unsaved draft instead.
  async function switchPanel(kind,key) {
    if (panelKind==='editor' && dirty && !await F.confirm({title:T('confirm.leave.title'),message:T('confirm.leave.message'),confirmText:T('confirm.leave.confirm'),cancelText:T('confirm.leave.cancel')})) return 0;
    dirty=false;closePanel();panelKind=kind;panelFor=key || '';
    return panelSeq;
  }
  window.addEventListener('resize',()=>{const width=document.documentElement.clientWidth;if(width!==panelWidth){panelWidth=width;if(panelKind)placePanel();}});
  async function reload() {
    const read=++reads, results=await Promise.all([F.data.list('profiles'),F.data.list('status')]);
    // Overtaken by a newer read, such as the one after a save.
    if(read<shownRead)return;
    shownRead=read;
    if(!listed){listed=true;lockWrites();}
    records=Array.isArray(results[0])?results[0]:results[0].records || [];
    const state=Array.isArray(results[1])?results[1]:results[1].records || [];
    statuses={};state.forEach(r=>{statuses[r.key]=r.data || {};});
    // The 2.5 s poll while an outlet starts draws the cards again only when a record or status changed.
    const shape=JSON.stringify([records,statuses]);
    if(shape!==listShape || !list.querySelector('.vpn-outlet, .vpn-empty')){listShape=shape;renderList();}
    clearTimeout(statusPoll);
    if(state.some(r=>r.data && r.data.phase==='starting'))statusPoll=later(pollStatus,2500);
    await Promise.all([refreshHealth(),refreshRuntime(),refreshTargets()]);
    settled('outlets');F.requestResize();
  }

  // Steering: LAN interfaces, rules that send devices to an exit, and the
  // destinations that always stay on the main route.
  const bypassInput=area(L('steer.bypass')), steerBody=h('div',{className:F.classes.card+' vpn-panel vpn-flow'}), statsBody=h('div',{className:F.classes.card+' vpn-panel vpn-flow vpn-stats'});
  bypassInput.classList.add('vpn-rule-input');bypassInput.placeholder='192.168.0.0/16\n10.0.0.0/8';
  const steerIfaces=h('datalist',{attrs:{id:'vpn-steer-ifaces'}});
  // Reading the tab again redraws the parts above and below the field of direct targets. The field itself
  // is put on the page once: taken out and put back, it loses its focus, its selection and where it was scrolled.
  const steerTop=h('div',{className:'vpn-flow'}), steerRest=h('div',{className:'vpn-flow'});
  steerBody.append(steerTop,field(L('steer.bypass'),bypassInput,L('steer.bypass.help'),true),steerRest,steerIfaces);
  // Nothing to type into before the stored plan is read: it would be written over.
  steerBody.hidden=true;
  steerPanel.append(steerBody,statsBody);
  // The draft as text, and as it was when the stored plan was last drawn (null: not yet).
  let steerStored=null;
  // The plan as it is sent. What does not change it, such as the order of the interfaces, makes no draft.
  function steerOut() {
    const text=value => String(value == null?'':value).trim();
    const plan={interfaces:steerInterfaces,bypass:M.list(bypassInput.value),rules:steerRules.map(r=>{
      const out={match:r.match || 'mac',value:text(r.value),action:r.action || 'exit',enabled:r.enabled!==false};
      if (r.id) out.id=r.id;
      if (out.action==='exit') {out.exit=r.exit || '';out.ipv6=r.ipv6 || 'block';}
      if (text(r.remark)) out.remark=text(r.remark);
      return out;
    })};
    if (steerSets.length) plan.bypass_sets=steerSets.map(s=>needsCountry(s.file)?{file:s.file,value:text(s.value)}:{file:s.file});
    return plan;
  }
  const steerDraft=()=>{const plan=steerOut();return JSON.stringify({...plan,interfaces:[...plan.interfaces].sort()});};
  // A row is found again by its key: when one is removed, the others keep their fields.
  let steerRows=0;
  function steerPlan(plan) {
    plan=plan || {};
    const bypass=(plan.bypass || []).join('\n');
    if (bypassInput.value!==bypass) bypassInput.value=bypass;
    steerInterfaces=[...(plan.interfaces || [])];steerRules=(plan.rules || []).map((r,i)=>({...r,row:'rule'+i}));
    steerSets=(plan.bypass_sets || []).map((s,i)=>({file:s.file,value:s.value || '',row:'set'+i}));
  }
  // A person is in one of the fields, perhaps only to select or read: the stored plan waits for the next read.
  function steerInUse() {
    const el=document.activeElement;
    return !!el && steerBody.contains(el) && el.matches('textarea,select,input:not([type=checkbox])');
  }
  // The number of the last read of the plan begun, and of the one on the page.
  let steerReads=0, steerShown=0;
  async function loadSteering() {
    const read=++steerReads, [view,area]=await Promise.all([F.action('steering_get',{}),fileArea('rulesets')?F.files.list('rulesets'):null]);
    const r=view.result || {};if(area)ruleArea=area;
    // Overtaken by a newer read, such as the one after it was applied.
    if(read<steerShown)return;
    steerShown=read;
    // Another tab was open: a plan that was not applied yet is still the draft.
    const edited=steerStored!==null && (steerInUse() || steerDraft()!==steerStored);
    steering=r;targets=Array.isArray(r.targets)?r.targets:targets;if(!edited)steerPlan(r.plan);
    renderSteering();if(!edited)steerStored=steerDraft();fillTargets();
    await loadStats();settled('steering');
  }
  function steerRow(rule,index,exits,applied) {
    const placeholders={interface:'eth1',mac:'aa:bb:cc:dd:ee:ff',source:'192.168.1.10/32'}, exitRule=(rule.action || 'exit')==='exit';
    const enabled=h('input',{className:F.classes.input,attrs:{type:'checkbox','aria-label':T('steer.enabled',{index:index+1})}});enabled.checked=rule.enabled!==false;
    enabled.onchange=event=>{rule.enabled=event.currentTarget.checked;};
    const match=choice(T('steer.match'),[['interface',T('steer.match.interface')],['mac',T('steer.match.mac')],['source',T('steer.match.source')]],rule.match || 'mac',v=>{rule.match=v;renderSteering();});
    const value=input(T('steer.value'),rule.value || '');value.classList.add(F.classes.mono);value.placeholder=placeholders[rule.match || 'mac'];
    if (rule.match==='interface') value.setAttribute('list','vpn-steer-ifaces');
    value.oninput=event=>{rule.value=event.currentTarget.value;};
    const action=choice(T('steer.action'),[['exit',T('steer.action.exit')],['direct',T('steer.action.direct')]],rule.action || 'exit',v=>{rule.action=v;renderSteering();});
    const choices=[...exits];if (rule.exit && !choices.includes(rule.exit)) choices.push(rule.exit);
    if (exitRule && !rule.exit && choices.length) rule.exit=choices[0];
    const exit=choice(T('steer.exit'),choices.map(k=>[k,applied.has(k)?k:T('steer.notApplied',{key:k})]),rule.exit || '',v=>{rule.exit=v;});
    const ipv6=choice(T('steer.ipv6'),[['block',T('steer.ipv6.block')],['route',T('steer.ipv6.route')],['allow',T('steer.ipv6.allow')]],rule.ipv6 || 'block',v=>{rule.ipv6=v;});
    const remark=input(T('steer.remark'),rule.remark || '');remark.oninput=event=>{rule.remark=event.currentTarget.value;};
    const row=h('div',{className:'vpn-steer-rule'},[
      h('div',{className:'vpn-heading'},[h('label',{className:'vpn-check-row'},[enabled,node('span','',T('steer.ruleTitle',{index:index+1}))]),
        button(T('steer.removeRule'),async()=>{steerRules.splice(index,1);renderSteering();},true)]),
      h('div',{className:'vpn-steer-fields'},[field(T('steer.match'),match),field(T('steer.value'),value),field(T('steer.action'),action),
        exitRule?field(T('steer.exit'),exit):null,exitRule?field(T('steer.ipv6'),ipv6):null,field(T('steer.remark'),remark)])
    ]);
    row.patchKey=rule.row;return row;
  }
  // Rule sets whose addresses go into the kernel's direct table.
  const needsCountry=name=>{const k=M.ruleFile(name);return !!k && k.kind==='geo';};
  const directFiles=()=>ruleFiles().map(f=>f.name).filter(name=>{const k=M.ruleFile(name);return !!k && (k.kind!=='geo' || k.name==='GeoIP.dat');});
  function setRow(set,index,files) {
    const names=set.file && !files.includes(set.file)?[...files,set.file]:files, geo=needsCountry(set.file);
    const file=choice(T('steer.sets.file'),names.map(n=>[n,files.includes(n)?n:T('steer.sets.missing',{name:n})]),set.file || '',v=>{set.file=v;renderSteering();});
    const country=input(T('steer.sets.country'),set.value || '');country.placeholder='cn';country.classList.add(F.classes.mono);
    country.oninput=event=>{set.value=event.currentTarget.value;};
    const value=geo?String(set.value || '').trim().toLowerCase():'', found=(((steering || {}).direct || {}).sets || []).find(s=>s.file===set.file && (s.value || '')===value);
    const row=h('div',{className:'vpn-steer-rule vpn-steer-set'},[
      h('div',{className:'vpn-heading'},[h('strong',{className:F.classes.mono,text:set.file || '—'}),button(T('steer.removeRule'),async()=>{steerSets.splice(index,1);renderSteering();},true)]),
      h('div',{className:'vpn-steer-fields'},[field(T('steer.sets.file'),file),geo?field(T('steer.sets.country'),country):null]),
      found && !found.error?node('p','vpn-caption',[T('steer.sets.found',{v4:found.v4,v6:found.v6}),found.skipped?T('steer.sets.skipped',{count:found.skipped}):''].filter(Boolean).join(' · ')):null,
      found && found.error?errorView(errorInfo(found.error)):null]);
    row.patchKey=set.row;return row;
  }
  function setsView() {
    if (!fileArea('rulesets')) return [];
    const files=directFiles(), d=(steering || {}).direct || {}, max=d.max_sets || 16;
    return [titleRow('h3',T('steer.sets'),T('steer.sets.help')),
      steerSets.length?h('div',{className:'vpn-steer-rules'},steerSets.map((set,i)=>setRow(set,i,files))):node('p','vpn-subtle',T(files.length?'steer.sets.none':'steer.sets.noFiles')),
      steerSets.length && d.max_v4 && (d.v4 || d.v6)?node('p','vpn-caption',T('steer.sets.usage',{v4:d.v4,maxV4:d.max_v4,v6:d.v6,maxV6:d.max_v6})):null,
      files.length?actions([button(T('steer.sets.add'),async()=>{
        if (steerSets.length>=max) throw new Error(T('steer.sets.max',{count:max}));
        const next=files.find(n=>!steerSets.some(s=>s.file===n)) || files[0];
        steerSets.push({file:next,value:needsCountry(next)?'cn':'',row:'new'+ ++steerRows});renderSteering();
      },true)]):null];
  }
  function renderSteering() {
    const s=steering || {}, exits=records.filter(r=>M.role(r.data)==='exit').map(r=>r.key), applied=new Set((s.exits || []).map(e=>e.key));
    const names=new Map();(s.interfaces || []).forEach(i=>names.set(i.name,i));
    steerInterfaces.forEach(n=>{if(!names.has(n))names.set(n,{name:n,missing:true});});
    redraw(steerIfaces,...[...names.values()].filter(i=>!i.missing).map(i=>h('option',{attrs:{value:i.name}})));
    const ifaces=h('div',{className:'vpn-steer-ifaces'},[...names.values()].map(i=>{
      const box=h('input',{className:F.classes.input,attrs:{type:'checkbox','aria-label':i.name}});box.checked=steerInterfaces.includes(i.name);
      box.onchange=event=>{steerInterfaces=event.currentTarget.checked?[...steerInterfaces,i.name]:steerInterfaces.filter(n=>n!==i.name);};
      return h('label',{className:'vpn-check-row vpn-steer-iface'},[box,mono(i.name),node('span','vpn-caption',i.missing?T('steer.missing'):[i.kind,T(i.up?'field.upstream.up':'field.upstream.down')].filter(Boolean).join(' · '))]);
    }));
    redraw(steerTop,
      h('div',{className:'vpn-heading'},[titleRow('h2',T('steer.title'),T('steer.intro'),' '),pill(T(s.active?'steer.on':'steer.off'),s.active?'live':'off')]),
      s.active?node('p','vpn-status-line',T('steer.active',{interfaces:(s.steer_interfaces || []).join(', ') || '—'})):null,
      (s.missing || []).length?node('p','vpn-pending',T('steer.missingList',{names:s.missing.join(', ')})):null,
      (s.unsteered || []).length?node('p','vpn-pending',T('steer.unsteeredList',{names:s.unsteered.join(', ')})):null,
      titleRow('h3',T('steer.interfaces'),T('steer.interfaces.help')),
      names.size?ifaces:node('p','vpn-subtle',T('steer.noInterfaces')),
      node('h3','vpn-section-title veer-section-title',T('steer.rules')),
      exits.length?null:node('p','vpn-pending',T('steer.noExits')),
      steerRules.length?h('div',{className:'vpn-steer-rules'},steerRules.map((rule,i)=>steerRow(rule,i,exits,applied))):node('p','vpn-subtle',T('steer.noRules')),
      actions([button(T('steer.addRule'),async()=>{
        if (steerRules.length>=255) throw new Error(T('steer.maxRules'));
        steerRules.push({match:'mac',value:'',action:'exit',exit:exits[0] || '',ipv6:'block',enabled:true,remark:'',row:'new'+ ++steerRows});renderSteering();
      },true)])
    );
    redraw(steerRest,...setsView(),
      h('div',{className:'vpn-savebar'},[actions([tip(T('steer.applyHint')),writeButton(T('steer.apply'),applySteering)])])
    );
    steerBody.hidden=false;
    F.requestResize();
  }
  async function applySteering() {
    // The host returns no result for an apply action: read the view back.
    await F.action('steering_apply',{plan:steerOut()});
    const r=(await F.action('steering_get',{})).result || {};
    steerShown=steerReads+1;steering=r;targets=Array.isArray(r.targets)?r.targets:targets;steerPlan(r.plan);
    renderSteering();steerStored=steerDraft();fillTargets();say('steer.applied');
    await loadStats();
  }
  async function loadStats() {
    const r=(await F.action('steering_stats',{})).result || {};
    steerStats=r;if (Array.isArray(r.targets)) targets=r.targets;
    renderStats();fillTargets();
  }
  function renderStats() {
    const s=steerStats || {};
    const own=targets.filter(t=>t.record_key && (!t.plugin_id || t.plugin_id==='vpn_core'));
    const parts=[h('div',{className:'vpn-heading'},[node('h2','',T('steer.stats')),button(T('steer.refreshStats'),loadStats,true)])];
    // The host counts per exit only with its traffic counters on: without them busy exits have zeros.
    const figures=own.some(t=>Number(t.bytes_in)>0 || Number(t.bytes_out)>0), figure=v=>figures?bytes(v):'—';
    parts.push(titleRow('h3',T('steer.byExit'),own.length && !figures?T('steer.exitUncounted'):''));
    if (own.length) parts.push(wrapFirst(F.table([T('steer.exit'),T('target.label'),T('steer.sent'),T('steer.received'),T('steer.flows')],own.map(t=>[
      t.record_key,
      T((targetPhases[t.status] || ['target.unknown'])[0])+(t.error?' · '+T('err.detail',{text:t.error}):'')+(t.ipv6 && t.ipv6.mode && t.ipv6.mode!=='off'?' · IPv6 '+t.ipv6.mode+':'+(t.ipv6.status || 'pending'):''),
      figure(t.bytes_in),figure(t.bytes_out),t.active_flows==null?'—':String(t.active_flows)])),[1]));
    else parts.push(node('p','vpn-subtle',T('steer.noTargets')));
    if (s.at) parts.push(node('p','vpn-field-help',T('steer.at',{time:new Date(s.at).toLocaleTimeString(I.locale())})));
    redraw(statsBody,...parts);F.requestResize();
  }

  // The HTTP or SOCKS5 proxy of a download (control.http_proxy.v1). The login
  // shows once there is a proxy; a saved password never reaches the page.
  function proxyInputs(wide) {
    const text=(label,limit,type)=>bind(h('input',{className:F.classes.input+' '+F.classes.mono,attrs:{type:type || 'text',maxlength:limit,autocomplete:type?'new-password':'off',spellcheck:'false'}}),'aria-label',L(label));
    const url=text('proxy.url',300), username=text('proxy.username',255), password=text('proxy.password',255,'password');
    const fields=[field(L('proxy.url'),url,L('proxy.url.help'),wide),field(L('proxy.username'),username),field(L('proxy.password'),password)];
    let saved=false, kept=false, shown=['',''];
    bind(password,'placeholder',()=>kept?T('proxy.password.keep'):'');
    url.placeholder='http://192.168.1.2:3128';
    const show=()=>{fields[1].hidden=fields[2].hidden=!url.value.trim();F.requestResize();};
    url.addEventListener('input',show);
    return {fields,
      // keepTyped: for an answer that a person may have been faster than.
      set(from,keepTyped) {
        const typed=keepTyped && (url.value!==shown[0] || username.value!==shown[1] || password.value!=='');
        saved=!!(from && from.proxy);kept=saved && !!from.has_proxy_password;
        if (!typed) {shown=saved?[from.proxy,from.proxy_username || '']:['',''];[url.value,username.value]=shown;password.value='';}
        password.placeholder=kept?T('proxy.password.keep'):'';show();
      },
      payload() {
        if (!url.value.trim()) return saved?{proxy:''}:{};
        return Object.assign({proxy:url.value.trim(),proxy_username:username.value.trim()},password.value?{proxy_password:password.value}:{});
      }};
  }
  const proxyNote=from=>from.proxy?' · '+T('proxy.through',{proxy:from.proxy}):'';

  // Cores page: the three cores on the left with their state and default
  // version; on the right one card per task (install online or upload, then
  // the installed versions), each with its buttons right under its fields.
  const coreVersion=setMessage(h('div',{className:'vpn-core-version'}),'core.notInstalled'),coreInfo=node('p','vpn-status-line',''),coreProgress=h('progress',{className:'vpn-progress',attrs:{hidden:true,max:100}});
  const coreBadge=h('span',{className:F.classes.status+' vpn-core-badge'});
  const installVersion=bind(input(L('core.installVersion'),''),'placeholder',L('core.installVersion.placeholder')),installDigest=bind(input('SHA256',''),'placeholder',L('core.digest.placeholder'));
  installDigest.classList.add(F.classes.mono);
  // A download may leave through an applied outlet (process_binaries.interface.v1).
  const viaExit=bind(h('select',{className:F.classes.input}),'aria-label',L('core.via'));
  // What the last download went through; the plugin keeps it.
  const coreProxy=proxyInputs(true);let coreProxySaved='';coreProxy.set(null);
  // A local core streams into the cores area and installs from there (files.v1).
  const coreFileIn=bind(h('input',{className:F.classes.input,attrs:{type:'file'}}),'aria-label',L('core.import.file'));
  const importVersion=bind(input(L('core.import.version'),''),'placeholder',L('core.import.version.placeholder'));
  const importMember=bind(input(L('core.import.member'),''),'placeholder',L('core.import.member.placeholder'));
  const importProgress=h('progress',{className:'vpn-progress',attrs:{hidden:true,max:100}});
  // What core_status said for each core; the cards show it without being opened.
  const coreStatuses={};
  let coreChosen=false, coreSource='online';
  // Rebuilt only when the applied outlets change, so an open list stays open.
  // Applied exits with a boundary: a download may leave through them.
  const appliedExits=()=>records.filter(r=>!['service','server'].includes(M.role(r.data)) && (statuses[r.key] || {}).phase==='applied').map(r=>r.key);
  function fillViaExits() {
    const keys=appliedExits();
    const signature=keys.join(',')+'|'+I.locale();
    if (signature===viaSignature) return;
    viaSignature=signature;const chosen=viaExit.value;
    viaExit.replaceChildren(h('option',{attrs:{value:''},text:T('core.via.direct')}),...keys.map(key=>h('option',{attrs:{value:key},text:T('core.via.exit',{key})})));
    viaExit.value=keys.includes(chosen)?chosen:'';
  }
  async function importCore() {
    const file=coreFileIn.files && coreFileIn.files[0];
    if (!file) throw new Error(T('core.import.choose'));
    const name=M.fileName(file.name) || 'core';
    importProgress.hidden=false;importProgress.value=0;F.requestResize();
    try {await F.files.put('cores',name,file,{onProgress:p=>{if(p && p.total)importProgress.value=Math.min(100,100*p.loaded/p.total);}});}
    finally {importProgress.hidden=true;F.requestResize();}
    ++coreSequence;clearTimeout(corePoll);
    await F.action('core_import',{driver:coreDriver,name,version:importVersion.value.trim(),member:importMember.value.trim()});
    coreFileIn.value='';importVersion.value='';importMember.value='';say('core.import.started',{name});await refreshCore();
  }
  const installed=bind(h('select',{className:F.classes.input}),'aria-label',L('core.installedVersions.label'));
  let installedShape='';
  const coreName=node('h2','','Mihomo'),coreOptions={},coreDetails=h('div',{className:'vpn-core-details'});
  const jobPhases=['resolving','downloading','verifying','ready','failed'];
  const activeJob=job=>!!job && ['resolving','downloading','verifying'].includes(job.state);
  // The state of a core in a word and a tone: installing, failed, installed or not.
  function coreState(status) {
    const job=status && status.install;
    if (activeJob(job)) return ['core.state.installing','warn'];
    if (status && status.version) return ['core.state.installed','live'];
    if (job && job.state==='failed') return ['core.state.failed','error'];
    return ['core.state.missing','off'];
  }
  function renderCoreOption(id) {
    const el=coreOptions[id];if(!el)return;
    const status=coreStatuses[id], state=coreState(status);
    redraw(el.stateLine,
      h('span',{className:F.classes.status,attrs:{'data-tone':state[1]},text:status?T(state[0]):T('core.state.loading')}),
      status && status.version?h('span',{className:F.classes.mono+' vpn-core-option-version',text:status.version}):null);
  }
  const versionsBox=h('section',{className:'vpn-core-block vpn-core-versions'}), versionsCard=h('div',{className:F.classes.card+' vpn-panel',attrs:{hidden:true}},[versionsBox]);
  const rollbackButton=writeButton(L('core.rollback'),async()=>{await F.action('core_rollback',{driver:coreDriver});await refreshCore();},true);
  function setCoreStatus(status) {
    coreStatus=status;coreStatuses[coreDriver]=status;renderCoreOption(coreDriver);fillViaExits();
    const savedProxy=JSON.stringify(status.download_proxy || null);
    if (savedProxy!==coreProxySaved) {const first=!coreProxySaved;coreProxySaved=savedProxy;coreProxy.set(status.download_proxy,first);}
    if (status.version) setRaw(coreVersion,status.version);else setMessage(coreVersion,'core.notInstalled');
    coreVersion.toggleAttribute('data-empty',!status.version);
    const state=coreState(status);coreBadge.dataset.tone=state[1];setMessage(coreBadge,state[0]);
    const versions=status.versions || [];
    // The poll of a running installation leaves the list (and what is chosen in it) alone.
    const shape=JSON.stringify([coreDriver,I.locale(),status.version || '',versions.map(v=>v.version)]);
    if (shape!==installedShape) {
      installedShape=shape;
      installed.replaceChildren(...versions.map(v=>h('option',{attrs:{value:v.version},text:v.version+(v.version===status.version?' · '+T('core.default'):'')})));
      installed.value=status.version || (versions[0] && versions[0].version) || '';
    }
    // Nothing installed: no version list and no buttons that could only fail.
    versionsCard.hidden=!versions.length;rollbackButton.hidden=!status.previous;
    const job=status.install;
    coreInfo.textContent=job?(jobPhases.includes(job.state)?T('core.job.'+job.state):job.state)+(job.downloaded_bytes?' · '+(job.downloaded_bytes/1048576).toFixed(1)+' MiB':'')+(job.error?' · '+job.error:''):
      status.previous?T('core.previous',{version:status.previous}):versions.length?T('core.versionsCount',{count:versions.length}):T('core.introEmpty');
    const active=activeJob(job);
    coreProgress.hidden=!active;
    if(active && job.total_bytes)coreProgress.value=100*job.downloaded_bytes/job.total_bytes;else coreProgress.removeAttribute('value');
    F.requestResize();return active;
  }
  async function refreshCore() {
    clearTimeout(corePoll);const sequence=++coreSequence,driver=coreDriver;
    const response=await F.action('core_status',{driver});
    if(sequence!==coreSequence || driver!==coreDriver)return;
    if(!response || !response.result)throw new Error(T('error.coreStatus'));
    if(setCoreStatus(response.result))corePoll=later(pollCore,1500);
  }
  function focusCore(id) {
    coreDriver=id;coreName.textContent=M.drivers[id].name;
    Object.keys(coreOptions).forEach(k=>coreOptions[k].setAttribute('aria-pressed',String(k===id)));
    installVersion.value='';installDigest.value='';
  }
  // Opening the page reads all three cores, then shows an installed one unless one was picked.
  async function openCores() {
    const sequence=++coreSequence;clearTimeout(corePoll);
    const read=await Promise.all(M.cores.map(id=>F.action('core_status',{driver:id}).then(r=>r && r.result,()=>null)));
    if(sequence!==coreSequence)return;
    M.cores.forEach((id,i)=>{if(read[i]){coreStatuses[id]=read[i];renderCoreOption(id);}});
    // Typing into the form is a choice, too.
    if(!coreChosen && !installVersion.value && !installDigest.value && !(coreStatuses[coreDriver] || {}).version) {
      const first=M.cores.find(id=>(coreStatuses[id] || {}).version);
      if(first)focusCore(first);
    }
    await refreshCore();
  }
  // Install online and upload a local core are two ways to the same thing: two tabs, one shown.
  const onlineTab=bind(h('button',{className:'vpn-seg',attrs:{type:'button',role:'tab'}}),'text',L('core.online.title'));
  const uploadTab=bind(h('button',{className:'vpn-seg',attrs:{type:'button',role:'tab'}}),'text',L('core.import.title'));
  const onlinePane=h('div',{className:'vpn-core-pane',attrs:{role:'tabpanel'}},[
    node('p','vpn-subtle',L('core.online.intro')),
    h('div',{className:'vpn-fields'},[field(L('core.installVersion'),installVersion),field(L('core.via'),viaExit,L('core.via.help'))]),
    h('div',{className:'vpn-fields'},[...coreProxy.fields,field(L('core.digest'),installDigest,L('core.digest.help'),true)]),
    actions([writeButton(L('core.install'),async()=>{++coreSequence;clearTimeout(corePoll);await F.action('core_install',Object.assign({driver:coreDriver,version:installVersion.value.trim(),sha256:installDigest.value.trim()},viaExit.value?{via_exit:viaExit.value}:{},coreProxy.payload()));await refreshCore();})])
  ]);
  const uploadPane=h('div',{className:'vpn-core-pane',attrs:{role:'tabpanel',hidden:true}},[
    node('p','vpn-subtle',L('core.import.intro')),
    h('div',{className:'vpn-fields'},[field(L('core.import.file'),coreFileIn,null,true),field(L('core.import.version'),importVersion,L('core.import.version.help')),field(L('core.import.member'),importMember,L('core.import.member.help'))]),
    importProgress,actions([writeButton(L('core.import.action'),importCore)])
  ]);
  function showCoreSource(which) {
    coreSource=which==='upload' && fileArea('cores')?'upload':'online';
    onlinePane.hidden=coreSource!=='online';uploadPane.hidden=coreSource!=='upload';
    onlineTab.setAttribute('aria-selected',String(coreSource==='online'));uploadTab.setAttribute('aria-selected',String(coreSource==='upload'));
    F.requestResize();
  }
  onlineTab.addEventListener('click',()=>showCoreSource('online'));uploadTab.addEventListener('click',()=>showCoreSource('upload'));
  // Without file areas the host cannot take an upload: online install only, no switch.
  const sourceSwitch=bind(h('div',{className:'vpn-segmented',attrs:{role:'tablist',hidden:!fileArea('cores')}},[onlineTab,uploadTab]),'aria-label',L('core.source'));
  showCoreSource('online');
  const installBox=h('section',{className:'vpn-core-block vpn-core-install'},[
    h('div',{className:'vpn-core-block-head'},[node('h3','vpn-section-title veer-section-title',L('core.installNew')),sourceSwitch]),onlinePane,uploadPane]);
  versionsBox.append(
    titleRow('h3',L('core.installedVersions'),L('core.selectHint')),
    h('div',{className:'vpn-fields'},[field(L('core.installedVersions.label'),installed,null,true)]),
    actions([
      writeButton(L('core.select'),async()=>{if(!installed.value)throw new Error(T('error.chooseVersion'));await F.action('core_select',{driver:coreDriver,version:installed.value});await refreshCore();},true),
      rollbackButton,
      danger(writeButton(L('core.remove'),async()=>{if(!installed.value)throw new Error(T('error.chooseVersion'));if(!await F.confirm({title:T('core.remove.title'),message:T('core.remove.message',{version:installed.value}),confirmText:T('list.delete'),cancelText:T('action.cancel'),danger:true}))return;await F.action('core_remove',{driver:coreDriver,version:installed.value});await refreshCore();},true))
    ]));
  coreDetails.append(
    h('div',{className:F.classes.card+' vpn-panel vpn-core-summary'},[
      h('div',{className:'vpn-heading'},[h('div',{className:'vpn-core-title'},[coreName,coreBadge]),actions([button(L('core.refresh'),refreshCore,true)])]),
      h('div',{className:'vpn-core-current'},[node('span','vpn-caption',L('core.current')),coreVersion]),coreInfo,coreProgress]),
    h('div',{className:F.classes.card+' vpn-panel'},[installBox]),versionsCard);
  corePanel.appendChild(h('div',{className:'vpn-core-layout'},[
    bind(h('div',{className:'vpn-core-options',attrs:{role:'group'}},M.cores.map(id=>{
      const el=button('',async()=>{coreChosen=true;focusCore(id);await refreshCore();},true);
      el.className='vpn-type vpn-core-option';el.setAttribute('aria-pressed',String(id===coreDriver));
      el.stateLine=h('span',{className:'vpn-core-option-state'});
      el.append(node('strong','',M.drivers[id].name),el.stateLine,node('span','vpn-core-option-description',()=>M.drivers[id].description));
      coreOptions[id]=el;renderCoreOption(id);return el;
    })),'aria-label',L('core.list')),coreDetails
  ]));
  // Subscriptions & node library tab (DESIGN-V2.md §4.1).
  const subPanel=h('section',{className:F.classes.card+' vpn-panel',attrs:{hidden:true}}), subBody=h('div',{className:'vpn-sub-list'});
  const subEditorBox=h('div',{className:'vpn-sub-card',attrs:{hidden:true}}), subApplyBox=h('div',{className:'vpn-sub-card',attrs:{hidden:true}});
  const subKeyIn=h('input',{className:F.classes.input+' veer-mono',attrs:{type:'text',maxlength:32}});
  const subNameIn=h('input',{className:F.classes.input,attrs:{type:'text',maxlength:64}});
  const subUrlIn=h('input',{className:F.classes.input+' veer-mono',attrs:{type:'password',autocomplete:'off'}});
  const subUaIn=h('input',{className:F.classes.input+' veer-mono',attrs:{type:'text',value:'clash.meta/1.18'}});
  const subIntIn=h('input',{className:F.classes.input+' veer-mono',attrs:{type:'number',min:0,max:168,value:'24'}});
  const subIfaceIn=h('input',{className:F.classes.input+' veer-mono',attrs:{type:'text'}});
  const subViaIn=h('input',{className:F.classes.input+' veer-mono',attrs:{type:'text'}});
  const subIncIn=h('input',{className:F.classes.input,attrs:{type:'text'}});
  const subExcIn=h('input',{className:F.classes.input,attrs:{type:'text'}});
  const subTypesIn=h('input',{className:F.classes.input+' veer-mono',attrs:{type:'text'}});
  const subProxy=proxyInputs();
  function splitCSV(v) { return String(v || '').split(/[,;\n]+/).map(s=>s.trim()).filter(Boolean); }
  function openSubEditor(item) {
    subEditing=item?item.key:'';subApplyBox.hidden=true;
    subKeyIn.value=item?item.key:'';subKeyIn.readOnly=!!item;
    subNameIn.value=item?(item.name || item.key):'';
    subUrlIn.value='';subUrlIn.placeholder=item?T('sub.field.urlKeep'):'https://...';
    subUaIn.value=item?(item.user_agent || 'clash.meta/1.18'):'clash.meta/1.18';
    subIntIn.value=item && item.interval_hours!=null?String(item.interval_hours):'24';
    subIfaceIn.value=item?(item.interface || ''):'';
    subViaIn.value=item?(item.via_exit || ''):'';
    subProxy.set(item);
    const f=(item && item.filter) || {};
    subIncIn.value=(f.include || []).join(', ');subExcIn.value=(f.exclude || []).join(', ');subTypesIn.value=(f.types || []).join(', ');
    refill(subEditorBox,
      node('h3','vpn-section-title veer-section-title',item?T('sub.edit',{key:item.key}):T('sub.new')),
      h('div',{className:'vpn-fields'},[
        field(T('sub.field.key'),subKeyIn),field(T('sub.field.name'),subNameIn),field(T('sub.field.url'),subUrlIn),
        field(T('sub.field.ua'),subUaIn),field(T('sub.field.interval'),subIntIn),field(T('sub.field.interface'),subIfaceIn),
        field(T('sub.field.viaExit'),subViaIn),...subProxy.fields,field(T('sub.field.include'),subIncIn),field(T('sub.field.exclude'),subExcIn),
        field(T('sub.field.types'),subTypesIn)
      ]),
      actions([
        writeButton(T('sub.save'),async()=>{
          const payload={key:item?item.key:subKeyIn.value.trim(),name:subNameIn.value.trim(),user_agent:subUaIn.value.trim(),
            interval_hours:Number(subIntIn.value || 0),interface:subIfaceIn.value.trim(),via_exit:subViaIn.value.trim(),
            filter:{include:splitCSV(subIncIn.value),exclude:splitCSV(subExcIn.value),types:splitCSV(subTypesIn.value)}};
          if (subUrlIn.value.trim()) payload.url=subUrlIn.value.trim();
          Object.assign(payload,subProxy.payload());
          // A new one does not take the place of a stored one: its address could not be read back.
          if (!item) {
            await loadSubs();
            if (subsList.some(s=>s.key===payload.key)) throw new Error(T('error.subTaken',{name:payload.key}));
          }
          await F.action('sub_save',payload);subUrlIn.value='';subEditorBox.hidden=true;subEditing=null;
          say('sub.saved');await loadSubs();
        }),
        button(T('action.cancel'),async()=>{subEditorBox.hidden=true;subEditing=null;subUrlIn.value='';},true)
      ])
    );
    subEditorBox.hidden=false;F.requestResize();
  }
  function driverName(id) { return (M.drivers[id] || {}).name || String(id || ''); }
  function openSubApply(item) {
    subApplying=item;subEditorBox.hidden=true;
    const proxyProfiles=records.filter(r=>M.cores.includes(r.data && r.data.driver));
    if (!proxyProfiles.length) { say('sub.noProfile',null,'error'); return; }
    const targetSel=h('select',{className:F.classes.input},proxyProfiles.map(r=>h('option',{attrs:{value:r.key},text:r.key+' ('+driverName(r.data.driver)+')'})));
    const presetSel=h('select',{className:F.classes.input},['select_auto','select_fallback','select_balance','select','none'].map(p=>h('option',{attrs:{value:p},text:T('sub.preset.'+p)})));
    refill(subApplyBox,
      node('h3','vpn-section-title veer-section-title',T('sub.applyTitle',{name:item.name || item.key})),
      h('div',{className:'vpn-fields'},[field(T('sub.targetProfile'),targetSel),field(T('sub.groupPreset'),presetSel)]),
      actions([
        writeButton(T('sub.applyAction'),async()=>{
          await F.action('sub_apply_to_profile',{subscription:item.key,profile:targetSel.value,group_preset:presetSel.value});
          subApplyBox.hidden=true;subApplying=null;
          say('sub.applied',{profile:targetSel.value});
        }),
        button(T('action.cancel'),async()=>{subApplyBox.hidden=true;subApplying=null;},true)
      ])
    );
    subApplyBox.hidden=false;F.requestResize();
  }
  function renderSubs() {
    if (!subsList.length) {
      redraw(subBody,node('p','vpn-subtle',T('sub.empty')));F.requestResize();return;
    }
    redraw(subBody,...subsList.map(item=>{
      const parts=[
        h('div',{className:'vpn-heading'},[
          h('div',null,[node('strong','',item.name || item.key),node('span','vpn-caption',' · '+item.key+' · '+T('sub.meta',{count:item.node_count || 0,format:item.format || '—'})+proxyNote(item))]),
          actions([
            writeButton(T('sub.refresh'),async()=>{
              // The refresh runs in the action; what it did comes back through the list.
              try {await F.action('sub_refresh',{key:item.key});}
              finally {await loadSubs().catch(()=>{});}
              const done=subsList.find(s=>s.key===item.key);
              say(...(done && done.last_sync?subSyncMessage(done.last_sync):['sub.refreshed']));
            },true),
            // The list comes without node lists; opening one reads that subscription's first nodes.
            button(T('sub.nodes'),async()=>{subPreviewKey=subPreviewKey===item.key?'':item.key;if(subPreviewKey)await loadSubs();else renderSubs();},true),
            writeButton(T('sub.applyProfile'),async()=>openSubApply(item),true),
            writeButton(T('list.edit'),async()=>openSubEditor(item),true),
            danger(writeButton(T('list.delete'),async()=>{
              if (!await F.confirm({title:T('sub.deleteTitle',{key:item.key}),message:T('sub.deleteMessage'),confirmText:T('list.delete'),cancelText:T('action.cancel'),danger:true})) return;
              await F.action('sub_delete',{key:item.key});say('sub.deleted',{key:item.key});await loadSubs();
            },true))
          ])
        ])
      ];
      if (item.userinfo && item.userinfo.total>0) {
        const used=(item.userinfo.upload || 0)+(item.userinfo.download || 0);
        const pct=Math.min(100,Math.round(used*100/item.userinfo.total));
        const exp=item.userinfo.expire?new Date(item.userinfo.expire*1000).toLocaleDateString(I.locale()):'—';
        parts.push(node('p','vpn-caption',T('sub.userinfo',{used:bytes(used),total:bytes(item.userinfo.total),expire:exp})));
        parts.push(h('div',{className:'vpn-sub-bar'},[h('span',{attrs:{style:'width:'+pct+'%'}})]));
      }
      if (item.last_sync && item.last_sync.at) parts.push(node('p','vpn-caption',T('sub.lastSync',{time:new Date(item.last_sync.at).toLocaleString(I.locale()),result:T(...subSyncMessage(item.last_sync))})));
      if (item.last_error) parts.push(errorView(errorInfo(item.last_error)));
      if (subPreviewKey===item.key && Array.isArray(item.nodes) && item.nodes.length) {
        parts.push(wrapFirst(monoColumns(F.table([T('sub.col.name'),T('sub.col.protocol'),T('sub.col.endpoint'),T('sub.col.drivers')],item.nodes.slice(0,50).map(n=>[
          n.name || '',n.protocol || '',(n.server || '')+':'+(n.port || ''),(n.compatible_drivers || []).map(driverName).join(', ')
        ])),[2]),[2]));
        if ((item.node_count || 0)>item.nodes.length) parts.push(node('p','vpn-caption',T('sub.nodesFirst',{shown:item.nodes.length,total:item.node_count})));
      }
      const card=h('div',{className:'vpn-sub-card'},parts);
      card.patchKey='sub:'+item.key;
      return card;
    }));
    lockWrites();F.requestResize();
  }
  // What a refresh did to the outlets bound to the subscription.
  function subSyncMessage(s) {
    const restarted=s.restarted || [], unchanged=s.unchanged || [], failed=s.failed || [], waiting=s.waiting || [];
    const rebuilt=(s.updated || []).filter(k=>![unchanged,restarted,failed,waiting].some(list=>list.includes(k)));
    if (failed.length) return ['sub.sync.failed',{keys:failed.join(', ')},'warning'];
    if (waiting.length) return ['sub.sync.waiting',{keys:waiting.join(', ')}];
    if (restarted.length) return ['sub.sync.restarted',{keys:restarted.join(', ')}];
    if (rebuilt.length) return ['sub.sync.rebuilt',{keys:rebuilt.join(', ')}];
    return [s.nodes_changed?'sub.sync.nodes':'sub.sync.unchanged'];
  }
  async function loadSubs() {
    const res=await F.action('sub_list',subPreviewKey?{nodes:subPreviewKey}:{});
    subsList=(res && res.result && res.result.items) || (res && res.items) || [];
    renderSubs();settled('subscriptions');
  }
  subPanel.append(
    h('div',{className:'vpn-heading'},[titleRow('h2',L('sub.title'),L('sub.intro'),' '),actions([writeButton(L('sub.new'),async()=>openSubEditor(null)),button(L('api.refresh'),loadSubs,true)])]),
    subEditorBox,subApplyBox,subBody
  );

  // Rule sets (control.files.v1): a file streams straight into the plugin's
  // rulesets area, file_verify checks it, and a core gets the ones its
  // configuration names in its work directory. Nothing here polls.
  const rulePanel=h('section',{className:F.classes.card+' vpn-panel',attrs:{hidden:true}}), ruleBody=h('div',{className:'vpn-sub-list'});
  const ruleEditorBox=h('div',{className:'vpn-sub-card',attrs:{hidden:true}}), ruleRefBox=h('div',{className:'vpn-sub-card',attrs:{hidden:true}});
  const ruleUsage=node('p','vpn-subtle',''), ruleProgress=h('progress',{className:'vpn-progress',attrs:{hidden:true,max:100}});
  const ruleFileIn=bind(h('input',{attrs:{type:'file',multiple:true,hidden:true,accept:'.mrs,.yaml,.yml,.txt,.list,.srs,.json,.dat,.mmdb'}}),'aria-label',L('ruleset.upload'));
  const ruleNameIn=bind(h('input',{className:F.classes.input+' veer-mono',attrs:{type:'text',maxlength:64,autocomplete:'off',spellcheck:'false'}}),'aria-label',L('ruleset.name'));
  const ruleTextIn=area(L('ruleset.content'));ruleTextIn.classList.add('vpn-ruleset-text');
  // The chooser opens from the click itself: run() would disable the input first.
  const ruleUploadButton=bind(F.button('',()=>{if(!busy && !readOnly())ruleFileIn.click();}),'text',L('ruleset.upload'));
  ruleUploadButton.dataset.vpnWrite='1';lockWrite(ruleUploadButton);
  const ruleFiles=()=>(ruleArea && Array.isArray(ruleArea.files))?ruleArea.files:[];
  // Remote sources by file name (DESIGN-V2.md §4.6); the page never sees a URL's query.
  // Of the source editor: its file, and whether that had a source when it opened.
  let ruleSources={}, sourceEditing=null, sourceKnown=false;
  async function readSources() {
    const read=await F.data.list('ruleset_sources'), sources={};
    (Array.isArray(read)?read:(read && read.records) || []).forEach(r=>{if(r && r.data && r.data.name)sources[r.data.name]=r.data;});
    return sources;
  }
  // The number of the last read of the rule sets begun, and of the one on the page.
  let ruleReads=0, ruleShown=0;
  async function loadRuleSets() {
    if (fileArea('rulesets')) {
      const read=++ruleReads, [area,sources]=await Promise.all([F.files.list('rulesets'),readSources().catch(()=>null)]);
      if(read<ruleShown)return;
      ruleShown=read;ruleArea=area;if(sources)ruleSources=sources;
    }
    renderRuleSets();ruleAreaChanged();settled('rulesets');
  }
  const progressOf=bar => p=>{if(p && p.total)bar.value=Math.min(100,100*p.loaded/p.total);};
  // Asks before a file is replaced. The host replaces one without a question,
  // so the files are read again first: the page may not have them all.
  async function readFiles() { ruleArea=await F.files.list('rulesets'); }
  async function replaceOK(name) {
    if (!ruleFiles().some(f=>f.name===name)) return true;
    return F.confirm({title:T('ruleset.overwrite.title'),message:T('ruleset.overwrite.message',{name}),confirmText:T('ruleset.overwrite.confirm'),cancelText:T('action.cancel'),danger:true});
  }
  async function uploadRuleSets(list) {
    const files=Array.from(list || []);ruleFileIn.value='';
    if (!files.length) return;
    ruleProgress.hidden=false;F.requestResize();
    try {
      await readFiles();
      for (const file of files) {
        const name=M.fileName(file.name);
        if (!name || !M.ruleFile(name)) throw new Error('[ruleset_unsupported] '+file.name);
        if (!await replaceOK(name)) continue;
        ruleProgress.value=0;
        await F.files.put('rulesets',name,file,{onProgress:progressOf(ruleProgress)});
        say('ruleset.uploaded',{name});
      }
    } finally {ruleProgress.hidden=true;await loadRuleSets().catch(()=>{});}
  }
  ruleFileIn.addEventListener('change',()=>run(()=>uploadRuleSets(ruleFileIn.files)));
  const geoKinds={'GeoSite.dat':'ruleset.kind.geosite','GeoIP.dat':'ruleset.kind.geoip','Country.mmdb':'ruleset.kind.mmdb','GeoLite2-ASN.mmdb':'ruleset.kind.asn'};
  function ruleKindText(name) { const k=M.ruleFile(name);return !k?'—':T(k.kind==='geo'?geoKinds[k.name]:'ruleset.kind.'+k.format); }
  function renderRuleSets() {
    if (!fileArea('rulesets')) {ruleUsage.hidden=true;redraw(ruleBody,node('p','vpn-subtle',T('ruleset.unsupported')));F.requestResize();return;}
    const files=ruleFiles(), byName=new Map(files.map(f=>[f.name,f]));
    ruleUsage.hidden=false;setMessage(ruleUsage,'ruleset.usage',{count:files.length,max:(ruleArea && ruleArea.max_files) || 0,size:bytes((ruleArea && ruleArea.bytes) || 0)});
    // A remote rule set shows before its first download too.
    const names=[...new Set([...files.map(f=>f.name),...Object.keys(ruleSources)])].sort((a,b)=>a.localeCompare(b));
    if (!names.length) {redraw(ruleBody,node('p','vpn-subtle',T('ruleset.empty')));F.requestResize();return;}
    redraw(ruleBody,...names.map(name=>{
      const f=byName.get(name), s=ruleSources[name], kind=M.ruleFile(name);
      // A downloaded file is replaced by the next download: no editor for it.
      const editable=!!(f && !s && kind && kind.text && f.bytes<=4*1048576);
      const item=h('div',{className:'vpn-sub-card vpn-ruleset-item'},[h('div',{className:'vpn-heading'},[
        h('div',{className:'vpn-ruleset-name'},[h('strong',{className:F.classes.mono,text:name}),
          f?node('span','vpn-caption',' · '+ruleKindText(name)+' · '+bytes(f.bytes)+' · '):node('span','vpn-caption',' · '+ruleKindText(name)+' · '+T('ruleset.source.notYet')),
          f?when(Date.parse(f.updated_at) || 0):null]),
        actions([
          f?button(T('ruleset.use'),async()=>openRuleRef(f),true):null,
          editable?button(T('ruleset.edit'),async()=>openRuleEditor(f),true):null,
          s?writeButton(T('ruleset.source.updateNow'),async()=>updateSource(name),true):null,
          writeButton(T(s?'ruleset.source.edit':'ruleset.source.add'),async()=>openSourceEditor(name),true),
          danger(writeButton(T('list.delete'),async()=>{
            if(!await F.confirm({title:T('ruleset.delete.title'),message:T(s?'ruleset.delete.remote':'ruleset.delete.message',{name}),confirmText:T('list.delete'),cancelText:T('action.cancel'),danger:true}))return;
            // The file first: one in use stays, and so does its source.
            if (f) await F.files.remove('rulesets',name);
            if (s) await F.action('ruleset_source_delete',{name});
            say('ruleset.deleted',{name});await loadRuleSets();
          },true))
        ].filter(Boolean))
      ]),s?sourceView(s):null]);
      item.patchKey='ruleset:'+name;
      return item;
    }));
    lockWrites();F.requestResize();
  }
  const sourceStates={never:['ruleset.source.state.never','off'],ready:['ruleset.source.state.ready','live'],error:['ruleset.source.state.error','error']};
  // Where a remote rule set comes from, how often, and how its last check went.
  function sourceView(s) {
    const list=value=>Array.isArray(value)?value:[];
    const state=sourceStates[s.state] || sourceStates.never, fresh=s.last_updated_at && s.last_updated_at===s.last_checked_at;
    return h('div',{className:'vpn-ruleset-source'},[
      h('div',{className:'vpn-ruleset-source-line'},[pill(T(state[0]),state[1]),h('span',{className:F.classes.mono+' vpn-ruleset-url',text:s.url_display || ''})]),
      node('p','vpn-caption',(s.via_exit?T('core.via.exit',{key:s.via_exit}):T('core.via.direct'))+proxyNote(s)+' · '+(s.interval_hours>0?T('ruleset.source.every',{hours:s.interval_hours}):T('ruleset.source.manual'))),
      h('p',{className:'vpn-caption'},[node('span','',T('ruleset.source.checked')+' '),when(s.last_checked_at),node('span','',' · '+T('ruleset.source.updated')+' '),when(s.last_updated_at)]),
      fresh && list(s.reloaded).length?node('p','vpn-caption',T('ruleset.source.reloaded',{keys:list(s.reloaded).join(', ')})):null,
      fresh && list(s.restarted).length?node('p','vpn-caption',T('ruleset.source.restarted',{keys:list(s.restarted).join(', ')})):null,
      // A core that keeps its earlier rules, until it starts again.
      ...list(s.refused).map(r=>errorView(errorInfo('[ruleset_refused] '+r.key+': '+r.error))),
      s.state==='error' && s.last_error?errorView(errorInfo(s.last_error)):null]);
  }
  const sourceBox=h('div',{className:'vpn-sub-card vpn-ruleset-source-editor',attrs:{hidden:true}});
  const sourceNameIn=bind(h('input',{className:F.classes.input+' '+F.classes.mono,attrs:{type:'text',maxlength:64,autocomplete:'off',spellcheck:'false'}}),'aria-label',L('ruleset.name'));
  const sourceUrlIn=bind(h('input',{className:F.classes.input+' '+F.classes.mono,attrs:{type:'url',maxlength:2048,autocomplete:'off',spellcheck:'false'}}),'aria-label',L('ruleset.source.url'));
  const sourceViaIn=bind(h('select',{className:F.classes.input}),'aria-label',L('ruleset.source.via'));
  const sourceHoursIn=input(L('ruleset.source.interval'),24,'number');sourceHoursIn.min='0';sourceHoursIn.max='168';
  const sourceProxy=proxyInputs(true);
  function closeSourceEditor() { sourceBox.hidden=true;sourceEditing=null;sourceUrlIn.value='';F.requestResize(); }
  function openSourceEditor(name) {
    closeRuleEditor();ruleRefBox.hidden=true;
    const s=name?ruleSources[name]:null;sourceEditing=name || '';sourceKnown=!!s;
    sourceNameIn.value=name || '';sourceNameIn.readOnly=!!name;
    sourceUrlIn.value='';sourceUrlIn.placeholder=s?T('ruleset.source.url.keep',{url:s.url_display}):'https://';
    // A chosen exit stays listed while it is not applied, so saving keeps it.
    const exits=appliedExits();if(s && s.via_exit && !exits.includes(s.via_exit))exits.push(s.via_exit);
    sourceViaIn.replaceChildren(h('option',{attrs:{value:''},text:T('core.via.direct')}),...exits.map(key=>h('option',{attrs:{value:key},text:T('core.via.exit',{key})})));
    sourceViaIn.value=(s && s.via_exit) || '';sourceHoursIn.value=String(s?s.interval_hours:24);
    sourceProxy.set(s);
    refill(sourceBox,
      node('h3','vpn-section-title veer-section-title',name?T('ruleset.source.editTitle',{name}):T('ruleset.source.newTitle')),
      node('p','vpn-subtle',T('ruleset.source.intro')),
      h('div',{className:'vpn-fields vpn-fields-3'},[
        field(T('ruleset.name'),sourceNameIn,T('ruleset.source.name.help')),field(T('ruleset.source.via'),sourceViaIn,T('ruleset.source.via.help')),
        field(T('ruleset.source.interval'),sourceHoursIn,T('ruleset.source.interval.help')),field(T('ruleset.source.url'),sourceUrlIn,T('ruleset.source.url.help'),true),...sourceProxy.fields]),
      actions([writeButton(T('ruleset.source.saveUpdate'),async()=>saveSource(true)),writeButton(T('ruleset.source.save'),async()=>saveSource(false),true),
        button(T('action.cancel'),async()=>closeSourceEditor(),true),
        s?danger(writeButton(T('ruleset.source.remove'),async()=>{await F.action('ruleset_source_delete',{name});closeSourceEditor();say('ruleset.source.removed',{name});await loadRuleSets();},true)):null]));
    sourceBox.hidden=false;lockWrites();F.requestResize();reveal(sourceBox);
  }
  async function saveSource(update) {
    const typed=sourceNameIn.value.trim(), name=sourceEditing || M.fileName(typed);
    if (!name || !M.ruleFile(name)) throw new Error('[ruleset_unsupported] '+typed);
    const hours=Number(sourceHoursIn.value);
    if (sourceHoursIn.value.trim()==='' || !Number.isInteger(hours) || hours<0 || hours>168) throw new Error(T('ruleset.source.interval.invalid'));
    // A new source does not take the place of one stored on another page: its
    // address and login could not be read back.
    if (!sourceKnown) {
      [ruleSources]=await Promise.all([readSources(),readFiles()]);
      if (ruleSources[name]) {renderRuleSets();throw new Error(T('error.sourceTaken',{name}));}
      // A download replaces an uploaded file of the same name.
      if (!sourceEditing && !await replaceOK(name)) return;
    }
    await F.action('ruleset_source_save',Object.assign({name,url:sourceUrlIn.value.trim(),via_exit:sourceViaIn.value,interval_hours:hours},sourceProxy.payload()));
    closeSourceEditor();
    if (update) await updateSource(name);else {say('ruleset.source.saved',{name});await loadRuleSets();}
  }
  // What new content did to the outlets that use it.
  function sourceMessage(name,s) {
    const reloaded=s.reloaded || [], restarted=s.restarted || [], refused=s.refused || [];
    if (refused.length) return ['ruleset.source.updatedRefused',{name,keys:refused.map(r=>r.key).join(', ')},'warning'];
    if (reloaded.length && restarted.length) return ['ruleset.source.updatedMixed',{name,reloaded:reloaded.join(', '),restarted:restarted.join(', ')}];
    if (restarted.length) return ['ruleset.source.updatedRestart',{name,keys:restarted.join(', ')}];
    if (reloaded.length) return ['ruleset.source.updatedReload',{name,keys:reloaded.join(', ')}];
    if (s.direct) return ['ruleset.source.updatedDirect',{name}];
    return ['ruleset.source.updatedOk',{name}];
  }
  // The update runs in the action; its result comes back through the list.
  async function updateSource(name) {
    say('ruleset.source.updating',{name},'info');
    try {await F.action('ruleset_update',{name});}
    finally {await loadRuleSets().catch(()=>{});}
    const s=ruleSources[name] || {};
    if (s.changed===true || (s.changed==null && s.last_updated_at && s.last_updated_at===s.last_checked_at)) say(...sourceMessage(name,s));
    else say('ruleset.source.unchanged',{name});
  }
  function closeRuleEditor() { ruleEditorBox.hidden=true;ruleEditing=null;ruleTextIn.value='';ruleTextIn.readOnly=false;F.requestResize(); }
  // Counts the openings: the text asked for by an earlier one is older.
  let ruleOpening=0;
  function openRuleEditor(f) {
    const opening=++ruleOpening, waits=()=>opening===ruleOpening && !!f && ruleEditing===f.name;
    ruleRefBox.hidden=true;sourceBox.hidden=true;ruleEditing=f?f.name:'';
    ruleNameIn.value=f?f.name:'';ruleNameIn.readOnly=!!f;ruleTextIn.value='';ruleTextIn.placeholder=f?T('ruleset.loading'):'';
    // Nothing is typed into a file, or saved over it, before its text is here.
    ruleTextIn.readOnly=!!f;
    refill(ruleEditorBox,
      node('h3','vpn-section-title veer-section-title',f?T('ruleset.editTitle',{name:f.name}):T('ruleset.newTitle')),
      h('div',{className:'vpn-fields'},[field(T('ruleset.name'),ruleNameIn,T('ruleset.name.help'))]),
      field(T('ruleset.content'),ruleTextIn,T('ruleset.content.help'),true),
      actions([writeButton(T('ruleset.save'),saveRuleSet),button(T('action.cancel'),async()=>closeRuleEditor(),true)]));
    ruleEditorBox.hidden=false;lockWrites();F.requestResize();reveal(ruleEditorBox);
    if (f) F.files.text('rulesets',f.name).then(got=>{if(waits() && ruleTextIn.readOnly){ruleTextIn.value=got.text;ruleTextIn.placeholder='';ruleTextIn.readOnly=false;F.requestResize();}})
      .catch(error=>{if(waits()){closeRuleEditor();failed(error);}});
  }
  async function saveRuleSet() {
    if (ruleTextIn.readOnly) {say('ruleset.loading',null,'info');return;}
    const name=ruleEditing || M.fileName(ruleNameIn.value.trim()), kind=M.ruleFile(name);
    if (!name || !kind || !kind.text) throw new Error(T('ruleset.textOnly'));
    if (!ruleEditing) {
      await readFiles();
      if (!await replaceOK(name)) return;
    }
    await F.files.put('rulesets',name,ruleTextIn.value);
    closeRuleEditor();say('ruleset.saved',{name});await loadRuleSets();
  }
  async function copySnippet(text,el) {
    try {await navigator.clipboard.writeText(text);say('ruleset.copied');}
    catch (_) {const range=document.createRange();range.selectNodeContents(el);const selection=window.getSelection();selection.removeAllRanges();selection.addRange(range);say('ruleset.copyManual');}
  }
  function openRuleRef(f) {
    closeRuleEditor();sourceBox.hidden=true;
    const kind=M.ruleFile(f.name), driver=kind?kind.driver:'mihomo', snippet=M.rulesetSnippet(f.name);
    const pre=h('pre',{className:'vpn-snippet '+F.classes.mono,text:snippet});
    refill(ruleRefBox,
      node('h3','vpn-section-title veer-section-title',T('ruleset.useTitle',{name:f.name})),
      node('p','vpn-subtle',T(kind && kind.kind==='geo'?'ruleset.useGeo':'ruleset.useManaged')),
      kind && kind.kind!=='geo'?h('p',{className:'vpn-ruleset-path'},[node('span','vpn-caption',T('ruleset.path')+' '),h('code',{className:F.classes.mono,text:M.rulesetPath(f.name,driver)})]):null,
      h('div',{className:F.classes.field+' vpn-wide'},[label(T('ruleset.snippet',{name:M.drivers[driver].name}),T('ruleset.snippet.help')),pre]),
      actions([button(T('ruleset.copy'),async()=>copySnippet(snippet,pre),true),button(T('ruleset.close'),async()=>{ruleRefBox.hidden=true;F.requestResize();},true)]));
    ruleRefBox.hidden=false;F.requestResize();reveal(ruleRefBox);
  }
  rulePanel.append(
    h('div',{className:'vpn-heading'},[titleRow('h2',L('ruleset.title'),L('ruleset.intro'),' '),actions([ruleUploadButton,writeButton(L('ruleset.new'),async()=>openRuleEditor(null),true),
      writeButton(L('ruleset.source.new'),async()=>openSourceEditor(null),true),button(L('api.refresh'),loadRuleSets,true)])]),
    ruleUsage,ruleProgress,ruleFileIn,ruleEditorBox,ruleRefBox,sourceBox,ruleBody
  );

  const outletTab=h('button',{className:'vpn-tab',attrs:{type:'button',role:'tab','aria-selected':'true'}},[bind(document.createTextNode(''),'text',L('tab.outlets')),count]);
  const subTab=bind(h('button',{className:'vpn-tab',attrs:{type:'button',role:'tab','aria-selected':'false'}}),'text',L('tab.subscriptions'));
  const coreTab=bind(h('button',{className:'vpn-tab',attrs:{type:'button',role:'tab','aria-selected':'false'}}),'text',L('tab.cores'));
  const steerTab=bind(h('button',{className:'vpn-tab',attrs:{type:'button',role:'tab','aria-selected':'false'}}),'text',L('tab.steering'));
  const ruleTab=bind(h('button',{className:'vpn-tab',attrs:{type:'button',role:'tab','aria-selected':'false',hidden:!fileArea('rulesets')}}),'text',L('tab.rulesets'));
  function switchTab(tab) {
    outletPanel.hidden=tab!=='outlets';subPanel.hidden=tab!=='subscriptions';corePanel.hidden=tab!=='cores';steerPanel.hidden=tab!=='steering';rulePanel.hidden=tab!=='rulesets';
    createOutletButton.classList.toggle('secondary',tab!=='outlets' || !editor.hidden);
    outletTab.setAttribute('aria-selected',String(tab==='outlets'));subTab.setAttribute('aria-selected',String(tab==='subscriptions'));coreTab.setAttribute('aria-selected',String(tab==='cores'));steerTab.setAttribute('aria-selected',String(tab==='steering'));ruleTab.setAttribute('aria-selected',String(tab==='rulesets'));
    showFault();
    if(tab==='cores')load('cores',openCores);else{++coreSequence;clearTimeout(corePoll);}
    if(tab==='steering')load('steering',loadSteering);
    if(tab==='subscriptions')load('subscriptions',loadSubs);
    if(tab==='rulesets')load('rulesets',loadRuleSets);
    if(tab!=='outlets'){stopApiPoll();stopLogsPoll();}
    else if(panelKind)placePanel();
    F.requestResize();
  }
  outletTab.addEventListener('click',()=>switchTab('outlets'));subTab.addEventListener('click',()=>switchTab('subscriptions'));coreTab.addEventListener('click',()=>switchTab('cores'));steerTab.addEventListener('click',()=>switchTab('steering'));ruleTab.addEventListener('click',()=>switchTab('rulesets'));
  const refreshOutletButton=button(L('action.refreshOutlets'),reload,true);
  const createOutletButton=writeButton(L('action.newOutlet'),async()=>{switchTab('outlets');await openEditor();});
  createOutletButton.dataset.vpnNew='1';lockWrite(createOutletButton);
  const page=h('main',{className:F.classes.page+' vpn-page'},[h('div',{className:F.classes.stack},[
    actions([refreshOutletButton, createOutletButton]),kpis,
    bind(h('nav',{className:'vpn-nav',attrs:{role:'tablist'}},[outletTab,subTab,coreTab,ruleTab,steerTab]),'aria-label',L('page.nav')),noticeBox,outletPanel,subPanel,corePanel,rulePanel,steerPanel
  ])]);
  // Rerendering keeps every input value; only the open state of the rebuilt proxy section needs restoring.
  function relocalize() {
    bound.forEach(put);peers.forEach(p=>p.bound.forEach(put));
    dynamic.forEach((value,el)=>{el.textContent=T(value.key,value.params);});
    const advancedOpen=!!driverSpecific.querySelector('.vpn-proxy-advanced[open]');
    renderDriver();
    if(advancedOpen)driverSpecific.querySelector('.vpn-proxy-advanced').open=true;
    if(!nodeNames.length)nodeOptions([],0);
    renderList();
    if(coreStatus) {const chosen=installed.value;M.cores.forEach(renderCoreOption);setCoreStatus(coreStatus);installed.value=chosen;}
    // A steering tab shown once keeps its draft; rebuild it hidden or not.
    if(steering && steerTop.firstChild) {renderSteering();renderStats();}
    if(subsList.length) renderSubs();
    if(ruleArea) renderRuleSets();
    viaSignature='';fillViaExits();
    if(!detailPanel.hidden && detailKey) renderDetails(detailKey);
    renderApi();showFault();
    lockWrites();lockTypes();
    F.requestResize();
  }
  if (F.onLocaleChange) F.onLocaleChange(relocalize);
  if (F.onReadOnlyChange) F.onReadOnlyChange(lockWrites);
  window.addEventListener('pagehide',()=>{++coreSequence;clearTimeout(corePoll);clearTimeout(statusPoll);clearTimeout(healthPoll);clearTimeout(runtimePoll);stopApiPoll();stopLogsPoll();clearSecrets();shownConfig=null;clientConfig.replaceChildren();});
  document.body.replaceChildren(page);
      if (F.headerActions) F.headerActions([refreshOutletButton, createOutletButton]);load('outlets',reload);
})();
