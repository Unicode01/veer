(function (root) {
  'use strict';
  // Messages come from i18n.js: window.VPNI18n in the page, require() under Node.
  function t(key, params) {
    const i18n = root.VPNI18n || (typeof module === 'object' && module.exports ? require('./i18n.js') : null);
    return i18n ? i18n.t(key, params) : key;
  }
  // Names and descriptions are read when rendered, so they follow the current locale.
  const driver = (name, short, id) => ({short, get name() { return name || t('driver.' + id + '.name'); }, get description() { return t('driver.' + id + '.description'); }});
  const drivers = {
    wireguard: driver('WireGuard', 'WG', 'wireguard'),
    mihomo: driver('Mihomo', 'M', 'mihomo'),
    sing_box: driver('sing-box', 'S', 'sing_box'),
    xray: driver('Xray', 'X', 'xray'),
    tun: driver('', 'T', 'tun')
  };
  // Managed proxy cores take share links and listeners; Mihomo and sing-box also have a control API.
  const cores = ['mihomo', 'sing_box', 'xray'], controllers = ['mihomo', 'sing_box'];
  // An exit is a VPN WAN; a service runs a core with listeners only; a server takes WireGuard clients.
  const roles = driver => driver === 'wireguard' ? ['exit', 'server'] : cores.includes(driver) ? ['exit', 'service'] : ['exit'];
  const role = data => (data && data.role) || 'exit';
  // The profile fields each kind keeps; anything else belongs to another driver or role.
  const core = ['core_path', 'config_secret', 'upstream_interface', 'upstream_ip', 'max_restarts', 'startup_timeout_seconds', 'controller'];
  const shapes = {
    wireguard: ['slot', 'mtu', 'listen_port', 'addresses', 'remote_routes', 'peers'],
    tun: ['slot', 'mtu', 'addresses', 'tun_interface', 'tun_alias'],
    core: ['slot', 'mtu', 'addresses', 'kernel_tcp', ...core],
    service: ['role', ...core],
    server: ['role', 'listen_port', 'mtu', 'addresses', 'peers', 'endpoint_host', 'client_dns', 'client_allowed_ips', 'masquerade']
  };
  function keep(value, names) {
    Object.keys(value).forEach(name => { if (name !== 'driver' && !names.includes(name)) delete value[name]; });
    return value;
  }
  const host = ip => prefix(ip + (ip.includes(':') ? '/128' : '/32'));
  const hostname = name => name.length <= 253 && /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/.test(name);
  const copy = value => JSON.parse(JSON.stringify(value));
  const list = value => String(value || '').split(/[,\n]+/).map(s => s.trim()).filter(Boolean);
  function prefix(value) {
    const parts=String(value).split('/'), ip=parts[0];
    if(parts.length!==2 || !/^\d+$/.test(parts[1]))return false;
    if(ip.includes(':')) {
      try {new URL('http://['+ip+']/');}catch(error){return false;}
      return !ip.includes('%') && Number(parts[1])<=128;
    }
    const octets=ip.split('.');
    return octets.length===4 && octets.every(v=>/^\d+$/.test(v) && Number(v)<=255 && String(Number(v))===v) && Number(parts[1])<=32;
  }
  function integer(value, min, max, label) {
    if (!/^\d+$/.test(String(value)) || Number(value) < min || Number(value) > max) throw new Error(t('model.range', {label, min, max}));
    return Number(value);
  }
  function identifier(key) {
    if (!/^[a-z][a-z0-9_]{0,10}$/.test(key)) throw new Error(t('model.identifier'));
    return key;
  }
  function allocation(records) {
    const used = new Set(records.filter(r => role(r.data) === 'exit').map(r => Number(r.data.slot))), keys = new Set(records.map(r => r.key));
    for (let slot=1; slot<=8; slot++) if (!used.has(slot)) {
      let key='vpn'+slot, index=1;
      while (keys.has(key)) key='vpn'+slot+'_'+index++;
      return {key, slot};
    }
    throw new Error(t('model.maxOutlets'));
  }
  function profile(fields, original, records, key) {
    identifier(key);
    const value=copy(original || {}), driver=fields.driver, kind=fields.role || 'exit';
    if (!drivers[driver]) throw new Error(t('model.chooseDriver'));
    if (!roles(driver).includes(kind)) throw new Error(t('model.chooseRole'));
    value.driver=driver;
    if (kind === 'service') return service(value, fields);
    if (kind === 'server') return server(value, fields, original);
    delete value.role;
    value.slot=integer(fields.slot,1,8,t('field.slot'));
    if (records.some(r => r.key !== key && role(r.data) === 'exit' && Number(r.data.slot) === value.slot)) throw new Error(t('model.slotTaken'));
    value.mtu=integer(fields.mtu,1280,9000,t('field.mtu'));
    const addresses=list(fields.addresses);
    const wg=driver==='wireguard';
    if (addresses.some(v => !prefix(v))) throw new Error(t(wg?'model.wgAddressInvalid':'model.wanAddressInvalid'));
    if ((driver==='wireguard' || addresses.length) && !addresses.some(v => /^\d+\.\d+\.\d+\.\d+\//.test(v))) throw new Error(t(wg?'model.wgAddressIPv4':'model.wanAddressIPv4'));
    if (driver!=='wireguard' && addresses.some(v => Number(v.split('/')[1])!==(v.includes(':')?128:32))) throw new Error(t('model.wanAddressHost'));
    if (addresses.length) value.addresses=addresses;
    else delete value.addresses;
    keep(value, shapes[cores.includes(driver) ? 'core' : driver]);
    delete value.upstream_ip;
    if (driver === 'sing_box') upstreamIP(value, fields);
    controller(value, fields);
    kernelTCP(value, fields);
    if (driver === 'wireguard') {
      value.listen_port=integer(fields.listen_port || '0',0,65535,t('field.listenPort'));
      value.remote_routes=list(fields.remote_routes);
      // A typed preshared key goes under the name its peer has, or a free one:
      // never the name of another peer, in the form or still stored.
      const names=peers=>(peers || []).map(p=>p && p.preshared_key_secret).filter(Boolean);
      const formNames=names(fields.peers.map(p=>p.original)), storedNames=names((original || {}).peers), slots=[0,1,2,3,4,5,6,7].map(n=>'psk_'+key+'_'+n);
      const secretName=own => {
        // Its old name is free again unless another peer shares it, so eight
        // peers always find one of the eight.
        const at=formNames.indexOf(own);
        if (at>=0) formNames.splice(at,1);
        const name=slots.includes(own) && !formNames.includes(own)?own
          :slots.find(s=>!formNames.includes(s) && !storedNames.includes(s)) || slots.find(s=>!formNames.includes(s));
        formNames.push(name);return name;
      };
      value.peers=fields.peers.map((peer,index) => {
        const p=copy(peer.original || {});
        p.public_key=String(peer.public_key || '').trim(); p.endpoint=String(peer.endpoint || '').trim();
        p.allowed_ips=list(peer.allowed_ips); p.keepalive=integer(peer.keepalive || '0',0,65535,t('model.keepalive'));
        if (!/^[A-Za-z0-9+/]{43}=$/.test(p.public_key)) throw new Error(t('model.peerKey',{index:index+1}));
        if (!p.allowed_ips.length) throw new Error(t('model.peerAllowedRequired',{index:index+1}));
        if (p.allowed_ips.some(v=>!prefix(v))) throw new Error(t('model.peerAllowedInvalid',{index:index+1}));
        if (p.endpoint) {
          const match=/^(\[[0-9a-fA-F:]+\]|[0-9.]+):(\d+)$/.exec(p.endpoint);
          const ip=match && match[1].replace(/[\[\]]/g,'');
          if(!match || !prefix(ip+(ip.includes(':')?'/128':'/32')) || Number(match[2])<1 || Number(match[2])>65535)throw new Error(t('model.endpoint'));
        }
        if (peer.psk) p.preshared_key_secret=secretName(p.preshared_key_secret);
        return p;
      });
      if (!value.peers.length || value.peers.length>8) throw new Error(t('model.peerCount'));
    } else if (driver === 'tun') {
      value.tun_interface=String(fields.tun_interface || '').trim(); value.tun_alias=String(fields.tun_alias || '').trim();
      if (!value.tun_interface || !value.tun_alias) throw new Error(t('model.tunRequired'));
    } else {
      value.upstream_interface=String(fields.upstream_interface || '').trim();
      if (!value.upstream_interface) throw new Error(t('model.upstreamRequired'));
    }
    return value;
  }
  function upstreamIP(value, fields) {
    const ip=String(fields.upstream_ip || '').trim();
    if (!ip) return;
    if (ip.includes('/') || !host(ip)) throw new Error(t('model.upstreamIP'));
    value.upstream_ip=ip;
  }
  // The control API is on unless turned off; only Mihomo and sing-box have one.
  function controller(value, fields) {
    if (controllers.includes(value.driver)) value.controller=fields.controller !== false;
    else delete value.controller;
  }
  // The kernel hands TCP to the core of an exit; off unless turned on.
  function kernelTCP(value, fields) {
    if (controllers.includes(value.driver) && fields.kernel_tcp) value.kernel_tcp=true;
    else delete value.kernel_tcp;
  }
  // A core with listeners only: no slot, WAN or TUN; the uplink is optional.
  function service(value, fields) {
    keep(value, shapes.service);
    value.role='service';
    const upstream=String(fields.upstream_interface || '').trim();
    if (upstream) value.upstream_interface=upstream;
    else delete value.upstream_interface;
    delete value.upstream_ip;
    if (value.driver === 'sing_box') {
      upstreamIP(value, fields);
      if (value.upstream_ip && !upstream) throw new Error(t('model.upstreamIPUplink'));
    }
    controller(value, fields);
    return value;
  }
  // A WireGuard server: its clients are added by the peer actions, so the
  // form keeps the saved ones (or the latest the page read).
  function server(value, fields, original) {
    keep(value, shapes.server);
    value.role='server';
    value.listen_port=integer(fields.listen_port,1,65535,t('field.serverPort'));
    value.mtu=integer(fields.mtu,1280,9000,t('field.mtu'));
    const addresses=list(fields.addresses);
    if (!addresses.length || addresses.length>4 || addresses.some(v => !prefix(v) || Number(v.split('/')[1])>(v.includes(':')?126:30))) throw new Error(t('model.serverAddresses'));
    value.addresses=addresses;
    const endpoint=String(fields.endpoint_host || '').trim();
    if (endpoint && !host(endpoint.replace(/^\[|\]$/g,'')) && !hostname(endpoint)) throw new Error(t('model.endpointHost'));
    if (endpoint) value.endpoint_host=endpoint.replace(/^\[|\]$/g,'');
    else delete value.endpoint_host;
    const dns=list(fields.client_dns);
    if (dns.length>4 || dns.some(v => !host(v))) throw new Error(t('model.clientDNS'));
    value.client_dns=dns;
    const allowed=list(fields.client_allowed_ips);
    if (allowed.length>16 || allowed.some(v => !prefix(v))) throw new Error(t('model.clientAllowed'));
    value.client_allowed_ips=allowed.length?allowed:['0.0.0.0/0','::/0'];
    value.masquerade=!!fields.masquerade;
    value.peers=Array.isArray(fields.server_peers)?copy(fields.server_peers):role(original)==='server'?copy((original || {}).peers || []):[];
    return value;
  }
  function importWG(text) {
    if (String(text).length>131072) throw new Error(t('model.wgTooLarge'));
    const result={profile:{driver:'wireguard',addresses:[],mtu:1420,listen_port:0,peers:[],remote_routes:[]}, privateKey:'', psks:[], warnings:[]};
    let section='', peer=null;
    for (const raw of String(text).split(/\r?\n/)) {
      const line=raw.replace(/\s*[#;].*$/,'').trim(); if (!line) continue;
      if (/^\[(Interface|Peer)\]$/i.test(line)) {
        section=line.slice(1,-1).toLowerCase();
        if (section==='interface' && result._interface) throw new Error(t('model.wgOneInterface'));
        if (section==='interface') result._interface=true;
        if (section==='peer') {peer={allowed_ips:[],keepalive:25};result.profile.peers.push(peer);result.psks.push('');}
        continue;
      }
      const match=/^([A-Za-z]+)\s*=\s*(.*)$/.exec(line);
      if (!match || !section) throw new Error(t('model.wgLine'));
      const name=match[1].toLowerCase(), value=match[2].trim();
      if (['postup','postdown','preup','predown'].includes(name)) throw new Error(t('model.wgHooks'));
      if (section==='interface') {
        if (name==='privatekey') result.privateKey=value;
        else if (name==='address') result.profile.addresses.push(...list(value));
        else if (name==='mtu') result.profile.mtu=integer(value,1280,9000,t('field.mtu'));
        else if (name==='listenport') result.profile.listen_port=integer(value,0,65535,t('field.listenPort'));
        else if (name==='dns') result.warnings.push(t('model.wgDNS'));
        else throw new Error(t('model.wgInterfaceField',{name:match[1]}));
      } else if (name==='publickey') peer.public_key=value;
      else if (name==='endpoint') peer.endpoint=value;
      else if (name==='allowedips') peer.allowed_ips.push(...list(value));
      else if (name==='persistentkeepalive') peer.keepalive=integer(value,0,65535,t('model.keepalive'));
      else if (name==='presharedkey') result.psks[result.psks.length-1]=value;
      else throw new Error(t('model.wgPeerField',{name:match[1]}));
    }
    if (!result._interface || !result.profile.addresses.length || !result.profile.peers.length || result.profile.peers.length>8) throw new Error(t('model.wgIncomplete'));
    delete result._interface;
    return result;
  }
  // Uploaded files (control.files.v1); the plugin decides the same way (src/files.rs).
  const geodata={'geosite.dat':'GeoSite.dat','geoip.dat':'GeoIP.dat','country.mmdb':'Country.mmdb','geolite2-asn.mmdb':'GeoLite2-ASN.mmdb'};
  const ruleKinds={mrs:['provider','mrs','mihomo',false],yaml:['provider','yaml','mihomo',true],yml:['provider','yaml','mihomo',true],
    txt:['provider','text','mihomo',true],list:['provider','text','mihomo',true],srs:['ruleset','binary','sing_box',false],json:['ruleset','source','sing_box',true]};
  function ruleFile(name) {
    const lower=String(name || '').toLowerCase();
    if (geodata[lower]) return {kind:'geo',name:geodata[lower],driver:'mihomo',text:false};
    const dot=lower.lastIndexOf('.'), k=dot>0?ruleKinds[lower.slice(dot+1)]:null;
    return k?{kind:k[0],format:k[1],driver:k[2],text:k[3]}:null;
  }
  // A local file's name as a file-area name: A-Z a-z 0-9 . _ -, at most 64, the extension kept.
  function fileName(name) {
    let out=String(name || '').replace(/[^A-Za-z0-9._-]+/g,'-').replace(/\.{2,}/g,'.').replace(/^[^A-Za-z0-9]+/,'');
    if (out.length>64) out=out.slice(out.length-64).replace(/^[^A-Za-z0-9]+/,'');
    return out;
  }
  // Where a core finds an uploaded rule set: its work directory.
  function rulesetPath(name,driver) { return (driver==='mihomo'?'./':'')+'veer-rulesets/'+name; }
  // What a native configuration adds to use an uploaded file.
  function rulesetSnippet(name) {
    const f=ruleFile(name);
    if (!f) return '';
    if (f.kind==='geo') {
      if (f.name==='GeoSite.dat') return 'rules:\n  - GEOSITE,cn,DIRECT';
      if (f.name==='GeoLite2-ASN.mmdb') return 'rules:\n  - IP-ASN,13335,DIRECT,no-resolve';
      return (f.name==='GeoIP.dat'?'geodata-mode: true\n':'')+'rules:\n  - GEOIP,CN,DIRECT,no-resolve';
    }
    if (f.kind==='provider') return 'rule-providers:\n  '+JSON.stringify(name)+':\n    type: file\n    behavior: '+(f.format==='mrs'?'domain':'classical')+
      '\n    format: '+f.format+'\n    path: '+rulesetPath(name,'mihomo')+'\nrules:\n  - RULE-SET,'+name+',DIRECT';
    return JSON.stringify({route:{rule_set:[{type:'local',tag:name,format:f.format,path:rulesetPath(name,'sing_box')}],rules:[{rule_set:[name],action:'route',outbound:'direct'}]}},null,2);
  }
  // The card's node: name and protocol; with strategy groups, the node the core
  // uses now and the groups that chose it; else the front hops of a chain.
  // t(key, params) localizes list.byGroup and list.via.
  function nodeLabel(n,t) {
    if (!n || !n.name) return '';
    const text=n.name+(n.type?' · '+n.type:'');
    if (n.live && Array.isArray(n.path) && n.path.length) return text+' · '+t('list.byGroup',{path:n.path.join(' → ')});
    return Array.isArray(n.via) && n.via.length?text+' · '+t('list.via',{path:n.via.map(v=>v && v.name).filter(Boolean).join(' → ')}):text;
  }
  // Where a rule-set rule can send: the fixed three, the strategy groups and,
  // next to groups, the nodes. A node called like one of the others is under
  // another name in the core (src/coreconf.rs), so its name would mean the other.
  function ruleTargets(driver,groups,nodes,t) {
    const out=[['PROXY',t('ruleset.target.proxy')],['DIRECT',t('ruleset.target.direct')],['REJECT',t('ruleset.target.reject')]];
    const taken=new Set(['PROXY','DIRECT','REJECT','direct',...(driver==='mihomo'?['REJECT-DROP','PASS','COMPATIBLE','GLOBAL']:[])]);
    const add=(name,key)=>{ if (!taken.has(name)) {taken.add(name);out.push([name,t(key,{name})]);} };
    groups.forEach(name=>add(name,'ruleset.target.group'));
    if (groups.length) nodes.forEach(node=>add(node.name,'ruleset.target.node'));
    return out;
  }
  const api={ruleTargets,drivers,cores,controllers,roles,role,copy,list,identifier,allocation,profile,importWG,ruleFile,fileName,rulesetPath,rulesetSnippet,nodeLabel};
  if (typeof module==='object' && module.exports) module.exports=api;
  else root.VPNConfig=api;
})(typeof window==='object' ? window : globalThis);
