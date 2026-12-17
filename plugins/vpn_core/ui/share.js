(function (root) {
  'use strict';
  // Shared by the sandboxed UI and the plugin runtime; no browser/Node APIs.
  const LIMIT=256*1024, MAX_NODES=128, MAX_VIA=2;
  // Messages follow the host locale in the page; the plugin runtime has no locale and uses Chinese.
  const messages={
    'zh-CN':{
      'urlEncoding':'分享链接的 URL 编码无效',
      'base64':'Base64 编码无效',
      'base64Text':'Base64 内容不是有效 UTF-8 文本',
      'port':'节点端口必须为 1–65535',
      'host':'节点地址必须是有效 IP 或 ASCII 域名',
      'hostIP':'节点 IP 地址无效',
      'bool':'链接中的布尔参数无效',
      'uuid':'节点 UUID 格式无效',
      'params':'链接含暂不支持的参数，请使用高级栏中的原生 JSON',
      'duplicateParam':'分享链接含重复或空参数',
      'format':'分享链接格式无效',
      'credentials':'分享链接缺少节点凭据',
      'address':'节点地址或端口格式无效',
      'transport':'此传输方式暂不支持链接导入，请使用原生 JSON',
      'tcpHeader':'暂不支持 TCP 伪装头，请使用原生 JSON',
      'grpcMode':'暂不支持此 gRPC 模式',
      'grpcAuthority':'暂不支持 gRPC authority，请使用原生 JSON',
      'spiderX':'暂不支持此 REALITY spiderX 参数，请使用原生 JSON',
      'path':'传输路径无效',
      'grpcService':'gRPC 服务名无效',
      'grpcServiceMissing':'gRPC 链接缺少 serviceName',
      'mihomoTrojan':'Mihomo Trojan 不支持此传输方式',
      'tlsType':'此 TLS 类型暂不支持',
      'tlsNone':'TLS 参数与 security=none 冲突',
      'alpn':'ALPN 参数无效',
      'fingerprint':'TLS 指纹暂不支持',
      'reality':'REALITY 公钥或 short ID 无效',
      'realityInsecure':'REALITY 不接受跳过证书验证',
      'realityConflict':'REALITY 参数与 TLS 类型冲突',
      'vmessJSON':'VMess Base64 JSON 无效',
      'vmessObject':'VMess 配置必须是对象',
      'vmessCert':'暂不支持此证书名称或指纹参数，请使用原生 JSON',
      'vmessAEAD':'仅支持 VMess AEAD（alterId=0）',
      'vmessHeader':'暂不支持 VMess 伪装头',
      'ssCredentials':'Shadowsocks 凭据无效',
      'ssCipher':'此 Shadowsocks 加密方式暂不支持链接导入',
      'ssCipherSingBox':'sing-box 不支持此 Shadowsocks 加密方式',
      'ssCipherXray':'Xray 不支持此 Shadowsocks 加密方式',
      'xrayProtocol':'Xray 不支持 Hysteria2 和 AnyTLS 分享链接，请改用 Mihomo 或 sing-box',
      'xrayH2':'Xray 已移除 HTTP/2 传输，请使用原生 JSON 配置 XHTTP 或改用其他传输',
      'vlessEncryption':'VLESS encryption 暂不支持',
      'vlessFlow':'此 VLESS flow 暂不支持',
      'vmessFlow':'VMess 不接受 VLESS flow',
      'trojanParams':'Trojan 链接包含其他协议参数',
      'trojanTLS':'Trojan 必须启用 TLS',
      'vision':'Vision 需要 TCP + TLS/REALITY',
      'anytlsSecurity':'AnyTLS 仅支持 TLS，不支持此 security 参数',
      'anytlsTransport':'AnyTLS 仅支持 TCP，不支持此传输方式',
      'anytlsHeader':'AnyTLS 不支持 TCP 伪装头',
      'obfs':'暂只支持 salamander 混淆',
      'obfsType':'混淆密码缺少 obfs 类型',
      'protocol':'支持 ss、vmess、vless、trojan、hysteria2 / hy2、anytls 分享链接；其他协议请使用原生 JSON',
      'portMissing':'分享链接缺少节点端口',
      'vmessCipher':'VMess 加密方式无效',
      'driver':'请选择 Mihomo、sing-box 或 Xray',
      'size':'分享内容不能为空，且不能超过 256 KiB',
      'count':'一次可导入 1–128 个节点',
      'options':'高级设置必须是对象',
      'ruleCount':'每类分流规则最多 128 条',
      'cidr':'直连网段必须是有效 CIDR',
      'dns':'DNS 服务器请填写 IPv4 地址',
      'proxyDNS':'代理 DNS 请填写 IPv4 地址，或 https:// 开头的 DoH 地址',
      'ipv6Mode':'IPv6 选项无效',
      'ipv6Hijack':'按名单屏蔽 IPv6 需要先开启 DNS 劫持',
      'dnsEntry':'名单每行填写域名、rule-set:文件名 或 geosite:分类',
      'xrayOptions':'Xray 不支持 QUIC 屏蔽、节点记忆、IPv6 名单、DNS 分流和 DoH，请改用 Mihomo 或 sing-box',
      'selected':'请选择有效节点',
      'via':'请选择有效的前置节点',
      'viaCount':'最多可设置 {{max}} 个前置节点',
      'viaConflict':'前置节点不能重复，也不能是所选节点',
      'summary':'节点名称或高级规则摘要过大，请减少节点或规则',
      'invalid':'{{label}}无效',
      'node':'第 {{index}} 个节点：{{message}}',
      'label.ssPassword':'Shadowsocks 密码',
      'label.trojanPassword':'Trojan 密码',
      'label.anytlsPassword':'AnyTLS 密码',
      'label.hy2Password':'Hysteria2 密码',
      'label.obfsPassword':'混淆密码'
    },
    'en-US':{
      'urlEncoding':'The share link has invalid URL encoding',
      'base64':'Invalid Base64 encoding',
      'base64Text':'The Base64 content is not valid UTF-8 text',
      'port':'The node port must be 1–65535',
      'host':'The node address must be a valid IP or ASCII domain name',
      'hostIP':'Invalid node IP address',
      'bool':'Invalid boolean parameter in the link',
      'uuid':'Malformed node UUID',
      'params':'The link has unsupported parameters; use native JSON in the advanced settings',
      'duplicateParam':'The share link has duplicate or empty parameters',
      'format':'Invalid share link format',
      'credentials':'The share link has no node credentials',
      'address':'Invalid node address or port',
      'transport':'This transport cannot be imported from a link yet; use native JSON',
      'tcpHeader':'TCP header obfuscation is not supported yet; use native JSON',
      'grpcMode':'This gRPC mode is not supported yet',
      'grpcAuthority':'gRPC authority is not supported yet; use native JSON',
      'spiderX':'This REALITY spiderX parameter is not supported yet; use native JSON',
      'path':'Invalid transport path',
      'grpcService':'Invalid gRPC service name',
      'grpcServiceMissing':'The gRPC link has no serviceName',
      'mihomoTrojan':'Mihomo Trojan does not support this transport',
      'tlsType':'This TLS type is not supported yet',
      'tlsNone':'TLS parameters conflict with security=none',
      'alpn':'Invalid ALPN parameter',
      'fingerprint':'This TLS fingerprint is not supported yet',
      'reality':'Invalid REALITY public key or short ID',
      'realityInsecure':'REALITY does not allow skipping certificate verification',
      'realityConflict':'REALITY parameters conflict with the TLS type',
      'vmessJSON':'Invalid VMess Base64 JSON',
      'vmessObject':'The VMess configuration must be an object',
      'vmessCert':'These certificate name or fingerprint parameters are not supported yet; use native JSON',
      'vmessAEAD':'Only VMess AEAD (alterId=0) is supported',
      'vmessHeader':'VMess header obfuscation is not supported yet',
      'ssCredentials':'Invalid Shadowsocks credentials',
      'ssCipher':'This Shadowsocks cipher cannot be imported from a link yet',
      'ssCipherSingBox':'sing-box does not support this Shadowsocks cipher',
      'ssCipherXray':'Xray does not support this Shadowsocks cipher',
      'xrayProtocol':'Xray does not support Hysteria2 or AnyTLS share links; use Mihomo or sing-box',
      'xrayH2':'Xray removed the HTTP/2 transport; configure XHTTP in native JSON or use another transport',
      'vlessEncryption':'VLESS encryption is not supported yet',
      'vlessFlow':'This VLESS flow is not supported yet',
      'vmessFlow':'VMess does not accept a VLESS flow',
      'trojanParams':'The Trojan link has parameters of another protocol',
      'trojanTLS':'Trojan requires TLS',
      'vision':'Vision requires TCP + TLS/REALITY',
      'anytlsSecurity':'AnyTLS supports only TLS, not this security parameter',
      'anytlsTransport':'AnyTLS supports only TCP, not this transport',
      'anytlsHeader':'AnyTLS does not support TCP header obfuscation',
      'obfs':'Only salamander obfuscation is supported',
      'obfsType':'The obfuscation password has no obfs type',
      'protocol':'Supported share links: ss, vmess, vless, trojan, hysteria2 / hy2 and anytls; use native JSON for other protocols',
      'portMissing':'The share link has no node port',
      'vmessCipher':'Invalid VMess cipher',
      'driver':'Choose Mihomo, sing-box or Xray',
      'size':'Share content must not be empty or exceed 256 KiB',
      'count':'Import 1–128 nodes at a time',
      'options':'Advanced settings must be an object',
      'ruleCount':'Each routing rule list allows at most 128 entries',
      'cidr':'Direct CIDRs must be valid CIDRs',
      'dns':'DNS servers must be IPv4 addresses',
      'proxyDNS':'The proxy DNS must be an IPv4 address or a DoH URL starting with https://',
      'ipv6Mode':'Invalid IPv6 option',
      'ipv6Hijack':'Blocking IPv6 by list needs the DNS hijack',
      'dnsEntry':'Each list line is a domain, rule-set:<file> or geosite:<category>',
      'xrayOptions':'Xray cannot block QUIC, keep selections, filter IPv6, split DNS or use DoH; use Mihomo or sing-box',
      'selected':'Choose a valid node',
      'via':'Choose a valid front node',
      'viaCount':'At most {{max}} front nodes are allowed',
      'viaConflict':'Front nodes must differ from each other and from the selected node',
      'summary':'Node names or advanced rules are too large; use fewer nodes or rules',
      'invalid':'Invalid {{label}}',
      'node':'Node {{index}}: {{message}}',
      'label.ssPassword':'Shadowsocks password',
      'label.trojanPassword':'Trojan password',
      'label.anytlsPassword':'AnyTLS password',
      'label.hy2Password':'Hysteria2 password',
      'label.obfsPassword':'obfuscation password'
    }
  };
  function msg(key,params) {
    const host=root.VeerPluginHost, dict=messages[host && host.locale==='en-US'?'en-US':'zh-CN'];
    return dict[key].replace(/\{\{(\w+)\}\}/g,(_,name)=>String(params[name]));
  }
  const fail=text=>{throw new Error(text);};
  const own=(o,k)=>Object.prototype.hasOwnProperty.call(o,k);
  const object=v=>v && typeof v==='object' && !Array.isArray(v);
  function byteSize(s) {return encodeURIComponent(s).replace(/%[a-f0-9]{2}|[^%]/gi,'x').length;}
  function decode(value) {
    try {return decodeURIComponent(value);} catch(e) {fail(msg('urlEncoding'));}
  }
  function base64(value) {
    const s=String(value).replace(/\s/g,'').replace(/-/g,'+').replace(/_/g,'/');
    if(!s || s.length>LIMIT || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.replace(/=+$/,'').length%4===1 || (s.includes('=') && s.length%4)) fail(msg('base64'));
    const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', data=s.replace(/=+$/,'');
    let bits=0, count=0, escaped='';
    for(let i=0;i<data.length;i++) {
      bits=(bits<<6)|alphabet.indexOf(data[i]);count+=6;
      if(count>=8) {count-=8;escaped+='%'+((bits>>count)&255).toString(16).padStart(2,'0');bits&=(1<<count)-1;}
    }
    if(bits) fail(msg('base64'));
    try {return decodeURIComponent(escaped);}catch(e){fail(msg('base64Text'));}
  }
  function port(value) {
    if(!/^\d+$/.test(String(value)) || Number(value)<1 || Number(value)>65535) fail(msg('port'));
    return Number(value);
  }
  function ipv4(s) {return /^\d+\.\d+\.\d+\.\d+$/.test(s) && s.split('.').every(v=>Number(v)<=255 && String(Number(v))===v);}
  function ipv6(s) {
    if(!s.includes(':') || /[^0-9a-fA-F:]/.test(s) || s.includes(':::'))return false;
    const groups=s.split('::');if(groups.length>2)return false;
    const parts=groups.flatMap(g=>g?g.split(':'):[]);
    return parts.every(v=>/^[0-9a-fA-F]{1,4}$/.test(v)) && (groups.length===2?parts.length<8:parts.length===8);
  }
  function ip(s) {return ipv4(s)||ipv6(s);}
  function hostname(s) {
    if(ip(s))return s;
    if(s.length>253 || !s || !s.replace(/\.$/,'').split('.').every(v=>/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(v)))fail(msg('host'));
    if(/^[0-9.]+$/.test(s))fail(msg('hostIP'));
    return s;
  }
  function bool(value) {
    if(value==null || value==='')return false;
    if(value===true || value===1 || value==='1' || value==='true')return true;
    if(value===false || value===0 || value==='0' || value==='false')return false;
    fail(msg('bool'));
  }
  function uuid(s) {if(!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s))fail(msg('uuid'));return s;}
  function text(s,label) {if(typeof s!=='string' || !s || s.length>4096 || /[\x00-\x1f\x7f]/.test(s))fail(msg('invalid',{label}));return s;}
  function allowed(o, keys) {if(Object.keys(o).some(k=>!keys.includes(k)))fail(msg('params'));}
  function query(s) {
    const out=Object.create(null);
    if(s) s.split('&').forEach(pair=>{
      const i=pair.indexOf('='), k=decode(i<0?pair:pair.slice(0,i)), v=decode(i<0?'':pair.slice(i+1));
      if(!k || own(out,k))fail(msg('duplicateParam'));out[k]=v;
    });
    return out;
  }
  function uri(line) {
    const m=/^([a-z0-9]+):\/\/([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/i.exec(line);
    if(!m)fail(msg('format'));
    let body=m[2];if(body.endsWith('/'))body=body.slice(0,-1);
    const at=body.lastIndexOf('@');if(at<0)fail(msg('credentials'));
    const a=/^(?:\[([0-9a-fA-F:]+)\]|([^:/\s]+))(?::(\d+))?$/.exec(body.slice(at+1));
    if(!a)fail(msg('address'));
    return {scheme:m[1].toLowerCase(),auth:decode(body.slice(0,at)),server:hostname(a[1]||a[2]),port:a[3]?port(a[3]):null,q:query(m[3]),name:decode(m[4]||'')};
  }
  const common=['type','security','sni','peer','alpn','fp','pbk','sid','spx','flow','encryption','path','host','serviceName','mode','authority','headerType','allowInsecure','insecure'];
  function transport(n,q,driver) {
    const type=q.type==='raw'?'tcp':q.type || 'tcp';
    if(!['tcp','ws','grpc','http','h2'].includes(type))fail(msg('transport'));
    if(q.headerType && q.headerType!=='none')fail(msg('tcpHeader'));
    if(q.mode && q.mode!=='gun')fail(msg('grpcMode'));
    if(q.authority)fail(msg('grpcAuthority'));
    if(q.spx && q.spx!=='/')fail(msg('spiderX'));
    n.transport={type:type==='http'?'h2':type,path:q.path||'/',host:q.host||'',service:q.serviceName||''};
    if(n.transport.path.length>2048 || /[\x00-\x1f\x7f]/.test(n.transport.path))fail(msg('path'));
    if(n.transport.host)hostname(n.transport.host);
    if(n.transport.service && !/^[a-zA-Z0-9_.\/-]{1,256}$/.test(n.transport.service))fail(msg('grpcService'));
    if(n.transport.type==='grpc' && !n.transport.service)fail(msg('grpcServiceMissing'));
    // The driver's protocol mapping is deliberately explicit, never silently TCP.
    if(driver==='mihomo' && n.type==='trojan' && n.transport.type==='h2')fail(msg('mihomoTrojan'));
    if(driver==='xray' && n.transport.type==='h2')fail(msg('xrayH2'));
  }
  function tls(n,q,defaultSecurity) {
    const security=q.security || defaultSecurity || 'none';
    if(!['none','tls','reality'].includes(security))fail(msg('tlsType'));
    if(security==='none') {
      if(q.pbk || q.sid || q.sni || q.peer || q.alpn || q.fp || bool(q.allowInsecure)||bool(q.insecure))fail(msg('tlsNone'));
      return;
    }
    const t={server_name:q.sni||q.peer||n.server,insecure:bool(q.allowInsecure)||bool(q.insecure)};
    hostname(t.server_name);
    if(q.alpn) {t.alpn=q.alpn.split(',');if(t.alpn.some(v=>!v || v.length>64 || /[^\x21-\x7e]/.test(v)))fail(msg('alpn'));}
    if(q.fp) {if(!['chrome','firefox','safari','ios','android','edge','360','qq','random','randomized'].includes(q.fp))fail(msg('fingerprint'));t.fingerprint=q.fp;}
    if(security==='reality') {
      if(n.type!=='vless' || !/^[A-Za-z0-9_-]{43}$/.test(q.pbk||'') || !/^(?:[0-9a-fA-F]{2}){0,8}$/.test(q.sid||''))fail(msg('reality'));
      if(t.insecure)fail(msg('realityInsecure'));
      t.reality={public_key:q.pbk,short_id:q.sid||''};t.fingerprint=t.fingerprint||'chrome';
    } else if(q.pbk || q.sid)fail(msg('realityConflict'));
    n.tls=t;
  }
  function parseOne(line,driver) {
    let n;
    if(/^vmess:\/\//i.test(line) && !line.includes('@')) {
      let v;try {v=JSON.parse(base64(line.slice(8)));}catch(e){fail(msg('vmessJSON'));}
      if(!object(v))fail(msg('vmessObject'));
      allowed(v,['v','ps','add','port','id','aid','scy','net','type','host','path','tls','sni','alpn','fp','allowInsecure','insecure','vcn','pcs']);
      if(v.vcn || v.pcs)fail(msg('vmessCert'));
      if(v.aid!=null && String(v.aid)!=='0')fail(msg('vmessAEAD'));
      n={type:'vmess',name:String(v.ps||''),server:hostname(String(v.add||'')),port:port(v.port),uuid:uuid(String(v.id||'')),cipher:v.scy||'auto'};
      const q={type:v.net||'tcp',path:v.path,host:v.host,security:v.tls||'none',sni:v.sni,alpn:v.alpn,fp:v.fp,allowInsecure:v.allowInsecure,insecure:v.insecure};
      if(v.type && v.type!=='none')fail(msg('vmessHeader'));
      if(q.type==='grpc') {q.serviceName=q.path;q.path='';}
      transport(n,q,driver);tls(n,q);
    } else {
      // Legacy SS encodes the entire method:password@host:port authority.
      if(/^ss:\/\/[^@?#]+(?:#.*)?$/i.test(line)) {
        const hash=line.indexOf('#'), body=line.slice(5,hash<0?undefined:hash);
        line='ss://'+base64(body)+(hash<0?'':line.slice(hash));
      }
      const u=uri(line), q=u.q;
      n={type:u.scheme==='hy2'?'hysteria2':u.scheme,name:u.name,server:u.server,port:u.port};
      if(n.type==='ss') {
        allowed(q,[]);
        let auth=u.auth;if(!auth.includes(':'))auth=base64(auth);
        const i=auth.indexOf(':');if(i<1)fail(msg('ssCredentials'));
        n.method=auth.slice(0,i);n.password=text(auth.slice(i+1),msg('label.ssPassword'));
        if(!['aes-128-gcm','aes-192-gcm','aes-256-gcm','chacha20-ietf-poly1305','xchacha20-ietf-poly1305','2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305'].includes(n.method))fail(msg('ssCipher'));
        if(driver==='sing_box' && n.method==='aes-192-gcm')fail(msg('ssCipherSingBox'));
        if(driver==='xray' && n.method==='aes-192-gcm')fail(msg('ssCipherXray'));
      } else if(['vless','vmess','trojan'].includes(n.type)) {
        allowed(q,common);
        if(n.type==='trojan')n.password=text(u.auth,msg('label.trojanPassword'));else n.uuid=uuid(u.auth);
        if(n.type==='vless') {
          if(q.encryption && q.encryption!=='none')fail(msg('vlessEncryption'));
          if(q.flow && q.flow!=='xtls-rprx-vision')fail(msg('vlessFlow'));
          if(q.flow)n.flow=q.flow;
        } else if(n.type==='vmess') {if(q.flow)fail(msg('vmessFlow'));n.cipher=q.encryption||'auto';}
        else if(q.flow || q.encryption)fail(msg('trojanParams'));
        transport(n,q,driver);tls(n,q,n.type==='trojan'?'tls':'none');
        if(n.type==='trojan' && !n.tls)fail(msg('trojanTLS'));
        if(n.flow && (!n.tls || n.transport.type!=='tcp'))fail(msg('vision'));
      } else if(driver==='xray' && ['anytls','hysteria2'].includes(n.type)) {
        fail(msg('xrayProtocol'));
      } else if(n.type==='anytls') {
        allowed(q,['sni','insecure','allowInsecure','alpn','fp','security','type','headerType']);
        if(q.security && q.security!=='tls')fail(msg('anytlsSecurity'));
        if(q.type && !['tcp','raw'].includes(q.type))fail(msg('anytlsTransport'));
        if(q.headerType && q.headerType!=='none')fail(msg('anytlsHeader'));
        n.port=n.port||443;n.password=text(u.auth,msg('label.anytlsPassword'));
        tls(n,q,'tls');
      } else if(n.type==='hysteria2') {
        allowed(q,['sni','insecure','obfs','obfs-password']);n.port=n.port||443;n.password=text(u.auth,msg('label.hy2Password'));
        tls(n,{sni:q.sni,insecure:q.insecure},'tls');
        if(q.obfs) {if(q.obfs!=='salamander')fail(msg('obfs'));n.obfs={type:q.obfs,password:text(q['obfs-password'],msg('label.obfsPassword'))};}
        else if(q['obfs-password'])fail(msg('obfsType'));
      } else fail(msg('protocol'));
      if(!n.port)fail(msg('portMissing'));
    }
    if(n.type==='vmess' && !['auto','none','zero','aes-128-gcm','chacha20-poly1305'].includes(n.cipher))fail(msg('vmessCipher'));
    n.name=n.name.replace(/[\x00-\x1f\x7f]/g,'').slice(0,128);
    return n;
  }
  function parse(value,driver) {
    if(!['mihomo','sing_box','xray'].includes(driver))fail(msg('driver'));
    let source=String(value||'').trim();
    if(!source || source.length>LIMIT || byteSize(source)>LIMIT)fail(msg('size'));
    if(!/^[a-z][a-z0-9+.-]*:\/\//i.test(source))source=base64(source).trim();
    const lines=source.split(/\r?\n/).map(v=>v.trim()).filter(Boolean);
    if(!lines.length || lines.length>MAX_NODES)fail(msg('count'));
    return lines.map((line,i)=>{
      try {const n=parseOne(line,driver);n.name=n.name||n.type.toUpperCase()+' '+(i+1);return n;}
      catch(e) {throw new Error(msg('node',{index:i+1,message:e.message}));}
    });
  }
  function list(value) {return Array.isArray(value)?value:String(value||'').split(/[,\n]/).map(v=>v.trim()).filter(Boolean);}
  // A DNS-over-HTTPS server: https://host[:port][/path], no query.
  function doh(s) {
    const m=/^https:\/\/([^/]*)(\/.*)?$/.exec(String(s));
    if(!m || s.length>512)return false;
    const at=m[1].lastIndexOf(':'), host=at<0?m[1]:m[1].slice(0,at), p=at<0?null:m[1].slice(at+1);
    let named=false;try {hostname(host);named=true;}catch(_){}
    return !!host && (ipv4(host) || named) && (p===null || (/^\d+$/.test(p) && Number(p)>=1 && Number(p)<=65535)) && /^[A-Za-z0-9/_.~%-]*$/.test(m[2]||'');
  }
  // A domain list entry: rule-set:<file>, geosite:<category> or a domain suffix.
  function entry(text) {
    if(text.startsWith('rule-set:')) {
      const file=text.slice(9);
      if(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(file) && !file.includes('..') && /\.(mrs|ya?ml|txt|list|srs|json)$/i.test(file))return 'rule-set:'+file;
      fail(msg('dnsEntry'));
    }
    if(text.startsWith('geosite:')) {
      const category=text.slice(8).toLowerCase();
      if(/^[a-z0-9_.!@-]{1,64}$/.test(category))return 'geosite:'+category;
      fail(msg('dnsEntry'));
    }
    let host;
    try {host=hostname(text.replace(/^\.?\*?\.?/,''));}catch(_){fail(msg('dnsEntry'));}
    if(ip(host))fail(msg('dnsEntry'));
    return host.toLowerCase();
  }
  function entries(value) {
    const items=list(value);if(items.length>128)fail(msg('ruleCount'));
    const out=[];items.forEach(v=>{const e=entry(String(v));if(!out.includes(e))out.push(e);});
    return out;
  }
  // Options added after 0.17 appear only when set, so older saved settings read back unchanged.
  function options(raw) {
    raw=raw||{};if(!object(raw))fail(msg('options'));
    allowed(raw,['direct_cidrs','direct_domains','dns_hijack','bootstrap_dns','proxy_dns','block_quic','persist_selection','ipv6_mode','ipv6_block','dns_direct','direct_dns','dns_follow_rules']);
    const o={direct_cidrs:list(raw.direct_cidrs),direct_domains:list(raw.direct_domains),dns_hijack:bool(raw.dns_hijack),bootstrap_dns:raw.bootstrap_dns||'223.5.5.5',proxy_dns:raw.proxy_dns||'1.1.1.1'};
    if(o.direct_cidrs.length>128 || o.direct_domains.length>128)fail(msg('ruleCount'));
    o.direct_cidrs.forEach(v=>{const a=String(v).split('/');if(a.length!==2 || !ip(a[0]) || !/^\d+$/.test(a[1]) || Number(a[1])>(a[0].includes(':')?128:32))fail(msg('cidr'));});
    o.direct_domains=o.direct_domains.map(v=>hostname(String(v).replace(/^\.?\*?\.?/,''))).map(v=>v.toLowerCase());
    if(typeof o.bootstrap_dns!=='string' || !ipv4(o.bootstrap_dns))fail(msg('dns'));
    if(typeof o.proxy_dns!=='string' || !(ipv4(o.proxy_dns) || doh(o.proxy_dns)))fail(msg('proxyDNS'));
    ['block_quic','persist_selection','dns_follow_rules'].forEach(k=>{if(bool(raw[k]))o[k]=true;});
    const mode=raw.ipv6_mode||'';
    if(mode) {if(mode!=='ipv4_only' && mode!=='block_listed')fail(msg('ipv6Mode'));o.ipv6_mode=mode;}
    if(mode==='block_listed' && !o.dns_hijack)fail(msg('ipv6Hijack'));
    // Lists stay while their switch is off, so turning it on again finds them.
    ['ipv6_block','dns_direct'].forEach(k=>{const l=entries(raw[k]);if(l.length)o[k]=l;});
    if(o.dns_direct || o.dns_follow_rules) {
      const direct=raw.direct_dns||o.bootstrap_dns;
      if(typeof direct!=='string' || !ipv4(direct))fail(msg('dns'));
      o.direct_dns=direct;
    }
    return o;
  }
  function xrayUnsupported(o) {return ['block_quic','persist_selection','ipv6_mode','ipv6_block','dns_direct','dns_follow_rules'].some(k=>o[k]!==undefined) || doh(o.proxy_dns);}
  // The sing-box server of the proxy DNS: UDP to an IPv4 address, or DoH
  // (a host name resolves through the bootstrap server).
  function singProxyDNS(proxy,detour) {
    const m=/^https:\/\/([^/]*)(\/.*)?$/.exec(proxy);
    if(!m)return {type:'udp',tag:'remote',server:proxy,detour};
    const at=m[1].lastIndexOf(':'), host=at<0?m[1]:m[1].slice(0,at), server={type:'https',tag:'remote',server:host};
    if(at>=0)server.server_port=Number(m[1].slice(at+1));
    if(m[2])server.path=m[2];
    if(!ipv4(host))server.domain_resolver='bootstrap';
    server.detour=detour;
    return server;
  }
  // Front hops in dialing order: via[0] is dialed from the uplink and the
  // selected node is reached through the last one.
  function via(raw,count,selected) {
    if(raw==null || raw==='')return [];
    const list=Array.isArray(raw)?raw:[raw];
    if(list.length>MAX_VIA)fail(msg('viaCount',{max:MAX_VIA}));
    const out=list.map(v=>{
      if(!/^\d+$/.test(String(v)) || Number(v)>=count)fail(msg('via'));
      return Number(v);
    });
    if(out.some((v,i)=>v===selected || out.indexOf(v)!==i))fail(msg('viaConflict'));
    return out;
  }
  function create(driver,source,selected,rawOptions,rawVia) {
    const nodes=parse(source,driver), index=selected==null?0:Number(selected);
    if(!Number.isInteger(index) || index<0 || index>=nodes.length)fail(msg('selected'));
    const hops=via(rawVia,nodes.length,index);
    const value={veer_proxy:1,driver,links:source,selected:index};
    if(hops.length)value.via=hops;
    value.options=options(rawOptions);
    if(driver==='xray' && xrayUnsupported(value.options))fail(msg('xrayOptions'));
    // runtime_query has a 64 KiB response bound, including JSON escaping.
    const summary=JSON.stringify({nodes:nodes.map(n=>({name:n.name,type:n.type})),options:value.options});
    // Go's JSON encoder additionally escapes HTML and line separators.
    if(byteSize(summary.replace(/[<>&\u2028\u2029]/g,'______'))>48*1024)fail(msg('summary'));
    return value;
  }
  function metadata(value) {
    if(!value || value.veer_proxy!==1)return {mode:'native'};
    const nodes=parse(value.links,value.driver);
    return {mode:'links',driver:value.driver,nodes:nodes.map(n=>({name:n.name,type:n.type})),selected:value.selected,
      via:via(value.via,nodes.length,value.selected),options:options(value.options)};
  }
  // An Xray outbound. Chains dial through streamSettings.sockopt.dialerProxy.
  function xrayOutbound(n,tag) {
    let protocol=n.type, settings;
    if(n.type==='ss') {protocol='shadowsocks';settings={servers:[{address:n.server,port:n.port,method:n.method,password:n.password}]};}
    else if(n.type==='trojan')settings={servers:[{address:n.server,port:n.port,password:n.password}]};
    else if(n.type==='vmess')settings={vnext:[{address:n.server,port:n.port,users:[{id:n.uuid,security:n.cipher}]}]};
    else {
      protocol='vless';const user={id:n.uuid,encryption:'none'};if(n.flow)user.flow=n.flow;
      settings={vnext:[{address:n.server,port:n.port,users:[user]}]};
    }
    const t=n.transport, stream={network:t?t.type:'tcp'};
    if(stream.network==='ws') {stream.wsSettings={path:t.path};if(t.host)stream.wsSettings.host=t.host;}
    else if(stream.network==='grpc')stream.grpcSettings={serviceName:t.service};
    if(n.tls) {
      const s=n.tls;
      if(s.reality) {
        stream.security='reality';
        stream.realitySettings={serverName:s.server_name,fingerprint:s.fingerprint,publicKey:s.reality.public_key,shortId:s.reality.short_id};
      } else {
        stream.security='tls';stream.tlsSettings={serverName:s.server_name};
        if(s.insecure)stream.tlsSettings.allowInsecure=true;
        if(s.alpn)stream.tlsSettings.alpn=s.alpn;if(s.fingerprint)stream.tlsSettings.fingerprint=s.fingerprint;
      }
    }
    return {tag,protocol,settings,streamSettings:stream};
  }
  function proxy(n,driver,tag) {
    if(driver==='xray')return xrayOutbound(n,tag||'veer-node');
    const m=driver==='mihomo';
    tag=tag||'veer-node';
    const p=m?{name:tag,type:n.type,server:n.server,port:n.port,udp:true}:{tag,type:n.type==='ss'?'shadowsocks':n.type,server:n.server,server_port:n.port};
    if(n.type==='ss') {p[m?'cipher':'method']=n.method;p.password=n.password;}
    else if(n.type==='vmess') {p.uuid=n.uuid;p[m?'cipher':'security']=n.cipher;p[m?'alterId':'alter_id']=0;}
    else if(n.type==='vless') {p.uuid=n.uuid;if(n.flow)p.flow=n.flow;}
    else p.password=n.password;
    if(n.tls) {
      const t=n.tls;
      if(m) {
        if(n.type==='vmess'||n.type==='vless')p.tls=true;
        p[n.type==='vmess'?'servername':'sni']=t.server_name;p['skip-cert-verify']=t.insecure;
        if(t.alpn)p.alpn=t.alpn;if(t.fingerprint)p['client-fingerprint']=t.fingerprint;
        if(t.reality)p['reality-opts']={'public-key':t.reality.public_key,'short-id':t.reality.short_id};
      } else {
        p.tls={enabled:true,server_name:t.server_name,insecure:t.insecure};
        if(t.alpn)p.tls.alpn=t.alpn;
        if(t.fingerprint)p.tls.utls={enabled:true,fingerprint:t.fingerprint};
        if(t.reality)p.tls.reality={enabled:true,public_key:t.reality.public_key,short_id:t.reality.short_id};
      }
    }
    if(n.transport && n.transport.type!=='tcp') {
      const t=n.transport;
      if(m) {
        p.network=t.type;
        if(t.type==='ws')p['ws-opts']={path:t.path,headers:t.host?{Host:t.host}:{}};
        if(t.type==='grpc')p['grpc-opts']={'grpc-service-name':t.service};
        if(t.type==='h2')p['h2-opts']={path:t.path,host:t.host?[t.host]:[]};
      } else {
        p.transport={type:t.type==='h2'?'http':t.type};
        if(t.type==='ws') {p.transport.path=t.path;if(t.host)p.transport.headers={Host:t.host};}
        if(t.type==='grpc')p.transport.service_name=t.service;
        if(t.type==='h2') {p.transport.path=t.path;if(t.host)p.transport.host=[t.host];}
      }
    }
    if(n.obfs) {if(m) {p.obfs=n.obfs.type;p['obfs-password']=n.obfs.password;}else p.obfs=n.obfs;}
    return p;
  }
  // A chain dials veer-hop-1 from the uplink; each later hop and finally veer-node
  // connect through the previous hop (sing-box detour, Mihomo dialer-proxy, Xray sockopt.dialerProxy).
  function chain(nodes,v) {
    const through=(p,front)=>{
      if(v.driver==='mihomo')p['dialer-proxy']=front;
      else if(v.driver==='xray')p.streamSettings.sockopt={dialerProxy:front};
      else p.detour=front;
    };
    const hops=(v.via||[]).map((index,i)=>{
      const p=proxy(nodes[index],v.driver,'veer-hop-'+(i+1));
      if(i)through(p,'veer-hop-'+i);
      return p;
    });
    const main=proxy(nodes[v.selected],v.driver);
    if(hops.length)through(main,'veer-hop-'+hops.length);
    return {main,hops};
  }
  // Xray routes to its first outbound (veer-node) unless a rule matches. Its own
  // resolver (tag veer-dns) asks the bootstrap server directly, or with the DNS
  // hijack the proxy DNS through the node; clients' DNS then goes to that resolver.
  // Domain rules need sniffing on Veer's TUN: the placeholder inbound carries it
  // and the driver moves it onto the TUN it creates.
  function xrayConfig(ch,o) {
    const outbounds=[ch.main,{tag:'direct',protocol:'freedom'},...ch.hops];
    const rules=[{inboundTag:['veer-dns'],outboundTag:o.dns_hijack?'veer-node':'direct'}];
    if(o.dns_hijack) {outbounds.push({tag:'dns-out',protocol:'dns'});rules.push({port:'53',outboundTag:'dns-out'});}
    if(o.direct_cidrs.length)rules.push({ip:o.direct_cidrs,outboundTag:'direct'});
    const c={log:{loglevel:'warning'},outbounds,dns:{servers:[o.dns_hijack?o.proxy_dns:o.bootstrap_dns],queryStrategy:'UseIPv4',tag:'veer-dns'}};
    if(o.direct_domains.length) {
      rules.push({domain:o.direct_domains.map(v=>'domain:'+v),outboundTag:'direct'});
      c.inbounds=[{tag:'veer-vpn',protocol:'tun',sniffing:{enabled:true,destOverride:['http','tls','quic'],routeOnly:true}}];
    }
    c.routing={domainStrategy:'AsIs',rules};
    return c;
  }
  function generate(value) {
    const v=create(value.driver,value.links,value.selected,value.options,value.via), nodes=parse(v.links,v.driver), o=v.options, ch=chain(nodes,v);
    if(v.driver==='mihomo') {
      const c={mode:'rule','log-level':'warning',ipv6:true,proxies:[ch.main,...ch.hops],rules:[],dns:{enable:true,'enhanced-mode':'redir-host','default-nameserver':[o.bootstrap_dns],'proxy-server-nameserver':[o.bootstrap_dns],nameserver:[o.dns_hijack?o.proxy_dns+'#veer-node':o.bootstrap_dns]}};
      if(o.direct_domains.length) {c.sniffer={enable:true,'parse-pure-ip':true,'override-destination':false,sniff:{HTTP:{ports:[80,8080]},TLS:{ports:[443]},QUIC:{ports:[443]}}};}
      o.direct_cidrs.forEach(v=>c.rules.push((v.includes(':')?'IP-CIDR6':'IP-CIDR')+','+v+',DIRECT,no-resolve'));
      o.direct_domains.forEach(v=>c.rules.push('DOMAIN-SUFFIX,'+v+',DIRECT'));
      c.rules.push('MATCH,veer-node');if(o.dns_hijack)c.tun={'dns-hijack':['any:53','tcp://any:53']};
      return c;
    }
    if(v.driver==='xray')return xrayConfig(ch,o);
    const c={log:{level:'warn'},outbounds:[ch.main,{type:'direct',tag:'direct'},...ch.hops],dns:{servers:[{type:'udp',tag:'bootstrap',server:o.bootstrap_dns}],final:'bootstrap',strategy:'ipv4_only'},route:{default_domain_resolver:'bootstrap',final:'veer-node',rules:[]}};
    if(o.direct_domains.length)c.route.rules.push({action:'sniff',sniffer:['http','tls','quic'],timeout:'300ms'});
    if(o.dns_hijack) {
      c.dns.servers.push(singProxyDNS(o.proxy_dns,'veer-node'));c.dns.final='remote';
      c.route.rules.push({port:53,action:'hijack-dns'});
    }
    if(o.direct_cidrs.length)c.route.rules.push({ip_cidr:o.direct_cidrs,action:'route',outbound:'direct'});
    if(o.direct_domains.length)c.route.rules.push({domain_suffix:o.direct_domains,action:'route',outbound:'direct'});
    return c;
  }
  const api={parse,create,metadata,generate,options,doh,MAX_VIA};
  if(typeof module==='object' && module.exports)module.exports=api;else root.VPNShare=api;
})(typeof window==='object'?window:globalThis);
