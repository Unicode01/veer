'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const Q=require('./ui/qr.js');
const rows=q => q.modules.map(row => row.map(c => c?'1':'0').join(''));
const sha=q => crypto.createHash('sha256').update(rows(q).join('\n')).digest('hex');
const key=b => Buffer.alloc(32,b).toString('base64');
const wg='[Interface]\nPrivateKey = '+key(7)+'\nAddress = 10.66.0.2/32\nDNS = 1.1.1.1\nMTU = 1420\n\n[Peer]\nPublicKey = '+key(9)+'\nPresharedKey = '+key(5)+
  '\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n';

// Reference symbols from segno 1.6.6 (error='m', mode='byte', encoding='utf-8',
// boost_error=False), whose padding was corrected to ISO/IEC 18004 7.4.10:
// segno appends a whole zero byte when the stream already ends on a codeword
// boundary. Version and mask are segno's own choice.
const veer=['111111101100001111111','100000100111001000001','101110100001001011101','101110101100101011101','101110101111101011101','100000101000101000001',
  '111111101010101111111','000000001110000000000','100010111000111111001','111111010010111001110','101101111010110000010','111110000101100100001','011000101111001110001',
  '000000001101100101100','111111101101001110010','100000100100011010000','101110101010111001001','101110100010111000111','101110100100110001100','100000100111100101000',
  '111111101101001110101'];

test('QR symbols match an independent encoder, mask choice included',()=>{
  const short=Q.encode('veer');
  assert.deepEqual([short.version,short.mask],[1,4]);assert.deepEqual(rows(short),veer);
  const config=Q.encode(wg);
  assert.deepEqual([config.version,config.mask],[13,5]);
  assert.equal(sha(config),'04eeb70dcd63cb27a20ac6e0c26c3a55d2d081488d36d095e8daac9e1612d199');
  const largest=Q.encode('Q'.repeat(2331));
  assert.deepEqual([largest.version,largest.mask],[40,1]);
  assert.equal(sha(largest),'2a5db8122f9fda2144536615851983fb17ba842aeb8064fc60004861c6c33c98');
  assert.throws(()=>Q.encode('Q'.repeat(2332)),/Too long/);
});

test('QR tables and BCH codes match the standard',()=>{
  // Level M format information for masks 0–7 (ISO/IEC 18004 Annex C).
  assert.deepEqual([0,1,2,3,4,5,6,7].map(m => Q.formatBits(m).toString(2).padStart(15,'0')),[
    '101010000010010','101000100100101','101111001111100','101101101001011','100010111111001','100000011001110','100111110010111','100101010100000']);
  assert.equal(Q.versionBits(7),0x07c94);assert.equal(Q.versionBits(8),0x085bc);assert.equal(Q.versionBits(40),0x28c69);
  assert.deepEqual(Q.alignment(7),[6,22,38]);assert.deepEqual(Q.alignment(32),[6,34,60,86,112,138]);assert.deepEqual(Q.alignment(40),[6,30,58,86,114,142,170]);
  // Every version's blocks fill exactly the codewords its modules hold.
  for (let v=1;v<=40;v++) assert.equal(Q.blocks(v).length*Q.M[v][0]+Q.dataCodewords(v),Q.totalCodewords(v),'version '+v);
  // 1-M "HELLO WORLD" (alphanumeric) data codewords and their EC codewords.
  assert.deepEqual(Q.correction([32,91,11,120,209,114,220,77,67,64,236,17,236,17,236,17],10),[196,35,39,119,235,215,231,226,93,23]);
});

// A small decoder: format information, unmasking, codeword order,
// deinterleaving, Reed–Solomon syndromes and the byte segment.
function exp() { const e=[1];for (let i=1;i<255;i++) { let x=e[i-1]<<1;if (x&256) x^=0x11d;e.push(x); } return e; }
const EXP=exp(), LOG=[];EXP.forEach((x,i) => { LOG[x]=i; });
const mul=(a,b) => a && b?EXP[(LOG[a]+LOG[b])%255]:0;
function decode(m) {
  const size=m.length, v=(size-17)/4, bit=(x,y) => m[y][x]?1:0;
  let first=0, second=0;
  for (let i=0;i<=5;i++) first|=bit(8,i)<<i;
  first|=bit(8,7)<<6;first|=bit(8,8)<<7;first|=bit(7,8)<<8;
  for (let i=9;i<15;i++) first|=bit(14-i,8)<<i;
  for (let i=0;i<8;i++) second|=bit(size-1-i,8)<<i;
  for (let i=8;i<15;i++) second|=bit(8,size-15+i)<<i;
  assert.equal(first,second,'both format copies agree');
  const mask=[0,1,2,3,4,5,6,7].find(k => Q.formatBits(k)===first);
  assert.notEqual(mask,undefined,'format information is level M');
  assert.equal(bit(8,size-8),1,'dark module');
  // Function modules, from the standard's layout.
  const fixed=m.map(row => row.map(() => false)), at=Q.alignment(v);
  for (let i=0;i<size;i++) { fixed[6][i]=fixed[i][6]=true; }
  for (let y=0;y<9;y++) for (let x=0;x<9;x++) fixed[y][x]=true;
  for (let y=0;y<9;y++) for (let x=size-8;x<size;x++) fixed[y][x]=true;
  for (let y=size-8;y<size;y++) for (let x=0;x<9;x++) fixed[y][x]=true;
  at.forEach((cx,i) => at.forEach((cy,j) => {
    if ((i===0 && j===0) || (i===0 && j===at.length-1) || (i===at.length-1 && j===0)) return;
    for (let y=cy-2;y<=cy+2;y++) for (let x=cx-2;x<=cx+2;x++) fixed[y][x]=true;
  }));
  if (v>=7) for (let i=0;i<6;i++) for (let j=size-11;j<size-8;j++) { fixed[i][j]=fixed[j][i]=true; }
  const masks=[(x,y) => (x+y)%2===0,(x,y) => y%2===0,x => x%3===0,(x,y) => (x+y)%3===0,(x,y) => (Math.floor(x/3)+Math.floor(y/2))%2===0,
    (x,y) => x*y%2+x*y%3===0,(x,y) => (x*y%2+x*y%3)%2===0,(x,y) => ((x+y)%2+x*y%3)%2===0];
  const bits=[];
  for (let right=size-1;right>=1;right-=2) {
    if (right===6) right=5;
    const up=((right+1)&2)===0;
    for (let k=0;k<size;k++) for (const x of [right,right-1]) {
      const y=up?size-1-k:k;
      if (!fixed[y][x]) bits.push(bit(x,y)^(masks[mask](x,y)?1:0));
    }
  }
  const words=[];
  for (let i=0;i+8<=bits.length;i+=8) words.push(parseInt(bits.slice(i,i+8).join(''),2));
  const lengths=Q.blocks(v), ec=Q.M[v][0], parts=lengths.map(() => []);
  let i=0;
  for (let k=0;k<Math.max(...lengths);k++) lengths.forEach((n,b) => { if (k<n) parts[b].push(words[i++]); });
  for (let k=0;k<ec;k++) parts.forEach(p => p.push(words[i++]));
  // A valid codeword has a zero syndrome at every root of the generator.
  parts.forEach(p => {
    for (let r=0;r<ec;r++) assert.equal(p.reduce((s,c) => mul(s,EXP[r])^c,0),0,'syndrome '+r);
  });
  const data=parts.flatMap((p,b) => p.slice(0,lengths[b])), stream=data.flatMap(w => w.toString(2).padStart(8,'0').split('').map(Number));
  const read=n => { const out=parseInt(stream.splice(0,n).join(''),2);return out; };
  assert.equal(read(4),4,'byte mode');
  const count=read(v<10?8:16);
  return Buffer.from(Array.from({length:count},() => read(8))).toString('utf8');
}

test('QR symbols decode back to their text at every size',()=>{
  const texts=['veer',wg,'中文 WireGuard 客户端','x'.repeat(14),'x'.repeat(15),...[100,251,400,700,1000,1500,2000,2331].map(n => 'k'.repeat(n))];
  for (const text of texts) {
    const q=Q.encode(text);
    assert.equal(decode(q.modules),text);
    // Every mask decodes too.
    if (text===wg) for (let mask=0;mask<8;mask++) assert.equal(decode(Q.encode(text,{mask}).modules),text);
  }
  assert.equal(Q.encode('x'.repeat(14)).version,1);assert.equal(Q.encode('x'.repeat(15)).version,2);
});

test('QR SVG draws the dark modules on a light quiet zone',()=>{
  const q=Q.encode('veer'), svg=Q.svg('veer'), d=Q.path(q.modules);
  assert.match(svg,/^<svg xmlns="http:\/\/www.w3.org\/2000\/svg" viewBox="0 0 29 29"/);
  assert.equal((d.match(/M/g) || []).length,veer.join('').split('').filter(c => c==='1').length);
  assert.ok(d.startsWith('M4,4h1v1h-1z'));
});
