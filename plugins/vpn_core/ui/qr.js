(function (root) {
  'use strict';
  // A QR Code encoder for client configurations (ISO/IEC 18004): byte mode,
  // error correction level M, the smallest version that fits, mask chosen by
  // the standard's penalty rules. encode() gives the module matrix (true is
  // dark); path() draws it as one SVG path with a 4-module quiet zone.

  // Level M per version 1–40: EC codewords per block, then the blocks of group 1
  // and 2 as [count, data codewords].
  const M=[null,
    [10,[1,16]],[16,[1,28]],[26,[1,44]],[18,[2,32]],[24,[2,43]],[16,[4,27]],[18,[4,31]],[22,[2,38],[2,39]],[22,[3,36],[2,37]],[26,[4,43],[1,44]],
    [30,[1,50],[4,51]],[22,[6,36],[2,37]],[22,[8,37],[1,38]],[24,[4,40],[5,41]],[24,[5,41],[5,42]],[28,[7,45],[3,46]],[28,[10,46],[1,47]],[26,[9,43],[4,44]],[26,[3,44],[11,45]],[26,[3,41],[13,42]],
    [26,[17,42]],[28,[17,46]],[28,[4,47],[14,48]],[28,[6,45],[14,46]],[28,[8,47],[13,48]],[28,[19,46],[4,47]],[28,[22,45],[3,46]],[28,[3,45],[23,46]],[28,[21,45],[7,46]],[28,[19,47],[10,48]],
    [28,[2,46],[29,47]],[28,[10,46],[23,47]],[28,[14,46],[21,47]],[28,[14,46],[23,47]],[28,[12,47],[26,48]],[28,[6,47],[34,48]],[28,[29,46],[14,47]],[28,[13,46],[32,47]],[28,[40,47],[7,48]],[28,[18,47],[31,48]]];
  const blocks=v => M[v].slice(1).flatMap(([count,data]) => Array(count).fill(data));
  const dataCodewords=v => blocks(v).reduce((a,b) => a+b,0);
  // All codewords of a version: its modules less the function patterns, in bytes.
  function totalCodewords(v) {
    let bits=(16*v+128)*v+64;
    if (v>=2) { const n=Math.floor(v/7)+2; bits-=(25*n-10)*n-55; if (v>=7) bits-=36; }
    return Math.floor(bits/8);
  }
  function alignment(v) {
    if (v===1) return [];
    const n=Math.floor(v/7)+2, step=Math.floor((v*8+n*3+5)/(n*4-4))*2, out=[6];
    for (let pos=v*4+10; out.length<n; pos-=step) out.splice(1,0,pos);
    return out;
  }

  // GF(256) with the polynomial x^8+x^4+x^3+x^2+1.
  function multiply(x,y) {
    let z=0;
    for (let i=7;i>=0;i--) { z=(z<<1)^((z>>>7)*0x11d); z^=((y>>>i)&1)*x; }
    return z;
  }
  function divisor(degree) {
    const out=Array(degree).fill(0);out[degree-1]=1;
    let r=1;
    for (let i=0;i<degree;i++) {
      for (let j=0;j<out.length;j++) { out[j]=multiply(out[j],r);if (j+1<out.length) out[j]^=out[j+1]; }
      r=multiply(r,2);
    }
    return out;
  }
  // The error correction codewords of one block.
  function correction(data,degree) {
    const d=divisor(degree), out=Array(degree).fill(0);
    for (const b of data) {
      const factor=b^out.shift();out.push(0);
      d.forEach((c,i) => { out[i]^=multiply(c,factor); });
    }
    return out;
  }

  function bitsOf(value,length,out) { for (let i=length-1;i>=0;i--) out.push((value>>>i)&1); }
  function utf8(text) { return typeof TextEncoder==='function'?Array.from(new TextEncoder().encode(String(text))):Array.from(Buffer.from(String(text),'utf8')); }
  // The data codewords: mode, length, bytes, terminator and padding.
  function codewords(bytes,v) {
    const bits=[], capacity=dataCodewords(v)*8;
    bitsOf(4,4,bits);bitsOf(bytes.length,v<10?8:16,bits);bytes.forEach(b => bitsOf(b,8,bits));
    bitsOf(0,Math.min(4,capacity-bits.length),bits);
    while (bits.length%8) bits.push(0);
    const out=[];
    for (let i=0;i<bits.length;i+=8) out.push(bits.slice(i,i+8).reduce((a,b) => a*2+b,0));
    for (let pad=0xec;out.length<capacity/8;pad^=0xec^0x11) out.push(pad);
    return out;
  }
  // Blocks interleaved: data codewords column by column, then EC codewords.
  function interleave(data,v) {
    const ec=M[v][0], parts=[];
    let at=0;
    for (const n of blocks(v)) { const d=data.slice(at,at+n);at+=n;parts.push({d,e:correction(d,ec)}); }
    const out=[], longest=Math.max(...parts.map(p => p.d.length));
    for (let i=0;i<longest;i++) parts.forEach(p => { if (i<p.d.length) out.push(p.d[i]); });
    for (let i=0;i<ec;i++) parts.forEach(p => out.push(p.e[i]));
    return out;
  }

  // Level M is 00 in the format information.
  function formatBits(mask) {
    const data=mask;
    let rem=data;
    for (let i=0;i<10;i++) rem=(rem<<1)^((rem>>>9)*0x537);
    return ((data<<10)|rem)^0x5412;
  }
  function versionBits(v) {
    let rem=v;
    for (let i=0;i<12;i++) rem=(rem<<1)^((rem>>>11)*0x1f25);
    return (v<<12)|rem;
  }
  const masks=[
    (x,y) => (x+y)%2===0, (x,y) => y%2===0, x => x%3===0, (x,y) => (x+y)%3===0,
    (x,y) => (Math.floor(x/3)+Math.floor(y/2))%2===0, (x,y) => x*y%2+x*y%3===0,
    (x,y) => (x*y%2+x*y%3)%2===0, (x,y) => ((x+y)%2+x*y%3)%2===0
  ];

  function grid(v) {
    const size=v*4+17, dark=[], fixed=[];
    for (let y=0;y<size;y++) { dark.push(Array(size).fill(false));fixed.push(Array(size).fill(false)); }
    const set=(x,y,on) => { dark[y][x]=on;fixed[y][x]=true; };
    for (let i=0;i<size;i++) { set(6,i,i%2===0);set(i,6,i%2===0); }
    for (const [cx,cy] of [[3,3],[size-4,3],[3,size-4]])
      for (let dy=-4;dy<=4;dy++) for (let dx=-4;dx<=4;dx++) {
        const x=cx+dx, y=cy+dy, d=Math.max(Math.abs(dx),Math.abs(dy));
        if (x>=0 && x<size && y>=0 && y<size) set(x,y,d!==2 && d!==4);
      }
    const at=alignment(v), n=at.length;
    for (let i=0;i<n;i++) for (let j=0;j<n;j++) {
      if ((i===0 && j===0) || (i===0 && j===n-1) || (i===n-1 && j===0)) continue;
      for (let dy=-2;dy<=2;dy++) for (let dx=-2;dx<=2;dx++) set(at[i]+dx,at[j]+dy,Math.max(Math.abs(dx),Math.abs(dy))!==1);
    }
    // Format and version areas stay light until the mask is chosen.
    const g={v,size,dark,fixed};
    information(g,0,false);
    return g;
  }
  function information(g,mask,draw) {
    const bits=formatBits(mask), bit=i => draw && ((bits>>>i)&1)===1, size=g.size;
    const set=(x,y,on) => { g.dark[y][x]=on;g.fixed[y][x]=true; };
    for (let i=0;i<=5;i++) set(8,i,bit(i));
    set(8,7,bit(6));set(8,8,bit(7));set(7,8,bit(8));
    for (let i=9;i<15;i++) set(14-i,8,bit(i));
    for (let i=0;i<8;i++) set(size-1-i,8,bit(i));
    for (let i=8;i<15;i++) set(8,size-15+i,bit(i));
    set(8,size-8,draw);
    if (g.v<7) return;
    const version=versionBits(g.v);
    for (let i=0;i<18;i++) {
      const on=draw && ((version>>>i)&1)===1, a=size-11+i%3, b=Math.floor(i/3);
      set(a,b,on);set(b,a,on);
    }
  }
  function place(g,stream) {
    const size=g.size;
    let i=0;
    for (let right=size-1;right>=1;right-=2) {
      if (right===6) right=5;
      for (let vert=0;vert<size;vert++) for (let j=0;j<2;j++) {
        const x=right-j, y=((right+1)&2)===0?size-1-vert:vert;
        if (!g.fixed[y][x] && i<stream.length*8) { g.dark[y][x]=((stream[i>>>3]>>>(7-(i&7)))&1)===1;i++; }
      }
    }
  }
  function applyMask(g,mask) {
    const f=masks[mask];
    for (let y=0;y<g.size;y++) for (let x=0;x<g.size;x++) if (!g.fixed[y][x] && f(x,y)) g.dark[y][x]=!g.dark[y][x];
  }

  // The penalty of a masked symbol (ISO/IEC 18004 7.8.3).
  function penalty(dark) {
    const size=dark.length, lines=[];
    for (let i=0;i<size;i++) { lines.push(dark[i]);lines.push(dark.map(row => row[i])); }
    let score=0;
    for (const line of lines) {
      let run=1;
      for (let i=1;i<=size;i++) {
        if (i<size && line[i]===line[i-1]) { run++;continue; }
        if (run>=5) score+=3+run-5;
        run=1;
      }
      // A 1:1:3:1:1 finder-like run with four light modules on either side
      // (outside the symbol is light) scores once.
      const text=line.map(Number).join('');
      for (let at=text.indexOf('1011101');at>=0;) {
        const light=!text.slice(Math.max(at-4,0),at).includes('1') || !text.slice(at+7,at+11).includes('1');
        if (light) score+=40;
        at=text.indexOf('1011101',at+(light?7:4));
      }
    }
    for (let y=0;y<size-1;y++) for (let x=0;x<size-1;x++) {
      const c=dark[y][x];
      if (c===dark[y][x+1] && c===dark[y+1][x] && c===dark[y+1][x+1]) score+=3;
    }
    const total=size*size, on=dark.reduce((a,row) => a+row.filter(Boolean).length,0);
    score+=(Math.ceil(Math.abs(on*20-total*10)/total)-1)*10;
    return score;
  }

  function encode(text,options) {
    const bytes=utf8(text), opts=options || {};
    let v=opts.version || 1;
    while (v<=40 && 4+(v<10?8:16)+bytes.length*8>dataCodewords(v)*8) {
      if (opts.version) throw new Error('QR version '+opts.version+' is too small');
      v++;
    }
    if (v>40) throw new Error('Too long for a QR code');
    const stream=interleave(codewords(bytes,v),v);
    let best=null;
    for (const mask of opts.mask==null?[0,1,2,3,4,5,6,7]:[opts.mask]) {
      // Scored before format and version information are drawn, as segno does (ISO/IEC 18004:2015 7.8).
      const g=grid(v);place(g,stream);applyMask(g,mask);
      const score=penalty(g.dark);
      information(g,mask,true);
      if (!best || score<best.score) best={version:v,mask,score,size:g.size,modules:g.dark};
    }
    return best;
  }
  // One SVG path of unit squares, offset by the quiet zone.
  function path(modules,border) {
    const b=border==null?4:border, parts=[];
    modules.forEach((row,y) => row.forEach((on,x) => { if (on) parts.push('M'+(x+b)+','+(y+b)+'h1v1h-1z'); }));
    return parts.join('');
  }
  function svg(text,options) {
    const q=encode(text,options), n=q.size+8;
    return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '+n+' '+n+'" shape-rendering="crispEdges"><rect width="'+n+'" height="'+n+'" fill="#fff"/><path fill="#000" d="'+path(q.modules)+'"/></svg>';
  }
  const api={encode,path,svg,correction,formatBits,versionBits,totalCodewords,dataCodewords,alignment,blocks,M};
  if (typeof module==='object' && module.exports) module.exports=api;
  else root.VPNQR=api;
})(typeof window==='object' ? window : globalThis);
