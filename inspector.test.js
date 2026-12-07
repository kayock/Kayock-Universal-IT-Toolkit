'use strict';
const {test}=require('node:test'), A=require('node:assert/strict'), {createHash}=require('node:crypto');
const I=require('./inspector');
const pngMark=Buffer.from([137,80,78,71,13,10,26,10]);
function chunk(type,body=Buffer.alloc(0)){
  const h=Buffer.alloc(8), v=Buffer.alloc(4);
  h.writeUInt32BE(body.length);h.write(type,4,'ascii');
  const p=Buffer.concat([h,body]);
  v.writeUInt32BE(I.crc(p,4,p.length));
  return Buffer.concat([p,v]);
}
const ihdr=Buffer.from([0,0,0,1,0,0,0,2,8,2,0,0,0]);
const png=(...more)=>Buffer.concat([pngMark,chunk('IHDR',ihdr),chunk('IDAT'),...more,chunk('IEND')]);
const jpeg=Buffer.from([
  255,216,255,225,0,6,1,255,217,2,   // EOI bytes inside APP1 are just data
  255,192,0,11,8,0,2,0,1,1,1,0x11,0,
  255,218,0,8,1,1,0,0,63,0,42,255,0,25,255,208,7,255,217
]);
test('CRC-32 reference and PNG structural metadata',()=>{
  A.equal(I.crc(Buffer.from('123456789'),0,9),0xcbf43926);
  const r=I.inspect(png(chunk('tEXt',Buffer.from('Author\0Example'))),'clean.png');
  A.equal(r.format,'PNG');A.deepEqual(r.dimensions,[1,2]);A.equal(r.findings.length,0);
  A.deepEqual(r.metadata.get('tEXt'),{count:1,bytes:14});
});
test('PNG reports wrong extension, private chunk, corrupted checksum and trailer separately',()=>{
  const p=png(chunk('vpAg',Buffer.from('note')));
  p[22]^=1;
  const r=I.inspect(Buffer.concat([p,Buffer.from('ordinary trailer')]),'x.jpg');
  for(const q of ['does not match','private','checksum mismatch','extra byte'])A.ok(r.findings.some(m=>m.includes(q)),q);
});
test('bounded PNG rejects impossible declared lengths and missing IEND',()=>{
  const p=png();p.writeUInt32BE(0xffffffff,8);
  A.ok(I.inspect(p,'x.png').findings.some(x=>x.includes('length')));
  A.ok(I.inspect(png().subarray(0,-12),'x.png').findings.some(x=>x.includes('IEND')));
});
test('JPEG ignores embedded EOI, stuffed bytes and restarts, recognizes real end',()=>{
  const x=I.inspect(jpeg,'a.jpeg');
  A.equal(x.end,jpeg.length);A.deepEqual(x.dimensions,[1,2]);A.equal(x.findings.length,0);
  A.deepEqual(x.metadata.get('APP1'),{count:1,bytes:4});
  A.match(I.inspect(Buffer.concat([jpeg,Buffer.from('abc')]),'a.jpeg').findings[0],/^3 extra byte/);
});
test('JPEG missing frame end and truncated segment produce clues without throwing',()=>{
  const r=I.inspect(jpeg.subarray(0,-2),'a.jpeg');A.equal(r.end,null);
  A.ok(r.findings.some(m=>m.includes('end-of-image')));
  A.ok(I.inspect(jpeg.subarray(0,5),'a.jpeg').findings.some(m=>m.includes('segment')));
});
test('unsupported type is not described as clean and the checksum is real',async()=>{
  const b=Buffer.from('plain text');
  const digest=createHash('sha256').update(b).digest('hex');
  const s=await I.run(new File([b],'notes.txt'));
  A.ok(s.includes(digest));A.match(s,/SHA-256 only/);A.match(s,/does not detect all/);
});
test('oversize and cancelled scans do not open the file',async()=>{
  const reader=()=>{throw Error('should not read')};
  await A.rejects(I.run({size:32*1024*1024+1,arrayBuffer:reader}),/32 MiB/);
  const signal=AbortSignal.abort();
  await A.rejects(I.run({size:1,arrayBuffer:reader},{signal}),/cancelled/);
});
