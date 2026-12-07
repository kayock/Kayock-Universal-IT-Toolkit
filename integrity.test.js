'use strict';
const {test}=require('node:test'), assert=require('node:assert/strict'), {createHash}=require('node:crypto');
const {Sha256,getExpected,checkFile,report}=require('./integrity');
const abc='ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const hello='2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const f=(content,name='archive.zip')=>new File([content],name);

test('published empty, abc and one-million-a vectors match',()=>{
  assert.equal(new Sha256().hex(),'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(new Sha256().update(Buffer.from('abc')).hex(),abc);
  assert.equal(new Sha256().update(Buffer.alloc(1000000,97)).hex(),'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0');
});
test('padding and arbitrary chunks agree with Node at critical sizes',()=>{
  for(const size of [1,55,56,57,63,64,65,127,128,129,4097]){
    const bytes=Buffer.from(Array.from({length:size},(_,i)=>(i*13)%256));
    for(const chunk of [1,7,64,151]){
      const expected=hash(bytes),h=new Sha256();
      for(let i=0;i<size;i+=chunk)h.update(bytes.subarray(i,i+chunk));
      assert.equal(h.hex(),expected,'size '+size+' / chunk '+chunk);
    }
  }
});
test('digest is stable on read and cannot be mutated afterwards',()=>{
  const h=new Sha256().update(Buffer.from('abc'));
  assert.equal(h.hex(),h.hex());
  assert.throws(()=>h.update(new Uint8Array([1])),/finished/);
});
test('raw SHA-256 and whitespace are normalized',()=>assert.equal(getExpected('  '+abc.toUpperCase()+'\r\n','readme'),abc));
test('GNU and BSD syntax recognize names with spaces, nested paths and Unicode',()=>{
  assert.equal(getExpected('# Release\n'+hello+' *linux/Pack ñ.zip\n'+abc+'  linux/Other.zip','Pack ñ.zip'),hello);
  assert.equal(getExpected('SHA256 (builds/Pack ñ.zip) = '+abc,'Pack ñ.zip'),abc);
});
test('wrong, duplicate and malformed manifest rows fail clearly',()=>{
  assert.throws(()=>getExpected(abc+'  a.zip','A.zip'),/No checksum line/);
  assert.throws(()=>getExpected(abc+'  a/a.zip\n'+hello+'  b/a.zip','a.zip'),/More than one/);
  assert.throws(()=>getExpected('not a digest','a.zip'),/64-digit/);
});
test('result separates match, mismatch and no comparison',async()=>{
  assert.equal((await checkFile(f('hello'),hello)).status,'MATCH');
  assert.equal((await checkFile(f('hello'),abc)).status,'MISMATCH');
  const r=await checkFile(f('hello'));
  assert.equal(r.digest,hello);assert.equal(r.status,'NOT COMPARED');assert.match(report(r),/No expected/);
});
test('hashes binary files incrementally without decoding',async()=>{
  const bytes=Buffer.alloc((1<<20)+236);
  for(let i=0;i<bytes.length;i++)bytes[i]=(i*17+5)%256;
  const logs=[];
  const got=await checkFile(f(bytes),hash(bytes),{progress:(x,n)=>logs.push([x,n])});
  assert.equal(got.status,'MATCH');
  assert.deepEqual(logs,[[0,bytes.length],[1<<20,bytes.length],[bytes.length,bytes.length]]);
});
test('empty file and file names remain regular data',async()=>{
  const r=await checkFile(f('','foo\nbar.txt'));
  assert.equal(r.bytes,0);
  assert.match(report(r),/File: foo bar.txt/);
  assert.equal(r.digest,hash(Buffer.alloc(0)));
});
test('rejected inputs do not read file contents',async()=>{
  const fake={name:'large',size:2**31+1,slice(){throw Error('should not read');}};
  await assert.rejects(checkFile(fake),/2 GiB/);
  await assert.rejects(checkFile(undefined),/Choose a local/);
  await assert.rejects(checkFile({...fake,size:8},'invalid'),/64-digit/);
});
test('cancellation during a read rejects instead of returning a partial digest',async()=>{
  const ac=new AbortController();
  const file={name:'pending',size:3,slice:()=>({async arrayBuffer(){
    ac.abort();return new Uint8Array([1,2,3]).buffer;
  }})};
  await assert.rejects(checkFile(file,'',{signal:ac.signal}),/cancelled/);
});
