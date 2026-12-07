/* Local, incremental SHA-256 for file integrity. No upload or Web Crypto dependency. */
(function(root,factory){
  if(typeof module==='object') module.exports=factory();
  else root.FileIntegrity=factory();
}(globalThis,function(){
  'use strict';
  const K=Uint32Array.from([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);
  const rotr=(n,s)=>(n>>>s)|(n<<(32-s));
  const MAX_FILE=2**31, CHUNK=1<<20;

  class Sha256 {
    constructor(){
      this.h=Uint32Array.from([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
      this.pending=new Uint8Array(64);
      this.words=new Uint32Array(64);
      this.used=0; this.size=0; this.result=null;
    }
    block(bytes,start){
      const w=this.words, h=this.h;
      for(let i=0,j=start;i<16;i++,j+=4) w[i]=(bytes[j]<<24)|(bytes[j+1]<<16)|(bytes[j+2]<<8)|bytes[j+3];
      for(let i=16;i<64;i++){
        const x=w[i-15], y=w[i-2];
        w[i]=w[i-16]+(rotr(x,7)^rotr(x,18)^(x>>>3))+w[i-7]+(rotr(y,17)^rotr(y,19)^(y>>>10));
      }
      let [a,b,c,d,e,f,g,hh]=h;
      for(let i=0;i<64;i++){
        const t1=(hh+(rotr(e,6)^rotr(e,11)^rotr(e,25))+((e&f)^(~e&g))+K[i]+w[i])>>>0;
        const t2=((rotr(a,2)^rotr(a,13)^rotr(a,22))+((a&b)^(a&c)^(b&c)))>>>0;
        hh=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
      }
      h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    update(bytes){
      if(this.result!==null) throw new Error('Checksum already finished.');
      if(!(bytes instanceof Uint8Array)) throw new TypeError('Expected bytes.');
      if(this.size+bytes.length>MAX_FILE) throw new Error('Choose a file no larger than 2 GiB.');
      this.size+=bytes.length;
      let offset=0;
      if(this.used){
        const copy=Math.min(64-this.used,bytes.length);
        this.pending.set(bytes.subarray(0,copy),this.used);
        offset=copy;this.used+=copy;
        if(this.used===64){this.block(this.pending,0);this.used=0;}
      }
      while(offset+64<=bytes.length){this.block(bytes,offset);offset+=64;}
      if(offset<bytes.length){
        this.pending.set(bytes.subarray(offset));
        this.used=bytes.length-offset;
      }
      return this;
    }
    hex(){
      if(this.result!==null) return this.result;
      const tail=this.pending;
      tail[this.used]=0x80;tail.fill(0,this.used+1);
      if(this.used>=56){this.block(tail,0);tail.fill(0);}
      const bits=this.size*8, data=new DataView(tail.buffer);
      data.setUint32(56,Math.floor(bits/2**32));data.setUint32(60,bits>>>0);
      this.block(tail,0);
      this.result=Array.from(this.h,x=>x.toString(16).padStart(8,'0')).join('');
      tail.fill(0);this.words.fill(0);
      return this.result;
    }
  }
  function getExpected(raw,fileName){
    const text=raw.trim();
    if(!text) return '';
    if(text.length>65536) throw new Error('Paste a checksum list under 64 KB.');
    if(/^[0-9a-f]{64}$/i.test(text)) return text.toLowerCase();
    const rows=[];
    for(const source of text.split(/\r?\n/)){
      const line=source.trim();
      if(!line||line.startsWith('#')) continue;
      const gnu=/^([0-9a-f]{64})[ \t]+\*?(.+)$/i.exec(line);
      const bsd=/^SHA256 \((.+)\)\s*=\s*([0-9a-f]{64})$/i.exec(line);
      if(!gnu&&!bsd) throw new Error('Use a 64-digit SHA-256 digest or SHA-256 checksum lines with filenames.');
      rows.push(gnu?[gnu[2],gnu[1].toLowerCase()]:[bsd[1],bsd[2].toLowerCase()]);
    }
    const hits=rows.filter(([name])=>name.split(/[/\\]/).at(-1)===fileName);
    if(!hits.length) throw new Error('No checksum line matches this filename. Paste the raw digest if the file was renamed.');
    if(hits.length!==1) throw new Error('More than one checksum line matches this filename. Paste the intended digest.');
    return hits[0][1];
  }
  async function checkFile(file,raw='',options={}){
    if(!file||typeof file.slice!=='function'||typeof file.name!=='string') throw new Error('Choose a local file first.');
    if(!Number.isSafeInteger(file.size)||file.size<0||file.size>MAX_FILE) throw new Error('Choose a file no larger than 2 GiB.');
    const expected=getExpected(raw,file.name), sha=new Sha256();
    const {signal,progress=()=>{}}=options;
    function abort(){if(signal?.aborted) throw new Error('File check cancelled.');}
    abort();
    progress(0,file.size);
    for(let offset=0;offset<file.size;offset+=CHUNK){
      const end=Math.min(offset+CHUNK,file.size);
      const bytes=new Uint8Array(await file.slice(offset,end).arrayBuffer());
      abort();
      if(bytes.length!==end-offset) throw new Error('The file changed or could not be read. Select it again.');
      sha.update(bytes);
      progress(end,file.size);
    }
    abort();
    const digest=sha.hex();
    return {file:file.name,bytes:file.size,digest,expected,
      status:expected?(expected===digest?'MATCH':'MISMATCH'):'NOT COMPARED'};
  }
  function report(result){
    return [
      'Status: '+result.status,
      'File: '+result.file.replace(/[\r\n\t]/g,' '),
      'Size: '+result.bytes+' bytes',
      'SHA-256: '+result.digest,
      ...(result.expected?['Expected: '+result.expected]:[]),
      '',
      result.status==='MATCH'?'Matches the supplied checksum. This does not verify who made the file.':
      result.status==='MISMATCH'?'Does not match the supplied checksum. Check the file and the source of the checksum.':
      'No expected checksum was supplied.'
    ].join('\n');
  }
  return {Sha256,getExpected,checkFile,report};
}));

