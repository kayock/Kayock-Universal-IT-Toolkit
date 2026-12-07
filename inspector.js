/* Bounded, non-rendering image structure inspection. Never opens or decodes payloads. */
(function(root,factory){
  if(typeof module==='object') module.exports=factory(require('./integrity'));
  else root.FileInspector=factory(root.FileIntegrity);
}(globalThis,function(integrity){
  'use strict';
  const MAX=32*1024*1024;
  const pngMark=[137,80,78,71,13,10,26,10];
  const known=new Set('IHDR PLTE IDAT IEND cHRM gAMA iCCP sBIT sRGB cICP mDCV cLLI bKGD hIST tRNS pHYs sPLT tIME tEXt zTXt iTXt eXIf acTL fcTL fdAT'.split(' '));
  const metadata=new Set(['tEXt','zTXt','iTXt','eXIf','iCCP']);
  const crcTable=Uint32Array.from({length:256},(_,n)=>{
    for(let i=0;i<8;i++) n=(n>>>1)^((n&1)?0xedb88320:0);
    return n>>>0;
  });
  function crc(bytes,start,end){
    let n=0xffffffff;
    for(let i=start;i<end;i++) n=(n>>>8)^crcTable[(n^bytes[i])&255];
    return (n^0xffffffff)>>>0;
  }
  function state(format){
    return {format,findings:[],omitted:0,metadata:new Map(),end:null,dimensions:null};
  }
  function flag(o,message){
    if(o.findings.length<14)o.findings.push(message);
    else o.omitted++;
  }
  function addMeta(o,name,len){
    const item=o.metadata.get(name)||{count:0,bytes:0};
    item.count++;item.bytes+=len;o.metadata.set(name,item);
  }
  function inspectPng(bytes){
    const o=state('PNG'), view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
    let pos=8,count=0,idat=false,ihdr=false,incomplete=false;
    while(pos<bytes.length){
      if(++count>20000){flag(o,'Stopped after 20,000 chunks; structure check incomplete.');incomplete=true;break;}
      if(bytes.length-pos<12){flag(o,'Truncated PNG chunk header or checksum at byte '+pos+'.');break;}
      const size=view.getUint32(pos),type=String.fromCharCode(...bytes.subarray(pos+4,pos+8));
      if(size>0x7fffffff||size>bytes.length-pos-12){flag(o,'Invalid or truncated PNG chunk length at byte '+pos+'.');break;}
      const from=pos+8,to=from+size;
      if(!/^[A-Za-z]{4}$/.test(type)){flag(o,'Invalid PNG chunk type at byte '+pos+'.');break;}
      if(crc(bytes,pos+4,to)!==view.getUint32(to))flag(o,'PNG checksum mismatch in '+type+' at byte '+pos+'.');
      if(count===1&&type!=='IHDR')flag(o,'The PNG does not start with an IHDR header.');
      if(type==='IHDR'){
        if(ihdr||size!==13)flag(o,'Duplicate or invalid PNG IHDR header.');
        if(!ihdr&&size===13){
          o.dimensions=[view.getUint32(from),view.getUint32(from+4)];
          if(o.dimensions.includes(0))flag(o,'PNG width or height is zero.');
        }
        ihdr=true;
      }
      if(type==='IDAT')idat=true;
      if(metadata.has(type)) addMeta(o,type,size);
      if(!known.has(type))flag(o,'Unrecognized '+(type[1]===type[1].toLowerCase()?'private ':'')+'PNG chunk '+type+' ('+size+' bytes).');
      pos=to+4;
      if(type==='IEND'){
        if(size!==0)flag(o,'IEND should have no payload.');
        o.end=pos;break;
      }
    }
    if(!incomplete){
      if(!ihdr)flag(o,'Missing PNG IHDR header.');
      if(!idat)flag(o,'Missing PNG image data.');
      if(o.end===null)flag(o,'No complete PNG IEND marker found.');
    }
    return o;
  }
  function inspectJpeg(b){
    const o=state('JPEG');
    let pos=2,count=0,sawScan=false,scan=false,incomplete=false;
    while(pos<b.length){
      if(scan){
        while(pos<b.length&&b[pos]!==255)pos++;
        if(pos===b.length)break;
      }else if(b[pos]!==255){
        flag(o,'Expected a JPEG marker at byte '+pos+'.');break;
      }
      const at=pos;
      while(pos<b.length&&b[pos]===255)pos++;
      if(pos===b.length)break;
      const marker=b[pos++];
      if(scan&&(marker===0||(marker>=0xd0&&marker<=0xd7)))continue;
      scan=false;
      if(++count>20000){flag(o,'Stopped after 20,000 markers; structure check incomplete.');incomplete=true;break;}
      if(marker===0xd9){o.end=pos;break;}
      if(marker===0||marker===0xd8||(marker>=0xd0&&marker<=0xd7)){
        flag(o,'Unexpected JPEG marker at byte '+at+'.');break;
      }
      if(marker===1)continue; // standalone TEM marker
      if(pos+2>b.length){flag(o,'Truncated JPEG segment length at byte '+at+'.');break;}
      const len=(b[pos]<<8)|b[pos+1], from=pos+2;
      if(len<2||len>b.length-pos){flag(o,'Invalid or truncated JPEG segment at byte '+at+'.');break;}
      if(marker>=0xe0&&marker<=0xef) addMeta(o,'APP'+(marker-0xe0),len-2);
      if(marker===0xfe)addMeta(o,'Comment',len-2);
      if([0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf].includes(marker)&&len>=8&&!o.dimensions){
        o.dimensions=[(b[from+3]<<8)|b[from+4],(b[from+1]<<8)|b[from+2]];
        if(!o.dimensions[0])flag(o,'JPEG width is zero.');
      }
      pos+=len;
      if(marker===0xda){sawScan=true;scan=true;}
      // DNL can specify height inside an entropy-coded scan; continue that scan.
      if(marker===0xdc&&sawScan){
        if(len===4&&o.dimensions&&o.dimensions[1]===0)o.dimensions[1]=(b[from]<<8)|b[from+1];
        scan=true;
      }
    }
    if(!incomplete){
      if(!sawScan)flag(o,'No JPEG image scan found.');
      if(o.end===null)flag(o,'No complete JPEG end-of-image marker found.');
    }
    return o;
  }
  function inspect(bytes,name=''){
    if(!(bytes instanceof Uint8Array)||bytes.length>MAX) throw Error('Choose a file no larger than 32 MiB.');
    let result;
    if(pngMark.every((v,i)=>v===bytes[i]))result=inspectPng(bytes);
    else if(bytes[0]===255&&bytes[1]===216)result=inspectJpeg(bytes);
    else result=state('Unsupported (structural checks cover PNG and JPEG)');
    const ext=(/\.([^.]+)$/.exec(name)||[])[1]?.toLowerCase();
    const jpg=['jpg','jpeg','jpe','jfif'];
    if((ext==='png'&&result.format!=='PNG')||(jpg.includes(ext)&&result.format!=='JPEG')||
       (ext&&result.format==='PNG'&&ext!=='png')||(ext&&result.format==='JPEG'&&!jpg.includes(ext)))
      flag(result,'Filename extension .'+ext.replace(/[^a-z0-9_-]/g,'?').slice(0,20)+' does not match the detected format.');
    if(result.end!==null&&result.end<bytes.length)
      flag(result,(bytes.length-result.end)+' extra byte(s) after the image end. Some formats and editors legitimately add trailers.');
    return result;
  }
  function report(o,hash){
    const lines=['File: '+hash.file.replace(/[\r\n\t]/g,' '),'Size: '+hash.bytes+' bytes','Format: '+o.format,'SHA-256: '+hash.digest];
    if(o.dimensions)lines.push('Header dimensions: '+o.dimensions.join(' × '));
    if(o.metadata.size){
      lines.push('', 'Metadata present (not suspicious by itself):');
      for(const [name,r] of o.metadata)lines.push('  '+name+' · '+r.count+' item(s), '+r.bytes+' bytes');
    }
    lines.push('');
    if(o.findings.length){
      lines.push('Clues worth checking:');
      for(const m of o.findings)lines.push('  • '+m);
      if(o.omitted)lines.push('  • '+o.omitted+' more findings not shown.');
    }else if(o.format.startsWith('Unsupported'))lines.push('No structure check available for this file type. SHA-256 only.');
    else lines.push('No structural clues found by these checks.');
    lines.push('', 'Read-only triage. This does not detect all hidden data or tell you a file is safe. Nothing was rendered, extracted, or executed.');
    return lines.join('\n');
  }
  async function run(file,options={}){
    if(!file)throw Error('Choose a local file first.');
    if(file.size>MAX)throw Error('Choose a file no larger than 32 MiB; use File integrity for larger files.');
    const {signal,progress=()=>{}}=options;
    const abort=()=>{if(signal?.aborted)throw Error('Check cancelled.');};
    abort();progress(0,file.size);
    const bytes=new Uint8Array(await file.arrayBuffer());
    if(bytes.length!==file.size)throw Error('The file changed. Select it again.');
    const sha=new integrity.Sha256();
    for(let offset=0;offset<bytes.length;offset+=1<<20){
      abort();
      const end=Math.min(offset+(1<<20),bytes.length);
      sha.update(bytes.subarray(offset,end));
      progress(end,bytes.length);
      await new Promise(resolve=>setTimeout(resolve,0));
    }
    abort();
    return report(inspect(bytes,file.name),{file:file.name,bytes:bytes.length,digest:sha.hex()});
  }
  return {inspect,run,report,crc};
}));
