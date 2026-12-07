/* Compare two pasted English ipconfig /all reports; no system or network access. */
(function(root,factory){
  if(typeof module==='object')module.exports=factory();
  else root.NetworkDiff=factory();
}(globalThis,function(){
  'use strict';
  const fields=new Map([
    ['media state','Media state'], ['dhcp enabled','DHCP enabled'], ['dhcp server','DHCP server'],
    ['dns servers','DNS servers (in order)'], ['default gateway','Default gateway'],
    ['ipv4 address','IPv4 address'], ['autoconfiguration ipv4 address','Autoconfiguration IPv4 address'],
    ['ipv6 address','IPv6 address'], ['temporary ipv6 address','Temporary IPv6 address'],
    ['link-local ipv6 address','Link-local IPv6 address'], ['subnet mask','Subnet mask']
  ]);
  const multi=new Set(['dns servers','default gateway','ipv4 address','ipv6 address','temporary ipv6 address','link-local ipv6 address']);
  const clean=s=>s.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,' ').trim().replace(/ {2,}/g,' ');
  const normalize=s=>clean(s).replace(/\s*\((?:Preferred|Deprecated|Tentative|Duplicate|Invalid)\)$/i,'').trim().toLowerCase();
  function parse(text){
    if(typeof text!=='string'||text.length>150000)
      throw Error('Paste an English ipconfig /all report under 150,000 characters.');
    const adapters=new Map();
    let active=null,last=null,recognized=0;
    for(const line of text.split(/\r\n|\r|\n/)){
      const header=/^\s*([^:]+?\badapter\s+[^:]+):\s*$/i.exec(line);
      if(header){
        const title=clean(header[1]), key=title.toLowerCase();
        if(adapters.has(key))throw Error('Duplicate adapter heading: '+title+'. Paste one snapshot at a time.');
        if(adapters.size>=80)throw Error('The report has too many adapters (maximum 80).');
        active={title,fields:new Map()};adapters.set(key,active);last=null;continue;
      }
      if(!active)continue;
      if(!line.trim()){last=null;continue;}
      const property=/^\s*([a-z][a-z0-9 /-]*?)(?:\s*(?:\.\s*)+|\s+):\s*(.*)$/i.exec(line);
      if(property){
        const key=clean(property[1]).toLowerCase();
        last=fields.has(key)?key:null;
        if(!last)continue;
        recognized++;
        const value=normalize(property[2]), vals=active.fields.get(last)||[];
        if(value&&!vals.includes(value)) vals.push(value);
        active.fields.set(last,vals);
      }else if(last&&multi.has(last)&&/^\s{4,}\S/.test(line)&&/^\s*[a-f0-9:]+[.:][a-f0-9.:%]+(?:\s+\([^)]+\))?\s*$/i.test(line)){
        const value=normalize(line), vals=active.fields.get(last);
        if(value&&!vals.includes(value))vals.push(value);
      }else last=null;
    }
    if(!adapters.size||!recognized)throw Error('No supported adapter fields found. Paste English ipconfig /all output, including the adapter headings.');
    return adapters;
  }
  function values(vals){
    return vals===undefined?'(not shown)':!vals.length?'(blank)':vals.join(', ');
  }
  function compare(before,after){
    const a=parse(before),b=parse(after),out=[];
    for(const key of new Set([...a.keys(),...b.keys()])){
      const prev=a.get(key),next=b.get(key);
      if(!prev){out.push(next.title+': only shown in AFTER');continue;}
      if(!next){out.push(prev.title+': only shown in BEFORE');continue;}
      const changes=[];
      for(const [f,label] of fields){
        const old=prev.fields.get(f),now=next.fields.get(f);
        const sort=v=>f==='dns servers'?v:v?.slice().sort();
        if(JSON.stringify(sort(old))!==JSON.stringify(sort(now)))changes.push('  '+label+': '+values(old)+' → '+values(now));
      }
      if(changes.length)out.push([next.title,...changes].join('\n'));
    }
    return [
      'Windows network snapshot comparison',
      a.size+' adapter(s) before · '+b.size+' adapter(s) after',
      '',
      ...(out.length?out:['No differences in the supported fields.']),
      '',
      'Only supported fields in the pasted reports were compared. “Not shown” may mean the snapshot is incomplete. No network commands were run.'
    ].join('\n');
  }
  return {parse,compare};
}));
