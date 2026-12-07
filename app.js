const T=Toolkit;const field=(id,label,value='',options=null,multi=false,type='text')=>({id,label,value,options,multi,type});const tools=[
['Networking','Subnet calculator','Calculate IPv4 network boundaries and usable host ranges.',[field('a','IPv4 / CIDR','192.168.1.42/24')],v=>T.subnet(v.a)],
['Networking','Network command builder','Generate Windows or Linux diagnostic commands. Commands are not executed.',[field('a','Host or IP','example.com'),field('b','Operating system','Windows',['Windows','Linux'])],v=>{if(!/^[a-z0-9][a-z0-9.:-]{0,252}$/i.test(v.a))throw Error('Use a valid hostname or IP');return v.b==='Windows'?'ping '+v.a+'\nnslookup '+v.a+'\ntracert '+v.a+'\nTest-NetConnection '+v.a+' -Port 443':'ping -c 4 '+v.a+'\ngetent hosts '+v.a+'\ntraceroute '+v.a+'\nnc -vz '+v.a+' 443'}],
['Networking','Network Before/After','Compare two pasted English ipconfig /all reports by adapter. Highlights DNS, gateway, IP, DHCP, and media changes. Does not run any commands.',[
 field('before','Before: ipconfig /all','',null,true),
 field('after','After: ipconfig /all','',null,true)
],v=>NetworkDiff.compare(v.before,v.after)],
['Conversions','Number bases','Convert arbitrary-size unsigned integers.',[field('a','Number','FF'),field('b','Input base','16',['2','8','10','16'])],v=>T.number(v.a,+v.b)],
['Conversions','Base64','Encode and decode UTF-8 text.',[field('a','Input','Hello Kayock',null,true),field('b','Mode','encode',['encode','decode'])],v=>T.b64(v.a,v.b)],
['Conversions','UTF-8 / hex','Convert text into hexadecimal bytes and back.',[field('a','Input','Hello',null,true),field('b','Mode','encode',['encode','decode'])],v=>T.utf8(v.a,v.b)],
['Developer','JSON formatter','Validate and pretty-print or minify JSON.',[field('a','JSON','{"hello":"Kayock"}',null,true),field('b','Style','Pretty',['Pretty','Minified'])],v=>JSON.stringify(JSON.parse(v.a),null,v.b==='Pretty'?2:0)],
['Developer','Regex tester','Find matches and capture groups in a bounded worker.',[field('a','Text','Ticket INC12345',null,true),field('b','Pattern','INC[0-9]+'),field('c','Flags','g')],v=>new Promise((resolve,reject)=>{const blob=new Blob(['onmessage=e=>{try{const {a,b,c}=e.data;const r=new RegExp(b,c);const m=r.global?[...a.matchAll(r)]:[r.exec(a)].filter(Boolean);postMessage({result:m.map(x=>({match:x[0],index:x.index,groups:x.slice(1)}))})}catch(e){postMessage({error:e.message})}}'],{type:'text/javascript'});const url=URL.createObjectURL(blob),w=new Worker(url);const stop=()=>{w.terminate();URL.revokeObjectURL(url)};const timer=setTimeout(()=>{stop();reject(Error('Regex timed out'))},1000);w.onmessage=e=>{clearTimeout(timer);stop();e.data.error?reject(Error(e.data.error)):resolve(e.data.result)};w.onerror=()=>{clearTimeout(timer);stop();reject(Error('Regex worker failed'))};w.postMessage(v)})],
['Developer','UUID generator','Create cryptographically random version 4 UUIDs.',[field('a','Count','5')],v=>{let n=+v.a;if(!Number.isInteger(n)||n<1||n>100)throw Error('Count must be 1–100');return Array.from({length:n},()=>crypto.randomUUID()).join('\n')}],
['Security','Suspicious File Inspector','Read a PNG or JPEG’s structure without rendering it. Find format mismatches, metadata, and unexpected bytes. A clear report is not a safety verdict.',[
 field('file','Local file (up to 32 MiB)','','',false,'file')
],(v,options)=>FileInspector.run(v.file,options)],
['Security','File integrity','Verify a local download or Phantom transfer with SHA-256. No file is uploaded. Paste a raw SHA-256 digest or a checksum list to compare.',[
 field('file','Local file (up to 2 GiB)','','',false,'file'),
 field('digest','Expected SHA-256 or checksum list (optional)','',null,true)
],async(v,options)=>FileIntegrity.report(await FileIntegrity.checkFile(v.file,v.digest,options))],
['Security','Text hash','Generate a SHA digest of UTF-8 text.',[field('a','Text','hello',null,true),field('b','Algorithm','SHA-256',['SHA-256','SHA-384','SHA-512'])],v=>T.hash(v.a,v.b)],
['Security','Checksum comparison','Compare two hexadecimal digests.',[field('a','Expected digest'),field('b','Actual digest')],v=>{let a=v.a.trim().toLowerCase(),b=v.b.trim().toLowerCase();if(!/^[a-f0-9]+$/.test(a)||!/^[a-f0-9]+$/.test(b))throw Error('Enter hexadecimal digests');return a===b?'MATCH':'MISMATCH'}],
['Security','Password generator','Generate a random password locally.',[field('a','Length','24')],v=>T.password(v.a)],
['Text','Line utilities','Sort, deduplicate or reverse lines.',[field('a','Text','alpha\nbeta\nalpha',null,true),field('b','Action','unique',['unique','sort','reverse'])],v=>T.lines(v.a,v.b)],
['Text','Compare text','Find line-by-line differences.',[field('a','Before','old text',null,true),field('b','After','new text',null,true)],v=>T.compare(v.a,v.b)],
['Text','Find and replace','Replace all literal matches.',[field('a','Text','Hello world',null,true),field('b','Find','world'),field('c','Replace','Kayock')],v=>{if(!v.b)throw Error('Find cannot be empty');return v.a.split(v.b).join(v.c)}],
['Time','Timestamp converter','Convert Unix seconds or ISO date to UTC and local time.',[field('a','Value','0'),field('b','Input type','epoch',['epoch','date'])],v=>T.timestamp(v.a,v.b)],
['Service desk','Ticket note builder','Create consistent troubleshooting notes.',[field('a','Issue'),field('b','Troubleshooting', '',null,true),field('c','Outcome / next steps','',null,true)],v=>'ISSUE: '+v.a+'\n\nTROUBLESHOOTING:\n'+v.b+'\n\nOUTCOME / NEXT STEPS:\n'+v.c],
['Service desk','System commands','Common read-only operating system inspection commands.',[field('a','OS','Windows',['Windows','Linux'])],v=>v.a==='Windows'?'hostname\nwhoami\nipconfig /all\nsysteminfo\nGet-ComputerInfo\nGet-Service\nGet-Volume':'hostname\nwhoami\nip addr\nuname -a\nfree -h\ndf -h\nsystemctl --failed']
];
const $=id=>document.getElementById(id);
let selected=0,version=0,controller=null;
function nav(){
  const q=$('search').value.toLowerCase();
  $('nav').replaceChildren();
  let prev='';
  tools.forEach((t,i)=>{
    if(!t.slice(0,3).join(' ').toLowerCase().includes(q))return;
    if(t[0]!==prev){
      const h=document.createElement('h3');h.textContent=t[0];$('nav').append(h);prev=t[0];
    }
    const b=document.createElement('button');
    b.textContent=t[1];b.className=i===selected?'active':'';
    if(i===selected)b.setAttribute('aria-current','page');
    b.onclick=()=>select(i);$('nav').append(b);
  });
}
function stop(){
  version++;
  controller?.abort();
  controller=null;
  $('progress-wrap').hidden=true;
  $('cancel').hidden=true;
  $('execute').disabled=false;
}
function show(text,kind=''){
  $('output').className=kind;
  $('output').textContent=text;
}
function select(i){
  stop();
  selected=i;
  const t=tools[i];
  $('heading').textContent=t[1];$('description').textContent=t[2];$('fields').replaceChildren();
  const isFile=t[3].some(f=>f.type==='file');
  $('execute').textContent=t[1]==='Suspicious File Inspector'?'Inspect file':t[1]==='Network Before/After'?'Compare reports':isFile?'Check file':'Calculate';
  t[3].forEach(f=>{
    const l=document.createElement('label');l.textContent=f.label;
    const e=document.createElement(f.options?'select':f.multi?'textarea':'input');
    e.id='f_'+f.id;
    if(f.id==='before'||f.id==='after'){
      e.maxLength=150000;e.rows=8;e.spellcheck=false;
      e.placeholder='Paste the full report, including adapter headings';
      e.addEventListener('input',()=>show('Ready.'));
    }
    if(f.options) f.options.forEach(o=>{const opt=document.createElement('option');opt.value=opt.textContent=o;e.append(opt);});
    if(f.type==='file') e.type='file';
    else e.value=f.value;
    if(isFile){
      if(f.id==='digest') {e.maxLength=65536;e.placeholder='Paste the publisher’s SHA-256 here';e.spellcheck=false;}
      e.addEventListener('input',()=>{
        stop();
        show('Ready.');
      });
      if(f.type==='file') e.addEventListener('change',()=>{
        stop();
        show(e.files.length?'Ready to check the selected file.':'Choose a local file.');
      });
    }
    l.append(e);$('fields').append(l);
  });
  show('Ready.');nav();
}
async function execute(){
  stop();
  const current=version, t=tools[selected], isFile=t[3].some(f=>f.type==='file');
  controller=new AbortController();
  const signal=controller.signal;
  const values=Object.fromEntries(t[3].map(f=>{
    const e=$('f_'+f.id);
    return [f.id,f.type==='file'?e.files[0]:e.value];
  }));
  if(isFile){
    $('progress-wrap').hidden=false;$('cancel').hidden=false;
    $('progress').value=0;$('progress-label').textContent='Checking…';
    $('execute').disabled=true;show('Reading locally…');
  }
  try{
    const r=await t[4](values,{signal,progress:(done,total)=>{
      if(current!==version)return;
      const pc=total?Math.round(done/total*100):100;
      $('progress').value=pc;$('progress-label').textContent=pc+'%';
    }});
    if(current!==version)return;
    show(typeof r==='string'?r:JSON.stringify(r,null,2),
         isFile&&r.startsWith('Status: MATCH')?'success':isFile&&(r.startsWith('Status: MISMATCH')||r.includes('\nClues worth checking:'))?'warning':'');
  }catch(e){
    if(current===version)show('Error: '+e.message,'error');
  }finally{
    if(current===version)stop();
  }
}
$('search').oninput=nav;$('execute').onclick=execute;
$('clear').onclick=()=>{stop();$('fields').querySelectorAll('input,textarea').forEach(e=>e.value='');show('Ready.');};
$('cancel').onclick=()=>{stop();show('File check cancelled.');};
$('copy').onclick=async()=>{try{await navigator.clipboard.writeText($('output').textContent);$('copy').textContent='Copied';setTimeout(()=>$('copy').textContent='Copy result',1000);}catch{$('copy').textContent='Select result to copy';}};
select(0);
