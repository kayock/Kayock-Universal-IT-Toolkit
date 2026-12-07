'use strict';
const {test}=require('node:test'),A=require('node:assert/strict'),N=require('./network-diff');
const snap=(dns='192.0.2.20',extra='')=>[
 'Windows IP Configuration','','Ethernet adapter Ethernet:',
 '   Description . . . . . . : Test adapter',
 '   DHCP Enabled. . . . . . : Yes',
 '   IPv4 Address. . . . . . : 192.0.2.50(Preferred)',
 '   IPv6 Address. . . . . . : 2001:DB8::55(Preferred)',
 '   Default Gateway . . . . : fe80::1%25',
 '                             192.0.2.1',
 '   DNS Servers . . . . . . : '+dns,
 '                             192.0.2.21',
 extra
].join('\r\n');
test('matches a DNS change and leaves an unchanged gateway out of the report',()=>{
 const s=N.compare(snap(),snap('192.0.2.30'));
 A.match(s,/DNS servers \(in order\): 192.0.2.20, 192.0.2.21 → 192.0.2.30, 192.0.2.21/);
 A.doesNotMatch(s,/Default gateway:/);
});
test('continuation addresses retain IPv6 scope and compare DNS priority',()=>{
 const p=N.parse(snap()).values().next().value;
 A.deepEqual(p.fields.get('default gateway'),['fe80::1%25','192.0.2.1']);
 A.deepEqual(p.fields.get('ipv6 address'),['2001:db8::55']);
 const swap=snap().replace(/192\.0\.2\.20([\s]+)192\.0\.2\.21/,'192.0.2.21$1192.0.2.20');
 A.match(N.compare(snap(),swap),/DNS servers \(in order\)/);
});
test('unchanged data ignores adapter case, status suffix and untracked lines',()=>{
 A.match(N.compare(snap(),snap().replace(/Ethernet/g,'ETHERNET').replace(/\(Preferred\)/g,'').replace('Test adapter','Another name')),/No differences/);
});
test('empty and missing fields are not conflated',()=>{
 const before='Ethernet adapter Ethernet:\n   DHCP Enabled . : Yes\n   Default Gateway . : \n';
 const after='Ethernet adapter Ethernet:\n   DHCP Enabled . : No\n';
 const s=N.compare(before,after);
 A.match(s,/Default gateway: \(blank\) → \(not shown\)/);
 A.match(s,/DHCP enabled: yes → no/);
});
test('added report section is not claimed as new physical hardware',()=>{
 const other=snap().replace('Ethernet adapter Ethernet:','Wireless LAN adapter Wi-Fi:');
 const r=N.compare(snap(),other);
 A.match(r,/Ethernet adapter Ethernet: only shown in BEFORE/);
 A.match(r,/Wireless LAN adapter Wi-Fi: only shown in AFTER/);
});
test('rejects empty, unrecognized and pasted duplicate snapshots',()=>{
 for(const s of ['', 'ifconfig eth0','random diagnostic text'])A.throws(()=>N.parse(s),/No supported/);
 A.throws(()=>N.parse(snap()+snap()),/Duplicate/);
});
