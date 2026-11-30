'use strict';
// HTTPS UI simulator only, no Seahub/Keycloak data or services. Executed in a
// loopback-only namespace by run-seafile-browser-control.sh. Exercise the real
// phase body and Chromium per-hop interception, not a configurable adapter.
const fs = require('node:fs'), https = require('node:https');
const {randomBytes,randomUUID} = require('node:crypto');
const {spawn} = require('node:child_process');
const {need} = require('../../qualification/runners/guest_multi_origin.cjs');
const C = require('../../qualification/runners/guest_seafile_contract.cjs');
const driver = require.resolve('../../qualification/runners/guest_seafile_driver.cjs');
const actors = {}, vault = {};
for (const role of C.roles) {
  actors[role] = {login:role,email:role+(role==='owner'?'@p0.invalid':'@p0.home.arpa'),subject:randomUUID()};
  vault[role] = {'seafile-password':rnd(), 'enrolled-password':rnd(), 'original-otp':'123456'};
}
function rnd(){return randomBytes(32).toString('hex');}
const repo = randomUUID(), fileUuid = randomUUID(), site = randomUUID(), upload = '/seafhttp/upload-aj/'+randomUUID();
let created = false, bytes = null, granted = false, writes = 0, requests = 0, refusalReads = 0, anonReads = 0;
const jobs = new Map(), sessions = new Map(); let reached='entry', leak=false, changed=false, edgeFault='';
const gatewayReads={owner:0,reader:0,outsider:0,anonymous:0};
const issuer = '/realms/p0v3/protocol/openid-connect/auth';
const act = '/realms/p0v3/login-actions/authenticate?client_id=p0v3-edge&execution=x&tab_id=y&session_code=';
const acl = [{share_type:'user',permission:'r',is_admin:false,user_info:{name:actors.reader.email,nickname:'Reader'}}];
async function handle(req,res) {
  need(++requests < 2000); const u = new URL(req.url,'https://'+req.headers.host), p = u.pathname, method = req.method;
  const cookies = Object.fromEntries((req.headers.cookie || '').split('; ').filter(Boolean).map(s=>s.split('=')));
  let body = ''; for await(const b of req) { body += b; need(body.length < 65536); }
  const send = (status,type,b) => {res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store'}); res.end(b);};
  const html = s=>send(200,'text/html; charset=utf-8','<!doctype html><html lang=en><body>'+s+'</body></html>');
  const json = v=>send(200,'application/json',JSON.stringify(v));
  const redirect = url=>{res.writeHead(302,{Location:url});res.end();};
  const cookie = (name,value,domain='')=>res.setHeader('Set-Cookie',name+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Lax'+domain);
  const arg = new URLSearchParams(body);
  if (u.origin === C.AUTH) {
    if (p === issuer) { reached='issuer-login';
      const state = u.searchParams.get('state'); need(jobs.has(state)); cookie('flow',state);
      return html(`<form id="kc-form-login" action="${act}first" method=post><input name=username><input type=password name=password><button type=submit>Sign In</button></form>`);
    }
    const job = jobs.get(cookies.flow); need(job && method==='POST');
    if (u.href.endsWith('=first')) { reached='issuer-password';
      const role = arg.get('username'); need(C.roles.includes(role) && arg.get('password')===vault[role]['enrolled-password']); job.role = role;
      return html(`<form id="kc-otp-login-form" action="${act}second" method=post><input name=otp><button type=submit>Sign In</button></form>`);
    }
    reached='issuer-otp'; need(u.href.endsWith('=second') && arg.get('otp') === vault[job.role]['original-otp']);
    return redirect(C.CALLBACK+'?'+new URLSearchParams({code:'z',state:cookies.flow}));
  }
  if (u.origin === C.EDGE && p === '/oauth2/callback') {
    reached='edge-callback'; const job = jobs.get(u.searchParams.get('state')); need(job?.role && !job.used); job.used = true;
    cookie('edge',job.role,'; Domain=p0.home.arpa'); return redirect(job.entry);
  }
  if (u.href===C.SESSION) {
    need(method==='GET' && !req.headers.authorization); const role=cookies.edge || 'anonymous';gatewayReads[role]++;
    if (role==='anonymous' && edgeFault!=='anonymous-session') return send(401,'text/plain','Unauthorized');
    const who=role==='anonymous'?'reader':role;need(C.roles.includes(who));
    res.setHeader('X-Auth-Request-User',actors[edgeFault==='wrong-subject' && who==='outsider'?'reader':who].subject);
    res.setHeader('X-Auth-Request-Preferred-Username',actors[who].login);res.setHeader('X-Auth-Request-Email',actors[who].email);
    res.setHeader('X-Auth-Request-Groups',who==='owner'?'users,operators':edgeFault==='overbroad' && who==='reader'?'files-web,users':'files-web');
    res.writeHead(202,{'Content-Length':'0','Cache-Control':'no-store'});return res.end();
  }
  need(u.origin===C.FILES);
  if (!cookies.edge) {
    need(method==='GET' && [C.item(repo),C.LOGIN].includes(u.href));
    if (u.href===C.item(repo)) {need(!req.headers.cookie); anonReads++;}
    const state = rnd()+':'+u.href; jobs.set(state,{entry:u.href});
    return redirect(C.AUTH+issuer+'?'+new URLSearchParams({client_id:'p0v3-edge',redirect_uri:C.CALLBACK,response_type:'code',state,
      scope:'openid email groups profile',code_challenge_method:'S256',code_challenge:'a'.repeat(43)}));
  }
  const role = cookies.edge; need(C.roles.includes(role));
  if (u.href === C.LOGIN) {
    reached=method==='GET'?'native-form':'native-post'; if (method==='GET') return html('<form id="login-form" method=post action=""><input name=login><input type=password name=password><input type=hidden name=next value="/"><button type=submit>Log In</button></form>');
    need(method==='POST' && arg.get('login')===actors[role].email && arg.get('password')===vault[role]['seafile-password']);
    const sid = rnd(); sessions.set(sid,role); cookie('ss',sid); return redirect(C.FILES+'/');
  }
  need(sessions.get(cookies.ss)===role);
  const libLink = `<table><tr><td><a href="${C.library(repo)}">${C.LIB}</a></td><td><button title=Share onclick="showShare()">Share</button></td>`+
    '<td><img alt="Read-Only library"></td></tr></table>';
  if (p === '/' || p === '/my-libs/') return html(`<div id=account><button id=my-info>Profile</button><div hidden id=user-info-popup><span>${role}</span><a href="/accounts/logout/">Log out</a></div></div>
    <div class=cur-view-path><h3>My Libraries <button onclick="this.nextElementSibling.hidden=false">Operations</button><button hidden onclick="create.hidden=false">New Library</button></h3></div>
    <div role=dialog id=create hidden><input id=repoName><button id=createRepo>Submit</button></div><div id=mine></div>
    <div role=dialog class=share-dialog hidden><span class=op-target>${C.LIB}</span><button id=tab>Share to user</button><div id=share-to-user-panel hidden>
    <button id=user-select>Search users...</button><div class=user-select-popover hidden><input placeholder="Search users"><div id=options></div></div>
    <button class=permission-editor__control onclick="this.nextElementSibling.hidden=false">Read-Write</button><button hidden class=permission-editor__option onclick="perm='r';this.hidden=true">Read-Only</button>
    <button id=give>Submit</button><div class=share-list-container></div></div></div>
    <script>
    document.querySelector('#my-info').onclick=async()=>{await(await fetch('/api2/account/info/')).json();let p=document.querySelector('#user-info-popup');p.hidden=!p.hidden;};
    const mineList=async()=>{const d=await (await fetch('/api/v2.1/repos/?type=mine')).json();mine.innerHTML=d.repos.length?${JSON.stringify(libLink)}:'';}; mineList();
    createRepo.onclick=async()=>{await(await fetch('/api2/repos/?from=web',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:repoName.value,passwd:''})})).json();create.hidden=true;await mineList();};
    function showShare(){document.querySelector('.share-dialog').hidden=false;}
    function rows(r){document.querySelector('.share-list-container').innerHTML=r.length?'<table><tbody><tr><td>Reader</td><td>Read-Only</td></tr></tbody></table>':'No items';}
    tab.onclick=async()=>{rows(await(await fetch(${JSON.stringify(C.grant(repo)+'&share_type=user')})).json()); document.querySelector('#share-to-user-panel').hidden=false;};
    let email,perm='rw'; const pop=document.querySelector('.user-select-popover'),pick=document.querySelector('#user-select');pick.onclick=()=>pop.hidden=false;
    pop.querySelector('input').oninput=async e=>{const d=await(await fetch('/api2/search-user/?q='+encodeURIComponent(e.target.value))).json();if(d.users.length===1){options.innerHTML='<div role=option><span class=user-name>Reader</span></div>';options.onclick=()=>{email=d.users[0].email;pick.innerHTML='<span class=user-name>Reader</span>';pop.hidden=true;};}};
    give.onclick=async()=>{const f=new FormData();f.append('share_type','user');f.append('permission',perm);f.append('username',email);rows((await(await fetch(${JSON.stringify(C.grant(repo))},{method:'PUT',body:f})).json()).success);};
    </script>`);
  if (p==='/api2/account/info/') {reached='native-profile';return json({email:actors[role].email,name:role,is_staff:false});}
  if (p==='/api/v2.1/repos/') return json({repos:created && role==='owner'?[{repo_name:C.LIB}]:[]});
  if (u.href===C.FILES+'/api2/repos/?from=web') {
    need(method==='POST' && role==='owner' && !created && JSON.parse(body).name===C.LIB);
    writes++; created=true; return json({repo_id:repo,repo_name:C.LIB,email:actors.owner.email,permission:'rw'});
  }
  if (p==='/api2/search-user/') {need(role==='owner' && u.searchParams.get('q')===actors.reader.email); return json({users:[{email:actors.reader.email,name:'Reader'}]});}
  if (p.endsWith('/dir/shared_items/')) {
    need(created && role==='owner'); if (method==='GET') return json(granted?acl:[]);
    need(u.href===C.grant(repo) && method==='PUT' && !granted && C.readerForm(body,actors.reader.email));
    writes++;granted=true;return json({failed:[],success:acl});
  }
  if (p==='/shared-libs/') return html(role==='reader' && granted ? libLink : '<p>No libraries</p>');
  if (p==='/api/v2.1/repos/'+repo+'/dir/') {need(created && (role==='owner' || role==='reader' && granted));return json({user_perm:role==='owner'?'rw':'r',dirent_list:bytes?[{type:'file',name:C.FILE}]:[]});}
  if (u.href===C.library(repo)) {
    need(created && (role==='owner' || role==='reader' && granted));
    return html(`<div class=dir-operation><button aria-label="More operations" onclick="this.nextElementSibling.hidden=false">More</button><button hidden onclick="f.click()">Upload Files</button></div>
    <input hidden type=file id=f><div id=listing>${bytes?`<a href="${C.item(repo)}">${C.FILE}</a>`:''}</div>
    <script>fetch('/api/v2.1/repos/${repo}/dir/?p=%2F&with_thumbnail=true').then(r=>r.json()); f.onchange=async()=>{const url=await(await fetch(${JSON.stringify(C.uploadLink(repo))})).json();await fetch('/api/v2.1/repos/${repo}/file-uploaded-bytes/?parent_dir=%2F&file_name=${C.FILE}');
    const data=new FormData();data.append('file',f.files[0]); const r=await fetch(url+'?ret-json=1',{method:'POST',body:data});await r.json();if(r.ok)listing.innerHTML='<a href="${C.item(repo)}">${C.FILE}</a>';};</script>`);
  }
  if (u.href===C.uploadLink(repo)) {need(role==='owner' && created);return json(C.FILES+upload);}
  if (p.endsWith('/file-uploaded-bytes/')) return json({uploadedBytes:0});
  if (p===upload) {need(role==='owner' && method==='POST' && !bytes && body.includes('filename="'+C.FILE+'"'));bytes=body.match(/Shift note: [0-9a-f]{64}/)?.[0];need(bytes);writes++;return json({});}
  if (u.href===C.item(repo)) {
    need(bytes); if (role==='outsider') {refusalReads++;return html('<img src="/media/img/error-tip.png"><p>Unable to view file</p>'+(leak?'<div hidden>'+bytes+'</div>':''));}
    need(role==='owner' || granted && role==='reader');
    return html(`<div class=text-file-view><div class=seafile-code-mirror-container><div class=cm-content contenteditable="${role==='owner'}"><div class=cm-line>${changed?'Shift note: '+rnd():bytes}</div></div></div></div>
      <script>window.app={pageOptions:${JSON.stringify({username:actors[role].email,repoID:repo,fileUuid,repoName:C.LIB,filePath:'/'+C.FILE,fileName:C.FILE,filePerm:role==='owner'?'rw':'r',canEditFile:role==='owner',canDownloadFile:true})}};</script>`);
  }
  send(404,'text/plain','');
}
async function child(mode, input) {
  const proc=spawn(process.execPath,[driver,...process.argv.slice(2),mode],{stdio:['pipe','pipe','ignore'],
    env:{...process.env,HOME:mode==='untrusted'?'/tmp/untrusted':'/tmp'}});
  const ended=new Promise((resolve,reject)=>{proc.on('error',reject);proc.on('close',resolve);});
  const timer=setTimeout(()=>proc.kill('SIGKILL'),45000);
  try {
    const send=p=>proc.stdin.write(JSON.stringify(p)+'\n'); if (input) send(input);
    let result;const asks=[];
    for await (const line of require('node:readline').createInterface({input:proc.stdout})) {
      need(!result && line.length<1024);const p=JSON.parse(line);
      if (C.keys(p,['role','grant'])) {const i=asks.length;need(i<9 && p.role===C.roles[Math.floor(i/3)] &&
        p.grant===['enrolled-password','original-otp','seafile-password'][i%3]);asks.push(i);send({value:vault[p.role][p.grant]});}
      else {result=p;proc.stdin.end();}
    }
    const code=await ended;need(result && code===(result.failureStage?1:0));
    if (!result.failureStage && mode==='journey') need(asks.length===9 && C.keys(result,['fileOracleSha256','gateway','reader','outsider','anonymous']) &&
      result.gateway==='original-subject-login-email-groups' && result.reader==='original-file-read-only' && result.outsider==='signed-in-seahub-refusal' && result.anonymous==='untouched-gateway-login');
    return result;
  } finally {clearTimeout(timer);proc.kill();}
}
(async()=>{
  need(process.cwd()==='/tmp' && fs.readFileSync('/proc/net/dev','utf8').trim().split('\n').length===3);
  const server=https.createServer({key:fs.readFileSync('tls.key'),cert:fs.readFileSync('tls.pem')},(req,res)=>handle(req,res).catch(()=>{res.statusCode=400;res.end();}));
  await new Promise((resolve,reject)=>{server.on('error',reject);server.listen(443,'127.0.0.1',resolve);});
  try {
    let sourcePin=null;fs.mkdirSync('journal',{mode:0o700});fs.mkdirSync('untrusted',{mode:0o700});
    need((await child('untrusted')).untrusted==='three-private-origins');
    const run=phase=>child('journey',{phase,site,actors,records:'/tmp/journal',sourcePin});
    for(const phase of ['install','reboot','restore']) {
      const r=await run(phase);if (r.failureStage) throw Error(r.failureStage);
      const raw=fs.readFileSync('/tmp/journal/seafile-source.json'),o=JSON.parse(raw);
      need(writes===3 && o.repo===repo && o.fileUuid===fileUuid && o.sha256===C.digest(bytes) && C.digest(raw)===r.fileOracleSha256);
      if (!sourcePin) sourcePin=r.fileOracleSha256; else need(sourcePin===r.fileOracleSha256);
    }
    need(anonReads===3 && refusalReads===3 && Object.values(gatewayReads).every(n=>n===3));
    for (const negative of ['changed-content','false-denial']) {
      leak=negative==='false-denial';changed=!leak;const r=await run('restore');
      need(r.failureStage===(leak?'seafile-outsider-denial':'seafile-owner-read') && writes===3 && anonReads===3);
    }
    leak=changed=false;
    for (const [fault,label,count] of [['wrong-subject','outsider',3],['overbroad','reader',3],['anonymous-session','anonymous',4]]) {
      edgeFault=fault; const r=await run('restore');
      need(r.failureStage==='seafile-'+label+'-gateway' && writes===3 && anonReads===count);
    }
    console.log('seafile-offline-browser-control-ok');
  } finally {server.closeAllConnections();server.close();}
})().catch(e=>{console.error(reached); console.error(/^seafile-(?:admission|(?:owner|reader|anonymous|outsider)-(?:session|gateway|profile|profile-close|profile-render|profile-reply|profile-body|profile-binding)|create|upload|sharing|owner-read|reader-read|outsider-denial)$/.test(e?.message)?e.message:'seafile-offline-control-refused');process.exit(1);});
