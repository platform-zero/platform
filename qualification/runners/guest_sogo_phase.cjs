'use strict';
// No admin, SMTP, DAV PUT, resource bootstrap API or saved browser context.
const {need,fresh} = require('./guest_multi_origin.cjs');
const c = require('./guest_sogo_contract.cjs');
const visible = async x=>{await x.waitFor({state:'visible'});need(await x.count()===1);};
async function login(page,ctx,g,role,password) {
  need(/^[a-f0-9]{64}$/.test(password) && ctx.pages().length===1 && !(await ctx.cookies()).length);
  await page.goto(c.origin+'/');need(page.url()===c.origin+'/SOGo/');
  const user=page.locator('input[type=text]:visible'), pass=page.locator('input[type=password]:visible');
  await visible(user);await visible(pass);await user.fill(c.people[role]);await pass.fill(password);
  need(page.url()===c.origin+'/SOGo/');g.login();await page.locator('button[type=submit]:visible').click();
  const base=c.origin+c.home(role);
  await page.waitForURL(url=>url.origin===c.origin && url.href.startsWith(base));
  need((await ctx.cookies(base)).some(v=>v.name==='0xHIGHFLYxSOGo' && v.domain===new URL(c.origin).hostname && v.secure && v.httpOnly && v.path==='/SOGo/'));
  // Both people must have a working mailbox; a login redirect or just a cookie isn't enough.
  const [folder]=await Promise.all([page.waitForResponse(r=>r.url()===base+'Mail/0/folderDrafts/view' && r.request().method()==='POST'),page.goto(base+'Mail/view#!/Mail/0/Drafts')]);
  await visible(page.getByText('Drafts',{exact:true}).filter({visible:true}).first());
  need(page.url()===base+'Mail/view#!/Mail/0/Drafts' && !(await page.locator('input[type=password]:visible').count()));
  need(folder.status()===200 && folder.request().redirectedFrom()===null);
  const uids=c.mailbox(await folder.json());
  if(role==='outsider') {
    need(!uids.length);
    for(const kind of ['event','contact']) {
      const dir=c.collection(kind,role), self=await resource(page,dir,{depth:'0'});
      need(self.status===207 && await page.evaluate(({text,dir})=>{
        const xml=new DOMParser().parseFromString(text,'application/xml');
        const responses=xml.getElementsByTagNameNS('DAV:','response');if(responses.length!==1)return false;
        const href=responses[0].getElementsByTagNameNS('DAV:','href')[0]?.textContent;
        return href && new URL(href,location.origin).href.replace(/\/?$/,'/')===location.origin+dir &&
          [...responses[0].getElementsByTagNameNS('DAV:','status')].some(x=>/^HTTP\/1\.[01] 200\b/.test(x.textContent));
      },{text:self.body,dir}));
    }
  }
  return uids.map(String);
}
async function write(page,g,begin,action,path,fn) {
  // Parent retains O_EXCL/fsynced intent before any file selection/click with a possible effect.
  await begin(action);g.arm(action);
  const [r]=await Promise.all([page.waitForResponse(r=>r.request().method()===(action==='compose'?'GET':'POST') && r.url()===c.origin+path),fn()]);
  need(r.ok() && r.request().redirectedFrom()===null);return r;
}
async function produce(page,g,v,day,begin) {
  const base=c.home('owner');
  for(const [kind,mod,file,mime] of [['event','Calendar','event.ics','text/calendar'],['contact','Contacts','contact.vcf','text/vcard']]) {
    await page.goto(c.origin+base+mod+'/view'+(kind==='event'?'#!/calendar/day/'+day:'#!/addressbooks/personal'));
    // Import a single local object through the stock personal-folder menu; no guessed DAV write.
    const options=kind==='event'?page.locator('.sg-calendar-list-item').filter({has:page.getByText('Personal Calendar',{exact:true})}).locator('[ng-click="$ctrl.showMenu($event)"]'):
      page.locator('md-list-item[aria-label="Personal Address Book"] [ng-click="$mdMenu.open()"]');
    await visible(options);await options.click();
    await page.locator(kind==='event'?'[ng-click="$menuCtrl.importCalendar($event)"]:visible':'[ng-click="app.importCards($event, folder)"]:visible').click();
    const dialog=page.getByRole('dialog');await visible(dialog);
    const r=await write(page,g,begin,kind,base+mod+'/personal/import',()=>
      dialog.locator('input#file-input[type=file]').setInputFiles({name:file,mimeType:mime,buffer:v.files[kind]}));
    need(r.status()===200 && (await r.json()).imported===1);
  }
  await page.goto(c.origin+base+'Mail/view#!/Mail/0/Drafts');
  const compose=page.locator("button[ng-click='mailbox.newMessage($event)']");
  if(!await compose.isVisible())await page.locator("button[aria-label='Write a new message']:not([ng-click])").click();
  const reply=await write(page,g,begin,'compose',base+'Mail/0/compose',()=>compose.click());
  need(reply.status()===201);const d=await reply.json();need(String(d.accountId)==='0' && d.mailboxPath==='Drafts');g.spool(d.draftId);
  const folder=base+'Mail/0/folderDrafts/'+d.draftId+'/';
  await page.locator('input[name="subject"]:visible').fill(v.subject);
  const editor=page.locator('textarea.plain-text[name="content"]:visible');await visible(editor);await editor.pressSequentially(v.body);
  need(await editor.inputValue()===v.body);
  const upload=await write(page,g,begin,'attach',folder+'save',()=>page.locator('input#fileInput').setInputFiles({name:'worksheet.txt',mimeType:'application/octet-stream',buffer:v.files.attach}));
  const attached=await upload.json(), attrs=attached.lastAttachmentAttrs;
  need(upload.status()===200 && c.uid(String(attached.uid)) && Array.isArray(attrs) && attrs.length===1 && attrs[0].filename==='worksheet.txt' && typeof attrs[0].url==='string');
  await visible(page.locator('.sg-mail-editor-attachments').getByText('worksheet.txt',{exact:true}));
  const save=await write(page,g,begin,'save',folder+'save',()=>page.locator('[ng-click="editor.save()"]:visible').click());
  const id=String((await save.json()).uid);need(save.status()===200 && c.uid(id) && id!==String(attached.uid));return id;
}
// Supplemental same-origin readback only. Bound bytes while streaming, not after arrayBuffer()/text().
async function resource(page,path,{depth=null,xsrf=false,max=65536}={}) {
  return page.evaluate(async ({path,depth,xsrf,max})=>{
    const headers={};if(depth!==null)headers.Depth=depth;
    if(xsrf) {
      const t=document.cookie.split('; ').find(x=>x.startsWith('XSRF-TOKEN='));if(!t)throw Error('missing-native-session');
      headers['X-XSRF-TOKEN']=decodeURIComponent(t.slice(11));headers['X-Requested-With']='XMLHttpRequest';
    }
    const r=await fetch(path,{credentials:'same-origin',redirect:'error',method:depth!==null?'PROPFIND':'GET',headers});
    const reader=r.body.getReader(), data=new Uint8Array(max);let size=0;
    for(;;){const {done,value}=await reader.read();if(done)break;
      if(size+value.length>max){await reader.cancel();throw Error('resource-size');}data.set(value,size);size+=value.length;
    }
    const bytes=data.subarray(0,size);
    return {status:r.status,body:new TextDecoder().decode(bytes),etag:r.headers.get('etag'),
      sha256:Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),v=>v.toString(16).padStart(2,'0')).join('')};
  },{path,depth,xsrf,max});
}
async function dav(page,g,kind,nonce,term,old) {
  const dir=c.collection(kind);
  let path=old?.path;
  if(!old) {
    const listing=await resource(page,dir,{depth:'1'});need(listing.status===207);
    path=await page.evaluate(({dir,text})=>{
    const xml=new DOMParser().parseFromString(text,'application/xml');
    const hrefs=[...xml.getElementsByTagNameNS('DAV:','response')].map(el=>{
      const items=el.getElementsByTagNameNS('DAV:','href');if(items.length!==1)throw Error('invalid-href');
      const u=new URL(items[0].textContent,location.origin);if(u.origin!==location.origin || u.search || u.hash)throw Error('invalid-origin');return u.pathname;
    }).filter(p=>p!==dir && p+'/'!==dir);
    if(hrefs.length!==1)throw Error('ambiguous-personal-resource');return hrefs[0];
    },{dir,text:listing.body});
  }
  g.readDav(kind,path);const r=await resource(page,path);need(r.status===200);
  const lines=r.body.replace(/\r?\n[ \t]/g,'').split(/\r?\n/), ids=lines.filter(x=>/^UID:/i.test(x));
  need(ids.length===1 && lines.includes((kind==='event'?'SUMMARY:':'FN:')+term));
  const id=ids[0].slice(4);if(kind==='event')need(lines.includes('CLASS:PRIVATE'));
  return {path,uid:id,etag:r.etag,sha256:r.sha256};
}
async function render(page,g,site,nonce,day,original,uids,saved) {
  const base=c.origin+c.home('owner'), v=c.originals(nonce,day), objects={};
  for(const [kind,route] of [['event','Calendar/view#!/calendar/day/'+day],['contact','Contacts/view#!/addressbooks/personal']]) {
    await page.goto(base+route);await visible(page.getByText(v[kind],{exact:true}).filter({visible:true}));
    objects[kind]=await dav(page,g,kind,nonce,v[kind],original?.[kind]);
  }
  await page.goto(base+'Mail/view#!/Mail/0/Drafts');const entry=page.locator('[ng-click="mailbox.selectMessage(currentMessage)"]').filter({visible:true}).and(page.locator(`[aria-label="${v.subject}"]`));await visible(entry);
  const label=await entry.getAttribute('aria-label');need(label===v.subject);need(c.uid(saved) && uids.includes(saved));g.selectDraft(saved);await entry.click();
  const content=page.getByText(v.body,{exact:true}).filter({visible:true});await visible(content);
  const draftText=c.sha(label+'\n'+await content.innerText());
  const url=page.url(), prefix=base+'Mail/view#!/Mail/0/Drafts/';need(url.startsWith(prefix));
  const draft=url.slice(prefix.length);need(draft===saved);g.readMail(draft);
  const message=await resource(page,c.mailView(draft),{xsrf:true});need(message.status===200 && message.body.includes(v.subject));
  // Bytes from the link rendered on this exact saved draft; not local upload bytes or a passed-in URL.
  const card=page.locator('.msg-body md-card').filter({has:page.locator('.sg-attachment-name[title="worksheet.txt"]')});
  const link=card.locator('a[target="_blank"][href$="/worksheet.txt"]:visible');await visible(link);
  const u=new URL(await link.getAttribute('href'),url);need(u.origin===c.origin && !u.search && !u.hash && !u.username && !u.password);g.attachment(draft,u.pathname);
  const file=await resource(page,u.pathname,{max:4096});need(file.status===200);
  return c.oracle({site,nonce,day,...objects,draft,draftText,attachment:file.sha256,part:u.pathname},site,nonce,day);
}
function denial(status,text,nonce) {need([403,404].includes(status) && typeof text==='string' && !text.includes(nonce));}
async function denied(page,g,o) {
  g.readMail(o.draft);g.attachment(o.draft,o.part);
  for(const path of [c.mailView(o.draft),o.part]) {
    const r=await resource(page,path,{xsrf:path===c.mailView(o.draft)});denial(r.status,r.body,o.nonce);
  }
  for(const kind of ['contact','event']) {
    const path=o[kind].path;g.readDav(kind,path);
    const target=c.origin+path, res=await page.goto(target);need(res && res.url()===target && page.url()===target && !res.request().redirectedFrom());
    denial(res.status(),await res.text(),o.nonce);const visible=await page.locator('body').innerText();
    need(/\b(?:not found|forbidden|access denied|403|404)\b/i.test(visible) && !visible.includes(o.nonce) && !await page.locator('input[type=password]').count());
  }
}
async function runPhase(browser,{phase,site,nonce,day,original},credentials,intent) {
  const first=phase==='install', v=c.originals(nonce,day);
  need(c.hex(site) && (first ? original===null && typeof intent==='function' : ['reboot','restore'].includes(phase) && intent===null));
  if(!first)c.oracle(original,site,nonce,day);
  async function as(role,creating,fn) {
    const g=c.gate(role,phase,creating), password=await credentials(role);
    return fresh(browser,[c.origin],null,g.browserPolicy.bind(g),async(page,ctx)=>{
      const uids=await login(page,ctx,g,role,password);const result=await fn(page,g,uids);g.done();return result;
    },{sogoDav:(u,m)=>g.davCredential(u,m)?'Basic '+Buffer.from(c.people[role]+':'+password).toString('base64'):null});
  }
  const saved=first?await as('owner',true,(page,g,uids)=>{need(!uids.length);return produce(page,g,v,day,intent);}):original.draft;
  const observed=await as('owner',false,(page,g,uids)=>render(page,g,site,nonce,day,original,uids,saved));
  if(!first)need(require('node:util').isDeepStrictEqual(observed,original));
  await as('outsider',false,(page,g)=>denied(page,g,observed));return observed;
}
// login is also exercised against a loopback-only navigation fixture, without
// granting that fixture a phase result or accepting an existing actor session.
module.exports={runPhase,denial,login};
