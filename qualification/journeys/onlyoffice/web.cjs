'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict'),{execFileSync}=require('node:child_process'),path=require('node:path'),{randomBytes}=require('node:crypto');
const {launch,session,openNewLibrary,uploadFiles,files,origin}=require('../seafile/browser.cjs');
const {grantEditor,revokeEditor}=require('../seafile/grant.cjs');
const {libraryId}=require('../seafile/share-readback.cjs');
const {verifyFile,readDownload}=require('../seafile/readback.cjs');
const link=(p,n)=>p.getByRole('link',{name:n,exact:true}),text=(p,n)=>p.getByText(n,{exact:true}),button=(p,n)=>p.getByRole('button',{name:n,exact:true});
const doc=(...args)=>execFileSync('python3',['-B',path.join(__dirname,'document.py'),...args]);
const office=origin('office');let stage='start';
async function openEditor(c,resource){
 const page=await c.newPage(),observed=new Set();let jsError=false;
 page.on('pageerror',()=>{jsError=true;});
 page.on('response',r=>{
  const {origin,pathname}=new URL(r.url());
  if(origin!==office)return;
  const kind=pathname.endsWith('/documents/api.js')?'api-js':r.request().resourceType();
  if(['api-js','document','script','stylesheet','fetch','xhr'].includes(kind)&&observed.size<20)
   observed.add(`${kind}:${r.status()}`);
 });
 const response=await page.goto(resource);
 // DocsAPI builds the iframe URL itself. Match the verified Office origin,
 // not a guessed static resource path or a mutable query string.
 const selector='iframe[src^="'+office+'/"]',frame=page.frameLocator(selector),canvas=frame.locator('#id_main_view');
 try{await canvas.waitFor({timeout:supervision.limit(75000)});}catch(e){
  console.error('ONLYOFFICE editor observation',JSON.stringify({preview:response?.status(),
   editorFrames:await page.locator(selector).count(), docsApi:await page.evaluate(()=>typeof window.DocsAPI==='object'),
   jsError,officeResponses:[...observed]}));
  throw e;
 }
 return {page,frame,canvas};
}
async function append(editor,marker){const {page,canvas}=editor;await page.bringToFront();await canvas.click({position:{x:280,y:185},timeout:supervision.limit(20000)});await page.keyboard.press('Control+End');await page.keyboard.press('Enter');await page.waitForTimeout(500);await page.keyboard.insertText(marker);await page.keyboard.press('Control+s');}
async function run(g=null){
 const actor=role=>g?{...g[role],returning:true,singleLogin:true}:{};
 if(g)assert.match(g.tag,/^[a-f0-9]{12}$/);
 const b=await launch(files,true),owner=actor('owner'),reader=actor('reader');try{
 const id=g?g.tag:randomBytes(5).toString('hex'),lib='Working papers '+id,filename='handover-'+id+'.docx',original='Opening '+id,a='41'+BigInt('0x'+id).toString()+'17',bob='62'+BigInt('0x'+id).toString()+'39',bytes=doc('create',original);
 stage='owner library';const {page:p,context:oc}=await session(b,'owner',owner,files,true);await openNewLibrary(p);const dialog=p.getByRole('dialog');await dialog.locator('input[type=text]').first().fill(lib);await button(dialog,'Submit').click();await link(p,lib).click();await p.waitForURL(u=>u.origin===files&&u.pathname.startsWith('/library/')&&decodeURIComponent(u.pathname).endsWith('/'+lib+'/'));const library=p.url(),rid=libraryId(files,library);
 const step=supervision.journey('onlyoffice.coedit');
 stage='original upload';const pick=await uploadFiles(p);await step('upload',()=>pick.setFiles({name:filename,mimeType:'application/vnd.openxmlformats-officedocument.wordprocessingml.document',buffer:bytes}));await link(p,filename).waitFor();const resource=new URL(await link(p,filename).getAttribute('href'),files).href;assert.equal(new URL(resource).origin,files);await verifyFile(p,filename,bytes);
 assert.equal(new URL(resource).pathname,`/lib/${rid}/file/${filename}`);
 stage='grant editor';const grant=await step('grant',()=>grantEditor(p,lib,library,()=>{}));
 stage='owner editor';const one=await openEditor(oc,resource);
 stage='collaborator editor';const {context:rc}=await session(b,'reader',reader,files,true);const two=await openEditor(rc,resource);
 stage='owner edits';await step('owner-edit',()=>append(one,a));await one.page.waitForTimeout(3500);stage='collaborator edits';await step('peer-edit',()=>append(two,bob));await two.page.waitForTimeout(3500);
 stage='checkpoint';await require('../../journey_core/review.cjs')(two.page,files);
 stage='close editors';await two.page.close();await one.page.close();
 stage='open library';const check=await oc.newPage();let digest;
 // The last editor closing starts the asynchronous Seafile callback.
 // Allow a minute of polling delays, never another edit or save.
 const deadline=supervision.until(performance.now(),60000);
 // A forced checkpoint can already contain both edits while the last
 // editor's close is still assembling a different DOCX. Pin only a stable
 // sequence of uncached downloads before withdrawing the grant.
 let candidate=null,firstSeen=0;
 await step.read('stable-edits',async()=>{
  assert(performance.now()<deadline);
  stage='open library';await check.goto(library);
  stage='independent Seafile download';
  const saved=await readDownload(check,filename,f=>{
   stage='read saved document';return doc('read',f).toString();
  });
  return saved;
 },saved=>{
  stage='verify co-edits';
  const now=performance.now();assert(now<deadline);
  assert.equal(saved.observation.split(original).length,2);
  const copies=[a,bob].map(x=>saved.observation.split(x).length-1);
  assert(copies.every(n=>n<=1));
  if(copies.every(n=>n===1)){
   if(candidate!==saved.digest){candidate=saved.digest;firstSeen=now;}
   else if(now-firstSeen>=15000){digest=candidate;return false;}
  }else candidate=null;
  return true;
 },()=>check.waitForTimeout(Math.min(3000,Math.max(0,deadline-performance.now()))));
 assert(digest,'missing co-edits');
 stage='close collaborator';await rc.close();await check.close();
 stage='reopen share management';await p.bringToFront();
 stage='revoke';await step('revoke',()=>revokeEditor(p,lib,library,grant));
 stage='returning collaborator';const {page:denied}=await session(b,'reader',{...reader,submitted:false,otpSubmitted:false},files,true);
 stage='verify revoked resource';await denied.goto(resource);await text(denied,'Unable to view file').waitFor();assert.equal(denied.url(),resource);assert.equal(denied.frames().filter(f=>f.url().startsWith(office+'/')).length,0);
 stage='owner redownload';const after=await oc.newPage();await after.goto(library);
 assert.equal(after.url(),library);
 const final=await step('download',()=>readDownload(after,filename));step.finish();
 stage='unchanged document';assert.equal(final.digest,digest,'document changed after revocation');
 if(g){
  stage='outsider login';const {page:outside}=await session(b,'outsider',actor('outsider'),files,true);
  stage='outsider denial';await outside.goto(resource);await text(outside,'Unable to view file').waitFor();assert.equal(outside.url(),resource);
  assert(!outside.frames().some(f=>f.url().startsWith(office+'/')));
  return {rid,digest};
 }
 console.log(JSON.stringify({journey:'onlyoffice-coedit',filename,digest,verifiedMarkers:3,revoked:'Unable to view file'}));
 stage='browser close';
 }finally{await b.close();}}
module.exports={run,stage:()=>stage};
if(require.main===module)run().catch(e=>{console.error('ONLYOFFICE failed:',stage,e.name,String(e.stack).match(/(?:web|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=require('../../full_stack/failure-step.cjs')('onlyoffice',stage);});
