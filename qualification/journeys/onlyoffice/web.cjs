'use strict';
const assert=require('node:assert/strict'),{execFileSync}=require('node:child_process'),path=require('node:path'),{randomBytes}=require('node:crypto');
const {launch,session,openNewLibrary,uploadFiles,openLibraryShare,removeLibraryShare,files,origin}=require('../seafile/browser.cjs');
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
 try{await canvas.waitFor({timeout:75000});}catch(e){
  console.error('ONLYOFFICE editor observation',JSON.stringify({preview:response?.status(),
   editorFrames:await page.locator(selector).count(), docsApi:await page.evaluate(()=>typeof window.DocsAPI==='object'),
   jsError,officeResponses:[...observed]}));
  throw e;
 }
 return {page,frame,canvas};
}
async function append(editor,marker){const {page,canvas}=editor;await page.bringToFront();await canvas.click({position:{x:280,y:185},timeout:20000});await page.keyboard.press('Control+End');await page.keyboard.press('Enter');await page.waitForTimeout(500);await page.keyboard.insertText(marker);await page.keyboard.press('Control+s');}
async function run(){const b=await launch(files,true),owner={},reader={};try{
 const id=randomBytes(5).toString('hex'),lib='Working papers '+id,filename='handover-'+id+'.docx',original='Opening '+id,a='41'+BigInt('0x'+id).toString()+'17',bob='62'+BigInt('0x'+id).toString()+'39',bytes=doc('create',original);
 stage='owner library';const {page:p,context:oc}=await session(b,'owner',owner,files,true);await openNewLibrary(p);const dialog=p.getByRole('dialog');await dialog.locator('input[type=text]').first().fill(lib);await button(dialog,'Submit').click();await link(p,lib).click();const library=p.url();
 stage='original upload';const pick=await uploadFiles(p);await pick.setFiles({name:filename,mimeType:'application/vnd.openxmlformats-officedocument.wordprocessingml.document',buffer:bytes});await link(p,filename).waitFor();const resource=new URL(await link(p,filename).getAttribute('href'),files).href;assert.equal(new URL(resource).origin,files);await verifyFile(p,filename,bytes);
 stage='grant editor';await p.goto(files+'/my-libs/');await openLibraryShare(p,lib);const panel=p.locator('#share-to-user-panel'),email=require('../seafile/browser.cjs').fileAddress('reader');await text(panel,'Search users...').click();await p.getByPlaceholder('Search users',{exact:true}).fill(email);await p.getByRole('option').filter({hasText:email.split('@')[0]}).click();await panel.locator('.permission-editor__control').click();await p.locator('.permission-editor__option').filter({hasText:/^Read-Write/}).click();await button(panel,'Submit').click();const grant=panel.locator('.share-list-container tr').filter({hasText:email.split('@')[0]});await text(grant,'Read-Write').waitFor();
 stage='owner editor';const one=await openEditor(oc,resource);
 stage='collaborator editor';const {context:rc}=await session(b,'reader',reader,files,true);const two=await openEditor(rc,resource);
 stage='owner edits';await append(one,a);await one.page.waitForTimeout(3500);stage='collaborator edits';await append(two,bob);await two.page.waitForTimeout(3500);
 stage='checkpoint';await require('../../journey_core/review.cjs')(two.page,files);
 stage='close editors';await two.page.close();await one.page.close();
 stage='open library';const check=await oc.newPage();let digest;
 // The last editor closing starts the asynchronous Seafile callback.
 // Allow a minute of polling delays, never another edit or save.
 for(let n=0;n<=20;n++){
  stage='open library';await check.goto(library);
  stage='independent Seafile download';
  const saved=await readDownload(check,filename,f=>{
   stage='read saved document';return doc('read',f).toString();
  });
  stage='verify co-edits';
  if([original,a,bob].every(x=>saved.observation.includes(x))){digest=saved.digest;break;}
  if(n<20)await check.waitForTimeout(3000);
 }
 assert(digest,'missing co-edits');
 stage='close collaborator';await rc.close();await check.close();
 stage='reopen share management';await p.bringToFront();
 await p.goto(files+'/my-libs/');await openLibraryShare(p,lib);await text(grant,'Read-Write').waitFor();
 stage='revoke';const statuses=new Set();
 const observe=r=>{if(new URL(r.url()).origin===files&&r.request().method()==='DELETE'&&statuses.size<4)statuses.add(r.status());};
 p.on('response',observe);
 try{await removeLibraryShare(grant);}catch(e){console.error('ONLYOFFICE revoke HTTP statuses',[...statuses]);throw e;}finally{p.off('response',observe);}
 stage='returning collaborator';const {page:denied}=await session(b,'reader',reader,files,true);
 stage='verify revoked resource';await denied.goto(resource);await text(denied,'Unable to view file').waitFor();assert.equal(denied.url(),resource);assert.equal(denied.frames().filter(f=>f.url().startsWith(office+'/')).length,0);
 console.log(JSON.stringify({journey:'onlyoffice-coedit',filename,digest,verifiedMarkers:3,revoked:'Unable to view file'}));
 stage='browser close';
 }finally{await b.close();}}
run().catch(e=>{console.error('ONLYOFFICE failed:',stage,e.name,String(e.stack).match(/(?:web|browser)\.cjs:\d+/)?.[0]||'');process.exitCode=require('../../full_stack/failure-step.cjs')('onlyoffice',stage);});
