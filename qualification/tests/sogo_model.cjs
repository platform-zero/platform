'use strict';
// Playwright/product I/O double only. Loaded in a temporary fake module tree by the offline control.
// No Chromium, network, session files or result/oracle packets. Records exist only after UI mutations.
const assert=require('node:assert/strict'), fs=require('node:fs'), path=require('node:path');
const origin='https://groupware.p0.home.arpa', dir=__dirname, file=path.join(dir,'model');
const db=fs.existsSync(file)?JSON.parse(fs.readFileSync(file)):{};
function change(k,v){assert(!fs.existsSync(path.join(dir,'readonly')));db[k]=v;fs.writeFileSync(file,JSON.stringify(db),{mode:0o600});}
const item=k=>Object.keys(db).find(p=>p.includes('/'+k+'/personal/'));
// Only the two fixed DAV multistatus fields generated below, not a general XML parser.
class Parser {parseFromString(s){return {getElementsByTagNameNS:(ns,t)=>{assert.equal(ns,'DAV:');assert.equal(t,'response');return Array.from(s.matchAll(/<response><href>([^<]+)<\/href><status>([^<]+)<\/status><\/response>/g),m=>({getElementsByTagNameNS:(_,key)=>[{textContent:key==='href'?m[1]:m[2]}]}));}};}}
function response(url,status,data,m){return {url:()=>url,status:()=>status,ok:()=>status>=200 && status<300,json:async()=>data,text:async()=>String(data),request:()=>({method:()=>m,redirectedFrom:()=>null})};}
function context(){
 let url='',actor='',pass='',logged=false,subject='',body='',picked='',read=false,handler,decision,waiting;
 const base=()=>'/SOGo/so/'+actor+'/', spool='newDraft10-1';
 const cd={on:(_,f)=>{handler=f;},send:async(op,arg)=>{if(op==='Page.getFrameTree')return {frameTree:{frame:{id:'main'}}};if(op.startsWith('Fetch.') && op!=='Fetch.enable')decision=[op,arg];}};
 async function hop(p,m,type,ct='',payload){const u=new URL(p,origin);u.hash='';decision=null;await handler({requestId:'1',frameId:'main',request:{url:u.href,method:m,postData:payload,headers:{'Content-Type':ct}},resourceType:type});if(u.pathname.endsWith('/compose') && fs.existsSync(path.join(dir,'recovery-compose')) && decision?.[0]==='Fetch.failRequest')fs.writeFileSync(path.join(dir,'compose-refused'),'blocked');assert.equal(decision?.[0],'Fetch.continueRequest');const auth=decision[1].headers.find(h=>h.name==='Authorization');
   if(u.pathname.startsWith('/SOGo/dav/')) assert.equal(auth?.value,'Basic '+Buffer.from(actor+':'+pass).toString('base64'));else assert(!auth);
 }
 function reply(p,m,status,data){const r=response(origin+p,status,data,m);if(waiting && waiting.test(r)){const w=waiting;waiting=null;w.resolve(r);}return r;}
 async function write(p,m,ct,payload,apply){await hop(p,m,'XHR',ct,payload);const [status,data]=apply();reply(p,m,status,data);}
 async function fetchModel(p,options){await hop(p,options.method,'Fetch');let status=200,text,etag;
   if(options.method==='PROPFIND') {assert(p.includes('/'+actor+'/'));const members=[p,...(options.headers.Depth==='1'?Object.keys(db).filter(k=>k.startsWith(p)):[])];status=207;text='<multistatus>'+members.map(h=>'<response><href>'+h+'</href><status>HTTP/1.1 200 OK</status></response>').join('')+'</multistatus>';}
   else if(!p.includes('/'+actor+'/')){status=403;text='Forbidden';}
   else if(p.startsWith('/SOGo/dav/')){text=db[p];assert(text);etag='"v1"';}
   else if(p===base()+'Mail/0/folderDrafts/27/view'){assert(db.draft);text=JSON.stringify(db.draft);}
   else {assert.equal(p,base()+'Mail/0/folderDrafts/27/2/worksheet.txt');text=db.bytes;}
   return new Response(text,{status,headers:etag?{etag}:{}});
 }
 function loc(s){return {locator:q=>loc(q),getByText:q=>loc(q),and:()=>loc(s),filter:()=>loc(s),first:()=>loc(s),
   waitFor:async()=>{if(/^(Review|Visitor) /.test(s))assert(db[item(s.startsWith('Review')?'Calendar':'Contacts')].includes(s));if(s.startsWith('Inventory notes'))assert(read && db.draft.body===s);},
   count:async()=>s.includes('input[type=password]') && logged?0:1,isVisible:async()=>true,
   fill:async value=>{if(s.includes('type=text'))actor=value;else if(s.includes('type=password'))pass=value;else {assert(s.includes('subject'));subject=value;}},
   pressSequentially:async v=>{assert(s.includes('textarea'));body=v;},inputValue:async()=>body,
   innerText:async()=>s==='body'?'Forbidden':(assert(read && s===db.draft.body),db.draft.body),
   getAttribute:async k=>k==='href'?base()+'Mail/0/folderDrafts/27/2/worksheet.txt':db.draft.subject,
   click:async()=>{
     if(s.includes('type=submit')){assert(['groupwriter','groupvisitor'].includes(actor));assert.equal(pass,(actor==='groupwriter'?'b':'c').repeat(64));await hop('/SOGo/connect','POST','XHR','application/json',JSON.stringify({userName:actor}));logged=true;url=origin+base()+'Calendar/view';}
     else if(s.includes('importCalendar'))picked='Calendar';else if(s.includes('importCards'))picked='Contacts';
     else if(s.includes('newMessage'))await write(base()+'Mail/0/compose','GET','',undefined,()=>{change('compose',true);return [201,{accountId:0,mailboxPath:'Drafts',draftId:spool}];});
     else if(s.includes('editor.save()'))await write(base()+'Mail/0/folderDrafts/'+spool+'/save','POST','application/json',JSON.stringify({subject,text:body,to:[],cc:[],bcc:[]}),()=>{assert(db.bytes);change('draft',{subject,body});return [200,{uid:27}];});
     else if(s.includes('selectMessage')){assert(db.draft && actor==='groupwriter');await hop(base()+'Mail/0/folderDrafts/27/view','GET','XHR');read=true;url+='/27';}
     else assert(s.includes('open()') || s.includes('showMenu'));
   },setInputFiles:async f=>{assert(actor==='groupwriter');if(f.name==='worksheet.txt'){
       await write(base()+'Mail/0/folderDrafts/'+spool+'/save','POST','multipart/form-data; boundary=model',undefined,()=>{assert(db.compose);change('bytes',f.buffer.toString());return [200,{uid:25,lastAttachmentAttrs:[{filename:f.name,url:'2/worksheet.txt'}]}];});
     }else {assert(['Calendar','Contacts'].includes(picked));await write(base()+picked+'/personal/import','POST','multipart/form-data; boundary=model',undefined,()=>{let v=f.buffer.toString();if(picked==='Calendar')v=v.replace(/^UID:.+$/m,'UID:FF-1-2-3');const id=/^UID:([^\r\n]+)/m.exec(v)[1];change('/SOGo/dav/'+actor+'/'+picked+'/personal/'+id+(picked==='Calendar'?'.ics':''),v);return [200,{imported:1}];});}}
 };}
 const page={locator:loc,getByText:loc,getByRole:loc,url:()=>url,on(){},waitForURL:async fn=>assert(fn(new URL(url))),waitForResponse:test=>new Promise(resolve=>{assert(!waiting);waiting={test,resolve};}),
   goto:async u=>{await hop(u,'GET','Document');url=u===origin+'/'?origin+'/SOGo/':u;if(u.includes('/SOGo/dav/')){assert(!u.includes('/'+actor+'/'));return response(u,403,'Forbidden','GET');}if(u.endsWith('#!/Mail/0/Drafts')){if(fs.existsSync(path.join(dir,'recovery-compose')))await hop(base()+'Mail/0/compose','GET','XHR');const p=base()+'Mail/0/folderDrafts/view';await hop(p,'POST','XHR','application/json','{}');reply(p,'POST',200,{threaded:0,uids:db.draft && actor==='groupwriter'?[27]:[]});}},
   evaluate:async(fn,arg)=>{global.fetch=fetchModel;global.DOMParser=Parser;global.location={origin};global.document={cookie:'XSRF-TOKEN=offline'};global.crypto??=require('node:crypto').webcrypto;return fn(arg);}};
 return {newPage:async()=>page,newCDPSession:async()=>cd,setDefaultTimeout(){},setDefaultNavigationTimeout(){},on(){},close:async()=>{},route:async()=>{},routeWebSocket:async()=>{},pages:()=>[page],cookies:async()=>logged?[{name:'0xHIGHFLYxSOGo',domain:'groupware.p0.home.arpa',path:'/SOGo/',secure:true,httpOnly:true}]:[]};
}
exports.chromium={launch:async()=>({newPage:async()=>({goto:async()=>{throw Error('net::ERR_CERT_AUTHORITY_INVALID');}}),newContext:async()=>context(),close:async()=>{}})};
