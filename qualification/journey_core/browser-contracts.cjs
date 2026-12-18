'use strict';
// Synthetic DOM regression tests, not service observations. Run without an uplink.
const {test,before,after}=require('node:test');
const assert=require('node:assert/strict');
const {networkInterfaces}=require('node:os');
const {launch,origin}=require('./browser.cjs');
const {readRevision,verifyAuthors}=require('../journeys/wikijs/readback.cjs');
const {verifyCustomer}=require('../journeys/erpnext/readback.cjs');
const {readCard}=require('../journeys/planka/readback.cjs');
const {readComment}=require('../journeys/forgejo/readback.cjs');
const {readDashboard}=require('../journeys/grafana/readback.cjs');
const {verifyFile}=require('../journeys/seafile/readback.cjs');
const {readSearch}=require('../journeys/searxng/readback.cjs');
const {visibleMatrix}=require('../journeys/prometheus/readback.cjs');
let browser;
before(async()=>{
  assert.deepEqual(Object.keys(networkInterfaces()),['lo'],'run inside an isolated network namespace');
  process.env.PW_WEB_PORT='1';browser=await launch();
});
after(async()=>{await browser?.close();});

async function twice(app,respond,check){
  for(let pass=1;pass<=2;pass++){
    const ctx=await browser.newContext({serviceWorkers:'block',acceptDownloads:true});
    const unexpected=[];
    try{
      await ctx.route('**/*',async route=>{
        const request=route.request(),url=new URL(request.url());
        const reply=url.origin===origin(app)&&respond(url.pathname,request);
        if(!reply){unexpected.push(request.method());return route.abort();}
        return route.fulfill(typeof reply==='string'?{contentType:'text/html',body:reply}:reply);
      });
      const page=await ctx.newPage();page.setDefaultTimeout(2200);page.setDefaultNavigationTimeout(3500);
      await check(page,pass);assert.deepEqual(unexpected,[]);
    }finally{await ctx.close();}
  }
}
test('review exports one viewport only on the selected app, not a login or a paired Android browser',async()=>{
  const fs=require('node:fs'),path=require('node:path'),capture=require('./review.cjs');
  const dir=fs.mkdtempSync('/dev/shm/p0-review-'),file=path.join(dir,'review.png');
  const saved={...process.env},c=await browser.newContext();
  try{
    process.env.PW_SITE=dir;process.env.PW_REVIEW_KIND='web';
    const page=await c.newPage(),app=origin('files');
    await page.route('**/*',r=>r.fulfill({contentType:'text/html',body:'<input type=password>'}));
    await page.goto(app);await capture(page,app);assert(!fs.existsSync(file));
    await page.setContent('<h1>Read only</h1>');
    await capture(page,origin('wiki'));assert(!fs.existsSync(file));
    process.env.PW_REVIEW_KIND='android';await capture(page,app);assert(!fs.existsSync(file));
    process.env.PW_REVIEW_KIND='web';await capture(page,app);
    const png=fs.readFileSync(file);assert.equal(png.toString('ascii',1,4),'PNG');
    assert.equal(fs.statSync(file).mode&0o777,0o600);
    await page.setContent('<h1>Changed</h1>');await capture(page,app);
    assert.deepEqual(fs.readFileSync(file),png);
  }finally{
    for(const key of ['PW_SITE','PW_REVIEW_KIND']){if(key in saved)process.env[key]=saved[key];else delete process.env[key];}
    await c.close();fs.rmSync(dir,{recursive:true,force:true});
  }
});

test('Keycloak session checks respect a realm-scoped cookie, not the hostname root',async()=>{
  const {issuerSession}=require('../journeys/keycloak/web.cjs');
  const c=await browser.newContext();
  try{
    const domain=new URL(origin('auth')).hostname;
    await c.addCookies([{name:'KEYCLOAK_SESSION',value:'synthetic',domain,path:'/realms/p0v3/',secure:true}]);
    assert.deepEqual(await c.cookies(origin('auth')),[]);
    assert(await issuerSession(c));
    await c.clearCookies();
    await c.addCookies([{name:'KEYCLOAK_SESSION',value:'synthetic',domain,path:'/realms/another/',secure:true}]);
    assert(!await issuerSession(c));
  }finally{await c.close();}
});

test('Home Assistant accepts only the issuer prompt, after automatic or explicit selection in the original context',async()=>{
  const {reprompt}=require('../journeys/homeassistant/reprompt.cjs');
  for(const mode of ['explicit','automatic','retained','missing-pkce']){
    const c=await browser.newContext({serviceWorkers:'block'});
    const auth=origin('auth'),home=origin('home'),steps=[];
    await c.addCookies([{name:'control',value:'same',url:home}]);
    try{
      await c.route('**/*',async route=>{
        const u=new URL(route.request().url());
        if(u.origin===auth)return route.fulfill({contentType:'text/html',body:'<input id="username">'});
        if(u.origin!==home)return route.abort();
        if(mode==='retained')return route.fulfill({contentType:'text/html',body:'<b>Hall switch</b>'});
        if(u.pathname==='/auth/authorize')return route.fulfill({contentType:'text/html',body:`<a href="${auth}/login">Site account</a>`});
        // Playwright's route hook does not run again on a server-side 302.
        // Model the SPA's client navigation, keeping every hop in the isolate.
        const target=mode==='explicit'?home+'/auth/authorize':auth+'/login';
        return route.fulfill({contentType:'text/html',body:`<script>setTimeout(()=>location.assign('${target}'),50)</script>`});
      });
      const check=()=>reprompt(c,'/controls',()=>()=>({s256:mode!=='missing-pkce',callbackStatus:0,passwordPosts:0,nativePassword:false}),step=>steps.push(step));
      if(mode==='retained')await assert.rejects(check(),/dashboard still available/);
      else if(mode==='missing-pkce')await assert.rejects(check(),/unexpected reauthentication/);
      else{
        await check();assert.equal(steps.at(-1),'fresh-issuer-prompt');
        assert.equal(steps.includes('choose-site-account'),mode==='explicit');
      }
      assert.equal((await c.cookies(home)).find(cookie=>cookie.name==='control').value,'same');
    }finally{await c.close();}
  }
});

test('Files read selects exact bytes through the native menu (shared by Office)',async()=>{
  const data=Buffer.from('fixture'),name='note.txt';
  await twice('files',url=>{
    if(url==='/library/')return '<table><tr><td><a href="/preview">note.txt</a><a href="/download" aria-label="Download">Download</a></td></tr></table>';
    if(url==='/download')return {body:data,headers:{'Content-Disposition':'attachment; filename="note.txt"'}};
  },async p=>{await p.goto(origin('files')+'/library/');await verifyFile(p,name,data);});
});
test('Wiki reads the exact slug and both authors, refuses other paths',async()=>{
  const slug='handbook/field-0123456789ab',text='Revised',href=origin('wiki')+'/'+slug;
  await twice('wiki',url=>url==='/'+slug&&'<div class="page-contents">Revised</div><button>Page history</button><span>writer</span><span>editor</span>',async p=>{
    await readRevision(p,{href,slug,text});await verifyAuthors(p,['writer','editor']);
    await assert.rejects(readRevision(p,{href:origin('wiki')+'/_edit/'+slug,slug,text}));
  });
});
test('ERP requires the exact original Customer including owner',async()=>{
  const record={name:'C-1',label:'Local',type:'Company',owner:'fixture'};
  await twice('erp',url=>url==='/'?'Desk':url==='/api/resource/Customer/C-1'&&{json:{data:{name:'C-1',customer_name:'Local',customer_type:'Company',owner:'fixture'}}},async p=>{
    await p.goto(origin('erp'));await verifyCustomer(p,record);
    await assert.rejects(verifyCustomer(p,{...record,owner:'another'}));
  });
});
test('PLANKA requires the saved destination, not only the visible card',async()=>{
  const handle={boardId:'1',listId:'2',cardId:'3',title:'Parcel',comment:'Reviewed'};
  await twice('planka',url=>url==='/boards/1'?'<div data-rbd-draggable-id="list:2"><a href="/cards/3">Parcel</a></div>':url==='/cards/3'&&'<p>Reviewed</p>',async p=>{
    const api=async path=>{assert.equal(path,'/cards/3');return {status:200,item:{listId:'2'}};};
    await readCard({p,api},handle);
    await assert.rejects(readCard({p,api:async()=>({status:200,item:{listId:'9'}})},handle));
  });
});
test('Forgejo matches one comment and its linked author on the same issue',async()=>{
  const issue=origin('forgejo')+'/member/project/issues/1';
  await twice('forgejo',url=>url.endsWith('/issues/1')&&'<div class="timeline-item comment"><a href="/member">member</a><div class="comment-body"><div class="render-content">Review</div></div></div>',async p=>{
    await p.goto(issue);await readComment(p,{issue,comment:'Review',author:'member'});
    await assert.rejects(readComment(p,{issue:issue+'2',comment:'Review',author:'member'}));
  });
});
test('Grafana matches rendered panel, Prometheus result and persisted dashboard version',async()=>{
  const uid='scrapes-123456abcdef',title='Test dashboard',ds={uid:'prom'},expr='metric{job="prometheus"}';
  const frame={schema:{fields:[{type:'number',labels:{instance:'prometheus:9090',job:'prometheus'}}]},data:{values:[[1]]}};
  await twice('grafana',(url,r)=>{
    if(url==='/dashboards')return `<a href="/d/${uid}/">Test dashboard</a>`;
    if(url===`/d/${uid}/`)return `<p>Self-scrape CPU</p><p>prometheus:9090</p><script>fetch('/api/ds/query',{method:'POST',body:JSON.stringify(${JSON.stringify({queries:[{refId:'A',datasource:ds,expr}]})})})</script>`;
    if(url==='/api/ds/query'&&r.method()==='POST')return {json:{results:{A:{frames:[frame]}}}};
    if(url.endsWith('/dashboards/'+uid))return {json:{metadata:{name:uid,resourceVersion:'1'},spec:{title}}};
  },async p=>{const result=await readDashboard(p,{uid,title,ds,expr},()=>{});assert.equal(result.saved.metadata.resourceVersion,'1');});
});
test('SearXNG reads matches and zero results without following hits',async()=>{
  const form=q=>`<form action="/search" method="post"><input name="q" value="${q}"></form>`;
  await twice('websearch',(url,req)=>{
    if(url==='/')return form('');
    if(url==='/search'&&req.method()==='POST'){
      const q=new URLSearchParams(req.postData()).get('q');
      return form(q)+(q==='match'?'<article class="result"><h3><a href="https://example.invalid/fixture">Hit</a></h3></article>':'<p>No results</p>');
    }
  },async p=>{await p.goto(origin('websearch'));await readSearch(p,'match',[['Hit','https://example.invalid/fixture']]);await readSearch(p,'empty',[]);});
});
test('Prometheus and exporter compare displayed matrix samples to the wire observation',async()=>{
  await twice('prometheus',url=>url==='/'&&'<table><tr><td>metric{job="target"}</td><td>1 <span>@ 90</span></td></tr></table>',async p=>{
    await p.goto(origin('prometheus'));await visibleMatrix(p,'metric',[[90,'1']],['job="target"'],{latest:90});
    await assert.rejects(visibleMatrix(p,'metric',[[90,'2']],['job="target"']));
  });
});
