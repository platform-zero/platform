'use strict';
const supervision=require('../../journey_core/progress.cjs');

const assert=require('node:assert/strict');
const {launch,credential,origin:route}=require('../../journey_core/browser.cjs');
const origin=route('planka'),notice='Disposable browser test site.';let stage='startup';
async function run(){const browser=await launch(origin);try{
 const ctx=await browser.newContext({serviceWorkers:'block'});
 await ctx.route('**/*',r=>new URL(r.request().url()).origin===origin&&!new URL(r.request().url()).pathname.endsWith('/accept-terms')?r.continue():r.abort());
 const p=await ctx.newPage(),id=credential('owner','native');p.setDefaultTimeout(supervision.limit(15000));stage='open native login';await p.goto(origin);
 await p.locator('[name=emailOrUsername]').fill(id.user);await p.locator('[name=password]').fill(id.password);
 stage='observe terms challenge';const [response]=await Promise.all([p.waitForResponse(r=>new URL(r.url()).pathname==='/api/access-tokens'&&r.request().method()==='POST'),p.getByRole('button',{name:/log in/i}).click()]);
 assert.equal(response.status(),403);assert.equal((await response.json()).step,'accept-terms');await p.getByText(notice,{exact:true}).waitFor();
 await p.getByRole('button',{name:'Continue',exact:true}).waitFor();console.log(JSON.stringify({status:'awaiting-human',notice,accepted:false}));
 }finally{await browser.close();}}
run().catch(e=>{console.error('Planka notice failed:',stage,e.name,String(e.stack).match(/notice\.cjs:\d+/)?.[0]||'');process.exitCode=1;});
