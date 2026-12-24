'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const [mode]=process.argv.slice(2),home=process.env.PW_SITE;
assert(['commission','returning'].includes(mode));
Object.assign(process.env,{PW_SOGO_MODE:'sso',PW_DRAFT_WITNESS:'1',PW_SHARED_ISSUER_LOGOUT:'1'});
const ui=require('./mail-ui.cjs'),{run}=require('./web.cjs');
function store(name,data){fs.writeFileSync(path.join(home,name),data,{mode:0o600,flag:'wx'});}
function handoff({tag,uid,upload,saveURL}){
  const {mailboxRoot}=require('./draft-export.cjs');
  const url=new URL(upload.url);
  assert.equal(url.origin,ui.origin);
  assert(url.pathname.startsWith(mailboxRoot+'Mail/0/')&&url.pathname.endsWith('/save'));
  assert.equal(url.pathname,new URL(saveURL).pathname);
  let prior=null;
  if(upload.uid!=null){
    assert(typeof upload.uid==='string'||Number.isInteger(upload.uid));
    prior=String(upload.uid);assert.match(prior,/^[1-9][0-9]{0,9}$/);
    assert(Number(prior)<=Number(uid));
  }
  return {tag,uid,prior};
}
async function main(){
  if(mode==='commission'){
    assert.equal(process.env.PW_CA_FRESH,'1');
    const initial=handoff(await run());store('enrolled.json',JSON.stringify({...ui.enrolled(),initial}));
  }else{
    const grant=JSON.parse(fs.readFileSync(path.join(home,'grant.json'),'utf8'));
    assert.match(grant.tag,/^[0-9a-f]{12}$/);assert(grant.count>=2);
    ui.returning(grant);const result=handoff(await run(grant));
    assert.equal(result.tag,grant.tag);
    store('draft.upload',result.prior??'none');store('observed','sogo.save-draft\n');
  }
}
main().catch(()=>{process.exitCode=1;});
