'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {launch,origin}=require('../../journey_core/browser.cjs');
const file=name=>path.join(process.env.PW_SITE,name);
const store=(name,data)=>fs.writeFileSync(file(name),data,{flag:'wx',mode:0o600});
const mark=require('../../full_stack/client-stage.cjs').clientMarker('forgejo');
const stages=new Map(require('../../full_stack/failure-steps.json').forgejo);
async function main(mode){
  mark('launch');
  assert.equal(process.env.PW_FORGEJO_MODE,'sso');
  if(mode==='commission'){
    const browser=await launch(origin('forgejo'));
    try{store('enrolled.json',JSON.stringify(await require('./sso.cjs').suite().commission(browser,mark)));}
    finally{await browser.close();}
  }else{
    assert.equal(mode,'returning');
    const grant=JSON.parse(fs.readFileSync(file('grant.json'),'utf8'));
    await require('./web.cjs').run(stage=>mark(stages.get(stage)||'launch'),grant);
    store('observed','forgejo.collaborate\n');
  }
}
main(process.argv[2]).catch(()=>{process.exitCode=1;});
