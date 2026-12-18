'use strict';
const assert=require('node:assert/strict');
const path=require('node:path');
const fs=require('node:fs');
const root=path.join(__dirname,'../journeys');
function definition(dir){
  const app=path.basename(dir);
  assert.equal(dir,path.join(root,app));
  const {version,repeat}=require(path.join(dir,'journey.json'));
  assert(version===1&&repeat?.witnesses?.length>0&&repeat.setup!==repeat.read);
  assert(['fixture-write','fixture-session'].includes(repeat.effect));
  return {setup:`${app}.${repeat.setup}`,read:`${app}.${repeat.read}`,effect:repeat.effect};
}
function readers(){
  const entries=[];
  const approved=require('./profiles.json')['integrated-sso'].readers;
  for(const id of Object.keys(approved)){
    const [app]=id.split('.');
    assert.match(app,/^[a-z][a-z0-9-]*$/);
    const dir=path.join(root,app),file=path.join(dir,'journey.json'),pilot=path.join(dir,'pilot.cjs');
    assert(![dir,file,pilot].some(p=>fs.lstatSync(p).isSymbolicLink()));
    const ids=definition(dir);
    assert.equal(ids.read,id);
    assert.equal(approved[id],'private');
    // Only load the selected pilot. Never expose its preparation method to a read.
    const entry={...ids};
    for(const key of ['observe','validate','allow']){
      Object.defineProperty(entry,key,{enumerable:true,get(){
        const {setup,read,effect,...api}=require(pilot);
        assert.deepEqual({setup,read,effect},ids);
        assert.equal(typeof api[key],'function');
        return api[key];
      }});
    }
    entries.push([app,Object.freeze(entry)]);
  }
  return Object.freeze(Object.fromEntries(entries));
}
module.exports={definition,readers};
