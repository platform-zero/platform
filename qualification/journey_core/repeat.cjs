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
  for(const app of fs.readdirSync(root).sort()){
    const dir=path.join(root,app),file=path.join(dir,'journey.json');
    if(!fs.existsSync(file)||!require(file).repeat)continue;
    const {setup,read,effect,observe,validate,allow}=require(path.join(dir,'pilot.cjs'));
    assert.deepEqual({setup,read,effect},definition(dir));
    assert([observe,validate,allow].every(f=>typeof f==='function'));
    // A read handler receives no callable setup path. In particular, loss of
    // a resource must not cause the pilot to create another one.
    entries.push([app,Object.freeze({setup,read,effect,observe,validate,allow})]);
  }
  return Object.freeze(Object.fromEntries(entries));
}
module.exports={definition,readers};
