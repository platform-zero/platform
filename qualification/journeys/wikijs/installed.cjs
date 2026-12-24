'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const wiki=require('./web-v3.cjs');
const file=n=>path.join(process.env.PW_SITE,n);
const save=(n,s)=>fs.writeFileSync(file(n),s,{flag:'wx',mode:0o600});
async function run(mode){
 if(mode==='commission')return save('enrolled.json',JSON.stringify(await wiki.commission()));
 assert.equal(mode,'returning');const g=JSON.parse(fs.readFileSync(file('grant.json'),'utf8'));
 const saved=await wiki.main(g);assert.equal(saved.site,g.binding.wiki);
 save('page.id',saved.id);save('observed','wikijs.publish-revision\n');
}
run(process.argv[2]).catch(()=>{process.exitCode=1;});
