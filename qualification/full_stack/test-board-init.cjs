'use strict';
const assert=require('node:assert/strict');
const {initializeDisposableBoard}=require('../../compiler/src/main/resources/runtime/planka-commission-oidc.js');
const notice='Disposable browser test site.\n';
function fixture({configured=[{id:'1',is_initialized:false}],session,project,changes=1}={}){
  const writes=[];
  const db=table=>{
    switch(table){
      case 'internal_config': return {
        select(...keys){assert.deepEqual(keys,['id','is_initialized']);return {forUpdate:async()=>configured};},
        where(filter){assert.deepEqual(filter,{id:1,is_initialized:false});return {update:async row=>{writes.push([table,row]);return changes;}};}
      };
      case 'project': case 'session': return {first:async key=>{assert.equal(key,'id');return table==='project'?project:session;}};
      default: throw Error('unexpected table: '+table);
    }
  };
  return {db,writes};
}
(async()=>{
  const {db,writes}=fixture();
  await initializeDisposableBoard(db,notice);
  assert.deepEqual(writes,[['internal_config',{is_initialized:true}]]);
  for(const shape of [{configured:[]},{configured:[{id:2,is_initialized:false}]},{configured:[{id:1,is_initialized:true}]},
    {configured:[{id:1,is_initialized:false},{id:2,is_initialized:false}]},{session:{id:1}},{project:{id:1}}]){
    const t=fixture(shape); await assert.rejects(initializeDisposableBoard(t.db,notice),/not a fresh/);assert.deepEqual(t.writes,[]);
  }
  const foreign=fixture();await assert.rejects(initializeDisposableBoard(foreign.db,'Other notice\n'),/Invalid disposable/);assert.deepEqual(foreign.writes,[]);
  const ambiguous=fixture({changes:0});await assert.rejects(initializeDisposableBoard(ambiguous.db,notice),/did not affect one/);
  console.log('PLANKA full-fixture initialization contract passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
