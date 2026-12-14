'use strict';
const assert=require('node:assert/strict');
const desk=require('../../journey_core/routes.cjs').origin('erp');
// A shell response is not a Customer. Both actors request the same record.
async function customer(page,id){
  assert.equal(new URL(page.url()).origin,desk);
  assert(typeof id==='string'&&id.trim()&&!['.','..'].includes(id));
  return page.evaluate(async key=>{
    const r=await fetch('/api/resource/Customer/'+encodeURIComponent(key),{cache:'no-store',redirect:'error'});
    const result={status:r.status,recordInDesk:!!window.locals?.Customer?.[key]};
    if(r.status===200){
      const d=(await r.json()).data;
      result.record={name:d.name,label:d.customer_name,type:d.customer_type,owner:d.owner};
    }
    return result;
  },id);
}
async function verifyCustomer(page,expected){
  const result=await customer(page,expected.name);
  assert.equal(result.status,200);assert.deepEqual(result.record,expected);
}
module.exports={customer,verifyCustomer};
