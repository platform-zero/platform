'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const callback=require('./oauth-return.cjs');
const {origin}=require('../../qualification/journey_core/browser.cjs');

test('the one-shot local receiver rejects ambiguous and wrong-authority returns',{
  skip:process.env.PW_JOURNEY_SITE!=='scoped-arpa'||process.env.P0_LOOPBACK_TEST!=='1'
},async()=>{
  const app=origin('social'),state='a'.repeat(43);
  const receiver=await callback(app,app,state);
  try{
    const page=await receiver.browser.newPage();
    const load=async q=>(await page.goto(receiver.redirect_uri+'?'+q)).status();
    for(const q of ['state=wrong&code=test',`state=${state}&code=x&code=y`,
      `state=${state}&state=${state}&code=test`,`state=${state}&code=test&iss=https://wrong.invalid`,
      `state=${state}&code=test&error=invalid_request`]){
      assert.equal(await load(q),400);assert.equal(receiver.code,undefined);
    }
    assert.equal(await load(`state=${state}&code=synthetic`),200);
    assert.equal(await load(`state=${state}&code=replacement`),400);
    assert.equal(receiver.code,'synthetic');
  }finally{await receiver.close();}
});
