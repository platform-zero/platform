'use strict';
// Disposable paired profile only. Never place an API key in the process environment or on argv.
const assert=require('node:assert/strict');
const {randomBytes}=require('node:crypto');
const {Socket}=require('node:net');
const {createInterface}=require('node:readline');
module.exports=async setup=>{
  assert.equal(process.env.PW_BOARD_LANES,'paired-disposable');
  const fd=Number(process.env.PW_BOARD_WIRE);assert(Number.isSafeInteger(fd)&&fd>=3);
  const wire=new Socket({fd,readable:true,writable:true});
  const lines=createInterface({input:wire,crlfDelay:Infinity})[Symbol.asyncIterator]();
  async function receive(){const item=await lines.next();assert(!item.done);return JSON.parse(item.value);}
  const accounts=new Map();
  async function provision(name){
    const intent=await receive();assert.equal(intent.name,name);
    const uid=intent.lane;assert.match(uid,/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
    const username='lane'+uid.replaceAll('-','').slice(0,24);
    // The upstream create endpoint requires a password. Discard it; the native client receives only its own key.
    const user=(await setup('/users',{username,email:username+'@p0.invalid',role:'boardUser',
      name:'Worklane '+name,password:'A1!z'+randomBytes(32).toString('hex')})).item;
    assert.equal(user.username,username);assert.equal(user.role,'boardUser');assert.match(user.id,/^\d+$/);
    const matches=(await setup('/users')).items.filter(u=>u.id===user.id);
    assert.equal(matches.length,1);assert.equal(matches[0].role,'boardUser');
    assert.equal(matches[0].username,username);assert(!accounts.has(user.id));
    accounts.set(user.id,name);
    wire.write(JSON.stringify({name,id:user.id})+'\n');
    return user;
  }
  try{
    const editor=await provision('research'),outside=await provision('parked');
    const keys=new Map();
    return {editor,outside,close:()=>wire.end(),issued:(user,key)=>keys.set(key,user.id),
      native:async(token,...args)=>{
        const account=keys.get(token),name=accounts.get(account);assert(name);
        wire.write(JSON.stringify({account,name,token,args})+'\n');
        const result=await receive();assert(!result.failure);return result;
      }};
  }catch(error){wire.destroy();throw error;}
};
