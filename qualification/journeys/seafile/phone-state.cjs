'use strict';
// One private, disposable handoff per role. Never return phone cookies, the
// native polling token or an initial password to a browser.
const fs=require('node:fs');
const {join}=require('node:path');
const assert=require('node:assert/strict');
function file(role,phase){
  assert(['owner','reader','outsider'].includes(role));
  return join(process.env.PW_SITE,`files-${role}-${phase}`);
}
function put(role,phase,value){
  fs.writeFileSync(file(role,phase),JSON.stringify({role,...value}),{mode:0o600,flag:'wx'});
}
function take(role,phase){
  const path=file(role,phase);
  const fd=fs.openSync(path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try{
    const st=fs.fstatSync(fd);
    assert(st.isFile()&&st.nlink===1&&st.uid===process.getuid()&&(st.mode&0o777)===0o600&&st.size>0&&st.size<=2048);
    const raw=Buffer.alloc(st.size+1);
    assert(fs.readSync(fd,raw,0,raw.length,0)===st.size);
    const current=fs.lstatSync(path);
    assert(st.ino===current.ino&&st.dev===current.dev&&st.ctimeMs===current.ctimeMs);
    fs.unlinkSync(path);
    const data=JSON.parse(raw.subarray(0,st.size));
    assert(data.role===role);
    return data;
  }finally{fs.closeSync(fd);}
}
function valid({password,secret,lastCode}){
  assert(typeof password==='string'&&password&&typeof secret==='string'&&secret&&typeof lastCode==='string'&&/^\d{6}$/.test(lastCode),'incomplete returning enrollment');
}
function offer(role,state){
  const {user,password,secret,lastCode}=state;
  valid(state);assert(typeof user==='string'&&user);
  put(role,'enrolled',{user,password,secret,lastCode});
}
function phone(role){
  if(process.env.PW_CA_RETURN_PHONE&&role!=='owner'){
    assert.equal(process.env.PW_CA_RETURN_PHONE,'seafile.phone-transfer');
    const state=take(role,'installed');assert(state.user&&state.password&&state.secret&&!state.lastCode);return state;
  }
  const state=take(role,'enrolled');
  valid(state);assert(typeof state.user==='string'&&state.user);
  return state;
}
function confirmed(role,state){
  valid(state);assert(state.role===role);
  if(role!=='owner')put(role,'last-code',{user:state.user,lastCode:state.lastCode});
}
function browser(role,state){
  if(!process.env.PW_CA_RETURN_PHONE)valid(state);
  const {user,lastCode}=take(role,'last-code');
  assert(user&&user===state.user,'different returning account');
  const latest={...state,lastCode,returning:true};valid(latest);
  return latest;
}
function installed(role,state){
  assert.equal(process.env.PW_CA_RETURN_PHONE,'seafile.phone-transfer');assert(['reader','outsider'].includes(role));
  const {user,password,secret}=state;assert(user&&password&&secret&&!state.lastCode);put(role,'installed',{user,password,secret});
}
module.exports={offer,phone,confirmed,browser,installed};
