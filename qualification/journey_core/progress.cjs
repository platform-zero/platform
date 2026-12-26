'use strict';
// Loaded only by the restricted client entry point. No selector, URL, title,
// error text, browser payload, stack or arbitrary application value is logged.
const fs=require('node:fs');
const root='/run/p0-progress/';
const active=process.env.P0_CA_SUPERVISED==='1';
if(active&&!['proof','events'].every(name=>fs.lstatSync(root+name).isFIFO()))throw Error('missing progress channel');
if(active){
  const challenge=require('node:crypto').randomBytes(16).toString('hex');
  send('proof',`${process.pid}:hello:${challenge}`);
  const wait=new Int32Array(new SharedArrayBuffer(4)),start=process.hrtime.bigint();
  while(!fs.existsSync(root+'ack-'+challenge)){
    if(process.hrtime.bigint()-start>=600000000000n)throw Error('progress attachment failed');
    const {O_WRONLY,O_NOFOLLOW,O_NONBLOCK}=fs.constants;
    fs.closeSync(fs.openSync(root+'proof',O_WRONLY|O_NOFOLLOW|O_NONBLOCK));
    Atomics.wait(wait,0,0,10);
  }
}
const polls=count=>active?Infinity:count;
const limit=ms=>active?0:ms;
const until=(now,ms)=>active?Infinity:now+ms;
let sequence=0;
function send(pipe,line){
  const {O_WRONLY,O_NOFOLLOW,O_NONBLOCK}=fs.constants;
  const fd=fs.openSync(root+pipe,O_WRONLY|O_NOFOLLOW|O_NONBLOCK);
  try{fs.writeSync(fd,line+'\n');}finally{fs.closeSync(fd);}
}
function event(kind,action,value=0){
  if(!active)return;
  try{send('events',`${process.pid} ${++sequence} ${kind} ${action} ${value}`);}catch{}
}
function verified(step){
  if(active)send('proof',`${process.pid}:browser:${step}`+(step==='end'?`:${sequence}`:''));
}
const methods=['goto','click','fill','press','check','uncheck','evaluate','evaluateHandle','waitForSelector','waitForEvent','waitForResponse','waitForRequest','waitForFunction','selectOption','isVisible','isEnabled','count','textContent','getAttribute','screenshot','waitForURL','close','newContext','newPage','launch','connectOverCDP','setInputFiles','type','dblclick','hover','navigate','__waitInfo__'];
const verbs=['GET','POST','PUT','PATCH','DELETE','OPTIONS','HEAD'];
const types=['document','stylesheet','image','media','font','script','xhr','fetch','eventsource','websocket','other'];
// A browser can close a context without dispatching requestfailed for
// outstanding resources. Record the actual close and the unfinished set;
// do not invent an HTTP response, failure or a successful application effect.
function observeHTTP(context,scope,next,emit=event){
  const requests=new WeakMap(),pending=new Set();
  emit(13,scope,0);
  context.on('request',r=>{
    const id=next();requests.set(r,id);pending.add(id);
    emit(4,id,(1+verbs.indexOf(r.method()))*100+1+types.indexOf(r.resourceType()));
    emit(14,id,scope);
  });
  context.on('response',r=>emit(5,requests.get(r.request())||0,r.status()));
  for(const [kind,name] of [[6,'requestfinished'],[7,'requestfailed']])context.on(name,r=>{
    const id=requests.get(r)||0;pending.delete(id);emit(kind,id);
  });
  context.once('close',()=>{
    emit(15,scope,pending.size);
    for(const id of pending)emit(16,id,scope);
    pending.clear();
  });
}
function attach(chromium){
  if(!active)return;
  verified('begin');
  // Pinned Playwright instrumentation. Never inspect params or serialize apiZone.
  const calls=new WeakMap();let request=0,call=0,scope=0;
  chromium._instrumentation.addListener({
    onApiCallBegin(zone,{method}){
      const id=++call;calls.set(zone,id);event(1,id,1+methods.indexOf(method));
      const file=zone.frames?.find(f=>f.file?.startsWith('/opt/ca/qualification/')&&!f.file.includes('node_modules/'));
      if(file&&Number.isSafeInteger(file.line))event(2,id,file.line);
    },
    onApiCallEnd(zone){if(calls.has(zone))event(3,calls.get(zone),Number(!!zone.error));},
    runAfterCreateBrowserContext(context){
      context.setDefaultTimeout(0);context.setDefaultNavigationTimeout(0);
      observeHTTP(context,++scope,()=>++request);
      context.on('page',p=>{
        p.on('framenavigated',frame=>event(8,Number(frame===p.mainFrame())));
        p.on('crash',()=>event(9,1));p.on('pageerror',()=>event(9,2));
        p.on('close',()=>event(9,3));p.on('domcontentloaded',()=>event(9,4));
        p.on('load',()=>event(9,5));
      });
    },
    runAfterCreateRequestContext(context){context._timeoutSettings.setDefaultTimeout(0);}
  });
  event(10,0);
  process.on('exit',code=>{event(10,1,Number(code!==0));verified('end');send('proof',`${process.pid}:seal:${sequence}`);});
}
// A step action is consumed before entry, even on a rejected promise.
// Only a separate read-only observation can report the precise pending
// state. No exception, request result code, or elapsed time implies retry.
// Local development driver: a fixture can hold the next action until its
// caller releases it. No values, page objects or credentials cross the gate.
// There is no control file, environment switch, skip or injected result.
const gates=new (require('node:async_hooks').AsyncLocalStorage)();
function withStepGate(permit,exercise){
  if(gates.getStore()||typeof permit!=='function')throw Error('invalid step gate');
  return gates.run(permit,exercise);
}
function procedure(contract,emit=event,labels=null){
  const modes=[...contract];let next=1,running=false,failed=false;
  if(!modes.length||modes.length>255||modes.some(m=>!['once','read'].includes(m)))throw Error('invalid steps');
  async function run(number,mode,fn,pending,pause){
    if(failed||running||number!==next||modes[next-1]!==mode)throw Error('invalid step transition');
    running=true;emit(12,number,0);
    try{
      const permit=gates.getStore();
      if(permit&&await permit(number,mode,labels?.[number-1]?.replace(/^\?/,'')??null)!==true)
        throw Error('step not released');
      for(;;){
        const result=await fn();
        const state=mode==='read'?pending(result):false;
        if(typeof state!=='boolean')throw Error('unrecognized pending state');
        if(!state){
          emit(12,number,2);next++;return result;
        }
        emit(12,number,1);await pause();
      }
    }catch(error){failed=true;emit(12,number,3);throw error;}
    finally{running=false;}
  }
  return Object.freeze({once:(n,action)=>run(n,'once',action),
    read:(n,probe,pending,pause)=>run(n,'read',probe,pending,pause),
    finish(){if(failed||running||next!==modes.length+1)throw Error('incomplete steps');}});
}
// Only the active process holds the live fixture. A caller can execute one
// registered operation at a time; no serialization of browser or login state.
function namedProcedure(id,emit=event){
  const plans=require('./journey-steps.json');
  if(!Object.hasOwn(plans,id))throw Error('unknown journey');
  const names=Object.freeze(plans[id].slice());
  return Object.freeze({...procedure(names.map(n=>n.startsWith('?')?'read':'once'),emit,names),names});
}
function journey(id,emit=event){
  const plan=namedProcedure(id,emit),names=plan.names;
  const index=name=>{
    const i=names.indexOf(name);
    if(i<0)throw Error('unknown journey step');
    return i+1;
  };
  const step=(name,fn)=>plan.once(index(name),fn);
  step.read=(name,probe,pending,pause)=>plan.read(index('?'+name),probe,pending,pause);
  step.finish=plan.finish;
  return Object.freeze(step);
}
module.exports={active,limit,until,polls,verified,event,methods,types,verbs,procedure,observeHTTP,journey,namedProcedure,withStepGate};
if(active)attach(require('playwright-core').chromium);
