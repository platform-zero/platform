'use strict';
// Outbound browser messages only. Do not connect a kernel or execute in this module.
// Decode only the five JSON sections, no binary buffers, no comm/debug/control/STDIN.
const {need}=require('./guest_multi_origin.cjs');
const rec=require('./guest_jupyterhub_record.cjs');
const uuid=v=>typeof v==='string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v);
const empty=v=>!!v && typeof v==='object' && !Array.isArray(v) && !Object.keys(v).length;
function message(raw){
  need(typeof raw==='string' || Buffer.isBuffer(raw));need(Buffer.byteLength(raw)>0 && Buffer.byteLength(raw)<=8192);
  if(typeof raw==='string')return JSON.parse(raw);
  // v1.kernel.websocket.jupyter.org: LE u64 count, absolute offsets including end.
  need(raw.length>=56 && raw.readBigUInt64LE(0)===6n);
  const off=Array.from({length:6},(_,i)=>Number(raw.readBigUInt64LE(8*(i+1))));
  need(off[0]===56 && off[5]===raw.length && off.slice(1).every((n,i)=>Number.isSafeInteger(n) && n>off[i]));
  const dec=new TextDecoder('utf-8',{fatal:true});
  const [channel,...parts]=off.slice(1).map((n,i)=>dec.decode(raw.subarray(off[i],n)));
  const [header,parent_header,metadata,content]=parts.map(p=>JSON.parse(p));return {header,parent_header,metadata,content,channel,buffers:[]};
}
function encode(raw,m){
  if(typeof raw==='string')return JSON.stringify(m);
  const parts=[Buffer.from(m.channel),...[m.header,m.parent_header,m.metadata,m.content].map(v=>Buffer.from(JSON.stringify(v)))];
  const header=Buffer.alloc(56);header.writeBigUInt64LE(6n);let pos=56;
  parts.forEach((part,i)=>{header.writeBigUInt64LE(BigInt(pos),8*(i+1));pos+=part.length;});header.writeBigUInt64LE(BigInt(pos),48);
  return Buffer.concat([header,...parts]);
}
function guard(phase,role,name,spent){
  rec.paths(name); let kernel=null,client=null,doc=null,executed=false,infos=0,opened=false,failed=false;
  const ids=new Set();
  return {
    bind(model,untitled){need(!kernel && phase==='install' && role==='alice' && spent.has('create') && /^Untitled\d*\.ipynb$/.test(untitled) &&
      model.path===untitled && model.type==='notebook' && model.kernel?.name==='python3' && uuid(model.kernel.id) && uuid(model.id));
      kernel=model.kernel.id;doc=untitled;},
    open(raw,page){const u=new URL(raw);need(!failed && !opened && kernel && [rec.origin+'/user/alice/lab',rec.origin+'/user/alice/lab/tree/'+doc,rec.paths(name).tree].includes(page) &&
      u.origin==='wss://notebooks.p0.home.arpa' && !u.username && !u.password && !u.hash && u.pathname==='/user/alice/api/kernels/'+kernel+'/channels' &&
      Array.from(u.searchParams.keys()).join()==='session_id' && uuid(u.searchParams.get('session_id')));client=u.searchParams.get('session_id');opened=true;},
    outbound(raw,page){try {
      need(opened && !failed);const m=message(raw),h=m.header,c=m.content;
      need(m.channel==='shell' && empty(m.parent_header) && (!m.buffers || Array.isArray(m.buffers) && !m.buffers.length) && h.session===client && uuid(h.msg_id) && !ids.has(h.msg_id));
      ids.add(h.msg_id);
      const safe={channel:'shell',buffers:[],parent_header:{},metadata:{},header:{session:client,msg_id:h.msg_id,msg_type:h.msg_type,
        username:'alice',version:'5.3',date:new Date().toISOString()},content:{}};
      if(h.msg_type==='kernel_info_request'){need(empty(c) && empty(m.metadata) && ++infos<=4);return encode(raw,safe);}
      need(h.msg_type==='execute_request' && !executed && infos>0 && spent.has('execute') && page===rec.paths(name).tree &&
        c.code===rec.code && c.silent===false && c.store_history===true && empty(c.user_expressions) && typeof c.allow_stdin==='boolean' && c.stop_on_error===true &&
        Object.keys(c).sort().join()==='allow_stdin,code,silent,stop_on_error,store_history,user_expressions');executed=true;
      safe.content={code:rec.code,silent:false,store_history:true,user_expressions:{},allow_stdin:false,stop_on_error:true};return encode(raw,safe);
    }catch(e){failed=true;throw e;}},
    attach(ws,page){let peer;try {this.open(ws.url(),page.url());peer=ws.connectToServer();
      ws.onMessage(data=>{try{peer.send(this.outbound(data,page.url()));}catch{failed=true;peer.close();ws.close();}});
    }catch{failed=true;ws.close();}},
    complete(){need(!failed && executed);}
  };
}
module.exports={guard,message,encode};
