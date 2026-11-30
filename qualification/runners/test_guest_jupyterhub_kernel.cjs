'use strict';
const test=require('node:test'),a=require('node:assert/strict');
const {guard,encode,message}=require('./guest_jupyterhub_kernel.cjs'),r=require('./guest_jupyterhub_record.cjs');
const uuid=n=>'00000000-0000-4000-8000-'+String(n).padStart(12,'0'),name='p0v3-'+'a'.repeat(24)+'.ipynb',tree=r.paths(name).tree;
const model={type:'notebook',path:'Untitled.ipynb',id:uuid(1),kernel:{name:'python3',id:uuid(2)}};
const url='wss://notebooks.p0.home.arpa/user/alice/api/kernels/'+uuid(2)+'/channels?session_id='+uuid(3);
const msg=(type,id,content)=>({header:{session:uuid(3),msg_id:uuid(id),msg_type:type},channel:'shell',content,buffers:[],parent_header:{},metadata:{}});
const exe=msg('execute_request',5,{code:r.code,silent:false,store_history:true,allow_stdin:true,user_expressions:{},stop_on_error:true});
const info=msg('kernel_info_request',4,{});
function scope(role='alice',phase='install'){const spent=new Set(['create','execute']);return guard(phase,role,name,spent);}
function bound(){const g=scope();g.bind(model,model.path);return g;}
test('single original kernel; no out-of-scope connections or rebound workspace',()=>{
 for(const [role,phase] of [['alice','restore'],['alice','reboot'],['bob','install'],['outsider','install']])a.throws(()=>scope(role,phase).bind(model,model.path));
 for(const other of [url.replace('/alice/','/bob/'),url.replace(uuid(2),uuid(9)),url+'&token=x',url.replace('wss:','ws:')])a.throws(()=>bound().open(other,tree));
 a.throws(()=>bound().open(url,tree+'other'));a.throws(()=>scope().bind({...model,path:name},model.path));const g=bound();g.open(url,tree);a.throws(()=>g.open(url,tree));
});
test('text and v1 framing reconstruct a single fixed request; never forward user expressions, control or comm traffic',()=>{
 for(const wire of ['',Buffer.alloc(0)]){
  const g=bound();g.open(url,tree);g.outbound(encode(wire,info),tree);const sent=message(g.outbound(encode(wire,exe),tree));
  a.equal(sent.content.code,r.code);a.equal(sent.content.allow_stdin,false);g.complete();a.throws(()=>g.outbound(encode(wire,exe),tree));
  for(const bad of [{...exe,channel:'control'},{...exe,header:{...exe.header,msg_type:'comm_msg'}},{...exe,content:{...exe.content,code:'0'}},
    {...exe,content:{...exe.content,user_expressions:{extra:'1'}}},{...exe,header:{...exe.header,session:uuid(99)}}]){
    const h=bound();h.open(url,tree);h.outbound(encode(wire,info),tree);a.throws(()=>h.outbound(encode(wire,bad),tree));a.throws(()=>h.complete());
  }
 }a.throws(()=>message(Buffer.alloc(40)));const frame=encode(Buffer.alloc(0),exe);frame.writeBigUInt64LE(57n,8);a.throws(()=>message(frame));
});
