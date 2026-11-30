'use strict';
// Per-actor policy inside guest_multi_origin.fresh; no general Sails proxy. The same
// one-use write permit is consumed by an HTTP request OR a native Sails socket event.
const {ORIGIN, need,id} = require('./guest_planka_custody.cjs');
function guard(phase, role, fixture) {
  const bid=fixture.boardId, pid=fixture.projectId;
  need(['install','reboot','restore'].includes(phase) && ['editor','nonmember','anonymous'].includes(role) && id(bid) && id(pid),'unbound transport');
  let permit=null, card=null, todo=null, loginArmed=false, refusedWrite=false;
  function bindTodo(i){need(!todo && id(i),'wrong source list');todo=i;}
  const documents = new Set(['/','/login',`/projects/${pid}`,`/boards/${bid}`]);
  function bindCard(i) {need(id(i) && (!card || card===i),'wrong card route'); card=i; documents.add('/cards/'+i);}
  function arm(method,path,predicate) {
    const login=path==='/api/access-tokens';
    const fixtureWrite=method==='POST' && (path===`/api/boards/${bid}/lists` || todo && path===`/api/lists/${todo}/cards` || card && path===`/api/cards/${card}/comments`) ||
      method==='PATCH' && card && path===`/api/cards/${card}`;
    need(!refusedWrite && !permit && typeof predicate==='function' && (login ? !loginArmed && method==='POST' && role!=='anonymous' :
      phase==='install' && role==='editor' && fixtureWrite), 'write not permitted');
    if(login)loginArmed=true;
    permit={method,path,predicate};
  }
  function api(p,m,body) {
    if(m==='GET') return body && typeof body==='object' && !Object.keys(body).length && ['/api/config','/api/bootstrap','/api/terms','/api/users/me','/api/projects',
      `/api/projects/${pid}`,`/api/boards/${bid}`,...(card?[`/api/cards/${card}`,`/api/cards/${card}/comments`,
      `/api/cards/${card}/actions`]:[])].includes(p);
    if(refusedWrite || !permit || permit.path!==p || permit.method!==m || !permit.predicate(body)) {refusedWrite=true;return false;}
    permit=null; return true;
  }
  function http(u,method,type,main,body) {
    if(u.origin!==ORIGIN || u.username || u.password || !main || u.pathname.startsWith('//'))return false;
    const p=u.pathname;
    if(type==='Document')return method==='GET' && documents.has(p) && (!u.search || p==='/login');
    if(p.startsWith('/api/')){
      if(u.search){if(method!=='GET')refusedWrite=true;return false;}
      return api(p,method,body ? parse(body):{});
    }
    return method==='GET' && !u.search && (/^\/(?:assets|static)\/[\w./-]+$/.test(p) ||
      ['/favicon.ico','/manifest.json','/manifest.webmanifest'].includes(p));
  }
  return {http,api,bindCard,bindTodo,arm,spent:()=>need(permit===null && !refusedWrite,'missing or unexpected native write')};
}
function parse(s) {try{return typeof s==='string' && s.length<=32768?JSON.parse(s):null;}catch{return null;}}
function socketURL(s) {
  const u=new URL(s), q=u.searchParams;
  return u.origin==='wss://planka.p0.home.arpa' && !u.username && !u.password && !u.hash &&
    u.pathname==='/socket.io/' && q.get('EIO')==='4' && q.get('transport')==='websocket' &&
    [...q].every(([k,v])=>q.getAll(k).length===1 && (['EIO','transport'].includes(k) ||
      /^__sails_io_sdk_(?:version|platform|language)$/.test(k) && /^[\w.-]{1,32}$/.test(v)));
}
function clientFrame(frame,g) {
  if(['40','41','3'].includes(frame)) return true; // Socket.IO connect/disconnect; Engine.IO pong
  if(typeof frame!=='string' || frame.length>32768)return false;
  const m=/^42[0-9]{1,12}(\[.*\])$/s.exec(frame), args=m && parse(m[1]);
  if(!Array.isArray(args) || args.length!==2 || !['get','post','patch'].includes(args[0]))return false;
  const req=args[1];
  return req && typeof req==='object' && !Array.isArray(req) && req.method===args[0] &&
    typeof req.url==='string' && /^\/api\/[a-z0-9/-]+$/.test(req.url) &&
    Object.keys(req).every(k=>['url','method','data','headers'].includes(k)) &&
    Object.keys(req.headers||{}).every(k=>['authorization','content-type','accept-language'].includes(k.toLowerCase())) &&
    g.api(req.url,args[0].toUpperCase(),req.data||{});
}
async function routeSocket(page,g) {
  // Page route takes precedence over the shared context's deny-all websocket policy. No other origin/frame.
  let fault=false;
  await page.routeWebSocket('wss://planka.p0.home.arpa/socket.io/**', ws=>{
    if(!socketURL(ws.url()) || new URL(page.url()).origin!==ORIGIN){fault=true;ws.close();return;}
    const peer=ws.connectToServer();
    ws.onMessage(frame=>{if(clientFrame(frame,g))peer.send(frame);else {fault=true;ws.close();peer.close();}});
  });
  return ()=>need(!fault,'unreviewed socket contract');
}
module.exports={guard,socketURL,clientFrame,routeSocket};
