'use strict';
// Fresh stock edge+Seahub login every time. No new first-use implementation,
// acceptCookies/store/load, native token in Chromium, or context supplied by a caller.
const multi=require('./guest_multi_origin.cjs'), {need}=multi;
const C=require('./guest_seafile_contract.cjs'), {login,loginScreen,gateway}=require('./guest_seafile_ui.cjs');
const {authorization}=require('./guest_searxng.cjs');
const O=require('./guest_onlyoffice_contract.cjs');
function appHop(s,documentURL,u,method,type,main) {
  if(u.origin===O.OFFICE) {
    if(!s.boundary || method!=='GET' || documentURL!==O.item(s.repo)) return false;
    // Child still needs both the context route and the paused-target per-hop
    // frame/key boundary. This coarse main-CDP test never admits a socket.
    return main ? s.boundary.bootstrap({main,frameURL:documentURL,url:u.href,method,type}) :
      (type==='Document' ? O.editorURL(u.href) : O.editorAsset(u.href));
  }
  if(!main || method!=='GET')return false;
  if(u.origin===C.EDGE) return type==='Document' && u.href===C.SESSION;
  if(u.origin!==C.FILES) return false;
  const item=s.repo && O.item(s.repo),mine=s.role==='author',manage=mine && ['observe','grant-editor','revoke-editor'].includes(s.action);
  if(type==='Document') return [C.MINE,...(s.role==='editor'?[C.SHARED]:[]),...(item?[item]:[]),
    ...(item && s.action!=='denied'?[C.FILES+'/library/'+s.repo+'/'+encodeURIComponent(O.LIB)+'/']:[])].includes(u.href);
  if(u.pathname.startsWith('/media/') || /^\/avatars?\//.test(u.pathname) || u.pathname==='/favicon.ico')return true;
  if(!['XHR','Fetch'].includes(type))return false;
  if(s.readGate && main && documentURL===C.MINE && type==='Fetch' && s.readGate.consume(u.href))return true;
  if(['/api2/account/info/','/api/v2.1/repos/','/api/v2.1/groups/','/api/v2.1/notifications/',
    '/api/v2.1/activities/','/api2/beshared-repos/'].includes(u.pathname))return true;
  if(!s.repo || s.action==='denied')return false;
  const prefix='/api/v2.1/repos/'+s.repo+'/';
  return [prefix,prefix+'dir/',prefix+'file-participants/'].includes(u.pathname) ||
    (manage && u.href===C.grant(s.repo)+'&share_type=user') ||
    (s.action==='grant-editor' && u.href===C.FILES+'/api2/search-user/?q=officeeditor%40p0.home.arpa') ||
    (s.action==='upload' && (u.href===C.uploadLink(s.repo) || u.pathname===prefix+'file-uploaded-bytes/'));
}
function heldByTransport() {
  // Consult the very predicate used for a non-main-frame request in fresh().
  // Do not accept an attestor from options or reinterpret an event after connection.
  return typeof multi.allowedChildOrigin!=='function' || !multi.allowedChildOrigin(C.AUTH,O.OFFICE);
}
function actorSessions({browser,actors,pipe}) {
  need(!heldByTransport() && pipe && browser.contexts().length===0);
  return async (s,fn)=>{
    const actor=actors[s.role], origins=[C.AUTH,C.EDGE,C.FILES,...(s.boundary?[O.OFFICE]:[])];
    // owner vs files-web selects the existing GROUP policy *only*. The subject,
    // gateway response, native profile and all custody releases use this Office person.
    const edge=C.actorGate(s.role==='author'?'owner':'outsider',s.phase,C.LOGIN,actors.editor.email);
    let app=false,page,refused=false;
    const policy=(u,m,t,main,body,proof)=>{
      let ok=false;
      try {
        if(!app) ok=edge.policy(u,m,t,main,body); // no first-use path or business-write arm
        else if(m==='GET') ok=appHop(s,page.url(),u,m,t,main);
        else if(u.origin===C.FILES && ['XHR','Fetch'].includes(t)) ok=s.fileGate.write({main,documentURL:page.url(),url:u.href,method:m,body,proof});
      } finally {if(!ok && m!=='GET')refused=true;}
      return !!ok;
    };
    need(browser.contexts().length===0);
    await multi.fresh(browser,origins,C.AUTH,policy,async p=>{
      page=p;
      await login(p,edge,s.role,actor,async(role,grant)=>{
        need(role===s.role && ['enrolled-password','original-otp','seafile-password'].includes(grant));
        await pipe.send({role,action:s.action,grant});const message=await pipe.receive();
        need(C.keys(message,['value']));return message.value;
      },()=>{});
      need(!refused);app=true;await fn(p);
    },s.action==='upload');
    need(!refused && browser.contexts().length===0);
  };
}
async function anonymous(browser,repo,markers) {
  const entry=O.item(repo);let step='entry',refused=false;
  function policy(u,m,type,main) {
    if(m!=='GET') {refused=true;return false;}
    if(main && type==='Document') {
      if(step==='entry' && u.href===entry) {step='issuer';return true;}
      if(step==='issuer' && u.origin===C.AUTH && authorization(u,'p0v3-edge',C.CALLBACK,entry)) {step='login';return true;}
      if(step==='gateway' && u.href===C.SESSION) {step='reply';return true;}
    }
    return step==='login' && u.origin===C.AUTH && type!=='Document' && (u.pathname.startsWith('/resources/') || u.pathname==='/favicon.ico');
  }
  need(browser.contexts().length===0);
  await multi.fresh(browser,[C.FILES,C.AUTH,C.EDGE],C.AUTH,policy,async p=>{
    await loginScreen(p,entry);const html=await p.content();need(markers.every(m=>!html.includes(m)) && !await p.locator('.file-view-content, #login-form').count());
    await gateway(p,{checkGateway() {need(step==='login');step='gateway';},checked(_,status,h) {
      need(step==='reply' && status===401 && Object.values(h).every(v=>v.length===0));step='done';}},null);
  });
  need(step==='done' && !refused && browser.contexts().length===0);
}
module.exports={heldByTransport,actorSessions,appHop,anonymous};
