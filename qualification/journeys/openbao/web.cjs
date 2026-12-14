'use strict';
const c=require('./contract.cjs');
const {cas}=require('./exercise.cjs');
const b=require('./browser.cjs');
const {need,origin,oidc,role,uiReturn,decision}=c;
const authUrl=`${origin}/v1/auth/${oidc}/oidc/auth_url`;
const callback=`${origin}/v1/auth/${oidc}/oidc/callback`;
const userMenu='button[aria-label="User menu"]';
const tokenOf=r=>r.headers()['x-vault-token'];

// Production builds strip Ember data-test selectors. Use the actual 2.7.3 forms.
// A native Save consumes a single-use permit BEFORE forwarding. There is no
// API fallback, including when the UI's reply is lost or ambiguous.
function gate(endpoint) {
  let pending, sent, token, frame, next=0, failed=false;
  function guard(r,u) {
    try {
      need(!failed);
      if(['GET','HEAD','LIST'].includes(r.method())) return;
      need((r.method()==='POST' || (r.method()==='PUT' && u.href===endpoint)) && !r.redirectedFrom());
      if(u.href===authUrl || u.href===origin+'/v1/auth/oidc/oidc/auth_url') {
        need(!token); return; // UI also probes for a default role during method selection
      }
      if(u.href===origin+'/v1/sys/capabilities-self') return;
      need(token && tokenOf(r)===token && r.frame()===frame && pending);
      if(pending.revoke) need(u.href===origin+'/v1/'+c.revoke);
      else need(u.href===endpoint && c.equal(r.postDataJSON(),pending));
      pending=null; sent=r;
    } catch(e) {failed=true; throw e;}
  }
  async function once(page,body,act) {
    need(!failed && token && !pending && !sent && (body.revoke || (body.options.cas===next && next<2)));
    pending=body;
    try {
      const [reply]=await Promise.all([page.waitForResponse(r=>r.request()===sent),act()]);
      need(!pending && !failed && reply.status()===(body.revoke?204:200));
      if(body.revoke) token=undefined;
      else { need((await reply.json()).data.version===next+1); next++; }
      sent=undefined;
    } catch(e) {failed=true;throw e;}
  }
  return {guard,once,bind(t,p){need(!token && t && !failed);token=t;frame=p.mainFrame();}};
}
async function web(browser,api,f,actor) {
  const base=`${origin}/ui/vault/secrets/${c.kv}/`, data=c.paths(f.record).data;
  const endpoint=origin+'/v1/'+data, permit=gate(endpoint);
  const {ctx,verify}=await b.context(browser,uiReturn,permit.guard);
  const page=await ctx.newPage();
  async function popup() {
    const response=await page.goto(origin+'/ui/vault/auth?with=oidc');
    need(response.ok() && new URL(page.url()).origin===origin);
    await page.locator('input#role').waitFor();
    await page.locator('#auth-form .box button').click();
    await page.locator('#custom-path').fill(oidc);
    const [reply]=await Promise.all([page.waitForResponse(r=>r.url()===authUrl && r.request().postDataJSON().role===role),
      page.locator('#role').fill(role)]);
    need(reply.ok() && reply.request().postDataJSON().redirect_uri===uiReturn);
    b.checkAuthorization((await reply.json()).data.auth_url,uiReturn);
    const [win]=await Promise.all([page.waitForEvent('popup'),page.locator('#auth-submit').click()]);
    return win;
  }
  return async mode=>{
    const [proof,reply]=await Promise.all([b.signIn(ctx,actor,uiReturn,mode,popup),
      page.waitForResponse(r=>b.base(new URL(r.url()))===callback)]);
    need(reply.request().method()==='GET'&&reply.status()===200);
    need(b.checkCallback(reply.url(),callback,proof.state)===proof.code);
    const auth=(await reply.json()).auth;
    need(c.equal(auth.token_policies,[c.session]) && auth.entity_id===f.actors[actor.who].id);
    const token=auth.client_token;
    await page.locator(userMenu).waitFor(); verify(); permit.bind(token,page);
    const call=api.session(token);
    return {token,call,
      async save(n,value) {
        need(actor.who==='alice');
        if(n===0) await page.goto(base+'create/');
        else await page.goto(base+'edit/'+f.record);
        const form=page.locator(`form[aria-label="secret ${n===0?'create':'edit'} form"]`);
        const key=form.locator('input[placeholder="key"]').first();
        if(n===0) {await form.locator('#kv-key').fill(f.record); await key.fill('value');}
        else need(await key.inputValue()==='value');
        const field=form.locator('textarea.masked-value').first();
        await field.fill(value); await field.blur(); verify();
        await permit.once(page,cas(n,value),()=>form.getByRole('button',{name:'Save',exact:true}).click());
        verify();
      },
      async reveal(n,value) {
        const [response]=await Promise.all([page.waitForResponse(r=>{
          const u=new URL(r.url());
          return b.base(u)===endpoint && u.searchParams.get('version')===String(n) && r.request().method()==='GET';
        }),page.goto(`${base}show/${f.record}?version=${n}`)]);
        need(tokenOf(response.request())===token && response.status()===200 && !response.fromServiceWorker());
        c.value((await response.json()).data,n,value);
        await page.getByRole('button',{name:'show value',exact:true}).click();
        const shown=page.locator('pre.masked-value:not(.masked-font)');
        await shown.waitFor(); need(await shown.innerText()===value); verify();
      },
      async reject(body,error) {decision(await call('POST',data,body),400,error);},
      async logout() {
        await page.locator(userMenu).click();
        await page.getByText('Revoke token',{exact:true}).click();
        await permit.once(page,{revoke:true},()=>page.getByRole('button',{name:'Revoke',exact:true}).click());
        await page.waitForURL(u=>u.origin===origin && u.pathname==='/ui/vault/auth'); verify();
      },
      logoutIssuer:()=>b.logoutIssuer(ctx,uiReturn,api.authUrl,verify)
    };
  };
}
module.exports={web,gate};
