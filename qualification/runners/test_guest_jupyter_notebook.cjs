'use strict';
// In-memory contract controls, no browser, cookies, kernel, filesystem or product.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const boundary = require('./guest_multi_origin.cjs');
const {notebookPhase} = require('./guest_jupyter_notebook.cjs');
const bytes = v => Buffer.from(JSON.stringify(v));
const sha = b => createHash('sha256').update(b).digest('hex');
const host = 'https://notebooks.p0.home.arpa', name = 'p0v3-' + 'a'.repeat(24) + '.ipynb';
const target = host + '/user/alice/lab/tree/' + name, source = 'print(sum(range(11)))';
function fixture(opts = {}) {
  const cell = {id:'original-test-id', cell_type:'code', execution_count:2, source:[source],
    outputs:[{output_type:'stream', name:'stdout', text:['55\n']}], ...opts.cell};
  const raw = bytes({nbformat:4, nbformat_minor:5, metadata:{}, cells:[cell]});
  const oracle = bytes({owner:'alice', otherUser:'bob', deniedUser:'outsider', notebookName:name,
    sourceCode:source, executionCount:2, output:'55', cellId:'original-test-id', rawSha256:sha(raw), ...opts.oracle});
  const site = sha('synthetic site');
  const hubInstall = bytes({schemaVersion:1, case:'jupyterhub--workflow--web--browser', phase:'INSTALL', invocationId:'00000000-0000-4000-8000-000000000001',
    siteOracleSha256:site, phaseIntentSha256:sha('synthetic intent'), strictUiWitnessSha256:sha('synthetic witness'),
    originalHubNotebookOracleSha256:sha(oracle), assertions:{'browser-workflow':true,'browser-authorization-denial':true},
    ...opts.install});
  return {raw, args:{hubInstall, oracleBytes:oracle, gate:{siteOracleSha256:site, hubInstallSha256:sha(hubInstall)},
    phase:'install', originalPin:null}};
}

// Execute the actual panel callback against a tiny observed DOM. The sidebar
// and unrelated nodes are deliberately outside the panel/tab lookup.
function panelView(probe, current, opt) {
  const node = (children={}, innerText='') => ({innerText, getClientRects:()=>[{}],
    querySelectorAll:s=>children[s] || []});
  const label = node({},opt.tab ?? name), tab = node({'.lm-TabBar-tabLabel':[label]});
  tab.matches = s => s === '.lm-TabBar-tab.lm-mod-current';
  const cell = node({'.jp-OutputArea-output':[node()], '.jp-OutputArea-output pre':[node({},opt.output ?? '55\n')],
    '.jp-InputArea-editor .cm-content':[node({},opt.source ?? source)], '.jp-InputPrompt':[node({},opt.count ?? '[2]:')]});
  cell.matches = s => s === '.jp-CodeCell'; cell.getAttribute = k => k === 'data-cell-id' ? opt.domId ?? null : null;
  const panel = node({'.jp-Notebook .jp-Cell':opt.twoCells ? [cell,cell] : [cell]});
  panel.getAttribute = k => k === 'aria-labelledby' ? opt.labelledBy ?? 'active-tab' : '';
  const dom = {document:{getElementById:id=>id === 'active-tab' ? tab : null}, location:{href:current},
    getComputedStyle:()=>({visibility:'visible'})};
  Object.assign(global,dom);
  try { return probe(panel); } finally { for (const k of Object.keys(dom)) delete global[k]; }
}
function harness(t, opt={}) {
  const {raw,args} = fixture(opt), log=[];
  args.browser = {contexts:()=>[]};
  let role;
  args.hubActor = who => {
    role = who;
    return {policy:()=>false, signIn:async()=>{log.push('login:'+who);}};
  };
  t.mock.method(boundary, 'fresh', async (browser, origins, issuer, policy, action) => {
    assert.deepEqual(origins,[host,'https://auth.p0.home.arpa','https://keycloak-auth.p0.home.arpa']);
    let current = host + '/hub/home';
    const page = {url:()=>current,
      evaluate:async (fn,url)=>{
        assert.equal(policy(new URL(url),'GET','Fetch',true),true);
        let data;
        if (url === host + '/hub/api/user') {
          log.push('who:'+role);
          data=bytes({name:opt.switched && role === 'bob' ? 'alice' : role, admin:!!opt.admin});
        } else {
          assert.equal(url,host+'/user/alice/files/'+name); assert.equal(role,'alice'); log.push('raw');
          data=opt.oversize ? Buffer.alloc(65537) : opt.changed ? Buffer.concat([raw,Buffer.from('\n')]) : raw;
        }
        const original=global.fetch;
        global.fetch=async (at,init)=>{
          assert.equal(at,url); assert.equal(init.method,'GET'); assert.equal(init.redirect,'error');
          assert.equal(init.mode,'same-origin'); assert.equal(init.credentials,'same-origin');
          return {url,status:200,body:new Response(data).body};
        };
        try { return await fn(url); } finally { global.fetch=original; }
      },
      goto:async url=>{
        assert.equal(url,target); assert.equal(policy(new URL(url),'GET','Document',true),true);
        for (const forbidden of ['https://standalone.p0.home.arpa/lab',host+'/hub/spawn',host+'/user/bob/lab',
                                 host+'/user/alice/terminals/1',host+'/user/alice/lab/tree/other.ipynb'])
          assert.equal(policy(new URL(forbidden),'GET','Document',true),false);
        if (opt.save) assert.equal(policy(new URL(host+'/user/alice/api/contents/'+name),'PUT','XHR',true),false);
        const auth = new URL(host+'/hub/api/oauth2/authorize');
        auth.search = new URLSearchParams({client_id:'jupyterhub-user-alice', redirect_uri:host+'/user/alice/oauth_callback',
          response_type:'code',state:'synthetic-state'}).toString();
        assert.equal(policy(auth,'GET','Document',true),true);
        const callback = new URL(host+'/user/alice/oauth_callback?code=synthetic&state=other-state');
        assert.equal(policy(callback,'GET','Document',true),false);
        callback.searchParams.set('state','synthetic-state');
        assert.equal(policy(callback,'GET','Document',true),role === 'alice');
        assert.equal(policy(callback,'GET','Document',true),false);
        current = role === 'alice' ? opt.url ?? url : opt.denialURL ?? auth.href;
        return {url:()=>current,status:()=>role === 'alice' ? 200 : opt.status ?? 403};
      },
      locator:selector=>{
        if (selector === '#jp-main-dock-panel .jp-NotebookPanel.jp-mod-current:visible') {
          assert.equal(role,'alice');
          return {waitFor:async()=>{}, locator:s=>{assert.equal(s,'.jp-CodeCell .jp-OutputArea-output pre'); return {waitFor:async()=>{}};},
            evaluate:async probe=>panelView(probe,current,opt)};
        }
        if (selector === 'body') return {innerText:async()=>opt.body ?? 'You do not have permission to access this server.'};
        assert.equal(selector,'.jp-Notebook, input[type=password]');return {count:async()=>opt.leak ? 1 : 0};
      }};
    await action(page);
  });
  return {args,log};
}

test('all three phases read the same external Hub original with distinct simulated actors',async t=>{
  const {args,log}=harness(t);
  const witnesses = new Set();
  for (const phase of ['install','reboot','restore']) {
    args.phase=phase; const {originalHubInstallSha256:pin, notebookUiSha256:ui}=await notebookPhase(args);
    assert.equal(pin,args.gate.hubInstallSha256); args.originalPin=pin;
    assert.match(ui,/^[0-9a-f]{64}$/); assert.notEqual(ui,pin); witnesses.add(ui);
  }
  assert.equal(witnesses.size,3);
  assert.deepEqual(log,Array(3).fill(['login:alice','who:alice','raw','who:alice','login:bob','who:bob','who:bob',
    'login:outsider','who:outsider','who:outsider']).flat());
});
for (const [why, opts] of Object.entries({
  'Hub landing':{url:host+'/hub/home'}, 'other active URL':{url:target+'-other'}, 'sidebar name only':{tab:'other.ipynb'},
  'wrong active tab relation':{labelledBy:'other-tab'}, 'wrong DOM source':{source:'different'}, 'different count':{count:'[3]:'},
  'extra cell':{twoCells:true}, 'different displayed output':{output:'155'}, 'different original bytes':{changed:true},
  'oversized native read':{oversize:true}, 'wrong visible cell id':{domId:'substitute-cell'},
  'other native cell id':{cell:{id:'replaced-cell'}},
  'matching digest but wrong stored stdout':{cell:{outputs:[{output_type:'stream',name:'stdout',text:'155\n'}]}},
  'matching digest but stored stderr':{cell:{outputs:[{output_type:'stream',name:'stderr',text:'55\n'}]}},
  'not the authenticated Bob':{switched:true}, 'setup administrator':{admin:true},
  'anonymous login':{denialURL:host+'/hub/login'}, 'blank error':{body:''}, 'denial with visible code':{body:'Not allowed '+source},
  'notebook on refusal':{leak:true}, 'unavailable worker':{status:503}, 'soft denial':{status:200},
  'wrong OAuth client':{denialURL:host+'/hub/api/oauth2/authorize?client_id=wrong'}, 'autosave attempted':{save:true},
  'standalone case':{install:{case:'jupyter-notebook--workflow--web--browser'}},
  'standalone claim on a Hub case':{install:{physicalOwner:'standalone'}}, 'alternate URL in oracle':{oracle:{url:host+'/lab'}},
  'another site':{install:{siteOracleSha256:sha('other')}}, 'not completed':{install:{assertions:{'browser-workflow':true}}},
})) test(`refuses ${why}`,async t=>{const {args}=harness(t,opts); await assert.rejects(notebookPhase(args),/notebook-/);});
test('recovery must use BOTH held pins before opening any page',async t=>{
  const {args,log}=harness(t); args.phase='restore';
  await assert.rejects(notebookPhase(args),/phase-source/);
  args.originalPin=sha('even a valid target Hub record cannot replace the held original');
  await assert.rejects(notebookPhase(args),/phase-source/);
  args.originalPin=args.gate.hubInstallSha256; args.hubInstall=Buffer.concat([args.hubInstall,Buffer.from('\n')]);
  await assert.rejects(notebookPhase(args),/hub-install-pin/);
  assert.deepEqual(log,[]);
});
