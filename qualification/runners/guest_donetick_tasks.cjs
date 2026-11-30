'use strict';
// Internal positive phase body only. No CLI, browser launch, direct API calls or receipts.
// The v2 transport must supply a fresh, signed-in, per-hop restricted page for each actor.
const {randomBytes, createHash} = require('node:crypto');
const {need} = require('./guest_multi_origin.cjs');
const APP = 'https://donetick.p0.home.arpa';
const link = (value, type) => {
  const path = type === 'list' ? 'lists' : 'chores?';
  need(typeof value === 'string' && value.startsWith(APP + '/') &&
    new RegExp('^/' + path + '/[1-9][0-9]*$').test(value.slice(APP.length)));
  return value;
};
const roles = ['owner','assignee','nonmember','visitor'];
function binding(site, people) {
  need(typeof site === 'string' && /^[0-9a-f]{64}$/.test(site) && Object.keys(people).sort().join() === [...roles].sort().join());
  const pairs = roles.map(r => { const {login,subject} = people[r];
    need(typeof login === 'string' && /^[a-z][a-z0-9]{2,23}$/.test(login) && typeof subject === 'string' &&
      /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(subject));
    return [r,login,subject]; });
  for (const i of [1,2]) need(new Set(pairs.map(p=>p[i])).size === roles.length);
  return createHash('sha256').update(JSON.stringify([site,pairs])).digest('hex');
}
function text(n) {
  need(/^[a-f0-9]{24}$/.test(n));
  return {list:'Shift list '+n, task:'Check supplies '+n, description:'Original cabinet check '+n, note:'Checked supplies '+n};
}
function oracle(o, expected) {
  need(o && Object.keys(o).sort().join() === 'binding,event,list,nonce,task' && o.binding === expected);
  text(o.nonce); link(o.list,'list'); link(o.task,'task'); need(Number.isSafeInteger(o.event) && o.event > 0);
}
// Run only after genuine separate issuer and native identities have been established.
// use(role, fn) scopes the page to that actor; intent(action) must durably claim the
// host's exclusive INSTALL action before resolving. Neither is a result producer.
async function assignedPhase({phase, site, people, original, intent, use}) {
  const b = binding(site, people), first = phase === 'install';
  if (first) need(original === null && typeof intent === 'function');
  else { need(['reboot','restore'].includes(phase) && intent == null); oracle(original,b); }
  const o = first ? {binding:b, nonce:randomBytes(12).toString('hex')} : {...original};
  const t = text(o.nonce);
  if (first) {
    const code = await use('owner', ui=>ui.circleCode());
    await use('assignee', async ui=>{ await intent('request-membership'); await ui.requestMembership(code); });
    await use('owner', async ui=>{
      await intent('approve-assignee'); await ui.approve(people.assignee.login);
      await intent('create-list'); o.list = link(await ui.createList(t.list),'list');
      await intent('create-task'); o.task = link(await ui.createTask(t),'task');
      await intent('assign-task',o.task); await ui.assign(people.assignee.login);
    });
  }
  await use('assignee', async ui=>{
    await ui.openListed(o,t,people.assignee.login,first ? 'Assigned to me' : 'Completed');
    if (first) {
      await intent('complete-task',o.task); await ui.complete(t.note);
      await ui.openListed(o,t,people.assignee.login,'Completed');
    }
    const event = await ui.history(o.task,t.note,people.assignee.login);
    if (first) o.event = event; else need(o.event === event);
  });
  oracle(o,b);
  await use('owner', async ui=>{
    await ui.openListed(o,t,people.assignee.login,'Completed');
    need(await ui.history(o.task,t.note,people.assignee.login) === o.event);
  });
  return o; // Private original witness only; does NOT establish either negative view.
}

// Strict candidate accessible names for the self-hosted interface. Never fall back
// to a REST client or owner acting as the assignee if the selected UI differs.
async function visible(l) { await l.waitFor({state:'visible'}); need(await l.count() === 1); }
function taskUI(p, who) {
  need(new URL(p.url()).origin === APP);
  const role = (r,name,root=p)=>root.getByRole(r,{name,exact:true});
  const click = (r,name,root=p)=>role(r,name,root).click();
  const fill = (name,value)=>role('textbox',name).fill(value);
  const exact = (s,root=p)=>root.getByText(s,{exact:true});
  const open = async (name,type,root=p)=>{
    const a = role('link',name,root); await visible(a);
    const href = link(new URL(await a.getAttribute('href'), APP).href,type);
    await a.click(); await p.waitForURL(href); return href;
  };
  return {
    async identity(){ await click('button','Account'); const menu=role('menu','Account');
      await visible(exact(who,menu)); await p.keyboard.press('Escape'); await menu.waitFor({state:'hidden'}); },
    async circleCode(){ await click('link','Circle'); const field=role('textbox','Circle code');
      await visible(field); const code=await field.inputValue(); need(/^[A-Za-z0-9-]{4,64}$/.test(code)); return code; },
    async requestMembership(code){ await click('link','Circle'); await fill('Circle code',code); await click('button','Request to join');
      await visible(exact('Request pending')); },
    async approve(name){ await click('link','Circle'); const row=role('list','Pending requests').getByRole('listitem').filter({has:exact(name)});
      await click('button','Approve',row); await visible(exact(name,role('list','Members'))); },
    async createList(name){ await click('link','Lists'); await click('button','New list'); await fill('List name',name);
      await click('button','Save'); return open(name,'list'); },
    async createTask(t){ await click('button','New task'); await fill('Task name',t.task); await fill('Description',t.description);
      await click('button','Save'); return open(t.task,'task'); },
    async assign(name){ await click('button','Edit task'); await click('combobox','Assignee'); await click('option',name);
      await click('button','Save'); await visible(exact(name,role('group','Assignee'))); },
    async openListed(o,t,assignee,filter){ await click('link','Lists'); need(await open(t.list,'list') === o.list);
      await visible(role('heading',t.list)); const tab=role('tab',filter); await tab.click();
      const panel=role('tabpanel',filter); await visible(panel); need(await tab.getAttribute('aria-selected')==='true');
      need(await open(t.task,'task',panel) === o.task);
      await visible(role('heading',t.task)); await visible(exact(t.description));
      await visible(exact(assignee,role('group','Assignee'))); },
    async complete(note){ await click('button','Complete task'); await fill('Completion note',note); await click('button','Confirm completion'); },
    async history(task,note,user){
      const path=APP+'/api/v1/chores/'+link(task,'task').split('/').pop()+'/history';
      const [response] = await Promise.all([p.waitForResponse(r=>r.url() === path && r.request().method() === 'GET' &&
        r.frame() === p.mainFrame() && ['fetch','xhr'].includes(r.request().resourceType())),click('tab','History')]);
      need(response.status()===200); const data=(await response.json()).res; need(Array.isArray(data));
      const matches=data.filter(x=>x.notes===note); need(matches.length===1 && Number.isSafeInteger(matches[0].id) && matches[0].id>0);
      const row=role('list','History').getByRole('listitem').filter({has:exact(note)}); await visible(row);
      await visible(exact(user,role('group','Completed by',row)));
      return matches[0].id;
    }
  };
}
// Candidate writes are exact and single-use. Unexpected autosave, helper POST,
// or a different deployed API shape stops the phase instead of broadening it.
function writeFence(role){
  let pending=null;
  function arm(action,task){
    need(!pending);
    const chore = ['assign-task','complete-task'].includes(action) ?
      '/api/v1/chores/'+link(task,'task').split('/').pop() : null;
    const entry = {'request-membership':['assignee','POST','/api/v1/circles/join'],
      'approve-assignee':['owner','POST','/api/v1/circles/members/approve'],
      'create-list':['owner','POST','/api/v1/lists/'], 'create-task':['owner','POST','/api/v1/chores/'],
      'assign-task':['owner','PUT',chore], 'complete-task':['assignee','POST',chore+'/do']}[action];
    need(entry && entry[0]===role); pending=entry;
  }
  function consume(url,method){
    if(!pending || method!==pending[1] || url!==APP+pending[2]) return false;
    pending=null; return true;
  }
  return {arm,consume,done:()=>need(!pending)};
}
async function assignedBrowserPhase(input,withAuthenticatedPage) {
  const used=new Set(), first=input.phase==='install'; let active=null;
  if(first) need(typeof input.intent==='function');
  const intent=first ? async(action,task)=>{ need(active); await input.intent(action); active.arm(action,task); } : input.intent;
  return assignedPhase({...input,intent,use:(r,fn)=>withAuthenticatedPage(r,async (p,bind)=>{
    need(!used.has(p.context()) && p.context().pages().length===1); used.add(p.context());
    // In addition to the transport's per-hop policy. This guard is installed
    // AFTER original issuer/native sign-in; a UI background write is a failure
    // even if the app ignores the network error. Never override an outer guard.
    need(!active); const fence=writeFence(r); active=fence; let refused=false;
    bind((u,m,type,main)=>{
      const ok=!refused && u.origin===APP && main && !u.username && !u.password &&
        (first ? installRead(u,m) || ['XHR','Fetch'].includes(type) && fence.consume(u.href,m) : recoveryRead(u.href,m,input.original));
      if(!ok && !['GET','HEAD'].includes(m)) refused=true;
      return ok;
    });
    try {
      const ui=taskUI(p,input.people[r].login); await ui.identity(); const value=await fn(ui);
      need(!refused); fence.done(); return value;
    } finally { active=null; }
  })});
}
function installRead(u,m){
  if(!['GET','HEAD'].includes(m) || u.origin!==APP || u.search || u.hash)return false;
  return ['/','/circle','/lists','/chores','/api/v1/lists/','/api/v1/chores/',
    '/api/v1/circles/','/api/v1/circles/members','/api/v1/users/profile'].includes(u.pathname) ||
    /^\/(?:chores?|lists)\/[1-9][0-9]*$/.test(u.pathname) ||
    /^\/api\/v1\/(?:chores|lists)\/[1-9][0-9]*$/.test(u.pathname) ||
    /^\/api\/v1\/chores\/[1-9][0-9]*\/history$/.test(u.pathname) ||
    /^\/assets\/[a-zA-Z0-9_.-]+\.(?:css|js|woff2|svg|png)$/.test(u.pathname);
}
function recoveryRead(raw,method,original){
  const u=new URL(raw);
  if(u.origin!==APP || u.username || u.password || u.search || u.hash || !['GET','HEAD'].includes(method)) return false;
  const list=link(original.list,'list'), task=link(original.task,'task');
  const listAPI='/api/v1/lists/'+list.split('/').pop(), taskAPI='/api/v1/chores/'+task.split('/').pop();
  return [list,task].includes(u.href) || ['/','/lists','/chores','/api/v1/lists/','/api/v1/chores/',
    '/api/v1/users/profile',listAPI,taskAPI,taskAPI+'/history'].includes(u.pathname) ||
    /^\/assets\/[a-zA-Z0-9_.-]+\.(?:css|js|woff2|svg|png)$/.test(u.pathname);
}
module.exports={assignedBrowserPhase, assignedPhase, recoveryRead, taskUI, writeFence, text, binding, oracle};
