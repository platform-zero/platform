'use strict';
// Only the disposable scoped board roster. The CLI receives a board-user key, never the owner's session.
const assert = require('node:assert/strict');
const {randomUUID} = require('node:crypto');
const local=require('./native.cjs')('planka');
const {launch,origin} = require('../../qualification/journey_core/browser.cjs');
const {login} = require('../../qualification/journeys/planka/sso.cjs');
const {readCard} = require('../../qualification/journeys/planka/readback.cjs');
const app = origin('planka');
let stage='admission';
async function main(){
  assert.equal(app,'https://planka.p0.home.arpa');
  assert.equal(process.env.PW_JOURNEY_SITE,'scoped-arpa');
  const b=await launch(app);
  let paired;
  try {
    stage='owner SSO';
    const firstUse={};
    const owner=await login(b,'owner',{firstUse});
    if(process.env.PW_WORKPLACE_OWNER==='enroll'){
      assert.equal(process.env.PW_BOARD_LANES,'paired-disposable');
      const {password,secret,lastCode}=firstUse;
      assert(password&&secret&&lastCode);
      require('node:fs').writeFileSync(require('node:path').join(process.env.PW_SITE,'owner-return'),
        JSON.stringify({password,secret,lastCode}),{mode:0o600,flag:'wx'});
    }
    const setup=async (url,body,method)=>owner.p.evaluate(async({url,body,method})=>{
      const auth=document.cookie.split('; ').find(c=>c.startsWith('accessToken='));
      if(!auth) throw Error('no administrative session');
      const r=await fetch('/api'+url,{method,headers:{'Content-Type':'application/json',
        Authorization:'Bearer '+decodeURIComponent(auth.slice(12))},body:body?JSON.stringify(body):undefined,redirect:'error'});
      if(!r.ok)throw Error('setup refused');
      return r.json();
    },{url,body,method:method||(body?'POST':'GET')});
    const admin=(await setup('/users/me')).item;
    assert.equal(admin.role,'admin');
    stage='application principals';
    const users=(await setup('/users')).items;
    function member(username){
      const found=users.filter(u=>u.username===username && u.role==='boardUser');
      assert.equal(found.length,1); assert.match(found[0].id,/^\d+$/); return found[0];
    }
    if(process.env.PW_BOARD_LANES)paired=await require('./board-link.cjs')(setup);
    const {editor,outside,native}=paired??{editor:member('boardeditor'),outside:member('boardoutsider'),native:local};
    const viewer=member('boardviewer');
    const issue=async u=>{
      const response=await setup(`/users/${u.id}/api-key`,null,'POST');
      assert.equal(response.item.id,u.id);assert.equal(typeof response.included.apiKey,'string');
      paired?.issued(u,response.included.apiKey);
      return response.included.apiKey;
    };
    stage='independent key issuance';
    const token=await issue(editor), outsider=await issue(outside);
    const suffix=randomUUID().slice(0,8), title='Native review '+suffix, comment='Checked by native client '+suffix;
    stage='private board';
    const project=(await setup('/projects',{type:'private',name:'Research '+suffix})).item;
    const board=(await setup(`/projects/${project.id}/boards`,{name:'Review '+suffix,position:65536})).item;
    const lists=[];
    for(const name of ['Inbox','Reviewed']) lists.push((await setup(`/boards/${board.id}/lists`,{name,type:'active',position:(lists.length+1)*65536})).item);
    const grant=async(u,role)=>(await setup(`/boards/${board.id}/board-memberships`,{role,userId:u.id})).item;
    const membership=await grant(editor,'editor');await grant(viewer,'viewer');
    stage='owner creates card';
    const card=(await setup(`/lists/${lists[0].id}/cards`,{name:title,type:'project',position:65536})).item;
    if(paired){
      stage='owner assigns lane';
      const assigned=(await setup(`/cards/${card.id}/card-memberships`,{userId:editor.id})).item;
      assert.equal(assigned.userId,editor.id);assert.equal(assigned.cardId,card.id);
    }
    stage='native read';
    const read=await native(token,'show',card.id);assert.equal(read.result?.item?.name,title);
    stage='outsider denial';
    const denied=await native(outsider,'show',card.id);assert([403,404].includes(denied.status));
    stage='comment attribution';
    const added=await native(token,'comment',card.id,comment);assert.equal(added.result?.item?.userId,editor.id);
    stage='native move';
    const moved=await native(token,'move',card.id,lists[1].id,'--position','65536');
    assert.equal(moved.result?.item?.listId,lists[1].id);
    stage='independent browser';
    const reader=await login(b,'member-b');
    assert.equal((await reader.api('/users/me')).item.id,viewer.id);
    await readCard(reader,{boardId:board.id,listId:lists[1].id,cardId:card.id,title,comment});
    const stored=(await setup(`/cards/${card.id}/comments`)).items.filter(c=>c.text===comment);
    assert.equal(stored.length,1);assert.equal(stored[0].userId,editor.id);
    await require('../../qualification/journey_core/review.cjs')(reader.p,app);
    stage='key rotation';
    const replacement=await issue(editor);assert.notEqual(token,replacement);
    assert.equal((await native(token,'show',card.id)).status,401);
    assert.equal((await native(replacement,'show',card.id)).result?.item?.id,card.id);
    stage='membership removal';
    await setup(`/board-memberships/${membership.id}`,null,'DELETE');
    const revoked=await native(replacement,'show',card.id);assert([403,404].includes(revoked.status));
    console.log(JSON.stringify({journey:paired?'planka.lane-handoff':'planka.native-handoff',browserReadback:true,attributed:true,rotated:true,excluded:denied.status,revoked:revoked.status}));
  } finally {paired?.close();await b.close();}
}
main().catch(()=>{console.error('PLANKA native diagnostic failed:',stage);process.exitCode=1;});
