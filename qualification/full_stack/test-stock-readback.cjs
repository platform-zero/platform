'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const os=require('node:os');
const path=require('node:path');
const {rootShares,soleReadOnlyShare,soleEditorShare}=require('../journeys/seafile/share-readback.cjs');
const {exportPath,readDraftExport,draftUID}=require('../journeys/sogo/draft-export.cjs');

async function main(){
  const {resourcePath}=require('../journeys/grafana/readback.cjs');
  assert.equal(resourcePath('scrapes-0123456789ab'),'/apis/dashboard.grafana.app/v1beta1/namespaces/default/dashboards/scrapes-0123456789ab');
  assert.throws(()=>resourcePath('../other'));
  const files='https://files.p0.home.arpa';
  const id='8902a600-ef48-4fd8-9097-dcc26d6c0534';
  const library=files+'/library/'+id+'/Private%20notes/';
  const matches=rootShares(files,library);
  const endpoint=files+'/api2/repos/'+id+'/dir/shared_items/';
  const response=(url,method='GET')=>({url:()=>url,request:()=>({method:()=>method})});
  assert(matches(response(endpoint+'?p=%2F&share_type=user')));
  assert(matches(response(endpoint+'?p=%2F','PUT')));
  assert(!matches(response(endpoint+'?p=%2F','POST')));
  assert(!matches(response(endpoint+'?p=%2F&share_type=user','PUT')));
  for(const wrong of ['?p=%2Felsewhere&share_type=user','?p=%2F&share_type=group','?p=%2F&p=%2F&share_type=user']) assert(!matches(response(endpoint+wrong)));
  assert(!matches(response(endpoint.replace(id,'5'+id.slice(1))+'?p=%2F&share_type=user')));
  assert(!matches(response(endpoint.replace('files.p0','auth.p0')+'?p=%2F&share_type=user')));
  const user={name:'filesreader@p0.home.arpa',nickname:'Read-only reviewer'};
  const removal=endpoint+'?p=%2F&share_type=user&username='+encodeURIComponent(user.name);
  assert(matches(response(removal,'DELETE'),user.name));
  assert(!matches(response(removal,'DELETE')));
  assert(!matches(response(removal,'DELETE'),'wrong'));
  for(const url of [removal+'&username=wrong',removal.replace('user&','group&'),removal.replace('%2F','%2Fchild'),
                    removal.replace(id,'5'+id.slice(1)),removal.replace('files.p0','auth.p0')]){
    assert(!matches(response(url,'DELETE'),user.name));
  }
  const row={user_info:user,permission:'r',share_type:'user',is_admin:false};
  assert.equal(soleReadOnlyShare([row],user.name),user.nickname);
  const editor={...row,permission:'rw'};
  assert.equal(soleEditorShare([editor],user.name),user.nickname);
  for(const bad of [[],[row],[editor,editor],[{...editor,is_admin:true}],[{...editor,share_type:'group'}]])
    assert.throws(()=>soleEditorShare(bad,user.name));
  assert.throws(()=>soleEditorShare([editor],'other@p0.home.arpa'));
  for(const bad of [[],[row,row],[{...row,permission:'rw'}],[{...row,user_info:{...user,name:'phone'+user.name}}]]) {
    assert.throws(()=>soleReadOnlyShare(bad,user.name));
  }
  const origin='https://groupware.p0.home.arpa';
  const prefix='/SOGo/so/groupwriter/Mail/0/folderDrafts/314/';
  const view=origin+prefix+'view?_nonce=ignored#router-state';
  const downloaded=origin+prefix+'export?_nonce=discarded';
  assert.equal(exportPath(view,downloaded,origin),prefix+'export');
  for(const uid of ['314',314]) assert.equal(draftUID(view,origin,uid),'314');
  for(const uid of ['0314',315,0,'-1',[],null,4294967296]) assert.throws(()=>draftUID(view,origin,uid));
  assert.throws(()=>exportPath(view,downloaded.replace('314','315'),origin));
  assert.throws(()=>exportPath(view,downloaded.replace('export','view'),origin));
  for(const invalid of [view.replace('groupwriter','groupvisitor'),view.replace('folderDrafts','folderINBOX'),view.replace('https:', 'http:'),view.replace('314','not-a-number')]) {
    assert.throws(()=>exportPath(invalid,downloaded,origin));
    assert.throws(()=>draftUID(invalid,origin,314));
  }
  const scratch=await fs.mkdtemp(path.join(os.tmpdir(),'p0-draft-check-'));
  try {
    const p={url:()=>origin+'/SOGo/so/groupwriter/Mail/view',evaluate:async(callback,args)=>{
      assert.deepEqual(args,{resource:prefix+'export',origin});
      // No network; emulate only the native response for the fixed request.
      const original=global.fetch, savedDocument=global.document;
      global.document={cookie:'XSRF-TOKEN=synthetic%3Dvalue; unrelated=ignored'};
      global.fetch=async (target,options)=>{
        assert.equal(target,prefix+'export');
        assert.deepEqual(options,{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
          headers:{Accept:'message/rfc822','X-XSRF-TOKEN':'synthetic=value'}});
        const r=new Response('fixture MIME');
        Object.defineProperty(r,'url',{value:origin+target}); return r;
      };
      try {return await callback(args);} finally {global.fetch=original;global.document=savedDocument;}
    }};
    for (const reject of [false,true]) {
      const check=async filename=>{
        assert.equal(await fs.readFile(filename,'utf8'),'fixture MIME');
        assert.equal((await fs.stat(filename)).mode&0o777,0o600);
        if(reject)throw Error('synthetic MIME mismatch');
      };
      const stages=[];
      const read=()=>readDraftExport(p,view,downloaded,origin,scratch,check,s=>stages.push(s));
      if(reject)await assert.rejects(read(),/synthetic MIME mismatch/);
      else await read();
      assert.deepEqual(stages,['native draft export request','native draft MIME verification']);
      assert.deepEqual(await fs.readdir(scratch),[]);
    }
  } finally { await fs.rm(scratch,{recursive:true,force:true}); }
}
main().catch(err=>{console.error(err);process.exitCode=1;});
