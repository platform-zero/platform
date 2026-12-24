'use strict';
const assert=require('node:assert/strict');
const uuid='[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}';
const libraryPath=new RegExp(`^/library/(${uuid})/[^/]+/$`);
const sharesPath=new RegExp(`^/api2/repos/(${uuid})/dir/shared_items/$`);

function libraryId(origin, library) {
  const page=new URL(library); assert.equal(page.origin,origin);
  const repo=libraryPath.exec(page.pathname)?.[1]; assert(repo,'expected the stock private library route');
  return repo;
}

function rootShares(origin, library) {
  const repo=libraryId(origin,library);
  return (response,recipient) => {
    const url=new URL(response.url());
    const type=url.searchParams.getAll('share_type');
    const method=response.request().method();
    return url.origin===origin && sharesPath.exec(url.pathname)?.[1]===repo &&
      url.searchParams.getAll('p').join('\0')==='/' &&
      ((method==='PUT' && type.length===0) || (method==='GET' && type.join('\0')==='user') ||
       (method==='DELETE' && type.join('\0')==='user' && typeof recipient==='string' && recipient.length>0 &&
        url.searchParams.size===3 && url.searchParams.get('username')===recipient));
  };
}

function soleReadOnlyShare(rows,recipient){return soleShare(rows,recipient,'r');}
function soleEditorShare(rows,recipient){return soleShare(rows,recipient,'rw');}
function soleShare(rows, recipient, permission) {
  assert(Array.isArray(rows) && rows.length===1,'expected one persisted native grant');
  const [row]=rows;
  assert.equal(row.share_type,'user','expected a native user grant');
  assert.equal(row.permission,permission,'native grant permission mismatch');
  assert.notEqual(row.is_admin,true,'unexpected native admin grant');
  const user=row.user_info;
  assert(user && (user.name===recipient || user.contact_email===recipient),'native grant names a different recipient');
  assert(typeof user.name==='string' && user.name.length>0 && user.name.length<=128);
  assert(typeof user.nickname==='string' && user.nickname.trim() && user.nickname.length<=128);
  return user.nickname;
}

module.exports={libraryId,rootShares,soleReadOnlyShare,soleEditorShare};
