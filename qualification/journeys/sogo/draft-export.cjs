'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const {fixture}=require('../../journey_core/fixtures.cjs');
const {owner}=fixture('sogo','drafts');
assert(/^[a-z][a-z0-9]+$/.test(owner));
const mailboxRoot=`/SOGo/so/${owner}/`;
const draft=new RegExp(`^(${mailboxRoot}Mail/0/folderDrafts/[1-9][0-9]{0,18}/)(view|export)$`);
function matchesDraft(url,origin,action){
  return url.origin===origin&&!url.username&&!url.password&&draft.exec(url.pathname)?.[2]===action;
}

function draftPath(address, origin, action) {
  const url = new URL(address);
  assert.equal(url.origin, origin);
  assert.equal(url.protocol, 'https:');
  assert(!url.username && !url.password);
  const match = draft.exec(url.pathname);
  assert(match && match[2] === action, 'expected an observed native draft resource');
  return match[1];
}

function draftUID(view, origin, saved) {
  assert(typeof saved==='string'||Number.isInteger(saved));
  const uid=String(saved);
  assert(/^[1-9][0-9]{0,9}$/.test(uid)&&Number(uid)<2**32);
  assert(draftPath(view,origin,'view')===`${mailboxRoot}Mail/0/folderDrafts/${uid}/`,
    'draft did not match the native save');
  return uid;
}

function exportPath(view, downloaded, origin) {
  const resource = draftPath(downloaded, origin, 'export');
  assert.equal(draftPath(view, origin, 'view'), resource, 'stock export must identify the exact viewed draft');
  // Never carry query strings, router state, or authentication parameters.
  return resource+'export';
}

async function readDraftExport(page, view, downloaded, origin, scratch, check, checkpoint=()=>{}) {
  checkpoint('native draft export request');
  assert.equal(new URL(page.url()).origin, origin);
  const resource = exportPath(view, downloaded, origin);
  const bytes = await page.evaluate(async ({resource, origin}) => {
    // Match the shipped Resource.download XHR. Angular's same-origin XSRF
    // cookie stays in this browser context and never crosses the harness wire.
    const cookie = document.cookie.split(';').map(item=>item.trim()).filter(item=>item.startsWith('XSRF-TOKEN='));
    if (cookie.length !== 1 || cookie[0].length > 4096) throw Error('native draft XSRF cookie unavailable');
    const csrf = decodeURIComponent(cookie[0].slice('XSRF-TOKEN='.length));
    if (!csrf) throw Error('native draft XSRF cookie empty');
    const response = await fetch(resource, {method:'POST', credentials:'same-origin', cache:'no-store', redirect:'error',
      headers:{Accept:'message/rfc822','X-XSRF-TOKEN':csrf}});
    if (response.status !== 200 || response.url !== origin+resource || !response.body) {
      throw Error('native draft export refused');
    }
    const reader = response.body.getReader();
    const chunks = []; let size = 0;
    try {
      for (;;) {
        const {done,value} = await reader.read();
        if (done) break;
        size += value.length;
        if (size > 65536) throw Error('unexpected draft export size');
        chunks.push(value);
      }
    } finally { await reader.cancel(); }
    const buffer = new Uint8Array(size); let offset = 0;
    for (const chunk of chunks) { buffer.set(chunk,offset); offset += chunk.length; }
    return Array.from(buffer);
  }, {resource,origin});
  assert(Array.isArray(bytes) && bytes.length > 0 && bytes.length <= 65536);
  checkpoint('native draft MIME verification');
  const work = await fs.mkdtemp(path.join(scratch, 'draft-export-'));
  try {
    const filename = path.join(work, 'message.eml');
    await fs.writeFile(filename, Buffer.from(bytes), {flag:'wx',mode:0o600});
    await check(filename);
  } finally { await fs.rm(work,{recursive:true,force:true}); }
}

module.exports = {exportPath,readDraftExport,mailboxRoot,matchesDraft,draftUID};
