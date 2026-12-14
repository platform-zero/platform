'use strict';
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {readFile}=require('node:fs/promises');
const {files,downloadFile}=require('./browser.cjs');
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');

// Read the selected library row through Files, not the editor or its cached DOM.
// A document parser may inspect the temporary download but never retains it.
async function readDownload(page,filename,inspect=()=>undefined){
  assert.equal(new URL(page.url()).origin,files);
  assert(typeof filename==='string'&&filename.length>0&&!/[/\\\0]/.test(filename));
  const download=await downloadFile(page,filename);
  try{
    const path=await download.path();
    const bytes=await readFile(path);
    return {digest:hash(bytes),observation:await inspect(path,bytes)};
  }finally{await download.delete();}
}
async function verifyFile(page,filename,expected){
  assert(Buffer.isBuffer(expected)||/^[a-f0-9]{64}$/.test(expected));
  const {digest}=await readDownload(page,filename,(_,bytes)=>{
    if(Buffer.isBuffer(expected))assert(bytes.equals(expected),'downloaded bytes changed');
  });
  assert(digest===(Buffer.isBuffer(expected)?hash(expected):expected),'unexpected file digest');
  return digest;
}
module.exports={verifyFile,readDownload,hash};
