'use strict';
// Hub worker UI + independent read-only home bytes. Never runs notebook code on readback.
const {createHash} = require('node:crypto');
const {need} = require('./guest_multi_origin.cjs');
const origin = 'https://notebooks.p0.home.arpa', code = 'print(sum(range(11)))';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
function paths(name) {
  need(typeof name === 'string' && /^p0v3-[a-f0-9]{24}\.ipynb$/.test(name));
  return {tree:origin+'/user/alice/lab/tree/'+name, contents:origin+'/user/alice/api/contents/'+name};
}
function cell(doc) {
  need(doc?.nbformat === 4 && Array.isArray(doc.cells) && doc.cells.length === 1);
  const c = doc.cells[0], join = s => Array.isArray(s) && s.every(x=>typeof x==='string') ? s.join('') : s;
  need(c.cell_type==='code' && typeof c.id==='string' && /^[\w-]{8,128}$/.test(c.id) && join(c.source)===code &&
    Number.isSafeInteger(c.execution_count) && c.execution_count>0 && Array.isArray(c.outputs) && c.outputs.length===1);
  const out=c.outputs[0]; need(out.output_type==='stream' && out.name==='stdout' && join(out.text)==='55\n');
  return {id:c.id,count:c.execution_count};
}
function native(raw, expected) {
  need(Buffer.isBuffer(raw) && raw.length>=64 && raw.length<=1048576);
  const c=cell(JSON.parse(raw.toString('utf8'))); need(c.id===expected.id && c.count===expected.count);
  return digest(raw);
}
async function selected(page,name) {
  const tab=page.getByRole('tab',{name,exact:true,selected:true}); await tab.waitFor();
  const id=await tab.getAttribute('aria-controls'); need(id && /^[\w-]+$/.test(id) && page.url()===paths(name).tree);
  const nb=page.locator(`.jp-NotebookPanel[id="${id}"] .jp-Notebook`), c=nb.locator('.jp-CodeCell');
  await c.waitFor(); need(await nb.locator('.jp-Cell').count()===1); return c;
}
async function stdout(c) {
  const out=c.locator('.jp-OutputArea-output'), stream=c.locator('.jp-OutputArea-output[data-mime-type="application/vnd.jupyter.stdout"] pre');
  await stream.waitFor(); need(await out.count()===1 && ['55','55\n'].includes(await stream.innerText()));
}
async function create(page,name,claim,createdPath) {
  const {contents}=paths(name);
  need(new URL(page.url()).origin===origin && new URL(page.url()).pathname==='/user/alice/lab');
  const root=origin+'/user/alice/api/contents';
  const launcher=page.locator('.jp-Launcher-section').filter({has:page.getByText('Notebook',{exact:true})});
  await claim('create'); const [fresh]=await Promise.all([page.waitForResponse(r=>r.url()===root && r.request().method()==='POST' && !r.request().redirectedFrom() && r.request().frame()===page.mainFrame()).then(async r=>{
    const m=await r.json();need(r.status()===201 && m.type==='notebook' && m.path===m.name && /^Untitled\d*\.ipynb$/.test(m.name));
    createdPath(m.name);return m;
  }),launcher.getByText(/^Python 3(?: \(ipykernel\))?$/).click()]);
  await page.getByRole('tab',{name:fresh.name,exact:true,selected:true}).waitFor();
  need(page.url()===origin+'/user/alice/lab/tree/'+fresh.name);
  await page.locator('.jp-Notebook').waitFor(); await page.getByText('File',{exact:true}).first().click();
  await page.getByText(/^Rename Notebook/).click(); const dialog=page.getByRole('dialog');
  await dialog.getByRole('textbox').fill(name); await claim('rename'); await dialog.getByRole('button',{name:'Rename',exact:true}).click();
  const c=await selected(page,name); await claim('execute');
  await c.locator('.cm-content[contenteditable="true"]').fill(code); await page.keyboard.press('Control+Enter'); await stdout(c);
  const write=r=>r.frame()===page.mainFrame() && r.method()==='PUT' && r.url()===contents && !r.redirectedFrom();
  await claim('save'); const [req,res]=await Promise.all([page.waitForRequest(write),page.waitForResponse(r=>write(r.request())),page.keyboard.press('Control+s')]);
  need(res.request()===req && res.status()===200); const model=await res.json();
  need(model.type==='notebook' && model.name===name && model.path===name); return cell(req.postDataJSON().content);
}
async function read(page,name,expected) {
  const {tree,contents}=paths(name);
  const [r,nav]=await Promise.all([page.waitForResponse(r=>r.request().frame()===page.mainFrame() &&
    r.request().method()==='GET' && r.url().split('?')[0]===contents),page.goto(tree)]);
  need(nav?.status()===200 && nav.url()===tree && r.status()===200); const m=await r.json();
  need(m.name===name && m.path===name && m.type==='notebook'); const original=cell(m.content);
  need(original.id===expected.id && original.count===expected.count); const c=await selected(page,name); await stdout(c);
  const src=c.locator('.cm-content'), prompt=c.locator('.jp-InputArea-prompt');
  need(await src.isVisible() && await src.innerText()===code && await prompt.isVisible() && (await prompt.innerText()).trim()===`[${expected.count}]:`);
}
module.exports={origin,code,paths,digest,cell,native,create,read};
