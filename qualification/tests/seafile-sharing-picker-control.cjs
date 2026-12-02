'use strict';
// Local DOM control, not a service witness. Run in an empty net namespace with
// private /tmp, non-root UID, and the trusted Playwright/Chromium pair.
const assert=require('node:assert/strict'),fs=require('node:fs');
const {finishRecipient}=require('../runners/guest_seafile_ui.cjs');
async function main(){
  assert.notEqual(process.getuid(),0);
  assert.deepEqual(fs.readFileSync('/proc/net/dev','utf8').trim().split('\n').slice(2).map(s=>s.split(':')[0].trim()),['lo']);
  const browser=await require(process.argv[2]).chromium.launch({executablePath:process.argv[3],chromiumSandbox:true});
  try {
    const p=await browser.newPage(); p.setDefaultTimeout(2500); await p.route('**/*',route=>route.abort());
    const screen=`<div role="dialog" id="modal"><div id="panel"><table><thead><tr><th>User</th><th>Permission</th></tr></thead><tbody><tr><td>Reader</td><td>Read-Write</td></tr></tbody></table>
      <div id="user-select" role="button" aria-expanded="true"><span class="user-name">Reader</span></div>
      <div class="user-select-popover"><input autofocus></div></div></div><script>
      const modal=document.querySelector('#modal'), picker=document.querySelector('#user-select'),pop=document.querySelector('.user-select-popover');
      const close=()=>{pop.hidden=true;picker.setAttribute('aria-expanded','false');};
      document.addEventListener('keydown',e=>{if(e.key==='Escape'){e.preventDefault();e.stopPropagation();close();}},true);
      modal.addEventListener('keyup',e=>{if(e.key==='Escape') modal.hidden=true;});
      modal.addEventListener('click',e=>{if(e.target.tagName==='TH')close();});
      </script>`;
    await p.setContent(screen); await p.locator('#user-select').evaluate(e=>{e.tabIndex=0;e.focus();});
    await p.keyboard.press('Escape'); assert.ok(!await p.locator('#panel').isVisible());
    await p.goto('about:blank'); await p.setContent(screen);
    const panel=p.locator('#panel'),pop=p.locator('.user-select-popover');
    await assert.rejects(()=>finishRecipient(panel,pop,'Another person'));
    assert.ok(await pop.isVisible()); await finishRecipient(panel,pop,'Reader');
    assert.ok(await panel.isVisible() && !await pop.isVisible());
    console.log('PASS: recipient preserved, only picker closed; synthetic UI, not an appliance result');
  } finally {await browser.close();}
}
main().catch(e=>{console.error('Seafile recipient picker control failed:',(e.stack||'').match(/(?:seafile-sharing-picker-control|guest_seafile_ui)\.cjs:\d+/g)||[]);process.exitCode=1;});
