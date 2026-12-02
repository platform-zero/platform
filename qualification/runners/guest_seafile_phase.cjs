'use strict';
// Lane-local entry for the pinned host transport. No CLI accepting existing
// sites, actor sessions, storageState, generic commands or app origin overrides.
const {randomBytes} = require('node:crypto');
const {fresh, need} = require('./guest_multi_origin.cjs');
const C = require('./guest_seafile_contract.cjs');
const ui = require('./guest_seafile_ui.cjs');
const origins = Object.freeze([C.AUTH,C.EDGE,C.FILES]);

async function runSeafile({browser, phase, site, actors, custody, journal, original}) {
  let stage = 'seafile-admission';
  try {
    const binding = C.input({phase, actors, site, original, journal});
    need(typeof custody === 'function' && browser.contexts().length === 0);
    const first = phase === 'install';
    let repo = original?.repo, note, observed;
    for (const role of [...C.roles,'anonymous']) {
      const anonymous = role === 'anonymous';
      const entry = anonymous ? C.item(repo) : C.LOGIN;
      const gate = C.actorGate(role,phase,entry,actors.reader.email);
      if (repo) gate.bind(repo);
      const spend = first && role === 'owner' ? async action => {
        // Exclusive, fsynced and acknowledged by the host *before* a write can
        // leave Chromium. Never repeat an action after a lost acknowledgement.
        await journal(action); gate.arm(action);
      } : null;
      stage = 'seafile-' + role + '-session';
      await fresh(browser,origins,C.AUTH,gate.policy,async page=>{
        if (anonymous) {
          await ui.loginScreen(page,entry);
          need(!(await page.content()).includes(note) && !await page.locator('.file-view-content, #login-form').count());
          stage = 'seafile-anonymous-gateway'; await ui.gateway(page,gate,null);
        } else {
          await ui.login(page,gate,role,actors[role],custody,label=>{stage='seafile-'+role+'-'+label;});
          if (role === 'owner') {
            if (first) {
              stage = 'seafile-create';
              repo = await ui.create(page,actors.owner,spend); gate.bind(repo);
              stage = 'seafile-upload';
              note = 'Shift note: '+randomBytes(32).toString('hex');
              await ui.upload(page,gate,repo,note,spend,label=>{stage='seafile-upload-'+label;});
            }
            stage = 'seafile-sharing'; await ui.sharing(page,repo,actors.reader,spend,label=>{stage='seafile-sharing-'+label;});
            stage = 'seafile-owner-read';
            const read = await ui.readFile(page,repo,actors.owner,false);
            observed = {binding, repo, fileUuid:read.fileUuid, sha256:C.digest(read.text)};
            if (first) need(read.text === note);
            else need(observed.fileUuid === original.fileUuid && observed.sha256 === original.sha256);
            note = read.text;
          } else if (role === 'reader') {
            stage = 'seafile-reader-read'; const read = await ui.readFile(page,repo,actors.reader,true);
            need(read.text === note && read.fileUuid === observed.fileUuid);
          } else {
            stage = 'seafile-outsider-denial'; await ui.outsider(page,repo,note,actors.outsider);
          }
        }
        gate.done();
      });
      need(browser.contexts().length === 0);
    }
    // Private return value, not an appliance receipt or printable handoff.
    return {oracle:observed, gateway:'original-subject-login-email-groups', reader:'original-file-read-only', outsider:'signed-in-seahub-refusal',
      anonymous:'untouched-gateway-login'};
  } catch (_) { throw Error(stage); }
}
module.exports = {runSeafile, origins};
