'use strict';
// Offline contract check. No application, database, credentials or media required.
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const { readFileSync } = require('node:fs');
const vm = require('node:vm');
const src = readFileSync(require.resolve('../../compiler/src/main/resources/runtime/planka-commission-oidc.js'), 'utf8');
const marker = '\nconst PROJECT_LEAD = false;\n';
assert.equal(src.split(marker).length, 2);
function load(full) {
  const mod = { exports: {} };
  vm.runInNewContext(full ? src.replace(marker, '\nconst PROJECT_LEAD = true;\n') : src, {module: mod, require});
  return mod.exports.validate;
}
const base = ['boardeditor', 'boardviewer', 'boardoutsider'];
const make = names => ({owner: {email: 'labowner@p0.invalid', subject: randomUUID()},
  people: names.map(username => ({username, subject: randomUUID()}))});
for (const full of [false, true]) {
  const validate = load(full), names = full ? [...base, 'boardlead'] : base;
  const {people} = validate(make(names));
  assert.equal(people.length, names.length);
  for (const p of people) assert.equal(p.role, p.username === 'boardlead' ? 'projectOwner' : 'boardUser');
  if (full) assert.throws(() => validate(make([]))); else assert.equal(validate(make([])).people.length, 0);
  assert.throws(() => validate(make(full ? base : [...base, 'boardlead'])));
  for (const corrupt of [
    r => r.people.push({username: 'extra', subject: randomUUID()}),
    r => { r.people[0].subject = r.owner.subject; },
    r => { r.people[0].subject = r.people[1].subject; },
    r => { r.people[0].username = r.people[1].username; },
    r => { r.people[0].username = 'labowner'; },
    r => { r.owner.email = r.people[0].username + '@p0.invalid'; },
    r => { r.people[0].role = 'admin'; },
    r => r.people.pop(),
  ]) { const r = make(names); corrupt(r); assert.throws(() => validate(r)); }
}
console.log('PLANKA scoped and full commissioning roster contracts checked offline');
