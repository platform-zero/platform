'use strict';
// Internal phase body, not a CLI or a source of v2 receipts. The outer transport
// must supply fresh TLS-admitted contexts, original actor custody and the
// INSTALL oracle. Never accept an operator session, cookies, or a page URL.
const {signIn} = require('./guest_wikijs_login.cjs');
const content = require('./guest_wikijs_content.cjs');
async function wikiPhase({phase, withPage, custody, journal, originalPin}) {
  const first = phase === 'install';
  if (!(first ? originalPin == null && typeof journal === 'function' :
      ['reboot','restore'].includes(phase) && /^[a-f0-9]{64}$/.test(originalPin) && journal == null)) throw Error('wiki-phase-inputs');
  const contexts = new Set();
  function actor(role, fn) {
    return withPage(role, async page => {
      const ctx = page.context();
      if (contexts.has(ctx) || ctx.pages().length !== 1 || (await ctx.cookies()).length) throw Error('not-a-fresh-actor');
      contexts.add(ctx);
      if (role !== 'anonymous') {
        const status = await signIn(page, role, phase, custody, journal);
        if (status !== (role === 'nonmember' ? 'wiki-admission-denied' : 'wiki-member-session')) throw Error('wiki-actor-binding');
      }
      return fn(page);
    });
  }
  const pin = await actor('member-a', async a => {
    await content.home(a, first ? journal : null, label=>custody.observe?.('member-a',label));
    if (first) await content.publish(a, journal);
    const bPin = await actor('member-b', async b => {
      if (first) await content.improve(b, journal);
      return content.readHistory(b,'wikieditora','wikieditorb');
    });
    const aPin = await content.readHistory(a,'wikieditora','wikieditorb');
    if (aPin !== bPin || (!first && aPin !== originalPin)) throw Error('original-handbook-not-recovered');
    return aPin;
  });
  for (const role of ['nonmember','anonymous']) await actor(role, page=>content.denied(page, label=>custody.observe?.(role,label)));
  if (contexts.size !== 4) throw Error('wrong-actor-count');
  return pin;
}
module.exports = {wikiPhase};
