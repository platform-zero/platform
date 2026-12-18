'use strict';
const assert = require('node:assert/strict');
const {tabs} = require('../../../compiler/src/main/resources/runtime/searxng-engines.json');
const term = 'Debian documentation';
const challenge = /captcha|access denied|unusual traffic|verify (?:you|that)|forbidden|security check|something went wrong/i;

function checkConfig(config) {
  assert.equal(config.instance_name, 'Platform Zero web search');
  const expected = Object.entries(tabs).flatMap(([tab, group]) => Object.keys(group).map(name => [name, tab]));
  assert.deepEqual(config.engines.map(e => e.name).sort(), expected.map(([name]) => name).sort());
  for (const [name, tab] of expected) {
    const engine = config.engines.find(e => e.name === name);
    assert.equal(engine.enabled, true);
    assert.deepEqual(engine.categories, [tab]);
  }
  return {configured:expected.length, tabs:Object.keys(tabs).length};
}

// An adapter name alone isn't evidence. Require a fresh encrypted return flight
// from its reviewed authority in this request window, never from a thumbnail.
function witnessed(row, group, before, after, failures) {
  assert(Array.isArray(row.engines) && row.engines.length && row.engines.every(e => Object.hasOwn(group, e)));
  assert(typeof row.url === 'string' && !row.url.includes('example.invalid'));
  return row.engines.filter(e => {
    const host = group[e];
    return !failures.some(([name]) => name === e) && Number.isSafeInteger(before[host]) &&
      Number.isSafeInteger(after[host]) && after[host] - before[host] >= 1024;
  });
}

function summary(hits, minimum) {
  assert(hits.size >= minimum, 'insufficient witnessed hits');
  return {matches:hits.size, engines:[...new Set([...hits.values()].flat())].sort()};
}

// No fixed order, estimated count, or mandatory provider for changing web results.
function witnessedDocuments(rows, before, after, failures = []) {
  assert(Array.isArray(rows) && Array.isArray(failures));
  const hits = new Map();
  for (const row of rows) {
    const sources = witnessed(row, tabs.general, before, after, failures);
    const url = new URL(row.url);
    if (url.protocol !== 'https:' || url.username || url.password || url.port ||
        !/^(?:[a-z0-9-]+\.)*debian\.org$/.test(url.hostname)) continue;
    if (typeof row.title !== 'string' || !row.title.trim() || typeof row.content !== 'string' || row.content.trim().length < 25) continue;
    const text = `${row.title} ${row.content}`;
    if (!/debian/i.test(text) || !/documen|manual|handbook|guide|reference/i.test(text) || challenge.test(text)) continue;
    if (sources.length) hits.set(url.origin + url.pathname, sources);
  }
  return hits;
}

function useful(rows, before, after, failures = []) {
  return summary(witnessedDocuments(rows,before,after,failures),2);
}

function documents(body, before, after) {
  assert.equal(body.query, term);
  assert(Array.isArray(body.unresponsive_engines));
  const hits=witnessedDocuments(body.results,before,after,body.unresponsive_engines);
  return {counts:summary(hits,2), links:[...hits.keys()]};
}

function jsonResults(body, before, after) {
  return documents(body,before,after).counts;
}

// Fixed public terms and small adapter subsets, not free-form query/URL input.
// These are result domains; they never grant the transport any additional access.
const probes = {
  images: ['Eiffel Tower', ['wikicommons.images'], /eiffel/i, ['commons.wikimedia.org']],
  videos: ['Debian', ['media.ccc.de','youtube'], /debian/i, ['media.ccc.de','youtube.com']],
  news: ['Berlin', ['tagesschau','reuters'], /berlin/i, ['tagesschau.de','rbb24.de','reuters.com']],
  map: ['Berlin', ['photon'], /berlin/i, ['openstreetmap.org']],
  music: ['Beethoven', ['deezer','wikicommons.audio'], /beethoven/i, ['deezer.com','commons.wikimedia.org']],
  it: ['Array', ['mdn','microsoft learn'], /array/i, ['developer.mozilla.org','learn.microsoft.com']],
  science: ['solar energy', ['crossref','openalex'], /solar/i, ['doi.org','openalex.org']],
  repos: ['Debian', ['github','gitlab','codeberg'], /debian/i, ['github.com','gitlab.com','codeberg.org']],
  packages: ['markdown', ['crates.io','packagist','pkg.go.dev'], /markdown/i, ['crates.io','packagist.org','pkg.go.dev']],
  books: ['Pride and Prejudice', ['openlibrary','wikisource'], /pride.*prejudice/i, ['openlibrary.org','wikisource.org']],
  dictionaries: ['river', ['wiktionary','etymonline'], /river/i, ['wiktionary.org','etymonline.com']],
  files: ['climate', ['huggingface datasets','wikicommons.files'], /climate/i, ['huggingface.co','commons.wikimedia.org']],
  'social media': ['debian', ['mastodon hashtags','lemmy posts'], /debian/i, ['mastodon.social','lemmy.ml']]
};

function showcaseRequest(tab) {
  assert(Object.hasOwn(probes, tab));
  const [q, engines] = probes[tab];
  assert(engines.every(e => Object.hasOwn(tabs[tab], e)));
  return {q, engines:engines.join(',')};
}

function showcaseResults(tab, body, before, after) {
  const [q, engines, relevance, domains] = probes[tab];
  assert.equal(body.query, q);
  assert(Array.isArray(body.results) && Array.isArray(body.unresponsive_engines));
  const hits = new Map();
  for (const row of body.results) {
    const sources = witnessed(row, tabs[tab], before, after, body.unresponsive_engines);
    assert(row.engines.every(e => engines.includes(e)));
    const url = new URL(row.url);
    if (!sources.length || url.protocol !== 'https:' || url.username || url.password || url.port ||
        !domains.some(d => url.hostname === d || url.hostname.endsWith('.'+d))) continue;
    const text = `${row.title} ${row.content || ''}`;
    if (typeof row.title !== 'string' || !row.title.trim() || !relevance.test(text) || challenge.test(text)) continue;
    if (tab === 'map' && !(Math.abs(row.latitude-52.52)<0.5 && Math.abs(row.longitude-13.405)<0.5)) continue;
    if (tab === 'images' && !(row.template === 'images.html' && row.img_src?.startsWith('https://upload.wikimedia.org/'))) continue;
    hits.set(url.origin + url.pathname, sources);
  }
  return summary(hits, 1);
}
module.exports = {tabs, term, checkConfig, useful, jsonResults, documents, showcaseRequest, showcaseResults};
