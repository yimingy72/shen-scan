// Actual React 19 effects + the extracted product useLoad hook. No browser,
// network, production API, or product changes. The null component needs only
// a container/event host; this does not claim to test browser layout or images.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createRequire } = require('node:module');
const webRequire = createRequire(path.resolve('web/package.json'));
const React = webRequire('react');
const { createRoot } = webRequire('react-dom/client');
const Module = require('node:module');
const compiled = path.resolve('.cache/parent-browser-coverage/compiled/ui-hook.js');
const hookModule = new Module(compiled, module);
hookModule.filename = compiled;
hookModule.paths = [path.resolve('web/node_modules')];
hookModule._compile(fs.readFileSync(compiled, 'utf8'), compiled);
const { useLoad } = hookModule.exports;

const noop = () => {};
const document = { nodeType: 9, hidden: false, addEventListener: noop, removeEventListener: noop };
function element(tagName) {
  return { nodeType: 1, nodeName: tagName, tagName, namespaceURI: 'http://www.w3.org/1999/xhtml',
    ownerDocument: document, addEventListener: noop, removeEventListener: noop, textContent: '',
    appendChild: noop, removeChild: noop, insertBefore: noop, setAttribute: noop };
}
document.documentElement = element('HTML');
document.body = element('BODY');
document.activeElement = document.body;
global.document = document;
global.window = { document, setTimeout, clearTimeout, HTMLIFrameElement: class {}, HTMLElement: class {} };
global.IS_REACT_ACT_ENVIRONMENT = true;
const entries = new Map();
global.sessionStorage = { getItem: key => entries.get(key) ?? null, setItem: (k, v) => entries.set(k, v), removeItem: k => entries.delete(k) };

const timeline = [];
const start = Date.now();
const log = (event, extra = {}) => timeline.push({ elapsed_ms: Date.now() - start, event, ...extra });
let serverItem = { id: 'parent-observation', coverage: 'partial', browser: { state: 'pending' }, screenshot: { state: 'pending' } };
let requests = 0;
const api = { signal: new AbortController().signal, request: async target => {
  ++requests;
  log('fixture-api-read', { target, requests, returned_id: serverItem.id });
  return { items: [serverItem], total: 1 };
} };
let latest;
function Consumer({ interval }) {
  latest = useLoad(api, '/runs/owned-fixture/http?status=all', interval);
  return null;
}
const root = createRoot(element('DIV'));
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
async function run() {
  await React.act(async () => { root.render(React.createElement(Consumer, { interval: 10000 })); });
  assert.equal(requests, 1);
  assert.equal(latest.data.items[0].id, 'parent-observation');
  log('initial-running-parent', { requests, id: latest.data.items[0].id });
  // Server now has the accepted merged child; ResultsPage changes interval to
  // zero when its independent run-summary request first reports completed.
  serverItem = { id: 'child-observation', coverage: 'complete', browser: { state: 'complete' }, screenshot: { state: 'complete', sha256: 'fixture-digest' } };
  await React.act(async () => { root.render(React.createElement(Consumer, { interval: 0 })); });
  await React.act(async () => { await sleep(11000); });
  assert.equal(requests, 1, 'stopping the polling must reproduce the missing terminal refresh');
  assert.equal(latest.data.items[0].id, 'parent-observation');
  assert.equal(latest.data.items[0].browser.state, 'pending');
  log('completed-run-stale-after-11s', { requests, rendered: latest.data.items[0], server: serverItem });
  // Explicit reload uses exactly the same path and immediately obtains the
  // final merged child. This separates UI freshness from backend aggregation.
  await React.act(async () => { await latest.reload(); });
  assert.equal(requests, 2);
  assert.equal(latest.data.items[0].id, 'child-observation');
  assert.equal(latest.data.items[0].screenshot.state, 'complete');
  log('explicit-reload-final-child', { requests, rendered: latest.data.items[0] });
  await React.act(async () => { root.unmount(); });
  fs.writeFileSync(path.resolve('.cache/parent-browser-coverage/ui-poll-timeline.json'), JSON.stringify({
    scope: 'actual React useLoad hook lifecycle with in-process fixture API, no rendered ResultsPage/real browser/PG',
    react_version: React.version, assertions: 8, timeline,
  }, null, 2) + '\n');
  console.log('PASS: actual useLoad retains parent pending after interval 10000 -> 0 for 11s; explicit reload obtains complete child; no network or browser launched');
}
run().catch(async error => { console.error(error); try { await React.act(async () => root.unmount()); } catch {} process.exitCode = 1; });
