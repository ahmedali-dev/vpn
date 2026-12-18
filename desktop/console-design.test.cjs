// Console structure regression tests (Nest skin loads after it in
// v8.3): status bar + prompt + stages are driven by real app state,
// shortcuts never fire while typing or in a modal, log level filtering
// works on real "[LEVEL]" lines, and nest.css is wired last.
const test = require('node:test'), assert = require('node:assert/strict'), vm = require('node:vm');
const fs = require('node:fs'), path = require('node:path');

function fixture() {
  const elements = new Map(), created = [], calls = [];
  const makeElement = (id = '') => {
    const childrenBySelector = new Map();
    const el = {
      id, value: '', checked: false, hidden: false, disabled: false,
      textContent: '', innerHTML: '', title: '', className: '', open: false,
      dataset: {}, style: {}, children: [], attributes: {},
      classList: { add() {}, remove() {}, toggle() { return false; }, contains() { return false; } },
      addEventListener(name, fn) { this[name] = fn; },
      setAttribute(name, value) { this.attributes[name] = value; },
      getAttribute(name) { return this.attributes[name]; },
      append(...nodes) { this.children.push(...nodes); },
      appendChild(node) { this.children.push(node); return node; },
      replaceChildren() { this.children = []; },
      remove() {},
      reset() {}, focus() {}, click() { if (this.onclick) this.onclick(); },
      dispatchEvent() { return true; },
      querySelector(sel) {
        if (!childrenBySelector.has(sel)) childrenBySelector.set(sel, makeElement());
        return childrenBySelector.get(sel);
      },
      querySelectorAll() { return []; },
      showModal() { this.open = true; },
      close() { this.open = false; if (this.onclose) this.onclose(); },
    };
    return el;
  };
  const el = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  let profiles = [
    { id: 1, name: 'Alpha', mode: 'ssh', args: ['-mode', 'ssh', '-H', 'alpha.example', '-P', '443'] },
    { id: 2, name: 'Zulu', mode: 'ssh', args: ['-mode', 'ssh', '-H', 'zulu.example', '-P', '443', '-tun'] },
  ];
  let lastId = 2; // last used server is Zulu, not alphabetically first
  const fetch = async (url, options = {}) => {
    const path = String(url).replace('/api/', '');
    const body = options.body ? JSON.parse(options.body) : undefined;
    calls.push({ path, body });
    let data = { ok: true };
    if (path === 'profiles') data = profiles;
    else if (path === 'profiles/legacy') data = { pending: false, count: 0 };
    else if (path === 'profiles/last') data = { id: lastId };
    else if (path === 'profiles/remember') lastId = body.id;
    else if (path === 'profiles/delete') {
      profiles = profiles.filter((p) => p.id !== body.id);
      if (lastId === body.id) lastId = null;
    }
    return { ok: true, status: 200, json: async () => data };
  };
  const storage = new Map();
  const context = vm.createContext({
    document: {
      getElementById: el,
      createElement: () => { const node = makeElement(); created.push(node); return node; },
      querySelectorAll: () => [],
      querySelector: () => el('connectionView'),
      addEventListener() {},
      body: makeElement('body'),
      documentElement: makeElement('html'),
    },
    location: { hash: '#testtoken', pathname: '/' },
    history: { replaceState() {} },
    localStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    TextDecoder, TextEncoder, atob, btoa, URL,
    Event: class {},
    setTimeout, clearTimeout,
    TunnelNestProfileOptions: require('./ui/profile-options.js'),
    fetch,
  });
  const source = require('./test-support/ui-source.cjs').applicationSource();
  vm.runInContext(source.slice(0, source.lastIndexOf('// START APPLICATION')), context);
  return { el, created, calls, run: (code) => vm.runInContext(code, context) };
}


test('status bar, prompt and stages follow real selection/state', async () => {
  const { el, run } = fixture();
  await run('loadProfiles()');
  // Last-used profile (Zulu, TUN on) is selected on launch.
  assert.equal(el('sbProfile').textContent, 'Zulu');
  assert.equal(el('sbState').textContent, 'READY');
  assert.equal(el('sbTun').textContent, 'on');
  assert.equal(el('consolePromptText').textContent, 'tunnelnest connect zulu --tun');
  assert.equal(el('stageConnect').dataset.state, 'todo');
  run('connectionState = "verifying"; activeProfileId = 2; updateDashboard()');
  assert.equal(el('sbState').textContent, 'VERIFYING');
  assert.equal(el('stageConnect').dataset.state, 'done');
  assert.equal(el('stageVerify').dataset.state, 'active');
  run('connectionState = "connected"; updateDashboard()');
  assert.equal(el('sbState').textContent, 'CONNECTED');
  assert.equal(el('consolePromptText').textContent, 'tunnelnest status --watch');
  assert.equal(el('stageConnected').dataset.state, 'done');
  assert.equal(el('consoleStatusBar').dataset.state, 'connected');
});

test('shortcuts are guarded while typing, in modals, or with modifiers', () => {
  const { run } = fixture();
  assert.equal(run('consoleShortcutAction("c")'), 'connect');
  assert.equal(run('consoleShortcutAction("/")'), 'search');
  assert.equal(run('consoleShortcutAction("T")'), 'theme');
  assert.equal(run('consoleShortcutAction("c", { typing: true })'), null);
  assert.equal(run('consoleShortcutAction("/", { modalOpen: true })'), null);
  assert.equal(run('consoleShortcutAction("t", { modified: true })'), null);
  assert.equal(run('consoleShortcutAction("x")'), null);
});

test('log level filter keeps only matching real log lines', () => {
  const { el, run } = fixture();
  run(`lastLogs = [
    "2026-12-14T18:00:00.000Z [INFO] [STATE] Connection state: connecting",
    "2026-12-14T18:00:01.000Z [WARN] [HEALTH] Probe cycle failed 1/3",
    "2026-12-14T18:00:02.000Z [ERROR] [SOCKS] Accept failed",
    ""
  ].join("\\n"); clearOffset = 0; logLevelFilter = "WARN"; renderLogs()`);
  assert.match(el('logs').textContent, /Probe cycle failed/);
  assert.doesNotMatch(el('logs').textContent, /Accept failed|connecting/);
  run('logLevelFilter = "ALL"; renderLogs()');
  assert.match(el('logs').textContent, /Accept failed/);
});

test('nest stylesheet is loaded last; sans UI, mono data', () => {
  const html = fs.readFileSync(path.join(__dirname, 'ui/index.html'), 'utf8');
  assert.ok(html.indexOf('console.css') > html.indexOf('polish.css'), 'console.css must load after polish.css');
  assert.ok(html.indexOf('nest.css') > html.indexOf('console.css'), 'nest.css must load after console.css');
  for (const id of ['consoleStatusBar', 'consolePromptText', 'consoleStages', 'copyLog'])
    assert.ok(html.includes('id="' + id + '"'), id + ' missing from index.html');
  const css = fs.readFileSync(path.join(__dirname, 'ui/nest.css'), 'utf8');
  // Nest replaced Console mono dropdowns with sans UI dropdowns;
  // mono is kept only for data (prompt, status bar, endpoints, logs).
  assert.match(css, /\.selectOption \{[^}]*font-family: var\(--sans\)/);
  assert.match(css, /\.consolePrompt, \.consoleStatusBar/);
  assert.match(css, /html\[data-theme="dark"\]/);
});
