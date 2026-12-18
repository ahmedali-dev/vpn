// v8.2 UI/UX polish: empty-state actions, badge chips with latency
// colour kinds, SELECTED card status, connection-state hook + Retry
// label + TUN chip, and the CSS wiring that carries the audit fixes.
const test = require('node:test'), assert = require('node:assert/strict'),
  vm = require('node:vm'), fs = require('node:fs'), path = require('node:path');

function fixture() {
  const elements = new Map(), created = [];
  const makeElement = (id = '') => {
    const el = {
      id, value: '', checked: false, hidden: false, disabled: false,
      textContent: '', innerHTML: '', title: '', className: '', open: false,
      dataset: {}, style: {}, children: [], attributes: {}, parentNode: null,
      classList: {
        _set: new Set(),
        add(c) { this._set.add(c); }, remove(c) { this._set.delete(c); },
        toggle(c, force) { force ? this._set.add(c) : this._set.delete(c); return !!force; },
        contains(c) { return this._set.has(c); },
      },
      addEventListener(name, fn) { (this._listeners ||= {})[name] = fn; },
      setAttribute(name, value) { this.attributes[name] = value; },
      getAttribute(name) { return this.attributes[name]; },
      append(...nodes) { for (const n of nodes) { n.parentNode = this; this.children.push(n); } },
      appendChild(node) { node.parentNode = this; this.children.push(node); return node; },
      replaceChildren() { this.children = []; },
      remove() {
        if (this.parentNode) {
          const i = this.parentNode.children.indexOf(this);
          if (i >= 0) this.parentNode.children.splice(i, 1);
        }
      },
      reset() {}, focus() {}, click() { if (this.onclick) this.onclick(); },
      dispatchEvent() { return true; },
      querySelector() { return makeElement(); },
      querySelectorAll() { return []; },
      showModal() { this.open = true; },
      show() { this.open = true; },
      close() { this.open = false; if (this.onclose) this.onclose(); },
    };
    return el;
  };
  const el = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const storage = new Map();
  const context = vm.createContext({
    document: {
      getElementById: el,
      createElement: () => { const n = makeElement(); created.push(n); return n; },
      querySelectorAll: () => [],
      querySelector: () => el('connectionView'),
      addEventListener() {},
      body: makeElement('body'),
      documentElement: makeElement('html'),
      activeElement: null,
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
    setTimeout: (fn, ms) => ({ fn, ms, unref() {} }),
    clearTimeout() {},
    setInterval: () => ({ unref() {} }), clearInterval() {},
    TunnelNestProfileOptions: require('./ui/profile-options.js'),
    fetch: async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) }),
  });
  const source = require('./test-support/ui-source.cjs').applicationSource();
  vm.runInContext(source.slice(0, source.lastIndexOf('// START APPLICATION')), context);
  return { el, created, run: (code) => vm.runInContext(code, context) };
}

test('empty library offers Add SSH / Add V2Ray / Import actions', () => {
  const { el, run } = fixture();
  run('savedProfiles = []; selectedProfileId = 0; renderProfiles();');
  const empty = el('profileCards').children[0];
  assert.equal(empty.className, 'emptyProfiles');
  const actions = empty.children.find((c) => c.className === 'emptyActions');
  assert.deepEqual(actions.children.map((b) => b.textContent),
    ['Add SSH profile', 'Add V2Ray profile', 'Import profile']);
});

test('no-results state offers Clear search & filters and it resets', () => {
  const { el, run } = fixture();
  el('searchProfiles').value = 'zzzz';
  run(`savedProfiles = [{ id: 1, name: 'A', mode: 'ssh', args: ['-H', 'a.example.com'] }];
       selectedProfileId = 1; profileFilter = 'favorites'; renderProfiles();`);
  const empty = el('profileCards').children[0];
  const actions = empty.children.find((c) => c.className === 'emptyActions');
  assert.deepEqual(actions.children.map((b) => b.textContent), ['Clear search & filters']);
  actions.children[0].click();
  assert.equal(el('searchProfiles').value, '');
  assert.equal(run('profileFilter'), 'all');
});

test('badges are chips; latency kind is colour-coded by value', () => {
  const { el, run } = fixture();
  run(`savedProfiles = [
    { id: 1, name: 'Fast', mode: 'xray', favorite: true, group: 'Asia', lastLatencyMs: 44, args: [] },
    { id: 2, name: 'Slow', mode: 'ssh', lastLatencyMs: 420, args: ['-H', 'b.example.com'] },
  ]; selectedProfileId = 1; renderProfiles();`);
  const cards = el('profileCards').children;
  const kinds = cards[0]._badgeLine.children.map((c) => c.dataset.kind);
  assert.deepEqual(kinds, ['favorite', 'group', 'latency-good']);
  assert.equal(cards[1]._badgeLine.children[0].dataset.kind, 'latency-slow');
  // Connect keeps a visible label (Stitch card action); danger is separate.
  const actions = cards[0].children.find((c) => c.className === 'profileCardActions');
  assert.equal(actions.children[0].className, 'runProfile');
  assert.match(actions.children[0].innerHTML, /<span>Connect<\/span>/);
});

test('dashboard sets state hook, Retry label and TUN chip', () => {
  const { el, run } = fixture();
  run(`savedProfiles = [{ id: 1, name: 'A', mode: 'ssh', args: ['-H', 'a.example.com', '-tun'] }];
       selectedProfileId = 1; connectionState = 'error'; latestStatus = { state: 'error' };
       updateDashboard();`);
  assert.equal(run('document.body.dataset.connectionState'), 'error');
  assert.equal(el('summaryState').dataset.state, 'error');
  assert.equal(el('quickConnectText').textContent, 'Retry connection');
  assert.equal(el('quickTunState').textContent, 'ON');
  assert.equal(el('quickTunState').dataset.on, 'true');
});

test('v8.2 CSS wiring: state colours, segmented filters, focus, chips', () => {
  const css = fs.readFileSync(path.join(__dirname, 'ui', 'console.css'), 'utf8');
  for (const needle of [
    'body[data-connection-state="error"] .connectionSummary > h2#status',
    'body.isConnected .connectionSummary > .quickConnect',
    '.filters button.selected',
    '.badgeChip[data-kind="latency-good"]',
    '.profileCardActions .danger { margin-left: auto; }',
    '.emptyActions button',
    '.tunState[data-on="true"]',
    'font-variant-numeric: tabular-nums',
    '.connectionSummary .reactor',
  ]) assert.ok(css.includes(needle), 'missing CSS: ' + needle);
  const html = fs.readFileSync(path.join(__dirname, 'ui', 'index.html'), 'utf8');
  assert.ok(html.includes('id="quickTunState"'));
  assert.ok(html.includes('id="editorDirty"'));
  assert.ok(html.includes('requiredMark'));
});
