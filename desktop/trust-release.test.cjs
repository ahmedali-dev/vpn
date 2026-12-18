// 5.1.1 trust-release regression tests, named for the promises:
// fresh editor defaults to verified TLS, session-only edit/favorite never
// round-trips credentials through profiles/save, key-only SSH validates.
const test = require('node:test'), assert = require('node:assert/strict'), vm = require('node:vm');
const fs = require('node:fs'), path = require('node:path');

function selectedOption(html, selectId) {
  const match = html.match(new RegExp(`<select id="${selectId}"[^>]*>(.*?)</select>`));
  assert.ok(match, `select ${selectId} exists`);
  const options = [...match[1].matchAll(/<option value="([^"]*)"([^>]*)>/g)];
  const selected = options.find((o) => o[2].includes('selected'));
  // Browser default with no `selected` is the first option.
  return selected ? selected[1] : options[0][1];
}

test('promise: fresh editor preselects verified TLS (auto), never insecure', () => {
  const html = fs.readFileSync(path.join(__dirname, 'ui/index.html'), 'utf8');
  assert.equal(selectedOption(html, 'pinMode'), 'auto');
  assert.equal(selectedOption(html, 'sshPinMode'), 'auto');
  assert.ok(!html.includes('value="insecure" selected'));
  // newProfile() also restores auto explicitly after form reset.
  const editor = fs.readFileSync(
    path.join(__dirname, 'ui/features/profile-editor.js'), 'utf8');
  assert.match(editor, /\$\("pinMode"\)\.value = "auto"/);
  assert.match(editor, /\$\("sshPinMode"\)\.value = "auto"/);
});

function fixture() {
  const elements = new Map(), created = [], calls = [];
  const makeElement = (id = '') => {
    const bySelector = new Map();
    const el = {
      id, value: '', checked: false, hidden: false, disabled: false,
      textContent: '', innerHTML: '', title: '', className: '', open: false,
      type: 'text', dataset: {}, style: {}, children: [], attributes: {},
      classList: {
        _set: new Set(),
        add(c) { this._set.add(c); }, remove(c) { this._set.delete(c); },
        toggle(c, force) { force ? this._set.add(c) : this._set.delete(c); return !!force; },
        contains(c) { return this._set.has(c); },
      },
      addEventListener(name, fn) { this[name] = fn; },
      setAttribute(name, value) { this.attributes[name] = value; },
      getAttribute(name) { return this.attributes[name]; },
      removeAttribute(name) { delete this.attributes[name]; },
      append(...nodes) { this.children.push(...nodes); },
      appendChild(node) { this.children.push(node); return node; },
      replaceChildren() { this.children = []; },
      remove() {}, reset() {}, focus() { this.focused = true; },
      click() { if (this.onclick) this.onclick(); },
      dispatchEvent() { return true; },
      querySelector(sel) {
        if (!bySelector.has(sel)) bySelector.set(sel, makeElement());
        return bySelector.get(sel);
      },
      querySelectorAll() { return []; },
      showModal() { this.open = true; },
      show() { this.open = true; },
      close() { this.open = false; if (this.onclose) this.onclose(); },
      contains() { return false; },
    };
    return el;
  };
  const el = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const fetch = async (url, options = {}) => {
    const pathName = String(url).replace('/api/', '');
    const body = options.body ? JSON.parse(options.body) : undefined;
    calls.push({ path: pathName, body });
    let data = { ok: true };
    if (pathName === 'profiles/favorite') data = { id: body.id, favorite: body.favorite };
    if (pathName === 'profiles') data = [];
    if (pathName === 'profiles/legacy') data = { pending: false, count: 0 };
    if (pathName === 'profiles/last') data = { id: 0 };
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
    setTimeout, clearTimeout,
    confirm: () => true,
    TunnelNestProfileOptions: require('./ui/profile-options.js'),
    fetch,
  });
  const source = require('./test-support/ui-source.cjs').applicationSource();
  vm.runInContext(source.slice(0, source.lastIndexOf('// START APPLICATION')), context);
  return { el, created, calls, context, run: (code) => vm.runInContext(code, context) };
}

test('promise: newProfile restores verified TLS after a Compatibility profile', () => {
  const { el, run } = fixture();
  el('pinMode').value = 'insecure';
  el('sshPinMode').value = 'insecure';
  run('newProfile("ssh")');
  assert.equal(el('pinMode').value, 'auto');
  assert.equal(el('sshPinMode').value, 'auto');
});

test('promise: favourite toggle never sends profile args or sessionOnly', async () => {
  const { calls, context } = fixture();
  context.sessionProfile = {
    id: 7, name: 'Session', mode: 'ssh', sessionOnly: true,
    needsCredentials: false, favorite: false,
    args: ['-mode', 'ssh', '-p', 'trust-release-secret-42'],
  };
  await vm.runInContext('toggleFavorite(sessionProfile)', context);
  const call = calls.find((c) => c.path === 'profiles/favorite');
  assert.ok(call, 'dedicated favorite endpoint used');
  assert.deepEqual(call.body, { id: 7, favorite: true });
  assert.ok(!calls.some((c) => c.path === 'profiles/save'),
    'favorite must not round-trip through profiles/save');
  assert.ok(!JSON.stringify(calls).includes('trust-release-secret-42'));
});

test('promise: edit checkbox and badge read sessionOnly, not needsCredentials', () => {
  const lib = fs.readFileSync(
    path.join(__dirname, 'ui/features/profile-library.js'), 'utf8');
  assert.match(lib, /\$\("sessionOnly"\)\.checked = !!p\.sessionOnly/);
  assert.match(lib, /if \(p\.sessionOnly\) badges\.push/);
  assert.ok(!lib.includes('sessionOnly: !!p.needsCredentials'));
  assert.ok(!lib.includes('$("sessionOnly").checked = !!p.needsCredentials'));
});

test('promise: key-only SSH validates in the editor without a password', () => {
  const { run } = fixture();
  let errors = run(`validateEditorValues({ mode: "ssh", host: "a.example",
    sshPort: "443", username: "alice", password: "", sshKeyFile: "/tmp/id" })`);
  assert.deepEqual(Object.keys(errors), []);
  errors = run(`validateEditorValues({ mode: "ssh", host: "a.example",
    sshPort: "443", username: "alice", password: "", sshKeyFile: "" })`);
  assert.ok(errors.password, 'password or key file required');
  errors = run(`validateEditorValues({ mode: "ssh", host: "a.example",
    sshPort: "443", username: "", password: "x", sshKeyFile: "" })`);
  assert.ok(errors.username, 'username required');
});
