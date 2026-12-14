// Regression tests for two reported bugs:
// 1. Confirming "Delete" in the dialog did not delete the profile:
//    showOperationMessage was called but never defined, so the handler
//    threw before profiles/delete was ever sent.
// 2. The app did not remember the last used server after closing:
//    launch selection fell back to the alphabetically first profile
//    instead of the remembered one.
const test = require('node:test'), assert = require('node:assert/strict'), vm = require('node:vm');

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
    { id: 2, name: 'Zulu', mode: 'ssh', args: ['-mode', 'ssh', '-H', 'zulu.example', '-P', '443'] },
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

test('launch restores the last used server, not the alphabetically first', async () => {
  const { el, run } = fixture();
  await run('loadProfiles()');
  assert.equal(run('selectedProfileId'), 2);
  assert.equal(el('selectedProfileName').textContent, 'Zulu');
});

test('confirming delete actually sends profiles/delete and removes the card', async () => {
  const { el, created, calls, run } = fixture();
  await run('loadProfiles()');
  assert.equal(run('typeof showOperationMessage'), 'function');
  const del = created.find((node) => node.attributes['aria-label'] === 'Delete · Zulu');
  assert.ok(del, 'delete button for Zulu was rendered');
  const pending = del.onclick();
  // Dialog is shown; confirm it like the user does.
  assert.equal(el('profileDeleteDialog').open, true);
  el('confirmProfileDelete').onclick();
  await pending;
  assert.deepEqual(
    calls.filter((c) => c.path === 'profiles/delete').map((c) => c.body),
    [{ id: 2 }],
  );
  assert.equal(el('operationFeedback').hidden, false);
  assert.match(el('operationFeedbackText').textContent, /Zulu.*deleted/);
  // Selection falls back to the remaining profile and is remembered,
  // so the next launch opens on it.
  assert.equal(run('selectedProfileId'), 1);
  assert.ok(calls.some((c) => c.path === 'profiles/remember' && c.body.id === 1));
});

test('picking a profile remembers it for the next launch', async () => {
  const { created, calls, run } = fixture();
  await run('loadProfiles()');
  const pick = created.find(
    (node) => node.className === 'profilePick' && node.textContent === 'Alpha',
  );
  assert.ok(pick, 'pick button for Alpha was rendered');
  pick.onclick();
  assert.equal(run('selectedProfileId'), 1);
  assert.ok(calls.some((c) => c.path === 'profiles/remember' && c.body.id === 1));
});
