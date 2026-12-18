// Regression tests for v8.1: dialogs in front (connection log yields
// to modal dialogs), Console toasts, responsive dialog CSS wiring.
const test = require('node:test'), assert = require('node:assert/strict'),
  vm = require('node:vm'), fs = require('node:fs'), path = require('node:path');

function fixture() {
  const elements = new Map(), created = [], timers = [];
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
      querySelectorAll: (sel) => sel === 'dialog[open]'
        ? [...elements.values()].filter((e) => e.open && /Dialog$|connectionView$/.test(e.id))
        : [],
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
    setTimeout: (fn, ms) => { const t = { fn, ms, unref() {} }; timers.push(t); return t; },
    clearTimeout: (t) => { if (t) t.fn = () => {}; },
    setInterval: () => ({ unref() {} }), clearInterval() {},
    TunnelNestProfileOptions: require('./ui/profile-options.js'),
    fetch: async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) }),
  });
  const source = require('./test-support/ui-source.cjs').applicationSource();
  vm.runInContext(source.slice(0, source.lastIndexOf('// START APPLICATION')), context);
  return { el, created, timers, run: (code) => vm.runInContext(code, context) };
}

test('toast: kind, icon, banner kept, close button dismisses', () => {
  const { el, run } = fixture();
  run('showOperationMessage("“Zulu” deleted from this device.", "success")');
  // Inline banner behaviour preserved for existing flows/tests.
  assert.equal(el('operationFeedback').hidden, false);
  assert.match(el('operationFeedbackText').textContent, /deleted/);
  const stack = el('toastStack');
  assert.equal(stack.children.length, 1);
  const toast = stack.children[0];
  assert.equal(toast.dataset.kind, 'success');
  assert.equal(toast.attributes.role, 'status');
  assert.equal(toast.children[0].textContent, '✓');
  assert.match(toast.children[1].textContent, /deleted/);
  assert.ok(toast.classList.contains('toastShown'));
  toast.children[2].onclick(); // close button
  assert.ok(toast.classList.contains('toastLeaving'));
});

test('toast: error is alert with longer ttl; success replaces info; max 3 stacked', () => {
  const { el, timers, run } = fixture();
  run('showToast("Deleting…", "info")');
  run('showToast("Deleted.", "success")');
  const stack = el('toastStack');
  const live = stack.children.filter((t) => !t.dataset.leaving);
  assert.equal(live.length, 1);
  assert.equal(live[0].dataset.kind, 'success');
  run('showToast("Boom", "error")');
  const err = stack.children.find((t) => t.dataset.kind === 'error');
  assert.equal(err.attributes.role, 'alert');
  assert.equal(err.children[0].textContent, '✕');
  assert.ok(timers.some((t) => t.ms === 6000), 'error ttl 6s');
  assert.ok(timers.some((t) => t.ms === 3500), 'success ttl 3.5s');
  run('showToast("a", "info"); showToast("b", "info"); showToast("c", "info"); showToast("d", "info")');
  assert.ok(stack.children.filter((t) => !t.dataset.leaving).length <= 3);
});

test('toast auto-dismiss fires after ttl and removes the node', () => {
  const { el, timers, run } = fixture();
  run('showToast("Saved.", "success")');
  const stack = el('toastStack');
  assert.equal(stack.children.length, 1);
  const ttl = timers.find((t) => t.ms === 3500);
  ttl.fn(); // dismiss -> leaving + removal timer
  const removal = timers.filter((t) => t.ms === 220).pop();
  removal.fn();
  assert.equal(stack.children.length, 0);
});

test('modal dialog yields the connection log; log is not a modal', () => {
  const { el, run } = fixture();
  el('connectionLogDialog').open = true; // fullscreen log showing
  assert.equal(run('modalDialogOpen()'), false);
  run('openDialog($("profileDeleteDialog"), "cancelProfileDelete")');
  assert.equal(el('connectionLogDialog').open, false, 'log yielded');
  assert.equal(el('profileDeleteDialog').open, true, 'delete dialog front');
  assert.equal(run('modalDialogOpen()'), true);
});

test('dialog/toast/responsive CSS wiring is present and layered', () => {
  const css = fs.readFileSync(path.join(__dirname, 'ui/console.css'), 'utf8');
  assert.match(css, /dialog\s*\{[^}]*position:\s*fixed;[^}]*inset:\s*0;[^}]*margin:\s*auto;[^}]*z-index:\s*1000;/s);
  // v8.3.1: log layer raised above status bar (90) below modals (1000)
  // in nest.css; console.css keeps the old 70 base it overrides.
  const nest = fs.readFileSync(path.join(__dirname, 'ui/nest.css'), 'utf8');
  assert.match(nest, /dialog#connectionLogDialog \{[^}]*z-index: 950;/s);
  assert.match(nest, /\.consoleStatusBar \{ left: 74px;/);
  const html = fs.readFileSync(path.join(__dirname, 'ui/index.html'), 'utf8');
  assert.ok(html.indexOf('id="connectionLogDialog"') > html.indexOf('id="legacyDeleteDialog"'),
    'log dialog at body level, not inside glass panel');
  assert.match(css, /\.consoleToasts\s*\{[^}]*z-index:\s*1100;[^}]*pointer-events:\s*none;/s);
  assert.match(css, /\.consoleToast\s*\{[^}]*pointer-events:\s*auto;[^}]*border-radius:\s*14px;/s);
  assert.match(css, /@media \(max-width: 640px\)[^}]*dialog[^}]*width:\s*100vw;[^}]*height:\s*100dvh;/s);
  for (const bp of ['1100px', '900px', '700px', '640px', '430px', '360px'])
    assert.ok(css.includes(`max-width: ${bp}`), `breakpoint ${bp}`);
  // No new important flags beyond the budget gate.
  assert.equal((css.match(/!important/g) || []).length, 51); // v8.4 Stitch superseded 30 more
});
