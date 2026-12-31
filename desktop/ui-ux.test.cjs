// Phase 8 UI/UX tests: session-only save payload, prefs round-trip +
// local migration, favorite/latency rendering + sorting, dirty guard,
// focus preservation descriptor, validation, bulk-import report,
// quality formatting/sparkline, trust warnings, fragment auto-name.
const test = require('node:test'), assert = require('node:assert/strict'), vm = require('node:vm');
const fs = require('node:fs'), path = require('node:path');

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
  let profiles = [
    { id: 1, name: 'Alpha', mode: 'ssh', favorite: true, group: 'EU', lastLatencyMs: 42, qualityScore: 88, args: ['-mode', 'ssh', '-H', 'alpha.example', '-P', '443'] },
    { id: 2, name: 'Zulu', mode: 'xray', group: 'US', lastLatencyMs: 180, args: ['-mode', 'xray', '-v2ray-link', 'vless://u@zulu.example:443'] },
    { id: 3, name: 'Mid', mode: 'ssh', args: ['-mode', 'ssh', '-H', 'mid.example', '-P', '443', '-ssh-trust-on-first-use'] },
  ];
  let prefs = null; // null = backend without /api/prefs
  let refusePrefs = () => false;
  const fetch = async (url, options = {}) => {
    const pathName = String(url).replace('/api/', '');
    const body = options.body ? JSON.parse(options.body) : undefined;
    calls.push({ path: pathName, body });
    let data = { ok: true };
    if (pathName === 'profiles') data = profiles;
    else if (pathName === 'profiles/legacy') data = { pending: false, count: 0 };
    else if (pathName === 'profiles/last') data = { id: 1 };
    else if (pathName === 'profiles/save') data = { id: body.id || 9, name: body.name, favorite: body.favorite };
    else if (pathName === 'profiles/latency') data = { id: body.id, lastLatencyMs: 33, lastCheckedAt: '2026-12-15T00:00:00Z' };
    else if (pathName === 'profiles/bulk-import') data = { imported: [{ name: 'One' }, { name: 'Two' }], invalid: [{ error: 'bad link' }], duplicates: ['One'] };
    else if (pathName === 'prefs' && body === undefined) {
      if (prefs === null) return { ok: false, status: 404, json: async () => ({ error: 'not found' }) };
      data = prefs;
    } else if (pathName === 'prefs' && refusePrefs(body)) {
      return { ok: false, status: 400, json: async () => ({ error: 'unknown preference key' }) };
    } else if (pathName === 'prefs') {
      prefs = { ...(prefs || {}), [body.key]: body.value };
      data = { ok: true };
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
    confirm: () => context.confirmAnswer !== false,
    TunnelNestProfileOptions: require('./ui/profile-options.js'),
    fetch,
  });
  context.confirmAnswer = true;
  const source = require('./test-support/ui-source.cjs').applicationSource();
  vm.runInContext(source.slice(0, source.lastIndexOf('// START APPLICATION')), context);
  return {
    el, created, calls, storage, context,
    setPrefs: (value) => { prefs = value; },
    getPrefs: () => prefs,
    setRefusePrefs: (fn) => { refusePrefs = fn; },
    run: (code) => vm.runInContext(code, context),
  };
}

test('session-only toggle is wired into profiles/save, not hard-coded', async () => {
  const { el, calls, run } = fixture();
  el('mode').value = 'ssh';
  el('host').value = 'alpha.example';
  el('sshPort').value = '443';
  el('username').value = 'alice';
  el('password').value = 'fixture-password';
  el('profileName').value = 'Alpha';
  el('sessionOnly').checked = true;
  run('updateCredentialWarning()');
  assert.match(el('credentialSaveWarning').textContent, /not written to disk/);
  await el('saveProfile').onclick();
  let save = calls.find((c) => c.path === 'profiles/save');
  assert.equal(save.body.sessionOnly, true);

  calls.length = 0;
  el('sessionOnly').checked = false;
  run('updateCredentialWarning()');
  assert.match(el('credentialSaveWarning').textContent, /saved on this device/);
  await el('saveProfile').onclick();
  save = calls.find((c) => c.path === 'profiles/save');
  assert.equal(save.body.sessionOnly, false);
});

test('prefs round-trip through backend; local values migrate one-way', async () => {
  const f = fixture();
  f.storage.set('tunnelnest.theme', 'dark');
  f.setPrefs({}); // backend exists but empty -> migrate local theme up
  await f.run('loadPrefs()');
  assert.equal(f.getPrefs().theme, 'dark');
  assert.equal(f.run('uiPrefs.theme'), 'dark');

  f.setPrefs({ theme: 'light', sidebar: 'expanded', closePolicy: 'minimize', shortcutsEnabled: false });
  await f.run('loadPrefs()');
  assert.equal(f.run('uiPrefs.theme'), 'light');
  assert.equal(f.run('uiPrefs.sidebar'), 'expanded');
  assert.equal(f.run('uiPrefs.closePolicy'), 'minimize');
  assert.equal(f.run('uiPrefs.shortcutsEnabled'), false);
  assert.equal(f.run('consoleShortcutAction("c", { enabled: uiPrefs.shortcutsEnabled })'), null);

  await f.run('setPref("theme", "system")');
  assert.equal(f.getPrefs().theme, 'system');
  assert.equal(f.storage.get('tunnelnest.theme'), 'system');
});

test('a colour theme or a failed save never stops other settings from being saved', async () => {
  const f = fixture();
  const theme = JSON.stringify({ name: 'Sunset', accent: '#C2410C' });
  f.storage.set('tunnelnest.uiTheme', theme);
  f.run(`uiPrefs.uiTheme = localPref("uiTheme")`);
  f.setPrefs({ theme: 'light' });
  f.setRefusePrefs((body) => body.key === 'uiTheme');
  await f.run('loadPrefs()');
  assert.ok(!f.calls.some((c) => c.path === 'prefs' && c.body?.key === 'uiTheme'), 'the theme stays in the window');
  await f.run('setPref("closePolicy", "minimize")');
  assert.equal(f.getPrefs().closePolicy, 'minimize');
  // One failure is reported, and the next change is sent again.
  f.setRefusePrefs(() => true);
  await f.run('setPref("failoverEnabled", true)');
  assert.equal(f.getPrefs().failoverEnabled, undefined);
  f.setRefusePrefs(() => false);
  await f.run('setPref("autostartEnabled", true)');
  assert.equal(f.getPrefs().autostartEnabled, true);
});

test('prefs degrade to localStorage when backend has no /api/prefs', async () => {
  const f = fixture();
  f.storage.set('tunnelnest.theme', 'dark');
  f.run('uiPrefs.theme = localPref("theme") || "system"');
  await f.run('loadPrefs()'); // 404 -> local fallback, no throw
  assert.equal(f.run('uiPrefs.theme'), 'dark');
  assert.equal(f.run('prefsBackendAvailable'), false);
  await f.run('setPref("closePolicy", "minimize")');
  assert.equal(f.storage.get('tunnelnest.closePolicy'), 'minimize');
});

test('favorite/group render on cards and sort by name', async () => {
  const { created, run } = fixture();
  await run('loadProfiles()');
  const texts = created.map((n) => n.textContent).join(' | ');
  assert.match(texts, /★/);
  assert.match(texts, /Group: EU/);
  assert.match(texts, /Usually 42 ms/);
  assert.doesNotMatch(texts, /Quality/);
  assert.match(texts, /⚠ server key not confirmed/);
  const byName = run('sortProfiles(savedProfiles, "name").map(p => p.name).join(",")');
  assert.equal(byName, 'Alpha,Mid,Zulu');
  const favoritesFirst = run('sortProfiles(savedProfiles, "favorite").map(p => p.name).join(",")');
  assert.equal(favoritesFirst.split(',')[0], 'Alpha');
});


test('dirty guard blocks editor close until confirmed', () => {
  const f = fixture();
  f.el('connectionView').open = true;
  f.el('host').value = 'alpha.example';
  f.run('captureEditorBaseline()');
  assert.equal(f.run('isEditorDirty()'), false);
  f.el('host').value = 'changed.example';
  f.run('editorUserEdited = true');
  assert.equal(f.run('isEditorDirty()'), true);
  f.context.confirmAnswer = false;
  assert.equal(f.run('requestCloseEditor()'), false);
  assert.equal(f.el('connectionView').open, true);
  f.context.confirmAnswer = true;
  assert.equal(f.run('requestCloseEditor()'), true);
  assert.equal(f.el('connectionView').open, false);
});

test('focus descriptor captures profile action for re-render restore', () => {
  const { run, context } = fixture();
  context.fakeButton = {
    dataset: { action: 'delete' },
    closest: () => ({ dataset: { profileId: '7' } }),
  };
  const descriptor = run('focusDescriptor(fakeButton)');
  assert.deepEqual({ ...descriptor }, { profileId: '7', action: 'delete' });
  assert.equal(run('focusDescriptor(null)'), null);
  assert.equal(run('restoreProfileFocus(null)'), false);
});

test('editor validation flags required fields, port range and UUID shape', () => {
  const { run } = fixture();
  let errors = run(`validateEditorValues({ mode: "ssh", host: "", sshPort: "70000" })`);
  assert.match(errors.host, /required/);
  assert.match(errors.sshPort, /65535/);
  errors = run(`validateEditorValues({ mode: "xray", link: "vmess://x", vmessVisible: true,
    vmessAddress: "", vmessPort: "0", vmessUUID: "not-a-uuid" })`);
  assert.match(errors.vmessAddress, /required/);
  assert.match(errors.vmessPort, /65535/);
  assert.match(errors.vmessUUID, /UUID/);
  errors = run(`validateEditorValues({ mode: "ssh", host: "a.example", sshPort: "443" })`);
  assert.deepEqual({ ...errors }, {});
});

test('bulk import report normalizes counts and names', async () => {
  const { el, calls, run } = fixture();
  const report = run(`normalizeBulkReport({ imported: [{name:"One"}], invalid: 2, duplicates: ["One"] })`);
  assert.equal(report.importedCount, 1);
  assert.equal(report.invalidCount, 2);
  assert.equal(report.duplicateCount, 1);
  assert.equal(run('looksLikeBulkImport("vless://a\\nvless://b")'), true);
  assert.equal(run('looksLikeBulkImport("TN2.abc")'), false);

  el('sharedInput').value = 'vless://u@a.example:443#One\nvless://u@b.example:443#Two';
  await el('importShared').onclick();
  const call = calls.find((c) => c.path === 'profiles/bulk-import');
  assert.match(call.body.text, /#One/);
  assert.match(el('importSharedStatus').textContent, /2 imported, 1 invalid, 1 duplicate/);
});

test('share import sends sessionOnly and surfaces trust warnings', async () => {
  const { el, calls, run, context } = fixture();
  // Rewire fetch result for import-shared via a fresh api stub is complex;
  // assert the payload shape by intercepting calls in the fixture fetch:
  el('sharedInput').value = 'TN2.samplecode';
  el('importSessionOnly').checked = true;
  await el('importShared').onclick();
  const call = calls.find((c) => c.path === 'profiles/import-shared');
  assert.equal(call.body.sessionOnly, true);
  const warnings = run('trustWarningsFrom({ insecure: true, trustWarnings: ["custom"] })');
  assert.equal(warnings.length, 2);
  assert.match(warnings.join(' '), /unverified TLS/);
  assert.equal(context.confirmAnswer, true);
});

test('fragment auto-name, quality formatting and sparkline points', () => {
  const { run } = fixture();
  assert.equal(run('linkFragmentName("vless://u@h:443#My%20Server")'), 'My Server');
  assert.equal(run('linkFragmentName("vless://u@h:443")'), '');
  assert.equal(run('formatBytes(1536)'), '1.5 KiB');
  assert.equal(run('formatBytes(null)'), null);
  assert.equal(run('formatDuration(3661)'), '1h 01m');
  assert.equal(run('formatLatency(41.6)'), '42 ms');
  const points = run('sparklinePoints([{latencyMs:10},{latencyMs:20},{latencyMs:15}], 100, 40)');
  assert.equal(points.length, 3);
  assert.equal(run('sparklinePoints([{latencyMs:10}], 100, 40).length'), 0);
  assert.equal(run('qualityUptimeSec({ uptimeSec: 90 })'), 90);
});

test('password fields are type=password with show/hide toggles in HTML', () => {
  const html = fs.readFileSync(path.join(__dirname, 'ui/index.html'), 'utf8');
  for (const id of ['password', 'sharePassword', 'sharedPassword']) {
    assert.match(html, new RegExp(`id="${id}" type="password"`), id);
    assert.ok(html.includes(`data-password-for="${id}"`), id + ' toggle');
  }
  for (const id of ['sessionOnly', 'importSessionOnly', 'settingsDialog',
                    'groupFilter',
                    'profileSort', 'clearProfileSearch',
                    'importBulkReport', 'editorTrustWarning'])
    assert.ok(html.includes(`id="${id}"`), id + ' missing');
  assert.match(html, /role="tablist"/);
  assert.match(html, /aria-live="off"/);
});
