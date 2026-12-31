'use strict';
// v8.9.5 UI: keepalive presets, benchmark/best-server, DNS cache tile,
// support bundle + log retention, saved-log timeline, themes/tokens.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const options = require('./ui/profile-options.js');
const themes = require('./ui/themes.js');
const html = fs.readFileSync(path.join(__dirname, 'ui/index.html'), 'utf8');

function fixture() {
  const elements = new Map(), calls = [], storage = new Map();
  const make = (id = '') => {
    const el = {
      id, value: '', checked: false, hidden: false, disabled: false,
      textContent: '', title: '', className: '', open: false, type: 'text',
      dataset: {}, children: [], attributes: {}, listeners: {},
      style: { props: {}, setProperty(k, v) { this.props[k] = v; } },
      classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
      addEventListener(name, fn) { this.listeners[name] = fn; },
      setAttribute(k, v) { this.attributes[k] = v; },
      getAttribute(k) { return this.attributes[k]; },
      removeAttribute(k) { delete this.attributes[k]; },
      append(...nodes) { this.children.push(...nodes); },
      appendChild(n) { this.children.push(n); return n; },
      replaceChildren() { this.children = []; },
      querySelector() { return make(); },
      querySelectorAll() { return []; },
      showModal() { this.open = true; }, show() { this.open = true; },
      close() { this.open = false; }, reset() {}, focus() {}, click() { this.listeners.click?.(); },
      dispatchEvent() { return true; }, contains: () => false,
    };
    return el;
  };
  const el = (id) => {
    if (!elements.has(id)) elements.set(id, make(id));
    return elements.get(id);
  };
  const routes = {
    'profiles/benchmark': { id: 1, rttP50Ms: 41, rttP95Ms: 88, jitterMs: 6, lossPercent: 0, downloadMbps: null, uploadMbps: null, checkedAt: '2026-12-20T10:00:00Z' },
    'profiles/benchmark-group': { results: [
      { id: 2, name: 'Amsterdam', rttP50Ms: 38, rttP95Ms: 70, jitterMs: 4, lossPercent: 0, downloadMbps: null, uploadMbps: null },
      { id: 1, name: 'Frankfurt', rttP50Ms: 55, rttP95Ms: 120, jitterMs: 9, lossPercent: 1, downloadMbps: 80, uploadMbps: 30 },
    ], rankedIds: [2, 1] },
    'support-bundle/preview': { bundleId: 'b1', totalSize: 2048, files: [{ name: 'summary.txt', size: 1024 }, { name: 'logs/redacted.log', size: 1024 }] },
    'support-bundle/upload': { state: 'uploaded', size: 2048 },
    'support-bundle/upload-status': { state: 'uploaded', message: 'Done', size: 2048 },
    'settings/log-retention': { maxFileMib: 4, maxFiles: 10 },
    prefs: {},
  };
  const fetch = async (url, request = {}) => {
    const name = String(url).replace('/api/', '').split('?')[0];
    const body = request.body ? JSON.parse(request.body) : undefined;
    calls.push({ name, url: String(url), body });
    if (name === 'support-bundle/file')
      return { ok: true, status: 200, text: async () => 'redacted contents', json: async () => ({}) };
    const data = name === 'settings/log-retention' && body ? body : (routes[name] ?? { ok: true });
    return { ok: true, status: 200, json: async () => data, text: async () => JSON.stringify(data) };
  };
  const context = vm.createContext({
    document: {
      getElementById: el, createElement: () => make(),
      querySelectorAll: () => [],
      querySelector: (sel) => sel.includes('supportBundleRoute') ? { value: 'tunnel' } : el('connectionView'),
      addEventListener() {}, body: make('body'), documentElement: make('html'),
      activeElement: null,
    },
    location: { hash: '#testtoken', pathname: '/' },
    history: { replaceState() {} },
    localStorage: {
      getItem: (k) => storage.has(k) ? storage.get(k) : null,
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    TunnelNestProfileOptions: options,
    TextDecoder, TextEncoder, atob, btoa, URL, Blob, Event,
    setTimeout, clearTimeout, setInterval: () => 0,
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    fetch,
  });
  const source = require('./test-support/ui-source.cjs').applicationSource();
  vm.runInContext(source.slice(0, source.lastIndexOf('// START APPLICATION')), context);
  return { context, el, calls, storage };
}

test('keepalive presets map to args and round-trip through merge', () => {
  assert.deepEqual(options.keepalivePresets, {
    balanced: { interval: 15, max: 5, inactivity: 90 },
    aggressive: { interval: 10, max: 3, inactivity: 45 },
    battery: { interval: 30, max: 4, inactivity: 180 },
  });
  assert.equal(options.keepalivePresetFor({ interval: '30', max: '4', inactivity: '180' }), 'battery');
  assert.equal(options.keepalivePresetFor({ interval: 12, max: 4, inactivity: 180 }), 'custom');
  assert.match(options.validateKeepalive({ interval: 15, max: 5, inactivity: 75 }),
    /must be greater than keepalive interval × max missed keepalives \(15 × 5 = 75s\)/);
  assert.equal(options.validateKeepalive({ interval: 15, max: 5, inactivity: 76 }), null);
  const original = ['-mode', 'ssh', '-ssh-keepalive-interval', '15', '-ssh-keepalive-max', '5',
    '-ssh-inactivity-timeout', '90', '-max-conns', '5'];
  const edited = ['-mode', 'ssh', '-ssh-keepalive-interval', '10', '-ssh-keepalive-max', '3',
    '-ssh-inactivity-timeout', '45'];
  const merged = options.merge(original, edited);
  assert.deepEqual(options.keepaliveFromArgs(merged),
    { interval: '10', max: '3', inactivity: '45' });
  assert.equal(merged.filter((f) => f === '-ssh-keepalive-interval').length, 1);
  assert.ok(merged.includes('-max-conns'), 'unrelated args preserved');
  for (const id of ['sshKeepalivePreset', 'sshKeepaliveInterval', 'sshKeepaliveMax',
                    'sshInactivityTimeout', 'sshKeepaliveError'])
    assert.ok(html.includes(`id="${id}"`), id);
});

test('editor preset fills fields, editing switches to Custom, invalid blocks validation', () => {
  const { context, el } = fixture();
  const preset = el('sshKeepalivePreset');
  preset.value = 'aggressive';
  preset.listeners.change();
  assert.equal(el('sshKeepaliveInterval').value, 10);
  assert.equal(el('sshKeepaliveMax').value, 3);
  assert.equal(el('sshInactivityTimeout').value, 45);
  assert.equal(preset.value, 'aggressive');
  el('sshKeepaliveInterval').value = '12';
  el('sshKeepaliveInterval').listeners.input();
  assert.equal(preset.value, 'custom');
  el('sshInactivityTimeout').value = '30';
  el('sshInactivityTimeout').listeners.input();
  assert.equal(el('sshKeepaliveError').hidden, false);
  assert.match(el('sshKeepaliveError').textContent, /must be greater than/);
  const errors = vm.runInContext(`validateEditorValues({
    mode: 'ssh', host: 'h.example', sshPort: '443', username: 'u', password: 'p',
    sshKeepaliveInterval: '15', sshKeepaliveMax: '5', sshInactivityTimeout: '75'})`, context);
  assert.match(errors.sshInactivityTimeout, /must be greater than/);
  // applyArgs restores a saved preset.
  vm.runInContext(`applyArgs(['-mode','ssh','-H','h.example','-P','443','-u','u',
    '-ssh-keepalive-interval','30','-ssh-keepalive-max','4','-ssh-inactivity-timeout','180'])`, context);
  assert.equal(el('sshKeepalivePreset').value, 'battery');
  assert.equal(String(el('sshInactivityTimeout').value), '180');
});


test('DNS cache tile shows real counters only when present', () => {
  const { context, el } = fixture();
  vm.runInContext('latestStatus = { dnsCache: null }; renderDnsCache();', context);
  assert.equal(el('dnsCachePanel').hidden, true);
  vm.runInContext(`latestStatus = { dnsCache: { queries: 128, hits: 97, hitRate: 0.758, stale: 3, servfail: 1 } };
    renderDnsCache();`, context);
  assert.equal(el('dnsCachePanel').hidden, false);
  assert.equal(el('dnsCacheHitRate').textContent, '76% hit rate');
  assert.match(el('dnsCacheQueries').textContent, /128 queries · 97 hits/);
  assert.match(el('dnsCacheStale').textContent, /3 stale · 1 SERVFAIL/);
});

test('support bundle preview, redacted file, explicit upload, token never stored', async () => {
  const { context, el, calls, storage } = fixture();
  await vm.runInContext('buildSupportBundlePreview()', context);
  assert.match(el('supportBundleStatus').textContent, /2 file\(s\)/);
  assert.equal(el('supportBundleFiles').children.length, 2);
  await vm.runInContext(`previewSupportBundleFile('logs/redacted.log')`, context);
  assert.equal(el('supportBundlePreview').textContent, 'redacted contents');
  assert.ok(calls.some((c) => c.url.includes('support-bundle/file?bundleId=b1&name=logs%2Fredacted.log')));
  el('supportBundleEndpoint').value = 'https://support.example.com/upload';
  el('supportBundleToken').value = 'secret-token';
  assert.match(html, /id="supportBundleToken" type="password"/);
  await vm.runInContext('uploadSupportBundle()', context);
  const upload = calls.find((c) => c.name === 'support-bundle/upload');
  assert.deepEqual(upload.body, {
    bundleId: 'b1', endpoint: 'https://support.example.com/upload',
    token: 'secret-token', viaTunnel: true,
  });
  assert.equal(el('supportBundleToken').value, '', 'token cleared after upload');
  assert.ok(![...storage.values()].join(' ').includes('secret-token'),
    'token must never reach localStorage');
  assert.match(el('supportBundleStatus').textContent, /Upload uploaded/);
});

test('log retention loads and saves through settings endpoint', async () => {
  const { context, el, calls } = fixture();
  await vm.runInContext('loadLogRetention()', context);
  assert.equal(Number(el('logRetentionMaxFileMib').value), 4);
  assert.equal(Number(el('logRetentionMaxFiles').value), 10);
  el('logRetentionMaxFileMib').value = '8';
  el('logRetentionMaxFiles').value = '5';
  await vm.runInContext('saveLogRetention()', context);
  assert.deepEqual(calls.at(-1).body, { maxFileMib: 8, maxFiles: 5 });
  assert.match(el('logRetentionStatus').textContent, /up to 5 file\(s\) of 8 MiB/);
});

test('saved-log timeline groups by session/attempt with durations', () => {
  const { context } = fixture();
  const attempts = vm.runInContext(`parseLogTimeline([
    '2026-12-20T10:00:00.000Z [INFO] [CORE] session=s1 attempt=1 starting connection',
    '2026-12-20T10:00:04.000Z [INFO] [SSH] session=s1 attempt=1 connected and verified',
    '2026-12-20T10:02:04.000Z [WARN] [HEALTH] session=s1 attempt=1 degraded: dns leg failing',
    '2026-12-20T10:02:30.000Z [WARN] [CORE] session=s1 attempt=2 reconnecting after failure',
    '2026-12-20T10:05:00.000Z [ERROR] [CORE] session=s1 attempt=2 failed: unreachable',
  ].join('\\n'))`, context);
  assert.equal(attempts.length, 2);
  assert.deepEqual([...attempts[0].events.map((e) => e.kind)], ['start', 'connected', 'degraded']);
  assert.equal(attempts[0].events[1].offsetMs, 4000);
  assert.equal(attempts[0].durationMs, 124000);
  assert.deepEqual([...attempts[1].events.map((e) => e.kind)], ['start', 'reconnecting', 'failed']);
  const kinds = vm.runInContext(`[
    'Attempt 1 failed after 5ms; connected=0ms: refused', 'Connection state: disconnected', 'Connected in 0.3s',
  ].map(classifyLogEvent)`, context);
  assert.deepEqual([...kinds], ['failed', 'disconnected', 'connected']);
  assert.ok(html.includes('id="savedLogTimeline"') && html.includes('id="savedLogsText"'),
    'timeline plus raw view');
});

test('themes: built-ins, validation, apply via CSS variables', () => {
  assert.deepEqual(Object.keys(themes.BUILTIN_THEMES), ['emerald', 'ocean', 'sunset']);
  const custom = themes.validateTheme({
    name: 'Mine', accent: '#112233', radius: '18px', density: 'compact',
    fontScale: 2, mode: 'dark', evil: 'url(javascript:alert(1))',
  });
  assert.equal(custom.radius, 18);
  assert.equal(custom.fontScale, 1.25, 'clamped');
  assert.ok(!('evil' in custom), 'unknown fields dropped');
  assert.throws(() => themes.validateTheme({ name: 'X', accent: 'red; } body{display:none' }),
    /hex colour/);
  assert.throws(() => themes.validateTheme({ name: 'X', accent: '#112233', density: 'huge' }),
    /density/);
  const props = {};
  const doc = {
    documentElement: {
      dataset: { theme: 'dark' },
      style: { setProperty: (k, v) => { props[k] = v; } },
    },
    getElementById: () => null,
  };
  themes.applyTheme(themes.BUILTIN_THEMES.ocean, doc);
  assert.equal(props['--accent'], '#38BDF8', 'dark accent variant');
  assert.equal(props['--tn-radius'], '14px');
  assert.equal(doc.documentElement.dataset.uiTheme, 'ocean');
  assert.equal(doc.documentElement.dataset.density, 'compact');
  assert.ok(html.indexOf('tokens.css') < html.indexOf('base.css'), 'tokens load first');
  for (const id of ['uiThemeSelect', 'exportUiTheme', 'importUiTheme', 'importUiThemeFile'])
    assert.ok(html.includes(`id="${id}"`), id);
});
