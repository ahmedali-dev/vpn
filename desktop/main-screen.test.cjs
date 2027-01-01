// The SNI box, events, server tests and the graph: rules without a window,
// then the parts of the form that decide what the engine receives.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const sni = require('./ui/shared/sni.js');
const { describeEvent, eventStories } = require('./ui/features/events.js');
const read = (p) => fs.readFileSync(path.join(__dirname, 'ui', p), 'utf8');

test('pasted addresses become plain host names', () => {
  for (const [text, host] of [
    ['  Web.Example.com ', 'web.example.com'], ['https://web.example.com:443/a?b#c', 'web.example.com'],
    ['user@web.example.com', 'web.example.com'], ['web.example.com.', 'web.example.com'],
    ['bücher.example', 'xn--bcher-kva.example'], ['', ''],
  ]) assert.equal(sni.cleanHost(text), host, text);
});

test('the SNI check accepts names and refuses addresses', () => {
  for (const good of ['web.example.com', 'a-b.example.co', 'x_1.example.com']) assert.ok(sni.validHost(good), good);
  for (const bad of ['web', '192.0.2.1', 'a..b', '-a.example.com', 'a b.com', 'a'.repeat(64) + '.com'])
    assert.ok(!sni.validHost(bad), bad);
  assert.equal(sni.describeHost('').tone, '');
  assert.equal(sni.describeHost('web.example.com').tone, 'good');
  assert.equal(sni.describeHost('nope').tone, 'bad');
});

test('recent names: newest first, no doubles, without the current one', () => {
  const servers = [{ sni: 'c.example.com' }, { sni: null }, { sni: '' }, { sni: 'a.example.com' }];
  assert.deepEqual(sni.recentHosts(['a.example.com', 'b.example.com', 'bad'], servers, 'b.example.com'),
    ['a.example.com', 'c.example.com']);
  assert.deepEqual(sni.recentHosts('broken', []), []);
});

test('every event of the engine has plain words', () => {
  const engine = fs.readFileSync(path.join(__dirname, '../src/domain/history.rs'), 'utf8');
  const kinds = [...engine.slice(engine.indexOf('fn kind')).split('\n    }')[0].matchAll(/=> "(\w+)"/g)].map((m) => m[1]);
  assert.ok(kinds.length >= 9, kinds.join());
  for (const kind of kinds) assert.notEqual(describeEvent({ kind, detail: '', server: 'A', times: 1 }).title, kind);
  assert.deepEqual(describeEvent({ kind: 'failed', detail: 'E-SSH-AUTH', server: 'A', times: 3 }),
    { tone: 'warn', title: 'Could not connect to A', note: 'The server refused the login · 3 times' });
  assert.deepEqual(describeEvent({ kind: 'outage', detail: 'internet' }),
    { tone: 'warn', title: 'No internet', note: 'Waiting for it to return' });
});

test('a cut, its reason, the tries and the return are one line', () => {
  const at = (seconds) => new Date(Date.UTC(2027, 0, 1, 12, 0, seconds)).toISOString();
  const tell = (...events) => eventStories(events.map(([seconds, kind, detail = '', times = 1, server = 'A']) =>
    ({ at: at(seconds), kind, detail, times, server }))).map(({ tone, title, note }) => [tone, title, note]);
  assert.deepEqual(tell([0, 'connecting'], [1, 'failed', 'E-TRANSPORT'], [6, 'connected'],
    [600, 'outage', 'internet'], [605, 'lost', 'E-TRANSPORT'], [620, 'failed', 'E-TRANSPORT', 3], [650, 'connected'], [1500, 'disconnected']), [
    ['good', 'Connected to A', 'After 6 s · 1 failed try'],
    ['good', 'Back after 45 s', 'Connection lost · No internet · 3 failed tries · A'],
    ['', 'Disconnected', 'After 25 min'],
  ]);
  // Still going on, given up, and an outage long before a cut.
  assert.deepEqual(tell([0, 'lost', 'E-TRANSPORT'], [9, 'failed', 'E-TRANSPORT', 2]),
    [['warn', 'Connection lost', 'The server did not answer · 2 failed tries']]);
  assert.deepEqual(tell([0, 'lost', 'E-TRANSPORT'], [9, 'failed', 'E-TRANSPORT', 5], [10, 'blocked']),
    [['bad', 'Traffic is blocked', 'The server did not answer · 5 failed tries']]);
  assert.deepEqual(tell([0, 'outage', 'server'], [900, 'lost', 'E-TRANSPORT']).length, 2);
  assert.deepEqual(tell([0, 'connecting'], [2, 'stopped', 'E-SSH-AUTH']), [['bad', 'Stopped', 'The server refused the login']]);
});

test('the Ctrl shortcuts work in every keyboard layout and leave other keys alone', () => {
  const { run } = page();
  const key = (event) => run(`controlShortcut(${JSON.stringify(event)})`);
  assert.equal(key({ key: 's', code: 'KeyS', ctrlKey: true }), 'settings');
  assert.equal(key({ key: 'س', code: 'KeyS', ctrlKey: true }), 'settings');
  assert.equal(key({ key: 'م', code: 'KeyL', ctrlKey: true }), 'log');
  assert.equal(key({ key: 'L', code: 'KeyL', metaKey: true }), 'log');
  assert.equal(key({ key: 'S', code: 'KeyS', ctrlKey: true, shiftKey: true }), 'servers');
  for (const other of [{ key: 's', code: 'KeyS' }, { key: 's', ctrlKey: true, altKey: true }, { key: 'L', ctrlKey: true, shiftKey: true }, { key: 'c', code: 'KeyC', ctrlKey: true }])
    assert.equal(key(other), null);
});

test('a minimized sidebar leaves the names in the server window', () => {
  const rules = read('shell.css').split('\n').filter((line) => /collapsed.*\.rail(Server|Words|Edit)/.test(line));
  assert.equal(rules.length, 3);
  for (const rule of rules) assert.doesNotMatch(rule.replace(/\.serverRail (button)?\.rail\w+/g, ''), /\.rail(Server|Words|Edit)/);
});

test('the sidebar is minimized, opened again, and remembered', async () => {
  const { el, calls, run } = page();
  const engine = fs.readFileSync(path.join(__dirname, '../src/infrastructure/persistence.rs'), 'utf8');
  assert.match(engine, /"sidebar" => &\["expanded", "collapsed"\]/);
  await run('toggleSidebar()');
  assert.equal(run('document.body.dataset.sidebar'), 'collapsed');
  assert.match(el('sidebarToggle').title, /^Open/);
  assert.deepEqual(calls.find((c) => c.name === 'prefs').body, { key: 'sidebar', value: 'collapsed' });
  await run('toggleSidebar()');
  assert.equal(run('document.body.dataset.sidebar'), 'expanded');
  assert.equal(run(`controlShortcut({ key: 'b', code: 'KeyB', ctrlKey: true })`), 'sidebar');
});

test('questions are asked in the app, never by the system', async () => {
  const { applicationSource } = require('./test-support/ui-source.cjs');
  assert.doesNotMatch(applicationSource(), /(^|[^.\w])(confirm|alert|prompt)\(/m);
  const { el, run } = page();
  const ask = (danger) => run(`askUser({ title: 'T', text: 'X', yes: 'Do it', danger: ${danger} })`);
  let answer = ask(false);
  assert.equal(el('askDialog').open, true);
  assert.equal(el('askYes').textContent, 'Do it');
  el('askYes').onclick();
  assert.equal(await answer, true);
  answer = ask(true);
  el('askNo').onclick();
  assert.equal(await answer, false);
  answer = ask(true);
  el('askDialog').onclose(); // late, from the question before
  el('askDialog').close(); // closed with Escape
  el('askDialog').onclose();
  assert.equal(await answer, false);
});

test('the server window chooses, edits and deletes', async () => {
  const { el, calls, answers, run } = page();
  const server = (id) => ({ id, name: 'S' + id, mode: 'ssh', args: ['-mode', 'ssh', '-H', `s${id}.example.net`], sni: '' });
  answers.profiles = [server(1), server(2), server(3)];
  await run('loadProfiles()');
  run('toggleServerPopup()');
  assert.equal(el('serverPopup').open, true);
  assert.equal(el('serverPopupList').children.length, 3);
  el('serverPopupSearch').value = 's2';
  run('renderServerPopup()');
  assert.equal(el('serverPopupList').children.length, 1);
  await run('popupAction("choose", 2)');
  assert.equal(run('selectedProfileId'), 2);
  assert.equal(el('serverPopup').open, false);
  await run('popupAction("edit", 3)');
  assert.equal(el('host').value, 's3.example.net');
  run('toggleServerPopup()');
  const refused = run('popupAction("delete", 1)');
  el('cancelProfileDelete').onclick();
  el('profileDeleteDialog').onclose();
  await refused;
  assert.ok(!calls.some((c) => c.name === 'profiles/delete'), 'nothing is deleted without a yes');
  const deleted = run('popupAction("delete", 1)');
  answers.profiles = [server(2), server(3)];
  el('confirmProfileDelete').onclick();
  el('profileDeleteDialog').onclose();
  await deleted;
  assert.deepEqual(calls.find((c) => c.name === 'profiles/delete').body, { id: 1 });
  assert.equal(el('serverPopup').open, true, 'the window stays for the next server');
});

test('the docked log keeps its copy button, and the top of the graph fills the card', () => {
  const actions = /<div id="activityActions">.*?<\/div>/s.exec(read('index.html'))[0];
  assert.match(actions, /id="copyLog"/);
  assert.doesNotMatch(read('dialogs.css'), /:not\(\.isFullScreen\)[^{]*#copyLog[^{]*\{ display: none/);
  assert.match(read('dashboard.css'), /\.rates > \.ratePeak \{[^}]*grid-column: 1 \/ -1/);
  assert.doesNotMatch(read('dashboard.css'), /grid-template-areas/, 'the cards are below each other');
  const connect = /<section id="connectionSummary".*?<section class="card trafficCard"/s.exec(read('index.html'))[0];
  assert.match(connect, /id="homeSniBox"[^]*id="homeSniNone"[^]*<div id="serverPicker"/);
});

/* The application in a page whose elements all exist. */
function page() {
  const elements = new Map(), calls = [];
  const make = (id = '') => ({
    id, value: '', checked: false, hidden: false, textContent: '', className: '', open: false, title: '',
    dataset: {}, style: { setProperty() {} }, children: [], attributes: {},
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    addEventListener() {}, setAttribute(k, v) { this.attributes[k] = v; }, getAttribute(k) { return this.attributes[k]; },
    removeAttribute() {}, append(...n) { this.children.push(...n); }, appendChild(n) { this.children.push(n); return n; },
    replaceChildren(...n) { this.children = n; }, querySelector: () => make(), querySelectorAll: () => [],
    showModal() { this.open = true; }, show() { this.open = true; }, close() { this.open = false; },
    remove() {}, reset() {}, focus() {}, click() {}, dispatchEvent() { return true; }, contains: () => false, closest: () => null,
  });
  const el = (id) => elements.get(id) || elements.set(id, make(id)).get(id);
  const answers = {};
  const context = vm.createContext({
    document: { getElementById: el, createElement: () => make(), querySelectorAll: () => [], querySelector: () => null,
      addEventListener() {}, body: make(), documentElement: make(), activeElement: null },
    location: { hash: '#t', pathname: '/' }, history: { replaceState() {} },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} }, sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    TextDecoder, TextEncoder, atob, btoa, URL, Event: class {}, setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0,
    TunnelNestProfileOptions: require('./ui/profile-options.js'), TunnelNestProfileInput: require('./ui/profile-input.js'),
    window: {},
    fetch: async (url, request = {}) => {
      const name = String(url).replace('/api/', ''), body = request.body ? JSON.parse(request.body) : undefined;
      calls.push({ name, body });
      const answer = answers[name];
      return { ok: true, status: 200, json: async () => (typeof answer === 'function' ? answer(body) : answer ?? {}) };
    },
  });
  const source = require('./test-support/ui-source.cjs').applicationSource();
  vm.runInContext(source.slice(0, source.lastIndexOf('// START APPLICATION')), context);
  return { el, calls, answers, run: (code) => vm.runInContext(code, context) };
}
const plain = (value) => JSON.parse(JSON.stringify(value));

test('server tests are described honestly', () => {
  const { run } = page();
  const text = (check) => run(`describeCheck(${JSON.stringify(check)})`);
  assert.equal(text(undefined).text, 'Not tested');
  assert.equal(text({ login: 'rejected' }).text, 'Login refused');
  assert.equal(text({ login: 'accepted', delayMs: null, error: 'x' }).text, 'No data');
  assert.equal(text({ login: 'unknown', delayMs: null }).text, 'No answer');
  assert.equal(text({ login: 'accepted', delayMs: 118.6, downloadMbps: 24.31 }).text, '119 ms · 24 Mbit/s');
});

test('the graph scale is a round number above the highest speed', () => {
  const { run } = page();
  const top = (...mbit) => run(`graphTop(${JSON.stringify(mbit.map((m) => ({ down: m * 125000, up: 0 })))})`) / 125000;
  assert.equal(top(), 1);
  assert.deepEqual([0.5, 1.5, 4, 8, 15, 40, 90].map((m) => top(m)), [1, 2, 5, 10, 20, 50, 100]);
});

test('a WireGuard server is sent as written and keeps its own DNS', () => {
  const { el, run } = page();
  el('mode').value = 'wireguard';
  el('wgConfig').value = '[Interface]\nDNS = 10.0.0.1\n';
  el('tunDnsServer').value = '1.1.1.1';
  el('tunDnsServer2').value = '9.9.9.9';
  let args = plain(run('args()'));
  assert.equal(args[args.indexOf('-wg-config') + 1], '[Interface]\nDNS = 10.0.0.1');
  for (const flag of ['-tun-dns-server', '-tun-dns-server2', '-v2ray-link', '-H']) assert.ok(!args.includes(flag), flag);
  el('tunDnsServer').value = '8.8.8.8';
  args = plain(run('args()'));
  assert.equal(args[args.indexOf('-tun-dns-server') + 1], '8.8.8.8');
  assert.deepEqual(Object.keys(plain(run(`validateEditorValues({ mode: 'wireguard', wgConfig: ' ' })`))), ['wgConfig']);
});

test('saving only the SNI sends only the SNI', async () => {
  const { el, calls, answers, run } = page();
  const server = { id: 7, name: 'A', mode: 'ssh', args: ['-mode', 'ssh', '-H', 'a.example.net'], sni: 'old.example.com' };
  answers.profiles = [server];
  await run('loadProfiles()');
  run('selectedProfileId = 7; renderHomeSni()');
  assert.equal(el('homeSni').value, 'old.example.com');
  assert.equal(el('saveHomeSni').hidden, true);
  el('homeSni').value = 'https://New.example.com/';
  run('renderHomeSni()');
  assert.equal(el('saveHomeSni').hidden, false);
  await run('saveHomeSni()');
  assert.deepEqual(calls.find((c) => c.name === 'profiles/sni').body, { id: 7, sni: 'new.example.com' });
});

test('changing the SNI or the server never switches full-device VPN off', async () => {
  const { el, calls, answers, run } = page();
  const server = (id) => ({ id, name: 'S' + id, mode: 'ssh', args: ['-mode', 'ssh', '-H', `s${id}.example.net`, '-u', 'u', '-p', 'p'], sni: '' });
  let running = true;
  answers.profiles = [server(1), server(2)];
  answers.status = () => ({ state: running ? 'connected' : 'disconnected', tunActive: running, administrator: true, logs: '' });
  answers.stop = () => { running = false; return {}; };
  answers.start = () => { running = true; return {}; };
  await run('loadProfiles()');
  // Saved without -tun; it was switched on for this session only.
  run(`selectedProfileId = activeProfileId = 1; lastStartedArgs = ['-mode', 'ssh', '-tun']; administrator = true`);
  await run('poll()');
  el('homeSni').value = 'web.example.com';
  await run('saveHomeSni()');
  const change = run('chooseServer(2)');
  el('askYes').onclick();
  await change;
  const starts = calls.filter((c) => c.name === 'start').map((c) => c.body);
  assert.deepEqual(starts.map((s) => [s.id, s.args.includes('-tun')]), [[1, true], [2, true]]);
});

test('servers without SNI say so instead of showing the box', () => {
  const { el, run } = page();
  run(`savedProfiles = [{ id: 3, name: 'W', mode: 'xray', args: [], sni: null }]; selectedProfileId = 3; renderHomeSni()`);
  assert.equal(el('homeSniBox').hidden, true);
  assert.match(el('homeSniWhy').textContent, /neither TLS nor a WebSocket/);
});

test('a WireGuard server has the SNI box and keeps the name in the form', () => {
  const { el, run } = page();
  run(`savedProfiles = [{ id: 3, name: 'W', mode: 'wireguard', args: [], sni: 'web.example.com' }]; selectedProfileId = 3; renderHomeSni()`);
  assert.equal(el('homeSniBox').hidden, false);
  assert.equal(el('homeSni').value, 'web.example.com');
  assert.match(el('homeSniNote').textContent, /before WireGuard connects/);
  run(`applyArgs(['-mode', 'wireguard', '-wg-config', '[Interface]', '-wg-sni', 'web.example.com'])`);
  assert.equal(el('wgSni').value, 'web.example.com');
  const args = plain(run('args()'));
  assert.equal(args[args.indexOf('-wg-sni') + 1], 'web.example.com');
  el('wgSni').value = '';
  assert.equal(run('args()').includes('-wg-sni'), false);
});

test('the engine learns which server is started, so backups can take over', () => {
  assert.match(read('features/connection.js'), /api\("start", \{ args: values, id: activeProfileId/);
  assert.match(read('features/connection.js'), /connectPrivileged\(values, activeProfileId/);
});

test('a server without TLS shows its WebSocket host in the box', () => {
  const { el, run } = page();
  run(`savedProfiles = [{ id: 5, name: 'P', mode: 'xray', args: [], sni: 'web.example.com', sniIsHost: true }]; selectedProfileId = 5; renderHomeSni()`);
  assert.equal(el('homeSniBox').hidden, false);
  assert.equal(el('homeSniTitle').textContent, 'WebSocket host');
  assert.equal(el('homeSniNote').hidden, false);
  assert.equal(el('homeSni').value, 'web.example.com');
});

test('the form offers the field that has an effect', () => {
  const { el, run } = page();
  const shown = () => [!el('sniLinkBox').hidden, !el('wsHostBox').hidden, el('wsHostBox').dataset.sections];
  run('refreshTransportFields("ws", "none")');
  assert.deepEqual(shown(), [false, true, 'basic']);
  run('refreshTransportFields("ws", "tls")');
  assert.deepEqual(shown(), [true, true, 'advanced']);
  run('refreshTransportFields("", "")');
  assert.deepEqual(shown().slice(0, 2), [true, false]);
});

test('a lasting problem is shown once, as a toast', async () => {
  const { answers, run } = page();
  run('var toasts = []; showToast = (text, kind) => toasts.push([text, kind])');
  answers.status = { state: 'connected', logs: '', logError: 'The disk is full' };
  await run('poll()');
  await run('poll()');
  assert.deepEqual(plain(run('toasts')), [['The disk is full', 'error']]);
  // Known failures are explained in the state card.
  answers.status = { state: 'error', logs: '', error: 'refused', errorCode: 'E-SSH-AUTH' };
  await run('poll()');
  assert.equal(run('toasts.length'), 1);
});

test('editing from the main screen opens that server', () => {
  const { el, run } = page();
  run(`savedProfiles = [{ id: 1, name: 'A', mode: 'ssh', args: ['-mode', 'ssh', '-H', 'a.example.net'], sni: '' }, { id: 2, name: 'B', mode: 'ssh', args: ['-mode', 'ssh', '-H', 'b.example.net'], sni: '' }]; selectedProfileId = 2; renderServerPicker()`);
  el('editHomeServer').onclick();
  assert.equal(el('host').value, 'b.example.net');
  const lines = el('railServers').children;
  lines[0].children[1].onclick();
  assert.equal(el('host').value, 'a.example.net');
  assert.equal(run('selectedProfileId'), 2, 'editing does not choose a server');
});
