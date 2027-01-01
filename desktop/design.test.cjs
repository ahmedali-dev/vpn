// Design wiring: five small stylesheets, loaded in order, served by the
// app, offline, and keeping the behaviour the interface depends on.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');

const ui = (...p) => fs.readFileSync(path.join(__dirname, 'ui', ...p), 'utf8');
const SHEETS = ['tokens', 'base', 'shell', 'dashboard', 'dialogs'].map((n) => n + '.css');
const css = Object.fromEntries(SHEETS.map((n) => [n, ui(n)]));
const all = Object.values(css).join('\n');

test('stylesheets are complete, ordered, registered and offline', () => {
  const html = ui('index.html');
  assert.deepEqual([...html.matchAll(/href="([^"]+\.css)"/g)].map((m) => m[1]), SHEETS);
  assert.deepEqual(fs.readdirSync(path.join(__dirname, 'ui')).filter((n) => n.endsWith('.css')).sort(),
    [...SHEETS].sort());
  const assets = fs.readFileSync(path.join(__dirname, '..', 'src/interfaces/control/assets.rs'), 'utf8');
  for (const name of SHEETS) assert.ok(assets.includes(`"${name}"`), name);
  assert.ok(!/https?:\/\/|@import/.test(all), 'no external requests');
});

test('tokens live in tokens.css and cover both themes', () => {
  assert.match(css['tokens.css'], /:root \{[^}]*--accent: /s);
  assert.match(css['tokens.css'], /html\[data-theme="dark"\] \{[^}]*--bg: /s);
});

test('hidden wins, and it is the only !important', () => {
  assert.match(css['base.css'], /\[hidden\] \{ display: none !important; \}/);
  assert.equal(all.match(/!important/g).length, 1);
});

test('layering: dialogs, connection log, toasts', () => {
  const d = css['dialogs.css'];
  assert.match(d, /dialog \{[^}]*position: fixed;[^}]*inset: 0;[^}]*z-index: 1000;[^}]*margin: auto;/s);
  assert.match(d, /\.logCard\.isFullScreen \{[^}]*z-index: 950;/);
  assert.match(d, /\.consoleToasts \{[^}]*z-index: 1100;[^}]*pointer-events: none;/s);
  assert.match(d, /\.consoleToast \{[^}]*pointer-events: auto;/s);
  assert.match(d, /@media \(max-width: 640px\)[^}]*dialog[^}]*width: 100vw;[^}]*height: 100dvh;/s);
});

test('connection states, focus and reduced motion are styled', () => {
  for (const state of ['protected', 'checking', 'connecting', 'reconnecting', 'degraded', 'failed'])
    assert.ok(all.includes(`[data-panel-state="${state}"]`), state);
  assert.match(css['base.css'], /:focus-visible/);
  assert.match(css['base.css'], /prefers-reduced-motion: reduce/);
});

test('profile cards: no crushed names, actions pinned to the bottom', () => {
  const d = css['dashboard.css'];
  assert.match(d, /minmax\(min\(280px, 100%\), 1fr\)/);
  assert.match(d, /\.profileCard \{[^}]*flex-direction: column;[^}]*height: 100%;/s);
  assert.match(d, /-webkit-line-clamp: 2;[^}]*overflow-wrap: normal;/s);
  assert.match(d, /\.profileCardActions \{[^}]*margin-top: auto;/s);
  const library = ui('features', 'profile-library.js');
  assert.ok(library.includes('pick.title = p.name;'), 'full name tooltip');
  assert.ok(library.includes('title.querySelector("p").title ='), 'endpoint tooltip');
});

test('command palette markup is wired', () => {
  const html = ui('index.html');
  for (const id of ['commandPalette', 'commandPaletteInput', 'commandPaletteList', 'commandPaletteNav'])
    assert.ok(html.includes(`id="${id}"`), id);
  assert.match(html, /role="listbox"/);
  assert.match(html, /aria-activedescendant/);
});

test('status panel keeps its titles', () => {
  assert.match(ui('features', 'navigation.js'), /function showPage/);
  assert.match(ui('features', 'tunnel-panel.js'), /protected: \{ title: "Connected"/);
});

test('every element and file the scripts use exists', () => {
  const html = ui('index.html');
  const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(new Set(ids).size, ids.length, 'no id is used twice');
  const scripts = [...html.matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]);
  const assets = fs.readFileSync(path.join(__dirname, '..', 'src/interfaces/control/assets.rs'), 'utf8');
  for (const file of scripts) {
    assert.ok(assets.includes(`"${file}"`), file + ' is served');
    for (const [, id] of ui(file).matchAll(/\$\("([\w-]+)"\)/g))
      assert.ok(ids.includes(id), `${file} uses #${id}`);
  }
  for (const file of JSON.parse(ui('script-manifest.json'))) assert.ok(scripts.includes(file), file);
});

test('palette fuzzy search ranks real actions', () => {
  const palette = require('./ui/features/command-palette.js');
  assert.ok(palette.fuzzyScore('conn', 'Connect selected profile') > 0);
  assert.ok(palette.fuzzyScore('lg', 'open logs') > 0);
  assert.equal(palette.fuzzyScore('zzzz', 'Connect selected profile'), -1);
  const src = ui('features','command-palette.js');
  for (const id of ['quickConnect','quickTun','logsNav','settingsNav','themeToggle',
                    'buildSupportBundle','searchProfiles'])
    assert.ok(src.includes(`"${id}"`), 'palette uses existing #' + id);
  assert.match(src, /metaKey \|\| event\.ctrlKey/);
  assert.match(src, /ArrowDown/); assert.match(src, /ArrowUp/);
  assert.match(src, /"Enter"/); assert.match(src, /"Escape"/);
  assert.ok(!/api\(/.test(src), 'palette adds no backend surface');
});

test('log blocks parse real lines and copy per line', () => {
  const dash = ui('features','live-log.js');
  assert.match(ui('features','log-view.js'), /function parseLogLine/);
  assert.match(dash, /logBlock/); assert.match(dash, /logCopy/);
  assert.match(dash, /Copy this log line/);
});

test('the desktop package and the engine have the same version', () => {
  const cargo = fs.readFileSync(path.join(__dirname,'..','Cargo.toml'),'utf8').match(/^version = "([^"]+)"/m)[1];
  assert.equal(JSON.parse(fs.readFileSync(path.join(__dirname,'package.json'),'utf8')).version, cargo);
});

test('Ocean has no pink, and its texts are easy to read', () => {
  const block = (selector) => Object.fromEntries([...css['tokens.css'].split(`\n${selector} {`)[1].split('}')[0]
    .matchAll(/(--[\w-]+): (#[0-9a-f]{6});/g)].map((m) => [m[1], m[2]]));
  const light = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
    .reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
  const contrast = (a, b) => { const [x, y] = [light(a), light(b)].sort((m, n) => n - m); return (x + 0.05) / (y + 0.05); };
  for (const selector of ['html[data-ui-theme="ocean"]', 'html[data-ui-theme="ocean"][data-theme="dark"]']) {
    const c = block(selector), red = parseInt(c['--sni'].slice(1, 3), 16), green = parseInt(c['--sni'].slice(3, 5), 16);
    assert.ok(red < green, 'the SNI colour is aqua');
    for (const text of ['--sni', '--ink', '--muted', '--amber']) assert.ok(contrast(c[text], c['--sni-soft']) >= 4.5, `${selector} ${text}`);
    for (const text of ['--ink', '--muted']) assert.ok(contrast(c[text], c['--soft']) >= 4.5, `${selector} ${text}`);
  }
});
