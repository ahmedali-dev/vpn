// Stitch design wiring tests (v8.6 enhancement): stitch.css loads last,
// carries the Stitch tokens/layout, and preserves dialog/card fixes.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const ui = (...parts) => fs.readFileSync(path.join(__dirname, 'ui', ...parts), 'utf8');
const stitch = ui('stitch.css');

test('stitch.css wired last and registered, no external assets', () => {
  const html = ui('index.html');
  const order = ['style.css', 'orbit.css', 'polish.css', 'console.css', 'nest.css', 'stitch.css']
    .map((name) => html.indexOf(name));
  assert.ok(order.every((i) => i >= 0));
  assert.deepEqual([...order].sort((a, b) => a - b), order, 'load order');
  const assets = fs.readFileSync(
    path.join(__dirname, '..', 'src/interfaces/control/assets.rs'), 'utf8');
  assert.ok(assets.includes('"/stitch.css"'));
  assert.ok(assets.includes('/desktop/ui/stitch.css'));
  assert.ok(!/https?:\/\//.test(stitch), 'no CDN/external requests in app CSS');
  assert.ok(!stitch.includes('!important'), 'stitch wins by specificity/order');
});

test('stitch tokens: emerald, green-black dark, mint-white light, named fonts', () => {
  assert.match(stitch, /--mint: #34D399;/);
  assert.match(stitch, /html\[data-theme="dark"\] \{[^}]*--bg: #0E1511;/s);
  assert.match(stitch, /html\[data-theme="dark"\] \{[^}]*--stitch-panel: #161D19;/s);
  assert.match(stitch, /html\[data-theme="dark"\] \{[^}]*--accent: #5AF0B3;/s);
  assert.match(stitch, /:root \{[^}]*--bg: #F4FBF4;/s);
  assert.match(stitch, /--tertiary-container: #FFA668;/);
  assert.match(stitch, /--sans: "Instrument Sans"/);
  assert.match(stitch, /--display: "Red Hat Text"/);
  assert.match(stitch, /--mono: "Red Hat Mono"/);
});

test('stitch layout: header no sidebar, Active Tunnel rail, library+quality right', () => {
  assert.match(stitch, /\.appRail \{ display: none; \}/);
  assert.match(stitch, /#dashboard\.dashboard \{[^}]*grid-template-columns: minmax\(0, 4fr\) minmax\(0, 8fr\);/s);
  assert.match(stitch, /\.dashboard > \.networkPanel \{\s*grid-column: 2; grid-row: 2;/);
  assert.match(stitch, /#newProfileNav::after \{\s*content: "Add \/ Import";/);
  assert.match(stitch, /button\.runProfile \{[^}]*background: var\(--accent\);/s);
  assert.match(stitch, /\.consoleStatusBar[^{]*\{[^}]*left: 0; right: 0; bottom: 0;/s);
  const navigation = ui('features', 'navigation.js');
  assert.match(navigation, /connectionTitle"\)\.textContent = "Active Tunnel"/);
});

test('preserved fixes: log layer, card actions, sheets, reduced motion', () => {
  const nest = ui('nest.css');
  assert.match(nest, /dialog#connectionLogDialog \{\s*z-index: 950;/);
  assert.match(stitch, /button\.runProfile \{\s*order: 99;/);
  assert.match(stitch, /@media \(max-width: 640px\)/);
  assert.match(stitch, /@media \(prefers-reduced-motion: reduce\)/);
  const activity = ui('features', 'activity.js');
  assert.match(activity, /connected: "Tunnel Active",/);
  assert.match(activity, /disconnected: "Disconnected",/);
});
