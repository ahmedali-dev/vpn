// Nest design wiring tests (v8.3): nest.css loads after console.css and
// is registered as a served asset, tokens/fonts/radius match the
// approved stitch brief, responsive leftovers are folded in, and the
// CSS !important budget shrank instead of growing.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');

const ui = (...parts) => fs.readFileSync(path.join(__dirname, 'ui', ...parts), 'utf8');
const nest = ui('nest.css');

test('nest.css is wired last in index.html and registered in assets.rs', () => {
  const html = ui('index.html');
  const order = ['style.css', 'orbit.css', 'polish.css', 'console.css', 'nest.css']
    .map((name) => html.indexOf(name));
  assert.ok(order.every((i) => i >= 0), 'all stylesheets linked');
  assert.deepEqual([...order].sort((a, b) => a - b), order, 'load order');
  assert.ok(html.includes('<title>TunnelNest</title>')); // v8.4 Stitch title
  const assets = fs.readFileSync(
    path.join(__dirname, '..', 'src/interfaces/control/assets.rs'), 'utf8');
  assert.ok(assets.includes('"/nest.css"'), 'nest.css served by the control API');
  assert.ok(assets.includes('/desktop/ui/nest.css'));
});

test('nest tokens: deep-space dark, mint accent, sans UI, mono data', () => {
  assert.match(nest, /html\[data-theme="dark"\] \{[^}]*--bg: #060a13;/s);
  assert.match(nest, /html\[data-theme="dark"\] \{[^}]*--accent: #2ee6a8;/s);
  assert.match(nest, /:root \{[^}]*--accent: #067a57;/s);
  assert.match(nest, /--sans: -apple-system/);
  assert.match(nest, /body \{\s*font-family: var\(--sans\)/);
  assert.match(nest, /button, input, select, textarea \{ font-family: var\(--sans\)/);
  // Mono only for data surfaces.
  assert.match(nest, /kbd, \.consolePrompt, \.consoleStatusBar, \.connectionMetrics dd,/);
  assert.match(nest, /\.profileCardTitle > p, \.cardMeta strong, pre/);
  // Dropdowns are sans in Nest (Console mono rule retired with approval).
  assert.match(nest, /\.selectTrigger \{[^}]*font-family: var\(--sans\)/s);
  assert.match(nest, /\.selectOption \{[^}]*font-family: var\(--sans\)/s);
  assert.match(nest, /#profileActionsMenu, \.profileActionsMenu \{[^}]*font-family: var\(--sans\)/s);
});

test('nest surfaces: glass panels 20-24px, orb glow, state semantics kept', () => {
  assert.match(nest, /--nest-glass: linear-gradient/);
  assert.match(nest, /\.panel, \.dashboard > \.profileLibrary[^{]*\{[^}]*border-radius: 22px;/s);
  assert.match(nest, /dialog:not\(#connectionLogDialog\) \{ border-radius: 24px; \}/);
  assert.match(nest, /\.connectionSummary \.reactor::before/);
  assert.match(nest, /@keyframes nestOrbBreathe/);
  assert.match(nest, /body\.isConnected \.connectionSummary > \.quickConnect \{[^}]*color: var\(--danger\)/s);
  assert.match(nest, /body\[data-connection-state="error"\] \.connectionSummary > \.quickConnect/);
  assert.match(nest, /\.consoleToast \{[^}]*font-family: var\(--sans\)/s);
  assert.match(nest, /\.consoleStatusBar \{[^}]*background: var\(--nest-glass\)/s);
});

test('responsive leftovers: 2-row toolbar, compact Favorite, teal eyebrows', () => {
  assert.match(nest, /\.filters \{ order: 1;/);
  assert.match(nest, /\.profileSearch \{\s*order: 2;/);
  assert.match(nest, /\.librarySelect \{\s*order: 3;/);
  assert.match(nest, /#measureAllLatency \{\s*order: 4; margin-left: auto;/);
  assert.match(nest, /label\.choice:has\(#profileFavorite\) \{[^}]*min-height: 46px;/s);
  // Light-theme eyebrows beat the polish.css slate !important rule.
  assert.match(nest, /\.eyebrow[^{]*\{[^}]*color: var\(--teal\) !important;/s);
  // Large screens and small sheets.
  assert.match(nest, /@media \(min-width: 1600px\)[^}]*max-width: 1560px/s);
  assert.match(nest, /@media \(min-width: 1600px\)[\s\S]*?\.profileCards \{ grid-template-columns: repeat\(2,/);
  assert.match(nest, /@media \(max-width: 640px\)[\s\S]*?dialog\.clarityEditor \{\s*border-radius: 0;/);
  assert.match(nest, /@media \(max-height: 620px\)/);
});

test('css !important budget shrank: total 159, nest stays lean', () => {
  const counts = {};
  for (const name of fs.readdirSync(path.join(__dirname, 'ui'))) {
    if (name.endsWith('.css'))
      counts[name] = (ui(name).match(/!important/g) || []).length;
  }
  assert.equal(counts['nest.css'], 18);
  assert.equal(counts['console.css'], 51);
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  assert.equal(total, 159);
  assert.ok(total < 237, 'budget must shrink, not grow');
  const budget = fs.readFileSync(
    path.join(__dirname, '..', 'scripts/css_important_budget.py'), 'utf8');
  assert.match(budget, /BASELINE = 159/);
});
