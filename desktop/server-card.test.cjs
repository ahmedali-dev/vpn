// Server/profile card layout (v8.3.2): the legacy orbit/style grid made
// .profileCard multi-column, squeezing the title until the profile name
// broke character per line. Nest now owns the card as a flex column in a
// library grid that never creates an unreadably narrow card.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');

const ui = (...parts) => fs.readFileSync(path.join(__dirname, 'ui', ...parts), 'utf8');
const nest = ui('nest.css');
const cardSection = nest.slice(nest.indexOf('v8.3.2: server/profile card'));

test('library grid never creates a card narrower than 320px', () => {
  assert.ok(cardSection.length > 0, 'v8.3.2 card section present');
  assert.match(cardSection,
    /\.profileCards \{[^}]*grid-template-columns: repeat\(auto-fill, minmax\(min\(320px, 100%\), 1fr\)\);/s);
  assert.match(cardSection, /\.profileCards \{[^}]*align-items: stretch;/s);
});

test('card is a full-width flex column, actions pinned to the bottom', () => {
  assert.match(cardSection,
    /\.profileCard \{[^}]*display: flex; flex-direction: column;[^}]*height: 100%;/s);
  assert.match(cardSection, /\.profileCard > \* \{ min-width: 0; max-width: 100%; \}/);
  assert.match(cardSection,
    /\.profileCardActions \{[^}]*flex-wrap: nowrap;[^}]*margin-top: auto;/s);
});

test('name clamps to two lines and endpoint truncates, never char-per-line', () => {
  assert.match(cardSection,
    /\.profilePick \{[^}]*-webkit-line-clamp: 2;[^}]*overflow-wrap: normal; word-break: normal;/s);
  assert.match(cardSection,
    /\.profileCardTitle > p \{[^}]*white-space: nowrap; overflow: hidden; text-overflow: ellipsis;[^}]*overflow-wrap: normal;/s);
  assert.match(cardSection, /\.cardTop \{[^}]*flex-wrap: nowrap;/s);
  assert.match(cardSection, /\.profileMode \{[^}]*white-space: nowrap;/s);
  assert.match(cardSection, /\.cardStatus \{ white-space: nowrap;/);
  const library = ui('features', 'profile-library.js');
  assert.ok(library.includes('pick.title = p.name;'), 'full name tooltip');
  assert.ok(library.includes('title.querySelector("p").title ='), 'endpoint tooltip');
});

test('badges wrap cleanly and narrow cards shrink/wrap actions gracefully', () => {
  assert.match(cardSection, /\.profileBadges \{[^}]*flex-wrap: wrap;/s);
  assert.match(cardSection, /\.badgeChip\[data-kind="trust"\] \{ flex: 1 1 100%; \}/);
  assert.match(cardSection, /@container \(max-width: 350px\)/);
  assert.match(cardSection, /@container \(max-width: 305px\) \{[^}]*\.profileCardActions \{ flex-wrap: wrap; \}/s);
  // Same audit for selected profile / metrics / share formats.
  assert.match(cardSection, /\.selectedConnection strong, \.selectedConnection small \{[^}]*text-overflow: ellipsis;/s);
  assert.match(cardSection, /\.connectionMetrics dd, \.qualityMetrics dd \{[^}]*overflow-wrap: normal;/s);
});
