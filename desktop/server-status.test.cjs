const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const status = require('./ui/features/server-status.js');
const read = (p) => fs.readFileSync(path.join(__dirname, 'ui', p), 'utf8');

test('server status and timer formatting', () => {
  assert.equal(status.serverStatusText(), 'Not checked');
  assert.equal(status.serverStatusText({ state: 'online', ms: 83.6 }), 'Online · 84 ms');
  assert.equal(status.serverStatusText({ state: 'offline' }), 'Unreachable');
  assert.equal(status.formatUptime(3723000), '01:02:03');
});

test('server checks are on demand; connecting never waits on them', () => {
  assert.doesNotMatch(read('features/connection.js'), /checkServers|profiles\/latency/);
  assert.match(read('features/server-status.js'), /\$\("checkServers"\)\.onclick = checkServers/);
});

test('the log opens, docked, when a connection starts', () => {
  const start = read('features/connection.js');
  assert.match(start, /connectionLogDismissed = false;/);
  assert.match(start, /connectionLogCompact = true;/);
});
