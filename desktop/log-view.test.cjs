'use strict';
const test = require('node:test'), assert = require('node:assert/strict');
const { parseLogLine, logRows, describeLogFailure } = require('./ui/features/log-view.js');
globalThis.failureAdvice = require('./ui/features/tunnel-panel.js').failureAdvice;
const at = (s, level, component, ids, text) => `2026-12-31T01:00:${String(s).padStart(2, '0')}.000Z [${level}] [${component}] [session=ab12cd34${ids}] ${text}`;
const failed = (s, n, reason = 'connection refused') =>
  at(s, 'ERROR', 'CONNECT', ` attempt=${n} code=E-TRANSPORT`, `Attempt ${n} failed after ${n}ms; connected=0ms: ${reason} [E-TRANSPORT: check the physical network or try another]`);

test('lines are read with their ids, also inside the old helper header', () => {
  const inner = failed(1, 3);
  const old = `2026-12-31T01:00:09.000Z [ERROR] [HELPER] [session=ffffffff] ${inner}`;
  for (const line of [inner, old]) {
    const entry = parseLogLine(line);
    assert.deepEqual([entry.component, entry.session, entry.attempt, entry.code], ['CONNECT', 'ab12cd34', 3, 'E-TRANSPORT']);
  }
  assert.equal(logRows(old).rows[0].line, inner);
  assert.equal(parseLogLine('plain text').text, 'plain text');
});
test('routine core output is hidden, core warnings are not', () => {
  const text = [
    at(1, 'INFO', 'CORE/STDOUT', '', 'tunneling request'), at(2, 'WARN', 'CORE/STDOUT', '', 'core trouble'),
    at(3, 'INFO', 'HEARTBEAT', '', 'heartbeat'), at(4, 'INFO', 'STATE', '', 'Connection state: connected'),
  ].join('\n');
  const view = logRows(text);
  assert.deepEqual(view.rows.map((r) => r.entry.component), ['CORE/STDOUT', 'STATE']);
  assert.equal(view.hidden, 2);
  assert.equal(logRows(text, { details: true }).rows.length, 4);
  assert.equal(logRows(text, { query: 'tunneling' }).rows.length, 1, 'a search looks through everything');
  assert.equal(logRows(text, { level: 'WARN' }).rows.length, 1);
});
test('repeated failures become one row with a count and a plain reason', () => {
  const text = [
    at(1, 'INFO', 'STATE', '', 'Connection state: connecting'),
    ...[1, 2, 3, 4].flatMap((n) => [at(n, 'INFO', 'STAGE', ` attempt=${n}`, 'TLS discovery started'), failed(n, n), at(n, 'WARN', 'RECONNECT', ` attempt=${n}`, `Retrying in ${n}ms`)]),
    at(9, 'ERROR', 'SESSION', ' attempt=4 code=E-TRANSPORT', 'connection refused'),
  ].join('\n');
  const { rows } = logRows(text);
  assert.deepEqual(rows.map((r) => r.entry.component), ['STATE', 'STAGE', 'CONNECT', 'RECONNECT']);
  assert.equal(rows[2].count, 4);
  const failure = describeLogFailure(rows[2]);
  assert.equal(failure.title, 'Failed 4 times');
  assert.match(failure.reason, /server did not answer/);
  assert.match(failure.fix, /internet connection/);
  assert.equal(logRows(text, { details: true }).rows.length, 14);
});
test('different reasons and a connection in between are not merged', () => {
  const connected = at(2, 'INFO', 'CONNECT', ' attempt=2', 'Connected in 0.3s');
  assert.equal(logRows([failed(1, 1), failed(2, 2, 'timed out')].join('\n')).rows.length, 2);
  assert.equal(logRows([failed(1, 1), connected, failed(3, 3)].join('\n')).rows.length, 3);
});

test('each new attempt gets one heading, and a first attempt needs none', () => {
  const { attemptHeading } = require('./ui/features/log-view.js');
  const previous = { key: '' };
  const seen = [[0], [1], [1], [2], [0], [2], [3]].map(([attempt]) => attemptHeading({ session: 'a', attempt }, previous));
  assert.deepEqual(seen, ['', '', '', 'Attempt 2', '', '', 'Attempt 3']);
  assert.equal(attemptHeading({ session: 'b', attempt: 1 }, previous), 'Attempt 1');
});
test('level counts follow the search but not the chosen level', () => {
  const line = (level, text) => `2026-12-31T01:00:00Z [${level}] [STATE] [session=a] ${text}`;
  const text = [line('INFO', 'one'), line('WARN', 'two'), line('ERROR', 'two')].join('\n');
  assert.deepEqual(logRows(text, { level: 'WARN' }).counts, { ALL: 3, INFO: 1, WARN: 1, ERROR: 1 });
  assert.deepEqual(logRows(text, { level: 'WARN', query: 'two' }).counts, { ALL: 2, INFO: 0, WARN: 1, ERROR: 1 });
});
test('scrolling up pauses auto-scroll; new lines, resizing and the end do not', () => {
  const { followAfterScroll } = require('./ui/features/log-view.js');
  const at = (top, height = 1000, view = 200) => ({ top, height, view });
  assert.equal(followAfterScroll(at(800), at(500), true), false);
  assert.equal(followAfterScroll(at(500), at(600), false), false);
  assert.equal(followAfterScroll(at(500), at(800), false), true);
  assert.equal(followAfterScroll(at(800), at(800, 1300), true), true);
  assert.equal(followAfterScroll(at(800), at(500, 1000, 400), true), true);
});
test('the connection log is a card under the graph, and can be hidden and expanded', () => {
  const fs = require('node:fs'), path = require('node:path');
  const read = (file) => fs.readFileSync(path.join(__dirname, 'ui', file), 'utf8');
  assert.match(read('index.html'), /class="card trafficCard"[^]*?<\/section>\s*<section id="connectionLog" class="card logCard"/);
  assert.match(read('features/live-log.js'), /setPref\("connectionLog", shown \? "shown" : "hidden"\)/);
  assert.match(read('features/navigation.js'), /"Escape" \|\| !connectionLogExpanded\) return;/);
  const engine = fs.readFileSync(path.join(__dirname, '..', 'src/infrastructure/persistence.rs'), 'utf8');
  assert.match(engine, /"connectionLog" => &\["shown", "hidden"\]/);
});
test('Xray start notices are routine, but its other warnings still show', () => {
  const line = (text) => `2026-12-31T01:44:12Z [WARN] [CORE/STDOUT] [session=a attempt=1] 2026/12/31 04:44:12.153211 [Warning] ${text}`;
  const text = ['common/errors: The feature VMess is deprecated, please migrate', 'core: Xray 26.12.22 started', 'app/proxyman: connection failed'].map(line).join('\n');
  const { rows, hidden } = logRows(text);
  assert.equal(hidden, 2);
  assert.equal(rows[0].entry.text, 'app/proxyman: connection failed');
  assert.match(rows[0].line, /04:44:12\.153211/); // a copied line stays complete
  assert.equal(logRows(text, { details: true }).rows.length, 3);
});
test('connections cut together become one plain line; other core warnings stay', () => {
  const line = (time, text) => `2026-12-31T09:15:${time}Z [WARN] [CORE/STDOUT] [session=a attempt=1] 2026/12/31 12:15:24.589680 [Info] ${text}`;
  const cut = (id) => `[${id}] app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/vmess/outbound: connection ends > websocket: close 1006 (abnormal closure): unexpected EOF`;
  const text = [line('24.590', cut(1)), '2026-12-31T09:15:24.590Z [WARN] [TRANSPORT] [session=a attempt=1] Upstream error burst', line('24.590', cut(2)),
    line('24.590', '[2] app/routing: failed to handle UDP input > io: read/write on closed pipe'), line('55.100', cut(3)), line('55.200', '[4] proxy: failed to process outbound traffic > invalid user')].join('\n');
  const { rows } = logRows(text);
  assert.deepEqual(rows.map((row) => row.count), [3, 1, 1, 1]);
  assert.match(describeLogFailure(rows[0]).title, /^3 app connections were cut$/);
  assert.match(describeLogFailure(rows[2]).reason, /closed it, not/);
  assert.equal(describeLogFailure(rows[3]), null);
  assert.equal(logRows(text, { details: true }).rows.length, 6);
});
test('timeouts while the server is unreachable become one line; other failures stay', () => {
  const line = (time, reason) => `2026-12-31T10:${time}Z [WARN] [CORE/STDOUT] [session=a attempt=1] 2026/12/31 13:27:54.363985 [Info] [33974] app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/vmess/outbound: failed to find an available destination > common/retry: [transport/internet/websocket: failed to dial WebSocket > ${reason}] > common/retry: all retry attempts failed`;
  const text = [line('24:32.558', 'dial tcp 192.0.2.1:80: i/o timeout'),
    '2026-12-31T10:24:40.569Z [WARN] [HEALTH] [session=a attempt=1] Probe cycle failed 1/3',
    line('25:10.340', 'read tcp 10.0.0.2:1->192.0.2.1:80: i/o timeout'), line('26:00.320', 'dial tcp 192.0.2.1:80: operation was canceled'),
    line('26:05.000', 'websocket: bad handshake'), line('28:30.000', 'dial tcp 192.0.2.1:80: i/o timeout')].join('\n');
  const { rows } = logRows(text);
  assert.deepEqual(rows.map((row) => row.count), [3, 1, 1, 1]);
  const first = describeLogFailure(rows[0]);
  assert.equal(first.title, '3 app connections got no answer');
  assert.match(first.reason, /\(\d\d:24:32 to \d\d:26:00\)/);
  assert.equal(describeLogFailure(rows[2]), null); // a wrong path is not an outage
  assert.equal(logRows(text, { details: true }).rows.length, 6);
});
test('SSH connections that failed during an interruption become one line', () => {
  const line = (time, text, component = 'SOCKS') => `2026-12-31T20:${time}Z [WARN] [${component}] [session=a attempt=1] ${text}`;
  const text = [line('40:19.361', 'SSH forwarding to 1.1.1.1:53 failed (SOCKS reply 3): Disconnected'),
    line('40:19.400', 'SSH forwarding to 9.9.9.9:53 failed (SOCKS reply 3): all SSH pool sessions are closed'),
    line('40:49.361', 'SSH forwarding to example.com:443 failed (SOCKS reply 4): timed out after 30s'),
    line('40:50.000', 'SSH forwarding to example.com:25 failed (SOCKS reply 2): administratively prohibited')].join('\n');
  const { rows } = logRows(text);
  assert.deepEqual(rows.map((row) => row.count), [3, 1]);
  assert.equal(describeLogFailure(rows[0]).title, '3 app connections could not be opened');
  assert.equal(describeLogFailure(rows[1]), null); // a refusal is not an interruption
});
