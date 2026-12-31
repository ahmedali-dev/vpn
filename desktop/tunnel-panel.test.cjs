'use strict';
// The status panel: honest states, one next step, real speed figures.
const test = require('node:test'), assert = require('node:assert/strict');
globalThis.formatLatency = (ms) => (Number.isFinite(ms) ? `${ms} ms` : null);
globalThis.connectionState = 'disconnected';
const panel = require('./ui/features/tunnel-panel.js');
const { USAGE_PRESETS, usagePresetFor } = require('./ui/features/editor-sections.js');
const describe = (status, state, now) => panel.describePanel(status, state, true, now);

test('green needs proof: a running core alone is only "checking"', () => {
  assert.equal(panel.panelState({ health: { state: 'healthy' } }, 'connected'), 'protected');
  for (const health of ['unverified', '', undefined])
    assert.equal(panel.panelState({ health: { state: health } }, 'connected'), 'checking');
  assert.equal(panel.panelState(null, 'connected'), 'checking');
  assert.equal(panel.panelState({ health: { state: 'degraded' } }, 'connected'), 'degraded');
});

test('proxy mode never claims that the whole device is covered', () => {
  const healthy = { health: { state: 'healthy' } };
  assert.match(describe(healthy, 'connected').hint, /Apps that use the local proxy/);
  assert.match(describe({ ...healthy, tunActive: true }, 'connected').hint, /All traffic/);
});

test('reconnecting shows the countdown, the block and a way to hurry', () => {
  const now = Date.parse('2026-12-30T12:00:00Z');
  const status = {
    tunActive: true,
    recovery: { attempt: 3, nextRetryAt: '2026-12-30T12:00:08Z', tunHeldFailClosed: true, lastFailure: { errorCode: 'E-TRANSPORT' } },
  };
  const copy = describe(status, 'reconnecting', now);
  assert.match(copy.hint, /did not answer.*Attempt 4 in 8s\. Traffic is blocked until it reconnects\./);
  assert.equal(copy.action.kind, 'nudge');
  assert.equal(describe(status, 'reconnecting', now + 9000).action, null);
});

test('a reconnect limit is shown while trying and after giving up', () => {
  const recovery = { attempt: 9, consecutiveFailures: 2, maxAttempts: 5, nextRetryAt: '2026-12-30T12:00:02Z' };
  assert.match(describe({ recovery }, 'reconnecting', Date.parse('2026-12-30T12:00:00Z')).hint, /Attempt 2 of 5 in 2s/);
  assert.match(describe({ errorCode: 'E-TRANSPORT', recovery: { maxAttempts: 5, gaveUp: true } }, 'error').hint, /Stopped after 5 reconnect attempts/);
});

test('every failure code has a plain explanation and one next step', () => {
  for (const code of ['E-SSH-AUTH', 'E-TLS-TRUST', 'E-HOSTKEY', 'E-TRANSPORT', 'E-DNS', 'E-TUN', 'E-CORE', 'E-CONFIG', 'E-NEW']) {
    const copy = describe({ errorCode: code, error: 'raw detail' }, 'error');
    assert.ok(copy.hint && copy.action?.label, code);
  }
  const changed = describe({ errorCode: 'E-HOSTKEY', error: 'this server presented a different key than the one remembered from an earlier connection' }, 'error');
  assert.equal(changed.action.kind, 'forget-key');
  assert.match(changed.hint, /intercepting/);
});

test('connection steps mark where it stopped', () => {
  const names = (list) => list.map((s) => `${s.name}:${s.state}`).join(' ');
  assert.equal(
    names(panel.connectionSteps({ errorCode: 'E-SSH-AUTH' }, 'failed', 'ssh', false)),
    'Server:done Secure link:done Sign in:failed Verified:todo');
  assert.equal(
    names(panel.connectionSteps({ recovery: { lastStage: { name: 'TLS handshake', success: true } } }, 'connecting', 'ssh', true)),
    'Server:done Secure link:done Sign in:active Routing:todo Verified:todo');
  assert.equal(names(panel.connectionSteps({}, 'checking', 'xray', false)), 'Server:done Core:done Verified:active');
});

test('speed comes from byte counters and ignores redraws of the same status', () => {
  const at = (down) => ({ quality: { bytesAvailable: true, bytesUp: 0, bytesDown: down } });
  const first = at(0), second = at(1_250_000);
  assert.equal(panel.sampleSpeed(first, 'protected', 1000), null);
  assert.equal(panel.sampleSpeed(second, 'protected', 2000).down, 1_250_000);
  assert.equal(panel.sampleSpeed(second, 'protected', 3000).down, 1_250_000);
  assert.equal(panel.sampleSpeed({ quality: { bytesAvailable: false } }, 'protected', 4000), null);
  assert.equal(panel.formatSpeed(1_250_000), '10 Mbit/s');
  assert.equal(panel.formatSpeed(10), '0 kbit/s');
  assert.equal(panel.speedPath([{ down: 1 }], 240, 44), '');
});

test('presets are valid settings and are recognised again', () => {
  const options = require('./ui/profile-options.js');
  for (const [name, preset] of Object.entries(USAGE_PRESETS)) {
    assert.equal(usagePresetFor(preset), name);
    assert.ok(!options.validateKeepalive({
      interval: preset.sshKeepaliveInterval, max: preset.sshKeepaliveMax, inactivity: preset.sshInactivityTimeout,
    }), name);
  }
  assert.equal(usagePresetFor({ ...USAGE_PRESETS.balanced, sshPoolSize: '1' }), 'custom');
});
