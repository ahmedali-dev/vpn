'use strict';
const test = require('node:test'), assert = require('node:assert/strict');
const { parseReconnectForm: parse, reconnectFormValues, describeReconnect } = require('./ui/features/reconnect-settings.js');

test('the form works in seconds and stores milliseconds', () => {
  assert.deepEqual(parse({ attempts: '5', mode: 'fixed', seconds: '5' }).values, { maxAttempts: 5, intervalMs: 5000, maxDelayMs: 0 });
  assert.deepEqual(parse({ attempts: '0', mode: 'growing', seconds: '30' }).values, { maxAttempts: 0, intervalMs: 0, maxDelayMs: 30000 });
  assert.equal(parse({ attempts: '1', mode: 'fixed', seconds: '1,5' }).values.intervalMs, 1500);
});
test('values outside the limits are refused with a reason', () => {
  for (const [form, field] of [
    [{ attempts: '', mode: 'fixed', seconds: '5' }, 'attempts'],
    [{ attempts: '1.5', mode: 'fixed', seconds: '5' }, 'attempts'],
    [{ attempts: '1001', mode: 'fixed', seconds: '5' }, 'attempts'],
    [{ attempts: '1', mode: 'fixed', seconds: '0' }, 'seconds'],
    [{ attempts: '1', mode: 'growing', seconds: '1' }, 'seconds'],
    [{ attempts: '1', mode: 'growing', seconds: '601' }, 'seconds'],
    [{ attempts: '1', mode: 'fixed', seconds: '' }, 'seconds'],
  ]) {
    const result = parse(form);
    assert.equal(result.field, field);
    assert.ok(result.error && !result.values);
  }
});
test('stored values come back unchanged and are described in words', () => {
  for (const values of [{ maxAttempts: 5, intervalMs: 500, maxDelayMs: 0 }, { maxAttempts: 0, intervalMs: 0, maxDelayMs: 90000 }]) {
    const prefs = { reconnectMaxAttempts: values.maxAttempts, reconnectIntervalMs: values.intervalMs, reconnectMaxDelayMs: values.maxDelayMs };
    assert.deepEqual(parse(reconnectFormValues(prefs)).values, values);
  }
  assert.deepEqual(reconnectFormValues({}), { attempts: '0', mode: 'growing', seconds: '60' });
  assert.equal(describeReconnect({ maxAttempts: 1, intervalMs: 5000 }), 'Tries again every 5 s, and stops after 1 failed attempt.');
  assert.equal(describeReconnect({ maxAttempts: 0, intervalMs: 0, maxDelayMs: 10000 }), 'Waits about 2, 4, 8, 10 s between attempts, until it connects or you stop it.');
});
