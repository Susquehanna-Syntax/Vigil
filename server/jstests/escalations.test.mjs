// The escalation policies pane's pure formatting: what a row says about the
// policy's target and its steps, and the message a save failure shows.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { load } from './harness.mjs';

const w = load('vigil-utils.js', 'vigil-escalations.js');

test('a rule policy names its rule, and an id the rule list lost reads as itself', () => {
  assert.equal(w._escTarget({ rule: 'r-1' }, { 'r-1': 'CPU high' }), 'Alert rule: CPU high');
  assert.equal(w._escTarget({ rule: 'gone' }, {}), 'Alert rule: gone');
});

test('a device-kind policy names its kind in words, falling back to the raw kind', () => {
  assert.equal(w._escTarget({ rule: null, device_kind: 'icmp' }, {}), 'Device checks: Ping');
  assert.equal(w._escTarget({ rule: null, device_kind: 'snmp' }, {}), 'Device checks: SNMP');
  assert.equal(w._escTarget({ rule: null, device_kind: 'modbus' }, {}), 'Device checks: modbus');
});

test('the step line reads as delay to names, one part per step', () => {
  w.$('_policyChannelNames = { "c1": "Ops", "c2": "On-call" }');
  assert.equal(
    w._escStepsSummary({ steps: [
      { after_minutes: 15, channel_ids: ['c1', 'c2'] },
      { after_minutes: 60, channel_ids: ['c1'] },
    ] }),
    '15 min to Ops, On-call · 60 min to Ops');
});

test('a step naming a channel the list lost still shows its id', () => {
  w.$('_policyChannelNames = {}');
  assert.equal(
    w._escStepsSummary({ steps: [{ after_minutes: 30, channel_ids: ['c9'] }] }),
    '30 min to c9');
});

test('a policy with no steps summary is empty, not an error', () => {
  assert.equal(w._escStepsSummary({ steps: [] }), '');
  assert.equal(w._escStepsSummary({}), '');
});

test('a field-error reply shows the server message, not the generic one', () => {
  assert.equal(
    w._escError({ message: 'Request failed', body: { steps: ['step 1 after_minutes must be greater than the previous step’s.'] } }),
    'step 1 after_minutes must be greater than the previous step’s.');
  assert.equal(w._escError({ message: 'Request failed', body: { name: ['This field cannot be blank.'] } }),
    'This field cannot be blank.');
});

test('without a field message the error keeps its own text', () => {
  assert.equal(w._escError({ message: 'Too many requests', body: {} }), 'Too many requests');
  assert.equal(w._escError({ message: 'Too many requests' }), 'Too many requests');
});
