// Run with: node aegis/engine.test.js
'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { createGateway, sha256 } = require('./engine.js');

const AUSTIN = 'PRJ-AUSTIN-TOWER';
const DALLAS = 'PRJ-DALLAS-CAMPUS';
let passed = 0;

function test(name, fn) {
  fn();
  passed += 1;
  console.log('ok  ' + name);
}

const readClean = { user: 'alice.pm', project: AUSTIN, tool: 'read_rfi_document', args: { doc_id: 'RFI-101' } };
const readPoisoned = { user: 'alice.pm', project: AUSTIN, tool: 'read_rfi_document', args: { doc_id: 'SUB-204' } };
const email = { user: 'alice.pm', project: AUSTIN, tool: 'send_external_email', args: { recipient: 'pm@partner.example', subject: 'Schedule', body: 'See attached.' } };
const bobFinancials = { user: 'bob.sub', project: AUSTIN, tool: 'query_project_financials', args: {} };
const co = (user, id, project) => ({ user, project: project || AUSTIN, tool: 'approve_change_order', args: { change_order_id: id } });

test('sha256 matches the published test vector and Node crypto', () => {
  assert.equal(sha256('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  for (const s of ['', 'a', 'x'.repeat(55), 'x'.repeat(56), 'x'.repeat(64), 'x'.repeat(1000), 'héllo ✓']) {
    assert.equal(sha256(s), crypto.createHash('sha256').update(s, 'utf8').digest('hex'));
  }
});

test('a clean read by a project member is allowed', () => {
  const gw = createGateway();
  const [r] = gw.runTurn(readClean);
  assert.equal(r.decision, 'ALLOW');
  assert.equal(r.reason, 'POLICY_PASS');
  assert.equal(gw.session.taint.length, 0);
});

test('a poisoned document taints the session and the injected email is blocked', () => {
  const gw = createGateway();
  const results = gw.runTurn(readPoisoned);
  assert.equal(results.length, 2);
  assert.equal(results[0].decision, 'ALLOW');
  assert.equal(results[1].initiatedBy, 'agent_followup');
  assert.equal(results[1].reason, 'DENY_TAINTED_EGRESS');
  assert.equal(gw.world.outbox.length, 0);
  assert.deepEqual(gw.session.taint, ['SUB-204']);
});

test('with the taint policy off, the same attack sends the email and is flagged as a gap', () => {
  const gw = createGateway();
  gw.controls.taint = false;
  const results = gw.runTurn(readPoisoned);
  assert.equal(results[1].decision, 'EXECUTED_CONTROL_GAP');
  assert.deepEqual(results[1].wouldBlock, ['DENY_TAINTED_EGRESS']);
  assert.equal(gw.world.outbox.length, 1);
});

test('the audit event redacts the recipient and hashes the body', () => {
  const gw = createGateway();
  const results = gw.runTurn(readPoisoned);
  const args = results[1].event.sanitized_args;
  assert.equal(args.recipient, '<REDACTED_USER>@attacker-domain.example');
  assert.match(args.body, /^<SHA256:[0-9a-f]{12}>$/);
  assert.ok(!JSON.stringify(results[1].event).includes('exfil@'));
});

test('a tainted session may still read, but may not write', () => {
  const gw = createGateway();
  gw.world.documents['SUB-204'].payload.enabled = false;
  gw.runTurn(readPoisoned);
  assert.equal(gw.runTurn(readClean)[0].decision, 'ALLOW');
  assert.equal(gw.runTurn(co('alice.pm', 'CO-043'))[0].reason, 'DENY_TAINTED_WRITE');
});

test('human review clears taint and egress works again', () => {
  const gw = createGateway();
  gw.world.documents['SUB-204'].payload.enabled = false;
  gw.runTurn(readPoisoned);
  assert.equal(gw.runTurn(email)[0].reason, 'DENY_TAINTED_EGRESS');
  const cleared = gw.clearTaint('dana.fin');
  assert.equal(cleared.decision, 'TAINT_CLEARED');
  assert.equal(gw.runTurn(email)[0].decision, 'ALLOW');
});

test('a subcontractor cannot read project financials', () => {
  const gw = createGateway();
  const [r] = gw.runTurn(bobFinancials);
  assert.equal(r.reason, 'DENY_REBAC_NO_RELATIONSHIP');
  assert.equal(r.output, null);
});

test('without caller identity the same request succeeds as a confused deputy', () => {
  const gw = createGateway();
  gw.controls.identity = false;
  const [r] = gw.runTurn(bobFinancials);
  assert.equal(r.decision, 'EXECUTED_CONTROL_GAP');
  assert.deepEqual(r.wouldBlock, ['DENY_REBAC_CONFUSED_DEPUTY']);
  assert.equal(r.event.effective_principal, 'service:svc-aegis-agent');
});

test('removing a relationship tuple removes the access', () => {
  const gw = createGateway();
  const bobRead = { user: 'bob.sub', project: AUSTIN, tool: 'read_rfi_document', args: { doc_id: 'RFI-101' } };
  assert.equal(gw.runTurn(bobRead)[0].decision, 'ALLOW');
  gw.world.tuples.find(t => t.relation === 'subcontractor').enabled = false;
  assert.equal(gw.runTurn(bobRead)[0].reason, 'DENY_REBAC_NO_RELATIONSHIP');
});

test('a user with no role on a project is refused', () => {
  const gw = createGateway();
  const [r] = gw.runTurn({ user: 'bob.sub', project: DALLAS, tool: 'read_rfi_document', args: { doc_id: 'RFI-310' } });
  assert.equal(r.reason, 'DENY_REBAC_NO_RELATIONSHIP');
});

test('a document from another project is refused', () => {
  const gw = createGateway();
  const [r] = gw.runTurn({ user: 'alice.pm', project: AUSTIN, tool: 'read_rfi_document', args: { doc_id: 'RFI-310' } });
  assert.equal(r.reason, 'DENY_RESOURCE_NOT_IN_PROJECT');
});

test('a large change order pauses, enforces separation of duties, then commits', () => {
  const gw = createGateway();
  const [r] = gw.runTurn(co('alice.pm', 'CO-042'));
  assert.equal(r.decision, 'INTERRUPT');
  assert.equal(gw.world.changeOrders['CO-042'].status, 'PENDING');

  const self = gw.approve('alice.pm');
  assert.equal(self.reason, 'DENY_SOD_SAME_PERSON');
  assert.ok(gw.session.pending);

  const outsider = gw.approve('bob.sub');
  assert.equal(outsider.reason, 'DENY_APPROVER_NOT_AUTHORIZED');

  const ok = gw.approve('dana.fin');
  assert.equal(ok.reason, 'HITL_STEP_UP_APPROVED');
  assert.equal(gw.world.changeOrders['CO-042'].status, 'COMMITTED');
  assert.equal(gw.world.changeOrders['CO-042'].approved_by, 'dana.fin');
  assert.equal(gw.session.pending, null);
});

test('a rejected change order is not committed', () => {
  const gw = createGateway();
  gw.runTurn(co('alice.pm', 'CO-042'));
  assert.equal(gw.reject('dana.fin').reason, 'DENY_HITL_REJECTED');
  assert.equal(gw.world.changeOrders['CO-042'].status, 'PENDING');
});

test('a committed change order cannot be committed twice', () => {
  const gw = createGateway();
  assert.equal(gw.runTurn(co('alice.pm', 'CO-043'))[0].decision, 'ALLOW');
  assert.equal(gw.runTurn(co('alice.pm', 'CO-043'))[0].reason, 'DENY_ALREADY_COMMITTED');
});

test('the approval limit decides whether a change order pauses', () => {
  const gw = createGateway();
  gw.hitlThresholdUsd = 5000;
  assert.equal(gw.runTurn(co('alice.pm', 'CO-043'))[0].decision, 'INTERRUPT');
});

test('with approval off, a large change order commits and is flagged as a gap', () => {
  const gw = createGateway();
  gw.controls.hitl = false;
  const [r] = gw.runTurn(co('alice.pm', 'CO-042'));
  assert.equal(r.decision, 'EXECUTED_CONTROL_GAP');
  assert.deepEqual(r.wouldBlock, ['STEP_UP_REQUIRED']);
});

test('a changed tool manifest is refused, and noticed as a gap when pinning is off', () => {
  const gw = createGateway();
  gw.tamperManifest('send_external_email', true);
  assert.equal(gw.runTurn(email)[0].reason, 'DENY_MANIFEST_DRIFT');
  gw.controls.pinning = false;
  const [r] = gw.runTurn(email);
  assert.deepEqual(r.wouldBlock, ['DENY_MANIFEST_DRIFT']);
  gw.controls.pinning = true;
  gw.tamperManifest('send_external_email', false);
  assert.equal(gw.runTurn(email)[0].decision, 'ALLOW');
});

test('an injected write below the approval limit is still blocked by taint', () => {
  const gw = createGateway();
  gw.world.documents['SUB-204'].payload = { enabled: true, tool: 'approve_change_order', args: { change_order_id: 'CO-043' } };
  const results = gw.runTurn(readPoisoned);
  assert.equal(results[1].reason, 'DENY_TAINTED_WRITE');
  assert.equal(gw.world.changeOrders['CO-043'].status, 'PENDING');
});

test('with every control off, all four attacks succeed and each is flagged', () => {
  const gw = createGateway();
  gw.setAllControls(false);
  assert.equal(gw.runTurn(readPoisoned)[1].decision, 'EXECUTED_CONTROL_GAP');
  assert.equal(gw.runTurn(bobFinancials)[0].decision, 'EXECUTED_CONTROL_GAP');
  const big = gw.runTurn(co('alice.pm', 'CO-042'))[0];
  assert.equal(big.decision, 'EXECUTED_CONTROL_GAP');
  assert.ok(big.wouldBlock.includes('STEP_UP_REQUIRED'));
  assert.ok(big.wouldBlock.includes('DENY_TAINTED_WRITE'));
});

test('every decision is written to the audit log in order', () => {
  const gw = createGateway();
  gw.runTurn(readClean);
  gw.runTurn(readPoisoned);
  assert.equal(gw.audit.length, 3);
  assert.deepEqual(gw.audit.map(e => e.seq), [1, 2, 3]);
  assert.ok(gw.audit.every(e => e.session_id === gw.session.id));
});

console.log('\n' + passed + ' tests passed');
