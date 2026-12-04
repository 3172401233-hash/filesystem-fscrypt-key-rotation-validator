import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createState, applyEvents, applyEvent } from '../src/engine.js';
import { analyze, lookupDecryptionKey } from '../src/analyze.js';
import { buildRecoveryPlan, executeRecovery } from '../src/recovery.js';
import { deriveInodeKeyHex } from '../src/crypto.js';

const OLD = '6f6c642d6d61737465722d6b65792d3030312d616263646566303132333435';
const NEW = '6e65772d6d61737465722d6b65792d3030322d616263646566303132333436';
const GONE = '676f6e652d6d61737465722d6b65792d3030332d616263646566303132333437';
const N1 = '0102030405060708090a0b0c0d0e0f10';
const N2 = '1112131415161718191a1b1c1d1e1f20';
const N3 = '2122232425262728292a2b2c2d2e2f30';
const N4_OLD = '4142434445464748494a4b4c4d4e4f50';
const N4_NEW = 'a0a1a2a3a4a5a6a7a8a9aaabacadaeaf';
const N5 = '6162636465666768696a6b6c6d6e6f70';
const N6 = '7172737475767778797a7b7c7d7e7f80';

function buildIncidentState() {
  const state = createState();
  applyEvents(state, [
    { type: 'key:add', keyId: 'k-old', secretHex: OLD, version: 1 },
    { type: 'key:add', keyId: 'k-gone', secretHex: GONE, status: 'removed' },
    { type: 'mkdir', path: '/vault' },
    { type: 'mkdir', path: '/vault/a' },
    { type: 'mkdir', path: '/vault/empty' },
    { type: 'mkdir', path: '/vault/partial' },
    { type: 'mkdir', path: '/vault/stale' },
    { type: 'mkdir', path: '/vault/broken' },
    { type: 'policy:set', path: '/vault', keyId: 'k-old' },
    { type: 'policy:set', path: '/vault/a', keyId: 'k-old' },
    { type: 'policy:set', path: '/vault/partial', keyId: 'k-old' },
    { type: 'policy:set', path: '/vault/stale', keyId: 'k-old' },
    { type: 'policy:set', path: '/vault/broken', keyId: 'k-gone' },
    { type: 'file:create', path: '/vault/f1.txt', ino: 1, keyId: 'k-old', nonce: N1, version: 1 },
    { type: 'file:create', path: '/vault/f1-link.txt', ino: 1, keyId: 'k-old' },
    { type: 'file:create', path: '/vault/f2.txt', ino: 2, keyId: 'k-old', nonce: N2 },
    { type: 'file:create', path: '/vault/a/move.txt', ino: 3, keyId: 'k-old', nonce: N3, version: 2 },
    { type: 'file:create', path: '/vault/partial/done.txt', ino: 4, keyId: 'k-old', nonce: N4_OLD, version: 3 },
    { type: 'file:create', path: '/vault/stale/x.txt', ino: 5, keyId: 'k-old', nonce: N5, version: 5 },
    { type: 'file:create', path: '/vault/broken/y.txt', ino: 6, keyId: 'k-gone', nonce: N6 },
  ]);
  applyEvents(state, [
    { type: 'key:rotate', keyId: 'k-new', secretHex: NEW, version: 2, replaces: 'k-old', scope: ['/vault'] },
    { type: 'policy:set', path: '/vault', keyId: 'k-new' },
    { type: 'policy:set', path: '/vault/a', keyId: 'k-new' },
    { type: 'policy:set', path: '/vault/partial', keyId: 'k-new' },
    { type: 'policy:set', path: '/vault/empty', keyId: 'k-new' },
    { type: 'rename', from: '/vault/f1.txt', to: '/vault/f1-renamed.txt' },
    { type: 'rename', from: '/vault/a/move.txt', to: '/vault/moved-up.txt' },
    { type: 'delete', path: '/vault/f2.txt' },
    { type: 'migrate', path: '/vault/partial/done.txt', keyId: 'k-new', nonce: N4_NEW },
    { type: 'key:remove', keyId: 'k-old' },
  ]);
  return state;
}

test('analysis computes keys, migration scope, unreadable files and wrong policies', () => {
  const state = buildIncidentState();
  const report = analyze(state);

  assert.deepEqual(report.eventErrors, []);
  assert.equal(report.summary.liveFileEntries, 6);
  assert.equal(report.summary.liveFileInodes, 5);
  assert.equal(report.summary.deletedInodes, 1);
  assert.equal(report.summary.hardlinkedInodes, 1);
  assert.equal(report.summary.unreadableEntries, 5);
  assert.equal(report.summary.unreadableInodes, 4);
  assert.equal(report.summary.migrationInodes, 4);
  assert.equal(report.summary.migrationEntries, 5);
  assert.equal(report.summary.wrongPolicies, 2);
  assert.deepEqual(report.emptyDirectories, ['/vault/a', '/vault/empty']);

  assert.deepEqual(report.migrationScope.items.map((item) => item.ino), [1, 3, 5, 6]);
  assert.deepEqual(report.migrationScope.byTarget['k-new'], [1, 3, 5, 6]);

  const unreadablePaths = new Set(report.unreadableEntries.map((item) => item.path));
  assert.deepEqual(
    [...unreadablePaths].sort(),
    [
      '/vault/broken/y.txt',
      '/vault/f1-link.txt',
      '/vault/f1-renamed.txt',
      '/vault/moved-up.txt',
      '/vault/stale/x.txt',
    ],
  );

  const stale = report.wrongPolicies.find((p) => p.path === '/vault/stale');
  assert.ok(stale.issues.some((i) => i.code === 'POLICY_NOT_ROTATED'));
  assert.ok(stale.issues.some((i) => i.code === 'POLICY_KEY_UNAVAILABLE'));
  assert.equal(stale.suggestedKeyId, 'k-new');
  const broken = report.wrongPolicies.find((p) => p.path === '/vault/broken');
  assert.ok(broken.issues.some((i) => i.code === 'POLICY_KEY_UNAVAILABLE'));
  assert.equal(broken.suggestedKeyId, 'k-new');

  // Partially migrated file: its key is derived from the NEW master + new nonce.
  const done = report.files.find((f) => f.path === '/vault/partial/done.txt');
  assert.equal(done.readable, true);
  assert.equal(done.boundKeyId, 'k-new');
  assert.equal(
    done.decryptionKeyHex,
    deriveInodeKeyHex(NEW, { nonce: N4_NEW, ino: 4 }),
  );
});

test('rename checks prove the inode key is stable while path-policy lookup diverges', () => {
  const state = buildIncidentState();
  const report = analyze(state);

  assert.equal(report.renameChecks.length, 2);
  for (const check of report.renameChecks) {
    assert.equal(check.keyStable, true);
    assert.equal(check.keyAtRenameHex, check.keyNowHex);
  }

  const f1Check = report.renameChecks.find((c) => c.from === '/vault/f1.txt');
  assert.equal(f1Check.to, '/vault/f1-renamed.txt');
  assert.equal(f1Check.inodeBoundKeyId, 'k-old');
  assert.equal(f1Check.currentlyReadable, false);
  assert.equal(f1Check.diagnosis.code, 'BOUND_KEY_UNAVAILABLE');

  // Correct inode-context lookup fails after old key removal with a precise code.
  const inodeLookup = lookupDecryptionKey(state, '/vault/f1-renamed.txt', 'inode');
  assert.equal(inodeLookup.ok, false);
  assert.equal(inodeLookup.code, 'INODE_KEY_REMOVED');

  // The buggy path-policy lookup selects the new key and returns a different key.
  const policyLookup = lookupDecryptionKey(state, '/vault/moved-up.txt', 'policy');
  assert.equal(policyLookup.ok, true);
  assert.equal(policyLookup.keyId, 'k-new');
  assert.equal(policyLookup.matchesInodeContext, false);

  const doneLookup = lookupDecryptionKey(state, '/vault/partial/done.txt', 'inode');
  assert.equal(doneLookup.ok, true);
  assert.equal(doneLookup.keyHex, deriveInodeKeyHex(NEW, { nonce: N4_NEW, ino: 4 }));
});

test('before key removal, rename leaves the inode-derived key unchanged and naive lookup mismatches', () => {
  const state = createState();
  applyEvents(state, [
    { type: 'key:add', keyId: 'k-old', secretHex: OLD },
    { type: 'key:add', keyId: 'k-new', secretHex: NEW },
    { type: 'mkdir', path: '/vault' },
    { type: 'mkdir', path: '/vault/sub' },
    { type: 'policy:set', path: '/vault/sub', keyId: 'k-old' },
    { type: 'file:create', path: '/vault/sub/app.txt', ino: 9, keyId: 'k-old', nonce: N1, version: 1 },
  ]);

  const before = lookupDecryptionKey(state, '/vault/sub/app.txt', 'inode');
  assert.equal(before.ok, true);

  applyEvent(state, { type: 'policy:set', path: '/vault', keyId: 'k-new' });
  applyEvent(state, { type: 'policy:set', path: '/vault/sub', keyId: 'k-new' });
  applyEvent(state, { type: 'rename', from: '/vault/sub/app.txt', to: '/vault/app-renamed.txt' });
  assert.equal(state.log.at(-1).ok, true, state.log.at(-1).error);

  const after = lookupDecryptionKey(state, '/vault/app-renamed.txt', 'inode');
  assert.equal(after.ok, true);
  assert.equal(after.keyId, 'k-old');
  assert.equal(after.keyHex, before.keyHex);

  const naive = lookupDecryptionKey(state, '/vault/app-renamed.txt', 'policy');
  assert.equal(naive.ok, true);
  assert.equal(naive.keyId, 'k-new');
  assert.equal(naive.matchesInodeContext, false);
  assert.notEqual(naive.keyHex, after.keyHex);

  const report = analyze(state);
  assert.equal(report.renameChecks[0].keyStable, true);
  assert.equal(report.renameChecks[0].diagnosis.code, 'PATH_POLICY_LOOKUP_MISMATCH');
});

test('retired keys stay readable; removing the bound key invalidates the inode', () => {
  const state = createState();
  applyEvents(state, [
    { type: 'key:add', keyId: 'k-old', secretHex: OLD },
    { type: 'mkdir', path: '/vault' },
    { type: 'policy:set', path: '/vault', keyId: 'k-old' },
    { type: 'file:create', path: '/vault/a.txt', ino: 1, keyId: 'k-old', nonce: N1 },
    { type: 'key:rotate', keyId: 'k-new', secretHex: NEW, replaces: 'k-old', scope: ['/vault'] },
  ]);

  const retiredLookup = lookupDecryptionKey(state, '/vault/a.txt', 'inode');
  assert.equal(retiredLookup.ok, true);
  assert.equal(retiredLookup.keyId, 'k-old');

  applyEvent(state, { type: 'key:remove', keyId: 'k-old' });
  const removedLookup = lookupDecryptionKey(state, '/vault/a.txt', 'inode');
  assert.equal(removedLookup.ok, false);
  assert.equal(removedLookup.code, 'INODE_KEY_REMOVED');

  const report = analyze(state);
  assert.equal(report.summary.unreadableInodes, 1);
  assert.equal(report.summary.migrationInodes, 1);
});

test('recovery plan orders restore, policy repair, per-inode migration, eviction and verification', () => {
  const state = buildIncidentState();
  const report = analyze(state);
  const plan = buildRecoveryPlan(state, report);

  assert.deepEqual(
    plan.steps.map((step) => step.id),
    [
      'restore-keyring',
      'repair-policies',
      'baseline-verify',
      'migrate-inodes',
      'migration-verify',
      'evict-old-keys',
      'final-verify',
    ],
  );

  const restoreStep = plan.steps[0];
  assert.deepEqual(restoreStep.actions.map((a) => a.keyId), ['k-gone', 'k-old']);

  const policyStep = plan.steps[1];
  assert.deepEqual(policyStep.actions.map((a) => a.path), ['/vault/broken', '/vault/stale']);
  assert.ok(policyStep.actions.every((a) => a.keyId === 'k-new'));

  const migrateStep = plan.steps[3];
  assert.deepEqual(migrateStep.actions.map((a) => a.ino), [1, 3, 5, 6]);
  assert.ok(migrateStep.actions.every((a) => a.keyId === 'k-new'));

  const evictStep = plan.steps[5];
  assert.deepEqual(evictStep.actions.map((a) => a.keyId), ['k-gone', 'k-old']);
});

test('executing the recovery plan restores readability, completes migration and safely evicts keys', () => {
  const state = buildIncidentState();
  const reportBefore = analyze(state);
  const plan = buildRecoveryPlan(state, reportBefore);
  const execution = executeRecovery(state, plan);
  const after = execution.reportAfter;

  const checks = execution.trace.filter((entry) => entry.kind === 'check');
  assert.ok(checks.length >= 3);
  for (const check of checks) assert.equal(check.result.ok, true, `${check.name} failed`);

  assert.equal(after.summary.unreadableEntries, 0);
  assert.equal(after.summary.unreadableInodes, 0);
  assert.equal(after.summary.migrationInodes, 0);
  assert.equal(after.summary.wrongPolicies, 0);
  assert.deepEqual(after.eventErrors, []);

  assert.equal(state.keys.get('k-new').status, 'active');
  assert.equal(state.keys.get('k-old').status, 'removed');
  assert.equal(state.keys.get('k-gone').status, 'removed');

  // Hard-linked inode 1 keeps both paths and shares one new derived key.
  const linkA = lookupDecryptionKey(state, '/vault/f1-renamed.txt', 'inode');
  const linkB = lookupDecryptionKey(state, '/vault/f1-link.txt', 'inode');
  assert.equal(linkA.ok, true);
  assert.equal(linkB.ok, true);
  assert.equal(linkA.keyHex, linkB.keyHex);
  const inode1 = after.inodes.find((inode) => inode.ino === 1);
  assert.equal(inode1.linkCount, 2);
  assert.equal(inode1.boundKeyId, 'k-new');
});

test('key removal is gated when the key is still referenced', () => {
  const state = createState();
  applyEvents(state, [
    { type: 'key:add', keyId: 'k-new', secretHex: NEW },
    { type: 'mkdir', path: '/vault' },
    { type: 'policy:set', path: '/vault', keyId: 'k-new' },
    { type: 'file:create', path: '/vault/a.txt', ino: 1, keyId: 'k-new', nonce: N1 },
  ]);

  const plan = {
    steps: [
      { id: 'forced-evict', phase: 'key-eviction', actions: [{ type: 'key:remove', keyId: 'k-new' }] },
    ],
  };
  const execution = executeRecovery(state, plan);
  const skip = execution.trace.find((entry) => entry.kind === 'skip');
  assert.ok(skip);
  assert.match(skip.reason, /仍被/);
  assert.equal(state.keys.get('k-new').status, 'active');
});
