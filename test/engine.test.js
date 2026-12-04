import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createState,
  applyEvent,
  applyEvents,
  resolvePolicy,
} from '../src/engine.js';
import { deriveInodeKeyHex } from '../src/crypto.js';

const K1 = '6f6c642d6d61737465722d6b65792d3030312d616263646566303132333435';
const K2 = '6e65772d6d61737465722d6b65792d3030322d616263646566303132333436';
const NONCE = '0102030405060708090a0b0c0d0e0f10';

function freshState() {
  const state = createState();
  applyEvents(state, [
    { type: 'key:add', keyId: 'k1', secretHex: K1, label: 'old' },
    { type: 'key:add', keyId: 'k2', secretHex: K2, label: 'new' },
    { type: 'mkdir', path: '/vault' },
    { type: 'mkdir', path: '/vault/sub' },
    { type: 'mkdir', path: '/vault/empty' },
    { type: 'policy:set', path: '/vault', keyId: 'k1' },
    { type: 'policy:set', path: '/vault/sub', keyId: 'k1' },
  ]);
  return state;
}

function lastDetail(state) {
  return state.log.at(-1)?.detail;
}

test('rename inside one directory preserves inode, nlink and derived key', () => {
  const state = freshState();
  applyEvent(state, { type: 'file:create', path: '/vault/a.txt', ino: 1, keyId: 'k1', nonce: NONCE, version: 1 });
  const expectedKey = deriveInodeKeyHex(K1, { nonce: NONCE, ino: 1 });

  applyEvent(state, { type: 'rename', from: '/vault/a.txt', to: '/vault/a-renamed.txt' });
  const log = state.log.at(-1);
  assert.equal(log.ok, true, log.error);

  assert.equal(state.entries.has('/vault/a.txt'), false);
  assert.ok(state.entries.get('/vault/a-renamed.txt'));
  const entry = state.entries.get('/vault/a-renamed.txt');
  assert.equal(entry.ino, 1);
  const inode = state.inodes.get(1);
  assert.equal(inode.keyId, 'k1');
  assert.equal(inode.nlink, 1);
  assert.equal(deriveInodeKeyHex(Buffer.from(state.keys.get('k1').secret), { nonce: inode.nonce, ino: 1 }), expectedKey);
  assert.equal(lastDetail(state).keyFingerprint, expectedKey);
});

test('rename accepts a destination directory and performs cross-directory move', () => {
  const state = freshState();
  applyEvent(state, { type: 'file:create', path: '/vault/sub/m.txt', ino: 2, keyId: 'k1', nonce: NONCE });

  // Move into an existing directory: `to` is interpreted as a directory.
  applyEvent(state, { type: 'rename', from: '/vault/sub/m.txt', to: '/vault' });
  assert.equal(state.log.at(-1).ok, true, state.log.at(-1).error);
  assert.ok(state.entries.get('/vault/m.txt'));
  assert.equal(state.entries.get('/vault/m.txt').parentPath, '/vault');

  // Policy on the destination tree has switched; the inode stays bound to k1.
  applyEvent(state, { type: 'policy:set', path: '/vault', keyId: 'k2' });
  applyEvent(state, { type: 'rename', from: '/vault/m.txt', to: '/vault/cross-dir-moved.txt' });
  assert.equal(state.log.at(-1).ok, true, state.log.at(-1).error);
  const moved = state.entries.get('/vault/cross-dir-moved.txt');
  assert.equal(moved.ino, 2);
  assert.equal(resolvePolicy(state, moved.parentPath).keyId, 'k2');
  assert.equal(state.inodes.get(2).keyId, 'k1');
});

test('hard links share one inode key; deleting one link keeps the inode alive', () => {
  const state = freshState();
  applyEvent(state, { type: 'file:create', path: '/vault/h1.txt', ino: 7, keyId: 'k1', nonce: NONCE });
  applyEvent(state, { type: 'link', path: '/vault/h1.txt', linkPath: '/vault/h2.txt' });
  assert.equal(state.log.at(-1).ok, true, state.log.at(-1).error);

  const inode = state.inodes.get(7);
  assert.equal(inode.nlink, 2);
  assert.equal(state.entries.get('/vault/h1.txt').ino, 7);
  assert.equal(state.entries.get('/vault/h2.txt').ino, 7);

  applyEvent(state, { type: 'delete', path: '/vault/h2.txt' });
  assert.equal(state.log.at(-1).ok, true);
  assert.equal(state.entries.has('/vault/h2.txt'), false);
  assert.equal(inode.nlink, 1);
  assert.equal(inode.deleted, false);
  assert.ok(state.entries.get('/vault/h1.txt'));

  applyEvent(state, { type: 'delete', path: '/vault/h1.txt' });
  assert.equal(inode.nlink, 0);
  assert.equal(inode.deleted, true);
});

test('empty directories are tracked and only empty ones can be removed', () => {
  const state = freshState();
  assert.ok(state.dirs.has('/vault/empty'));

  applyEvent(state, { type: 'rmdir', path: '/vault/empty' });
  assert.equal(state.log.at(-1).ok, true, state.log.at(-1).error);
  assert.equal(state.dirs.has('/vault/empty'), false);

  applyEvent(state, { type: 'rmdir', path: '/vault' });
  assert.equal(state.log.at(-1).ok, false);
  assert.match(state.log.at(-1).error, /not empty/);
  assert.ok(state.dirs.has('/vault'));
});

test('rename failures are recorded without mutating state', () => {
  const state = freshState();
  applyEvent(state, { type: 'file:create', path: '/vault/a.txt', ino: 1, keyId: 'k1', nonce: NONCE, version: 3 });
  applyEvent(state, { type: 'file:create', path: '/vault/b.txt', ino: 2, keyId: 'k1', nonce: NONCE });

  applyEvent(state, { type: 'rename', from: '/vault/missing.txt', to: '/vault/x.txt' });
  assert.equal(state.log.at(-1).ok, false);
  assert.match(state.log.at(-1).error, /source not found/);

  applyEvent(state, { type: 'rename', from: '/vault/a.txt', to: '/vault/b.txt' });
  assert.equal(state.log.at(-1).ok, false);
  assert.match(state.log.at(-1).error, /target already exists/);
  assert.ok(state.entries.has('/vault/a.txt'));

  applyEvent(state, { type: 'rename', from: '/vault/a.txt', to: '/vault/a-v2.txt', expectedVersion: 2 });
  assert.equal(state.log.at(-1).ok, false);
  assert.match(state.log.at(-1).error, /version conflict/);
  assert.ok(state.entries.has('/vault/a.txt'));
  assert.equal(state.entries.has('/vault/a-v2.txt'), false);
});

test('directory rename rebases descendants and moves its policy', () => {
  const state = freshState();
  applyEvent(state, { type: 'file:create', path: '/vault/sub/deep/f.txt', ino: 9, keyId: 'k1', nonce: NONCE });

  applyEvent(state, { type: 'rename', from: '/vault/sub', to: '/vault/sub-renamed' });
  assert.equal(state.log.at(-1).ok, true, state.log.at(-1).error);

  assert.equal(state.dirs.has('/vault/sub'), false);
  assert.ok(state.dirs.has('/vault/sub-renamed'));
  assert.ok(state.entries.get('/vault/sub-renamed/deep/f.txt'));
  assert.equal(state.policies.get('/vault/sub') ?? null, null);
  assert.equal(state.policies.get('/vault/sub-renamed')?.keyId, 'k1');
  assert.equal(resolvePolicy(state, '/vault/sub-renamed/deep').keyId, 'k1');
});

test('key rotation retires the old key and removal flips availability', () => {
  const state = freshState();
  applyEvent(state, {
    type: 'key:rotate',
    keyId: 'k3',
    secretHex: K2,
    replaces: 'k1',
    scope: ['/vault'],
  });
  assert.equal(state.keys.get('k1').status, 'retired');
  assert.equal(state.keys.get('k3').status, 'active');
  assert.equal(state.rotationEdges.get('k1').to, 'k3');

  applyEvent(state, { type: 'key:remove', keyId: 'k1' });
  assert.equal(state.keys.get('k1').status, 'removed');

  applyEvent(state, { type: 'key:remove', keyId: 'nope' });
  assert.equal(state.log.at(-1).ok, false);
  assert.match(state.log.at(-1).error, /unknown key/);
});
