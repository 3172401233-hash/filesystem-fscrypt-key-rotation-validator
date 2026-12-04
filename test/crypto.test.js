import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  deriveDescriptor,
  descriptorHex,
  deriveInodeKey,
  deriveInodeKeyHex,
  decodeHex,
} from '../src/crypto.js';

const SECRET_A = '6f6c642d6d61737465722d6b65792d3030312d616263646566303132333435';
const SECRET_B = '6e65772d6d61737465722d6b65792d3030322d616263646566303132333436';
const NONCE = '0102030405060708090a0b0c0d0e0f10';

test('descriptor is a stable 16-byte hex fingerprint of the master secret', () => {
  const descriptor = deriveDescriptor(decodeHex(SECRET_A));
  assert.equal(descriptor.length, 16);
  assert.equal(descriptorHex(SECRET_A), descriptorHex(SECRET_A));
  assert.equal(descriptorHex(SECRET_A).length, 32);
  assert.notEqual(descriptorHex(SECRET_A), descriptorHex(SECRET_B));
});

test('simulated inode key derivation is deterministic and binds key, nonce and ino', () => {
  const first = deriveInodeKeyHex(SECRET_A, { nonce: NONCE, ino: 1001 });
  const second = deriveInodeKeyHex(SECRET_A, { nonce: NONCE, ino: 1001 });
  assert.equal(first, second);
  assert.equal(first.length, 64);

  assert.notEqual(first, deriveInodeKeyHex(SECRET_B, { nonce: NONCE, ino: 1001 }));
  assert.notEqual(first, deriveInodeKeyHex(SECRET_A, { nonce: '11'.repeat(16), ino: 1001 }));
  assert.notEqual(first, deriveInodeKeyHex(SECRET_A, { nonce: NONCE, ino: 1002 }));

  const raw = deriveInodeKey(SECRET_A, { nonce: NONCE, ino: 1001 });
  assert.ok(Buffer.isBuffer(raw));
  assert.equal(raw.length, 32);
});

test('decodeHex rejects malformed hex', () => {
  assert.throws(() => decodeHex('abc'), /even-length/);
  assert.throws(() => decodeHex('zz'), /valid even-length hex/);
  assert.ok(Buffer.isBuffer(decodeHex(Buffer.from([1, 2]))));
});
