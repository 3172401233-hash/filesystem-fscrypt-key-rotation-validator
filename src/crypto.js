import crypto from 'node:crypto';

// Simulation-only key derivation. The shape mirrors fscrypt:
// a master key (referenced by a key descriptor) is expanded per inode
// together with the inode's random nonce stored in its encryption context.
// This is NOT the kernel fscrypt implementation and never touches a real FS.

export const SIM_DOMAIN = 'fscrypt-sim/derive-inode-key/v1';
export const DESCRIPTOR_DOMAIN = 'fscrypt-sim/key-descriptor/v1';

export function randomSecret(bytes = 32) {
  return crypto.randomBytes(bytes);
}

export function randomNonce(bytes = 16) {
  return crypto.randomBytes(bytes);
}

export function decodeHex(value, label = 'hex value') {
  if (Buffer.isBuffer(value)) return value;
  if (typeof value !== 'string') {
    throw new TypeError(`${label} must be a hex string or Buffer`);
  }
  const hex = value.trim().replace(/^0x/i, '');
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error(`${label} is not valid even-length hex`);
  }
  return Buffer.from(hex, 'hex');
}

// Analog of the fscrypt master key descriptor: 16 bytes derived from the
// master secret. The simulator uses this as the stable key identifier.
export function deriveDescriptor(secret) {
  const material = Buffer.isBuffer(secret) ? secret : decodeHex(secret, 'secret');
  return crypto
    .createHash('sha256')
    .update(material)
    .update(DESCRIPTOR_DOMAIN)
    .digest()
    .subarray(0, 16);
}

export function descriptorHex(secret) {
  return deriveDescriptor(secret).toString('hex');
}

// Deterministic simulated per-inode key (32 bytes) via HKDF-SHA256.
// IKM  = master key secret
// info = domain separator + inode number + per-inode nonce
export function deriveInodeKey(masterSecret, options = {}) {
  const ikm = Buffer.isBuffer(masterSecret)
    ? masterSecret
    : decodeHex(masterSecret, 'master secret');
  const nonce =
    options.nonce == null ? Buffer.alloc(16) : decodeHex(options.nonce, 'inode nonce');
  const ino = options.ino ?? 0;
  const domain = options.domain ?? SIM_DOMAIN;
  const info = Buffer.concat([
    Buffer.from(`${domain}\0${String(ino)}\0`, 'utf8'),
    nonce,
  ]);
  const derived = crypto.hkdfSync('sha256', ikm, Buffer.alloc(32), info, 32);
  return Buffer.from(derived);
}

export function deriveInodeKeyHex(masterSecret, options = {}) {
  return deriveInodeKey(masterSecret, options).toString('hex');
}
