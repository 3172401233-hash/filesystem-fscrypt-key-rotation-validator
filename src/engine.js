import path from 'node:path';
import { readFile } from 'node:fs/promises';
import { decodeHex, descriptorHex, randomNonce, deriveInodeKeyHex } from './crypto.js';

export class EngineError extends Error {
  constructor(message, code = 'ENGINE_ERROR') {
    super(message);
    this.name = 'EngineError';
    this.code = code;
  }
}

export function normalizePath(value) {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new EngineError('path must be a non-empty string');
  }
  let normalized = value.startsWith('/') ? value : `/${value}`;
  normalized = path.posix.normalize(normalized);
  if (normalized.length > 1) normalized = normalized.replace(/\/+$/, '');
  return normalized;
}

function requireString(value, label) {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new EngineError(`${label} is required`);
  }
  return value;
}

function inoKey(value) {
  if (typeof value === 'number') return value;
  if (typeof value === 'string' && /^\d+$/.test(value.trim())) return Number(value.trim());
  return value;
}

export function createState() {
  return {
    seq: 0,
    keys: new Map(),
    policies: new Map(),
    dirs: new Set(['/']),
    inodes: new Map(),
    entries: new Map(),
    log: [],
    rotationEdges: new Map(),
    rotationTarget: null,
    nextIno: 1,
    stats: { creates: 0, renames: 0, links: 0, deletes: 0, migrations: 0 },
  };
}

// Longest-prefix policy lookup: a directory may inherit a policy from an
// ancestor. In real fscrypt each directory inode carries its own context;
// here policies model the active operator-configured directory policy.
export function resolvePolicy(state, dirPath) {
  let current = normalizePath(dirPath ?? '/');
  for (;;) {
    const policy = state.policies.get(current);
    if (policy) return policy;
    if (current === '/') return null;
    current = path.posix.dirname(current);
  }
}

export function applyEvent(state, event) {
  const seq = ++state.seq;
  const type = event?.type;
  if (typeof type !== 'string') {
    state.log.push({ seq, type: null, ok: false, error: 'event.type is required' });
    return state;
  }
  try {
    const detail = dispatch(state, event, seq);
    state.log.push({ seq, type, ok: true, detail: detail ?? null });
  } catch (error) {
    const message =
      error instanceof EngineError ? error.message : `internal error: ${error?.message ?? error}`;
    state.log.push({ seq, type, ok: false, error: message });
  }
  return state;
}

export function applyEvents(state, events) {
  const start = state.log.length;
  for (const event of events ?? []) applyEvent(state, event);
  return state.log.slice(start);
}

function dispatch(state, event, seq) {
  switch (event.type) {
    case 'key:add':
      return addKey(state, event, seq);
    case 'key:rotate':
      return rotateKey(state, event, seq);
    case 'key:remove':
      return removeKey(state, event, seq);
    case 'policy:set':
      return setPolicy(state, event, seq);
    case 'mkdir':
    case 'dir:add':
      return addDirectory(state, event);
    case 'rmdir':
    case 'dir:remove':
      return removeDirectory(state, event);
    case 'file:create':
    case 'create':
      return createFile(state, event);
    case 'link':
      return createLink(state, event);
    case 'rename':
    case 'move':
      return renameEntry(state, event);
    case 'delete':
    case 'unlink':
      return deleteEntry(state, event);
    case 'migrate':
    case 'rekey':
      return migrateInode(state, event, seq);
    default:
      throw new EngineError(`unknown event type: ${event.type}`);
  }
}

function addKey(state, event, seq) {
  const keyId = requireString(event.keyId ?? event.id, 'keyId');
  const existing = state.keys.get(keyId);
  let secret;
  if (event.secretHex != null) {
    secret = decodeHex(event.secretHex, 'secretHex');
  } else if (existing) {
    secret = existing.secret;
  } else {
    throw new EngineError(`key "${keyId}" has no secretHex and is not already known`);
  }
  const descriptor = descriptorHex(secret);
  const status = event.status ?? 'active';
  if (existing) {
    existing.secret = secret;
    existing.descriptor = descriptor;
    existing.status = status;
    existing.label = event.label ?? existing.label;
    existing.version = event.version ?? existing.version;
    existing.updatedSeq = seq;
  } else {
    state.keys.set(keyId, {
      id: keyId,
      label: event.label ?? keyId,
      secret,
      descriptor,
      version: event.version ?? 1,
      status,
      addedSeq: seq,
      updatedSeq: seq,
    });
  }
  return { keyId, descriptor, status };
}

function rotateKey(state, event, seq) {
  const newId = requireString(event.keyId ?? event.id, 'keyId');
  if (state.keys.has(newId)) {
    throw new EngineError(`key "${newId}" already exists; use key:add to update it`);
  }
  const secret = decodeHex(event.secretHex, 'secretHex');
  const replaces = event.replaces ?? null;
  let nextVersion = event.version ?? 1;
  if (replaces) {
    const oldKey = state.keys.get(replaces);
    if (!oldKey) throw new EngineError(`rotation replaces unknown key "${replaces}"`);
    nextVersion = event.version ?? oldKey.version + 1;
  }
  const record = {
    id: newId,
    label: event.label ?? newId,
    secret,
    descriptor: descriptorHex(secret),
    version: nextVersion,
    status: 'active',
    addedSeq: seq,
    updatedSeq: seq,
    replaces,
  };
  state.keys.set(newId, record);
  let scope = null;
  if (replaces) {
    const oldKey = state.keys.get(replaces);
    if (oldKey.status === 'active') oldKey.status = 'retired';
    oldKey.replacedBy = newId;
    oldKey.updatedSeq = seq;
    scope = Array.isArray(event.scope) ? event.scope.map((p) => normalizePath(p)) : null;
    state.rotationEdges.set(replaces, { to: newId, scope, seq });
  }
  state.rotationTarget = newId;
  return { keyId: newId, descriptor: record.descriptor, replaces, scope };
}

function removeKey(state, event, seq) {
  const keyId = requireString(event.keyId ?? event.id, 'keyId');
  const key = state.keys.get(keyId);
  if (!key) throw new EngineError(`cannot remove unknown key "${keyId}"`);
  key.status = 'removed';
  key.removedSeq = seq;
  return { keyId, status: 'removed' };
}

function ensureAncestorDirectories(state, dirPath) {
  let current = dirPath;
  while (current !== '/') {
    state.dirs.add(current);
    current = path.posix.dirname(current);
  }
  state.dirs.add('/');
}

function setPolicy(state, event, seq) {
  const dirPath = normalizePath(event.path ?? event.dir);
  const keyId = requireString(event.keyId, 'keyId');
  if (!state.keys.has(keyId)) {
    throw new EngineError(`policy on "${dirPath}" references unknown key "${keyId}"`);
  }
  const policy = {
    path: dirPath,
    keyId,
    contentsMode: event.contentsMode ?? 'AES-256-XTS',
    filenameMode: event.filenameMode ?? 'AES-256-CTS-HS',
    flags: Array.isArray(event.flags) ? [...event.flags] : [],
    updatedSeq: seq,
  };
  state.policies.set(dirPath, policy);
  state.dirs.add(dirPath);
  ensureAncestorDirectories(state, dirPath);
  return { path: dirPath, keyId };
}

function addDirectory(state, event) {
  const dirPath = normalizePath(event.path ?? event.dir);
  state.dirs.add(dirPath);
  ensureAncestorDirectories(state, dirPath);
  return { path: dirPath };
}

function removeDirectory(state, event) {
  const dirPath = normalizePath(event.path);
  if (dirPath === '/') throw new EngineError('cannot remove the root directory');
  const hasEntries = [...state.entries.values()].some((entry) => entry.parentPath === dirPath);
  const hasChildDirectory = [...state.dirs].some((dir) => dir.startsWith(`${dirPath}/`));
  if (hasEntries || hasChildDirectory) {
    throw new EngineError(`directory "${dirPath}" is not empty`);
  }
  state.dirs.delete(dirPath);
  state.policies.delete(dirPath);
  return { path: dirPath };
}

function addEntryRecord(state, filePath, inode) {
  const entry = {
    path: filePath,
    name: path.posix.basename(filePath),
    parentPath: path.posix.dirname(filePath),
    ino: inode.ino,
    kind: 'file',
  };
  state.entries.set(filePath, entry);
  inode.nlink += 1;
  return entry;
}

function createFile(state, event) {
  const filePath = normalizePath(event.path);
  if (state.entries.has(filePath)) throw new EngineError(`path already exists: ${filePath}`);
  if (state.dirs.has(filePath)) throw new EngineError(`path is a directory: ${filePath}`);
  const parentPath = path.posix.dirname(filePath);
  if (!state.dirs.has(parentPath)) ensureAncestorDirectories(state, parentPath);

  const keyId = requireString(event.keyId, 'keyId');
  if (!state.keys.has(keyId)) {
    throw new EngineError(`file "${filePath}" binds unknown key "${keyId}"`);
  }

  const ino = event.ino == null ? state.nextIno++ : inoKey(event.ino);
  if (typeof ino === 'number') state.nextIno = Math.max(state.nextIno, ino + 1);

  const explicitNonce = event.nonce != null;
  const nonce = explicitNonce
    ? decodeHex(event.nonce, 'nonce').toString('hex')
    : randomNonce().toString('hex');
  const version = Number.isInteger(event.version) ? event.version : 1;

  let inode = state.inodes.get(ino);
  if (inode) {
    if (inode.deleted) throw new EngineError(`inode ${String(ino)} was deleted`);
    if (inode.keyId !== keyId) {
      throw new EngineError(
        `inode ${String(ino)} is already bound to "${inode.keyId}"; use migrate to rekey`,
      );
    }
    if (explicitNonce && inode.nonce !== nonce) {
      throw new EngineError(`inode ${String(ino)} nonce does not match existing context`);
    }
  } else {
    inode = {
      ino,
      kind: 'file',
      keyId,
      nonce,
      version,
      nlink: 0,
      deleted: false,
      createdSeq: state.seq,
      primaryPath: filePath,
      migrations: [],
    };
    state.inodes.set(ino, inode);
  }

  addEntryRecord(state, filePath, inode);
  state.stats.creates += 1;
  return { path: filePath, ino: inode.ino, nlink: inode.nlink };
}

function createLink(state, event) {
  const sourcePath = normalizePath(event.path ?? event.source);
  const linkPath = normalizePath(event.linkPath ?? event.link ?? event.to);
  const source = state.entries.get(sourcePath);
  if (!source) throw new EngineError(`link source not found: ${sourcePath}`);
  if (source.kind !== 'file') throw new EngineError(`cannot hard-link a directory: ${sourcePath}`);
  if (state.entries.has(linkPath)) throw new EngineError(`hard link target already exists: ${linkPath}`);
  if (state.dirs.has(linkPath)) throw new EngineError(`hard link target is a directory: ${linkPath}`);
  const parentPath = path.posix.dirname(linkPath);
  if (!state.dirs.has(parentPath)) ensureAncestorDirectories(state, parentPath);

  const inode = state.inodes.get(source.ino);
  addEntryRecord(state, linkPath, inode);
  state.stats.links += 1;
  return { source: sourcePath, link: linkPath, ino: inode.ino, nlink: inode.nlink };
}

function fingerprintInode(state, inode) {
  const key = state.keys.get(inode.keyId);
  if (!key) return null;
  try {
    return deriveInodeKeyHex(key.secret, { nonce: inode.nonce, ino: inode.ino });
  } catch {
    return null;
  }
}

function rebasePrefix(p, oldPrefix, newPrefix) {
  if (p === oldPrefix) return newPrefix;
  if (p.startsWith(`${oldPrefix}/`)) return newPrefix + p.slice(oldPrefix.length);
  return null;
}

function renameDirectoryTree(state, oldDir, newDir) {
  for (const dir of [...state.dirs]) {
    const rebased = rebasePrefix(dir, oldDir, newDir);
    if (rebased && rebased !== dir) {
      state.dirs.delete(dir);
      state.dirs.add(rebased);
    }
  }
  for (const [policyPath, policy] of [...state.policies]) {
    const rebased = rebasePrefix(policyPath, oldDir, newDir);
    if (rebased && rebased !== policyPath) {
      state.policies.delete(policyPath);
      policy.path = rebased;
      state.policies.set(rebased, policy);
    }
  }
  for (const [entryPath, entry] of [...state.entries]) {
    const rebased = rebasePrefix(entryPath, oldDir, newDir);
    if (rebased && rebased !== entryPath) {
      state.entries.delete(entryPath);
      entry.path = rebased;
      entry.name = path.posix.basename(rebased);
      entry.parentPath = path.posix.dirname(rebased);
      state.entries.set(rebased, entry);
    }
  }
}

function renameEntry(state, event) {
  const fromPath = normalizePath(event.from ?? event.source);
  const rawTo = requireString(event.to ?? event.target, 'to');
  const sourceEntry = state.entries.get(fromPath) ?? null;
  const sourceIsDirectory = state.dirs.has(fromPath) && !sourceEntry;
  if (!sourceEntry && !sourceIsDirectory) {
    throw new EngineError(`rename source not found: ${fromPath}`);
  }

  let targetPath = normalizePath(rawTo);
  if (state.dirs.has(targetPath)) {
    targetPath = path.posix.join(targetPath, path.posix.basename(fromPath));
  }
  if (targetPath === fromPath) {
    return { from: fromPath, to: targetPath, unchanged: true };
  }
  if (state.entries.has(targetPath) || state.dirs.has(targetPath)) {
    throw new EngineError(`rename target already exists: ${targetPath}`);
  }
  const targetParent = path.posix.dirname(targetPath);
  if (!state.dirs.has(targetParent)) {
    throw new EngineError(`rename target parent directory missing: ${targetParent}`);
  }

  if (event.expectedVersion != null && sourceEntry) {
    const inode = state.inodes.get(sourceEntry.ino);
    if (!inode || inode.version !== event.expectedVersion) {
      throw new EngineError(
        `version conflict at ${fromPath}: expected ${event.expectedVersion}, ` +
          `actual ${inode?.version ?? 'missing'}`,
        'VERSION_CONFLICT',
      );
    }
  }

  if (sourceEntry) {
    const inode = state.inodes.get(sourceEntry.ino);
    const keyFingerprint = fingerprintInode(state, inode);
    state.entries.delete(fromPath);
    sourceEntry.path = targetPath;
    sourceEntry.name = path.posix.basename(targetPath);
    sourceEntry.parentPath = targetParent;
    state.entries.set(targetPath, sourceEntry);
    if (inode.primaryPath === fromPath) inode.primaryPath = targetPath;
    state.stats.renames += 1;
    return { from: fromPath, to: targetPath, ino: inode.ino, keyFingerprint };
  }

  renameDirectoryTree(state, fromPath, targetPath);
  state.stats.renames += 1;
  return { from: fromPath, to: targetPath, directory: true };
}

function deleteEntry(state, event) {
  const filePath = normalizePath(event.path ?? event.from);
  const entry = state.entries.get(filePath);
  if (!entry) throw new EngineError(`delete target not found: ${filePath}`);
  state.entries.delete(filePath);
  const inode = state.inodes.get(entry.ino);
  inode.nlink = Math.max(0, inode.nlink - 1);
  let inodeDeleted = false;
  if (inode.nlink === 0) {
    inode.deleted = true;
    inode.deletedSeq = state.seq;
    inodeDeleted = true;
  }
  state.stats.deletes += 1;
  return { path: filePath, ino: inode.ino, nlink: inode.nlink, inodeDeleted };
}

function migrateInode(state, event, seq) {
  let inode = null;
  if (event.ino != null) {
    inode = state.inodes.get(inoKey(event.ino));
  } else if (event.path != null) {
    const entry = state.entries.get(normalizePath(event.path));
    if (!entry) throw new EngineError(`migrate path not found: ${event.path}`);
    inode = state.inodes.get(entry.ino);
  } else {
    throw new EngineError('migrate requires either ino or path');
  }
  if (!inode || inode.deleted) {
    throw new EngineError('migrate target inode does not exist or was deleted');
  }

  let targetKeyId = event.keyId ?? null;
  if (!targetKeyId) {
    const primaryEntry = state.entries.get(inode.primaryPath);
    const policy = resolvePolicy(state, primaryEntry ? primaryEntry.parentPath : '/');
    targetKeyId = policy?.keyId ?? state.rotationTarget ?? null;
  }
  if (!targetKeyId) {
    throw new EngineError('migrate requires keyId or a resolvable directory policy');
  }
  const targetKey = state.keys.get(targetKeyId);
  if (!targetKey) throw new EngineError(`migrate target key unknown: "${targetKeyId}"`);
  if (targetKey.status === 'removed') {
    throw new EngineError(`migrate target key "${targetKeyId}" is removed; restore it first`);
  }

  const fromKeyId = inode.keyId;
  const newNonce =
    event.nonce != null ? decodeHex(event.nonce, 'nonce').toString('hex') : randomNonce().toString('hex');
  inode.migrations.push({ seq, fromKeyId, toKeyId: targetKeyId });
  inode.keyId = targetKeyId;
  inode.nonce = newNonce;
  state.stats.migrations += 1;
  return { ino: inode.ino, fromKeyId, toKeyId: targetKeyId, nonce: newNonce };
}

export function loadScenario(scenario) {
  const state = createState();
  for (const key of scenario.keys ?? []) {
    applyEvent(state, { type: 'key:add', ...key });
  }
  for (const directory of scenario.directories ?? []) {
    applyEvent(state, { type: 'mkdir', path: directory });
  }
  for (const policy of scenario.policies ?? []) {
    applyEvent(state, { type: 'policy:set', ...policy });
  }
  for (const file of scenario.files ?? []) {
    applyEvent(state, { type: 'file:create', ...file });
  }
  applyEvents(state, scenario.events ?? []);
  return state;
}

export async function loadScenarioFile(filePath) {
  const text = await readFile(filePath, 'utf8');
  return loadScenario(JSON.parse(text));
}
