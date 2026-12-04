import path from 'node:path';
import { deriveInodeKeyHex } from './crypto.js';
import { normalizePath, resolvePolicy } from './engine.js';

function keyAvailability(state, keyId) {
  const key = state.keys.get(keyId);
  if (!key) {
    return {
      keyId,
      exists: false,
      status: 'unknown',
      usable: false,
      reason: `密钥 "${keyId}" 不存在于 keyring/密钥表`,
    };
  }
  if (key.status === 'removed') {
    return {
      keyId,
      exists: true,
      status: 'removed',
      usable: false,
      reason: `密钥 "${keyId}" 已从 keyring 移除`,
    };
  }
  return { keyId, exists: true, status: key.status, usable: true, reason: null };
}

// Derives the per-inode key from retained material regardless of keyring
// status. Used for rename key-stability verification (the event snapshot and
// the current context must derive the same key).
function deriveFromMaterial(state, inode) {
  const key = state.keys.get(inode.keyId);
  if (!key) {
    return { ok: false, reason: `inode ${String(inode.ino)} binds unknown key "${inode.keyId}"` };
  }
  return {
    ok: true,
    keyHex: deriveInodeKeyHex(key.secret, { nonce: inode.nonce, ino: inode.ino }),
    keyStatus: key.status,
  };
}

function pathWithin(childPath, directoryPath) {
  const root = normalizePath(directoryPath);
  const child = normalizePath(childPath);
  return child === root || child.startsWith(`${root}/`);
}

function isEmptyDirectory(state, directory) {
  const hasEntry = [...state.entries.values()].some((entry) => entry.parentPath === directory);
  const prefix = directory === '/' ? '/' : `${directory}/`;
  const hasChildDirectory = [...state.dirs].some(
    (candidate) => candidate !== directory && candidate.startsWith(prefix),
  );
  return !hasEntry && !hasChildDirectory;
}

// The key an inode should be migrated to under the observed rotation.
// Priority: explicit rotation edge from the bound key; rotation scope that
// covers one of the inode's links; primary-path policy; latest rotation target.
export function desiredTargetKey(state, inode, paths) {
  const directEdge = state.rotationEdges.get(inode.keyId);
  if (directEdge) {
    return { keyId: directEdge.to, reason: `轮换边 ${inode.keyId} -> ${directEdge.to}` };
  }
  for (const edge of state.rotationEdges.values()) {
    if (edge.scope?.length && paths.some((p) => edge.scope.some((root) => pathWithin(p, root)))) {
      return { keyId: edge.to, reason: `轮换范围覆盖该 inode 的目录项 -> ${edge.to}` };
    }
  }
  const primaryEntry = state.entries.get(inode.primaryPath);
  const primaryPolicy = resolvePolicy(state, primaryEntry ? primaryEntry.parentPath : '/');
  if (primaryPolicy) {
    return { keyId: primaryPolicy.keyId, reason: '主路径当前目录策略' };
  }
  if (state.rotationTarget) {
    return { keyId: state.rotationTarget, reason: '最近一次密钥轮换目标' };
  }
  return { keyId: inode.keyId, reason: '无轮换目标，维持当前绑定' };
}

// The incorrect application strategy reproduced by the bug report: resolving
// the decryption key from the current path's directory policy instead of the
// inode encryption context.
function naivePolicyLookup(state, entry, inode) {
  const policy = resolvePolicy(state, entry.parentPath);
  if (!policy) {
    return {
      strategy: 'directory-policy',
      keyId: null,
      policyPath: null,
      available: false,
      matchesInode: false,
      derivedKeyHex: null,
      reason: '父目录没有配置策略',
    };
  }
  const availability = keyAvailability(state, policy.keyId);
  const base = {
    strategy: 'directory-policy',
    keyId: policy.keyId,
    policyPath: policy.path,
    available: availability.usable,
    matchesInode: policy.keyId === inode.keyId,
    derivedKeyHex: null,
    reason: availability.reason,
  };
  if (!availability.usable) return base;
  base.derivedKeyHex = deriveInodeKeyHex(state.keys.get(policy.keyId).secret, {
    nonce: inode.nonce,
    ino: inode.ino,
  });
  if (policy.keyId !== inode.keyId) {
    base.reason = '路径策略密钥与 inode 加密上下文绑定的密钥不一致';
  }
  return base;
}

// Correct fscrypt-style lookup: the inode context (descriptor + nonce) is
// authoritative. Rename/link/move never change the inode.
export function lookupDecryptionKey(state, targetPath, strategy = 'inode') {
  const entryPath = normalizePath(targetPath);
  const entry = state.entries.get(entryPath);
  if (!entry) return { ok: false, code: 'ENTRY_NOT_FOUND', path: entryPath };
  const inode = state.inodes.get(entry.ino);
  if (!inode) return { ok: false, code: 'INODE_MISSING', path: entryPath, ino: entry.ino };

  if (strategy === 'policy') {
    const policy = resolvePolicy(state, entry.parentPath);
    if (!policy) return { ok: false, code: 'NO_POLICY', path: entryPath };
    const availability = keyAvailability(state, policy.keyId);
    if (!availability.usable) {
      return { ok: false, code: 'POLICY_KEY_UNAVAILABLE', path: entryPath, keyId: policy.keyId, reason: availability.reason };
    }
    return {
      ok: true,
      strategy,
      path: entryPath,
      ino: inode.ino,
      keyId: policy.keyId,
      keyHex: deriveInodeKeyHex(state.keys.get(policy.keyId).secret, { nonce: inode.nonce, ino: inode.ino }),
      matchesInodeContext: policy.keyId === inode.keyId,
    };
  }

  const availability = keyAvailability(state, inode.keyId);
  if (!availability.usable) {
    return { ok: false, code: `INODE_KEY_${availability.status.toUpperCase()}`, path: entryPath, ino: inode.ino, keyId: inode.keyId, reason: availability.reason };
  }
  return {
    ok: true,
    strategy: 'inode-context',
    path: entryPath,
    ino: inode.ino,
    keyId: inode.keyId,
    keyHex: deriveInodeKeyHex(state.keys.get(inode.keyId).secret, { nonce: inode.nonce, ino: inode.ino }),
    matchesInodeContext: true,
  };
}

function diagnoseRename(check) {
  if (!check.currentlyReadable) {
    return {
      code: 'BOUND_KEY_UNAVAILABLE',
      message: `rename/link 只修改目录项，inode ${check.ino} 仍绑定 ${check.inodeBoundKeyId}；当前失败原因是该密钥不可用（${check.unreadableReason}），不是重命名本身改写了密钥。`,
    };
  }
  const naive = check.naiveLookup;
  if (naive && !naive.matchesInode) {
    return {
      code: 'PATH_POLICY_LOOKUP_MISMATCH',
      message: `重命名后按新路径的目录策略查得 ${naive.keyId}，但 inode 上下文绑定 ${check.inodeBoundKeyId}；路径式查钥会得到错误密钥/查找失败，必须按 inode descriptor 查钥。`,
    };
  }
  return {
    code: 'INODE_ANCHORED_OK',
    message: 'inode 锚定查钥正常，rename 前后派生的解密密钥完全一致。',
  };
}

export function analyze(state) {
  const fileEntries = [...state.entries.values()]
    .filter((entry) => entry.kind === 'file')
    .sort((a, b) => a.path.localeCompare(b.path));

  const files = [];
  const unreadableEntries = [];

  for (const entry of fileEntries) {
    const inode = state.inodes.get(entry.ino);
    if (!inode || inode.deleted) continue;

    const bound = keyAvailability(state, inode.keyId);
    const readable = bound.usable;
    const decryptionKeyHex = readable
      ? deriveInodeKeyHex(state.keys.get(inode.keyId).secret, { nonce: inode.nonce, ino: inode.ino })
      : null;
    const policy = resolvePolicy(state, entry.parentPath);
    const policyKey = policy ? keyAvailability(state, policy.keyId) : null;
    const naiveLookup = naivePolicyLookup(state, entry, inode);

    const record = {
      path: entry.path,
      name: entry.name,
      parentPath: entry.parentPath,
      ino: inode.ino,
      version: inode.version,
      nlink: inode.nlink,
      nonce: inode.nonce,
      boundKeyId: inode.keyId,
      boundKeyStatus: bound.status,
      decryptionKeyHex,
      readable,
      unreadableReason: readable ? null : bound.reason,
      policyPath: policy?.path ?? null,
      policyKeyId: policy?.keyId ?? null,
      policyKeyStatus: policyKey?.status ?? 'none',
      alignedWithPolicy: policy ? policy.keyId === inode.keyId : null,
      naiveLookup,
    };
    files.push(record);
    if (!readable) {
      unreadableEntries.push({
        path: entry.path,
        ino: inode.ino,
        keyId: inode.keyId,
        reason: bound.reason,
      });
    }
  }

  const liveInodes = [...state.inodes.values()]
    .filter((inode) => !inode.deleted && inode.kind === 'file')
    .sort((a, b) => String(a.ino).localeCompare(String(b.ino), 'en', { numeric: true }));

  const inodes = [];
  const unreadableInodes = [];
  for (const inode of liveInodes) {
    const paths = fileEntries.filter((entry) => entry.ino === inode.ino).map((entry) => entry.path).sort();
    const bound = keyAvailability(state, inode.keyId);
    const readable = bound.usable;
    const target = desiredTargetKey(state, inode, paths);
    const needsMigration = inode.keyId !== target.keyId;
    const policyKeyIds = [...new Set(
      paths.map((p) => resolvePolicy(state, path.dirname(p))?.keyId).filter(Boolean),
    )];

    const record = {
      ino: inode.ino,
      version: inode.version,
      boundKeyId: inode.keyId,
      boundKeyStatus: bound.status,
      nonce: inode.nonce,
      decryptionKeyHex: readable
        ? deriveInodeKeyHex(state.keys.get(inode.keyId).secret, { nonce: inode.nonce, ino: inode.ino })
        : null,
      readable,
      unreadableReason: readable ? null : bound.reason,
      linkCount: paths.length,
      paths,
      policyKeyIds,
      spansPolicies: policyKeyIds.length > 1,
      targetKeyId: target.keyId,
      targetReason: target.reason,
      needsMigration,
      migrations: [...inode.migrations],
    };
    inodes.push(record);
    if (!readable) {
      unreadableInodes.push({ ino: inode.ino, keyId: inode.keyId, reason: bound.reason, paths });
    }
  }

  const policyReports = [...state.policies.values()]
    .map((policy) => {
      const availability = keyAvailability(state, policy.keyId);
      const issues = [];
      if (!availability.usable) {
        issues.push({ code: 'POLICY_KEY_UNAVAILABLE', message: availability.reason });
      }
      for (const [fromId, edge] of state.rotationEdges) {
        if (
          policy.keyId === fromId &&
          edge.scope?.some((root) => pathWithin(policy.path, root))
        ) {
          issues.push({
            code: 'POLICY_NOT_ROTATED',
            message: `目录策略仍指向轮换前密钥 "${fromId}"，轮换目标为 "${edge.to}"`,
            suggestedKeyId: edge.to,
          });
        }
      }
      let suggestedKeyId = issues.find((issue) => issue.suggestedKeyId)?.suggestedKeyId ?? null;
      if (!suggestedKeyId && !availability.usable) {
        for (const edge of state.rotationEdges.values()) {
          if (edge.scope?.some((root) => pathWithin(policy.path, root))) {
            suggestedKeyId = edge.to;
            break;
          }
        }
      }
      return {
        path: policy.path,
        keyId: policy.keyId,
        keyStatus: availability.status,
        contentsMode: policy.contentsMode,
        filenameMode: policy.filenameMode,
        valid: issues.length === 0,
        issues,
        suggestedKeyId,
      };
    })
    .sort((a, b) => a.path.localeCompare(b.path));
  const wrongPolicies = policyReports.filter((policy) => !policy.valid);

  const emptyDirectories = [...state.dirs].filter((directory) => isEmptyDirectory(state, directory)).sort();

  const renameChecks = state.log
    .filter((logEntry) => logEntry.type === 'rename' && logEntry.ok)
    .map((logEntry) => {
      const detail = logEntry.detail ?? {};
      const inode = detail.ino != null ? state.inodes.get(detail.ino) : null;
      const currentEntry = detail.to ? state.entries.get(detail.to) : null;
      const keyAtRenameHex = detail.keyFingerprint ?? null;
      const materialNow = inode ? deriveFromMaterial(state, inode) : null;
      const keyNowHex = materialNow?.ok ? materialNow.keyHex : null;
      const oldParentPolicy = resolvePolicy(state, path.dirname(detail.from ?? '/'));
      const newParentPolicy = resolvePolicy(state, path.dirname(detail.to ?? '/'));
      const boundAvailability = inode ? keyAvailability(state, inode.keyId) : null;
      const postEntry =
        currentEntry ??
        (inode ? [...state.entries.values()].find((entry) => entry.ino === inode.ino) : null);
      const naiveLookup = postEntry && inode ? naivePolicyLookup(state, postEntry, inode) : null;
      const check = {
        seq: logEntry.seq,
        from: detail.from,
        to: detail.to,
        ino: detail.ino ?? null,
        currentPath: postEntry?.path ?? detail.to ?? null,
        keyAtRenameHex,
        keyNowHex,
        keyStable: keyAtRenameHex != null && keyNowHex != null && keyAtRenameHex === keyNowHex,
        inodeBoundKeyId: inode?.keyId ?? null,
        currentlyReadable: boundAvailability?.usable ?? false,
        unreadableReason: boundAvailability?.usable ? null : boundAvailability?.reason ?? null,
        oldParentPolicyKeyId: oldParentPolicy?.keyId ?? null,
        newParentPolicyKeyId: newParentPolicy?.keyId ?? null,
        naiveLookup,
      };
      check.diagnosis = diagnoseRename(check);
      return check;
    });

  const keys = [...state.keys.values()].map((key) => ({
    id: key.id,
    label: key.label,
    version: key.version,
    status: key.status,
    descriptor: key.descriptor,
    replacedBy: key.replacedBy ?? null,
    referencedByInodes: [...state.inodes.values()].filter(
      (inode) => !inode.deleted && inode.keyId === key.id,
    ).length,
    referencedByPolicies: [...state.policies.values()].filter((policy) => policy.keyId === key.id).length,
  }));

  const migrationItems = inodes
    .filter((inode) => inode.needsMigration)
    .map((inode) => ({
      ino: inode.ino,
      version: inode.version,
      boundKeyId: inode.boundKeyId,
      targetKeyId: inode.targetKeyId,
      targetReason: inode.targetReason,
      linkCount: inode.linkCount,
      paths: inode.paths,
      readable: inode.readable,
    }))
    .sort((a, b) => String(a.ino).localeCompare(String(b.ino), 'en', { numeric: true }));

  const migrationByTarget = {};
  for (const item of migrationItems) {
    (migrationByTarget[item.targetKeyId] ??= []).push(item.ino);
  }

  const eventErrors = state.log
    .filter((logEntry) => !logEntry.ok)
    .map((logEntry) => ({ seq: logEntry.seq, type: logEntry.type, error: logEntry.error }));

  const summary = {
    keysTotal: keys.length,
    keysActive: keys.filter((key) => key.status === 'active').length,
    keysRetired: keys.filter((key) => key.status === 'retired').length,
    keysRemoved: keys.filter((key) => key.status === 'removed').length,
    directories: state.dirs.size,
    policies: policyReports.length,
    emptyDirectories: emptyDirectories.length,
    liveFileEntries: fileEntries.length,
    liveFileInodes: liveInodes.length,
    hardlinkedInodes: inodes.filter((inode) => inode.linkCount > 1).length,
    deletedInodes: [...state.inodes.values()].filter((inode) => inode.deleted).length,
    readableEntries: files.filter((file) => file.readable).length,
    unreadableEntries: unreadableEntries.length,
    unreadableInodes: unreadableInodes.length,
    migrationInodes: migrationItems.length,
    migrationEntries: migrationItems.reduce((total, item) => total + item.linkCount, 0),
    wrongPolicies: wrongPolicies.length,
    renameChecks: renameChecks.length,
    eventErrors: eventErrors.length,
  };

  return {
    generatedAt: new Date().toISOString(),
    simulation: true,
    summary,
    keys,
    files,
    inodes,
    unreadableEntries,
    unreadableInodes,
    policyReports,
    wrongPolicies,
    emptyDirectories,
    renameChecks,
    migrationScope: { items: migrationItems, byTarget: migrationByTarget },
    eventErrors,
  };
}
