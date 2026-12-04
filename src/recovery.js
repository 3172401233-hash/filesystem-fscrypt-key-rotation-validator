import { analyze } from './analyze.js';
import { applyEvents } from './engine.js';

function countKeyReferences(state, keyId) {
  return {
    inodes: [...state.inodes.values()].filter((inode) => !inode.deleted && inode.keyId === keyId).length,
    policies: [...state.policies.values()].filter((policy) => policy.keyId === keyId).length,
  };
}

function runCheck(state, name) {
  const report = analyze(state);
  if (name === 'all-bound-keys-derivable') {
    return {
      name,
      ok: report.summary.unreadableInodes === 0,
      unreadableInodes: report.summary.unreadableInodes,
      unreadableEntries: report.summary.unreadableEntries,
    };
  }
  if (name === 'all-inodes-aligned') {
    return {
      name,
      ok: report.summary.migrationInodes === 0,
      migrationInodes: report.summary.migrationInodes,
      migrationEntries: report.summary.migrationEntries,
    };
  }
  if (name === 'final-verification') {
    return {
      name,
      ok:
        report.summary.unreadableInodes === 0 &&
        report.summary.migrationInodes === 0 &&
        report.summary.wrongPolicies === 0,
      unreadableInodes: report.summary.unreadableInodes,
      migrationInodes: report.summary.migrationInodes,
      wrongPolicies: report.summary.wrongPolicies,
      emptyDirectories: report.emptyDirectories,
    };
  }
  return { name, ok: false, error: `unknown check: ${name}` };
}

// Builds the ordered recovery runbook. The ordering is the safety-critical
// part: restore old key material first -> repair policies -> verify baseline ->
// migrate inodes once each (hard links share the inode) -> verify -> only then
// evict old keys -> final verification.
export function buildRecoveryPlan(state, report = analyze(state)) {
  const steps = [];
  const manual = [];
  const warnings = [];

  const restoreKeyIds = new Set();
  for (const item of report.unreadableInodes) restoreKeyIds.add(item.keyId);
  for (const policy of report.wrongPolicies) {
    if (policy.keyStatus === 'removed' || policy.keyStatus === 'unknown') restoreKeyIds.add(policy.keyId);
  }

  const restoreActions = [...restoreKeyIds]
    .filter((keyId) => state.keys.has(keyId) && state.keys.get(keyId).status === 'removed')
    .sort()
    .map((keyId) => ({
      type: 'key:add',
      keyId,
      reason: '把被移除但仍有引用的旧主密钥重新加载到模拟 keyring（恢复解密能力）',
    }));
  for (const keyId of restoreKeyIds) {
    if (!state.keys.has(keyId)) {
      manual.push({
        kind: 'restore-missing-key',
        keyId,
        message: `密钥 "${keyId}" 在模拟器中没有材料，无法自动恢复；需要从离线备份重新注入。`,
      });
    }
  }
  steps.push({
    id: 'restore-keyring',
    order: 1,
    phase: 'keyring-restore',
    title: '恢复旧主密钥到 keyring',
    description:
      '旧 key 被移除后，绑定它的 inode 无法派生解密密钥。迁移前必须先恢复密钥材料；retired 状态的密钥本来就仍可解密。',
    actions: restoreActions,
  });

  const policyActions = [];
  for (const policy of report.wrongPolicies) {
    const targetKeyId =
      policy.suggestedKeyId ??
      (state.rotationTarget && state.keys.has(state.rotationTarget) ? state.rotationTarget : null);
    if (targetKeyId && state.keys.has(targetKeyId)) {
      policyActions.push({
        type: 'policy:set',
        path: policy.path,
        keyId: targetKeyId,
        reason: `错误/滞后策略 ${policy.path} 从 "${policy.keyId}" 切换到轮换目标 "${targetKeyId}"`,
      });
    } else {
      manual.push({
        kind: 'fix-policy',
        path: policy.path,
        keyId: policy.keyId,
        message: `策略 ${policy.path} 引用不可用密钥 "${policy.keyId}"，且没有可自动切换的轮换目标，需要人工指定新策略密钥。`,
      });
    }
  }
  steps.push({
    id: 'repair-policies',
    order: 2,
    phase: 'policy-repair',
    title: '修正错误策略',
    description: '把引用已移除/未知密钥或未跟随轮换的目录策略切换到目标密钥；策略只影响新文件与路径式查钥，不改写已有 inode 上下文。',
    actions: policyActions,
  });

  steps.push({
    id: 'baseline-verify',
    order: 3,
    phase: 'baseline-verify',
    title: '基线校验：所有 inode 密钥可派生',
    description: '确认恢复后每个存活 inode 都能从其绑定密钥派生解密密钥，再开始迁移。',
    actions: [{ type: 'check', name: 'all-bound-keys-derivable' }],
  });

  const migrateActions = report.migrationScope.items.map((item) => ({
    type: 'migrate',
    ino: item.ino,
    keyId: item.targetKeyId,
    reason: `inode ${item.ino}（v${item.version}）绑定 "${item.boundKeyId}"，迁移到 "${item.targetKeyId}"；` +
      `该 inode 有 ${item.linkCount} 个目录项${item.linkCount > 1 ? '（硬链接共享同一 inode）' : ''}，按 inode 只重钥一次，所有目录项同时生效。`,
  }));
  for (const inode of report.inodes) {
    if (inode.spansPolicies) {
      warnings.push(
        `inode ${inode.ino} 的硬链接分布在多个策略目录 [${inode.policyKeyIds.join(', ')}]；` +
          'inode 上下文是唯一权威，迁移后所有链接共用新密钥，目录策略差异不影响已有 inode 解密。',
      );
    }
  }
  steps.push({
    id: 'migrate-inodes',
    order: 4,
    phase: 'rekey-inodes',
    title: '按 inode 执行重钥（迁移范围去重）',
    description:
      '逐个 inode 用旧密钥解密、用目标主密钥+新 nonce 重建上下文（模拟重加密）。硬链接共享同一 inode，绝不按路径重复迁移；空目录不在迁移范围内。',
    actions: migrateActions,
  });

  steps.push({
    id: 'migration-verify',
    order: 5,
    phase: 'migration-verify',
    title: '迁移校验：无漂移、无不可读',
    description: '重新分析状态，确认所有存活 inode 都对齐目标密钥且可解密。',
    actions: [{ type: 'check', name: 'all-inodes-aligned' }],
  });

  const projectedInodeKey = new Map(
    [...state.inodes.values()].filter((inode) => !inode.deleted).map((inode) => [inode.ino, inode.keyId]),
  );
  for (const action of migrateActions) projectedInodeKey.set(action.ino, action.keyId);
  const projectedPolicyKey = new Map([...state.policies.values()].map((policy) => [policy.path, policy.keyId]));
  for (const action of policyActions) projectedPolicyKey.set(action.path, action.keyId);
  const projectedReferences = new Set([...projectedInodeKey.values(), ...projectedPolicyKey.values()]);
  const restoredIds = new Set(restoreActions.map((action) => action.keyId));

  const evictActions = [...state.keys.values()]
    .filter((key) => {
      if (projectedReferences.has(key.id)) return false;
      if (key.status === 'retired') return true;
      if (key.status === 'removed' && restoredIds.has(key.id)) return true;
      return false;
    })
    .sort((a, b) => a.id.localeCompare(b.id))
    .map((key) => ({
      type: 'key:remove',
      keyId: key.id,
      reason: `迁移完成且无存活 inode/策略引用 "${key.id}"，可安全从 keyring 摘除`,
    }));
  steps.push({
    id: 'evict-old-keys',
    order: 6,
    phase: 'key-eviction',
    title: '安全移除旧密钥',
    description:
      '只有当迁移范围全部完成、且没有任何 inode 或策略引用旧密钥时才摘除；执行器会在移除前再次检查引用，仍被引用则跳过。',
    actions: evictActions,
  });

  steps.push({
    id: 'final-verify',
    order: 7,
    phase: 'final-verify',
    title: '最终校验',
    description: '确认不可读文件、策略错误、迁移漂移全部清零，并列出保留的空目录。',
    actions: [{ type: 'check', name: 'final-verification' }],
  });

  return {
    goal: '恢复可读性 → 修复策略 → 按 inode 完成迁移 → 验证 → 最后摘除旧密钥',
    generatedAt: new Date().toISOString(),
    steps,
    warnings,
    manual,
  };
}

export function executeRecovery(state, plan) {
  const trace = [];
  for (const step of plan.steps ?? []) {
    for (const action of step.actions ?? []) {
      if (action.type === 'check') {
        trace.push({ step: step.id, kind: 'check', name: action.name, result: runCheck(state, action.name) });
        continue;
      }
      if (action.type === 'manual') {
        trace.push({ step: step.id, kind: 'manual', action });
        continue;
      }
      if (action.type === 'key:remove') {
        const references = countKeyReferences(state, action.keyId);
        if (references.inodes > 0 || references.policies > 0) {
          trace.push({
            step: step.id,
            kind: 'skip',
            action,
            reason: `密钥 "${action.keyId}" 仍被 ${references.inodes} 个 inode、${references.policies} 条策略引用，跳过移除`,
          });
          continue;
        }
      }
      const results = applyEvents(state, [action]);
      const result = results[0];
      trace.push({
        step: step.id,
        kind: 'event',
        action,
        ok: result?.ok ?? false,
        error: result?.error ?? null,
        detail: result?.detail ?? null,
      });
    }
  }
  return { trace, reportAfter: analyze(state) };
}

export function recoverState(state) {
  const reportBefore = analyze(state);
  const plan = buildRecoveryPlan(state, reportBefore);
  const execution = executeRecovery(state, plan);
  return { reportBefore, plan, ...execution };
}
