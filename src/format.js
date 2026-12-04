function truncate(value, length = 28) {
  if (value == null) return '—';
  return value.length > length ? `${value.slice(0, length)}…` : value;
}

function mark(ok) {
  return ok ? '✓' : '✗';
}

export function formatReport(report) {
  const lines = [];
  const s = report.summary;
  lines.push('=== fscrypt 重钥模拟验证报告 ===');
  lines.push('注意：所有文件系统状态（密钥、策略、inode、目录项、事件）均为内存模拟，不访问真实 fscrypt、内核 keyring 或磁盘。');
  lines.push(`生成时间: ${report.generatedAt}`);
  lines.push('');
  lines.push('【概览】');
  lines.push(
    `  密钥 ${s.keysTotal} 个：active ${s.keysActive} / retired ${s.keysRetired} / removed ${s.keysRemoved}`,
  );
  lines.push(
    `  目录 ${s.directories} 个，策略 ${s.policies} 条，空目录 ${s.emptyDirectories} 个：${
      report.emptyDirectories.length ? report.emptyDirectories.join(', ') : '无'
    }`,
  );
  lines.push(
    `  存活文件项 ${s.liveFileEntries}；存活 inode ${s.liveFileInodes}；硬链接 inode ${s.hardlinkedInodes}；已删除 inode ${s.deletedInodes}`,
  );
  lines.push(
    `  可读文件项 ${s.readableEntries}；不可读条目 ${s.unreadableEntries}（涉及 inode ${s.unreadableInodes}）`,
  );
  lines.push(
    `  迁移范围 ${s.migrationInodes} 个 inode / ${s.migrationEntries} 个目录项；错误策略 ${s.wrongPolicies} 条；rename 诊断 ${s.renameChecks} 条；事件错误 ${s.eventErrors} 个`,
  );
  lines.push('');

  lines.push('【每个文件的解密密钥（按目录项）】');
  for (const file of report.files) {
    lines.push(
      `  ${mark(file.readable)} ${file.path}  [ino=${file.ino} version=${file.version} nlink=${file.nlink}]`,
    );
    lines.push(
      `      inode 绑定密钥: ${file.boundKeyId} (${file.boundKeyStatus})  nonce=${truncate(file.nonce, 20)}`,
    );
    lines.push(
      `      解密密钥(HKDF 模拟): ${file.decryptionKeyHex ? truncate(file.decryptionKeyHex, 32) : '不可派生'}`,
    );
    lines.push(
      `      目录策略: ${file.policyPath ?? '(无)'} -> ${file.policyKeyId ?? '—'} (${file.policyKeyStatus})；与 inode 绑定一致: ${
        file.alignedWithPolicy === null ? 'N/A' : file.alignedWithPolicy ? '是' : '否'
      }`,
    );
    if (!file.readable) lines.push(`      不可读原因: ${file.unreadableReason}`);
    const naive = file.naiveLookup;
    if (naive) {
      lines.push(
        `      路径式查钥(错误示范): key=${naive.keyId ?? '—'} available=${naive.available} matchesInode=${naive.matchesInode}${
          naive.reason ? `；${naive.reason}` : ''
        }`,
      );
    }
  }
  lines.push('');

  lines.push('【迁移范围（按 inode 去重，硬链接只迁移一次）】');
  if (report.migrationScope.items.length === 0) {
    lines.push('  无需迁移：所有存活 inode 均已对齐目标密钥。');
  }
  for (const item of report.migrationScope.items) {
    lines.push(
      `  → ino=${item.ino} v${item.version}: ${item.boundKeyId} -> ${item.targetKeyId}（${item.targetReason}）`,
    );
    lines.push(
      `      链接 ${item.linkCount} 个: ${item.paths.join(' , ')}；当前可读=${item.readable ? '是' : '否（需先恢复旧钥）'}`,
    );
  }
  lines.push('');

  lines.push('【不可读文件】');
  if (report.unreadableEntries.length === 0) {
    lines.push('  无。');
  } else {
    for (const item of report.unreadableEntries) {
      lines.push(`  ✗ ${item.path} [ino=${item.ino} 绑定 ${item.keyId}] — ${item.reason}`);
    }
    lines.push('  去重 inode:');
    for (const item of report.unreadableInodes) {
      lines.push(`    - ino=${item.ino} ${item.keyId}: ${item.paths.join(' , ')}`);
    }
  }
  lines.push('');

  lines.push('【错误策略】');
  if (report.wrongPolicies.length === 0) {
    lines.push('  无。');
  } else {
    for (const policy of report.wrongPolicies) {
      lines.push(`  ✗ ${policy.path} -> ${policy.keyId} (key status=${policy.keyStatus})`);
      for (const issue of policy.issues) lines.push(`      [${issue.code}] ${issue.message}`);
      if (policy.suggestedKeyId) lines.push(`      建议切换到: ${policy.suggestedKeyId}`);
    }
  }
  lines.push('');

  lines.push('【rename / 跨目录移动诊断】');
  if (report.renameChecks.length === 0) {
    lines.push('  没有 rename 事件。');
  } else {
    for (const check of report.renameChecks) {
      lines.push(
        `  • #${check.seq} rename ${check.from} -> ${check.to} [ino=${check.ino}] 密钥稳定=${check.keyStable ? '是' : '否'}`,
      );
      lines.push(
        `      重命名时派生密钥: ${truncate(check.keyAtRenameHex, 32)}；当前上下文派生: ${truncate(check.keyNowHex, 32)}`,
      );
      lines.push(
        `      旧父目录策略=${check.oldParentPolicyKeyId ?? '—'}；新父目录策略=${check.newParentPolicyKeyId ?? '—'}；inode 绑定=${check.inodeBoundKeyId}；当前可读=${check.currentlyReadable ? '是' : '否'}`,
      );
      if (check.naiveLookup) {
        lines.push(
          `      路径式查钥: key=${check.naiveLookup.keyId ?? '—'} matchesInode=${check.naiveLookup.matchesInode}`,
        );
      }
      lines.push(`      诊断[${check.diagnosis.code}]: ${check.diagnosis.message}`);
    }
  }
  lines.push('');

  if (report.eventErrors.length > 0) {
    lines.push('【事件处理错误】');
    for (const error of report.eventErrors) {
      lines.push(`  #${error.seq} ${error.type}: ${error.error}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function formatPlan(plan) {
  const lines = [];
  lines.push('=== 恢复顺序（Runbook） ===');
  lines.push(`目标: ${plan.goal}`);
  for (const step of plan.steps) {
    lines.push('');
    lines.push(`  步骤 ${step.order} [${step.phase}] ${step.title}`);
    lines.push(`      ${step.description}`);
    if (step.actions.length === 0) {
      lines.push('      （本步骤无自动动作）');
    }
    for (const action of step.actions) {
      if (action.type === 'check') {
        lines.push(`      · 校验: ${action.name}`);
      } else if (action.type === 'manual') {
        lines.push(`      · [人工] ${action.message}`);
      } else {
        const target = action.ino != null ? `ino=${action.ino}` : action.path ?? action.keyId ?? '';
        lines.push(`      · ${action.type} ${target}${action.keyId ? ` key=${action.keyId}` : ''}`);
        if (action.reason) lines.push(`          依据: ${action.reason}`);
      }
    }
  }
  if (plan.warnings.length > 0) {
    lines.push('');
    lines.push('【注意事项】');
    for (const warning of plan.warnings) lines.push(`  ! ${warning}`);
  }
  if (plan.manual.length > 0) {
    lines.push('');
    lines.push('【需要人工介入】');
    for (const item of plan.manual) lines.push(`  ? ${item.message}`);
  }
  return lines.join('\n');
}

export function formatRecovery(trace, reportAfter) {
  const lines = [];
  lines.push('=== 恢复执行轨迹（模拟执行） ===');
  for (const entry of trace) {
    if (entry.kind === 'check') {
      const r = entry.result;
      lines.push(`  [${entry.step}] 校验 ${entry.name}: ${r.ok ? 'PASS' : 'FAIL'} ${JSON.stringify({ ...r, name: undefined, ok: undefined })}`);
    } else if (entry.kind === 'skip') {
      lines.push(`  [${entry.step}] SKIP ${entry.action.type} ${entry.action.keyId ?? ''} — ${entry.reason}`);
    } else if (entry.kind === 'manual') {
      lines.push(`  [${entry.step}] MANUAL ${entry.action.message}`);
    } else {
      const a = entry.action;
      const target = a.ino != null ? `ino=${a.ino}` : a.path ?? a.keyId ?? '';
      lines.push(
        `  [${entry.step}] ${entry.ok ? 'OK ' : 'ERR'} ${a.type} ${target}${a.keyId ? ` key=${a.keyId}` : ''}${entry.ok ? '' : ` — ${entry.error}`}`,
      );
    }
  }
  const s = reportAfter.summary;
  lines.push('');
  lines.push('=== 恢复后状态 ===');
  lines.push(
    `  不可读条目 ${s.unreadableEntries} / inode ${s.unreadableInodes}；待迁移 inode ${s.migrationInodes}；错误策略 ${s.wrongPolicies}；事件错误 ${s.eventErrors}`,
  );
  lines.push(`  密钥状态: active=${s.keysActive} retired=${s.keysRetired} removed=${s.keysRemoved}`);
  return lines.join('\n');
}
