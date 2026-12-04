import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadScenario } from '../src/engine.js';
import { analyze } from '../src/analyze.js';
import { buildRecoveryPlan, executeRecovery } from '../src/recovery.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const scenarioPath = path.join(root, 'scenarios', 'rekey-headline.json');
const cliPath = path.join(root, 'src', 'cli.js');

test('headline scenario matches the designed incident end to end', async () => {
  const scenario = JSON.parse(await readFile(scenarioPath, 'utf8'));
  assert.equal(scenario.simulationNotice.includes('模拟'), true);

  const state = loadScenario(scenario);
  const report = analyze(state);

  assert.deepEqual(report.eventErrors, []);
  assert.equal(report.summary.liveFileEntries, 8);
  assert.equal(report.summary.liveFileInodes, 7);
  assert.equal(report.summary.deletedInodes, 2);
  assert.equal(report.summary.hardlinkedInodes, 1);
  assert.equal(report.summary.unreadableEntries, 7);
  assert.equal(report.summary.unreadableInodes, 6);
  assert.equal(report.summary.migrationInodes, 6);
  assert.equal(report.summary.migrationEntries, 7);
  assert.equal(report.summary.wrongPolicies, 2);
  assert.deepEqual(
    report.migrationScope.items.map((item) => item.ino),
    [1001, 1002, 1004, 1006, 1007, 1008],
  );
  assert.deepEqual(report.migrationScope.byTarget['k-new'], [1001, 1002, 1004, 1006, 1007, 1008]);
  assert.deepEqual(report.emptyDirectories, ['/vault/empty', '/vault/temp']);

  const unreadablePaths = new Set(report.unreadableEntries.map((item) => item.path));
  for (const expected of [
    '/vault/report-q1-renamed.txt',
    '/vault/archive/report-q1-hardlink.txt',
    '/vault/archive/old-manual-moved.txt',
    '/vault/shared-a.txt',
    '/vault/partial/pending.txt',
    '/vault/stale/legacy.txt',
    '/vault/broken/broken.txt',
  ]) {
    assert.ok(unreadablePaths.has(expected), `missing unreadable ${expected}`);
  }

  const migrated = report.files.find((file) => file.path === '/vault/partial/migrated.txt');
  assert.equal(migrated.readable, true);
  assert.equal(migrated.boundKeyId, 'k-new');

  const renameCheck = report.renameChecks.find((check) => check.from === '/vault/report-q1.txt');
  assert.equal(renameCheck.to, '/vault/report-q1-renamed.txt');
  assert.equal(renameCheck.keyStable, true);
  assert.equal(renameCheck.inodeBoundKeyId, 'k-old');

  const plan = buildRecoveryPlan(state, report);
  const execution = executeRecovery(state, plan);
  const after = execution.reportAfter;
  assert.equal(after.summary.unreadableInodes, 0);
  assert.equal(after.summary.migrationInodes, 0);
  assert.equal(after.summary.wrongPolicies, 0);

  const inode1001 = after.inodes.find((inode) => inode.ino === 1001);
  assert.equal(inode1001.linkCount, 2);
  assert.equal(inode1001.boundKeyId, 'k-new');
  assert.equal(state.keys.get('k-old').status, 'removed');
  assert.equal(state.keys.get('k-gone').status, 'removed');
  assert.equal(state.keys.get('k-new').status, 'active');
});

test('CLI --json emits the report and recovery plan', () => {
  const proc = spawnSync(process.execPath, [cliPath, scenarioPath, '--json'], {
    cwd: root,
    encoding: 'utf8',
  });
  assert.equal(proc.status, 0, proc.stderr);
  const payload = JSON.parse(proc.stdout);
  assert.equal(payload.simulation, true);
  assert.equal(payload.report.summary.unreadableInodes, 6);
  assert.equal(payload.report.summary.migrationInodes, 6);
  assert.equal(payload.plan.steps.length, 7);
});

test('CLI text output contains all required sections', () => {
  const proc = spawnSync(process.execPath, [cliPath, scenarioPath], {
    cwd: root,
    encoding: 'utf8',
  });
  assert.equal(proc.status, 0, proc.stderr);
  for (const needle of [
    'fscrypt 重钥模拟验证报告',
    '每个文件的解密密钥',
    '迁移范围',
    '不可读文件',
    '错误策略',
    '恢复顺序',
    '所有文件系统状态',
  ]) {
    assert.ok(proc.stdout.includes(needle), `expected section text: ${needle}`);
  }
});

test('CLI --recover --json includes a clean post-recovery report', () => {
  const proc = spawnSync(process.execPath, [cliPath, scenarioPath, '--json', '--recover'], {
    cwd: root,
    encoding: 'utf8',
  });
  assert.equal(proc.status, 0, proc.stderr);
  const payload = JSON.parse(proc.stdout);
  assert.equal(payload.recovery.reportAfter.summary.unreadableInodes, 0);
  assert.equal(payload.recovery.reportAfter.summary.migrationInodes, 0);
  assert.equal(payload.recovery.reportAfter.summary.wrongPolicies, 0);
});
