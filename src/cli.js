#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { loadScenario } from './engine.js';
import { analyze } from './analyze.js';
import { buildRecoveryPlan, executeRecovery } from './recovery.js';
import { formatReport, formatPlan, formatRecovery } from './format.js';

const HELP = `fscrypt-rekey-sim — 模拟 fscrypt 密钥轮换/重钥验证器

所有文件系统状态（密钥、策略、inode、目录项、事件）均为内存模拟，不访问真实 fscrypt/内核/磁盘。

用法:
  node src/cli.js <scenario.json> [--json] [--recover]

参数:
  --json      输出机器可读 JSON（报告 + 恢复计划；--recover 时附带执行轨迹与恢复后报告）
  --recover   在模拟状态上执行恢复计划，并打印执行轨迹与恢复后摘要
  -h, --help  显示本帮助

示例:
  node src/cli.js scenarios/rekey-headline.json
  node src/cli.js scenarios/rekey-headline.json --json
  node src/cli.js scenarios/rekey-headline.json --recover
`;

function parseArgs(argv) {
  const options = { json: false, recover: false, help: false, scenario: null };
  const positional = [];
  for (const arg of argv.slice(2)) {
    if (arg === '--json') options.json = true;
    else if (arg === '--recover') options.recover = true;
    else if (arg === '-h' || arg === '--help') options.help = true;
    else positional.push(arg);
  }
  options.scenario = positional[0] ?? null;
  return options;
}

async function main() {
  const options = parseArgs(process.argv);
  if (options.help || !options.scenario) {
    process.stdout.write(HELP);
    return;
  }

  const scenarioPath = path.resolve(options.scenario);
  const scenario = JSON.parse(await readFile(scenarioPath, 'utf8'));
  const state = loadScenario(scenario);
  const report = analyze(state);
  const plan = buildRecoveryPlan(state, report);

  if (options.json) {
    const payload = {
      tool: 'filesystem-fscrypt-key-rotation-validator',
      simulation: true,
      notice: 'All filesystem state is simulated in memory; no real fscrypt/keyring/disk is touched.',
      scenario: scenario.name ?? path.basename(scenarioPath),
      report,
      plan,
    };
    if (options.recover) {
      const recovery = executeRecovery(state, plan);
      payload.recovery = { trace: recovery.trace, reportAfter: recovery.reportAfter };
    }
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return;
  }

  process.stdout.write(`${formatReport(report)}\n\n`);
  process.stdout.write(`${formatPlan(plan)}\n`);
  if (options.recover) {
    const recovery = executeRecovery(state, plan);
    process.stdout.write(`\n${formatRecovery(recovery.trace, recovery.reportAfter)}\n`);
  }
}

main().catch((error) => {
  process.stderr.write(`fscrypt-rekey-sim: ${error?.stack ?? error}\n`);
  process.exitCode = 1;
});
