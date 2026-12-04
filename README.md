# filesystem-fscrypt-key-rotation-validator

用 Node.js 24.16.0 实现的 **fscrypt 重钥 / 密钥轮换事件模拟验证器**。

> **模拟声明（重要）**：本仓库中的**所有文件系统状态都是模拟的**——包括主密钥材料、
> 密钥描述符、目录策略、inode 加密上下文（绑定 key + nonce）、目录项、硬链接、
> 重命名/链接/删除/轮换事件与 keyring 状态，全部保存在 Node.js 内存中。
> 本工具**不调用真实 fscrypt、不操作 Linux keyring、不读写任何真实加密目录或磁盘块**；
> 内置 HKDF 派生只是对 fscrypt “主密钥 + inode nonce 派生每-inode 密钥” 形态的
> 教学/验证近似，不与内核 `fs/crypto` 实现逐字节一致。

## 背景：要验证的故障

目录 `/vault` 的策略已从旧密钥 `k-old` 切换到新密钥 `k-new`，但旧文件的 inode
加密上下文仍绑定 `k-old`。应用执行重命名（或跨目录移动）后，按**当前路径的目录
策略**去查找解密密钥，得到 `k-new`（或在旧 key 被移除后直接查找失败），于是报
“密钥查找失败”。

fscrypt 的正确语义是：

- 每个 inode 的加密上下文自带 **master key descriptor + per-inode nonce**，
  解密密钥必须按 **inode 上下文**派生；
- `rename` / `link` / `unlink` 只修改目录项（dentry），**不改变 inode、不重绑密钥**；
- 目录策略只决定**新文件**使用哪个密钥；策略切换不会自动迁移旧 inode；
- 硬链接的多个目录项共享同一个 inode，因此共享同一把解密密钥，迁移按 inode 去重；
- 旧主密钥必须在**所有**绑定它的 inode 完成重钥并校验后才能从 keyring 移除；
- 空目录没有 inode 文件需要迁移，但目录策略本身仍需校验。

本工具把上述过程做成事件溯源的模拟器，给出每个文件的解密密钥、迁移范围、不可读
文件、错误策略和有序恢复步骤，并用 `node --test` 固化行为。

## 环境与运行

- Node.js **24.16.0**（`package.json` 声明 `engines.node >= 24`，使用内置 `node:test`）。
- 无第三方依赖，不需要 `npm install`。

```bash
node --version          # 期望 v24.16.0
node --test             # 运行全部测试（21 个用例）

# 运行头条场景：文本报告 + 恢复顺序
node src/cli.js scenarios/rekey-headline.json

# 机器可读输出（报告 + 恢复计划）
node src/cli.js scenarios/rekey-headline.json --json

# 在模拟状态上执行恢复计划，输出执行轨迹与恢复后报告
node src/cli.js scenarios/rekey-headline.json --recover
node src/cli.js scenarios/rekey-headline.json --json --recover

# 等价 npm 脚本
npm test
npm run demo
npm run recover
```

CLI 退出码始终为 0（它是报告/验证工具）；场景中的问题通过报告字段和测试断言体现。

## 场景输入格式

场景是一个 JSON 文件，可包含声明式初始状态与有序事件流：

```jsonc
{
  "name": "my-rekey-scenario",
  "simulationNotice": "所有文件系统状态均为模拟",
  "keys": [
    { "id": "k-old", "label": "旧主密钥", "version": 1,
      "status": "active", "secretHex": "<64 hex = 32 字节>" },
    { "id": "k-gone", "status": "removed", "secretHex": "..." }
  ],
  "directories": ["/vault", "/vault/archive", "/vault/empty"],
  "policies": [
    { "path": "/vault", "keyId": "k-old",
      "contentsMode": "AES-256-XTS", "filenameMode": "AES-256-CTS-HS" }
  ],
  "files": [
    { "path": "/vault/a.txt", "ino": 1001, "keyId": "k-old",
      "nonce": "<32 hex>", "version": 1 },
    { "path": "/vault/a-link.txt", "ino": 1001, "keyId": "k-old" }
    // 同一 ino 再次出现 = 预置硬链接；nonce/version 可省略
  ],
  "events": [ /* 见下表，按顺序应用 */ ]
}
```

### 事件类型

| 事件 | 关键字段 | 语义 |
| --- | --- | --- |
| `key:add` | `keyId`/`id`, `secretHex?`, `status?`, `version?` | 加载/更新模拟主密钥；已存在且无 `secretHex` 时复用保留材料（用于恢复被移除的 key） |
| `key:rotate` | `keyId`, `secretHex`, `replaces?`, `scope?` | 新增一代密钥；`replaces` 的旧 key 由 `active` → `retired`（仍可解密旧 inode），并记录轮换边与作用域 |
| `key:remove` | `keyId` | 把 key 标记为 `removed`（模拟从 keyring 摘除）；绑定它的 inode 变为不可读 |
| `policy:set` | `path`, `keyId` | 设置目录的活跃策略（key 必须存在）；策略支持祖先继承 |
| `mkdir` / `dir:add` | `path` | 登记目录（自动补全祖先） |
| `rmdir` / `dir:remove` | `path` | 仅当目录为空（无目录项、无子目录）时删除 |
| `file:create` / `create` | `path`, `ino?`, `keyId`, `nonce?`, `version?` | 创建文件 inode 与目录项；相同 `ino` 重复创建即硬链接 |
| `link` | `path`(源), `linkPath`(目标) | 为已存在文件创建硬链接，`nlink+1`，共享 inode/密钥 |
| `rename` / `move` | `from`, `to`, `expectedVersion?` | 重命名/移动；`to` 是已存在目录时自动拼接 basename；支持目录树整体改路径并迁移其子项与策略；`expectedVersion` 不匹配则拒绝（文件版本校验） |
| `delete` / `unlink` | `path` | 删除一个目录项，`nlink-1`；最后一个链接删除后 inode 标记删除 |
| `migrate` / `rekey` | `ino?` 或 `path?`, `keyId?`, `nonce?` | 把 inode 上下文重绑到目标 key 并更换 nonce（模拟重加密）；目标 key 必须可用 |

事件处理采用“记录但不中断”的 reducer：非法事件写入 `state.log`（`ok:false` +
原因），后续事件继续执行；报告的 `eventErrors` 汇总所有失败事件。

## 输出内容

文本报告（`src/format.js`）与 `--json` 载荷包含：

- **概览**：密钥各状态计数、目录/策略/空目录、存活目录项/inode、硬链接 inode、
  已删除 inode、可读/不可读计数、迁移范围、错误策略、rename 诊断、事件错误。
- **每个文件的解密密钥**：每个目录项的 `ino`、文件版本 `version`、`nlink`、
  inode 绑定 key 与状态、用 HKDF 模拟派生的 32 字节解密密钥（JSON 中为完整 hex）、
  父目录策略 key、是否与 inode 绑定一致，以及“路径式查钥”的错误示范结果。
- **迁移范围 `migrationScope`**：按 inode 去重的待迁移列表，含 `boundKeyId →
  targetKeyId`、目标依据（轮换边 / 轮换作用域 / 主路径策略）、全部链接路径与数量、
  当前是否可读；`byTarget` 按目标密钥分组。
- **不可读文件 `unreadableEntries` / `unreadableInodes`**：区分
  `key 不存在` 与 `key 已移除`，并给出每个 inode 的全部链接路径。
- **错误策略 `wrongPolicies`**：`POLICY_KEY_UNAVAILABLE`（策略引用缺失/已移除 key）
  与 `POLICY_NOT_ROTATED`（轮换作用域内目录仍指向旧 key），附建议目标。
- **rename/跨目录移动诊断 `renameChecks`**：比对重命名事件快照密钥与当前 inode
  上下文派生密钥（`keyStable`），对比旧/新父目录策略 key，并给出
  `INODE_ANCHORED_OK` / `PATH_POLICY_LOOKUP_MISMATCH` / `BOUND_KEY_UNAVAILABLE`
  结论。
- **恢复顺序 `plan.steps`**：7 个有序步骤（见下）。

程序化查钥 API：

```js
import { loadScenario } from './src/index.js';
import { analyze, lookupDecryptionKey } from './src/index.js';

const state = loadScenario(scenario);
lookupDecryptionKey(state, '/vault/report-q1-renamed.txt', 'inode');  // 正确：按 inode 上下文
lookupDecryptionKey(state, '/vault/report-q1-renamed.txt', 'policy'); // 错误示范：按路径策略
```

## 恢复顺序（Runbook）

`buildRecoveryPlan(state, report)` 生成、`executeRecovery(state, plan)` 可在模拟
状态上执行并留下轨迹：

1. **恢复 keyring**：把仍被不可读 inode/错误策略引用且状态为 `removed` 的 key
   重新加载（模拟恢复密钥材料）；完全缺失材料的 key 列入 `manual` 人工介入。
2. **修复策略**：把错误/滞后策略切换到轮换目标 key。
3. **基线校验**：确认所有存活 inode 都能派生密钥（check）。
4. **按 inode 迁移**：迁移范围中每个 inode 一个 `migrate` 动作；硬链接只迁移一次，
   所有目录项共享新密钥；跨多策略目录的硬链接给出警告。
5. **迁移校验**：`migrationInodes === 0`。
6. **安全摘除旧 key**：投影迁移后的引用集合，仅对“已恢复且无 inode/策略引用”的
   旧 key 发 `key:remove`；执行器在移除前再次计数，仍被引用则 `skip`。
7. **最终校验**：不可读、迁移漂移、错误策略全部为 0。

头条场景执行 `--recover` 后的结果：不可读条目/inode = 0、待迁移 inode = 0、
错误策略 = 0，`k-new` 保持 active，`k-old`/`k-gone` 安全回到 removed。

## 测试覆盖

`node --test` 发现并运行 `test/*.test.js`（共 21 个用例）：

- `test/crypto.test.js`：描述符稳定性、HKDF 派生确定性与 key/nonce/ino 绑定、hex 校验。
- `test/engine.test.js`：
  - 同目录 **rename** 保持 inode/密钥；
  - 目标为目录的 rename 与**跨目录移动**及策略解析；
  - **硬链接**共享 inode、删一个链接仍可读、删最后一个链接 inode 删除；
  - **空目录**跟踪与 `rmdir` 非空拒绝；
  - rename 源缺失/目标已存在/`expectedVersion` 版本冲突均不改状态；
  - 目录树 rename 重基子项与策略；
  - `key:rotate` 退役旧 key、`key:remove` 失效。
- `test/analyze.test.js`：完整事故场景的计数断言、迁移范围去重、不可读清单、
  错误策略码、部分迁移密钥正确性、rename 密钥稳定性与路径式查钥失配、
  retired vs removed 区别、恢复计划顺序与执行闭环、移除引用门控。
- `test/scenario.test.js`：`scenarios/rekey-headline.json` 端到端断言，以及
  CLI 文本/`--json`/`--recover --json` 冒烟。

覆盖矩阵对应需求：

| 需求 | 覆盖位置 |
| --- | --- |
| 重命名 | `test/engine.test.js`、`test/analyze.test.js`、`test/scenario.test.js` |
| 跨目录移动 | `test/engine.test.js`（cross-directory move）、`test/analyze.test.js`（`/vault/a -> /vault`）、头条场景 ino=1002 |
| 密钥失效 | `test/analyze.test.js`（retired/removed）、`test/engine.test.js`（rotation/removal） |
| 硬链接 | `test/engine.test.js`、`test/analyze.test.js`（ino=1 两链接）、头条 ino=1001/1004 |
| 空目录 | `test/engine.test.js`、分析器 `emptyDirectories`、头条 `/vault/empty`、`/vault/temp` |
| 旧 key 移除 | 头条事件 #13、不可读输出、恢复步骤 1/6 与引用门控测试 |
| 部分迁移 | 头条 ino=1005 已迁移 vs ino=1006 待迁移；分析测试校验新派生密钥 |
| 错误策略 | `/vault/stale`（未轮换）与 `/vault/broken`（key 不可用） |
| 恢复顺序 | `buildRecoveryPlan` 顺序断言 + `executeRecovery` 全绿断言 |

## 目录结构

```
package.json
README.md
src/
  crypto.js      # 模拟描述符与 HKDF per-inode 密钥派生（node:crypto）
  engine.js      # 状态、事件 reducer、场景加载、策略最长前缀解析
  analyze.js     # 每文件密钥、迁移范围、不可读/错误策略、rename 诊断、查钥 API
  recovery.js    # 恢复 Runbook 生成与带门控执行
  format.js      # 中文文本报告/计划/轨迹格式化
  cli.js         # 命令行入口（--json / --recover / --help）
  index.js       # 库 API 导出
scenarios/
  rekey-headline.json   # 覆盖全部要素的头条事故场景
test/
  crypto.test.js
  engine.test.js
  analyze.test.js
  scenario.test.js
```

## 边界与非目标

- 本仓库是**模拟器与验证测试台**，不是 fscrypt 内核/用户态工具的替代品；不实现
  真实 AES-XTS/CTS 加解密、文件名加密、xattr 上下文或 keyring 系统调用。
- 模拟 KDF 使用 HKDF-SHA256 与自定义域分隔，仅用于让“每-inode 解密密钥”可计算、
  可断言、可复现；不应被当作 fscrypt 密钥派生的兼容实现。
- 场景中的十六进制密钥是公开的固定测试材料，仅用于模拟。
