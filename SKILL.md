---
name: fleet
description: 需要在另一台机器上编译装机或跑 Midscene 验收（iOS / Android）、本机资源紧张想借别的机器、或用户提到二号机资源 / fleet / 跨机验收时使用。只在本机跑验收、不涉及其它机器时不要用。
---

# fleet：跨机任务派发

通过全局 `fleet` CLI 把命名任务派到另一台机器执行，并把日志、产物与报告取回本机。

## 什么时候用

- 需要远端机器编译、装机、跑单测、跑 Midscene 验收，或调用已登记的 CLI Agent 任务。
- 本机资源紧张或用户点名「二号机资源」「fleet」「跨机验收」。
- 只在本机独立跑验收时不用本 skill。可用机器以当前工作区 `hosts.json` 为准，先用 `fleet list` 或 `fleet doctor` 确认。

## 新同事接入（2 步）

1. **宿主机**：`fleet invite alice`（默认开放全部已启用任务；可选 `--tasks <t1,t2>` 精细限权、`--host <IP>` 手动指定地址，默认自动探测并跳过 `198.18.0.0/15` Clash TUN 虚拟地址）
2. **同事机**：复制粘贴 `fleet join http://<ip>:<port>/join/<token>`（自动配密钥、SSH、`hosts.json` 并验通，宿主机弹 macOS 通知）

查看已授权调用方或撤销权限：

```bash
fleet callers
fleet revoke <caller>
```

## 槽位 vs 会话 vs 设备锁

- **槽位（Slot）**：宿主机同一时刻允许并发执行的任务进程数（`policy.maxConcurrent` 或按人 `callers.<name>.maxConcurrent`），任务结束立即释放。
- **会话（Session）**：同事本地保存的 Agent 对话 ID；可开任意多个命名会话（`fleet ask --as <别名>`），停着不占槽位。
- **设备锁（Device Lock）**：模拟器 / 真机的独占锁，同一设备同一时刻只跑 1 个任务。

## 怎么用

先确认环境就绪（`fleet doctor` 会自动区分宿主机与纯调用方：纯调用方直接校验 `hosts.json` 与远端 SSH 连通性，不要求本地存在 `local.json`）：

```bash
fleet doctor
```

### 1. 派发命名任务（编译 / 装机 / 验收）

按以下顺序派发命名任务（任务名与参数由接活方 `tasks.json` 登记）：

1. 编译装机（`ref` 可写分支名或 `仓库:<sha>,...` 提交清单）：
   ```bash
   fleet run prepare-ios ref=<ref>
   ```
2. 派发验收（只落到已装对应版本的机器）：
   ```bash
   FLEET_EXPECT_REF=<同一个 ref> fleet run midscene-ios script=<脚本名.mjs> [arg=<值> ...]
   ```
3. 不要求版本时去掉 `FLEET_EXPECT_REF`。
4. 遇到 `needs human` 提示时，先完成实际人工操作，再按提示执行确认：
   ```bash
   fleet ack <jobId> <id>
   ```

常用选机环境变量：`FLEET_HOSTS=<h1,h2>` 限定候选，`FLEET_HOST=<host>` 强制指定，`FLEET_MAX_LOAD=<正数|4x>` 放宽负载上限，`MIDSCENE_NO_OPEN=1` 禁止自动打开报告。

### 2. 远端 Agent 对话与状态 / 配额查看

```bash
fleet                                          # 或 fleet ui，打开全屏实时交互看板
fleet ask -f spec.md --as feat1 "按细则实现"   # 带细则文档并命名会话（默认 task=agy）
fleet ask --as feat1 "继续补单测"              # 按别名续接（也可用 --session <id> 或 --last）
fleet sessions                                 # 查看本地命名会话列表
fleet ps                                       # 宿主机看本机占用，纯调用方自动 SSH probe 远端宿主机状态（支持 --plain / --json）
fleet stats --since 7 --caller alice           # 统计本机 runtime/ 下的历史调用记录（纯调用方与宿主机均适用）
fleet update --check                           # 检查（或去掉 --check 升级）fleet 版本
```

宿主机可在 `local.json` 的 `policy.callers.<name>` 下配置按人限额：`maxConcurrent`、`dailyMaxJobs`、`dailyMaxMinutes`；超额会被 gate 以退出码 `3`（`policy`）拒绝。

## 怎么读结果

结果取回到 `runtime/<jobId>/`（`result.json`、`job.log`、`artifacts/`、报告）。`result.json` 的 `host` 记录实际执行机器，汇报时须写清机器与设备。

| 退出码 | 含义 |
| --- | --- |
| `0` | 任务通过 |
| `1` | 任务失败（自身非 0） |
| `2` | 用法或参数错误（含被远端 gate `denied` 拒绝） |
| `3` | 无可用机器或被远端策略拒绝（`policy`） |
| `4` | 环境或传输故障，不是验收失败 |

- 退出码 `4`：同一故障最多重试一次，仍失败把 `fault` 原文报给人，不当成验收不通过。
- 退出码 `3`：查看各机器拒绝/不可用原因；版本不符时先执行 `prepare`。
- 不替人下「验收通过」结论，把报告路径给人判定。

## 禁止事项

- 不直接修改 `~/.ssh/`、不把派发专用 SSH 别名用于其它用途、不占用或关闭其它会话的设备。
- 不在脚本中写死设备序列号 / UDID，不把测试账号或验证码写入会提交的文件。
