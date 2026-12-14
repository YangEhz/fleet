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

1. **宿主机**：`fleet invite alice`（默认开放全部已启用任务；可选 `--tasks <t1,t2>` 精细限权）
2. **同事机**：复制粘贴 `fleet join http://<ip>:<port>/join/<token>`（自动配密钥、SSH、`hosts.json` 并验通，宿主机弹 macOS 通知）

查看已授权调用方或撤销权限：

```bash
fleet callers
fleet revoke <caller>
```

## 怎么用

先确认环境就绪：

```bash
fleet doctor
```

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
