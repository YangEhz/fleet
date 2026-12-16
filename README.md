# fleet：跨机命名任务派发器

`fleet` 通过 SSH 强制命令（forced command）与本地任务登记表，让一台机器安全地把编译、装机、单测、打包、Midscene UI 验收等命名任务派发到另一台机器执行，并取回日志与产物。

---

## 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/YangEhz/fleet/main/install.sh | bash
```

支持平台：`aarch64-apple-darwin`、`x86_64-apple-darwin`、`x86_64-unknown-linux-gnu`。

可选环境变量：
- `FLEET_INSTALL_DIR`：安装目录，默认 `$HOME/.local/bin`
- `FLEET_VERSION`：指定 release tag（如 `v0.1.0`），默认安装最新版本
- `FLEET_REPO`：自定义 GitHub 仓库，默认 `YangEhz/fleet`

---

## 新同事 2 步快速接入

1. **宿主机发起邀请**

   ```bash
   fleet invite alice
   ```

   默认开放全部已启用任务；如需精细限权，可加 `--tasks <t1,t2>`（还支持 `--ttl <秒>` 默认 `600`、`--port <端口>`、`--host <IP>` 显式指定局域网地址）。自动探测本机 IP 时会自动跳过 `198.18.0.0/15`（Clash TUN 等代理虚拟网卡）地址。命令会打印一条带一次性 token 的 `fleet join ...` 指令。

2. **同事机复制粘贴接入**

   ```bash
   fleet join http://<ip>:<port>/join/<token>
   ```

   自动配好专用 SSH 密钥、`~/.ssh/config` 与 `hosts.json` 并完成连通性验通，同时宿主机弹出 macOS 通知提醒。接入完成后即可直接用 `fleet run <task> [name=value ...]` 派发任务。

---

## 宿主机授权

### 1. 邀请与管理调用方

日常接入推荐直接使用 `fleet invite <caller>`（自动写入 `authorized_keys` 与策略）；查看或撤销已授权调用方使用：

```bash
fleet callers
fleet revoke <caller>
```

如需手动生成 `authorized_keys` 强制命令条目，宿主机管理员可在接活机器上执行：

```bash
fleet authorize <caller> <pubkey>
```

命令会打印一条带 `command="... gate --caller <caller>",restrict` 的规则，将其追加到接活机器的 `~/.ssh/authorized_keys`。调用方连上后拿不到交互式 shell，只能调用 `gate` 开放的受控子命令；每次调用均写入 `runtime/audit.log`。

### 2. 配置 `local.json`

接活机器在 `local.json` 中声明本机策略与专属设备：

- `policy.enabled`：`false` 时拒绝除 `probe` 外的所有远程命令
- `policy.classes`：开放的任务类（`prepare` / `test` / `build` / `ui` / `caller-code`）
- `policy.maxConcurrent`：最大并发任务槽位（1–16，默认 1）
- `policy.callers`：可选，按调用方限制允许执行的任务与个人配额，可选按人限额字段包括 `maxConcurrent`（个人最大并发槽位）、`dailyMaxJobs`（每日最大任务数）、`dailyMaxMinutes`（每日最大执行分钟数）
- `ios` / `android` / `iosDevice` / `androidDevice`：本机专属模拟器或真机信息；`local.json` 中配置 `android.avd` 后，执行 `device: "boot"` 任务时若离线会自动拉起对应 AVD（可选 `android.shutdownAfter: true` 在任务结束后关闭）
- `pathPrepend`：补足非交互 SSH 强制命令下的 `PATH`

`local.json` 按人限额示例：

```json
{
  "name": "mac2",
  "policy": {
    "enabled": true,
    "classes": ["prepare", "test", "build", "ui", "caller-code"],
    "maxConcurrent": 2,
    "callers": {
      "alice": {
        "tasks": ["prepare-ios", "midscene-ios", "agy"],
        "maxConcurrent": 1,
        "dailyMaxJobs": 20,
        "dailyMaxMinutes": 120
      }
    }
  }
}
```

---

## 槽位 vs 会话 vs 设备锁

理解下面三个概念，可以放心地多开对话而不必担心白占宿主机资源：

- **槽位（Slot）**：宿主机同一时刻允许并发执行的任务进程数（全局由 `policy.maxConcurrent` 控制，个人可由 `callers.<name>.maxConcurrent` 进一步限制）。任务开始执行时占用 1 个槽位，任务结束**立即释放**。
- **会话（Session）**：同事本地保存的 Agent 对话 ID（通过 `fleet ask --as <别名>` / `--session <id>` / `--last` 管理）。你可以开任意多个命名会话来跟进不同需求或模块；对话停着等待你下一句提问期间**不占用任何宿主机槽位**。
- **设备锁（Device Lock）**：模拟器或真机（`ios` / `android` / `iosDevice` / `androidDevice`）的独占锁。同一台设备同一时刻只跑 1 个需要该设备的任务（支持 `alsoLock` 联动锁定）。

---

## 常用子命令

| 子命令 | 用法 | 说明 |
| --- | --- | --- |
| `(无子命令) / ui` | `fleet` / `fleet ui` | 打开全屏实时交互看板（TUI），查看槽位、设备锁与运行中任务 |
| `run` | `fleet run <task> [k=v ...]` | 按 `hosts.json` 顺序选机并派发命名任务，取回 `runtime/<jobId>/` |
| `ask` | `fleet ask [-f <文件>] [--as <别名>] [--session <id>] [--last] [--task <任务>] "<问题>"` | 向远端 Agent 提问或带细则文档执行任务，并在本地记录对话会话 |
| `sessions` | `fleet sessions` | 列出本地保存的 Agent 命名会话与历史会话 ID |
| `ps` | `fleet ps [--plain \| --json]` | 在宿主机查看本机运行中任务、槽位与设备锁；在纯调用方（无 `local.json`）自动通过 SSH `probe` 获取远端宿主机状态（默认彩色卡片，支持 `--plain` 与 `--json`） |
| `stats` | `fleet stats [--since <天>] [--caller <名>]` | 统计本机 `runtime/` 下的历史任务数与耗时（宿主机与纯调用方均适用，默认 `--since 7`，可按 `--caller` 过滤） |
| `ack` | `fleet ack <jobId> <id>` | 确认执行端发起的人工步骤（`humanStep`） |
| `list` | `fleet list` | 列出 `hosts.json` 中的候选机器 |
| `probe` | `fleet probe` | 输出本机状态、负载、已登记任务与装机记录 JSON |
| `doctor` | `fleet doctor` | 自动区分宿主机与纯调用方：宿主机校验本机配置、权限、工具链与远端连通性；纯调用方直接校验 `hosts.json` 与远端 SSH 连通性 |
| `init` | `fleet init` | 初始化工作区配置模板与调用方接入指引 |
| `invite` | `fleet invite <caller> [--tasks <t1,t2>] [--ttl 600] [--port 0] [--host <IP>]` | 启动一次性邀请服务并生成 `fleet join` 命令（默认开放全部已启用任务，自动跳过 `198.18.0.0/15` Clash TUN 地址，可用 `--host` 手动指定 IP） |
| `join` | `fleet join <url>` | 按邀请链接自动配密钥、SSH、`hosts.json` 并验通 |
| `callers` | `fleet callers` | 列出已授权的调用方及其权限 |
| `revoke` | `fleet revoke <caller>` | 撤销指定调用方的授权与权限 |
| `authorize` | `fleet authorize <caller> <pubkey>` | 手动生成受限的 `authorized_keys` 强制命令条目 |
| `gate` | `fleet gate [--caller <name>]` | SSH 强制命令服务端入口（校验语法、策略、留痕并调度） |
| `execute` | `fleet execute ...` | 执行端入口（槽位、设备锁、设备准备与任务执行） |
| `cancel` | `fleet cancel <jobId>` | 取消指定运行中的任务 |
| `update` | `fleet update [--check]` | 检查或自动升级 `fleet` 到最新 GitHub Release |

### `fleet ask` 常用示例

```bash
# 带一份需求细则文档发起新对话，并命名为 login
fleet ask -f docs/login-spec.md --as login "按细则排查登录超时"

# 继续刚才那轮对话（按 --as 别名或 --last 续接）
fleet ask --as login "把重试次数改成 3 次"
fleet ask --last "再跑一遍单测确认"

# 打开实时交互看板、查看本地会话与远端运行/统计状态
fleet                # 或 fleet ui，打开全屏交互看板
fleet sessions
fleet ps             # 宿主机看本机占用，纯调用方自动 probe 远端宿主机状态；支持 --plain / --json
fleet stats --since 7 --caller alice   # 统计本机 runtime/ 下的历史调用记录
```

### 常用环境变量（`fleet run`）

- `FLEET_EXPECT_REF`：仅派发到已装机 `ref` 完全匹配的机器
- `FLEET_HOSTS`：逗号分隔的候选机器名白名单
- `FLEET_HOST`：调试用，强制指定单台机器（与 `FLEET_HOSTS` 互斥）
- `FLEET_MIN_AVAIL_GB`：可用内存下限（默认 `5`）
- `FLEET_MAX_LOAD`：load1 上限（正数或 `<倍数>x`，默认机器 cores）
- `FLEET_WAIT_SECS`：无可用机器时等待超时（默认 `600`）
- `FLEET_JOB_TIMEOUT_SECS`：轮询总超时

---

## 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 任务通过 / 命令成功 |
| `1` | 任务自身返回非 0（执行失败） |
| `2` | 用法或输入校验错误（含被远端 gate 以 `denied` 拒绝） |
| `3` | 无可用机器（等待超时）或被远端 gate 以 `policy` 拒绝（类未开放 / 调用方未授权） |
| `4` | 传输或执行环境故障（SSH 连不上、产物缺失、无空槽、设备锁被占、配置损坏等） |

---

## 从旧版 `gate.sh` / `dispatch.sh` 迁移（2 行 shim）

若已有工作区或宿主机 `~/.ssh/authorized_keys` 仍指向 `<workspace>/fleet/gate.sh` 与 `dispatch.sh`，无需改动上层脚本或重新分发密钥，直接将两个脚本替换为 2 行 shim 即可平滑切换到全局 `fleet`：

`fleet/gate.sh`：

```bash
#!/bin/bash
exec fleet gate "$@"
```

`fleet/dispatch.sh`：

```bash
#!/bin/bash
exec fleet "$@"
```

确保两个 shim 保持可执行权限（`chmod +x fleet/gate.sh fleet/dispatch.sh`），旧的 `authorized_keys` 强制命令和调用脚本即可继续工作。
