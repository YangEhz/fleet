# CLAUDE.md

`fleet` 是一个基于 SSH 强制命令（forced command）的跨机命名任务派发器（Rust 重写版），提供统一的单一二进制 `fleet`。

## 项目结构

- `Cargo.toml`：包定义与依赖（release 配置开启 `opt-level = "z"`、`lto = true`、`strip = true`）
- `src/main.rs`：CLI 二进制入口
- `src/lib.rs`：库根，导出核心模块：
  - `config`：`hosts.json`、`local.json`、`tasks.json` 解析、参数模式与策略校验
  - `runtime`：`runtime/<jobId>/` 目录、并发任务槽、设备锁与 `runtime/audit.log` 留痕
  - `archive`：`caller-code` 归档打包与解包安全检查（仅允许普通文件，防链接/路径穿越）
  - `executor`：执行端调度（argv 启动、设备准备、装机记录 `records: "installed"`、`humanStep` / `ack`）
  - `gate`：SSH 强制命令入口与策略/语法守卫
  - `dispatch`：发起方 `probe` 选机、推送、轮询、取回产物与报告打开
- `install.sh`：一键安装脚本（拉取 GitHub Release 产物并校验 SHA-256）
- `.github/workflows/release.yml`：跨平台打包与 GitHub Release 工作流

## 验证命令

```bash
cargo test
cargo build --release
```

## 协议兼容红线

1. **禁止经过 shell 执行任务命令**：登记表 `cmd` 必须以 argv 数组直接启动子进程；参数先过字符集/语法校验，再过 `pattern` 整串匹配，独占元素的 `-` 开头值须显式声明 `allowDash: true`。
2. **强制命令入口契约不变**：`gate` 仅开放受控动词（`probe` / `push` / `run` / `status` / `fetch` / `cancel` / `ack`）；调用方标识来自 `--caller`，保留 `local` 与 `unnamed` 语义。
3. **留痕失败即拒绝**：每次 `gate` 调用必须成功写入 `runtime/audit.log`；写入失败时拒绝执行任何动作。
4. **退出码语义固定**：`0` 成功、`1` 任务失败、`2` 用法/语法或 `denied` 拒绝、`3` 无可用机器或 `policy` 拒绝、`4` 传输或执行环境故障。
5. **归档与配置兼容**：`caller-code` 推送归档只允许普通文件；保持 `hosts.json`、`local.json`、`tasks.json`、`result.json`、`runtime/installed-<capability>.json` 格式及 `gate.sh` / `dispatch.sh` 2 行 shim 兼容。
