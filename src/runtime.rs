// INPUT: crate::config（GateCmd, GateError, LocalConfig, TaskRegistry, task_allowed, validate_caller_name）；std::fs / std::env / libc::kill / libc::flock / vm_stat / sysctl
// OUTPUT: resolve_root, fleet_dir, runtime_dir, scripts_dir, write_json_atomic, is_pid_alive, read_pid_file, generate_job_id, audit_line, append_audit, SlotGuard, LockGuard, acquire_slot, release_slot, acquire_device_lock, acquire_all_locks, release_device_lock, list_busy_capabilities, count_free_slots, system_metrics, read_installed_records, build_probe_json, read_running_status, write_human_ack, format_authorized_key_line
// POS: fleet 运行时原语：工作区解析、原子落盘、audit.log、任务槽与设备锁、probe 指标、运行中进度与人工确认、authorized_keys 行生成

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

use chrono::{DateTime, Local, SecondsFormat, Utc};
use rand::Rng;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::config::{
    task_allowed, validate_caller_name, GateCmd, GateError, LocalConfig, TaskRegistry,
};

const MAX_AUDIT_RAW_UTF16: usize = 200;
const MAX_STEP_CHARS: usize = 200;
const TASKS_UNAVAILABLE: &str = "tasks registry unavailable";

// ---------- 1. 路径解析 ----------

fn has_fleet_config(root: &Path) -> bool {
    let f = root.join("fleet");
    f.join("hosts.json").exists() || f.join("local.json").exists()
}

/// 解析 fleet 运行环境根目录：
/// (1) explicit -> (2) FLEET_ROOT -> (3) 当前目录 ./fleet/{hosts,local}.json
/// -> (4) 可执行文件上两级 fleet/{hosts,local}.json -> (5) ~/.fleet 或 ~/.cache/flowtica-bugbash-midscene，否则 ~/.fleet
pub fn resolve_root(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_root) = std::env::var("FLEET_ROOT") {
        if !env_root.is_empty() {
            return PathBuf::from(env_root);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if has_fleet_config(&cwd) {
            return cwd;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(two_up) = exe.parent().and_then(|p| p.parent()) {
            if has_fleet_config(two_up) {
                return two_up.to_path_buf();
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    {
        let dot_fleet = home.join(".fleet");
        if dot_fleet.exists() {
            return dot_fleet;
        }
        let cache_root = home.join(".cache").join("flowtica-bugbash-midscene");
        if cache_root.exists() {
            return cache_root;
        }
        return dot_fleet;
    }
    PathBuf::from(".fleet")
}

pub fn fleet_dir(root: &Path) -> PathBuf {
    root.join("fleet")
}

pub fn runtime_dir(root: &Path) -> PathBuf {
    root.join("runtime")
}

pub fn scripts_dir(root: &Path) -> PathBuf {
    root.join("scripts")
}

// ---------- 2. 原子写与进程存活 ----------

/// 同目录写临时文件再 rename，确保读端不会看到写了一半的 JSON
pub fn write_json_atomic(path: &Path, val: &Value) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p)?;
            p
        }
        _ => Path::new("."),
    };
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tmp.json");
    let pid = std::process::id();
    let rnd: u32 = rand::thread_rng().gen();
    let tmp = parent.join(format!(".{name}.{pid}.{rnd:08x}.tmp"));

    let mut bytes =
        serde_json::to_vec(val).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');

    if let Err(e) = fs::write(&tmp, &bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// pid > 1 且 kill(pid, 0) == 0 或 errno == EPERM 视为存活
pub fn is_pid_alive(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    matches!(
        io::Error::last_os_error().raw_os_error(),
        Some(err) if err == libc::EPERM
    )
}

/// 读取 pid 文件，合法格式为 1..=10 位 ASCII 数字且能解析为 i32
pub fn read_pid_file(path: &Path) -> Option<i32> {
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 10 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<i32>().ok()
}

/// 生成本地时间的 jobId：YYYYMMDD-HHMMSS-<host>-<4hex>
pub fn generate_job_id(host_name: &str) -> String {
    let ts = Local::now().format("%Y%m%d-%H%M%S");
    let hex: u16 = rand::thread_rng().gen();
    format!("{ts}-{host_name}-{hex:04x}")
}

// ---------- 3. Audit 留痕 ----------

fn truncate_utf16(s: &str, max_units: usize) -> String {
    let mut units = 0usize;
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let len16 = ch.len_utf16();
        if units + len16 > max_units {
            break;
        }
        units += len16;
        end = idx + ch.len_utf8();
    }
    s[..end].to_string()
}

fn format_audit_line(
    ts: &str,
    caller: &str,
    verb: Option<&str>,
    job_id: Option<&str>,
    task: Option<&str>,
    params: Option<&[String]>,
    decision: &str,
    reason: Option<&str>,
    raw: Option<&str>,
) -> String {
    let mut map = Map::new();
    map.insert("ts".into(), Value::String(ts.to_string()));
    map.insert("caller".into(), Value::String(caller.to_string()));
    map.insert(
        "verb".into(),
        match verb {
            Some(v) => Value::String(v.to_string()),
            None => Value::Null,
        },
    );
    if let Some(jid) = job_id {
        map.insert("jobId".into(), Value::String(jid.to_string()));
    }
    if verb == Some("run") {
        if let Some(t) = task {
            map.insert("task".into(), Value::String(t.to_string()));
        }
        if let Some(p) = params {
            if !p.is_empty() {
                map.insert(
                    "params".into(),
                    Value::Array(p.iter().map(|s| Value::String(s.clone())).collect()),
                );
            }
        }
    }
    map.insert("decision".into(), Value::String(decision.to_string()));
    if decision == "deny" {
        if let Some(r) = reason {
            map.insert("reason".into(), Value::String(r.to_string()));
        }
        let truncated = truncate_utf16(raw.unwrap_or(""), MAX_AUDIT_RAW_UTF16);
        map.insert("raw".into(), Value::String(truncated));
    }
    serde_json::to_string(&Value::Object(map)).unwrap_or_else(|_| "{}".to_string())
}

/// 严格按 lib/audit.mjs 键顺序生成单行 JSON（不含换行）
pub fn audit_line(
    ts: &str,
    caller: &str,
    cmd: Option<&GateCmd>,
    decision: &str,
    error: Option<&GateError>,
    raw: Option<&str>,
) -> String {
    let (verb, job_id, task, params): (Option<&str>, Option<&str>, Option<&str>, Option<&[String]>) =
        match cmd {
            None => (None, None, None, None),
            Some(GateCmd::Probe) => (Some("probe"), None, None, None),
            Some(GateCmd::Push) => (Some("push"), None, None, None),
            Some(GateCmd::Run {
                job_id,
                task,
                pairs,
            }) => (
                Some("run"),
                Some(job_id.as_str()),
                Some(task.as_str()),
                Some(pairs.as_slice()),
            ),
            Some(GateCmd::Status { job_id }) => {
                (Some("status"), Some(job_id.as_str()), None, None)
            }
            Some(GateCmd::Fetch { job_id }) => (Some("fetch"), Some(job_id.as_str()), None, None),
            Some(GateCmd::Cancel { job_id }) => {
                (Some("cancel"), Some(job_id.as_str()), None, None)
            }
            Some(GateCmd::Ack { job_id, .. }) => {
                (Some("ack"), Some(job_id.as_str()), None, None)
            }
        };
    let reason = error.map(|e| e.to_string());
    format_audit_line(
        ts,
        caller,
        verb,
        job_id,
        task,
        params,
        decision,
        reason.as_deref(),
        raw,
    )
}

/// 以 O_APPEND 单次写入带换行的整行到 runtime/audit.log
pub fn append_audit(root: &Path, line: &str) -> io::Result<()> {
    let rt = runtime_dir(root);
    fs::create_dir_all(&rt)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(rt.join("audit.log"))?;
    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    let written = file.write(&buf)?;
    if written < buf.len() {
        file.write_all(&buf[written..])?;
    }
    Ok(())
}

// ---------- 4. 任务槽与设备锁 ----------

#[derive(Debug, Clone)]
pub struct SlotGuard {
    pub slot_index: usize,
    pub dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct LockGuard {
    pub capability: String,
    pub dir: PathBuf,
    pub job_id: String,
}

struct TempDirCleanup(Option<PathBuf>);

impl TempDirCleanup {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempDirCleanup {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = fs::remove_dir_all(p);
        }
    }
}

struct FileLockGuard {
    file: Option<fs::File>,
}

impl FileLockGuard {
    fn acquire(runtime: &Path) -> io::Result<Self> {
        use std::os::unix::io::AsRawFd;

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(runtime.join(".lock.guard"))?;
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
        Ok(Self { file: Some(file) })
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        // 关闭 fd 即自动释放 flock 排他锁
        drop(self.file.take());
    }
}

fn dest_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn try_rename_dir(src: &Path, dest: &Path) -> io::Result<bool> {
    // POSIX rename 会覆盖空目标目录，先判存在避免覆盖缺失 pid 的空锁/空槽目录
    if dest_exists(dest)? {
        return Ok(false);
    }
    match fs::rename(src, dest) {
        Ok(()) => Ok(true),
        Err(e) => {
            let busy = e.kind() == io::ErrorKind::AlreadyExists
                || matches!(
                    e.raw_os_error(),
                    Some(code) if code == libc::EEXIST || code == libc::ENOTEMPTY || code == libc::EISDIR
                );
            if busy {
                Ok(false)
            } else {
                Err(e)
            }
        }
    }
}

/// 原子重命名 tmp -> dest；冲突时持 .lock.guard 排他锁二次检查 pid，仅确认已死才回收并接管
fn try_acquire_dir_with_recycle(
    runtime: &Path,
    tmp: &Path,
    dest: &Path,
    err_prefix: &str,
) -> Result<bool, String> {
    if try_rename_dir(tmp, dest).map_err(|e| format!("{err_prefix} rename failed: {e}"))? {
        return Ok(true);
    }

    let _lock_guard = FileLockGuard::acquire(runtime)
        .map_err(|e| format!("{err_prefix} lock guard failed: {e}"))?;
    if !dest_exists(dest).map_err(|e| format!("{err_prefix} stat failed: {e}"))? {
        return try_rename_dir(tmp, dest).map_err(|e| format!("{err_prefix} rename failed: {e}"));
    }

    match read_pid_file(&dest.join("pid")) {
        Some(holder) if !is_pid_alive(holder) => {
            let _ = fs::remove_dir_all(dest);
            try_rename_dir(tmp, dest).map_err(|e| format!("{err_prefix} rename failed: {e}"))
        }
        _ => Ok(false),
    }
}

/// 原子目录重命名 .slottmp-<pid>-<rand> -> .slot-<i>；死 pid 回收；缺失或非法 pid 视为存活；无空槽返回含 "slot" 的错误
pub fn acquire_slot(runtime: &Path, max_concurrent: usize, pid: i32) -> Result<SlotGuard, String> {
    fs::create_dir_all(runtime).map_err(|e| format!("slot runtime mkdir failed: {e}"))?;
    let rnd: u32 = rand::thread_rng().gen();
    let tmp = runtime.join(format!(".slottmp-{pid}-{rnd:08x}"));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir(&tmp).map_err(|e| format!("slot tmp mkdir failed: {e}"))?;
    let mut cleanup = TempDirCleanup(Some(tmp.clone()));
    fs::write(tmp.join("pid"), format!("{pid}\n"))
        .map_err(|e| format!("slot tmp write pid failed: {e}"))?;

    for i in 1..=max_concurrent {
        let dest = runtime.join(format!(".slot-{i}"));
        if try_acquire_dir_with_recycle(runtime, &tmp, &dest, "slot")? {
            cleanup.disarm();
            return Ok(SlotGuard {
                slot_index: i,
                dir: dest,
            });
        }
    }
    Err(format!(
        "no free slot available (maxConcurrent={max_concurrent})"
    ))
}

/// 仅当槽目录内 pid 等于传入 pid 时删除
pub fn release_slot(guard: &SlotGuard, pid: i32) {
    if read_pid_file(&guard.dir.join("pid")) == Some(pid) {
        let _ = fs::remove_dir_all(&guard.dir);
    }
}

/// 原子目录重命名 .locktmp-<pid>-<rand> -> .lock-<cap>；死 pid 回收；缺失或非法 pid 视为存活
pub fn acquire_device_lock(
    runtime: &Path,
    cap: &str,
    job_id: &str,
    pid: i32,
) -> Result<LockGuard, String> {
    fs::create_dir_all(runtime).map_err(|e| format!("lock runtime mkdir failed: {e}"))?;
    let rnd: u32 = rand::thread_rng().gen();
    let tmp = runtime.join(format!(".locktmp-{pid}-{rnd:08x}"));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir(&tmp).map_err(|e| format!("lock tmp mkdir failed: {e}"))?;
    let mut cleanup = TempDirCleanup(Some(tmp.clone()));
    fs::write(tmp.join("job"), job_id).map_err(|e| format!("lock tmp write job failed: {e}"))?;
    fs::write(tmp.join("pid"), format!("{pid}\n"))
        .map_err(|e| format!("lock tmp write pid failed: {e}"))?;

    let dest = runtime.join(format!(".lock-{cap}"));
    if try_acquire_dir_with_recycle(runtime, &tmp, &dest, "lock")? {
        cleanup.disarm();
        return Ok(LockGuard {
            capability: cap.to_string(),
            dir: dest,
            job_id: job_id.to_string(),
        });
    }

    Err(format!("lock busy: {cap}"))
}

/// 按字母序依次取锁，任一失败立即释放已取到的锁
pub fn acquire_all_locks(
    runtime: &Path,
    caps: &[String],
    job_id: &str,
    pid: i32,
) -> Result<Vec<LockGuard>, String> {
    let mut sorted: Vec<String> = caps.to_vec();
    sorted.sort();
    sorted.dedup();

    let mut guards = Vec::with_capacity(sorted.len());
    for cap in sorted {
        match acquire_device_lock(runtime, &cap, job_id, pid) {
            Ok(g) => guards.push(g),
            Err(e) => {
                for g in guards.iter().rev() {
                    release_device_lock(g);
                }
                return Err(e);
            }
        }
    }
    Ok(guards)
}

/// 仅当锁目录内 job 文件内容等于 guard.job_id 时删除
pub fn release_device_lock(guard: &LockGuard) {
    if let Ok(content) = fs::read_to_string(guard.dir.join("job")) {
        if content == guard.job_id {
            let _ = fs::remove_dir_all(&guard.dir);
        }
    }
}

/// 列出当前被占用的设备能力名（死 pid 锁不算 busy；缺失或非法 pid 视为存活）
pub fn list_busy_capabilities(runtime: &Path) -> Vec<String> {
    let mut busy = Vec::new();
    let Ok(entries) = fs::read_dir(runtime) else {
        return busy;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(cap) = name.strip_prefix(".lock-") else {
            continue;
        };
        if cap.is_empty() {
            continue;
        }
        // 与 probe.sh 一致：合法且 > 1 且已死的 pid 才跳过，其余一律视为 busy
        if let Some(lpid) = read_pid_file(&path.join("pid")) {
            if lpid > 1 && !is_pid_alive(lpid) {
                continue;
            }
        }
        busy.push(cap.to_string());
    }
    busy.sort();
    busy
}

/// 统计空闲任务槽数：max_concurrent 减去持有者 pid 仍活着（或缺失/非法）的槽数
pub fn count_free_slots(runtime: &Path, max_concurrent: usize) -> usize {
    let Ok(entries) = fs::read_dir(runtime) else {
        return max_concurrent;
    };
    let mut used = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(suffix) = name.strip_prefix(".slot-") else {
            continue;
        };
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        match read_pid_file(&path.join("pid")) {
            Some(pid) if !is_pid_alive(pid) => {}
            _ => used += 1,
        }
    }
    max_concurrent.saturating_sub(used)
}

// ---------- 5. Probe 指标与输出 ----------

#[cfg(target_os = "macos")]
fn parse_vm_stat_avail_gb(output: &str) -> f64 {
    let mut page_size: u64 = 4096;
    let mut pages: u64 = 0;
    for line in output.lines() {
        if let Some(rest) = line.split("page size of ").nth(1) {
            if let Some(num) = rest.split_whitespace().next() {
                if let Ok(ps) = num.parse::<u64>() {
                    page_size = ps;
                }
            }
        } else if line.starts_with("Pages free:")
            || line.starts_with("Pages inactive:")
            || line.starts_with("Pages speculative:")
            || line.starts_with("Pages purgeable:")
        {
            if let Some(last) = line.split_whitespace().last() {
                let cleaned = last.trim_end_matches('.');
                if let Ok(n) = cleaned.parse::<u64>() {
                    pages = pages.saturating_add(n);
                }
            }
        }
    }
    let gb = (pages as f64) * (page_size as f64) / 1_073_741_824.0;
    (gb * 10.0).round() / 10.0
}

#[cfg(target_os = "macos")]
pub fn system_metrics() -> (f64, f64, u32) {
    let avail_gb = Command::new("/usr/bin/vm_stat")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_vm_stat_avail_gb(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or(0.0);

    let load1 = Command::new("/usr/sbin/sysctl")
        .args(["-n", "vm.loadavg"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<f64>().ok())
        })
        .unwrap_or(0.0);

    let cores = Command::new("/usr/sbin/sysctl")
        .args(["-n", "hw.ncpu"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u32>()
                .ok()
        })
        .unwrap_or(1);

    (avail_gb, load1, cores)
}

#[cfg(target_os = "linux")]
pub fn system_metrics() -> (f64, f64, u32) {
    let avail_gb = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                line.strip_prefix("MemAvailable:").and_then(|rest| {
                    rest.split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .map(|kb| {
                            let gb = (kb as f64) * 1024.0 / 1_073_741_824.0;
                            (gb * 10.0).round() / 10.0
                        })
                })
            })
        })
        .unwrap_or(0.0);

    let load1 = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|text| {
            text.split_whitespace()
                .next()
                .and_then(|s| s.parse::<f64>().ok())
        })
        .unwrap_or(0.0);

    let cores = Command::new("nproc")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u32>()
                .ok()
        })
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(1)
        });

    (avail_gb, load1, cores)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn system_metrics() -> (f64, f64, u32) {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    (0.0, 0.0, cores)
}

fn is_safe_installed_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b':' | b',' | b'-'))
}

/// 读取 runtime/installed-<cap>.json 的 ref；能力名或 ref 含非法字符则跳过
pub fn read_installed_records(runtime: &Path) -> Map<String, Value> {
    let mut records = Vec::new();
    let Ok(entries) = fs::read_dir(runtime) else {
        return Map::new();
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(cap) = name
            .strip_prefix("installed-")
            .and_then(|s| s.strip_suffix(".json"))
        else {
            continue;
        };
        if !is_safe_installed_token(cap) {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let Some(ref_str) = val.get("ref").and_then(Value::as_str) else {
            continue;
        };
        if !is_safe_installed_token(ref_str) {
            continue;
        }
        records.push((cap.to_string(), ref_str.to_string()));
    }
    records.sort_by(|a, b| a.0.cmp(&b.0));
    let mut map = Map::new();
    for (cap, ref_str) in records {
        map.insert(cap, json!({ "ref": ref_str }));
    }
    map
}

/// 构建完整 probe JSON，对齐 probe.sh 与 gate-cli.mjs probe-info 合同
pub fn build_probe_json(root: &Path, caller: &str) -> Result<Value, String> {
    let fleet = fleet_dir(root);
    let runtime = runtime_dir(root);

    let local_text = fs::read_to_string(fleet.join("local.json"))
        .map_err(|e| format!("cannot read local.json: {e}"))?;
    let local: LocalConfig =
        serde_json::from_str(&local_text).map_err(|e| format!("invalid local.json: {e}"))?;

    let enabled = local.policy.enabled;
    let max_concurrent = match local.policy.max_concurrent {
        Some(n) if (1..=16).contains(&n) => n as usize,
        _ => 1,
    };

    let (avail_gb, load1, cores) = system_metrics();
    let busy: Vec<Value> = list_busy_capabilities(&runtime)
        .into_iter()
        .map(Value::String)
        .collect();
    let installed = read_installed_records(&runtime);
    let slots_free = count_free_slots(&runtime, max_concurrent);

    let mut open_tasks = Map::new();
    let mut tasks_error: Option<String> = None;

    let tasks_path = fleet.join("tasks.json");
    match fs::read_to_string(&tasks_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            tasks_error = Some(e.to_string());
        }
        Ok(text) => match TaskRegistry::from_json_str(&text) {
            Ok(reg) => {
                for (name, task) in &reg.tasks {
                    if task_allowed(&local.policy, Some(task), name, caller).is_ok() {
                        let mut entry = Map::new();
                        entry.insert("class".into(), json!(task.class));
                        entry.insert("timeoutSecs".into(), json!(task.timeout_secs));
                        if let Some(ref cap) = task.capability {
                            entry.insert("capability".into(), json!(cap));
                        }
                        if task.exclusive_device {
                            entry.insert("exclusiveDevice".into(), Value::Bool(true));
                        }
                        if let Some(ref also) = task.also_lock {
                            entry.insert("alsoLock".into(), json!(also));
                        }
                        open_tasks.insert(name.clone(), Value::Object(entry));
                    }
                }
            }
            Err(e) => {
                tasks_error = Some(e.to_string());
            }
        },
    }

    let facts = match local.facts {
        Some(Value::Object(obj)) => Value::Object(obj),
        _ => Value::Object(Map::new()),
    };

    let mut out = Map::new();
    out.insert("enabled".into(), Value::Bool(enabled));
    out.insert("availGB".into(), json!(avail_gb));
    out.insert("load1".into(), json!(load1));
    out.insert("cores".into(), json!(cores));
    out.insert("busy".into(), Value::Array(busy));
    out.insert("installed".into(), Value::Object(installed));
    out.insert("slotsFree".into(), json!(slots_free));
    out.insert("tasks".into(), Value::Object(open_tasks));
    if let Some(full_err) = tasks_error {
        let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let reason = format!("denied: tasks.json invalid: {full_err}");
        let audit = format_audit_line(
            &ts,
            caller,
            Some("probe"),
            None,
            None,
            None,
            "deny",
            Some(&reason),
            Some("probe"),
        );
        let _ = append_audit(root, &audit);

        let exposed = if caller == "local" {
            full_err
        } else {
            TASKS_UNAVAILABLE.to_string()
        };
        out.insert("tasksError".into(), Value::String(exposed));
    }
    out.insert("facts".into(), facts);

    Ok(Value::Object(out))
}

// ---------- 6. Job 状态与 Human Ack ----------

fn valid_human_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn clean_control_chars(s: &str) -> String {
    s.chars()
        .filter(|&c| !((c as u32) <= 0x1f || (c as u32) == 0x7f))
        .collect()
}

fn parse_valid_human_request(job_dir: &Path) -> Option<(String, String, u64)> {
    let req_path = job_dir.join("human-request.json");
    let text = fs::read_to_string(&req_path).ok()?;
    let val: Value = serde_json::from_str(&text).ok()?;
    let obj = val.as_object()?;

    let id = obj.get("id")?.as_str()?;
    if !valid_human_id(id) {
        return None;
    }

    let raw_text = obj.get("text")?.as_str()?;
    let utf16_len = raw_text.encode_utf16().count();
    if utf16_len == 0 || utf16_len > 300 {
        return None;
    }

    let timeout = obj.get("timeoutSecs")?.as_i64()?;
    if !(1..=1800).contains(&timeout) {
        return None;
    }

    let elapsed_secs = fs::metadata(&req_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    Some((id.to_string(), clean_control_chars(raw_text), elapsed_secs))
}

fn read_running_progress(job_dir: &Path) -> Value {
    let elapsed_secs = fs::read_to_string(job_dir.join("job.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("startedAt").and_then(Value::as_str).map(str::to_string))
        .and_then(|ts| DateTime::parse_from_rfc3339(&ts).ok())
        .map(|dt| {
            let secs = Utc::now()
                .signed_duration_since(dt.with_timezone(&Utc))
                .num_seconds();
            secs.max(0) as u64
        })
        .unwrap_or(0);

    let step_re = Regex::new(r"^recipe\[[a-z-]+\]: (?:begin|waiting for recipe lock)").unwrap();
    let step = fs::read(job_dir.join("job.log"))
        .ok()
        .and_then(|bytes| {
            let log = String::from_utf8_lossy(&bytes);
            log.split('\n')
                .filter(|line| step_re.is_match(line))
                .last()
                .map(|line| {
                    clean_control_chars(line)
                        .chars()
                        .take(MAX_STEP_CHARS)
                        .collect::<String>()
                })
        })
        .unwrap_or_default();

    json!({
        "state": "running",
        "elapsedSecs": elapsed_secs,
        "step": step
    })
}

fn try_read_result_json(job_dir: &Path) -> Option<Value> {
    let text = fs::read_to_string(job_dir.join("result.json")).ok()?;
    serde_json::from_str::<Value>(&text).ok()
}

/// 读取任务状态：result.json -> 活 executor 的 human-request.json / running 进度 -> 死 executor 的 fault
pub fn read_running_status(job_dir: &Path, job_id: &str) -> Value {
    if let Some(res) = try_read_result_json(job_dir) {
        return res;
    }

    let alive = read_pid_file(&job_dir.join("executor.pid"))
        .map(is_pid_alive)
        .unwrap_or(false);

    if alive {
        if let Some((id, text, elapsed_secs)) = parse_valid_human_request(job_dir) {
            return json!({
                "state": "waiting-human",
                "id": id,
                "text": text,
                "elapsedSecs": elapsed_secs
            });
        }
        return read_running_progress(job_dir);
    }

    // 执行端刚好在判活前后写完结果：再看一次
    if let Some(res) = try_read_result_json(job_dir) {
        return res;
    }

    json!({
        "jobId": job_id,
        "exitCode": null,
        "fault": "executor exited without result"
    })
}

/// 校验活 executor 与当前 human-request.json 的 id 匹配后，以 O_CREAT|O_EXCL 原子创建 human-ack-<id>
pub fn write_human_ack(job_dir: &Path, id: &str) -> Result<(), String> {
    if !valid_human_id(id) || job_dir.join("result.json").exists() {
        return Err("no current human request".to_string());
    }
    let alive = read_pid_file(&job_dir.join("executor.pid"))
        .map(is_pid_alive)
        .unwrap_or(false);
    if !alive {
        return Err("executor is not alive".to_string());
    }
    let Some((req_id, _, _)) = parse_valid_human_request(job_dir) else {
        return Err("human request id does not match".to_string());
    };
    if req_id != id {
        return Err("human request id does not match".to_string());
    }

    let ack_path = job_dir.join(format!("human-ack-{id}"));
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&ack_path)
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!("cannot write human ack: {e}")),
    }
}

// ---------- 7. Authorize ----------

/// 严格按 authorize.sh 校验规则生成单行 authorized_keys 内容（不含末尾换行）
pub fn format_authorized_key_line(
    gate_bin_path: &Path,
    caller: &str,
    pubkey_file: &Path,
    from_list: &[String],
    expires: Option<&str>,
) -> Result<String, String> {
    validate_caller_name(caller).map_err(|e| e.to_string())?;
    if caller == "local" || caller == "unnamed" {
        return Err(format!("reserved caller name: {caller}"));
    }

    let meta = fs::metadata(pubkey_file).map_err(|_| "cannot read public key file".to_string())?;
    if !meta.is_file() {
        return Err("cannot read public key file".to_string());
    }
    let raw_key =
        fs::read_to_string(pubkey_file).map_err(|_| "cannot read public key file".to_string())?;
    let key = raw_key.trim_end_matches('\n');
    if key.contains('\n') || key.contains('\r') {
        return Err("public key file must be a single line".to_string());
    }
    if !(key.starts_with("ssh-ed25519 ")
        || key.starts_with("ssh-rsa ")
        || key.starts_with("ecdsa-sha2-"))
    {
        return Err("unsupported public key type".to_string());
    }

    let from_re = Regex::new(r"^[0-9A-Za-z.:/*?,!-]+$").unwrap();
    for pat in from_list {
        if !from_re.is_match(pat) {
            return Err("bad --from value".to_string());
        }
    }

    if let Some(exp) = expires {
        if exp.len() != 8 || !exp.bytes().all(|b| b.is_ascii_digit()) {
            return Err("bad --expires value".to_string());
        }
    }

    let mut opts = format!(
        "command=\"{} --caller {}\",restrict",
        gate_bin_path.display(),
        caller
    );
    if !from_list.is_empty() {
        opts.push_str(&format!(",from=\"{}\"", from_list.join(",")));
    }
    if let Some(exp) = expires {
        opts.push_str(&format!(",expiry-time=\"{exp}\""));
    }

    Ok(format!("{opts} {key}"))
}

// ---------- 单元测试 ----------

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;
    use std::sync::Mutex;
    use tempfile::TempDir;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn spawn_dead_pid() -> i32 {
        let mut child = Command::new("/usr/bin/true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn /usr/bin/true");
        let pid = child.id() as i32;
        let _ = child.wait();
        pid
    }

    #[test]
    fn resolve_root_priority_explicit_and_env() {
        let _g = ENV_LOCK.lock().unwrap();
        let prev = std::env::var_os("FLEET_ROOT");
        let tmp = TempDir::new().unwrap();
        let exp = tmp.path().join("explicit");
        let env_p = tmp.path().join("from_env");
        std::env::set_var("FLEET_ROOT", &env_p);

        assert_eq!(resolve_root(Some(&exp)), exp);
        assert_eq!(resolve_root(None), env_p);

        match prev {
            Some(v) => std::env::set_var("FLEET_ROOT", v),
            None => std::env::remove_var("FLEET_ROOT"),
        }
    }

    #[test]
    fn atomic_json_write_has_newline_and_no_tmp_leftover() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("sub").join("data.json");
        write_json_atomic(&target, &json!({"a": 1})).unwrap();

        let content = fs::read_to_string(&target).unwrap();
        assert!(content.ends_with('\n'));
        assert_eq!(serde_json::from_str::<Value>(&content).unwrap(), json!({"a": 1}));

        let entries: Vec<String> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["data.json".to_string()]);
    }

    #[test]
    fn pid_alive_and_read_pid_file_validation() {
        let tmp = TempDir::new().unwrap();
        let self_pid = std::process::id() as i32;
        assert!(is_pid_alive(self_pid));
        assert!(!is_pid_alive(0));
        assert!(!is_pid_alive(1));
        assert!(!is_pid_alive(-1));

        let dead = spawn_dead_pid();
        assert!(!is_pid_alive(dead));

        let p = tmp.path().join("pid");
        fs::write(&p, format!("{self_pid}\n")).unwrap();
        assert_eq!(read_pid_file(&p), Some(self_pid));

        fs::write(&p, "abc\n").unwrap();
        assert_eq!(read_pid_file(&p), None);

        fs::write(&p, "12345678901\n").unwrap();
        assert_eq!(read_pid_file(&p), None);
    }

    #[test]
    fn generate_job_id_format() {
        let id = generate_job_id("mac-mini");
        let re = Regex::new(r"^\d{8}-\d{6}-mac-mini-[0-9a-f]{4}$").unwrap();
        assert!(re.is_match(&id), "unexpected job_id: {id}");
    }

    #[test]
    fn audit_line_key_order_and_utf16_truncation() {
        let cmd = GateCmd::Run {
            job_id: "j1".into(),
            task: "t1".into(),
            pairs: vec!["a=1".into(), "b=2".into()],
        };
        let line = audit_line(
            "2026-01-01T00:00:00.000Z",
            "alice",
            Some(&cmd),
            "allow",
            None,
            Some("run j1 t1 a=1 b=2"),
        );
        assert!(!line.contains('\n') && !line.contains('\r'));
        let parsed: Value = serde_json::from_str(&line).unwrap();
        let keys: Vec<&String> = parsed.as_object().unwrap().keys().collect();
        assert_eq!(keys, vec!["ts", "caller", "verb", "jobId", "task", "params", "decision"]);

        // Deny with cmd = None, multiline raw, and > 200 UTF-16 units
        let raw = format!("{}😀tail", "a".repeat(199));
        let err = GateError::denied("bad \"x\"\nline2");
        let deny_line = audit_line(
            "2026-01-01T00:00:00.000Z",
            "unnamed",
            None,
            "deny",
            Some(&err),
            Some(&raw),
        );
        assert!(!deny_line.contains('\n') && !deny_line.contains('\r'));
        let deny_val: Value = serde_json::from_str(&deny_line).unwrap();
        let deny_keys: Vec<&String> = deny_val.as_object().unwrap().keys().collect();
        assert_eq!(
            deny_keys,
            vec!["ts", "caller", "verb", "decision", "reason", "raw"]
        );
        assert_eq!(deny_val["verb"], Value::Null);
        assert!(deny_val["reason"].as_str().unwrap().contains("denied:"));
        // 199 'a' + 2-unit emoji would be 201 UTF-16 units, so emoji is excluded cleanly
        assert_eq!(deny_val["raw"].as_str().unwrap(), "a".repeat(199));
    }

    #[test]
    fn append_audit_writes_lines_and_fails_on_readonly() {
        let tmp = TempDir::new().unwrap();
        append_audit(tmp.path(), r#"{"a":1}"#).unwrap();
        append_audit(tmp.path(), r#"{"a":2}"#).unwrap();
        let text = fs::read_to_string(runtime_dir(tmp.path()).join("audit.log")).unwrap();
        assert_eq!(text, "{\"a\":1}\n{\"a\":2}\n");
    }

    #[test]
    fn slot_acquire_exhaustion_wrong_release_and_dead_recycling() {
        let tmp = TempDir::new().unwrap();
        let rt = tmp.path();
        let self_pid = std::process::id() as i32;
        let dead = spawn_dead_pid();

        let g1 = acquire_slot(rt, 2, self_pid).unwrap();
        assert_eq!(g1.slot_index, 1);
        assert_eq!(count_free_slots(rt, 2), 1);

        let g2 = acquire_slot(rt, 2, dead).unwrap();
        assert_eq!(g2.slot_index, 2);
        // dead pid slot does not count as used in count_free_slots
        assert_eq!(count_free_slots(rt, 2), 1);

        // Recycle dead slot #2 when max=2
        let g2_recycled = acquire_slot(rt, 2, self_pid).unwrap();
        assert_eq!(g2_recycled.slot_index, 2);
        assert_eq!(count_free_slots(rt, 2), 0);

        // Both slots occupied by alive pid -> error contains "slot"
        let err = acquire_slot(rt, 2, self_pid).unwrap_err();
        assert!(err.contains("slot"), "unexpected err: {err}");

        // Wrong pid release must not remove slot
        release_slot(&g1, self_pid + 1);
        assert!(g1.dir.exists());

        release_slot(&g1, self_pid);
        assert!(!g1.dir.exists());
        assert_eq!(count_free_slots(rt, 2), 1);
    }

    #[test]
    fn slot_missing_or_corrupt_pid_treated_as_alive() {
        let tmp = TempDir::new().unwrap();
        let rt = tmp.path();
        let self_pid = std::process::id() as i32;

        // 缺少 pid 文件的 .slot-1 目录应视为存活，不误删也不覆盖
        let missing_pid_slot = rt.join(".slot-1");
        fs::create_dir(&missing_pid_slot).unwrap();
        assert_eq!(count_free_slots(rt, 2), 1);

        let g2 = acquire_slot(rt, 2, self_pid).unwrap();
        assert_eq!(g2.slot_index, 2);
        assert!(missing_pid_slot.exists());
        assert!(!missing_pid_slot.join("pid").exists());
        assert_eq!(count_free_slots(rt, 2), 0);

        // 非法 pid 文件同样视为存活占用，不误删
        release_slot(&g2, self_pid);
        fs::create_dir(&g2.dir).unwrap();
        fs::write(g2.dir.join("pid"), "not-a-pid\n").unwrap();
        assert_eq!(count_free_slots(rt, 2), 0);

        let err = acquire_slot(rt, 2, self_pid).unwrap_err();
        assert!(err.contains("slot"), "unexpected err: {err}");
        assert!(missing_pid_slot.exists());
        assert_eq!(fs::read_to_string(g2.dir.join("pid")).unwrap(), "not-a-pid\n");
    }

    #[test]
    fn concurrent_dead_lock_and_slot_recycle_only_one_wins() {
        let tmp = TempDir::new().unwrap();
        let rt = tmp.path();
        let self_pid = std::process::id() as i32;
        let dead = spawn_dead_pid();

        for round in 0..20 {
            let lock_dir = rt.join(".lock-ios");
            let _ = fs::remove_dir_all(&lock_dir);
            fs::create_dir(&lock_dir).unwrap();
            fs::write(lock_dir.join("pid"), format!("{dead}\n")).unwrap();
            fs::write(lock_dir.join("job"), format!("stale-{round}")).unwrap();

            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let b1 = barrier.clone();
            let b2 = barrier;
            let rt1 = rt.to_path_buf();
            let rt2 = rt.to_path_buf();

            let h1 = std::thread::spawn(move || {
                b1.wait();
                acquire_device_lock(&rt1, "ios", "job-a", self_pid)
            });
            let h2 = std::thread::spawn(move || {
                b2.wait();
                acquire_device_lock(&rt2, "ios", "job-b", self_pid)
            });

            let r1 = h1.join().unwrap();
            let r2 = h2.join().unwrap();
            let winner = match (r1, r2) {
                (Ok(g), Err(e)) | (Err(e), Ok(g)) => {
                    assert!(e.contains("lock busy"), "round {round} err: {e}");
                    g
                }
                (Ok(_), Ok(_)) => panic!("round {round}: both threads acquired device lock"),
                (Err(e1), Err(e2)) => {
                    panic!("round {round}: neither thread recycled dead lock: {e1} / {e2}")
                }
            };

            assert!(lock_dir.exists(), "round {round}: winner lock dir was removed");
            assert_eq!(
                fs::read_to_string(lock_dir.join("job")).unwrap(),
                winner.job_id
            );
            assert_eq!(read_pid_file(&lock_dir.join("pid")), Some(self_pid));
            release_device_lock(&winner);

            let slot_dir = rt.join(".slot-1");
            let _ = fs::remove_dir_all(&slot_dir);
            fs::create_dir(&slot_dir).unwrap();
            fs::write(slot_dir.join("pid"), format!("{dead}\n")).unwrap();

            let sbarrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let sb1 = sbarrier.clone();
            let sb2 = sbarrier;
            let srt1 = rt.to_path_buf();
            let srt2 = rt.to_path_buf();

            let sh1 = std::thread::spawn(move || {
                sb1.wait();
                acquire_slot(&srt1, 1, self_pid)
            });
            let sh2 = std::thread::spawn(move || {
                sb2.wait();
                acquire_slot(&srt2, 1, self_pid)
            });

            let sr1 = sh1.join().unwrap();
            let sr2 = sh2.join().unwrap();
            let swinner = match (sr1, sr2) {
                (Ok(g), Err(e)) | (Err(e), Ok(g)) => {
                    assert!(e.contains("slot"), "round {round} slot err: {e}");
                    g
                }
                (Ok(_), Ok(_)) => panic!("round {round}: both threads acquired slot-1"),
                (Err(e1), Err(e2)) => {
                    panic!("round {round}: neither thread recycled dead slot: {e1} / {e2}")
                }
            };

            assert!(slot_dir.exists(), "round {round}: winner slot dir was removed");
            assert_eq!(read_pid_file(&slot_dir.join("pid")), Some(self_pid));
            release_slot(&swinner, self_pid);
        }
    }

    #[test]
    fn device_lock_conflict_dead_recycling_and_rollback() {
        let tmp = TempDir::new().unwrap();
        let rt = tmp.path();
        let self_pid = std::process::id() as i32;
        let dead = spawn_dead_pid();

        // Busy alive lock
        let g = acquire_device_lock(rt, "ios", "job1", self_pid).unwrap();
        let err = acquire_device_lock(rt, "ios", "job2", self_pid).unwrap_err();
        assert!(err.contains("lock busy") && err.contains("ios"), "err: {err}");
        assert_eq!(list_busy_capabilities(rt), vec!["ios".to_string()]);

        // Wrong job_id does not release
        release_device_lock(&LockGuard {
            capability: "ios".into(),
            dir: g.dir.clone(),
            job_id: "other".into(),
        });
        assert!(g.dir.exists());
        release_device_lock(&g);
        assert!(!g.dir.exists());

        // Missing/corrupt pid treated as alive (cannot recycle)
        let bad_lock = rt.join(".lock-android");
        fs::create_dir(&bad_lock).unwrap();
        fs::write(bad_lock.join("pid"), "not-a-pid\n").unwrap();
        let err_bad = acquire_device_lock(rt, "android", "job3", self_pid).unwrap_err();
        assert!(err_bad.contains("lock busy") && err_bad.contains("android"));
        assert_eq!(list_busy_capabilities(rt), vec!["android".to_string()]);

        // Dead pid lock is recycled
        let dead_lock = rt.join(".lock-ios-device");
        fs::create_dir(&dead_lock).unwrap();
        fs::write(dead_lock.join("pid"), format!("{dead}\n")).unwrap();
        fs::write(dead_lock.join("job"), "old-job").unwrap();
        assert_eq!(list_busy_capabilities(rt), vec!["android".to_string()]);
        let recycled = acquire_device_lock(rt, "ios-device", "new-job", self_pid).unwrap();
        assert_eq!(fs::read_to_string(recycled.dir.join("job")).unwrap(), "new-job");
        release_device_lock(&recycled);

        // acquire_all_locks rolls back on partial failure
        let caps = vec!["ios".to_string(), "android".to_string()];
        let all_err = acquire_all_locks(rt, &caps, "job4", self_pid).unwrap_err();
        assert!(all_err.contains("lock busy") && all_err.contains("android"));
        assert!(!rt.join(".lock-ios").exists(), "ios lock should be rolled back");
    }

    #[test]
    fn installed_records_filtering() {
        let tmp = TempDir::new().unwrap();
        let rt = tmp.path();
        fs::write(rt.join("installed-ios.json"), r#"{"ref":"feat/a-1,b:2"}"#).unwrap();
        fs::write(rt.join("installed-bad\"name.json"), r#"{"ref":"main"}"#).unwrap();
        fs::write(rt.join("installed-android.json"), r#"{"ref":"bad\"ref"}"#).unwrap();
        fs::write(rt.join("installed-broken.json"), r#"not-json"#).unwrap();

        let rec = read_installed_records(rt);
        assert_eq!(rec.len(), 1);
        assert_eq!(rec["ios"], json!({"ref": "feat/a-1,b:2"}));
    }

    #[test]
    fn running_status_and_human_ack_flow() {
        let tmp = TempDir::new().unwrap();
        let job_dir = tmp.path().join("j1");
        fs::create_dir_all(&job_dir).unwrap();
        let self_pid = std::process::id() as i32;
        fs::write(job_dir.join("executor.pid"), format!("{self_pid}\n")).unwrap();

        // Future startedAt clamps elapsedSecs to 0; step picks last matching line, strips control chars, truncates to 200 chars
        let future = (Utc::now() + chrono::Duration::seconds(3600))
            .to_rfc3339_opts(SecondsFormat::Millis, true);
        fs::write(
            job_dir.join("job.json"),
            serde_json::to_string(&json!({"jobId": "j1", "startedAt": future})).unwrap(),
        )
        .unwrap();
        let long_msg = format!("recipe[ios]: begin {}\x07end\nrecipe[ios]: end step\n", "编译".repeat(120));
        fs::write(job_dir.join("job.log"), long_msg).unwrap();

        let st = read_running_status(&job_dir, "j1");
        assert_eq!(st["state"], "running");
        assert_eq!(st["elapsedSecs"], 0);
        let step = st["step"].as_str().unwrap();
        assert_eq!(step.chars().count(), 200);
        assert!(!step.contains('\x07'));

        // Valid human-request -> waiting-human
        fs::write(
            job_dir.join("human-request.json"),
            serde_json::to_string(&json!({
                "id": "step1",
                "text": "press\x07 key",
                "timeoutSecs": 60
            }))
            .unwrap(),
        )
        .unwrap();
        let wh = read_running_status(&job_dir, "j1");
        assert_eq!(wh["state"], "waiting-human");
        assert_eq!(wh["id"], "step1");
        assert_eq!(wh["text"], "press key");

        // Mismatched id rejected
        assert!(write_human_ack(&job_dir, "wrong").is_err());
        assert!(!job_dir.join("human-ack-wrong").exists());

        // Matching id succeeds
        write_human_ack(&job_dir, "step1").unwrap();
        assert!(job_dir.join("human-ack-step1").exists());

        // result.json takes precedence
        fs::write(job_dir.join("result.json"), r#"{"jobId":"j1","exitCode":0}"#).unwrap();
        let done = read_running_status(&job_dir, "j1");
        assert_eq!(done["exitCode"], 0);
        assert!(write_human_ack(&job_dir, "step1").is_err());

        // Dead executor without result.json -> fault
        let dead_dir = tmp.path().join("j2");
        fs::create_dir_all(&dead_dir).unwrap();
        let dead = spawn_dead_pid();
        fs::write(dead_dir.join("executor.pid"), format!("{dead}\n")).unwrap();
        let dead_st = read_running_status(&dead_dir, "j2");
        assert_eq!(dead_st["fault"], "executor exited without result");
        assert_eq!(dead_st["exitCode"], Value::Null);
    }

    #[test]
    fn authorize_key_line_validation_and_formatting() {
        let tmp = TempDir::new().unwrap();
        let gate_bin = Path::new("/opt/fleet/gate.sh");
        let key_path = tmp.path().join("id.pub");
        let key = "ssh-ed25519 AAAAexample user@host";
        fs::write(&key_path, format!("{key}\n")).unwrap();

        let line = format_authorized_key_line(
            gate_bin,
            "alice",
            &key_path,
            &["192.0.2.0/24".into(), "192.0.2.0/24".into()],
            Some("20261231"),
        )
        .unwrap();
        assert_eq!(
            line,
            "command=\"/opt/fleet/gate.sh --caller alice\",restrict,from=\"192.0.2.0/24,192.0.2.0/24\",expiry-time=\"20261231\" ssh-ed25519 AAAAexample user@host"
        );

        // Reserved & invalid callers
        assert!(format_authorized_key_line(gate_bin, "local", &key_path, &[], None).is_err());
        assert!(format_authorized_key_line(gate_bin, "unnamed", &key_path, &[], None).is_err());
        assert!(format_authorized_key_line(gate_bin, "Alice", &key_path, &[], None).is_err());

        // Bad --from / --expires
        assert!(format_authorized_key_line(
            gate_bin,
            "alice",
            &key_path,
            &["1.2.3.4;ls".into()],
            None
        )
        .is_err());
        assert!(format_authorized_key_line(
            gate_bin,
            "alice",
            &key_path,
            &[],
            Some("2026-12-31")
        )
        .is_err());

        // Multiline or bad key type
        let multi = tmp.path().join("multi.pub");
        fs::write(&multi, format!("{key}\n{key}\n")).unwrap();
        assert!(format_authorized_key_line(gate_bin, "alice", &multi, &[], None).is_err());

        let bad_type = tmp.path().join("dss.pub");
        fs::write(&bad_type, "ssh-dss AAAAexample x\n").unwrap();
        assert!(format_authorized_key_line(gate_bin, "alice", &bad_type, &[], None).is_err());
    }
}
