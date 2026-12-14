// INPUT: crate::{archive, config, executor, runtime}; fleet/hosts.json, scripts/, runtime/, 环境变量 FLEET_* / MIDSCENE_NO_OPEN
// OUTPUT: run_list, run_ack, run_dispatch（选机轮询、本地与远端执行、human-ack 提示、产物取回与报告打开）
// POS: fleet 发起方调度模块，对应原 dispatch.sh 与 lib/dispatch-cli.mjs 的统一 Rust 实现

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{json, Value};

use crate::archive::{
    pack_scripts_tar_gz, parse_max_load, pick_host, select_push_files, ssh_exec,
    unpack_dir_tar_gz, MaxLoadLimit, PickLimits, SshOutput,
};
use crate::config::{parse_gate_command, parse_hosts, validate_report_relpath, HostEntry};
use crate::runtime::{
    build_probe_json, fleet_dir, generate_job_id, read_running_status, runtime_dir, scripts_dir,
    write_human_ack, write_json_atomic,
};

const DEFAULT_MIN_AVAIL_GB: f64 = 5.0;
const DEFAULT_WAIT_SECS: u64 = 600;
const DEFAULT_POLL_LIMIT_SECS: u64 = 3600;
const POLL_LIMIT_GRACE_SECS: u64 = 300;
const RETRY_WAIT_SECS: u64 = 30;
const REMOTE_POLL_INTERVAL_SECS: u64 = 5;
const LOCAL_POLL_INTERVAL_MS: u64 = 200;
const RUNNING_PRINT_INTERVAL_SECS: u64 = 300;

static DISPATCH_SIGNALED: AtomicBool = AtomicBool::new(false);
static DISPATCH_SIGNAL_STATE: Mutex<Option<SavedDispatchSignals>> = Mutex::new(None);

struct SavedDispatchSignals {
    refcount: usize,
    prev_term: libc::sigaction,
    prev_int: libc::sigaction,
}

extern "C" fn handle_dispatch_signal(_sig: libc::c_int) {
    DISPATCH_SIGNALED.store(true, Ordering::SeqCst);
}

struct DispatchSignalGuard;

impl DispatchSignalGuard {
    fn install() -> Self {
        let mut guard = DISPATCH_SIGNAL_STATE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut saved) = *guard {
            saved.refcount += 1;
        } else {
            DISPATCH_SIGNALED.store(false, Ordering::SeqCst);
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = handle_dispatch_signal as *const () as usize;
                libc::sigemptyset(&mut sa.sa_mask);
                sa.sa_flags = libc::SA_RESTART;

                let mut prev_term: libc::sigaction = std::mem::zeroed();
                let mut prev_int: libc::sigaction = std::mem::zeroed();
                libc::sigaction(libc::SIGTERM, &sa, &mut prev_term);
                libc::sigaction(libc::SIGINT, &sa, &mut prev_int);

                *guard = Some(SavedDispatchSignals {
                    refcount: 1,
                    prev_term,
                    prev_int,
                });
            }
        }
        Self
    }
}

impl Drop for DispatchSignalGuard {
    fn drop(&mut self) {
        let mut guard = DISPATCH_SIGNAL_STATE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(mut saved) = guard.take() {
            if saved.refcount > 1 {
                saved.refcount -= 1;
                *guard = Some(saved);
            } else {
                unsafe {
                    libc::sigaction(libc::SIGTERM, &saved.prev_term, std::ptr::null_mut());
                    libc::sigaction(libc::SIGINT, &saved.prev_int, std::ptr::null_mut());
                }
                DISPATCH_SIGNALED.store(false, Ordering::SeqCst);
            }
        }
    }
}

fn is_dispatch_signaled() -> bool {
    DISPATCH_SIGNALED.load(Ordering::SeqCst)
}

#[derive(Debug, Clone)]
struct DispatchEnv {
    min_avail_gb: f64,
    max_load: Option<MaxLoadLimit>,
    wait_secs: u64,
    job_timeout_secs: Option<u64>,
    expect_ref: Option<String>,
    hosts_filter: Option<Vec<String>>,
    forced_host: Option<String>,
    no_open: bool,
}

impl DispatchEnv {
    fn from_env() -> Result<Self, String> {
        let min_avail_gb = match env_non_empty("FLEET_MIN_AVAIL_GB") {
            None => DEFAULT_MIN_AVAIL_GB,
            Some(s) => {
                let v: f64 = s
                    .parse()
                    .map_err(|_| format!("FLEET_MIN_AVAIL_GB must be a non-negative number: {s}"))?;
                if !v.is_finite() || v < 0.0 {
                    return Err(format!(
                        "FLEET_MIN_AVAIL_GB must be a non-negative number: {s}"
                    ));
                }
                v
            }
        };

        let max_load = match env_non_empty("FLEET_MAX_LOAD") {
            None => None,
            Some(s) => Some(parse_max_load(&s).map_err(|_| {
                "FLEET_MAX_LOAD must be a positive number or <positive number>x".to_string()
            })?),
        };

        let wait_secs = match env_non_empty("FLEET_WAIT_SECS") {
            None => DEFAULT_WAIT_SECS,
            Some(s) => parse_uint_env("FLEET_WAIT_SECS", &s)?,
        };

        let job_timeout_secs = match env_non_empty("FLEET_JOB_TIMEOUT_SECS") {
            None => None,
            Some(s) => Some(parse_uint_env("FLEET_JOB_TIMEOUT_SECS", &s)?),
        };

        let expect_ref = env_non_empty("FLEET_EXPECT_REF");
        let hosts_filter = env_non_empty("FLEET_HOSTS")
            .map(|s| s.split(',').map(str::to_string).collect());
        let forced_host = env_non_empty("FLEET_HOST");

        if hosts_filter.is_some() && forced_host.is_some() {
            return Err("FLEET_HOSTS and FLEET_HOST are mutually exclusive".to_string());
        }

        let no_open = std::env::var("MIDSCENE_NO_OPEN").ok().as_deref() == Some("1");

        Ok(Self {
            min_avail_gb,
            max_load,
            wait_secs,
            job_timeout_secs,
            expect_ref,
            hosts_filter,
            forced_host,
            no_open,
        })
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

fn parse_uint_env(name: &str, raw: &str) -> Result<u64, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{name} must be an integer"));
    }
    raw.parse::<u64>()
        .map_err(|_| format!("{name} must be an integer"))
}

trait DispatchOps {
    fn probe_local(&mut self, root: &Path) -> Option<Value>;
    fn ssh(&mut self, alias: &str, remote_cmd: &str, stdin_bytes: Option<&[u8]>) -> io::Result<SshOutput>;
    fn execute_local(
        &mut self,
        root: &Path,
        caller: &str,
        job_id: &str,
        task_name: &str,
        pairs: &[String],
    ) -> i32;
    fn sleep_interruptible(&mut self, dur: Duration) -> bool;
    fn is_signaled(&self) -> bool;
    fn install_signal_guard(&self) -> Option<DispatchSignalGuard>;
    fn open_report(&mut self, path: &Path);
    fn gen_job_id(&mut self, host_name: &str) -> String;
}

struct RealOps;

impl DispatchOps for RealOps {
    fn probe_local(&mut self, root: &Path) -> Option<Value> {
        build_probe_json(root, "local").ok()
    }

    fn ssh(
        &mut self,
        alias: &str,
        remote_cmd: &str,
        stdin_bytes: Option<&[u8]>,
    ) -> io::Result<SshOutput> {
        ssh_exec(alias, remote_cmd, stdin_bytes)
    }

    fn execute_local(
        &mut self,
        root: &Path,
        caller: &str,
        job_id: &str,
        task_name: &str,
        pairs: &[String],
    ) -> i32 {
        crate::executor::run_execute(root, caller, job_id, task_name, pairs)
    }

    fn sleep_interruptible(&mut self, dur: Duration) -> bool {
        let deadline = Instant::now() + dur;
        loop {
            if is_dispatch_signaled() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let step = (deadline - now).min(Duration::from_millis(LOCAL_POLL_INTERVAL_MS));
            std::thread::sleep(step);
        }
    }

    fn is_signaled(&self) -> bool {
        is_dispatch_signaled()
    }

    fn install_signal_guard(&self) -> Option<DispatchSignalGuard> {
        Some(DispatchSignalGuard::install())
    }

    fn open_report(&mut self, path: &Path) {
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("open").arg(path).status();
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = path;
        }
    }

    fn gen_job_id(&mut self, host_name: &str) -> String {
        generate_job_id(host_name)
    }
}

fn load_hosts(root: &Path) -> Result<Vec<HostEntry>, i32> {
    let path = fleet_dir(root).join("hosts.json");
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("dispatch: cannot read {}: {e}", path.display());
            return Err(4);
        }
    };
    parse_hosts(&text).map_err(|e| {
        eprintln!("dispatch: {e}");
        4
    })
}

/// 列出 `fleet/hosts.json` 中配置的主机名与 SSH 别名（`<name>\t<ssh|->`）。
pub fn run_list(root: &Path) -> i32 {
    let hosts = match load_hosts(root) {
        Ok(h) => h,
        Err(rc) => return rc,
    };
    for h in hosts {
        println!("{}\t{}", h.name, h.ssh.as_deref().unwrap_or("-"));
    }
    0
}

fn is_valid_human_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_ack_host_from_job_id(job_id: &str) -> Option<String> {
    let re = Regex::new(r"^\d{8}-\d{6}-([A-Za-z0-9][A-Za-z0-9_-]{0,31})-[0-9a-f]{4}$").unwrap();
    re.captures(job_id)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

/// 确认执行端发起的人工步骤：解析 `job_id` 中的主机名并在 `hosts.json` 中定位，
/// 本机调用 `write_human_ack`，远端经 SSH 执行 `ack <jobId> <id>`。
pub fn run_ack(root: &Path, job_id: &str, id: &str) -> i32 {
    let mut ops = RealOps;
    run_ack_with(root, job_id, id, &mut ops)
}

fn run_ack_with(root: &Path, job_id: &str, id: &str, ops: &mut dyn DispatchOps) -> i32 {
    let Some(host_name) = parse_ack_host_from_job_id(job_id) else {
        eprintln!("dispatch: invalid ack jobId, id or host");
        return 2;
    };
    if !is_valid_human_id(id) {
        eprintln!("dispatch: invalid ack jobId, id or host");
        return 2;
    }

    let hosts = match load_hosts(root) {
        Ok(h) => h,
        Err(rc) => return rc,
    };
    let Some(host) = hosts.into_iter().find(|h| h.name == host_name) else {
        eprintln!("dispatch: invalid ack jobId, id or host");
        return 2;
    };

    match host.ssh.as_deref() {
        None => match write_human_ack(&runtime_dir(root).join(job_id), id) {
            Ok(()) => 0,
            Err(msg) => {
                eprintln!("dispatch: {msg}");
                2
            }
        },
        Some(alias) => {
            let cmd = format!("ack {job_id} {id}");
            match ops.ssh(alias, &cmd, None) {
                Ok(out) => {
                    forward_ssh_output(&out);
                    match out.exit_code {
                        0 | 2 | 3 => out.exit_code,
                        _ => 4,
                    }
                }
                Err(e) => {
                    eprintln!("dispatch: ssh ack failed: {e}");
                    4
                }
            }
        }
    }
}

fn forward_ssh_output(out: &SshOutput) {
    if !out.stdout.is_empty() {
        let s = String::from_utf8_lossy(&out.stdout);
        print!("{s}");
    }
    if !out.stderr.is_empty() {
        eprint!("{}", out.stderr);
    }
}

fn forward_ssh_stderr(out: &SshOutput) {
    if !out.stderr.is_empty() {
        eprint!("{}", out.stderr);
    }
}

fn validate_dispatch_syntax(
    task: &str,
    pairs: &[String],
    expect_ref: Option<&str>,
) -> Result<(), String> {
    if task.is_empty() || task.chars().any(char::is_whitespace) {
        return Err(format!("invalid task name: {task}"));
    }
    for arg in pairs {
        if arg.is_empty() {
            return Err("empty argument".to_string());
        }
        if arg.chars().any(char::is_whitespace) {
            return Err(format!("argument contains whitespace: {arg}"));
        }
    }
    if let Some(exp) = expect_ref {
        if exp.chars().any(char::is_whitespace) {
            return Err(format!("argument contains whitespace: {exp}"));
        }
    }

    let cmd_str = if pairs.is_empty() {
        format!("run job0 {task}")
    } else {
        format!("run job0 {task} {}", pairs.join(" "))
    };
    parse_gate_command(&cmd_str).map_err(|e| e.to_string())?;

    if let Some(exp) = expect_ref {
        let ref_cmd = format!("run job0 {task} ref={exp}");
        parse_gate_command(&ref_cmd).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn probe_single_host(
    root: &Path,
    host: &HostEntry,
    ops: &mut dyn DispatchOps,
) -> Option<Value> {
    match host.ssh.as_deref() {
        None => ops.probe_local(root),
        Some(alias) => match ops.ssh(alias, "probe", None) {
            Ok(out) if out.exit_code == 0 => serde_json::from_slice::<Value>(&out.stdout).ok(),
            _ => None,
        },
    }
}

fn probe_hosts(
    root: &Path,
    hosts: &[HostEntry],
    candidates: Option<&[String]>,
    ops: &mut dyn DispatchOps,
) -> HashMap<String, Option<Value>> {
    let mut map = HashMap::with_capacity(hosts.len());
    for h in hosts {
        if let Some(cands) = candidates {
            if !cands.iter().any(|c| c == &h.name) {
                continue;
            }
        }
        let val = probe_single_host(root, h, ops);
        map.insert(h.name.clone(), val);
    }
    map
}

fn check_forced_ref(
    host_name: &str,
    probe: Option<&Value>,
    task: &str,
    expected: &str,
) -> Result<(), i32> {
    let Some(probe) = probe.filter(|v| v.is_object()) else {
        eprintln!("  {host_name}: unreachable");
        eprintln!("dispatch: FLEET_HOST={host_name} does not have {expected} installed");
        return Err(3);
    };
    let Some(entry) = probe
        .get("tasks")
        .and_then(Value::as_object)
        .and_then(|t| t.get(task))
        .filter(|v| v.is_object())
    else {
        eprintln!("  {host_name}: no-task");
        eprintln!("dispatch: FLEET_HOST={host_name} does not have {expected} installed");
        return Err(3);
    };
    let Some(cap) = entry.get("capability").and_then(Value::as_str) else {
        eprintln!("dispatch: {task} has no capability, FLEET_EXPECT_REF does not apply");
        return Err(2);
    };
    let have = probe
        .get("installed")
        .and_then(|ins| ins.get(cap))
        .and_then(|c| c.get("ref"))
        .and_then(Value::as_str);
    if have == Some(expected) {
        return Ok(());
    }
    eprintln!(
        "  {host_name}: wrong-build (installed {}, expected {expected})",
        have.unwrap_or("none")
    );
    eprintln!("dispatch: FLEET_HOST={host_name} does not have {expected} installed");
    Err(3)
}

fn expect_ref_not_applicable(reasons: &[(String, String)]) -> bool {
    let providers: Vec<&str> = reasons
        .iter()
        .map(|(_, r)| r.as_str())
        .filter(|r| !matches!(*r, "excluded" | "unreachable" | "disabled" | "no-task"))
        .collect();
    !providers.is_empty() && providers.iter().all(|&r| r == "no-capability")
}

fn all_candidates_no_task(reasons: &[(String, String)]) -> bool {
    let seen: Vec<&str> = reasons
        .iter()
        .map(|(_, r)| r.as_str())
        .filter(|&r| r != "excluded")
        .collect();
    !seen.is_empty() && seen.iter().all(|&r| r == "no-task")
}

struct ChosenTarget {
    host: HostEntry,
    probe: Option<Value>,
}

fn choose_host(
    root: &Path,
    hosts: &[HostEntry],
    task: &str,
    env: &DispatchEnv,
    ops: &mut dyn DispatchOps,
) -> Result<ChosenTarget, i32> {
    if let Some(ref forced_name) = env.forced_host {
        let Some(host) = hosts.iter().find(|h| &h.name == forced_name).cloned() else {
            eprintln!("dispatch: FLEET_HOST={forced_name} not in hosts.json");
            return Err(2);
        };
        let probe = probe_single_host(root, &host, ops);
        if let Some(ref expected) = env.expect_ref {
            check_forced_ref(&host.name, probe.as_ref(), task, expected)?;
        }
        return Ok(ChosenTarget { host, probe });
    }

    let limits = PickLimits {
        min_avail_gb: env.min_avail_gb,
        max_load: env.max_load,
    };
    let start = Instant::now();
    let mut waited_secs: u64 = 0;

    loop {
        let mut probes = probe_hosts(root, hosts, env.hosts_filter.as_deref(), ops);
        let result = pick_host(
            hosts,
            &probes,
            task,
            &limits,
            env.expect_ref.as_deref(),
            env.hosts_filter.as_deref(),
        );
        for (name, reason) in &result.reasons {
            eprintln!("  {name}: {reason}");
        }
        if env.expect_ref.is_some() && expect_ref_not_applicable(&result.reasons) {
            eprintln!("dispatch: {task} has no capability, FLEET_EXPECT_REF does not apply");
            return Err(2);
        }
        if let Some(chosen_name) = result.host {
            let host = hosts
                .iter()
                .find(|h| h.name == chosen_name)
                .cloned()
                .ok_or(4)?;
            let probe = probes.remove(&chosen_name).flatten();
            return Ok(ChosenTarget { host, probe });
        }
        if all_candidates_no_task(&result.reasons) {
            eprintln!("dispatch: no host provides task {task}; the task name may be a typo");
            return Err(3);
        }
        let elapsed_secs = start.elapsed().as_secs().max(waited_secs);
        if elapsed_secs >= env.wait_secs {
            eprintln!(
                "dispatch: no host available for {task} within {}s",
                env.wait_secs
            );
            return Err(3);
        }
        if ops.is_signaled() {
            return Err(130);
        }
        eprintln!("dispatch: no host available, retry in {RETRY_WAIT_SECS}s");
        if ops.sleep_interruptible(Duration::from_secs(RETRY_WAIT_SECS)) {
            return Err(130);
        }
        waited_secs = waited_secs.saturating_add(RETRY_WAIT_SECS);
    }
}

fn clean_control_chars(s: &str) -> String {
    s.chars()
        .filter(|&c| !((c as u32) <= 0x1f || (c as u32) == 0x7f))
        .collect()
}

fn emit_human_prompt(
    job_id: &str,
    status: &Value,
    human_seen: &mut HashSet<String>,
    err: &mut dyn Write,
) {
    if status.get("state").and_then(Value::as_str) != Some("waiting-human") {
        return;
    }
    let Some(id) = status.get("id").and_then(Value::as_str) else {
        return;
    };
    if !is_valid_human_id(id) {
        return;
    }
    let Some(raw_text) = status.get("text").and_then(Value::as_str) else {
        return;
    };
    if human_seen.insert(id.to_string()) {
        let text = clean_control_chars(raw_text);
        let _ = writeln!(
            err,
            "dispatch: job {job_id} needs human: {text} (ack: fleet ack {job_id} {id})"
        );
    }
}

fn emit_status_updates(
    job_id: &str,
    status: &Value,
    human_seen: &mut HashSet<String>,
    last_step: &mut String,
    last_print: &mut Instant,
    printed_secs: &mut u64,
    err: &mut dyn Write,
) {
    emit_human_prompt(job_id, status, human_seen, err);

    if status.get("state").and_then(Value::as_str) == Some("running") {
        let elapsed = status
            .get("elapsedSecs")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let step = clean_control_chars(
            status.get("step").and_then(Value::as_str).unwrap_or(""),
        );
        let time_due =
            last_print.elapsed().as_secs().max(*printed_secs) >= RUNNING_PRINT_INTERVAL_SECS;
        if step != *last_step || time_due {
            let _ = writeln!(err, "dispatch: job {job_id} running {elapsed}s: {step}");
            *last_step = step;
            *last_print = Instant::now();
            *printed_secs = 0;
        }
    }
}

fn execute_local_subprocess_with_io(
    root: &Path,
    job_id: &str,
    task: &str,
    pairs: &[String],
    exe_override: Option<&Path>,
    signal_check: &dyn Fn() -> bool,
    err: &mut dyn Write,
) -> Result<(), i32> {
    let job_dir = runtime_dir(root).join(job_id);
    if let Err(e) = fs::create_dir_all(&job_dir) {
        let _ = writeln!(err, "dispatch: cannot create job dir {}: {e}", job_dir.display());
        return Err(4);
    }
    if let Err(e) = write_json_atomic(
        &job_dir.join("job.json"),
        &json!({ "jobId": job_id, "caller": "local" }),
    ) {
        let _ = writeln!(err, "dispatch: cannot write job.json: {e}");
        return Err(4);
    }

    let exe_path = match exe_override {
        Some(p) => p.to_path_buf(),
        None => match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                let _ = writeln!(err, "dispatch: cannot resolve current executable: {e}");
                return Err(4);
            }
        },
    };

    let log_out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(job_dir.join("executor.log"))
        .map_err(|e| {
            let _ = writeln!(err, "dispatch: cannot open executor.log: {e}");
            4
        })?;
    let log_err = log_out.try_clone().map_err(|e| {
        let _ = writeln!(err, "dispatch: cannot clone executor.log fd: {e}");
        4
    })?;

    let mut cmd = Command::new(&exe_path);
    cmd.arg("--root")
        .arg(root)
        .arg("execute")
        .arg("--caller")
        .arg("local")
        .arg(job_id)
        .arg(task)
        .args(pairs)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|e| {
        let _ = writeln!(err, "dispatch: cannot spawn local executor: {e}");
        4
    })?;

    if let Err(e) = fs::write(job_dir.join("executor.pid"), format!("{}\n", child.id())) {
        let _ = writeln!(err, "dispatch: cannot write executor.pid: {e}");
        let _ = child.kill();
        let _ = child.wait();
        return Err(4);
    }

    let mut human_seen = HashSet::new();
    let mut last_step = String::new();
    let mut last_print = Instant::now();
    let mut printed_secs = 0u64;

    loop {
        if signal_check() {
            let _ = writeln!(err, "dispatch: job {job_id} interrupted, cancelling");
            let _ = crate::executor::run_cancel(root, job_id);
            let _ = child.wait();
            return Err(130);
        }

        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                let st = read_running_status(&job_dir, job_id);
                emit_status_updates(
                    job_id,
                    &st,
                    &mut human_seen,
                    &mut last_step,
                    &mut last_print,
                    &mut printed_secs,
                    err,
                );
                std::thread::sleep(Duration::from_millis(LOCAL_POLL_INTERVAL_MS));
            }
            Err(e) => {
                let _ = writeln!(err, "dispatch: wait local executor failed: {e}");
                let _ = child.kill();
                let _ = child.wait();
                return Err(4);
            }
        }
    }

    Ok(())
}

fn execute_local_and_poll(
    root: &Path,
    job_id: &str,
    task: &str,
    pairs: &[String],
    use_subprocess_poll: bool,
    ops: &mut dyn DispatchOps,
) -> Result<(), i32> {
    if !use_subprocess_poll {
        let _ = ops.execute_local(root, "local", job_id, task, pairs);
        let job_dir = runtime_dir(root).join(job_id);
        if job_dir.join("human-request.json").is_file() {
            let st = read_running_status(&job_dir, job_id);
            let mut seen = HashSet::new();
            let mut stderr = io::stderr();
            emit_human_prompt(job_id, &st, &mut seen, &mut stderr);
        }
        return Ok(());
    }

    let mut stderr = io::stderr();
    execute_local_subprocess_with_io(
        root,
        job_id,
        task,
        pairs,
        None,
        &is_dispatch_signaled,
        &mut stderr,
    )
}

fn map_gate_ssh_failure(verb: &str, out: &SshOutput) -> i32 {
    forward_ssh_stderr(out);
    match out.exit_code {
        2 => {
            eprintln!("dispatch: {verb} rejected as invalid");
            2
        }
        3 => {
            eprintln!("dispatch: {verb} rejected by host policy");
            3
        }
        _ => {
            eprintln!("dispatch: {verb} failed");
            4
        }
    }
}

fn remote_task_field<'a>(probe: Option<&'a Value>, task: &str, field: &str) -> Option<&'a Value> {
    probe?
        .get("tasks")?
        .get(task)?
        .get(field)
}

fn run_remote_job(
    root: &Path,
    alias: &str,
    probe: Option<&Value>,
    job_id: &str,
    task: &str,
    pairs: &[String],
    job_timeout_secs: Option<u64>,
    ops: &mut dyn DispatchOps,
) -> Result<(), i32> {
    if remote_task_field(probe, task, "class").and_then(Value::as_str) == Some("caller-code") {
        let sdir = scripts_dir(root);
        let files = select_push_files(&sdir, pairs).map_err(|e| {
            eprintln!("dispatch: no scripts to push ({e})");
            4
        })?;
        if files.is_empty() {
            eprintln!("dispatch: no scripts to push");
            return Err(4);
        }
        let tar_bytes = pack_scripts_tar_gz(&sdir, &files).map_err(|e| {
            eprintln!("dispatch: failed to pack scripts: {e}");
            4
        })?;
        match ops.ssh(alias, "push", Some(&tar_bytes)) {
            Ok(out) if out.exit_code == 0 => {}
            Ok(out) => return Err(map_gate_ssh_failure("push", &out)),
            Err(e) => {
                eprintln!("dispatch: push failed: {e}");
                return Err(4);
            }
        }
    }

    let remote_run_cmd = if pairs.is_empty() {
        format!("run {job_id} {task}")
    } else {
        format!("run {job_id} {task} {}", pairs.join(" "))
    };
    match ops.ssh(alias, &remote_run_cmd, None) {
        Ok(out) if out.exit_code == 0 => {
            let reply = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let expected_reply = format!("started {job_id}");
            if reply != expected_reply {
                eprintln!("dispatch: unexpected run reply: {reply}");
                return Err(4);
            }
        }
        Ok(out) => return Err(map_gate_ssh_failure("run", &out)),
        Err(e) => {
            eprintln!("dispatch: run failed: {e}");
            return Err(4);
        }
    }

    let limit = job_timeout_secs.unwrap_or_else(|| {
        remote_task_field(probe, task, "timeoutSecs")
            .and_then(Value::as_u64)
            .map(|t| t.saturating_add(POLL_LIMIT_GRACE_SECS))
            .unwrap_or(DEFAULT_POLL_LIMIT_SECS)
    });
    eprintln!("dispatch: job {job_id} poll limit {limit}s");

    let started = Instant::now();
    let mut polled_secs: u64 = 0;
    let mut last_step = String::new();
    let mut last_print = Instant::now();
    let mut printed_secs: u64 = 0;
    let mut human_seen = HashSet::new();

    loop {
        if ops.is_signaled() {
            eprintln!("dispatch: job {job_id} interrupted, cancelling");
            let _ = ops.ssh(alias, &format!("cancel {job_id}"), None);
            return Err(130);
        }

        let out = ops.ssh(alias, &format!("status {job_id}"), None).map_err(|e| {
            eprintln!("dispatch: status failed: {e}");
            4
        })?;
        if out.exit_code != 0 {
            forward_ssh_stderr(&out);
            eprintln!("dispatch: status failed");
            return Err(4);
        }
        let status: Value = serde_json::from_slice(&out.stdout).map_err(|_| {
            eprintln!("dispatch: invalid status JSON");
            4
        })?;

        let mut stderr = io::stderr();
        emit_status_updates(
            job_id,
            &status,
            &mut human_seen,
            &mut last_step,
            &mut last_print,
            &mut printed_secs,
            &mut stderr,
        );

        match status.get("state").and_then(Value::as_str) {
            Some("running") | Some("waiting-human") => {}
            _ => break,
        }

        let elapsed_poll = started.elapsed().as_secs().max(polled_secs);
        if elapsed_poll >= limit {
            eprintln!("dispatch: job {job_id} exceeded {limit}s, cancelling");
            let _ = ops.ssh(alias, &format!("cancel {job_id}"), None);
            return Err(4);
        }

        if ops.sleep_interruptible(Duration::from_secs(REMOTE_POLL_INTERVAL_SECS)) {
            eprintln!("dispatch: job {job_id} interrupted, cancelling");
            let _ = ops.ssh(alias, &format!("cancel {job_id}"), None);
            return Err(130);
        }
        polled_secs = polled_secs.saturating_add(REMOTE_POLL_INTERVAL_SECS);
        printed_secs = printed_secs.saturating_add(REMOTE_POLL_INTERVAL_SECS);
    }

    let fetch_out = ops.ssh(alias, &format!("fetch {job_id}"), None).map_err(|e| {
        eprintln!("dispatch: fetch failed: {e}");
        4
    })?;
    if fetch_out.exit_code != 0 {
        forward_ssh_stderr(&fetch_out);
        eprintln!("dispatch: fetch failed");
        return Err(4);
    }

    let job_dir = runtime_dir(root).join(job_id);
    unpack_dir_tar_gz(&fetch_out.stdout, &job_dir).map_err(|e| {
        eprintln!("dispatch: fetch failed: {e}");
        4
    })?;

    Ok(())
}

fn is_truthy_fault(val: &Value) -> Option<String> {
    match val {
        Value::Null | Value::Bool(false) => None,
        Value::String(s) if s.is_empty() => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) if n.as_f64() == Some(0.0) => None,
        other => Some(other.to_string()),
    }
}

fn process_result(
    root: &Path,
    job_id: &str,
    no_open: bool,
    ops: &mut dyn DispatchOps,
) -> i32 {
    let job_dir = runtime_dir(root).join(job_id);
    let result_path = job_dir.join("result.json");
    let Ok(text) = fs::read_to_string(&result_path) else {
        eprintln!("dispatch: no valid result for {job_id} (invalid)");
        return 4;
    };
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        eprintln!("dispatch: no valid result for {job_id} (invalid)");
        return 4;
    };
    let Some(obj) = val.as_object() else {
        eprintln!("dispatch: no valid result for {job_id} (invalid)");
        return 4;
    };

    if let Some(report_rel) = obj.get("report").and_then(Value::as_str) {
        if validate_report_relpath(report_rel) {
            let report_path: PathBuf = job_dir.join(report_rel);
            if report_path.is_file() {
                println!("report: {}", report_path.display());
                if !no_open {
                    ops.open_report(&report_path);
                }
            }
        }
    }

    let mut is_fault = false;
    if let Some(fault_val) = obj.get("fault") {
        if let Some(msg) = is_truthy_fault(fault_val) {
            eprintln!("fault: {msg}");
            is_fault = true;
        }
    }
    if obj.get("cancelled").and_then(Value::as_bool) == Some(true) {
        eprintln!("fault: job was cancelled");
        is_fault = true;
    }
    if is_fault {
        eprintln!("dispatch: no valid result for {job_id} (fault)");
        return 4;
    }

    match obj.get("exitCode").and_then(Value::as_i64) {
        Some(0) => 0,
        Some(_) => 1,
        None => {
            eprintln!("dispatch: no valid result for {job_id} (invalid)");
            4
        }
    }
}

/// 发起一次命名任务派发：校验参数与环境变量 -> 轮询选机 -> 本机执行或远端推送/执行/轮询/取回 -> 输出报告并返回 0/1/2/3/4。
pub fn run_dispatch(root: &Path, task: &str, pairs: &[String]) -> i32 {
    let env = match DispatchEnv::from_env() {
        Ok(e) => e,
        Err(msg) => {
            eprintln!("dispatch: {msg}");
            return 2;
        }
    };
    let mut ops = RealOps;
    run_dispatch_with(root, task, pairs, &env, true, &mut ops)
}

fn run_dispatch_with(
    root: &Path,
    task: &str,
    pairs: &[String],
    env: &DispatchEnv,
    use_subprocess_local_poll: bool,
    ops: &mut dyn DispatchOps,
) -> i32 {
    let _sig_guard = ops.install_signal_guard();

    if let Err(msg) = validate_dispatch_syntax(task, pairs, env.expect_ref.as_deref()) {
        eprintln!("dispatch: {msg}");
        return 2;
    }

    let hosts = match load_hosts(root) {
        Ok(h) => h,
        Err(rc) => return rc,
    };

    if let Some(ref filter) = env.hosts_filter {
        for wanted in filter {
            if !hosts.iter().any(|h| &h.name == wanted) {
                eprintln!("dispatch: FLEET_HOSTS: {wanted} not in hosts.json");
                return 2;
            }
        }
    }

    let chosen = match choose_host(root, &hosts, task, env, ops) {
        Ok(c) => c,
        Err(rc) => return rc,
    };

    let job_id = ops.gen_job_id(&chosen.host.name);
    eprintln!("dispatch: job {job_id} on {}", chosen.host.name);

    match chosen.host.ssh.as_deref() {
        None => {
            if let Err(rc) =
                execute_local_and_poll(root, &job_id, task, pairs, use_subprocess_local_poll, ops)
            {
                return rc;
            }
        }
        Some(alias) => {
            if let Err(rc) = run_remote_job(
                root,
                alias,
                chosen.probe.as_ref(),
                &job_id,
                task,
                pairs,
                env.job_timeout_secs,
                ops,
            ) {
                return rc;
            }
        }
    }

    process_result(root, &job_id, env.no_open, ops)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::pack_dir_tar_gz;
    use crate::runtime::read_pid_file;
    use std::collections::VecDeque;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tempfile::TempDir;

    static ENV_LOCK: Mutex<()> = Mutex::new(());
    static SIGNAL_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct MockOps {
        local_probe: Option<Value>,
        ssh_calls: Vec<(String, String, Option<Vec<u8>>)>,
        ssh_replies: HashMap<(String, String), VecDeque<io::Result<SshOutput>>>,
        local_exec_handler: Option<Box<dyn FnMut(&Path, &str, &str, &str, &[String]) -> i32>>,
        sleeps: Vec<Duration>,
        on_sleep: Option<Box<dyn FnMut()>>,
        signal_flag: Arc<AtomicBool>,
        check_global_signal: bool,
        opened_reports: Vec<PathBuf>,
        fixed_job_id: Option<String>,
    }

    impl MockOps {
        fn new() -> Self {
            Self {
                local_probe: None,
                ssh_calls: Vec::new(),
                ssh_replies: HashMap::new(),
                local_exec_handler: None,
                sleeps: Vec::new(),
                on_sleep: None,
                signal_flag: Arc::new(AtomicBool::new(false)),
                check_global_signal: false,
                opened_reports: Vec::new(),
                fixed_job_id: Some("20261214-120000-peer1-abcd".to_string()),
            }
        }

        fn push_ssh(&mut self, alias: &str, cmd: &str, reply: io::Result<SshOutput>) {
            self.ssh_replies
                .entry((alias.to_string(), cmd.to_string()))
                .or_default()
                .push_back(reply);
        }
    }

    impl DispatchOps for MockOps {
        fn probe_local(&mut self, _root: &Path) -> Option<Value> {
            self.local_probe.clone()
        }

        fn ssh(
            &mut self,
            alias: &str,
            remote_cmd: &str,
            stdin_bytes: Option<&[u8]>,
        ) -> io::Result<SshOutput> {
            self.ssh_calls.push((
                alias.to_string(),
                remote_cmd.to_string(),
                stdin_bytes.map(|b| b.to_vec()),
            ));
            let key = (alias.to_string(), remote_cmd.to_string());
            if let Some(q) = self.ssh_replies.get_mut(&key) {
                if let Some(res) = q.pop_front() {
                    return res;
                }
            }
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("unexpected ssh call: {alias} {remote_cmd}"),
            ))
        }

        fn execute_local(
            &mut self,
            root: &Path,
            caller: &str,
            job_id: &str,
            task_name: &str,
            pairs: &[String],
        ) -> i32 {
            if let Some(ref mut h) = self.local_exec_handler {
                h(root, caller, job_id, task_name, pairs)
            } else {
                0
            }
        }

        fn sleep_interruptible(&mut self, dur: Duration) -> bool {
            self.sleeps.push(dur);
            if let Some(ref mut hook) = self.on_sleep {
                hook();
            }
            self.is_signaled()
        }

        fn is_signaled(&self) -> bool {
            self.signal_flag.load(Ordering::SeqCst)
                || (self.check_global_signal && is_dispatch_signaled())
        }

        fn install_signal_guard(&self) -> Option<DispatchSignalGuard> {
            if self.check_global_signal {
                Some(DispatchSignalGuard::install())
            } else {
                None
            }
        }

        fn open_report(&mut self, path: &Path) {
            self.opened_reports.push(path.to_path_buf());
        }

        fn gen_job_id(&mut self, host_name: &str) -> String {
            self.fixed_job_id
                .clone()
                .unwrap_or_else(|| format!("20261214-120000-{host_name}-1234"))
        }
    }

    fn base_env() -> DispatchEnv {
        DispatchEnv {
            min_avail_gb: 5.0,
            max_load: None,
            wait_secs: 600,
            job_timeout_secs: None,
            expect_ref: None,
            hosts_filter: None,
            forced_host: None,
            no_open: true,
        }
    }

    fn write_hosts(root: &Path, hosts: Value) {
        fs::create_dir_all(root.join("fleet")).unwrap();
        fs::write(
            root.join("fleet/hosts.json"),
            serde_json::to_string_pretty(&hosts).unwrap(),
        )
        .unwrap();
    }

    fn ok_probe_for(class: &str, cap: Option<&str>, installed_ref: Option<&str>) -> Value {
        let mut task_obj = serde_json::Map::new();
        task_obj.insert("class".into(), json!(class));
        task_obj.insert("timeoutSecs".into(), json!(60));
        if let Some(c) = cap {
            task_obj.insert("capability".into(), json!(c));
            task_obj.insert("exclusiveDevice".into(), json!(true));
        }
        let mut installed = serde_json::Map::new();
        if let (Some(c), Some(r)) = (cap, installed_ref) {
            installed.insert(c.into(), json!({ "ref": r }));
        }
        json!({
            "enabled": true,
            "availGB": 16.0,
            "load1": 1.0,
            "cores": 8,
            "busy": [],
            "slotsFree": 1,
            "installed": installed,
            "tasks": {
                "t1": Value::Object(task_obj)
            }
        })
    }

    fn ok_ssh(stdout: Vec<u8>) -> io::Result<SshOutput> {
        Ok(SshOutput {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        })
    }

    fn exit_ssh(code: i32, stderr: &str) -> io::Result<SshOutput> {
        Ok(SshOutput {
            exit_code: code,
            stdout: Vec::new(),
            stderr: stderr.to_string(),
        })
    }

    #[test]
    fn run_list_reads_hosts_and_handles_missing() {
        let tmp = TempDir::new().unwrap();
        assert_eq!(run_list(tmp.path()), 4);

        write_hosts(
            tmp.path(),
            json!([
                { "name": "mini", "ssh": "fleet-mini" },
                { "name": "local", "ssh": null }
            ]),
        );
        assert_eq!(run_list(tmp.path()), 0);
    }

    #[test]
    fn run_ack_validates_and_handles_local_and_remote() {
        let tmp = TempDir::new().unwrap();
        write_hosts(
            tmp.path(),
            json!([
                { "name": "local", "ssh": null },
                { "name": "mini", "ssh": "fleet-mini" }
            ]),
        );

        let mut ops = MockOps::new();
        // Invalid job_id / id / unknown host -> 2
        assert_eq!(run_ack_with(tmp.path(), "bad-id", "step1", &mut ops), 2);
        assert_eq!(
            run_ack_with(tmp.path(), "20261214-120000-local-abcd", "bad!id", &mut ops),
            2
        );
        assert_eq!(
            run_ack_with(tmp.path(), "20261214-120000-unknown-abcd", "step1", &mut ops),
            2
        );

        // Local host: alive pid + matching human-request.json -> 0 and writes human-ack-<id>
        let job_id = "20261214-120000-local-abcd";
        let job_dir = runtime_dir(tmp.path()).join(job_id);
        fs::create_dir_all(&job_dir).unwrap();
        fs::write(job_dir.join("executor.pid"), format!("{}\n", std::process::id())).unwrap();
        fs::write(
            job_dir.join("human-request.json"),
            r#"{"id":"step1","text":"tap allow","timeoutSecs":60}"#,
        )
        .unwrap();
        assert_eq!(run_ack_with(tmp.path(), job_id, "step1", &mut ops), 0);
        assert!(job_dir.join("human-ack-step1").exists());

        // Remote host: forwards exit codes 0, 2, 3 and maps others to 4
        let remote_job = "20261214-120000-mini-abcd";
        ops.push_ssh("fleet-mini", &format!("ack {remote_job} s1"), ok_ssh(vec![]));
        ops.push_ssh("fleet-mini", &format!("ack {remote_job} s1"), exit_ssh(2, "denied"));
        ops.push_ssh("fleet-mini", &format!("ack {remote_job} s1"), exit_ssh(3, "policy"));
        ops.push_ssh("fleet-mini", &format!("ack {remote_job} s1"), exit_ssh(255, "conn"));
        assert_eq!(run_ack_with(tmp.path(), remote_job, "s1", &mut ops), 0);
        assert_eq!(run_ack_with(tmp.path(), remote_job, "s1", &mut ops), 2);
        assert_eq!(run_ack_with(tmp.path(), remote_job, "s1", &mut ops), 3);
        assert_eq!(run_ack_with(tmp.path(), remote_job, "s1", &mut ops), 4);
    }

    #[test]
    fn env_parsing_and_syntax_validation_reject_invalid_inputs() {
        let _g = ENV_LOCK.lock().unwrap();
        let keys = [
            "FLEET_MIN_AVAIL_GB",
            "FLEET_MAX_LOAD",
            "FLEET_WAIT_SECS",
            "FLEET_JOB_TIMEOUT_SECS",
            "FLEET_EXPECT_REF",
            "FLEET_HOSTS",
            "FLEET_HOST",
            "MIDSCENE_NO_OPEN",
        ];
        let prev: Vec<_> = keys.iter().map(|k| (*k, std::env::var_os(k))).collect();
        for k in &keys {
            std::env::remove_var(k);
        }

        std::env::set_var("FLEET_MAX_LOAD", "bad");
        assert!(DispatchEnv::from_env().is_err());
        std::env::remove_var("FLEET_MAX_LOAD");

        std::env::set_var("FLEET_HOSTS", "a");
        std::env::set_var("FLEET_HOST", "b");
        assert!(DispatchEnv::from_env().is_err());
        std::env::remove_var("FLEET_HOSTS");
        std::env::remove_var("FLEET_HOST");

        std::env::set_var("FLEET_JOB_TIMEOUT_SECS", "12x");
        assert!(DispatchEnv::from_env().is_err());
        std::env::remove_var("FLEET_JOB_TIMEOUT_SECS");

        std::env::set_var("FLEET_MAX_LOAD", "2.5x");
        std::env::set_var("FLEET_MIN_AVAIL_GB", "8");
        std::env::set_var("FLEET_WAIT_SECS", "120");
        std::env::set_var("MIDSCENE_NO_OPEN", "1");
        let parsed = DispatchEnv::from_env().unwrap();
        assert_eq!(parsed.min_avail_gb, 8.0);
        assert_eq!(parsed.max_load, Some(MaxLoadLimit::Multiplier(2.5)));
        assert_eq!(parsed.wait_secs, 120);
        assert!(parsed.no_open);

        for (k, v) in prev {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }

        let tmp = TempDir::new().unwrap();
        write_hosts(tmp.path(), json!([{ "name": "local", "ssh": null }]));
        let mut ops = MockOps::new();
        let env = base_env();

        assert_eq!(
            run_dispatch_with(tmp.path(), "BadTask", &[], &env, false, &mut ops),
            2
        );
        assert_eq!(
            run_dispatch_with(
                tmp.path(),
                "t1",
                &["a=with space".into()],
                &env,
                false,
                &mut ops
            ),
            2
        );
        assert_eq!(
            run_dispatch_with(tmp.path(), "t1", &["".into()], &env, false, &mut ops),
            2
        );
        assert_eq!(
            run_dispatch_with(tmp.path(), "t1", &["badpair".into()], &env, false, &mut ops),
            2
        );

        let mut bad_hosts_env = base_env();
        bad_hosts_env.hosts_filter = Some(vec!["ghost".into()]);
        assert_eq!(
            run_dispatch_with(tmp.path(), "t1", &[], &bad_hosts_env, false, &mut ops),
            2
        );
    }

    #[test]
    fn choose_host_handles_typo_expect_ref_retry_and_forced_host() {
        let tmp = TempDir::new().unwrap();
        write_hosts(tmp.path(), json!([{ "name": "local", "ssh": null }]));

        // All hosts say no-task -> immediate exit 3 without sleeping
        let mut ops = MockOps::new();
        ops.local_probe = Some(json!({
            "enabled": true,
            "availGB": 16.0,
            "load1": 1.0,
            "cores": 4,
            "busy": [],
            "slotsFree": 1,
            "tasks": {}
        }));
        assert_eq!(
            run_dispatch_with(tmp.path(), "missing-task", &[], &base_env(), false, &mut ops),
            3
        );
        assert!(ops.sleeps.is_empty());

        // FLEET_EXPECT_REF when task has no capability -> exit 2
        let mut ops2 = MockOps::new();
        ops2.local_probe = Some(ok_probe_for("test", None, None));
        let mut exp_env = base_env();
        exp_env.expect_ref = Some("main".into());
        assert_eq!(
            run_dispatch_with(tmp.path(), "t1", &[], &exp_env, false, &mut ops2),
            2
        );

        // Retry then timeout -> sleeps 30s and exits 3
        let mut ops3 = MockOps::new();
        ops3.local_probe = Some(json!({
            "enabled": true,
            "availGB": 16.0,
            "load1": 1.0,
            "cores": 4,
            "busy": [],
            "slotsFree": 0,
            "tasks": { "t1": { "class": "test" } }
        }));
        let mut short_wait = base_env();
        short_wait.wait_secs = 15;
        assert_eq!(
            run_dispatch_with(tmp.path(), "t1", &[], &short_wait, false, &mut ops3),
            3
        );
        assert_eq!(ops3.sleeps, vec![Duration::from_secs(30)]);

        // Forced host skips load/slot/policy checks, still checks FLEET_EXPECT_REF
        let mut ops4 = MockOps::new();
        ops4.local_probe = Some(json!({
            "enabled": true,
            "availGB": 0.1,
            "load1": 999.0,
            "cores": 1,
            "busy": ["ios"],
            "slotsFree": 0,
            "installed": { "ios": { "ref": "other" } },
            "tasks": { "t1": { "class": "test", "capability": "ios" } }
        }));
        let mut forced_env = base_env();
        forced_env.forced_host = Some("local".into());
        forced_env.expect_ref = Some("main".into());
        assert_eq!(
            run_dispatch_with(tmp.path(), "t1", &[], &forced_env, false, &mut ops4),
            3
        );

        // Forced host matching ref proceeds even with slotsFree=0 and high load
        ops4.local_probe = Some(json!({
            "enabled": true,
            "availGB": 0.1,
            "load1": 999.0,
            "cores": 1,
            "busy": ["ios"],
            "slotsFree": 0,
            "installed": { "ios": { "ref": "main" } },
            "tasks": { "t1": { "class": "test", "capability": "ios" } }
        }));
        ops4.fixed_job_id = Some("20261214-120000-local-0001".into());
        ops4.local_exec_handler = Some(Box::new(|root, _caller, job_id, _task, _pairs| {
            let jdir = runtime_dir(root).join(job_id);
            fs::create_dir_all(&jdir).unwrap();
            fs::write(jdir.join("result.json"), r#"{"jobId":"x","exitCode":0}"#).unwrap();
            0
        }));
        assert_eq!(
            run_dispatch_with(tmp.path(), "t1", &[], &forced_env, false, &mut ops4),
            0
        );
    }

    #[test]
    fn remote_caller_code_push_poll_human_fetch_and_report_open() {
        let tmp = TempDir::new().unwrap();
        write_hosts(
            tmp.path(),
            json!([{ "name": "mini", "ssh": "fleet-mini" }]),
        );
        fs::create_dir_all(scripts_dir(tmp.path())).unwrap();
        fs::write(scripts_dir(tmp.path()).join("smoke.mjs"), "console.log(1);\n").unwrap();

        let job_id = "20261214-120000-mini-cafe";

        // Prepare fetch archive containing result.json and report.html
        let archive_src = TempDir::new().unwrap();
        fs::create_dir_all(archive_src.path().join("midscene")).unwrap();
        fs::write(
            archive_src.path().join("midscene/report.html"),
            "<html>ok</html>",
        )
        .unwrap();
        fs::write(
            archive_src.path().join("result.json"),
            json!({
                "jobId": job_id,
                "exitCode": 0,
                "report": "midscene/report.html"
            })
            .to_string(),
        )
        .unwrap();
        let fetch_tgz = pack_dir_tar_gz(archive_src.path()).unwrap();

        let mut ops = MockOps::new();
        ops.fixed_job_id = Some(job_id.to_string());
        ops.push_ssh(
            "fleet-mini",
            "probe",
            ok_ssh(serde_json::to_vec(&ok_probe_for("caller-code", None, None)).unwrap()),
        );
        ops.push_ssh("fleet-mini", "push", ok_ssh(vec![]));
        ops.push_ssh(
            "fleet-mini",
            &format!("run {job_id} t1 script=smoke.mjs"),
            ok_ssh(format!("started {job_id}\n").into_bytes()),
        );
        ops.push_ssh(
            "fleet-mini",
            &format!("status {job_id}"),
            ok_ssh(
                json!({ "state": "running", "elapsedSecs": 2, "step": "recipe[ios]: begin" })
                    .to_string()
                    .into_bytes(),
            ),
        );
        ops.push_ssh(
            "fleet-mini",
            &format!("status {job_id}"),
            ok_ssh(
                json!({ "state": "waiting-human", "id": "h1", "text": "scan qr", "elapsedSecs": 5 })
                    .to_string()
                    .into_bytes(),
            ),
        );
        ops.push_ssh(
            "fleet-mini",
            &format!("status {job_id}"),
            ok_ssh(json!({ "jobId": job_id, "exitCode": 0 }).to_string().into_bytes()),
        );
        ops.push_ssh("fleet-mini", &format!("fetch {job_id}"), ok_ssh(fetch_tgz));

        let mut env = base_env();
        env.no_open = false;

        let rc = run_dispatch_with(
            tmp.path(),
            "t1",
            &["script=smoke.mjs".into()],
            &env,
            false,
            &mut ops,
        );
        assert_eq!(rc, 0);
        assert_eq!(ops.sleeps, vec![Duration::from_secs(5), Duration::from_secs(5)]);
        assert_eq!(
            ops.opened_reports,
            vec![runtime_dir(tmp.path()).join(job_id).join("midscene/report.html")]
        );
        // Verify push received a non-empty tar.gz
        let push_call = ops
            .ssh_calls
            .iter()
            .find(|(_, c, _)| c == "push")
            .expect("push must be called");
        assert!(!push_call.2.as_ref().unwrap().is_empty());
    }

    #[test]
    fn remote_poll_timeout_sends_cancel_and_returns_4() {
        let tmp = TempDir::new().unwrap();
        write_hosts(
            tmp.path(),
            json!([{ "name": "mini", "ssh": "fleet-mini" }]),
        );
        let job_id = "20261214-120000-mini-beef";

        let mut ops = MockOps::new();
        ops.fixed_job_id = Some(job_id.to_string());
        ops.push_ssh(
            "fleet-mini",
            "probe",
            ok_ssh(serde_json::to_vec(&ok_probe_for("test", None, None)).unwrap()),
        );
        ops.push_ssh(
            "fleet-mini",
            &format!("run {job_id} t1"),
            ok_ssh(format!("started {job_id}\n").into_bytes()),
        );
        ops.push_ssh(
            "fleet-mini",
            &format!("status {job_id}"),
            ok_ssh(
                json!({ "state": "running", "elapsedSecs": 1, "step": "working" })
                    .to_string()
                    .into_bytes(),
            ),
        );
        ops.push_ssh(
            "fleet-mini",
            &format!("status {job_id}"),
            ok_ssh(
                json!({ "state": "running", "elapsedSecs": 6, "step": "working" })
                    .to_string()
                    .into_bytes(),
            ),
        );
        ops.push_ssh("fleet-mini", &format!("cancel {job_id}"), ok_ssh(vec![]));

        let mut env = base_env();
        env.job_timeout_secs = Some(5);

        let rc = run_dispatch_with(tmp.path(), "t1", &[], &env, false, &mut ops);
        assert_eq!(rc, 4);
        assert!(ops
            .ssh_calls
            .iter()
            .any(|(_, c, _)| c == &format!("cancel {job_id}")));
    }

    #[test]
    fn remote_gate_exit_codes_and_result_fault_and_fail() {
        let tmp = TempDir::new().unwrap();
        write_hosts(
            tmp.path(),
            json!([{ "name": "mini", "ssh": "fleet-mini" }]),
        );
        let job_id = "20261214-120000-mini-dead";

        // run rejected with 3 (policy) -> returns 3
        let mut ops = MockOps::new();
        ops.fixed_job_id = Some(job_id.to_string());
        ops.push_ssh(
            "fleet-mini",
            "probe",
            ok_ssh(serde_json::to_vec(&ok_probe_for("test", None, None)).unwrap()),
        );
        ops.push_ssh(
            "fleet-mini",
            &format!("run {job_id} t1"),
            exit_ssh(3, "gate: policy: denied"),
        );
        assert_eq!(
            run_dispatch_with(tmp.path(), "t1", &[], &base_env(), false, &mut ops),
            3
        );

        // process_result: fail (exitCode 1), fault, cancelled, traversal report ignored
        let mut ops_res = MockOps::new();
        let j1 = "job-fail";
        fs::create_dir_all(runtime_dir(tmp.path()).join(j1)).unwrap();
        fs::write(
            runtime_dir(tmp.path()).join(j1).join("result.json"),
            r#"{"jobId":"job-fail","exitCode":2,"report":"../escape.html"}"#,
        )
        .unwrap();
        assert_eq!(process_result(tmp.path(), j1, false, &mut ops_res), 1);
        assert!(ops_res.opened_reports.is_empty());

        let j2 = "job-fault";
        fs::create_dir_all(runtime_dir(tmp.path()).join(j2)).unwrap();
        fs::write(
            runtime_dir(tmp.path()).join(j2).join("result.json"),
            r#"{"jobId":"job-fault","exitCode":0,"fault":"wda crashed"}"#,
        )
        .unwrap();
        assert_eq!(process_result(tmp.path(), j2, true, &mut ops_res), 4);
    }

    #[test]
    fn remote_poll_signal_sends_cancel_and_returns_130() {
        let _sg = SIGNAL_TEST_LOCK.lock().unwrap();
        let tmp = TempDir::new().unwrap();
        write_hosts(
            tmp.path(),
            json!([{ "name": "mini", "ssh": "fleet-mini" }]),
        );
        let job_id = "20261214-120000-mini-sig1";

        let mut ops = MockOps::new();
        ops.fixed_job_id = Some(job_id.to_string());
        ops.check_global_signal = true;
        ops.push_ssh(
            "fleet-mini",
            "probe",
            ok_ssh(serde_json::to_vec(&ok_probe_for("test", None, None)).unwrap()),
        );
        ops.push_ssh(
            "fleet-mini",
            &format!("run {job_id} t1"),
            ok_ssh(format!("started {job_id}\n").into_bytes()),
        );
        ops.push_ssh(
            "fleet-mini",
            &format!("status {job_id}"),
            ok_ssh(
                json!({ "state": "running", "elapsedSecs": 1, "step": "working" })
                    .to_string()
                    .into_bytes(),
            ),
        );
        ops.push_ssh("fleet-mini", &format!("cancel {job_id}"), ok_ssh(vec![]));
        ops.on_sleep = Some(Box::new(|| {
            handle_dispatch_signal(libc::SIGINT);
        }));

        let rc = run_dispatch_with(tmp.path(), "t1", &[], &base_env(), false, &mut ops);
        assert_eq!(rc, 130);
        assert_eq!(ops.sleeps, vec![Duration::from_secs(5)]);
        assert!(ops
            .ssh_calls
            .iter()
            .any(|(a, c, _)| a == "fleet-mini" && c == &format!("cancel {job_id}")));
        assert_eq!(
            ops.ssh_calls
                .iter()
                .filter(|(_, c, _)| c == &format!("status {job_id}"))
                .count(),
            1
        );
        assert!(!is_dispatch_signaled());
    }

    #[test]
    fn dispatch_signal_guard_handles_signal_and_interrupts_sleep() {
        let _sg = SIGNAL_TEST_LOCK.lock().unwrap();
        let guard = DispatchSignalGuard::install();
        assert!(!is_dispatch_signaled());

        handle_dispatch_signal(libc::SIGTERM);
        assert!(is_dispatch_signaled());

        DISPATCH_SIGNALED.store(false, Ordering::SeqCst);
        let setter = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(30));
            handle_dispatch_signal(libc::SIGINT);
        });
        let started = Instant::now();
        let interrupted = RealOps.sleep_interruptible(Duration::from_secs(5));
        let elapsed = started.elapsed();
        setter.join().unwrap();

        assert!(interrupted);
        assert!(
            elapsed < Duration::from_secs(2),
            "sleep_interruptible took too long: {elapsed:?}"
        );
        drop(guard);
        assert!(!is_dispatch_signaled());
    }

    #[test]
    fn local_subprocess_writes_executor_pid_and_emits_waiting_human() {
        let tmp = TempDir::new().unwrap();
        write_hosts(tmp.path(), json!([{ "name": "local", "ssh": null }]));

        let fake_exe = tmp.path().join("fake-fleet.sh");
        fs::write(
            &fake_exe,
            r#"#!/bin/sh
set -eu
root="$2"
job_id="$6"
job_dir="$root/runtime/$job_id"
printf '%s\n' "$@" > "$job_dir/recorded-args.txt"
printf 'recipe[ios]: wait human\n' > "$job_dir/job.log"
printf '{"id":"step1","text":"tap allow","timeoutSecs":30}\n' > "$job_dir/human-request.json"
i=0
while [ ! -f "$job_dir/human-ack-step1" ] && [ "$i" -lt 200 ]; do
  sleep 0.05
  i=$((i + 1))
done
if [ -f "$job_dir/human-ack-step1" ]; then
  printf '{"jobId":"%s","exitCode":0}\n' "$job_id" > "$job_dir/result.json"
else
  printf '{"jobId":"%s","exitCode":1,"fault":"ack timeout"}\n' "$job_id" > "$job_dir/result.json"
fi
"#,
        )
        .unwrap();
        fs::set_permissions(&fake_exe, fs::Permissions::from_mode(0o755)).unwrap();

        let job_id = "20261214-120000-local-a123";
        let job_dir = runtime_dir(tmp.path()).join(job_id);
        let root_for_acker = tmp.path().to_path_buf();
        let job_dir_for_acker = job_dir.clone();

        let acker = std::thread::spawn(move || {
            for _ in 0..100 {
                if job_dir_for_acker.join("executor.pid").is_file()
                    && job_dir_for_acker.join("human-request.json").is_file()
                {
                    let st = read_running_status(&job_dir_for_acker, job_id);
                    if st.get("state").and_then(Value::as_str) == Some("waiting-human") {
                        // Allow parent's 200ms poll loop to observe waiting-human before acking
                        std::thread::sleep(Duration::from_millis(450));
                        return run_ack(&root_for_acker, job_id, "step1");
                    }
                }
                std::thread::sleep(Duration::from_millis(30));
            }
            -1
        });

        let mut err_buf = Vec::new();
        let res = execute_local_subprocess_with_io(
            tmp.path(),
            job_id,
            "t1",
            &["k=v".into()],
            Some(&fake_exe),
            &|| false,
            &mut err_buf,
        );
        assert_eq!(res, Ok(()));
        assert_eq!(acker.join().unwrap(), 0);
        assert!(read_pid_file(&job_dir.join("executor.pid")).is_some());

        let args_txt = fs::read_to_string(job_dir.join("recorded-args.txt")).unwrap();
        let recorded: Vec<&str> = args_txt.lines().collect();
        assert_eq!(
            recorded,
            vec![
                "--root",
                &tmp.path().to_string_lossy(),
                "execute",
                "--caller",
                "local",
                job_id,
                "t1",
                "k=v",
            ]
        );

        let err_str = String::from_utf8_lossy(&err_buf);
        assert!(
            err_str.contains(&format!(
                "dispatch: job {job_id} needs human: tap allow (ack: fleet ack {job_id} step1)"
            )),
            "missing waiting-human prompt in stderr: {err_str}"
        );

        let mut ops = MockOps::new();
        assert_eq!(process_result(tmp.path(), job_id, true, &mut ops), 0);
    }

    #[test]
    fn local_subprocess_signal_cancels_child_and_returns_130() {
        let tmp = TempDir::new().unwrap();
        write_hosts(tmp.path(), json!([{ "name": "local", "ssh": null }]));

        let fake_exe = tmp.path().join("fake-fleet-cancel.sh");
        fs::write(
            &fake_exe,
            r#"#!/bin/sh
root="$2"
job_id="$6"
job_dir="$root/runtime/$job_id"
trap 'printf "{\"jobId\":\"%s\",\"exitCode\":143,\"cancelled\":true}\n" "$job_id" > "$job_dir/result.json"; exit 143' TERM
i=0
while [ "$i" -lt 100 ]; do
  sleep 0.1
  i=$((i + 1))
done
"#,
        )
        .unwrap();
        fs::set_permissions(&fake_exe, fs::Permissions::from_mode(0o755)).unwrap();

        let job_id = "20261214-120000-local-c130";
        let job_dir = runtime_dir(tmp.path()).join(job_id);
        let signaled = Arc::new(AtomicBool::new(false));
        let signaled_setter = Arc::clone(&signaled);
        let job_dir_wait = job_dir.clone();
        let trigger = std::thread::spawn(move || {
            for _ in 0..100 {
                if job_dir_wait.join("executor.pid").is_file() {
                    std::thread::sleep(Duration::from_millis(50));
                    signaled_setter.store(true, Ordering::SeqCst);
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });

        let mut err_buf = Vec::new();
        let res = execute_local_subprocess_with_io(
            tmp.path(),
            job_id,
            "t1",
            &[],
            Some(&fake_exe),
            &|| signaled.load(Ordering::SeqCst),
            &mut err_buf,
        );
        trigger.join().unwrap();

        assert_eq!(res, Err(130));
        let result_val: Value = serde_json::from_str(
            &fs::read_to_string(job_dir.join("result.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(result_val["cancelled"], true);
    }
}
