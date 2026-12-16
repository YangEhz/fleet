// INPUT: root, caller, job_id, task_name, pairs; fleet/{local.json,tasks.json}, env.sh, scripts/, WDA-DD/Build/Products/*.xctestrun, xcrun/xcodebuild/adb/emulator, crate::{config, runtime}
// OUTPUT: pub fn run_execute(root: &Path, caller: &str, job_id: &str, task_name: &str, pairs: &[String]) -> i32; pub fn run_cancel(root: &Path, job_id: &str) -> i32
// POS: fleet 执行端与取消逻辑（完整生命周期、设备准备、recordCap 看门狗、装机记录与进程组强杀收尾）

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use chrono::{SecondsFormat, Utc};
use serde_json::{json, Map, Value};

use crate::config::{
    bind_params, check_policy, load_tasks, parse_gate_command, parse_recipe_output, parse_refspec,
    validate_report_relpath, GateError, LocalConfig, RecordCapSpec, RefSpec, TaskDef, TaskRegistry,
    VALID_CAPABILITIES,
};
use crate::runtime::{
    acquire_all_locks, acquire_slot, fleet_dir, is_pid_alive, read_pid_file, release_device_lock,
    release_slot, runtime_dir, scripts_dir, write_json_atomic, LockGuard, SlotGuard,
};

const WDA_WAIT_SECS: u64 = 120;
const ANDROID_BOOT_WAIT_SECS: u64 = 180;
const DEVICE_CMD_TIMEOUT_SECS: u64 = 300;
const RECORD_CAP_STOP_TIMEOUT_SECS: u64 = 10;
const CANCEL_WAIT_SECS: u64 = 15;
const DEVICE_CONTEXT_KEYS: [&str; 4] = [
    "FLEET_DEVICE_KIND",
    "FLEET_ANDROID_SERIAL",
    "FLEET_IOS_UDID",
    "FLEET_IOS_WDA_PORT",
];

// ---------- 信号处理（refcount 保护并发测试） ----------

static CANCEL_SIGNALED: AtomicBool = AtomicBool::new(false);
static SIGNAL_STATE: Mutex<Option<SavedSignalHandlers>> = Mutex::new(None);

struct SavedSignalHandlers {
    refcount: usize,
    prev_term: libc::sigaction,
    prev_int: libc::sigaction,
    prev_hup: libc::sigaction,
}

extern "C" fn handle_cancel_signal(_sig: libc::c_int) {
    CANCEL_SIGNALED.store(true, Ordering::SeqCst);
}

struct SignalGuard;

impl SignalGuard {
    fn install() -> Self {
        let mut guard = SIGNAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref mut saved) = *guard {
            saved.refcount += 1;
        } else {
            CANCEL_SIGNALED.store(false, Ordering::SeqCst);
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = handle_cancel_signal as *const () as usize;
                libc::sigemptyset(&mut sa.sa_mask);
                sa.sa_flags = libc::SA_RESTART;

                let mut prev_term: libc::sigaction = std::mem::zeroed();
                let mut prev_int: libc::sigaction = std::mem::zeroed();
                let mut prev_hup: libc::sigaction = std::mem::zeroed();
                libc::sigaction(libc::SIGTERM, &sa, &mut prev_term);
                libc::sigaction(libc::SIGINT, &sa, &mut prev_int);
                libc::sigaction(libc::SIGHUP, &sa, &mut prev_hup);

                *guard = Some(SavedSignalHandlers {
                    refcount: 1,
                    prev_term,
                    prev_int,
                    prev_hup,
                });
            }
        }
        Self
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        let mut guard = SIGNAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut saved) = guard.take() {
            if saved.refcount > 1 {
                saved.refcount -= 1;
                *guard = Some(saved);
            } else {
                unsafe {
                    libc::sigaction(libc::SIGTERM, &saved.prev_term, std::ptr::null_mut());
                    libc::sigaction(libc::SIGINT, &saved.prev_int, std::ptr::null_mut());
                    libc::sigaction(libc::SIGHUP, &saved.prev_hup, std::ptr::null_mut());
                }
                CANCEL_SIGNALED.store(false, Ordering::SeqCst);
            }
        }
    }
}

fn is_cancelled() -> bool {
    CANCEL_SIGNALED.load(Ordering::SeqCst)
}

// ---------- 通用辅助 ----------

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn absolutize(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn kill_pid(pid: i32, sig: i32, group: bool) {
    if pid <= 1 {
        return;
    }
    let target = if group { -pid } else { pid };
    unsafe {
        libc::kill(target as libc::pid_t, sig);
    }
}

fn signal_name(sig: i32) -> String {
    match sig {
        libc::SIGHUP => "SIGHUP".to_string(),
        libc::SIGINT => "SIGINT".to_string(),
        libc::SIGQUIT => "SIGQUIT".to_string(),
        libc::SIGILL => "SIGILL".to_string(),
        libc::SIGABRT => "SIGABRT".to_string(),
        libc::SIGFPE => "SIGFPE".to_string(),
        libc::SIGKILL => "SIGKILL".to_string(),
        libc::SIGSEGV => "SIGSEGV".to_string(),
        libc::SIGPIPE => "SIGPIPE".to_string(),
        libc::SIGALRM => "SIGALRM".to_string(),
        libc::SIGTERM => "SIGTERM".to_string(),
        libc::SIGBUS => "SIGBUS".to_string(),
        libc::SIGUSR1 => "SIGUSR1".to_string(),
        libc::SIGUSR2 => "SIGUSR2".to_string(),
        other => format!("SIG{other}"),
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(cstr) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(cstr.as_ptr(), libc::X_OK) == 0 }
}

fn resolve_command_in_path(cmd0: &str, root: &Path, path_env: &str) -> Option<PathBuf> {
    if cmd0.contains('/') {
        let p = if Path::new(cmd0).is_absolute() {
            PathBuf::from(cmd0)
        } else {
            root.join(cmd0)
        };
        return is_executable_file(&p).then_some(p);
    }
    for dir in path_env.split(':') {
        if dir.is_empty() {
            continue;
        }
        let cand = Path::new(dir).join(cmd0);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn prepend_path(prepend: &[String], existing: Option<&str>) -> String {
    let mut parts: Vec<String> = prepend.iter().filter(|s| !s.is_empty()).cloned().collect();
    if let Some(orig) = existing {
        if !orig.is_empty() {
            parts.push(orig.to_string());
        }
    }
    parts.join(":")
}

fn build_env_map(
    task: &TaskDef,
    local: &LocalConfig,
    job_dir: &Path,
    path_env: &str,
) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = std::env::vars().collect();
    for k in [
        "FLEET_IOS_UDID",
        "FLEET_IOS_WDA_PORT",
        "FLEET_ANDROID_SERIAL",
        "FLEET_DEVICE_KIND",
        "FLEET_JOB_DIR",
        "MIDSCENE_RUN_DIR",
    ] {
        env.remove(k);
    }
    env.insert("PATH".to_string(), path_env.to_string());
    env.insert(
        "FLEET_ARTIFACTS_DIR".to_string(),
        job_dir.join("artifacts").to_string_lossy().into_owned(),
    );
    env.insert(
        "FLEET_JOB_DIR".to_string(),
        job_dir.to_string_lossy().into_owned(),
    );

    if let Some(cap) = task.capability.as_deref() {
        let kind = if cap.ends_with("-device") {
            "real"
        } else {
            "simulator"
        };
        env.insert("FLEET_DEVICE_KIND".to_string(), kind.to_string());
        match cap {
            "ios" => {
                if let Some(ios) = &local.ios {
                    env.insert("FLEET_IOS_UDID".to_string(), ios.udid.clone());
                    env.insert(
                        "FLEET_IOS_WDA_PORT".to_string(),
                        ios.wda_port.unwrap_or(8100).to_string(),
                    );
                }
            }
            "ios-device" => {
                if let Some(ios_dev) = &local.ios_device {
                    env.insert("FLEET_IOS_UDID".to_string(), ios_dev.udid.clone());
                    if let Some(port) = ios_dev.wda_port {
                        env.insert("FLEET_IOS_WDA_PORT".to_string(), port.to_string());
                    }
                }
            }
            "android" => {
                if let Some(and) = &local.android {
                    env.insert("FLEET_ANDROID_SERIAL".to_string(), and.serial.clone());
                }
            }
            "android-device" => {
                if let Some(and_dev) = &local.android_device {
                    env.insert("FLEET_ANDROID_SERIAL".to_string(), and_dev.serial.clone());
                }
            }
            _ => {}
        }
    }

    if task.class == "caller-code" {
        env.insert(
            "MIDSCENE_RUN_DIR".to_string(),
            job_dir.join("midscene_run").to_string_lossy().into_owned(),
        );
    }

    env
}

// ---------- 配置与参数自检 ----------

fn read_local_config(root: &Path) -> Result<LocalConfig, String> {
    let text = fs::read_to_string(fleet_dir(root).join("local.json"))
        .map_err(|e| format!("cannot read local.json: {e}"))?;
    serde_json::from_str::<LocalConfig>(&text).map_err(|e| format!("invalid local.json: {e}"))
}

fn read_tasks_registry(root: &Path) -> Result<TaskRegistry, String> {
    let path = fleet_dir(root).join("tasks.json");
    match fs::read_to_string(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(TaskRegistry::new()),
        Err(e) => Err(format!("tasks.json invalid: {e}")),
        Ok(text) => {
            let val: Value =
                serde_json::from_str(&text).map_err(|e| format!("tasks.json invalid: {e}"))?;
            load_tasks(&val).map_err(|e| format!("tasks.json invalid: {e}"))
        }
    }
}

fn validate_local_for_task(task: &TaskDef, local: &LocalConfig) -> Result<usize, String> {
    let max = local.policy.max_concurrent.unwrap_or(1);
    if !(1..=16).contains(&max) {
        return Err("policy.maxConcurrent must be an integer from 1 to 16".to_string());
    }
    match task.capability.as_deref() {
        Some("ios") => {
            if local.ios.as_ref().map_or(true, |c| c.udid.is_empty()) {
                return Err("local.json lacks ios.udid".to_string());
            }
        }
        Some("android") => {
            if local.android.as_ref().map_or(true, |c| c.serial.is_empty()) {
                return Err("local.json lacks android.serial".to_string());
            }
        }
        Some("ios-device") => {
            if local
                .ios_device
                .as_ref()
                .map_or(true, |c| c.udid.is_empty())
            {
                return Err("local.json lacks iosDevice.udid".to_string());
            }
        }
        Some("android-device") => {
            if local
                .android_device
                .as_ref()
                .map_or(true, |c| c.serial.is_empty())
            {
                return Err("local.json lacks androidDevice.serial".to_string());
            }
        }
        _ => {}
    }
    Ok(max as usize)
}

fn is_script_file(scripts: &Path, value: &str) -> bool {
    if value.is_empty() || value.starts_with('.') || value.contains('/') || value.contains('\\') {
        return false;
    }
    let joined = absolutize(&scripts.join(value));
    let base = absolutize(scripts);
    if !joined.starts_with(&base) || joined == base {
        return false;
    }
    fs::metadata(&joined).map_or(false, |m| m.is_file())
}

fn check_caller_code(root: &Path, task: &TaskDef, pairs: &[String]) -> Result<(), String> {
    if task.class != "caller-code" {
        return Ok(());
    }
    if !root.join("env.sh").exists() {
        return Err("env.sh not found in the runtime root".to_string());
    }
    let scripts = scripts_dir(root);
    for (name, spec) in &task.params {
        if spec.file.as_deref() != Some("scripts") {
            continue;
        }
        let prefix = format!("{name}=");
        for pair in pairs.iter().filter(|p| p.starts_with(&prefix)) {
            let value = &pair[prefix.len()..];
            let files: Vec<String> = if spec.validator.as_deref() == Some("refspec") {
                match parse_refspec(value).map_err(|e| e.message)? {
                    RefSpec::Map {
                        bundles: Some(bundles),
                        ..
                    } => bundles.into_iter().map(|(_, b)| b).collect(),
                    _ => Vec::new(),
                }
            } else {
                vec![value.to_string()]
            };
            for f in files {
                if !is_script_file(&scripts, &f) {
                    return Err(format!("param {name}: not a file under scripts/"));
                }
            }
        }
    }
    Ok(())
}

// ---------- 设备准备 ----------

fn run_device_cmd(
    program: &str,
    args: &[&str],
    root: &Path,
    path_env: &str,
) -> Result<String, String> {
    let bin = resolve_command_in_path(program, root, path_env)
        .unwrap_or_else(|| PathBuf::from(program));
    let mut cmd = Command::new(&bin);
    cmd.args(args)
        .env("PATH", path_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{program} {}: {e}", args.first().copied().unwrap_or("")))?;
    let pid = child.id() as i32;
    let deadline = Instant::now() + Duration::from_secs(DEVICE_CMD_TIMEOUT_SECS);
    loop {
        if is_cancelled() {
            kill_pid(pid, libc::SIGKILL, true);
            let _ = child.wait();
            return Err("cancelled during device preparation".to_string());
        }
        match child.try_wait() {
            Ok(Some(_)) => {
                let output = child
                    .wait_with_output()
                    .map_err(|e| format!("{program} wait failed: {e}"))?;
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    return Err(format!(
                        "{program} {} exited with {}: {}",
                        args.first().copied().unwrap_or(""),
                        output.status.code().unwrap_or(-1),
                        stderr.trim()
                    ));
                }
                return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_pid(pid, libc::SIGKILL, true);
                    let _ = child.wait();
                    return Err(format!(
                        "{program} {} timed out after {DEVICE_CMD_TIMEOUT_SECS}s",
                        args.first().copied().unwrap_or("")
                    ));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                kill_pid(pid, libc::SIGKILL, true);
                let _ = child.wait();
                return Err(format!("{program} wait failed: {e}"));
            }
        }
    }
}

fn wda_up(port: u16) -> bool {
    let url = format!("http://127.0.0.1:{port}/status");
    ureq::get(&url)
        .timeout(Duration::from_secs(2))
        .call()
        .is_ok()
}

fn find_xctestrun(root: &Path) -> Result<PathBuf, String> {
    let dir = root.join("WDA-DD").join("Build").join("Products");
    let mut found = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".xctestrun") {
                found.push(name);
            }
        }
    }
    found.sort();
    found
        .into_iter()
        .next()
        .map(|name| dir.join(name))
        .ok_or_else(|| format!("no .xctestrun under {}", dir.display()))
}

fn boot_simulator(udid: &str, root: &Path, path_env: &str) -> Result<(), String> {
    let booted = run_device_cmd("xcrun", &["simctl", "list", "devices", "booted"], root, path_env)?;
    if booted.contains(udid) {
        return Ok(());
    }
    run_device_cmd("xcrun", &["simctl", "boot", udid], root, path_env)?;
    run_device_cmd("xcrun", &["simctl", "bootstatus", udid], root, path_env)?;
    Ok(())
}

fn spawn_wda(
    root: &Path,
    udid: &str,
    port: u16,
    job_dir: &Path,
    env: &BTreeMap<String, String>,
) -> Result<Child, String> {
    let xctestrun = find_xctestrun(root)?;
    let log_out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(job_dir.join("wda.log"))
        .map_err(|e| format!("cannot open wda.log: {e}"))?;
    let log_err = log_out
        .try_clone()
        .map_err(|e| format!("cannot clone wda.log fd: {e}"))?;
    let port_str = port.to_string();
    let path_env = env.get("PATH").map(String::as_str).unwrap_or("");
    let xcodebuild = resolve_command_in_path("xcodebuild", root, path_env)
        .unwrap_or_else(|| PathBuf::from("xcodebuild"));

    let mut cmd = Command::new(&xcodebuild);
    cmd.args([
        "test-without-building",
        "-xctestrun",
        &xctestrun.to_string_lossy(),
        "-destination",
        &format!("id={udid}"),
        "-parallel-testing-enabled",
        "NO",
    ])
    .env_clear()
    .envs(env)
    .env("USE_PORT", &port_str)
    .env("TEST_RUNNER_USE_PORT", &port_str)
    .stdin(Stdio::null())
    .stdout(Stdio::from(log_out))
    .stderr(Stdio::from(log_err));

    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }
    cmd.spawn()
        .map_err(|e| format!("failed to spawn xcodebuild for WDA: {e}"))
}

fn ensure_wda(
    state: &mut ExecState,
    udid: &str,
    port: u16,
    env: &BTreeMap<String, String>,
) -> Result<(), String> {
    if wda_up(port) {
        return Ok(());
    }
    let child = spawn_wda(&state.root, udid, port, &state.job_dir, env)?;
    state.wda = Some(child);
    state.save_job();

    let deadline = Instant::now() + Duration::from_secs(WDA_WAIT_SECS);
    while Instant::now() < deadline {
        if is_cancelled() {
            return Ok(());
        }
        if wda_up(port) {
            return Ok(());
        }
        if let Some(ref mut wda) = state.wda {
            match wda.try_wait() {
                Ok(Some(_)) => return Err("xcodebuild exited before WDA answered".to_string()),
                Ok(None) => {}
                Err(e) => return Err(format!("WDA wait failed: {e}")),
            }
        }
        for _ in 0..10 {
            if is_cancelled() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
    Err(format!(
        "WDA not answering on {port} within {WDA_WAIT_SECS}s"
    ))
}

fn parse_emulator_port(serial: &str) -> Option<u16> {
    let port_str = serial.strip_prefix("emulator-")?;
    if port_str.len() != 4 || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if (5554..=5680).contains(&port) && port % 2 == 0 {
        Some(port)
    } else {
        None
    }
}

fn find_android_emulator_bin(path_env: &str) -> Option<PathBuf> {
    for dir in path_env.split(':') {
        if dir.is_empty() {
            continue;
        }
        let cand = Path::new(dir).join("emulator");
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    for var in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(sdk_dir) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            let cand = PathBuf::from(sdk_dir).join("emulator").join("emulator");
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        let cand = PathBuf::from(home)
            .join("Library")
            .join("Android")
            .join("sdk")
            .join("emulator")
            .join("emulator");
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_android_booted(serial: &str, root: &Path, path_env: &str) -> Result<bool, String> {
    if is_cancelled() {
        return Err("cancelled during device preparation".to_string());
    }
    let Ok(state_out) = run_device_cmd("adb", &["-s", serial, "get-state"], root, path_env) else {
        if is_cancelled() {
            return Err("cancelled during device preparation".to_string());
        }
        return Ok(false);
    };
    if state_out.trim() != "device" {
        return Ok(false);
    }
    let Ok(prop_out) = run_device_cmd(
        "adb",
        &["-s", serial, "shell", "getprop", "sys.boot_completed"],
        root,
        path_env,
    ) else {
        if is_cancelled() {
            return Err("cancelled during device preparation".to_string());
        }
        return Ok(false);
    };
    Ok(prop_out.trim() == "1")
}

fn boot_android_emulator(
    state: &ExecState,
    serial: &str,
    avd: &str,
    port: u16,
    env: &BTreeMap<String, String>,
) -> Result<(), String> {
    if avd.starts_with('-') || avd.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("invalid android.avd: {avd}"));
    }
    let path_env = env.get("PATH").map(String::as_str).unwrap_or("");
    let emulator_bin = find_android_emulator_bin(path_env).ok_or_else(|| {
        format!("android emulator binary not found in PATH or Android SDK for {serial} (avd: {avd})")
    })?;

    let log_out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(state.job_dir.join("android-emulator.log"))
        .map_err(|e| format!("cannot open android-emulator.log: {e}"))?;
    let log_err = log_out
        .try_clone()
        .map_err(|e| format!("cannot clone android-emulator.log fd: {e}"))?;

    let port_str = port.to_string();
    let mut cmd = Command::new(&emulator_bin);
    cmd.args([
        "-avd",
        avd,
        "-port",
        &port_str,
        "-no-window",
        "-no-audio",
        "-no-boot-anim",
        "-gpu",
        "swiftshader_indirect",
    ])
    .env_clear()
    .envs(env)
    .stdin(Stdio::null())
    .stdout(Stdio::from(log_out))
    .stderr(Stdio::from(log_err));

    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut emulator_child = Some(
        cmd.spawn()
            .map_err(|e| format!("failed to spawn android emulator: {e}"))?,
    );

    let deadline = Instant::now() + Duration::from_secs(ANDROID_BOOT_WAIT_SECS);
    while Instant::now() < deadline {
        if is_cancelled() {
            return Err("cancelled during device preparation".to_string());
        }
        if is_android_booted(serial, &state.root, path_env)? {
            return Ok(());
        }
        if let Some(ref mut child) = emulator_child {
            match child.try_wait() {
                Ok(Some(status)) => {
                    emulator_child = None;
                    if !status.success() {
                        return Err(format!(
                            "android emulator exited with {} before booting (see android-emulator.log)",
                            status.code().unwrap_or(-1)
                        ));
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    emulator_child = None;
                }
            }
        }
        for _ in 0..10 {
            if is_cancelled() {
                return Err("cancelled during device preparation".to_string());
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    Err(format!(
        "android emulator {serial} (avd: {avd}) did not finish booting within {ANDROID_BOOT_WAIT_SECS}s"
    ))
}

fn prepare_device(
    state: &mut ExecState,
    task: &TaskDef,
    local: &LocalConfig,
    env: &BTreeMap<String, String>,
) -> Result<(), String> {
    if task.device == "none" {
        return Ok(());
    }
    let cap = task.capability.as_deref().unwrap_or("");
    if cap.ends_with("-device") {
        return Err("real device preparation must be supplied by its task recipe".to_string());
    }
    let path_env = env.get("PATH").map(String::as_str).unwrap_or("");
    if cap == "ios" {
        let ios = local
            .ios
            .as_ref()
            .ok_or_else(|| "local.json lacks ios.udid".to_string())?;
        boot_simulator(&ios.udid, &state.root, path_env)?;
        if task.device == "wda" && !is_cancelled() {
            ensure_wda(state, &ios.udid, ios.wda_port.unwrap_or(8100), env)?;
        }
        return Ok(());
    }
    let android = local
        .android
        .as_ref()
        .ok_or_else(|| "local.json lacks android.serial".to_string())?;
    let serial = android.serial.as_str();
    let state_res = run_device_cmd("adb", &["-s", serial, "get-state"], &state.root, path_env);
    if let Ok(ref out) = state_res {
        if out.trim() == "device" {
            return Ok(());
        }
    }
    if is_cancelled() {
        return Err("cancelled during device preparation".to_string());
    }
    if let (Some(avd), Some(port)) = (
        android.avd.as_deref().filter(|s| !s.is_empty()),
        parse_emulator_port(serial),
    ) {
        return boot_android_emulator(state, serial, avd, port, env);
    }
    match state_res {
        Ok(_) => Err(format!("adb device {serial} is not online")),
        Err(e) => Err(e),
    }
}

// ---------- recordCap 看门狗与强杀恢复 ----------

#[derive(Debug, Clone)]
struct RecordCapSnapshot {
    argv: Vec<String>,
    seconds: u64,
    path: String,
    context: BTreeMap<String, String>,
    record_cap_fired: bool,
    record_cap_stopped_on_exit: bool,
    stop_pid: Option<i32>,
}

impl RecordCapSnapshot {
    fn from_task(task: &TaskDef, pairs: &[String], env: &BTreeMap<String, String>) -> Option<Self> {
        let cap: &RecordCapSpec = task.record_cap.as_ref()?;
        let seconds = pairs
            .iter()
            .find_map(|p| p.strip_prefix("recordCapSecs="))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(cap.default_secs);
        let serial = env
            .get("FLEET_ANDROID_SERIAL")
            .map(String::as_str)
            .unwrap_or("");
        let udid = env.get("FLEET_IOS_UDID").map(String::as_str).unwrap_or("");
        let package = cap.package.as_deref().unwrap_or("");
        let argv = cap
            .stop
            .iter()
            .map(|arg| {
                arg.replace("{{serial}}", serial)
                    .replace("{{udid}}", udid)
                    .replace("{{package}}", package)
            })
            .collect();
        let mut context = BTreeMap::new();
        for key in DEVICE_CONTEXT_KEYS {
            if let Some(val) = env.get(key) {
                if !val.is_empty() {
                    context.insert(key.to_string(), val.clone());
                }
            }
        }
        Some(Self {
            argv,
            seconds,
            path: env.get("PATH").cloned().unwrap_or_default(),
            context,
            record_cap_fired: false,
            record_cap_stopped_on_exit: false,
            stop_pid: None,
        })
    }

    fn fields_map(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("recordCapSecs".into(), json!(self.seconds));
        if self.record_cap_fired {
            m.insert("recordCapFired".into(), Value::Bool(true));
        }
        if self.record_cap_stopped_on_exit {
            m.insert("recordCapStoppedOnExit".into(), Value::Bool(true));
        }
        m
    }

    fn to_json(&self) -> Value {
        let mut ctx = Map::new();
        for (k, v) in &self.context {
            ctx.insert(k.clone(), Value::String(v.clone()));
        }
        json!({
            "argv": self.argv,
            "seconds": self.seconds,
            "path": self.path,
            "context": Value::Object(ctx),
            "fields": Value::Object(self.fields_map()),
            "stopPid": self.stop_pid,
        })
    }

    fn from_json(val: &Value) -> Result<Self, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "invalid recordCap recovery snapshot".to_string())?;
        let argv_arr = obj
            .get("argv")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or_else(|| "invalid recordCap recovery snapshot".to_string())?;
        let mut argv = Vec::with_capacity(argv_arr.len());
        for item in argv_arr {
            let s = item
                .as_str()
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .ok_or_else(|| "invalid recordCap recovery snapshot".to_string())?;
            argv.push(s.to_string());
        }
        let seconds = obj
            .get("seconds")
            .and_then(Value::as_u64)
            .filter(|&n| (1..=3600).contains(&n))
            .ok_or_else(|| "invalid recordCap recovery snapshot".to_string())?;
        let path = obj
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.contains('\0'))
            .ok_or_else(|| "invalid recordCap recovery snapshot".to_string())?
            .to_string();
        let ctx_obj = obj
            .get("context")
            .and_then(Value::as_object)
            .ok_or_else(|| "invalid recordCap recovery snapshot".to_string())?;
        let mut context = BTreeMap::new();
        for (k, v) in ctx_obj {
            if !DEVICE_CONTEXT_KEYS.contains(&k.as_str()) {
                return Err("invalid recordCap recovery snapshot".to_string());
            }
            let val = v
                .as_str()
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .ok_or_else(|| "invalid recordCap recovery snapshot".to_string())?;
            context.insert(k.clone(), val.to_string());
        }
        let stop_pid = match obj.get("stopPid") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let p = v
                    .as_i64()
                    .and_then(|n| i32::try_from(n).ok())
                    .filter(|&n| n > 1)
                    .ok_or_else(|| "invalid recordCap recovery snapshot".to_string())?;
                Some(p)
            }
        };
        let fields_obj = obj.get("fields").and_then(Value::as_object);
        let record_cap_fired = fields_obj
            .and_then(|f| f.get("recordCapFired"))
            .and_then(Value::as_bool)
            == Some(true);
        let record_cap_stopped_on_exit = fields_obj
            .and_then(|f| f.get("recordCapStoppedOnExit"))
            .and_then(Value::as_bool)
            == Some(true);

        Ok(Self {
            argv,
            seconds,
            path,
            context,
            record_cap_fired,
            record_cap_stopped_on_exit,
            stop_pid,
        })
    }
}

fn append_job_log(job_dir: &Path, line: &str) {
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(job_dir.join("job.log"))
    {
        let _ = f.write_all(line.as_bytes());
    }
}

fn run_stop_command(
    argv: &[String],
    env: &BTreeMap<String, String>,
    job_dir: &Path,
    on_pid: &mut dyn FnMut(Option<i32>),
) -> Option<String> {
    let log_path = job_dir.join("job.log");
    let log_out = match OpenOptions::new().create(true).append(true).open(&log_path) {
        Ok(f) => f,
        Err(e) => return Some(e.to_string()),
    };
    let log_err = match log_out.try_clone() {
        Ok(f) => f,
        Err(e) => return Some(e.to_string()),
    };
    let path_env = env.get("PATH").map(String::as_str).unwrap_or("");
    let bin = resolve_command_in_path(&argv[0], Path::new("."), path_env)
        .unwrap_or_else(|| PathBuf::from(&argv[0]));
    let mut cmd = Command::new(&bin);
    cmd.args(&argv[1..])
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));
    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Some(e.to_string()),
    };
    let pid = child.id() as i32;
    if pid > 1 {
        on_pid(Some(pid));
    }
    let deadline = Instant::now() + Duration::from_secs(RECORD_CAP_STOP_TIMEOUT_SECS);
    let mut timed_out = false;
    let outcome = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if timed_out {
                    break Some("stop timed out".to_string());
                }
                if status.success() {
                    break None;
                }
                let code_str = status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "null".to_string());
                let sig_str = status
                    .signal()
                    .map(signal_name)
                    .unwrap_or_else(|| "none".to_string());
                break Some(format!("exit {code_str}, signal {sig_str}"));
            }
            Ok(None) => {
                if !timed_out && Instant::now() >= deadline {
                    timed_out = true;
                    kill_pid(pid, libc::SIGKILL, true);
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => break Some(e.to_string()),
        }
    };
    on_pid(None);
    outcome
}

fn recovery_env_from_snapshot(snapshot: &RecordCapSnapshot, job_dir: &Path) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = std::env::vars().collect();
    for k in DEVICE_CONTEXT_KEYS {
        env.remove(k);
    }
    for (k, v) in &snapshot.context {
        env.insert(k.clone(), v.clone());
    }
    env.insert("PATH".to_string(), snapshot.path.clone());
    env.insert(
        "FLEET_JOB_DIR".to_string(),
        job_dir.to_string_lossy().into_owned(),
    );
    env.insert(
        "FLEET_ARTIFACTS_DIR".to_string(),
        job_dir.join("artifacts").to_string_lossy().into_owned(),
    );
    env
}

fn recover_record_cap(value: Option<&Value>, job_dir: &Path) -> Result<Map<String, Value>, String> {
    let Some(v) = value else {
        return Ok(Map::new());
    };
    let mut snapshot = RecordCapSnapshot::from_json(v)?;
    if let Some(pid) = snapshot.stop_pid {
        kill_pid(pid, libc::SIGKILL, true);
    }
    if job_dir.join("recording-started").exists() {
        snapshot.record_cap_stopped_on_exit = true;
        append_job_log(
            job_dir,
            &format!("recordCap stopped on exit ({}s)\n", snapshot.seconds),
        );
        let env = recovery_env_from_snapshot(&snapshot, job_dir);
        let err = run_stop_command(&snapshot.argv, &env, job_dir, &mut |_| {});
        if let Some(msg) = err {
            append_job_log(job_dir, &format!("recordCap stop failed: {msg}\n"));
        }
        let _ = fs::remove_file(job_dir.join("recording-started"));
    }
    Ok(snapshot.fields_map())
}

// ---------- 执行状态管理 ----------

struct ExecState {
    root: PathBuf,
    job_dir: PathBuf,
    job_id: String,
    caller: String,
    host: Option<String>,
    task_name: String,
    params: Vec<String>,
    capability: Option<String>,
    started_at: String,
    locked_capabilities: Vec<String>,
    slot_guard: Option<SlotGuard>,
    lock_guards: Vec<LockGuard>,
    child_pid: Option<i32>,
    wda: Option<Child>,
    record_cap: Option<Arc<Mutex<RecordCapSnapshot>>>,
    record_cap_stop_thread: Option<JoinHandle<()>>,
}

impl ExecState {
    fn new(root: PathBuf, caller: &str, job_id: &str, task_name: &str, pairs: &[String]) -> Self {
        let job_dir = runtime_dir(&root).join(job_id);
        Self {
            root,
            job_dir,
            job_id: job_id.to_string(),
            caller: caller.to_string(),
            host: None,
            task_name: task_name.to_string(),
            params: pairs.to_vec(),
            capability: None,
            started_at: now_iso(),
            locked_capabilities: Vec::new(),
            slot_guard: None,
            lock_guards: Vec::new(),
            child_pid: None,
            wda: None,
            record_cap: None,
            record_cap_stop_thread: None,
        }
    }

    fn base_map(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("jobId".into(), json!(self.job_id));
        m.insert(
            "host".into(),
            self.host
                .as_ref()
                .map_or(Value::Null, |h| Value::String(h.clone())),
        );
        m.insert("caller".into(), json!(self.caller));
        m.insert("task".into(), json!(self.task_name));
        m.insert("params".into(), json!(self.params));
        m.insert("startedAt".into(), json!(self.started_at));
        if let Some(ref cap) = self.capability {
            m.insert("capability".into(), Value::String(cap.clone()));
        }
        m
    }

    fn save_job(&self) {
        let mut m = self.base_map();
        m.insert("lockedCapabilities".into(), json!(self.locked_capabilities));
        if let Some(ref rc) = self.record_cap {
            if let Ok(snap) = rc.lock() {
                m.insert("recordCapRecovery".into(), snap.to_json());
            }
        }
        let mut pids = Map::new();
        pids.insert("executor".into(), json!(std::process::id()));
        if let Some(cpid) = self.child_pid {
            pids.insert("child".into(), json!(cpid));
        }
        if let Some(ref wda) = self.wda {
            pids.insert("wda".into(), json!(wda.id()));
        }
        m.insert("pids".into(), Value::Object(pids));
        let _ = write_json_atomic(&self.job_dir.join("job.json"), &Value::Object(m));
    }

    fn record_cap_fields(&self) -> Map<String, Value> {
        if let Some(ref rc) = self.record_cap {
            if let Ok(snap) = rc.lock() {
                return snap.fields_map();
            }
        }
        Map::new()
    }

    fn write_result(&self, extra: Map<String, Value>) {
        let mut m = self.base_map();
        for (k, v) in self.record_cap_fields() {
            m.insert(k, v);
        }
        for (k, v) in extra {
            m.insert(k, v);
        }
        let _ = write_json_atomic(&self.job_dir.join("result.json"), &Value::Object(m));
    }

    fn write_fault_result(&self, message: &str) {
        let mut extra = Map::new();
        extra.insert("exitCode".into(), Value::Null);
        extra.insert("endedAt".into(), json!(now_iso()));
        extra.insert("report".into(), Value::Null);
        extra.insert("fault".into(), json!(message));
        self.write_result(extra);
    }

    fn release_locks_and_slot(&mut self) {
        for g in self.lock_guards.iter().rev() {
            release_device_lock(g);
        }
        self.lock_guards.clear();
        if let Some(ref sg) = self.slot_guard {
            release_slot(sg, std::process::id() as i32);
        }
        self.slot_guard = None;
    }

    fn stop_wda_and_teardown(&mut self, task: Option<&TaskDef>, local: Option<&LocalConfig>, path_env: &str) {
        if let Some(mut wda) = self.wda.take() {
            let pid = wda.id() as i32;
            kill_pid(pid, libc::SIGTERM, true);
            let deadline = Instant::now() + Duration::from_secs(1);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = wda.try_wait() {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            let _ = wda.try_wait();
        }
        if let (Some(t), Some(l)) = (task, local) {
            if t.capability.as_deref() == Some("ios")
                && t.device != "none"
                && l.ios.as_ref().and_then(|i| i.shutdown_after) == Some(true)
            {
                if let Some(ref ios) = l.ios {
                    let _ = run_device_cmd(
                        "xcrun",
                        &["simctl", "shutdown", &ios.udid],
                        &self.root,
                        path_env,
                    );
                }
            }
            if t.capability.as_deref() == Some("android")
                && t.device != "none"
                && l.android.as_ref().and_then(|a| a.shutdown_after) == Some(true)
            {
                if let Some(ref android) = l.android {
                    let _ = run_device_cmd(
                        "adb",
                        &["-s", &android.serial, "emu", "kill"],
                        &self.root,
                        path_env,
                    );
                }
            }
        }
    }

    fn stop_record_cap_on_exit(&mut self, env: &BTreeMap<String, String>) {
        if let Some(handle) = self.record_cap_stop_thread.take() {
            let _ = handle.join();
        }
        let marker = self.job_dir.join("recording-started");
        if !marker.exists() {
            return;
        }
        let Some(rc) = self.record_cap.clone() else {
            return;
        };
        let (argv, seconds) = {
            let mut snap = rc.lock().unwrap();
            snap.record_cap_stopped_on_exit = true;
            (snap.argv.clone(), snap.seconds)
        };
        self.save_job();
        append_job_log(&self.job_dir, &format!("recordCap stopped on exit ({seconds}s)\n"));
        let err = run_stop_command(&argv, env, &self.job_dir, &mut |pid| {
            if let Ok(mut snap) = rc.lock() {
                snap.stop_pid = pid;
            }
            self.save_job();
        });
        if let Some(msg) = err {
            append_job_log(&self.job_dir, &format!("recordCap stop failed: {msg}\n"));
        }
        let _ = fs::remove_file(&marker);
    }
}

impl Drop for ExecState {
    fn drop(&mut self) {
        self.release_locks_and_slot();
    }
}

fn find_report(job_dir: &Path) -> Option<String> {
    let report_dir = job_dir.join("midscene_run").join("report");
    let entries = fs::read_dir(&report_dir).ok()?;
    let mut best: Option<(SystemTime, String)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".html") {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let replace = match &best {
            None => true,
            Some((t, n)) => mtime > *t || (mtime == *t && name > *n),
        };
        if replace {
            best = Some((mtime, name));
        }
    }
    best.and_then(|(_, name)| {
        let rel = format!("midscene_run/report/{name}");
        validate_report_relpath(&rel).then_some(rel)
    })
}

fn finish_records(
    root: &Path,
    job_id: &str,
    task: &TaskDef,
    pairs: &[String],
    stdout: &str,
    code: Option<i32>,
    sig_name: Option<&str>,
) -> Map<String, Value> {
    let mut m = Map::new();
    match parse_recipe_output(stdout, code, sig_name) {
        Err(fault) => {
            m.insert("exitCode".into(), Value::Null);
            m.insert("fault".into(), json!(fault));
        }
        Ok(commits) => {
            let Some(ref_val) = pairs.iter().find_map(|p| p.strip_prefix("ref=")) else {
                m.insert("exitCode".into(), Value::Null);
                m.insert(
                    "fault".into(),
                    json!("records: installed task was run without ref"),
                );
                return m;
            };
            let mut commits_map = Map::new();
            for (repo, sha) in commits {
                commits_map.insert(repo, Value::String(sha));
            }
            let commits_val = Value::Object(commits_map);
            let cap = task.capability.as_deref().unwrap_or("");
            let installed_doc = json!({
                "ref": ref_val,
                "commits": commits_val,
                "jobId": job_id,
                "preparedAt": now_iso(),
            });
            let installed_path = runtime_dir(root).join(format!("installed-{cap}.json"));
            if let Err(e) = write_json_atomic(&installed_path, &installed_doc) {
                m.insert("exitCode".into(), Value::Null);
                m.insert("fault".into(), json!(format!("cannot write installed record: {e}")));
                return m;
            }
            m.insert("exitCode".into(), json!(0));
            m.insert("ref".into(), json!(ref_val));
            m.insert("commits".into(), commits_val);
        }
    }
    m
}

fn launch_program_and_args(task: &TaskDef, argv: &[String], root: &Path, path_env: &str) -> (PathBuf, Vec<String>) {
    if task.class == "caller-code" {
        let mut args = vec![
            "-c".to_string(),
            "source ./env.sh && exec \"$@\"".to_string(),
            "fleet-job".to_string(),
        ];
        args.extend(argv.iter().cloned());
        (PathBuf::from("/bin/bash"), args)
    } else {
        let bin = resolve_command_in_path(&argv[0], root, path_env)
            .unwrap_or_else(|| PathBuf::from(&argv[0]));
        (bin, argv[1..].to_vec())
    }
}

fn spawn_and_wait_child(
    state: &mut ExecState,
    task: &TaskDef,
    local: &LocalConfig,
    argv: &[String],
    env: &BTreeMap<String, String>,
) -> Result<(Map<String, Value>, i32), String> {
    let path_env = env.get("PATH").map(String::as_str).unwrap_or("");
    if resolve_command_in_path(&argv[0], &state.root, path_env).is_none() {
        return Err(format!("cmd[0] not found or not executable: {}", argv[0]));
    }

    if let Some(snap) = RecordCapSnapshot::from_task(task, &state.params, env) {
        state.record_cap = Some(Arc::new(Mutex::new(snap)));
    }
    state.save_job();

    let records = task.records.as_deref() == Some("installed");
    let log_path = state.job_dir.join("job.log");
    let out_path = state.job_dir.join("recipe.out");
    let err_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("cannot open job.log: {e}"))?;
    let out_file = if records {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&out_path)
            .map_err(|e| format!("cannot open recipe.out: {e}"))?
    } else {
        err_file
            .try_clone()
            .map_err(|e| format!("cannot clone job.log fd: {e}"))?
    };

    let (prog, child_args) = launch_program_and_args(task, argv, &state.root, path_env);
    let mut cmd = Command::new(&prog);
    cmd.args(&child_args)
        .current_dir(&state.root)
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file));
    unsafe {
        cmd.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", argv[0]))?;
    let cpid = child.id() as i32;
    state.child_pid = Some(cpid);
    state.save_job();

    let deadline = Instant::now() + Duration::from_secs(task.timeout_secs);
    let marker = state.job_dir.join("recording-started");
    let mut rec_started_at: Option<Instant> = None;
    let stop_in_flight = Arc::new(AtomicBool::new(false));

    loop {
        if is_cancelled() || Instant::now() >= deadline {
            let timed_out = !is_cancelled() && Instant::now() >= deadline;
            kill_pid(cpid, libc::SIGTERM, true);
            let kill_wait_deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) => {
                        if Instant::now() >= kill_wait_deadline {
                            kill_pid(cpid, libc::SIGKILL, true);
                            let _ = child.wait();
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
            state.stop_record_cap_on_exit(env);
            state.stop_wda_and_teardown(Some(task), Some(local), path_env);
            let mut extra = Map::new();
            extra.insert("exitCode".into(), json!(143));
            extra.insert("cancelled".into(), Value::Bool(true));
            if timed_out {
                extra.insert("timedOut".into(), Value::Bool(true));
            }
            extra.insert("endedAt".into(), json!(now_iso()));
            let report = if task.class == "caller-code" {
                find_report(&state.job_dir).map_or(Value::Null, Value::String)
            } else {
                Value::Null
            };
            extra.insert("report".into(), report);
            return Ok((extra, 143));
        }

        // recordCap 100ms 看门狗轮询
        if let Some(rc) = state.record_cap.clone() {
            if !stop_in_flight.load(Ordering::SeqCst) {
                if marker.exists() {
                    let started = *rec_started_at.get_or_insert_with(Instant::now);
                    let secs = rc.lock().map(|s| s.seconds).unwrap_or(u64::MAX);
                    if started.elapsed() >= Duration::from_secs(secs) {
                        if let Some(prev) = state.record_cap_stop_thread.take() {
                            let _ = prev.join();
                        }
                        let argv_stop = {
                            let mut snap = rc.lock().unwrap();
                            snap.record_cap_fired = true;
                            snap.argv.clone()
                        };
                        state.save_job();
                        append_job_log(&state.job_dir, &format!("recordCap fired ({secs}s)\n"));
                        stop_in_flight.store(true, Ordering::SeqCst);
                        let rc_clone = Arc::clone(&rc);
                        let env_clone = env.clone();
                        let job_dir_clone = state.job_dir.clone();
                        let flag_clone = Arc::clone(&stop_in_flight);
                        let marker_clone = marker.clone();
                        state.record_cap_stop_thread = Some(thread::spawn(move || {
                            let err = run_stop_command(
                                &argv_stop,
                                &env_clone,
                                &job_dir_clone,
                                &mut |pid| {
                                    if let Ok(mut snap) = rc_clone.lock() {
                                        snap.stop_pid = pid;
                                    }
                                },
                            );
                            if let Some(msg) = err {
                                append_job_log(
                                    &job_dir_clone,
                                    &format!("recordCap stop failed: {msg}\n"),
                                );
                            }
                            let _ = fs::remove_file(&marker_clone);
                            flag_clone.store(false, Ordering::SeqCst);
                        }));
                        rec_started_at = None;
                    }
                } else {
                    rec_started_at = None;
                }
            }
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                state.stop_record_cap_on_exit(env);
                state.stop_wda_and_teardown(Some(task), Some(local), path_env);
                let code = status.code();
                let sig_name = status.signal().map(signal_name);

                let mut extra = if records {
                    let stdout_bytes = fs::read(&out_path).unwrap_or_default();
                    if let Ok(mut lf) = OpenOptions::new().create(true).append(true).open(&log_path) {
                        let _ = lf.write_all(&stdout_bytes);
                    }
                    let stdout_str = String::from_utf8_lossy(&stdout_bytes);
                    finish_records(
                        &state.root,
                        &state.job_id,
                        task,
                        &state.params,
                        &stdout_str,
                        code,
                        sig_name.as_deref(),
                    )
                } else {
                    let mut m = Map::new();
                    if let Some(sig) = sig_name {
                        m.insert("exitCode".into(), Value::Null);
                        m.insert("fault".into(), json!(format!("script killed by {sig}")));
                    } else {
                        m.insert(
                            "exitCode".into(),
                            code.map_or(Value::Null, |c| json!(c)),
                        );
                    }
                    m
                };

                extra.insert("endedAt".into(), json!(now_iso()));
                let report = if task.class == "caller-code" {
                    find_report(&state.job_dir).map_or(Value::Null, Value::String)
                } else {
                    Value::Null
                };
                extra.insert("report".into(), report);
                return Ok((extra, 0));
            }
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(format!("wait child failed: {e}")),
        }
    }
}

fn self_check(
    root: &Path,
    caller: &str,
    job_id: &str,
    task_name: &str,
    pairs: &[String],
) -> Result<(LocalConfig, TaskDef, Vec<String>, usize), String> {
    let local = read_local_config(root)?;
    let tasks = read_tasks_registry(root)?;
    let mut joined_parts = Vec::with_capacity(3 + pairs.len());
    joined_parts.push("run".to_string());
    joined_parts.push(job_id.to_string());
    joined_parts.push(task_name.to_string());
    joined_parts.extend(pairs.iter().cloned());
    let cmd = parse_gate_command(&joined_parts.join(" ")).map_err(|e| e.to_string())?;
    if let crate::config::GateCmd::Run {
        pairs: parsed_pairs,
        ..
    } = &cmd
    {
        if parsed_pairs.len() != pairs.len() {
            return Err(GateError::denied("run: param contains whitespace").to_string());
        }
    }
    check_policy(&local.policy, &cmd, caller, &tasks).map_err(|e| e.to_string())?;
    let task = tasks
        .get(task_name)
        .ok_or_else(|| format!("unknown task: {task_name}"))?
        .clone();
    let argv = bind_params(&task, pairs).map_err(|e| e.to_string())?;
    let max_slots = validate_local_for_task(&task, &local)?;
    Ok((local, task, argv, max_slots))
}

/// 执行端主入口：对齐 `lib/execute.mjs` 完整生命周期，结果原子落盘至 `result.json`
pub fn run_execute(
    root: &Path,
    caller: &str,
    job_id: &str,
    task_name: &str,
    pairs: &[String],
) -> i32 {
    if let Err(e) = parse_gate_command(&format!("status {job_id}")) {
        eprintln!("execute: {}", e.message);
        return 2;
    }

    let abs_root = absolutize(root);
    let _sig_guard = SignalGuard::install();
    let mut state = ExecState::new(abs_root.clone(), caller, job_id, task_name, pairs);

    if let Err(e) = fs::create_dir_all(&state.job_dir) {
        eprintln!("execute: cannot create job dir: {e}");
        return 4;
    }
    state.save_job();

    let (local, task, argv, max_slots) = match self_check(&abs_root, caller, job_id, task_name, pairs)
    {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("execute: {msg}");
            state.write_fault_result(&msg);
            return 0;
        }
    };

    state.host = Some(local.name.clone());
    state.capability = task.capability.clone();
    let path_env = prepend_path(
        &local.path_prepend,
        std::env::var("PATH").ok().as_deref(),
    );

    let rt_dir = runtime_dir(&abs_root);
    let pid = std::process::id() as i32;
    match acquire_slot(&rt_dir, max_slots, pid) {
        Ok(sg) => state.slot_guard = Some(sg),
        Err(e) => {
            state.write_fault_result(&e);
            return 0;
        }
    }

    let mut lock_caps = Vec::new();
    if task.exclusive_device {
        if let Some(ref cap) = task.capability {
            lock_caps.push(cap.clone());
            if let Some(ref also) = task.also_lock {
                lock_caps.extend(also.iter().cloned());
            }
            lock_caps.sort();
            lock_caps.dedup();
        }
    }
    if !lock_caps.is_empty() {
        match acquire_all_locks(&rt_dir, &lock_caps, job_id, pid) {
            Ok(guards) => {
                state.locked_capabilities = lock_caps.clone();
                state.lock_guards = guards;
            }
            Err(e) => {
                state.release_locks_and_slot();
                state.write_fault_result(&e);
                return 0;
            }
        }
    }

    if let Err(e) = fs::create_dir_all(state.job_dir.join("artifacts")) {
        let msg = format!("cannot create artifacts dir: {e}");
        state.release_locks_and_slot();
        state.write_fault_result(&msg);
        return 0;
    }
    state.save_job();

    let env = build_env_map(&task, &local, &state.job_dir, &path_env);

    let outcome = (|| -> Result<(Map<String, Value>, i32), String> {
        check_caller_code(&abs_root, &task, pairs)?;
        prepare_device(&mut state, &task, &local, &env)?;
        if is_cancelled() {
            state.stop_wda_and_teardown(Some(&task), Some(&local), &path_env);
            let mut extra = Map::new();
            extra.insert("exitCode".into(), json!(143));
            extra.insert("cancelled".into(), Value::Bool(true));
            extra.insert("endedAt".into(), json!(now_iso()));
            extra.insert("report".into(), Value::Null);
            return Ok((extra, 143));
        }
        spawn_and_wait_child(&mut state, &task, &local, &argv, &env)
    })();

    match outcome {
        Ok((extra, code)) => {
            state.write_result(extra);
            state.release_locks_and_slot();
            code
        }
        Err(fault_msg) => {
            state.stop_record_cap_on_exit(&env);
            state.stop_wda_and_teardown(Some(&task), Some(&local), &path_env);
            let mut extra = Map::new();
            extra.insert("exitCode".into(), Value::Null);
            extra.insert("endedAt".into(), json!(now_iso()));
            let report = if task.class == "caller-code" {
                find_report(&state.job_dir).map_or(Value::Null, Value::String)
            } else {
                Value::Null
            };
            extra.insert("report".into(), report);
            extra.insert("fault".into(), json!(fault_msg));
            state.write_result(extra);
            state.release_locks_and_slot();
            0
        }
    }
}

// ---------- 取消逻辑 ----------

struct FlockGuard {
    file: File,
}

impl FlockGuard {
    fn acquire(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file })
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn force_cancel(root: &Path, job_dir: &Path, job_id: &str, executor_pid: i32) {
    let job_val: Option<Value> = fs::read_to_string(job_dir.join("job.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let pids = job_val.as_ref().and_then(|v| v.get("pids"));
    let child_pid = pids
        .and_then(|p| p.get("child"))
        .and_then(Value::as_i64)
        .and_then(|n| i32::try_from(n).ok());
    let wda_pid = pids
        .and_then(|p| p.get("wda"))
        .and_then(Value::as_i64)
        .and_then(|n| i32::try_from(n).ok());

    if let Some(cp) = child_pid {
        kill_pid(cp, libc::SIGKILL, true);
    }
    if let Some(wp) = wda_pid {
        kill_pid(wp, libc::SIGKILL, true);
    }
    kill_pid(executor_pid, libc::SIGKILL, false);

    let result_path = job_dir.join("result.json");
    if !result_path.exists() {
        let rc_val = job_val.as_ref().and_then(|v| v.get("recordCapRecovery"));
        let rc_fields = match recover_record_cap(rc_val, job_dir) {
            Ok(f) => f,
            Err(e) => {
                append_job_log(job_dir, &format!("recordCap recovery failed: {e}\n"));
                Map::new()
            }
        };

        let mut out = Map::new();
        out.insert("jobId".into(), json!(job_id));
        if let Some(obj) = job_val.as_ref().and_then(Value::as_object) {
            for (k, v) in obj {
                if matches!(
                    k.as_str(),
                    "jobId" | "pids" | "recordCapRecovery" | "lockedCapabilities"
                ) {
                    continue;
                }
                out.insert(k.clone(), v.clone());
            }
        }
        for (k, v) in rc_fields {
            out.insert(k, v);
        }
        out.insert("exitCode".into(), json!(143));
        out.insert("cancelled".into(), Value::Bool(true));
        out.insert("endedAt".into(), json!(now_iso()));
        out.insert("report".into(), Value::Null);
        let _ = write_json_atomic(&result_path, &Value::Object(out));
    }

    let rt = runtime_dir(root);
    let caps: Vec<String> = if let Some(arr) = job_val
        .as_ref()
        .and_then(|v| v.get("lockedCapabilities"))
        .and_then(Value::as_array)
    {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    } else if let Some(cap) = job_val
        .as_ref()
        .and_then(|v| v.get("capability"))
        .and_then(Value::as_str)
    {
        vec![cap.to_string()]
    } else {
        VALID_CAPABILITIES.iter().map(|s| (*s).to_string()).collect()
    };

    for cap in caps {
        if VALID_CAPABILITIES.contains(&cap.as_str()) {
            release_device_lock(&LockGuard {
                capability: cap.clone(),
                dir: rt.join(format!(".lock-{cap}")),
                job_id: job_id.to_string(),
            });
        }
    }

    if executor_pid > 1 {
        if let Ok(entries) = fs::read_dir(&rt) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(suffix) = name.strip_prefix(".slot-") {
                    if let Ok(idx) = suffix.parse::<usize>() {
                        release_slot(
                            &SlotGuard {
                                slot_index: idx,
                                dir: entry.path(),
                            },
                            executor_pid,
                        );
                    }
                }
            }
        }
    }
}

fn run_cancel_with_wait(root: &Path, job_id: &str, wait_secs: u64) -> i32 {
    if parse_gate_command(&format!("cancel {job_id}")).is_err() {
        return 1;
    }
    let rt = runtime_dir(root);
    let job_dir = rt.join(job_id);
    if !job_dir.is_dir() {
        return 1;
    }

    let _lock = match FlockGuard::acquire(&rt.join(".cancel.guard")) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("cancel: {e}");
            return 4;
        }
    };

    if !job_dir.is_dir() {
        return 1;
    }
    let result_path = job_dir.join("result.json");
    if result_path.exists() {
        return 0;
    }

    let executor_pid = match read_pid_file(&job_dir.join("executor.pid")).filter(|&p| p > 1) {
        Some(p) => p,
        None => {
            eprintln!("cancel: {job_id}: executor.pid missing or invalid");
            return 1;
        }
    };

    kill_pid(executor_pid, libc::SIGTERM, false);
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    while Instant::now() < deadline {
        if result_path.exists() {
            return 0;
        }
        if !is_pid_alive(executor_pid) {
            thread::sleep(Duration::from_millis(100));
            if result_path.exists() {
                return 0;
            }
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    if result_path.exists() {
        return 0;
    }

    force_cancel(root, &job_dir, job_id, executor_pid);
    0
}

/// 取消任务入口：对齐 `lib/cancel.mjs`（flock 串行化、SIGTERM 轮询、15s 兜底强杀与资源回收）
pub fn run_cancel(root: &Path, job_id: &str) -> i32 {
    run_cancel_with_wait(root, job_id, CANCEL_WAIT_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{acquire_device_lock, list_busy_capabilities};
    use tempfile::TempDir;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn setup_workspace(tasks_val: Value, local_val: Value) -> TempDir {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(fleet_dir(root)).unwrap();
        fs::create_dir_all(runtime_dir(root)).unwrap();
        fs::create_dir_all(scripts_dir(root)).unwrap();
        write_json_atomic(&fleet_dir(root).join("local.json"), &local_val).unwrap();
        write_json_atomic(&fleet_dir(root).join("tasks.json"), &tasks_val).unwrap();
        tmp
    }

    fn base_local() -> Value {
        json!({
            "name": "test-host",
            "policy": {
                "enabled": true,
                "classes": ["prepare", "test", "build", "ui", "caller-code"],
                "maxConcurrent": 2
            },
            "ios": { "udid": "SIM-UDID-1", "wdaPort": 8100 },
            "android": { "serial": "emulator-5554" }
        })
    }

    fn read_result(root: &Path, job_id: &str) -> Value {
        let text = fs::read_to_string(runtime_dir(root).join(job_id).join("result.json")).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    fn write_script(path: &Path, body: &str) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(path, body).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn invalid_job_id_returns_nonzero_without_creating_dir() {
        let tmp = setup_workspace(json!({"tasks": {}}), base_local());
        let rc = run_execute(tmp.path(), "local", "../evil", "t", &[]);
        assert_ne!(rc, 0);
        assert!(!runtime_dir(tmp.path()).join("../evil").exists());
    }

    #[test]
    fn plain_task_success_failure_and_signal_fault() {
        let tmp = setup_workspace(
            json!({
                "tasks": {
                    "ok-task": { "class": "test", "cmd": ["/bin/sh", "-c", "echo hi > \"$FLEET_ARTIFACTS_DIR/out.txt\""] },
                    "fail-task": { "class": "test", "cmd": ["/bin/sh", "-c", "exit 7"] },
                    "sig-task": { "class": "test", "cmd": ["/bin/sh", "-c", "kill -9 $$"] }
                }
            }),
            base_local(),
        );

        assert_eq!(run_execute(tmp.path(), "alice", "j-ok", "ok-task", &[]), 0);
        let ok = read_result(tmp.path(), "j-ok");
        assert_eq!(ok["exitCode"], 0);
        assert_eq!(ok["caller"], "alice");
        assert_eq!(ok["host"], "test-host");
        assert!(runtime_dir(tmp.path()).join("j-ok/artifacts/out.txt").is_file());

        assert_eq!(run_execute(tmp.path(), "local", "j-fail", "fail-task", &[]), 0);
        let fail = read_result(tmp.path(), "j-fail");
        assert_eq!(fail["exitCode"], 7);
        assert!(fail.get("fault").is_none());

        assert_eq!(run_execute(tmp.path(), "local", "j-sig", "sig-task", &[]), 0);
        let sig = read_result(tmp.path(), "j-sig");
        assert_eq!(sig["exitCode"], Value::Null);
        assert!(sig["fault"].as_str().unwrap().contains("SIGKILL"));
    }

    #[test]
    fn slot_and_device_lock_conflicts_do_not_release_others() {
        let tmp = setup_workspace(
            json!({
                "tasks": {
                    "ios-task": {
                        "class": "test",
                        "capability": "ios",
                        "exclusiveDevice": true,
                        "alsoLock": ["android"],
                        "cmd": ["/usr/bin/true"]
                    }
                }
            }),
            json!({
                "name": "host",
                "policy": { "enabled": true, "classes": ["test"], "maxConcurrent": 1 },
                "ios": { "udid": "U1" }
            }),
        );
        let rt = runtime_dir(tmp.path());
        let self_pid = std::process::id() as i32;

        // Pre-occupy slot 1 with alive self_pid
        let sg = acquire_slot(&rt, 1, self_pid).unwrap();
        assert_eq!(run_execute(tmp.path(), "local", "j-noslot", "ios-task", &[]), 0);
        let res_slot = read_result(tmp.path(), "j-noslot");
        assert!(res_slot["fault"].as_str().unwrap().contains("slot"));
        assert!(sg.dir.exists(), "must not release another holder's slot");
        release_slot(&sg, self_pid);

        // Pre-occupy android lock (alsoLock) so ios lock must be rolled back on conflict
        let lg = acquire_device_lock(&rt, "android", "other-job", self_pid).unwrap();
        assert_eq!(run_execute(tmp.path(), "local", "j-lockbusy", "ios-task", &[]), 0);
        let res_lock = read_result(tmp.path(), "j-lockbusy");
        assert!(res_lock["fault"].as_str().unwrap().contains("lock busy"));
        assert!(res_lock["fault"].as_str().unwrap().contains("android"));
        assert_eq!(list_busy_capabilities(&rt), vec!["android".to_string()]);
        release_device_lock(&lg);
    }

    #[test]
    fn caller_code_checks_env_sh_scripts_bundle_and_scans_report() {
        let tmp = setup_workspace(
            json!({
                "tasks": {
                    "cc": {
                        "class": "caller-code",
                        "capability": "ios",
                        "cmd": ["/bin/sh", "scripts/{{script}}", "{{ref}}"],
                        "params": {
                            "script": { "pattern": "^[A-Za-z0-9_.-]+\\.sh$", "required": true, "file": "scripts" },
                            "ref": { "pattern": "^[A-Za-z0-9._:+,-]+$", "validator": "refspec", "file": "scripts" }
                        }
                    }
                }
            }),
            base_local(),
        );
        write_script(
            &scripts_dir(tmp.path()).join("run.sh"),
            "#!/bin/sh\nmkdir -p \"$MIDSCENE_RUN_DIR/report\"\necho ok > \"$MIDSCENE_RUN_DIR/report/index.html\"\necho \"$MY_ENV_VAR\" > \"$FLEET_ARTIFACTS_DIR/env.txt\"\n",
        );

        // Missing env.sh -> fault
        assert_eq!(
            run_execute(tmp.path(), "local", "j-noenv", "cc", &["script=run.sh".into()]),
            0
        );
        assert!(read_result(tmp.path(), "j-noenv")["fault"]
            .as_str()
            .unwrap()
            .contains("env.sh"));

        // Create env.sh, test missing bundle in refspec -> fault
        fs::write(tmp.path().join("env.sh"), "export MY_ENV_VAR=sourced_ok\n").unwrap();
        assert_eq!(
            run_execute(
                tmp.path(),
                "local",
                "j-nobundle",
                "cc",
                &[
                    "script=run.sh".into(),
                    format!("ref=ios:{SHA_A}+bundle:missing.bundle")
                ]
            ),
            0
        );
        assert!(read_result(tmp.path(), "j-nobundle")["fault"]
            .as_str()
            .unwrap()
            .contains("ref"));

        // Create bundle and run successfully
        fs::write(scripts_dir(tmp.path()).join("ok.bundle"), b"bundle").unwrap();
        assert_eq!(
            run_execute(
                tmp.path(),
                "local",
                "j-cc-ok",
                "cc",
                &[
                    "script=run.sh".into(),
                    format!("ref=ios:{SHA_A}+bundle:ok.bundle")
                ]
            ),
            0
        );
        let res = read_result(tmp.path(), "j-cc-ok");
        assert_eq!(res["exitCode"], 0);
        assert_eq!(res["report"], "midscene_run/report/index.html");
        assert_eq!(
            fs::read_to_string(runtime_dir(tmp.path()).join("j-cc-ok/artifacts/env.txt"))
                .unwrap()
                .trim(),
            "sourced_ok"
        );
    }

    #[test]
    fn records_installed_success_and_fault_paths() {
        let tmp = setup_workspace(
            json!({
                "tasks": {
                    "prep-ok": {
                        "class": "prepare",
                        "capability": "ios",
                        "exclusiveDevice": true,
                        "records": "installed",
                        "cmd": ["/bin/sh", "-c", &format!("echo logline; echo '{{\"commits\":{{\"ios\":\"{SHA_A}\"}}}}'")],
                        "params": { "ref": { "pattern": "^[A-Za-z0-9._/-]+$", "required": true } }
                    },
                    "prep-bad": {
                        "class": "prepare",
                        "capability": "ios",
                        "records": "installed",
                        "cmd": ["/bin/sh", "-c", "echo not-json"],
                        "params": { "ref": { "pattern": "^[A-Za-z0-9._/-]+$", "required": true } }
                    }
                }
            }),
            base_local(),
        );

        assert_eq!(
            run_execute(tmp.path(), "local", "j-p1", "prep-ok", &["ref=feat/a".into()]),
            0
        );
        let r1 = read_result(tmp.path(), "j-p1");
        assert_eq!(r1["exitCode"], 0);
        assert_eq!(r1["ref"], "feat/a");
        assert_eq!(r1["commits"]["ios"], SHA_A);
        let installed: Value = serde_json::from_str(
            &fs::read_to_string(runtime_dir(tmp.path()).join("installed-ios.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(installed["ref"], "feat/a");
        assert_eq!(installed["jobId"], "j-p1");
        assert!(list_busy_capabilities(&runtime_dir(tmp.path())).is_empty());

        // Bad output must fault and not overwrite existing installed-ios.json
        assert_eq!(
            run_execute(tmp.path(), "local", "j-p2", "prep-bad", &["ref=feat/b".into()]),
            0
        );
        let r2 = read_result(tmp.path(), "j-p2");
        assert_eq!(r2["exitCode"], Value::Null);
        assert!(r2["fault"].as_str().unwrap().contains("not JSON"));
        let installed_after: Value = serde_json::from_str(
            &fs::read_to_string(runtime_dir(tmp.path()).join("installed-ios.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(installed_after["ref"], "feat/a");
    }

    #[test]
    fn timeout_kills_child_and_writes_cancelled_result() {
        let tmp = setup_workspace(
            json!({
                "tasks": {
                    "slow": {
                        "class": "test",
                        "capability": "android",
                        "exclusiveDevice": true,
                        "timeoutSecs": 1,
                        "cmd": ["/bin/sleep", "30"]
                    }
                }
            }),
            base_local(),
        );

        let rc = run_execute(tmp.path(), "local", "j-timeout", "slow", &[]);
        assert_eq!(rc, 143);
        let res = read_result(tmp.path(), "j-timeout");
        assert_eq!(res["exitCode"], 143);
        assert_eq!(res["cancelled"], true);
        assert_eq!(res["timedOut"], true);
        assert!(list_busy_capabilities(&runtime_dir(tmp.path())).is_empty());
    }

    #[test]
    fn record_cap_fires_and_stops_on_exit() {
        let tmp = setup_workspace(
            json!({
                "tasks": {
                    "rec": {
                        "class": "test",
                        "capability": "android",
                        "cmd": ["/bin/sh", "-c", "touch \"$FLEET_JOB_DIR/recording-started\"; sleep 2"],
                        "recordCap": {
                            "default": 1,
                            "max": 10,
                            "package": "ai.test",
                            "stop": ["/bin/sh", "-c", "echo \"stopped:$1:$2\" >> \"$FLEET_ARTIFACTS_DIR/stop.log\"", "stop", "{{serial}}", "{{package}}"]
                        }
                    },
                    "rec-exit": {
                        "class": "test",
                        "capability": "android",
                        "cmd": ["/bin/sh", "-c", "touch \"$FLEET_JOB_DIR/recording-started\""],
                        "recordCap": {
                            "default": 60,
                            "max": 120,
                            "package": "ai.test",
                            "stop": ["/bin/sh", "-c", "echo exit-stop >> \"$FLEET_ARTIFACTS_DIR/stop.log\""]
                        }
                    }
                }
            }),
            base_local(),
        );

        assert_eq!(run_execute(tmp.path(), "local", "j-rec1", "rec", &[]), 0);
        let r1 = read_result(tmp.path(), "j-rec1");
        assert_eq!(r1["recordCapFired"], true);
        assert!(!runtime_dir(tmp.path()).join("j-rec1/recording-started").exists());
        let stop_log = fs::read_to_string(runtime_dir(tmp.path()).join("j-rec1/artifacts/stop.log")).unwrap();
        assert_eq!(stop_log.trim(), "stopped:emulator-5554:ai.test");

        assert_eq!(run_execute(tmp.path(), "local", "j-rec2", "rec-exit", &[]), 0);
        let r2 = read_result(tmp.path(), "j-rec2");
        assert_eq!(r2["recordCapStoppedOnExit"], true);
        assert!(!runtime_dir(tmp.path()).join("j-rec2/recording-started").exists());
    }

    #[test]
    fn cancel_validation_and_force_cancel_cleanup() {
        let tmp = setup_workspace(json!({"tasks": {}}), base_local());
        let rt = runtime_dir(tmp.path());

        // Missing job dir -> 1
        assert_eq!(run_cancel(tmp.path(), "missing"), 1);

        // Missing / invalid executor.pid -> 1 without result.json
        let j1 = rt.join("j1");
        fs::create_dir_all(&j1).unwrap();
        assert_eq!(run_cancel(tmp.path(), "j1"), 1);
        assert!(!j1.join("result.json").exists());

        for bad in ["1", "-5", "abc", ""] {
            fs::write(j1.join("executor.pid"), bad).unwrap();
            assert_eq!(run_cancel(tmp.path(), "j1"), 1);
            assert!(!j1.join("result.json").exists());
        }

        // Force cancel a frozen child process with lock, slot, and recordCapRecovery
        let j2 = rt.join("j2");
        fs::create_dir_all(j2.join("artifacts")).unwrap();
        fs::write(j2.join("recording-started"), "1\n").unwrap();

        let mut sleeper = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let spid = sleeper.id() as i32;
        fs::write(j2.join("executor.pid"), format!("{spid}\n")).unwrap();
        let _sg = acquire_slot(&rt, 2, spid).unwrap();
        let _lg = acquire_device_lock(&rt, "android", "j2", spid).unwrap();

        let stop_marker = j2.join("artifacts/stopped");
        let job_doc = json!({
            "jobId": "j2",
            "caller": "alice",
            "task": "rec",
            "capability": "android",
            "lockedCapabilities": ["android"],
            "recordCapRecovery": {
                "argv": ["/bin/sh", "-c", &format!("touch {}", stop_marker.display())],
                "seconds": 30,
                "path": "/bin:/usr/bin",
                "context": { "FLEET_DEVICE_KIND": "simulator", "FLEET_ANDROID_SERIAL": "emulator-5554" },
                "fields": { "recordCapSecs": 30 },
                "stopPid": null
            },
            "pids": { "executor": spid }
        });
        write_json_atomic(&j2.join("job.json"), &job_doc).unwrap();

        assert_eq!(run_cancel_with_wait(tmp.path(), "j2", 1), 0);
        let _ = sleeper.wait();

        assert!(stop_marker.exists(), "recordCap recovery must run before result/release");
        assert!(!j2.join("recording-started").exists());
        let res = read_result(tmp.path(), "j2");
        assert_eq!(res["exitCode"], 143);
        assert_eq!(res["cancelled"], true);
        assert_eq!(res["recordCapStoppedOnExit"], true);
        assert_eq!(res["caller"], "alice");
        assert!(list_busy_capabilities(&rt).is_empty());
        assert!(!rt.join(".slot-1").exists());
        assert!(!rt.join(".slot-2").exists());
    }

    #[test]
    fn parse_emulator_port_valid_and_invalid() {
        assert_eq!(parse_emulator_port("emulator-5554"), Some(5554));
        assert_eq!(parse_emulator_port("emulator-5562"), Some(5562));
        assert_eq!(parse_emulator_port("emulator-5680"), Some(5680));

        assert_eq!(parse_emulator_port("emulator-5555"), None);
        assert_eq!(parse_emulator_port("emulator-5552"), None);
        assert_eq!(parse_emulator_port("emulator-5682"), None);
        assert_eq!(parse_emulator_port("emulator-05554"), None);
        assert_eq!(parse_emulator_port("emulator-+5554"), None);
        assert_eq!(parse_emulator_port("emulator-"), None);
        assert_eq!(parse_emulator_port("R58M123"), None);
        assert_eq!(parse_emulator_port("192.168.1.10:5555"), None);
    }

    #[test]
    fn android_boot_auto_starts_avd_when_offline() {
        let tmp = setup_workspace(
            json!({
                "tasks": {
                    "boot-test": {
                        "class": "test",
                        "capability": "android",
                        "device": "boot",
                        "cmd": ["/bin/sh", "-c", "echo \"$FLEET_ANDROID_SERIAL\" > \"$FLEET_ARTIFACTS_DIR/serial.txt\""]
                    }
                }
            }),
            json!({}),
        );
        let bin_dir = tmp.path().join("fake-bin");
        let marker = tmp.path().join("emulator-started.marker");

        write_json_atomic(
            &fleet_dir(tmp.path()).join("local.json"),
            &json!({
                "name": "test-host",
                "policy": {
                    "enabled": true,
                    "classes": ["test"],
                    "maxConcurrent": 1
                },
                "android": {
                    "serial": "emulator-5562",
                    "avd": "test_avd"
                },
                "pathPrepend": [bin_dir]
            }),
        )
        .unwrap();

        write_script(
            &bin_dir.join("emulator"),
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"-avd\" ] && [ \"$2\" = \"test_avd\" ] && [ \"$3\" = \"-port\" ] && [ \"$4\" = \"5562\" ]; then\n  touch \"{}\"\nfi\n",
                marker.display()
            ),
        );

        write_script(
            &bin_dir.join("adb"),
            &format!(
                "#!/bin/sh\nif [ \"$1\" = \"-s\" ] && [ \"$2\" = \"emulator-5562\" ] && [ \"$3\" = \"get-state\" ]; then\n  if [ -f \"{}\" ]; then\n    echo \"device\"\n    exit 0\n  fi\n  echo \"adb: device 'emulator-5562' not found\" >&2\n  exit 1\nfi\nif [ \"$1\" = \"-s\" ] && [ \"$2\" = \"emulator-5562\" ] && [ \"$3\" = \"shell\" ] && [ \"$4\" = \"getprop\" ] && [ \"$5\" = \"sys.boot_completed\" ]; then\n  if [ -f \"{}\" ]; then\n    echo \"1\"\n    exit 0\n  fi\n  exit 1\nfi\nexit 1\n",
                marker.display(),
                marker.display()
            ),
        );

        assert_eq!(run_execute(tmp.path(), "local", "j-boot", "boot-test", &[]), 0);
        let res = read_result(tmp.path(), "j-boot");
        assert_eq!(res["exitCode"], 0);
        assert!(res.get("fault").is_none());
        assert!(marker.exists());
        assert_eq!(
            fs::read_to_string(runtime_dir(tmp.path()).join("j-boot/artifacts/serial.txt"))
                .unwrap()
                .trim(),
            "emulator-5562"
        );
        assert!(runtime_dir(tmp.path())
            .join("j-boot/android-emulator.log")
            .exists());
    }
}
