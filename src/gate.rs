// INPUT: root, caller_flag, args, SSH_ORIGINAL_COMMAND env, stdin (push); fleet/{local.json,tasks.json}, runtime/<jobId>/; crate::{config, runtime, archive, executor, invite, monitor}
// OUTPUT: pub fn run_gate(root: &Path, caller_flag: Option<&str>, args: &[String]) -> i32
// POS: SSH 强制命令入口与本机调用统一守卫（解析、策略、可见性、audit.log 留痕、子命令分发与严格退出码）

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use chrono::{SecondsFormat, Utc};
use serde_json::{json, Value};

use crate::archive::{pack_dir_tar_gz, unpack_scripts_tar_gz};
use crate::config::{
    bind_params, check_policy, load_tasks, parse_gate_command, validate_caller_name, GateCmd,
    GateError, GateErrorCode, LocalConfig, PolicyConfig, TaskRegistry,
};
use crate::executor::run_cancel;
use crate::runtime::{
    append_audit, audit_line, build_probe_json, fleet_dir, is_pid_alive, read_pid_file,
    read_running_status, runtime_dir, scripts_dir, write_human_ack, write_json_atomic,
};

const TASKS_UNAVAILABLE: &str = "tasks registry unavailable";

enum GateFailure {
    Gate(GateError),
    Fault(String),
}

struct GateRunLockGuard {
    file: File,
}

impl GateRunLockGuard {
    fn acquire(runtime: &Path) -> io::Result<Self> {
        fs::create_dir_all(runtime)?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(runtime.join(".gate-run.lock"))?;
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
        Ok(Self { file })
    }
}

impl Drop for GateRunLockGuard {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn exit_code_for_gate_error(err: &GateError) -> i32 {
    match err.code {
        GateErrorCode::Denied => 2,
        GateErrorCode::Policy => 3,
    }
}

fn write_audit_entry(
    root: &Path,
    caller: &str,
    cmd: Option<&GateCmd>,
    decision: &str,
    error: Option<&GateError>,
    raw: Option<&str>,
) -> Result<(), String> {
    let ts = now_iso();
    let line = audit_line(&ts, caller, cmd, decision, error, raw);
    append_audit(root, &line).map_err(|e| format!("cannot write audit log: {e}"))
}

fn read_local_config(root: &Path) -> Result<LocalConfig, String> {
    let text = fs::read_to_string(fleet_dir(root).join("local.json"))
        .map_err(|e| format!("cannot read local.json: {e}"))?;
    serde_json::from_str::<LocalConfig>(&text).map_err(|e| format!("invalid local.json: {e}"))
}

fn read_tasks_with_error(root: &Path) -> (TaskRegistry, Option<String>) {
    let path = fleet_dir(root).join("tasks.json");
    match fs::read_to_string(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (TaskRegistry::new(), None),
        Err(e) => (TaskRegistry::new(), Some(e.to_string())),
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Err(e) => (TaskRegistry::new(), Some(e.to_string())),
            Ok(val) => match load_tasks(&val) {
                Ok(reg) => (reg, None),
                Err(e) => (TaskRegistry::new(), Some(e)),
            },
        },
    }
}

fn read_job_caller(root: &Path, job_id: &str) -> Option<String> {
    let text = fs::read_to_string(runtime_dir(root).join(job_id).join("job.json")).ok()?;
    let val: Value = serde_json::from_str(&text).ok()?;
    val.get("caller")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn check_job_visibility(
    policy: &PolicyConfig,
    cmd: &GateCmd,
    caller: &str,
    job_caller: Option<&str>,
) -> Result<(), GateError> {
    let Some(job_id) = cmd.job_id() else {
        return Ok(());
    };
    if matches!(cmd, GateCmd::Run { .. }) {
        return Ok(());
    }
    if caller == "local" || policy.callers.is_none() {
        return Ok(());
    }
    if job_caller == Some(caller) {
        Ok(())
    } else {
        Err(GateError::policy(format!(
            "job not visible to {caller}: {job_id}"
        )))
    }
}

fn check_human_ack_ready(job_dir: &Path, id: &str) -> Result<(), GateError> {
    if job_dir.join("result.json").exists() {
        return Err(GateError::denied("no current human request"));
    }
    let alive = read_pid_file(&job_dir.join("executor.pid"))
        .map(is_pid_alive)
        .unwrap_or(false);
    if !alive {
        return Err(GateError::denied("executor is not alive"));
    }
    let req_text = fs::read_to_string(job_dir.join("human-request.json"))
        .map_err(|_| GateError::denied("human request id does not match"))?;
    let req_val: Value = serde_json::from_str(&req_text)
        .map_err(|_| GateError::denied("human request id does not match"))?;
    let req_id = req_val.get("id").and_then(Value::as_str);
    let text_ok = req_val
        .get("text")
        .and_then(Value::as_str)
        .map_or(false, |s| {
            let len = s.encode_utf16().count();
            len > 0 && len <= 300
        });
    let timeout_ok = req_val
        .get("timeoutSecs")
        .and_then(Value::as_i64)
        .map_or(false, |t| (1..=1800).contains(&t));
    if req_id == Some(id) && text_ok && timeout_ok {
        Ok(())
    } else {
        Err(GateError::denied("human request id does not match"))
    }
}

fn parse_and_authorize(
    root: &Path,
    caller: &str,
    original: &str,
) -> Result<(GateCmd, Option<GateRunLockGuard>), GateFailure> {
    let mut parsed_cmd: Option<GateCmd> = None;
    let mut audited_err: Option<GateError> = None;

    let res: Result<(GateCmd, Option<GateRunLockGuard>), GateFailure> = (|| {
        let mut run_lock: Option<GateRunLockGuard> = None;
        let cmd = parse_gate_command(original).map_err(GateFailure::Gate)?;
        parsed_cmd = Some(cmd.clone());

        let local = read_local_config(root).map_err(GateFailure::Fault)?;
        let (tasks, tasks_err) = read_tasks_with_error(root);

        if let Some(ref err_msg) = tasks_err {
            if matches!(cmd, GateCmd::Run { .. }) {
                let full_err = GateError::denied(format!("tasks.json invalid: {err_msg}"));
                audited_err = Some(full_err.clone());
                let exposed = if caller == "local" {
                    full_err
                } else {
                    GateError::denied(TASKS_UNAVAILABLE)
                };
                return Err(GateFailure::Gate(exposed));
            }
        }

        check_policy(&local.policy, &cmd, caller, &tasks).map_err(GateFailure::Gate)?;

        if let GateCmd::Run { task, pairs, .. } = &cmd {
            let task_def = tasks
                .get(task)
                .ok_or_else(|| GateFailure::Gate(GateError::denied(format!("unknown task: {task}"))))?;
            bind_params(task_def, pairs).map_err(GateFailure::Gate)?;
            run_lock = Some(
                GateRunLockGuard::acquire(&runtime_dir(root))
                    .map_err(|e| GateFailure::Fault(format!("cannot acquire run lock: {e}")))?,
            );
            crate::monitor::check_caller_quota(root, &local.policy, caller).map_err(|e| {
                GateFailure::Gate(match e.code {
                    GateErrorCode::Policy => e,
                    GateErrorCode::Denied => GateError::policy(e.message),
                })
            })?;
        }

        if let Some(job_id) = cmd.job_id() {
            if !matches!(cmd, GateCmd::Run { .. }) {
                let job_caller = read_job_caller(root, job_id);
                check_job_visibility(&local.policy, &cmd, caller, job_caller.as_deref())
                    .map_err(GateFailure::Gate)?;
            }
        }

        if let GateCmd::Ack { job_id, id } = &cmd {
            check_human_ack_ready(&runtime_dir(root).join(job_id), id)
                .map_err(GateFailure::Gate)?;
        }

        Ok((cmd, run_lock))
    })();

    if let Err(ref failure) = res {
        let fallback_err;
        let audit_err_ref = match (&audited_err, failure) {
            (Some(e), _) => Some(e),
            (None, GateFailure::Gate(e)) => Some(e),
            (None, GateFailure::Fault(msg)) => {
                fallback_err = GateError::denied(msg.clone());
                Some(&fallback_err)
            }
        };
        if let Err(audit_e) =
            write_audit_entry(root, caller, parsed_cmd.as_ref(), "deny", audit_err_ref, Some(original))
        {
            return Err(GateFailure::Fault(audit_e));
        }
    }

    res
}

fn resolve_caller_and_command(
    caller_flag: Option<&str>,
    args: &[String],
    ssh_original: Option<&str>,
) -> (String, String, Option<GateError>) {
    match ssh_original {
        Some(orig) => {
            let mut caller = "unnamed".to_string();
            let mut bad = None;
            if let Some(flag) = caller_flag {
                if let Err(e) = validate_caller_name(flag) {
                    bad = Some(e);
                } else {
                    caller = flag.to_string();
                }
            }
            (caller, orig.to_string(), bad)
        }
        None => ("local".to_string(), args.join(" "), None),
    }
}

fn exec_run(
    root: &Path,
    caller: &str,
    original: &str,
    cmd: &GateCmd,
    exe_override: Option<&Path>,
    run_lock: Option<GateRunLockGuard>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let GateCmd::Run {
        job_id,
        task,
        pairs,
    } = cmd
    else {
        let _ = writeln!(stderr, "gate: error: unreachable verb");
        return 4;
    };

    let rt = runtime_dir(root);
    let job_dir = rt.join(job_id);

    if job_dir.exists() {
        let err = GateError::denied(format!("job exists: {job_id}"));
        if let Err(e) = write_audit_entry(root, caller, Some(cmd), "deny", Some(&err), Some(original))
        {
            let _ = writeln!(stderr, "gate: error: {e}");
            return 4;
        }
        let _ = writeln!(stderr, "gate: {err}");
        return 2;
    }

    if let Err(e) = fs::create_dir_all(&rt).and_then(|_| fs::create_dir(&job_dir)) {
        let _ = writeln!(stderr, "gate: error: cannot create job dir: {e}");
        return 4;
    }

    if let Err(e) = write_audit_entry(root, caller, Some(cmd), "allow", None, Some(original)) {
        let _ = fs::remove_dir(&job_dir);
        let _ = writeln!(stderr, "gate: error: {e}");
        return 4;
    }

    if let Err(e) = write_json_atomic(
        &job_dir.join("job.json"),
        &json!({
            "jobId": job_id,
            "caller": caller,
            "startedAt": now_iso(),
        }),
    ) {
        let _ = fs::remove_dir_all(&job_dir);
        let _ = writeln!(stderr, "gate: error: cannot write job.json: {e}");
        return 4;
    }

    let exe_path = match exe_override {
        Some(p) => p.to_path_buf(),
        None => match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                let _ = writeln!(stderr, "gate: error: cannot resolve current executable: {e}");
                return 4;
            }
        },
    };

    let log_out = match OpenOptions::new()
        .create(true)
        .append(true)
        .open(job_dir.join("executor.log"))
    {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(stderr, "gate: error: cannot open executor.log: {e}");
            return 4;
        }
    };
    let log_err = match log_out.try_clone() {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(stderr, "gate: error: cannot clone executor.log fd: {e}");
            return 4;
        }
    };

    let mut child_cmd = Command::new(&exe_path);
    child_cmd
        .arg("execute")
        .arg("--root")
        .arg(root)
        .arg("--caller")
        .arg(caller)
        .arg(job_id)
        .arg(task)
        .args(pairs)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    unsafe {
        child_cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }

    let child = match child_cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(stderr, "gate: error: cannot spawn executor: {e}");
            return 4;
        }
    };

    if let Err(e) = fs::write(job_dir.join("executor.pid"), format!("{}\n", child.id())) {
        let _ = writeln!(stderr, "gate: error: cannot write executor.pid: {e}");
        return 4;
    }

    drop(run_lock);

    if caller != "local" {
        crate::invite::send_macos_notification("Fleet", &format!("{caller} 启动了任务 {task}"));
    }

    let _ = writeln!(stdout, "started {job_id}");
    0
}

fn run_gate_io(
    root: &Path,
    caller_flag: Option<&str>,
    args: &[String],
    ssh_original_override: Option<Option<&str>>,
    exe_override: Option<&Path>,
    stdin: &mut dyn Read,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let env_ssh = if ssh_original_override.is_none() {
        std::env::var_os("SSH_ORIGINAL_COMMAND")
            .map(|v| v.to_string_lossy().into_owned())
    } else {
        None
    };
    let ssh_original = match ssh_original_override {
        Some(v) => v,
        None => env_ssh.as_deref(),
    };

    let (caller, original, bad_caller) =
        resolve_caller_and_command(caller_flag, args, ssh_original);

    if let Some(err) = bad_caller {
        if let Err(e) = write_audit_entry(root, &caller, None, "deny", Some(&err), Some(&original))
        {
            let _ = writeln!(stderr, "gate: error: {e}");
            return 4;
        }
        let _ = writeln!(stderr, "gate: {err}");
        return 2;
    }

    let (cmd, run_lock) = match parse_and_authorize(root, &caller, &original) {
        Ok(res) => res,
        Err(GateFailure::Gate(err)) => {
            let _ = writeln!(stderr, "gate: {err}");
            return exit_code_for_gate_error(&err);
        }
        Err(GateFailure::Fault(msg)) => {
            let _ = writeln!(stderr, "gate: error: {msg}");
            return 4;
        }
    };

    if matches!(cmd, GateCmd::Run { .. }) {
        return exec_run(
            root,
            &caller,
            &original,
            &cmd,
            exe_override,
            run_lock,
            stdout,
            stderr,
        );
    }

    if let Err(e) = write_audit_entry(root, &caller, Some(&cmd), "allow", None, Some(&original)) {
        let _ = writeln!(stderr, "gate: error: {e}");
        return 4;
    }

    match cmd {
        GateCmd::Probe => match build_probe_json(root, &caller) {
            Ok(val) => {
                if let Err(e) = writeln!(stdout, "{val}") {
                    let _ = writeln!(stderr, "gate: error: {e}");
                    return 4;
                }
                0
            }
            Err(e) => {
                let _ = writeln!(stderr, "gate: error: {e}");
                4
            }
        },
        GateCmd::Push => {
            let mut bytes = Vec::new();
            if let Err(e) = stdin.read_to_end(&mut bytes) {
                let _ = writeln!(stderr, "gate: error: cannot read push archive: {e}");
                return 4;
            }
            match unpack_scripts_tar_gz(&bytes, &scripts_dir(root)) {
                Ok(_) => 0,
                Err(err) => {
                    if err.message.starts_with("io error:") {
                        let _ = writeln!(stderr, "gate: error: {}", err.message);
                        4
                    } else {
                        let _ = writeln!(stderr, "gate: {err}");
                        exit_code_for_gate_error(&err)
                    }
                }
            }
        }
        GateCmd::Status { job_id } => {
            let job_dir = runtime_dir(root).join(&job_id);
            if !job_dir.is_dir() {
                return 1;
            }
            let status_val = read_running_status(&job_dir, &job_id);
            if let Err(e) = writeln!(stdout, "{status_val}") {
                let _ = writeln!(stderr, "gate: error: {e}");
                return 4;
            }
            0
        }
        GateCmd::Ack { job_id, id } => {
            let job_dir = runtime_dir(root).join(&job_id);
            if let Err(msg) = write_human_ack(&job_dir, &id) {
                let err = GateError::denied(msg);
                let ack_cmd = GateCmd::Ack { job_id, id };
                if let Err(ae) = write_audit_entry(
                    root,
                    &caller,
                    Some(&ack_cmd),
                    "deny",
                    Some(&err),
                    Some(&original),
                ) {
                    let _ = writeln!(stderr, "gate: error: {ae}");
                    return 4;
                }
                let _ = writeln!(stderr, "gate: {err}");
                return 2;
            }
            0
        }
        GateCmd::Fetch { job_id } => {
            let job_dir = runtime_dir(root).join(&job_id);
            if !job_dir.is_dir() {
                return 1;
            }
            match pack_dir_tar_gz(&job_dir) {
                Ok(bytes) => {
                    if let Err(e) = stdout.write_all(&bytes).and_then(|_| stdout.flush()) {
                        let _ = writeln!(stderr, "gate: error: {e}");
                        return 4;
                    }
                    0
                }
                Err(e) => {
                    let _ = writeln!(stderr, "gate: error: {e}");
                    4
                }
            }
        }
        GateCmd::Cancel { job_id } => {
            let rc = run_cancel(root, &job_id);
            if rc == 0 {
                let _ = writeln!(stdout, "cancelled {job_id}");
            }
            rc
        }
        GateCmd::Run { .. } => unreachable!(),
    }
}

/// Gate 主入口：对齐 `gate.sh` + `lib/gate-cli.mjs` 完整合同
pub fn run_gate(root: &Path, caller_flag: Option<&str>, args: &[String]) -> i32 {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_gate_io(
        root,
        caller_flag,
        args,
        None,
        None,
        &mut stdin,
        &mut stdout,
        &mut stderr,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{pack_scripts_tar_gz, unpack_dir_tar_gz};
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn make_root(local_val: Value, tasks_val: Option<Value>) -> TempDir {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(fleet_dir(root)).unwrap();
        fs::create_dir_all(scripts_dir(root)).unwrap();
        write_json_atomic(&fleet_dir(root).join("local.json"), &local_val).unwrap();
        if let Some(t) = tasks_val {
            write_json_atomic(&fleet_dir(root).join("tasks.json"), &t).unwrap();
        }
        tmp
    }

    fn base_local() -> Value {
        json!({
            "name": "test-host",
            "policy": {
                "enabled": true,
                "classes": ["caller-code", "test"],
                "maxConcurrent": 2
            }
        })
    }

    fn base_tasks() -> Value {
        json!({
            "tasks": {
                "t-test": { "class": "test", "cmd": ["/usr/bin/true"], "timeoutSecs": 60 },
                "t-build": { "class": "build", "cmd": ["/usr/bin/true"], "timeoutSecs": 60 },
                "t-code": { "class": "caller-code", "cmd": ["node", "scripts/a.mjs"], "timeoutSecs": 60 },
                "t-ref": {
                    "class": "test",
                    "cmd": ["/usr/bin/true", "{{ref}}"],
                    "params": { "ref": { "pattern": "^[A-Za-z0-9._/-]+$", "required": true } }
                }
            }
        })
    }

    struct GateOut {
        code: i32,
        stdout: Vec<u8>,
        stderr: String,
    }

    fn call_gate(
        root: &Path,
        caller_flag: Option<&str>,
        args: &[&str],
        ssh_orig: Option<&str>,
        stdin_bytes: &[u8],
        exe_override: Option<&Path>,
    ) -> GateOut {
        let args_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let mut stdin = Cursor::new(stdin_bytes);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_gate_io(
            root,
            caller_flag,
            &args_vec,
            Some(ssh_orig),
            exe_override,
            &mut stdin,
            &mut stdout,
            &mut stderr,
        );
        GateOut {
            code,
            stdout,
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        }
    }

    fn read_audit(root: &Path) -> Vec<Value> {
        let text = fs::read_to_string(runtime_dir(root).join("audit.log")).unwrap();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn remote_and_local_caller_rules_and_audit() {
        let tmp = make_root(base_local(), Some(base_tasks()));

        // Remote without --caller -> caller becomes unnamed
        let res = call_gate(tmp.path(), None, &[], Some("status missing"), b"", None);
        assert_eq!(res.code, 1);

        // Remote with reserved --caller local / unnamed / bad -> denied (2) and audited
        for bad in ["local", "unnamed", "BadCaller"] {
            let r = call_gate(tmp.path(), Some(bad), &[], Some("probe"), b"", None);
            assert_eq!(r.code, 2, "caller={bad}");
            assert!(r.stderr.starts_with("gate: denied:"));
            assert!(r.stdout.is_empty());
        }

        // Local ignores --caller even if reserved or invalid
        let loc = call_gate(tmp.path(), Some("BadCaller"), &["status", "missing"], None, b"", None);
        assert_eq!(loc.code, 1);

        let audits = read_audit(tmp.path());
        assert_eq!(audits[0]["caller"], "unnamed");
        assert_eq!(audits[0]["decision"], "allow");
        assert_eq!(audits[1]["decision"], "deny");
        assert_eq!(audits.last().unwrap()["caller"], "local");
    }

    #[test]
    fn policy_disabled_class_and_caller_visibility() {
        let local = json!({
            "name": "h1",
            "policy": {
                "enabled": true,
                "classes": ["test"],
                "callers": {
                    "alice": { "tasks": ["t-test"] },
                    "bob": { "tasks": ["t-test"] }
                }
            }
        });
        let tmp = make_root(local, Some(base_tasks()));

        // Unlisted remote caller rejected even for probe -> 3
        let eve = call_gate(tmp.path(), Some("eve"), &[], Some("probe"), b"", None);
        assert_eq!(eve.code, 3);
        assert!(eve.stderr.starts_with("gate: policy:"));

        // Disabled class -> 3
        let build = call_gate(tmp.path(), Some("alice"), &[], Some("run j1 t-build"), b"", None);
        assert_eq!(build.code, 3);
        assert!(!runtime_dir(tmp.path()).join("j1").exists());

        // Unknown task -> 2
        let unk = call_gate(tmp.path(), Some("alice"), &[], Some("run j1 no-such"), b"", None);
        assert_eq!(unk.code, 2);

        // Caller job visibility isolation
        let j_alice = runtime_dir(tmp.path()).join("j-alice");
        fs::create_dir_all(&j_alice).unwrap();
        write_json_atomic(
            &j_alice.join("job.json"),
            &json!({"jobId": "j-alice", "caller": "alice"}),
        )
        .unwrap();
        write_json_atomic(
            &j_alice.join("result.json"),
            &json!({"jobId": "j-alice", "exitCode": 0}),
        )
        .unwrap();

        let bob_status = call_gate(tmp.path(), Some("bob"), &[], Some("status j-alice"), b"", None);
        assert_eq!(bob_status.code, 3);
        let alice_status =
            call_gate(tmp.path(), Some("alice"), &[], Some("status j-alice"), b"", None);
        assert_eq!(alice_status.code, 0);
        let local_status = call_gate(tmp.path(), None, &["status", "j-alice"], None, b"", None);
        assert_eq!(local_status.code, 0);
    }

    #[test]
    fn corrupt_tasks_json_blocks_run_without_leaking_to_remote() {
        let tmp = make_root(base_local(), None);
        fs::write(fleet_dir(tmp.path()).join("tasks.json"), "{bad json").unwrap();

        let rem = call_gate(tmp.path(), Some("alice"), &[], Some("run j1 t-test"), b"", None);
        assert_eq!(rem.code, 2);
        assert!(rem.stderr.contains("tasks registry unavailable"));
        assert!(!runtime_dir(tmp.path()).join("j1").exists());

        let loc = call_gate(tmp.path(), None, &["run", "j1", "t-test"], None, b"", None);
        assert_eq!(loc.code, 2);
        assert!(loc.stderr.contains("tasks.json invalid"));

        let audits = read_audit(tmp.path());
        assert!(audits[0]["reason"]
            .as_str()
            .unwrap()
            .contains("tasks.json invalid"));
    }

    #[test]
    fn push_and_fetch_roundtrip_and_rejections() {
        let tmp = make_root(base_local(), Some(base_tasks()));
        let src = TempDir::new().unwrap();
        fs::write(src.path().join("a.mjs"), b"export const x = 1;\n").unwrap();
        fs::write(src.path().join("bad.sh"), b"echo nope\n").unwrap();

        let good_tgz = pack_scripts_tar_gz(src.path(), &["a.mjs".to_string()]).unwrap();
        let bad_tgz = pack_scripts_tar_gz(src.path(), &["bad.sh".to_string()]).unwrap();

        let r_bad = call_gate(tmp.path(), None, &[], Some("push"), &bad_tgz, None);
        assert_eq!(r_bad.code, 2);
        assert!(!scripts_dir(tmp.path()).join("bad.sh").exists());

        let r_ok = call_gate(tmp.path(), None, &[], Some("push"), &good_tgz, None);
        assert_eq!(r_ok.code, 0);
        assert_eq!(
            fs::read_to_string(scripts_dir(tmp.path()).join("a.mjs")).unwrap(),
            "export const x = 1;\n"
        );

        // fetch missing -> 1, fetch existing -> tar.gz
        let f_miss = call_gate(tmp.path(), None, &["fetch", "no-job"], None, b"", None);
        assert_eq!(f_miss.code, 1);

        let jdir = runtime_dir(tmp.path()).join("j-fetch");
        fs::create_dir_all(jdir.join("artifacts")).unwrap();
        fs::write(jdir.join("artifacts/hi.txt"), b"hello").unwrap();
        let f_ok = call_gate(tmp.path(), None, &["fetch", "j-fetch"], None, b"", None);
        assert_eq!(f_ok.code, 0);
        let dest = TempDir::new().unwrap();
        unpack_dir_tar_gz(&f_ok.stdout, dest.path()).unwrap();
        assert_eq!(
            fs::read_to_string(dest.path().join("artifacts/hi.txt")).unwrap(),
            "hello"
        );
    }

    #[test]
    fn run_spawns_background_executor_writes_job_and_pid_and_blocks_duplicates() {
        let tmp = make_root(base_local(), Some(base_tasks()));
        let fake_exe = tmp.path().join("fake-fleet.sh");
        let args_log = tmp.path().join("exe-args.txt");
        fs::write(
            &fake_exe,
            format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\n", args_log.display()),
        )
        .unwrap();
        fs::set_permissions(&fake_exe, fs::Permissions::from_mode(0o755)).unwrap();

        let r = call_gate(
            tmp.path(),
            Some("alice"),
            &[],
            Some("run j-bg t-ref ref=main"),
            b"",
            Some(&fake_exe),
        );
        assert_eq!(r.code, 0, "stderr={}", r.stderr);
        assert_eq!(String::from_utf8_lossy(&r.stdout), "started j-bg\n");

        let jdir = runtime_dir(tmp.path()).join("j-bg");
        let job: Value =
            serde_json::from_str(&fs::read_to_string(jdir.join("job.json")).unwrap()).unwrap();
        assert_eq!(job["jobId"], "j-bg");
        assert_eq!(job["caller"], "alice");
        assert!(read_pid_file(&jdir.join("executor.pid")).is_some());

        // Duplicate jobId rejected with 2
        let dup = call_gate(
            tmp.path(),
            Some("alice"),
            &[],
            Some("run j-bg t-ref ref=main"),
            b"",
            Some(&fake_exe),
        );
        assert_eq!(dup.code, 2);

        // Wait briefly for fake_exe to finish writing args
        for _ in 0..50 {
            if args_log.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let recorded: Vec<String> = fs::read_to_string(&args_log)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            recorded,
            vec![
                "execute",
                "--root",
                &tmp.path().to_string_lossy(),
                "--caller",
                "alice",
                "j-bg",
                "t-ref",
                "ref=main",
            ]
        );
    }

    #[test]
    fn status_ack_and_cancel_flows() {
        let tmp = make_root(base_local(), Some(base_tasks()));
        let jdir = runtime_dir(tmp.path()).join("j-human");
        fs::create_dir_all(&jdir).unwrap();
        let self_pid = std::process::id() as i32;
        fs::write(jdir.join("executor.pid"), format!("{self_pid}\n")).unwrap();
        write_json_atomic(
            &jdir.join("human-request.json"),
            &json!({"id": "step_1", "text": "tap button", "timeoutSecs": 60}),
        )
        .unwrap();

        let st = call_gate(tmp.path(), None, &["status", "j-human"], None, b"", None);
        assert_eq!(st.code, 0);
        let st_json: Value = serde_json::from_slice(&st.stdout).unwrap();
        assert_eq!(st_json["state"], "waiting-human");
        assert_eq!(st_json["id"], "step_1");

        // Wrong ack id -> 2
        let bad_ack = call_gate(tmp.path(), None, &["ack", "j-human", "wrong"], None, b"", None);
        assert_eq!(bad_ack.code, 2);

        // Matching ack id -> 0
        let ok_ack = call_gate(tmp.path(), None, &["ack", "j-human", "step_1"], None, b"", None);
        assert_eq!(ok_ack.code, 0);
        assert!(jdir.join("human-ack-step_1").exists());

        // Cancel missing job -> 1, cancel finished job -> 0 + "cancelled <id>"
        let c_miss = call_gate(tmp.path(), None, &["cancel", "no-job"], None, b"", None);
        assert_eq!(c_miss.code, 1);
        write_json_atomic(&jdir.join("result.json"), &json!({"jobId": "j-human", "exitCode": 0}))
            .unwrap();
        let c_done = call_gate(tmp.path(), None, &["cancel", "j-human"], None, b"", None);
        assert_eq!(c_done.code, 0);
        assert_eq!(String::from_utf8_lossy(&c_done.stdout), "cancelled j-human\n");
    }

    #[test]
    fn audit_failure_returns_4_and_blocks_execution() {
        let tmp = make_root(base_local(), Some(base_tasks()));
        // Make `runtime` a regular file so audit.log cannot be opened inside it
        fs::write(runtime_dir(tmp.path()), b"not-a-dir").unwrap();

        let r = call_gate(tmp.path(), None, &["status", "j1"], None, b"", None);
        assert_eq!(r.code, 4);
        assert!(r.stdout.is_empty());
        assert!(r.stderr.starts_with("gate: error:"));
    }

    #[test]
    fn probe_outputs_single_line_json_even_when_disabled() {
        let mut local = base_local();
        local["policy"]["enabled"] = json!(false);
        local["facts"] = json!({"xcode": "16.1"});
        let tmp = make_root(local, Some(base_tasks()));

        let res = call_gate(tmp.path(), None, &[], Some("probe"), b"", None);
        assert_eq!(res.code, 0, "stderr={}", res.stderr);
        let line = String::from_utf8_lossy(&res.stdout);
        assert_eq!(line.lines().count(), 1);
        let val: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(val["enabled"], false);
        assert_eq!(val["facts"]["xcode"], "16.1");
        assert!(val["tasks"].as_object().unwrap().is_empty());
    }

    #[test]
    fn remote_run_rejected_when_daily_max_jobs_reached_and_audited() {
        let local = json!({
            "name": "h1",
            "policy": {
                "enabled": true,
                "classes": ["test"],
                "callers": {
                    "alice": { "tasks": ["t-test"], "dailyMaxJobs": 1 }
                }
            }
        });
        let tmp = make_root(local, Some(base_tasks()));

        let now = now_iso();
        let done_dir = runtime_dir(tmp.path()).join("j-done");
        fs::create_dir_all(&done_dir).unwrap();
        write_json_atomic(
            &done_dir.join("job.json"),
            &json!({ "jobId": "j-done", "caller": "alice", "startedAt": now }),
        )
        .unwrap();
        write_json_atomic(
            &done_dir.join("result.json"),
            &json!({
                "jobId": "j-done",
                "caller": "alice",
                "exitCode": 0,
                "startedAt": now,
                "endedAt": now
            }),
        )
        .unwrap();

        let res = call_gate(tmp.path(), Some("alice"), &[], Some("run j-next t-test"), b"", None);
        assert_eq!(res.code, 3, "stderr={}", res.stderr);
        assert!(res.stderr.contains("daily job limit"), "stderr={}", res.stderr);
        assert!(!runtime_dir(tmp.path()).join("j-next").exists());

        let audits = read_audit(tmp.path());
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0]["decision"], "deny");
        assert!(audits[0]["reason"]
            .as_str()
            .unwrap()
            .contains("daily job limit"));
    }
}
