// INPUT: flate2 / tar / serde / serde_json / libc; crate::config::{GateError, HostEntry, validate_archive_entries}
// OUTPUT: select_push_files, pack_scripts_tar_gz, unpack_scripts_tar_gz, pack_dir_tar_gz, unpack_dir_tar_gz, SshOutput, ssh_exec, MaxLoadLimit, parse_max_load, PickLimits, PickResult, pick_host, run_doctor, run_init
// POS: fleet tar.gz 打包与两阶段安全解包、SSH 传输封装、pick_host 选机算法、doctor 自检与 init 脚手架

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use tar::{Archive, Builder, EntryType};

use crate::config::{validate_archive_entries, GateError, HostEntry};

/// Checks if a file name in `scripts/` is referenced by any `name=value` pair
/// (either exact value equality `v == name` or `+bundle:<name>` inside a refspec list).
fn args_reference(name: &str, pairs: &[String]) -> bool {
    let needle = format!("+bundle:{name},");
    for kv in pairs {
        let Some((_, v)) = kv.split_once('=') else {
            continue;
        };
        if v == name {
            return true;
        }
        let wrapped = format!(",{v},");
        if wrapped.contains(&needle) {
            return true;
        }
    }
    false
}

/// Collects regular files to push from `scripts_dir`:
/// all `.mjs` / `.json` regular files, plus `.bundle` / `.apk` / `.app.zip` regular files
/// referenced in `pairs` via `v == name` or `+bundle:<name>`.
/// Ignores directories, symlinks, and dotfiles; returns sorted deduplicated file names.
pub fn select_push_files(scripts_dir: &Path, pairs: &[String]) -> io::Result<Vec<String>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(scripts_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if !file_type.is_file() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let always = name.ends_with(".mjs") || name.ends_with(".json");
        let big =
            name.ends_with(".bundle") || name.ends_with(".apk") || name.ends_with(".app.zip");
        if always || (big && args_reference(&name, pairs)) {
            files.push(name);
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

/// Packs the listed flat file names from `scripts_dir` into a standard `tar.gz` byte buffer
/// without AppleDouble (`._*`) metadata entries.
pub fn pack_scripts_tar_gz(scripts_dir: &Path, file_names: &[String]) -> io::Result<Vec<u8>> {
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = Builder::new(encoder);
    for name in file_names {
        if name.is_empty()
            || name.starts_with('.')
            || name.contains('/')
            || name.contains('\\')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid script entry name: {name}"),
            ));
        }
        let full_path = scripts_dir.join(name);
        let meta = fs::symlink_metadata(&full_path)?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("script entry is not a regular file: {name}"),
            ));
        }
        let mut file = File::open(&full_path)?;
        builder.append_file(name, &mut file)?;
    }
    let encoder = builder.into_inner()?;
    encoder.finish()
}

/// Two-phase safe extraction of a `push` tar.gz archive into `scripts_dir`.
/// Phase 1 reads and validates the entire archive in memory: non-empty, every entry
/// must be `EntryType::Regular`, and all names must pass `validate_archive_entries`.
/// Phase 2 writes validated entries to `scripts_dir` (never modifies `scripts_dir` on failure).
pub fn unpack_scripts_tar_gz(bytes: &[u8], scripts_dir: &Path) -> Result<usize, GateError> {
    if bytes.is_empty() {
        return Err(GateError::denied("archive: empty"));
    }

    let decoder = GzDecoder::new(bytes);
    let mut archive = Archive::new(decoder);
    let mut parsed: Vec<(String, Vec<u8>, u32)> = Vec::new();
    let mut names: Vec<String> = Vec::new();

    {
        let entries = archive
            .entries()
            .map_err(|e| GateError::denied(format!("archive: unreadable: {e}")))?;
        for entry_res in entries {
            let mut entry = entry_res
                .map_err(|e| GateError::denied(format!("archive: unreadable entry: {e}")))?;
            if entry.header().entry_type() != EntryType::Regular {
                return Err(GateError::denied("archive has non-regular entries"));
            }
            let raw_name = entry.path_bytes();
            let name = std::str::from_utf8(&raw_name)
                .map_err(|_| GateError::denied("archive: non-utf8 entry name"))?
                .to_string();
            let mode = entry.header().mode().unwrap_or(0o644);
            let mut content = Vec::new();
            entry
                .read_to_end(&mut content)
                .map_err(|e| GateError::denied(format!("archive: failed to read entry: {e}")))?;
            names.push(name.clone());
            parsed.push((name, content, mode));
        }
    }

    // Drain any remaining padding blocks so GzDecoder verifies the gzip CRC32/ISIZE trailer.
    let mut decoder = archive.into_inner();
    io::copy(&mut decoder, &mut io::sink())
        .map_err(|e| GateError::denied(format!("archive: invalid gzip stream: {e}")))?;

    validate_archive_entries(&names)?;

    fs::create_dir_all(scripts_dir)
        .map_err(|e| GateError::denied(format!("io error: create scripts dir: {e}")))?;

    for (name, content, mode) in &parsed {
        let dest = scripts_dir.join(name);
        fs::write(&dest, content)
            .map_err(|e| GateError::denied(format!("io error: write {name}: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode((*mode & 0o777) | 0o200);
            fs::set_permissions(&dest, perms)
                .map_err(|e| GateError::denied(format!("io error: chmod {name}: {e}")))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
    }

    Ok(parsed.len())
}

/// Recursively appends regular files and directories under `dir` to `builder`
/// while skipping symlinks (including broken symlinks and external links).
fn append_dir_no_symlinks<W: Write>(
    builder: &mut Builder<W>,
    dir: &Path,
    rel_prefix: &Path,
) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let rel = rel_prefix.join(entry.file_name());
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            builder.append_dir(&rel, &path)?;
            append_dir_no_symlinks(builder, &path, &rel)?;
        } else if ft.is_file() {
            builder.append_path_with_name(&path, &rel)?;
        }
    }
    Ok(())
}

/// Packs `dir` (typically `runtime/<jobId>/`) into a `tar.gz` byte stream for `fetch`,
/// skipping any symlinks instead of following or archiving them.
pub fn pack_dir_tar_gz(dir: &Path) -> io::Result<Vec<u8>> {
    if !dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("directory does not exist: {}", dir.display()),
        ));
    }
    let encoder = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = Builder::new(encoder);
    builder.follow_symlinks(false);
    append_dir_no_symlinks(&mut builder, dir, Path::new(""))?;
    let encoder = builder.into_inner()?;
    encoder.finish()
}

/// Validates and normalizes an archive entry path for `unpack_dir_tar_gz`,
/// rejecting absolute paths, NUL bytes, backslashes, and `..` traversal segments.
fn sanitize_fetch_rel_path(raw_name: &str) -> io::Result<PathBuf> {
    if raw_name.is_empty()
        || raw_name.starts_with('/')
        || raw_name.contains('\0')
        || raw_name.contains('\\')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsafe archive path: {raw_name}"),
        ));
    }
    let mut rel = PathBuf::new();
    for seg in raw_name.split('/') {
        if seg == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("path traversal in archive: {raw_name}"),
            ));
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        rel.push(seg);
    }
    Ok(rel)
}

/// Safely extracts a `fetch` `tar.gz` archive into `dest_dir`.
/// Validates every entry (only Regular/Directory allowed, no `..` or absolute paths,
/// valid gzip trailer) before writing anything to `dest_dir`.
pub fn unpack_dir_tar_gz(bytes: &[u8], dest_dir: &Path) -> io::Result<()> {
    if bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty fetch archive",
        ));
    }

    // Pass 1: validate headers and gzip stream integrity before touching `dest_dir`.
    {
        let decoder = GzDecoder::new(bytes);
        let mut archive = Archive::new(decoder);
        {
            for entry_res in archive.entries()? {
                let entry = entry_res?;
                let etype = entry.header().entry_type();
                if etype != EntryType::Regular && etype != EntryType::Directory {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("disallowed entry type in fetch archive: {etype:?}"),
                    ));
                }
                let raw_bytes = entry.path_bytes();
                let raw_name = std::str::from_utf8(&raw_bytes).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "non-utf8 path in fetch archive")
                })?;
                let rel = sanitize_fetch_rel_path(raw_name)?;
                if etype == EntryType::Regular && rel.as_os_str().is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "regular file with empty relative path",
                    ));
                }
            }
        }
        let mut decoder = archive.into_inner();
        io::copy(&mut decoder, &mut io::sink())?;
    }

    // Pass 2: extract validated entries into `dest_dir`.
    fs::create_dir_all(dest_dir)?;
    let decoder = GzDecoder::new(bytes);
    let mut archive = Archive::new(decoder);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let etype = entry.header().entry_type();
        let raw_bytes = entry.path_bytes();
        let raw_name = std::str::from_utf8(&raw_bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "non-utf8 path in fetch archive")
        })?;
        let rel = sanitize_fetch_rel_path(raw_name)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = dest_dir.join(&rel);
        if etype == EntryType::Directory {
            fs::create_dir_all(&target)?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&target)?;
            io::copy(&mut entry, &mut out)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(mode) = entry.header().mode() {
                    let _ = fs::set_permissions(&target, fs::Permissions::from_mode((mode & 0o777) | 0o200));
                }
            }
        }
    }

    Ok(())
}

/// Output captured from an SSH command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

/// Executes `ssh -o BatchMode=yes -o ConnectTimeout=8 -- <host_alias> <remote_cmd>`,
/// optionally streaming `stdin_bytes` (for `push`).
pub fn ssh_exec(
    host_alias: &str,
    remote_cmd: &str,
    stdin_bytes: Option<&[u8]>,
) -> io::Result<SshOutput> {
    let mut cmd = Command::new("ssh");
    cmd.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=8",
        "--",
        host_alias,
        remote_cmd,
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn()?;

    let output = if let Some(input) = stdin_bytes {
        let mut stdin = child.stdin.take();
        std::thread::scope(|s| {
            s.spawn(move || {
                if let Some(ref mut pipe) = stdin {
                    let _ = pipe.write_all(input);
                    let _ = pipe.flush();
                }
                drop(stdin);
            });
            child.wait_with_output()
        })?
    } else {
        child.wait_with_output()?
    };

    Ok(SshOutput {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: output.stdout,
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// Load1 upper bound specification: either an absolute value or a multiple of host cores.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MaxLoadLimit {
    Absolute(f64),
    Multiplier(f64),
}

/// Parses a `max_load` string matching `dispatch.sh` `FLEET_MAX_LOAD` rules:
/// a strictly positive number (`48`, `2.5`) or `<positive number>x` (`4x`, `1.5x`).
pub fn parse_max_load(s: &str) -> Result<MaxLoadLimit, String> {
    let (is_mult, num_str) = match s.strip_suffix('x') {
        Some(prefix) => (true, prefix),
        None => (false, s),
    };
    if !is_valid_positive_decimal(num_str) {
        return Err(format!(
            "max_load must be a positive number or <positive number>x: {s}"
        ));
    }
    let val: f64 = num_str
        .parse()
        .map_err(|_| format!("invalid max_load number: {s}"))?;
    if !val.is_finite() || val <= 0.0 {
        return Err(format!("max_load must be positive: {s}"));
    }
    if is_mult {
        Ok(MaxLoadLimit::Multiplier(val))
    } else {
        Ok(MaxLoadLimit::Absolute(val))
    }
}

fn is_valid_positive_decimal(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let (int_part, frac_part) = match s.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(frac) = frac_part {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    s.bytes().any(|b| matches!(b, b'1'..=b'9'))
}

/// Resource thresholds passed to `pick_host`.
#[derive(Debug, Clone, PartialEq)]
pub struct PickLimits {
    pub min_avail_gb: f64,
    pub max_load: Option<MaxLoadLimit>,
}

/// Result of `pick_host`: chosen host name (first `"ok"` in `hosts` order) and per-host reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickResult {
    pub host: Option<String>,
    pub reasons: Vec<(String, String)>,
}

fn load_ceiling(limits: &PickLimits, cores: f64) -> f64 {
    match limits.max_load {
        None => cores,
        Some(MaxLoadLimit::Absolute(v)) => v,
        Some(MaxLoadLimit::Multiplier(m)) => cores * m,
    }
}

fn reason_for(
    probe: Option<&serde_json::Value>,
    task: &str,
    limits: &PickLimits,
    expect_ref: Option<&str>,
) -> &'static str {
    let Some(probe) = probe else {
        return "unreachable";
    };
    if probe.is_null() || !probe.is_object() {
        return "unreachable";
    }
    if probe.get("enabled").and_then(|v| v.as_bool()) != Some(true) {
        return "disabled";
    }
    let Some(entry) = probe
        .get("tasks")
        .and_then(|t| t.as_object())
        .and_then(|obj| obj.get(task))
        .filter(|v| v.is_object())
    else {
        return "no-task";
    };
    let cap = entry.get("capability").and_then(|v| v.as_str());
    if expect_ref.is_some() && cap.is_none() {
        return "no-capability";
    }
    if entry.get("exclusiveDevice").and_then(|v| v.as_bool()) == Some(true) {
        if let Some(cap_name) = cap {
            let mut needed = vec![cap_name];
            if let Some(also) = entry.get("alsoLock").and_then(|v| v.as_array()) {
                for item in also {
                    if let Some(s) = item.as_str() {
                        needed.push(s);
                    }
                }
            }
            if let Some(busy_arr) = probe.get("busy").and_then(|v| v.as_array()) {
                let is_busy = busy_arr
                    .iter()
                    .filter_map(|v| v.as_str())
                    .any(|b| needed.contains(&b));
                if is_busy {
                    return "busy";
                }
            }
        }
    }
    let slots_free = probe.get("slotsFree").and_then(|v| v.as_f64());
    if slots_free.map_or(true, |s| !(s >= 1.0)) {
        return "no-slot";
    }
    if let Some(expected) = expect_ref {
        let cap_name = cap.expect("checked no-capability above");
        let installed_ref = probe
            .get("installed")
            .and_then(|ins| ins.get(cap_name))
            .and_then(|c| c.get("ref"))
            .and_then(|r| r.as_str());
        if installed_ref != Some(expected) {
            return "wrong-build";
        }
    }
    let avail_gb = probe.get("availGB").and_then(|v| v.as_f64());
    if avail_gb.map_or(false, |a| a < limits.min_avail_gb) {
        return "low-memory";
    }
    let cores = probe.get("cores").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let load1 = probe.get("load1").and_then(|v| v.as_f64());
    if load1.map_or(false, |l| l > load_ceiling(limits, cores)) {
        return "high-load";
    }
    "ok"
}

/// Selects the first available host in `hosts` order matching `lib/pick.mjs` priority and boundary rules:
/// `excluded` -> `unreachable` -> `disabled` -> `no-task` -> `no-capability` -> `busy`
/// -> `no-slot` -> `wrong-build` -> `low-memory` -> `high-load` -> `ok`.
pub fn pick_host(
    hosts: &[HostEntry],
    probes: &HashMap<String, Option<serde_json::Value>>,
    task: &str,
    limits: &PickLimits,
    expect_ref: Option<&str>,
    candidates: Option<&[String]>,
) -> PickResult {
    let mut reasons = Vec::with_capacity(hosts.len());
    let mut chosen = None;

    for h in hosts {
        let reason = if let Some(cands) = candidates {
            if !cands.iter().any(|c| c == &h.name) {
                "excluded"
            } else {
                let probe = probes.get(&h.name).and_then(|opt| opt.as_ref());
                reason_for(probe, task, limits, expect_ref)
            }
        } else {
            let probe = probes.get(&h.name).and_then(|opt| opt.as_ref());
            reason_for(probe, task, limits, expect_ref)
        };
        if chosen.is_none() && reason == "ok" {
            chosen = Some(h.name.clone());
        }
        reasons.push((h.name.clone(), reason.to_string()));
    }

    PickResult {
        host: chosen,
        reasons,
    }
}

fn is_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

fn read_lock_pid(dir: &Path) -> Option<u32> {
    let raw = fs::read_to_string(dir.join("pid")).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 10 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let pid: u32 = trimmed.parse().ok()?;
    if pid > 1 {
        Some(pid)
    } else {
        None
    }
}

fn probe_remote_ssh(alias: &str) -> Result<serde_json::Value, String> {
    match ssh_exec(alias, "probe", None) {
        Ok(out) if out.exit_code == 0 => {
            let val: serde_json::Value = serde_json::from_slice(&out.stdout)
                .map_err(|e| format!("invalid probe JSON: {e}"))?;
            if !val.is_object() {
                return Err("probe returned non-object JSON".to_string());
            }
            Ok(val)
        }
        Ok(out) => {
            let msg = out.stderr.trim();
            if msg.is_empty() {
                Err(format!("probe exited with code {}", out.exit_code))
            } else {
                Err(format!("exit {}: {msg}", out.exit_code))
            }
        }
        Err(e) => Err(format!("ssh failed: {e}")),
    }
}

fn format_probe_summary(val: &serde_json::Value) -> Result<String, String> {
    if !val.is_object() {
        return Err("probe returned non-object JSON".to_string());
    }
    let enabled = val
        .get("enabled")
        .and_then(|v| v.as_bool())
        .map_or_else(|| "?".to_string(), |b| b.to_string());
    let slots_free = val
        .get("slotsFree")
        .and_then(|v| {
            v.as_u64()
                .map(|n| n.to_string())
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_else(|| "?".to_string());
    let avail_gb = val
        .get("availGB")
        .and_then(|v| v.as_f64())
        .map_or_else(|| "?".to_string(), |g| format!("{g:.1}"));
    let load1 = val
        .get("load1")
        .and_then(|v| v.as_f64())
        .map_or_else(|| "?".to_string(), |l| format!("{l:.2}"));
    let tasks = val
        .get("tasks")
        .and_then(|v| v.as_object())
        .map_or(0, |m| m.len());
    Ok(format!(
        "enabled={enabled}, slotsFree={slots_free}, availGB={avail_gb}, load1={load1}, tasks={tasks}"
    ))
}

/// Checks fleet workspace health in either caller-only mode or host/bidirectional mode,
/// probing configured remote hosts via `probe_remote`.
pub(crate) fn run_doctor_with_probe<F>(root: &Path, mut probe_remote: F) -> (bool, Vec<String>)
where
    F: FnMut(&str) -> Result<serde_json::Value, String>,
{
    let mut all_ok = true;
    let mut lines = Vec::new();
    let fleet_dir = root.join("fleet");

    // 1. hosts.json
    let hosts_path = fleet_dir.join("hosts.json");
    let hosts: Vec<HostEntry> = match fs::read_to_string(&hosts_path) {
        Ok(text) => match serde_json::from_str::<Vec<HostEntry>>(&text) {
            Ok(list) if list.is_empty() => {
                all_ok = false;
                lines.push("[FAIL] fleet/hosts.json: empty host list".to_string());
                Vec::new()
            }
            Ok(list) => {
                lines.push(format!(
                    "[OK] fleet/hosts.json: {} host(s) configured",
                    list.len()
                ));
                list
            }
            Err(e) => {
                all_ok = false;
                lines.push(format!("[FAIL] fleet/hosts.json: invalid JSON: {e}"));
                Vec::new()
            }
        },
        Err(e) => {
            all_ok = false;
            lines.push(format!("[FAIL] fleet/hosts.json: {e}"));
            Vec::new()
        }
    };

    let has_local_host =
        hosts.iter().any(|h| h.ssh.is_none()) || fleet_dir.join("local.json").exists();

    if !has_local_host {
        lines.push("[INFO] mode: caller-only (no local worker config required)".to_string());
    } else {
        // 2. local.json
        let local_path = fleet_dir.join("local.json");
        match fs::read_to_string(&local_path) {
            Ok(text) => match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(val) if val.is_object() => {
                    let name = val
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("<unnamed>");
                    lines.push(format!("[OK] fleet/local.json: valid (name={name})"));
                }
                Ok(_) => {
                    all_ok = false;
                    lines.push("[FAIL] fleet/local.json: root must be a JSON object".to_string());
                }
                Err(e) => {
                    all_ok = false;
                    lines.push(format!("[FAIL] fleet/local.json: invalid JSON: {e}"));
                }
            },
            Err(e) => {
                all_ok = false;
                lines.push(format!("[FAIL] fleet/local.json: {e}"));
            }
        }

        // 3. tasks.json
        let tasks_path = fleet_dir.join("tasks.json");
        match fs::read_to_string(&tasks_path) {
            Ok(text) => match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(val) => match val.get("tasks").and_then(|v| v.as_object()) {
                    Some(map) => {
                        lines.push(format!(
                            "[OK] fleet/tasks.json: {} task(s) registered",
                            map.len()
                        ));
                    }
                    None => {
                        all_ok = false;
                        lines.push(
                            "[FAIL] fleet/tasks.json: missing top-level \"tasks\" object"
                                .to_string(),
                        );
                    }
                },
                Err(e) => {
                    all_ok = false;
                    lines.push(format!("[FAIL] fleet/tasks.json: invalid JSON: {e}"));
                }
            },
            Err(e) => {
                all_ok = false;
                lines.push(format!("[FAIL] fleet/tasks.json: {e}"));
            }
        }

        // 4. stale .lock-* / .slot-*
        let runtime_dir = root.join("runtime");
        if runtime_dir.is_dir() {
            let mut stale = Vec::new();
            if let Ok(entries) = fs::read_dir(&runtime_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !(name.starts_with(".lock-") || name.starts_with(".slot-")) {
                        continue;
                    }
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    match read_lock_pid(&path) {
                        Some(pid) if is_pid_alive(pid) => {}
                        Some(pid) => stale.push(format!("{name} (dead pid {pid})")),
                        None => stale.push(format!("{name} (missing/invalid pid)")),
                    }
                }
            }
            stale.sort();
            if stale.is_empty() {
                lines.push("[OK] runtime: no stale .lock-* or .slot-*".to_string());
            } else {
                all_ok = false;
                lines.push(format!(
                    "[FAIL] runtime: stale lock/slot entries: {}",
                    stale.join(", ")
                ));
            }
        } else {
            lines.push("[OK] runtime: no stale .lock-* or .slot-* (dir absent)".to_string());
        }

        // 5. env.sh
        let env_sh = root.join("env.sh");
        if env_sh.is_file() {
            lines.push("[OK] env.sh: present".to_string());
        } else {
            lines.push("[WARN] env.sh: missing (required for caller-code tasks)".to_string());
        }

        // 6. WDA-DD/Build/Products/*.xctestrun
        let wda_dir = root.join("WDA-DD").join("Build").join("Products");
        let mut xctestruns = Vec::new();
        if wda_dir.is_dir() {
            if let Ok(entries) = fs::read_dir(&wda_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.ends_with(".xctestrun") {
                        xctestruns.push(name);
                    }
                }
            }
        }
        xctestruns.sort();
        if xctestruns.is_empty() {
            lines.push(
                "[WARN] WDA-DD/Build/Products/*.xctestrun: not found (required for iOS wda tasks)"
                    .to_string(),
            );
        } else {
            lines.push(format!(
                "[OK] WDA-DD/Build/Products/*.xctestrun: {}",
                xctestruns.join(", ")
            ));
        }
    }

    // 7. ssh availability
    match Command::new("ssh").arg("-V").stdin(Stdio::null()).output() {
        Ok(out) if out.status.success() => {
            let ver = String::from_utf8_lossy(&out.stderr);
            let first = ver.lines().next().unwrap_or("").trim();
            if first.is_empty() {
                lines.push("[OK] ssh: available".to_string());
            } else {
                lines.push(format!("[OK] ssh: {first}"));
            }
        }
        Ok(out) => {
            all_ok = false;
            lines.push(format!(
                "[FAIL] ssh: exited with code {}",
                out.status.code().unwrap_or(-1)
            ));
        }
        Err(e) => {
            all_ok = false;
            lines.push(format!("[FAIL] ssh: unavailable: {e}"));
        }
    }

    // 8. remote host probes
    for host in &hosts {
        let Some(alias) = host.ssh.as_deref() else {
            continue;
        };
        match probe_remote(alias).and_then(|val| format_probe_summary(&val)) {
            Ok(summary) => {
                lines.push(format!("[OK] remote {} ({alias}): {summary}", host.name));
            }
            Err(reason) => {
                if !has_local_host {
                    all_ok = false;
                    lines.push(format!("[FAIL] remote {} ({alias}): {reason}", host.name));
                } else {
                    lines.push(format!("[WARN] remote {} ({alias}): {reason}", host.name));
                }
            }
        }
    }

    (all_ok, lines)
}

/// Checks fleet workspace health (distinguishing caller-only vs host/bidirectional nodes)
/// and probes configured remote hosts over SSH.
pub fn run_doctor(root: &Path) -> (bool, Vec<String>) {
    run_doctor_with_probe(root, probe_remote_ssh)
}

fn detect_local_hostname() -> String {
    if let Ok(out) = Command::new("hostname")
        .arg("-s")
        .stdin(Stdio::null())
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "local".to_string()
}

/// Initializes `<root>/fleet/{hosts.json,local.json,tasks.json}` and `<root>/{scripts,runtime}`
/// for a new workspace without ever overwriting existing files.
pub fn run_init(
    root: &Path,
    peer_name: Option<&str>,
    peer_ssh: Option<&str>,
) -> io::Result<Vec<String>> {
    let mut lines = Vec::new();
    let fleet_dir = root.join("fleet");
    let scripts_dir = root.join("scripts");
    let runtime_dir = root.join("runtime");

    for (label, dir) in [
        ("fleet", &fleet_dir),
        ("scripts", &scripts_dir),
        ("runtime", &runtime_dir),
    ] {
        if dir.exists() {
            lines.push(format!("exists: {label}/"));
        } else {
            fs::create_dir_all(dir)?;
            lines.push(format!("created: {label}/"));
        }
    }

    let local_name = detect_local_hostname();

    // 1. fleet/hosts.json
    let hosts_path = fleet_dir.join("hosts.json");
    if hosts_path.exists() {
        lines.push("skip: fleet/hosts.json already exists".to_string());
    } else {
        let mut entries = Vec::new();
        match (peer_name, peer_ssh) {
            (Some(pname), Some(pssh)) => {
                entries.push(HostEntry {
                    name: pname.to_string(),
                    ssh: Some(pssh.to_string()),
                });
            }
            (Some(pname), None) => {
                entries.push(HostEntry {
                    name: pname.to_string(),
                    ssh: Some(format!("fleet-{pname}")),
                });
            }
            (None, Some(pssh)) => {
                entries.push(HostEntry {
                    name: "peer".to_string(),
                    ssh: Some(pssh.to_string()),
                });
            }
            (None, None) => {}
        }
        entries.push(HostEntry {
            name: local_name.clone(),
            ssh: None,
        });
        let content = serde_json::to_string_pretty(&entries)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::write(&hosts_path, format!("{content}\n"))?;
        lines.push("created: fleet/hosts.json".to_string());
    }

    // 2. fleet/local.json
    let local_path = fleet_dir.join("local.json");
    if local_path.exists() {
        lines.push("skip: fleet/local.json already exists".to_string());
    } else {
        let local_json = serde_json::json!({
            "name": local_name,
            "policy": {
                "enabled": true,
                "classes": ["prepare", "test", "build", "ui"],
                "maxConcurrent": 1
            },
            "facts": {},
            "pathPrepend": []
        });
        let content = serde_json::to_string_pretty(&local_json)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::write(&local_path, format!("{content}\n"))?;
        lines.push("created: fleet/local.json".to_string());
    }

    // 3. fleet/tasks.json
    let tasks_path = fleet_dir.join("tasks.json");
    if tasks_path.exists() {
        lines.push("skip: fleet/tasks.json already exists".to_string());
    } else {
        let tasks_json = serde_json::json!({ "tasks": {} });
        let content = serde_json::to_string_pretty(&tasks_json)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        fs::write(&tasks_path, format!("{content}\n"))?;
        lines.push("created: fleet/tasks.json".to_string());
    }

    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    fn host(name: &str) -> HostEntry {
        HostEntry {
            name: name.to_string(),
            ssh: None,
        }
    }

    fn ok_probe() -> serde_json::Value {
        json!({
            "enabled": true,
            "availGB": 8.0,
            "load1": 1.0,
            "cores": 4,
            "busy": [],
            "slotsFree": 1,
            "tasks": {
                "t1": {
                    "class": "test",
                    "capability": "ios",
                    "exclusiveDevice": true
                }
            }
        })
    }

    fn probe_with(overrides: serde_json::Value) -> Option<serde_json::Value> {
        let mut base = ok_probe();
        if let (Some(base_obj), Some(over_obj)) = (base.as_object_mut(), overrides.as_object()) {
            for (k, v) in over_obj {
                base_obj.insert(k.clone(), v.clone());
            }
        }
        Some(base)
    }

    fn default_limits() -> PickLimits {
        PickLimits {
            min_avail_gb: 4.0,
            max_load: None,
        }
    }

    fn build_raw_tar_gz(entries: Vec<(&str, EntryType, &[u8], Option<&str>)>) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = Builder::new(encoder);
        for (raw_name, etype, data, link_target) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(etype);
            header.set_mode(if etype == EntryType::Directory {
                0o755
            } else {
                0o644
            });
            header.set_size(if etype == EntryType::Regular {
                data.len() as u64
            } else {
                0
            });
            let gnu = header.as_gnu_mut().expect("gnu header");
            let name_bytes = raw_name.as_bytes();
            assert!(name_bytes.len() <= gnu.name.len());
            gnu.name[..name_bytes.len()].copy_from_slice(name_bytes);
            if let Some(target) = link_target {
                let target_bytes = target.as_bytes();
                assert!(target_bytes.len() <= gnu.linkname.len());
                gnu.linkname[..target_bytes.len()].copy_from_slice(target_bytes);
            }
            header.set_cksum();
            if etype == EntryType::Regular {
                builder.append(&header, data).unwrap();
            } else {
                builder.append(&header, &[][..]).unwrap();
            }
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    // ---------- select_push_files ----------

    #[test]
    fn select_push_files_filters_types_symlinks_dirs_and_refs() {
        let dir = TempDir::new().unwrap();
        let s = dir.path();

        fs::write(s.join("b.mjs"), "b\n").unwrap();
        fs::write(s.join("a.mjs"), "a\n").unwrap();
        fs::write(s.join("cfg.json"), "{}\n").unwrap();
        fs::write(s.join("._a.mjs"), "appledouble\n").unwrap();
        fs::write(s.join(".hidden.json"), "{}\n").unwrap();
        fs::write(s.join("notes.txt"), "txt\n").unwrap();
        fs::write(s.join("run.sh"), "sh\n").unwrap();
        fs::write(s.join("one.bundle"), "b1\n").unwrap();
        fs::write(s.join("two.bundle"), "b2\n").unwrap();
        fs::write(s.join("app1.apk"), "apk1\n").unwrap();
        fs::write(s.join("app2.apk"), "apk2\n").unwrap();
        fs::write(s.join("sim.app.zip"), "zip\n").unwrap();
        fs::create_dir(s.join("sub.mjs")).unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(s.join("a.mjs"), s.join("link.mjs")).unwrap();
        }

        let pairs = vec![
            "script=a.mjs".to_string(),
            format!("ref=flutter:{}+bundle:two.bundle,android:{}", "a".repeat(40), "b".repeat(40)),
            "pkg=app1.apk".to_string(),
            "partial=xapp2.apk".to_string(),
        ];

        let selected = select_push_files(s, &pairs).unwrap();
        assert_eq!(selected, vec!["a.mjs", "app1.apk", "b.mjs", "cfg.json", "two.bundle"]);
    }

    #[test]
    fn select_push_files_matches_app_zip_and_multiple_bundles() {
        let dir = TempDir::new().unwrap();
        let s = dir.path();
        for name in ["one.bundle", "two.bundle", "one.app.zip", "two.app.zip"] {
            fs::write(s.join(name), "x").unwrap();
        }
        let pairs = vec![
            format!(
                "ref=flutter:{}+bundle:one.bundle,android:{}+bundle:two.bundle",
                "a".repeat(40),
                "b".repeat(40)
            ),
            "app=two.app.zip".to_string(),
        ];
        let selected = select_push_files(s, &pairs).unwrap();
        assert_eq!(selected, vec!["one.bundle", "two.app.zip", "two.bundle"]);
    }

    // ---------- pack_scripts_tar_gz & unpack_scripts_tar_gz ----------

    #[test]
    fn pack_and_unpack_scripts_roundtrip_binary_and_no_appledouble() {
        let src = TempDir::new().unwrap();
        let dst = TempDir::new().unwrap();
        let binary_bundle = vec![0x23, 0x20, 0x00, 0xff, 0x10, 0x7f];
        fs::write(src.path().join("smoke.mjs"), b"console.log('ok');\n").unwrap();
        fs::write(src.path().join("cfg.json"), b"{\"ok\":true}\n").unwrap();
        fs::write(src.path().join("android.bundle"), &binary_bundle).unwrap();

        let files = vec![
            "android.bundle".to_string(),
            "cfg.json".to_string(),
            "smoke.mjs".to_string(),
        ];
        let tgz = pack_scripts_tar_gz(src.path(), &files).unwrap();

        // Ensure no ._ AppleDouble entries in packed archive.
        let mut arch = Archive::new(GzDecoder::new(tgz.as_slice()));
        let entry_names: Vec<String> = arch
            .entries()
            .unwrap()
            .map(|e| {
                String::from_utf8(e.unwrap().path_bytes().into_owned()).unwrap()
            })
            .collect();
        assert_eq!(entry_names, files);

        let count = unpack_scripts_tar_gz(&tgz, dst.path()).unwrap();
        assert_eq!(count, 3);
        assert_eq!(fs::read(dst.path().join("android.bundle")).unwrap(), binary_bundle);
        assert_eq!(fs::read_to_string(dst.path().join("smoke.mjs")).unwrap(), "console.log('ok');\n");
    }

    #[test]
    fn unpack_scripts_rejects_empty_and_corrupt() {
        let dst = TempDir::new().unwrap();
        assert!(unpack_scripts_tar_gz(&[], dst.path()).is_err());

        let empty_tgz = pack_scripts_tar_gz(dst.path(), &[]).unwrap();
        assert!(unpack_scripts_tar_gz(&empty_tgz, dst.path()).is_err());

        assert!(unpack_scripts_tar_gz(b"not a gzip stream", dst.path()).is_err());
    }

    #[test]
    fn unpack_scripts_rejects_symlink_and_preserves_scripts_dir() {
        let dst = TempDir::new().unwrap();
        fs::write(dst.path().join("existing.mjs"), b"keep").unwrap();

        let tgz = build_raw_tar_gz(vec![
            ("ok.mjs", EntryType::Regular, b"new", None),
            ("link.bundle", EntryType::Symlink, b"", Some("/etc/passwd")),
        ]);
        let err = unpack_scripts_tar_gz(&tgz, dst.path()).unwrap_err();
        assert!(err.message.contains("non-regular"), "{}", err.message);
        assert!(!dst.path().join("ok.mjs").exists());
        assert!(!dst.path().join("link.bundle").exists());
        assert_eq!(fs::read(dst.path().join("existing.mjs")).unwrap(), b"keep");
    }

    #[test]
    fn unpack_scripts_rejects_hardlink_dir_and_fifo() {
        let dst = TempDir::new().unwrap();

        let hardlink_tgz = build_raw_tar_gz(vec![
            ("a.mjs", EntryType::Regular, b"x", None),
            ("hard.mjs", EntryType::Link, b"", Some("a.mjs")),
        ]);
        assert!(unpack_scripts_tar_gz(&hardlink_tgz, dst.path()).is_err());
        assert!(!dst.path().join("a.mjs").exists());

        let dir_tgz = build_raw_tar_gz(vec![
            ("a.mjs", EntryType::Regular, b"x", None),
            ("d.bundle", EntryType::Directory, b"", None),
        ]);
        assert!(unpack_scripts_tar_gz(&dir_tgz, dst.path()).is_err());
        assert!(!dst.path().join("a.mjs").exists());

        let fifo_tgz = build_raw_tar_gz(vec![("p.mjs", EntryType::Fifo, b"", None)]);
        assert!(unpack_scripts_tar_gz(&fifo_tgz, dst.path()).is_err());
    }

    #[test]
    fn unpack_scripts_rejects_traversal_dotfile_subdir_and_bad_ext() {
        let dst = TempDir::new().unwrap();
        for bad_name in ["../x.mjs", ".x.bundle", "sub/x.mjs", "/abs/x.mjs", "evil.sh"] {
            let tgz = build_raw_tar_gz(vec![
                ("valid.mjs", EntryType::Regular, b"ok", None),
                (bad_name, EntryType::Regular, b"bad", None),
            ]);
            assert!(
                unpack_scripts_tar_gz(&tgz, dst.path()).is_err(),
                "expected error for {bad_name}"
            );
            assert!(
                !dst.path().join("valid.mjs").exists(),
                "two-phase check must not write valid.mjs when {bad_name} fails"
            );
        }
    }

    // ---------- pack_dir_tar_gz & unpack_dir_tar_gz ----------

    #[test]
    fn pack_and_unpack_dir_roundtrip() {
        let src = TempDir::new().unwrap();
        let dst = TempDir::new().unwrap();
        fs::create_dir_all(src.path().join("artifacts")).unwrap();
        fs::write(src.path().join("result.json"), "{\"exitCode\":0}\n").unwrap();
        fs::write(src.path().join("artifacts/shot.png"), [1u8, 2, 3, 4]).unwrap();

        let tgz = pack_dir_tar_gz(src.path()).unwrap();
        unpack_dir_tar_gz(&tgz, dst.path()).unwrap();

        assert_eq!(
            fs::read_to_string(dst.path().join("result.json")).unwrap(),
            "{\"exitCode\":0}\n"
        );
        assert_eq!(
            fs::read(dst.path().join("artifacts/shot.png")).unwrap(),
            vec![1u8, 2, 3, 4]
        );
    }

    #[cfg(unix)]
    #[test]
    fn pack_dir_skips_external_and_broken_symlinks() {
        let ext = TempDir::new().unwrap();
        let ext_file = ext.path().join("secret.txt");
        fs::write(&ext_file, "top-secret\n").unwrap();

        let src = TempDir::new().unwrap();
        let dst = TempDir::new().unwrap();
        fs::create_dir_all(src.path().join("artifacts")).unwrap();
        fs::write(src.path().join("result.json"), "{\"exitCode\":0}\n").unwrap();
        fs::write(src.path().join("artifacts/shot.png"), [1u8, 2, 3, 4]).unwrap();
        std::os::unix::fs::symlink(&ext_file, src.path().join("leak.txt")).unwrap();
        std::os::unix::fs::symlink(
            src.path().join("does-not-exist"),
            src.path().join("artifacts/broken"),
        )
        .unwrap();

        let tgz = pack_dir_tar_gz(src.path()).unwrap();
        unpack_dir_tar_gz(&tgz, dst.path()).unwrap();

        assert_eq!(
            fs::read_to_string(dst.path().join("result.json")).unwrap(),
            "{\"exitCode\":0}\n"
        );
        assert_eq!(
            fs::read(dst.path().join("artifacts/shot.png")).unwrap(),
            vec![1u8, 2, 3, 4]
        );
        assert!(fs::symlink_metadata(dst.path().join("leak.txt")).is_err());
        assert!(fs::symlink_metadata(dst.path().join("artifacts/broken")).is_err());
    }

    #[test]
    fn unpack_dir_rejects_traversal_abs_and_symlink() {
        let dst = TempDir::new().unwrap();

        let trav_tgz = build_raw_tar_gz(vec![
            ("result.json", EntryType::Regular, b"{}", None),
            ("artifacts/../../escape.txt", EntryType::Regular, b"bad", None),
        ]);
        assert!(unpack_dir_tar_gz(&trav_tgz, dst.path()).is_err());
        assert!(!dst.path().join("result.json").exists());

        let abs_tgz = build_raw_tar_gz(vec![("/tmp/evil.txt", EntryType::Regular, b"bad", None)]);
        assert!(unpack_dir_tar_gz(&abs_tgz, dst.path()).is_err());

        let sym_tgz = build_raw_tar_gz(vec![(
            "artifacts/link",
            EntryType::Symlink,
            b"",
            Some("/etc/passwd"),
        )]);
        assert!(unpack_dir_tar_gz(&sym_tgz, dst.path()).is_err());
    }

    // ---------- parse_max_load ----------

    #[test]
    fn parse_max_load_valid_and_invalid() {
        assert_eq!(parse_max_load("48"), Ok(MaxLoadLimit::Absolute(48.0)));
        assert_eq!(parse_max_load("2.5"), Ok(MaxLoadLimit::Absolute(2.5)));
        assert_eq!(parse_max_load("4x"), Ok(MaxLoadLimit::Multiplier(4.0)));
        assert_eq!(parse_max_load("1.5x"), Ok(MaxLoadLimit::Multiplier(1.5)));

        for bad in ["", "0", "0x", "0.0", "-1", "4X", ".5", "1.", "abc", "NaN", "inf", " 4"] {
            assert!(parse_max_load(bad).is_err(), "expected error for {bad:?}");
        }
    }

    // ---------- pick_host: all 11 reasons, priority order, boundaries ----------

    #[test]
    fn pick_host_selects_first_ok_in_host_list_order() {
        let hosts = vec![host("z"), host("a")];
        let probes = HashMap::from([
            ("z".to_string(), Some(ok_probe())),
            ("a".to_string(), Some(ok_probe())),
        ]);
        let r = pick_host(&hosts, &probes, "t1", &default_limits(), None, None);
        assert_eq!(r.host.as_deref(), Some("z"));
        assert_eq!(
            r.reasons,
            vec![
                ("z".to_string(), "ok".to_string()),
                ("a".to_string(), "ok".to_string())
            ]
        );
    }

    #[test]
    fn pick_host_all_11_reasons() {
        let hosts = vec![
            host("h_excluded"),
            host("h_unreachable"),
            host("h_disabled"),
            host("h_no_task"),
            host("h_no_cap"),
            host("h_busy_self"),
            host("h_busy_also"),
            host("h_no_slot"),
            host("h_wrong_build"),
            host("h_low_mem"),
            host("h_high_load"),
            host("h_ok"),
        ];

        let cpu_tasks = json!({ "t1": { "class": "test" } });
        let also_tasks = json!({
            "t1": {
                "class": "test",
                "capability": "ios",
                "exclusiveDevice": true,
                "alsoLock": ["android"]
            }
        });

        let probes = HashMap::from([
            ("h_excluded".to_string(), Some(ok_probe())),
            ("h_unreachable".to_string(), None),
            ("h_disabled".to_string(), probe_with(json!({ "enabled": false }))),
            ("h_no_task".to_string(), probe_with(json!({ "tasks": {} }))),
            (
                "h_no_cap".to_string(),
                probe_with(json!({ "tasks": cpu_tasks, "installed": { "ios": { "ref": "feat/x" } } })),
            ),
            (
                "h_busy_self".to_string(),
                probe_with(json!({ "busy": ["ios"], "installed": { "ios": { "ref": "feat/x" } } })),
            ),
            (
                "h_busy_also".to_string(),
                probe_with(json!({
                    "busy": ["android"],
                    "tasks": also_tasks,
                    "installed": { "ios": { "ref": "feat/x" } }
                })),
            ),
            (
                "h_no_slot".to_string(),
                probe_with(json!({ "slotsFree": 0, "installed": { "ios": { "ref": "feat/x" } } })),
            ),
            (
                "h_wrong_build".to_string(),
                probe_with(json!({ "installed": { "ios": { "ref": "main" } } })),
            ),
            (
                "h_low_mem".to_string(),
                probe_with(json!({ "availGB": 3.99, "installed": { "ios": { "ref": "feat/x" } } })),
            ),
            (
                "h_high_load".to_string(),
                probe_with(json!({ "load1": 4.01, "cores": 4, "installed": { "ios": { "ref": "feat/x" } } })),
            ),
            (
                "h_ok".to_string(),
                probe_with(json!({ "installed": { "ios": { "ref": "feat/x" } } })),
            ),
        ]);

        let cands: Vec<String> = hosts[1..].iter().map(|h| h.name.clone()).collect();
        let r = pick_host(
            &hosts,
            &probes,
            "t1",
            &default_limits(),
            Some("feat/x"),
            Some(&cands),
        );

        assert_eq!(r.host.as_deref(), Some("h_ok"));
        assert_eq!(
            r.reasons,
            vec![
                ("h_excluded".to_string(), "excluded".to_string()),
                ("h_unreachable".to_string(), "unreachable".to_string()),
                ("h_disabled".to_string(), "disabled".to_string()),
                ("h_no_task".to_string(), "no-task".to_string()),
                ("h_no_cap".to_string(), "no-capability".to_string()),
                ("h_busy_self".to_string(), "busy".to_string()),
                ("h_busy_also".to_string(), "busy".to_string()),
                ("h_no_slot".to_string(), "no-slot".to_string()),
                ("h_wrong_build".to_string(), "wrong-build".to_string()),
                ("h_low_mem".to_string(), "low-memory".to_string()),
                ("h_high_load".to_string(), "high-load".to_string()),
                ("h_ok".to_string(), "ok".to_string()),
            ]
        );
    }

    #[test]
    fn pick_host_strict_priority_order() {
        let h = vec![host("a")];
        let mut p = HashMap::new();

        // excluded beats unreachable
        p.insert("a".to_string(), None);
        assert_eq!(
            pick_host(&h, &p, "t1", &default_limits(), Some("ref"), Some(&[])).reasons[0].1,
            "excluded"
        );

        // unreachable beats disabled
        assert_eq!(
            pick_host(&h, &p, "t1", &default_limits(), Some("ref"), None).reasons[0].1,
            "unreachable"
        );

        // disabled beats no-task / busy / no-slot / low-memory / high-load
        p.insert(
            "a".to_string(),
            probe_with(json!({
                "enabled": false,
                "tasks": {},
                "busy": ["ios"],
                "slotsFree": 0,
                "availGB": 0,
                "load1": 99
            })),
        );
        assert_eq!(
            pick_host(&h, &p, "t1", &default_limits(), Some("ref"), None).reasons[0].1,
            "disabled"
        );

        // no-task beats no-capability / busy / no-slot / low-memory / high-load
        p.insert(
            "a".to_string(),
            probe_with(json!({
                "tasks": {},
                "busy": ["ios"],
                "slotsFree": 0,
                "availGB": 0,
                "load1": 99
            })),
        );
        assert_eq!(
            pick_host(&h, &p, "t1", &default_limits(), Some("ref"), None).reasons[0].1,
            "no-task"
        );

        // no-capability beats busy / no-slot / wrong-build / low-memory / high-load
        p.insert(
            "a".to_string(),
            probe_with(json!({
                "tasks": { "t1": { "class": "test" } },
                "busy": ["ios"],
                "slotsFree": 0,
                "availGB": 0,
                "load1": 99
            })),
        );
        assert_eq!(
            pick_host(&h, &p, "t1", &default_limits(), Some("ref"), None).reasons[0].1,
            "no-capability"
        );

        // busy beats no-slot / wrong-build / low-memory / high-load
        p.insert(
            "a".to_string(),
            probe_with(json!({
                "busy": ["ios"],
                "slotsFree": 0,
                "installed": { "ios": { "ref": "other" } },
                "availGB": 0,
                "load1": 99
            })),
        );
        assert_eq!(
            pick_host(&h, &p, "t1", &default_limits(), Some("ref"), None).reasons[0].1,
            "busy"
        );

        // no-slot beats wrong-build / low-memory / high-load
        p.insert(
            "a".to_string(),
            probe_with(json!({
                "slotsFree": 0,
                "installed": { "ios": { "ref": "other" } },
                "availGB": 0,
                "load1": 99
            })),
        );
        assert_eq!(
            pick_host(&h, &p, "t1", &default_limits(), Some("ref"), None).reasons[0].1,
            "no-slot"
        );

        // wrong-build beats low-memory / high-load
        p.insert(
            "a".to_string(),
            probe_with(json!({
                "installed": { "ios": { "ref": "other" } },
                "availGB": 0,
                "load1": 99
            })),
        );
        assert_eq!(
            pick_host(&h, &p, "t1", &default_limits(), Some("ref"), None).reasons[0].1,
            "wrong-build"
        );

        // low-memory beats high-load
        p.insert(
            "a".to_string(),
            probe_with(json!({
                "availGB": 0,
                "load1": 99
            })),
        );
        assert_eq!(
            pick_host(&h, &p, "t1", &default_limits(), None, None).reasons[0].1,
            "low-memory"
        );
    }

    #[test]
    fn pick_host_boundary_values_and_max_load_modes() {
        let h = vec![host("a")];

        // availGB == min_avail_gb passes; slotsFree == 1 passes; load1 == cores passes
        let p = HashMap::from([(
            "a".to_string(),
            probe_with(json!({ "availGB": 4.0, "slotsFree": 1, "load1": 4.0, "cores": 4 })),
        )]);
        assert_eq!(
            pick_host(&h, &p, "t1", &default_limits(), None, None).host.as_deref(),
            Some("a")
        );

        // Absolute maxLoad boundary
        let abs_limits = PickLimits {
            min_avail_gb: 4.0,
            max_load: Some(MaxLoadLimit::Absolute(48.0)),
        };
        let p_abs_ok = HashMap::from([(
            "a".to_string(),
            probe_with(json!({ "load1": 48.0, "cores": 12 })),
        )]);
        assert_eq!(
            pick_host(&h, &p_abs_ok, "t1", &abs_limits, None, None).reasons[0].1,
            "ok"
        );
        let p_abs_hi = HashMap::from([(
            "a".to_string(),
            probe_with(json!({ "load1": 48.01, "cores": 12 })),
        )]);
        assert_eq!(
            pick_host(&h, &p_abs_hi, "t1", &abs_limits, None, None).reasons[0].1,
            "high-load"
        );

        // Multiplier maxLoad boundary
        let mult_limits = PickLimits {
            min_avail_gb: 4.0,
            max_load: Some(MaxLoadLimit::Multiplier(1.5)),
        };
        let p_mult_ok = HashMap::from([(
            "a".to_string(),
            probe_with(json!({ "load1": 6.0, "cores": 4 })),
        )]);
        assert_eq!(
            pick_host(&h, &p_mult_ok, "t1", &mult_limits, None, None).reasons[0].1,
            "ok"
        );
        let p_mult_hi = HashMap::from([(
            "a".to_string(),
            probe_with(json!({ "load1": 6.01, "cores": 4 })),
        )]);
        assert_eq!(
            pick_host(&h, &p_mult_hi, "t1", &mult_limits, None, None).reasons[0].1,
            "high-load"
        );
    }

    #[test]
    fn pick_host_non_exclusive_and_no_capability_and_missing_expect_ref() {
        let h = vec![host("a")];
        // Non-exclusive task ignores busy
        let p1 = HashMap::from([(
            "a".to_string(),
            probe_with(json!({
                "busy": ["ios"],
                "tasks": { "t1": { "class": "test", "capability": "ios" } }
            })),
        )]);
        assert_eq!(
            pick_host(&h, &p1, "t1", &default_limits(), None, None).reasons[0].1,
            "ok"
        );

        // Task without capability ignores busy and skips no-capability when expect_ref is None
        let p2 = HashMap::from([(
            "a".to_string(),
            probe_with(json!({
                "busy": ["ios", "android"],
                "tasks": { "t1": { "class": "test" } }
            })),
        )]);
        assert_eq!(
            pick_host(&h, &p2, "t1", &default_limits(), None, None).reasons[0].1,
            "ok"
        );
    }

    // ---------- run_init & run_doctor ----------

    #[test]
    fn run_init_creates_scaffold_and_never_overwrites() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        let lines = run_init(root, Some("mac2"), Some("fleet-mac2")).unwrap();
        assert!(lines.iter().any(|l| l.contains("created: fleet/hosts.json")));
        assert!(root.join("scripts").is_dir());
        assert!(root.join("runtime").is_dir());

        let hosts: Vec<HostEntry> =
            serde_json::from_str(&fs::read_to_string(root.join("fleet/hosts.json")).unwrap())
                .unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].name, "mac2");
        assert_eq!(hosts[0].ssh.as_deref(), Some("fleet-mac2"));
        assert_eq!(hosts[1].ssh, None);

        // Customize hosts.json and re-run init -> must not overwrite
        fs::write(root.join("fleet/hosts.json"), "[{\"name\":\"custom\",\"ssh\":null}]\n").unwrap();
        let lines2 = run_init(root, Some("other"), None).unwrap();
        assert!(lines2.iter().any(|l| l.contains("skip: fleet/hosts.json")));
        assert_eq!(
            fs::read_to_string(root.join("fleet/hosts.json")).unwrap(),
            "[{\"name\":\"custom\",\"ssh\":null}]\n"
        );
    }

    #[test]
    fn run_doctor_detects_missing_configs_and_stale_locks() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();

        let (ok_empty, lines_empty) = run_doctor(root);
        assert!(!ok_empty);
        assert!(lines_empty.iter().any(|l| l.contains("hosts.json")));

        run_init(root, None, None).unwrap();
        let (ok_init, lines_init) = run_doctor(root);
        assert!(ok_init, "lines: {lines_init:?}");

        // Create stale lock with a non-existent pid
        let stale_lock = root.join("runtime/.lock-ios");
        fs::create_dir_all(&stale_lock).unwrap();
        fs::write(stale_lock.join("pid"), "99999999\n").unwrap();

        let (ok_stale, lines_stale) = run_doctor(root);
        assert!(!ok_stale);
        assert!(lines_stale
            .iter()
            .any(|l| l.contains("stale") && l.contains(".lock-ios")));
    }

    #[test]
    fn run_doctor_caller_only_mode_skips_local_files_and_probes_remote() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("fleet")).unwrap();
        fs::write(
            root.join("fleet/hosts.json"),
            r#"[{"name":"mac2","ssh":"fleet-mac2"}]"#,
        )
        .unwrap();

        let mut probed = Vec::new();
        let (ok_up, lines_up) = run_doctor_with_probe(root, |alias| {
            probed.push(alias.to_string());
            Ok(ok_probe())
        });
        assert!(ok_up, "lines: {lines_up:?}");
        assert_eq!(probed, vec!["fleet-mac2"]);
        assert!(lines_up
            .iter()
            .any(|l| l == "[INFO] mode: caller-only (no local worker config required)"));
        assert!(lines_up.iter().any(|l| {
            l == "[OK] remote mac2 (fleet-mac2): enabled=true, slotsFree=1, availGB=8.0, load1=1.00, tasks=1"
        }));
        for forbidden in ["local.json", "tasks.json", "env.sh", "WDA-DD", "[FAIL]", "[WARN]"] {
            assert!(
                !lines_up.iter().any(|l| l.contains(forbidden)),
                "unexpected {forbidden} in {lines_up:?}"
            );
        }

        let (ok_down, lines_down) =
            run_doctor_with_probe(root, |_alias| Err("Connection refused".to_string()));
        assert!(!ok_down, "lines: {lines_down:?}");
        assert!(lines_down
            .iter()
            .any(|l| l == "[FAIL] remote mac2 (fleet-mac2): Connection refused"));
        for forbidden in ["local.json", "tasks.json", "env.sh", "WDA-DD"] {
            assert!(
                !lines_down.iter().any(|l| l.contains(forbidden)),
                "unexpected {forbidden} in {lines_down:?}"
            );
        }
    }

    #[test]
    fn run_doctor_host_mode_warns_on_unreachable_remote() {
        let dir = TempDir::new().unwrap();
        let root = dir.path();
        run_init(root, Some("mac2"), Some("fleet-mac2")).unwrap();

        let (ok_down, lines_down) =
            run_doctor_with_probe(root, |_alias| Err("Operation timed out".to_string()));
        assert!(ok_down, "lines: {lines_down:?}");
        assert!(!lines_down.iter().any(|l| l.contains("caller-only")));
        assert!(lines_down
            .iter()
            .any(|l| l == "[WARN] remote mac2 (fleet-mac2): Operation timed out"));
    }
}
