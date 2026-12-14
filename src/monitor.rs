// INPUT: crate::archive（ssh_exec）；crate::config（parse_hosts, GateError, LocalConfig, PolicyConfig）；crate::runtime（count_free_slots, fleet_dir, is_pid_alive, list_busy_capabilities, read_pid_file, runtime_dir, system_metrics）；std::fs / std::io / chrono / serde / serde_json / unicode_width
// OUTPUT: PsFormat, run_ps, run_ps_with_format, run_stats, check_caller_quota
// POS: fleet 本机运行态监控（纯调用方自动远端 SSH probe）、按人历史资源统计与按人配额门禁校验

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Days, Local, NaiveDate, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use unicode_width::UnicodeWidthStr;

use crate::archive::ssh_exec;
use crate::config::{parse_hosts, GateError, LocalConfig, PolicyConfig};
use crate::runtime::{
    count_free_slots, fleet_dir, is_pid_alive, list_busy_capabilities, read_pid_file, runtime_dir,
    system_metrics,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsFormat {
    Card,
    Plain,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ActiveJob {
    job_id: String,
    caller: String,
    task: String,
    capability: String,
    elapsed_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DeviceStatus {
    capability: &'static str,
    label: &'static str,
    configured: bool,
    busy: bool,
    status: &'static str,
}

#[derive(Debug)]
struct PsSnapshot {
    host: String,
    slots_used: usize,
    slots_max: usize,
    avail_gb: f64,
    load1: f64,
    cores: u32,
    busy: Vec<String>,
    devices: Vec<DeviceStatus>,
    active_jobs: Vec<ActiveJob>,
    remote_tasks_count: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CallerStats {
    caller: String,
    jobs: usize,
    ok: usize,
    fail: usize,
    total_secs: u64,
    top_task: String,
}

#[derive(Default)]
struct CallerAccum {
    jobs: usize,
    ok: usize,
    fail: usize,
    total_secs: u64,
    task_counts: HashMap<String, usize>,
}

fn read_json_file(path: &Path) -> Option<Value> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str::<Value>(&text).ok()
}

fn iter_job_dirs(runtime: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = fs::read_dir(runtime) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        dirs.push((name, path));
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    dirs
}

fn is_executor_alive(job_dir: &Path) -> bool {
    read_pid_file(&job_dir.join("executor.pid"))
        .map(is_pid_alive)
        .unwrap_or(false)
}

fn parse_rfc3339_utc(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn elapsed_secs_since(started_at: Option<&str>, now: DateTime<Utc>) -> u64 {
    let Some(dt) = started_at.and_then(parse_rfc3339_utc) else {
        return 0;
    };
    now.signed_duration_since(dt).num_seconds().max(0) as u64
}

fn completed_duration_secs(started_at: Option<&str>, ended_at: Option<&str>) -> u64 {
    let (Some(start), Some(end)) = (
        started_at.and_then(parse_rfc3339_utc),
        ended_at.and_then(parse_rfc3339_utc),
    ) else {
        return 0;
    };
    end.signed_duration_since(start).num_seconds().max(0) as u64
}

fn str_field<'a>(val: &'a Value, key: &str) -> Option<&'a str> {
    val.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn resolve_caller(primary: &Value, job_dir: &Path) -> Option<String> {
    if let Some(c) = str_field(primary, "caller") {
        return Some(c.to_string());
    }
    let job_val = read_json_file(&job_dir.join("job.json"))?;
    str_field(&job_val, "caller").map(str::to_string)
}

fn normalize_max_concurrent(local: &LocalConfig) -> usize {
    match local.policy.max_concurrent {
        Some(n) if (1..=16).contains(&n) => n as usize,
        _ => 1,
    }
}

fn collect_active_jobs(runtime: &Path, now: DateTime<Utc>) -> Vec<ActiveJob> {
    let mut active = Vec::new();
    for (dir_name, job_dir) in iter_job_dirs(runtime) {
        if job_dir.join("result.json").exists() || !is_executor_alive(&job_dir) {
            continue;
        }
        let job_val = read_json_file(&job_dir.join("job.json"));
        let job_id = job_val
            .as_ref()
            .and_then(|v| str_field(v, "jobId"))
            .unwrap_or(&dir_name)
            .to_string();
        let caller = job_val
            .as_ref()
            .and_then(|v| str_field(v, "caller"))
            .unwrap_or("-")
            .to_string();
        let task = job_val
            .as_ref()
            .and_then(|v| str_field(v, "task"))
            .unwrap_or("-")
            .to_string();
        let capability = job_val
            .as_ref()
            .and_then(|v| str_field(v, "capability"))
            .unwrap_or("-")
            .to_string();
        let elapsed_secs = elapsed_secs_since(
            job_val.as_ref().and_then(|v| str_field(v, "startedAt")),
            now,
        );
        active.push(ActiveJob {
            job_id,
            caller,
            task,
            capability,
            elapsed_secs,
        });
    }
    active
}

fn build_device_statuses(
    ios_configured: bool,
    android_configured: bool,
    ios_device_configured: bool,
    android_device_configured: bool,
    busy: &[String],
) -> Vec<DeviceStatus> {
    let device_defs: [(&str, &str, bool); 4] = [
        ("ios", "iOS模拟", ios_configured),
        ("android", "Android模拟", android_configured),
        ("ios-device", "iOS真机", ios_device_configured),
        ("android-device", "Android真机", android_device_configured),
    ];
    device_defs
        .into_iter()
        .map(|(cap, label, configured)| {
            let is_busy = busy.iter().any(|b| b == cap);
            let status = if is_busy {
                "busy"
            } else if configured {
                "idle"
            } else {
                "unconfigured"
            };
            DeviceStatus {
                capability: cap,
                label,
                configured,
                busy: is_busy,
                status,
            }
        })
        .collect()
}

fn collect_ps_snapshot_from_local(
    root: &Path,
    local: &LocalConfig,
    now: DateTime<Utc>,
) -> PsSnapshot {
    let rt = runtime_dir(root);
    let slots_max = normalize_max_concurrent(local);
    let slots_free = count_free_slots(&rt, slots_max);
    let slots_used = slots_max.saturating_sub(slots_free);
    let (avail_gb, load1, cores) = system_metrics();
    let busy = list_busy_capabilities(&rt);
    let host = if local.name.is_empty() {
        "-".to_string()
    } else {
        local.name.clone()
    };

    let devices = build_device_statuses(
        local.ios.is_some(),
        local.android.is_some(),
        local.ios_device.is_some(),
        local.android_device.is_some(),
        &busy,
    );

    let active_jobs = collect_active_jobs(&rt, now);
    PsSnapshot {
        host,
        slots_used,
        slots_max,
        avail_gb,
        load1,
        cores,
        busy,
        devices,
        active_jobs,
        remote_tasks_count: None,
    }
}

fn ps_snapshot_from_probe(host_name: &str, probe: &Value) -> Result<PsSnapshot, String> {
    if !probe.is_object() {
        return Err(format!("invalid probe payload from {host_name}"));
    }
    let enabled = probe
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let avail_gb = probe.get("availGB").and_then(Value::as_f64).unwrap_or(0.0);
    let load1 = probe.get("load1").and_then(Value::as_f64).unwrap_or(0.0);
    let cores = probe
        .get("cores")
        .and_then(Value::as_u64)
        .and_then(|c| u32::try_from(c).ok())
        .unwrap_or(0);
    let busy: Vec<String> = probe
        .get("busy")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let slots_free = probe
        .get("slotsFree")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let (slots_used, slots_max) = if let Some(max) = probe.get("slotsMax").and_then(Value::as_u64) {
        let max = max as usize;
        (max.saturating_sub(slots_free), max)
    } else {
        let used = if slots_free == 0 && enabled {
            busy.len().max(1)
        } else {
            busy.len()
        };
        (used, slots_free.saturating_add(used))
    };

    let tasks_obj = probe.get("tasks").and_then(Value::as_object);
    let task_count = tasks_obj.map_or(0, |m| m.len());
    let mut supported_caps: HashSet<&str> = HashSet::new();
    if let Some(tasks) = tasks_obj {
        for task_val in tasks.values() {
            if let Some(cap) = task_val.get("capability").and_then(Value::as_str) {
                supported_caps.insert(cap);
            }
            if let Some(also) = task_val.get("alsoLock").and_then(Value::as_array) {
                for item in also {
                    if let Some(cap) = item.as_str() {
                        supported_caps.insert(cap);
                    }
                }
            }
        }
    }

    let has_cap = |cap: &str| supported_caps.contains(cap) || busy.iter().any(|b| b == cap);
    let devices = build_device_statuses(
        has_cap("ios"),
        has_cap("android"),
        has_cap("ios-device"),
        has_cap("android-device"),
        &busy,
    );

    Ok(PsSnapshot {
        host: if host_name.is_empty() {
            "-".to_string()
        } else {
            host_name.to_string()
        },
        slots_used,
        slots_max,
        avail_gb,
        load1,
        cores,
        busy,
        devices,
        active_jobs: Vec::new(),
        remote_tasks_count: Some(task_count),
    })
}

fn probe_via_ssh(alias: &str) -> Result<Value, String> {
    let out = ssh_exec(alias, "probe", None).map_err(|e| format!("ssh {alias}: {e}"))?;
    if out.exit_code != 0 {
        let err = out.stderr.trim();
        if err.is_empty() {
            return Err(format!("ssh {alias} probe exited with {}", out.exit_code));
        }
        return Err(format!("ssh {alias} probe failed: {err}"));
    }
    serde_json::from_slice::<Value>(&out.stdout)
        .map_err(|e| format!("invalid probe json from {alias}: {e}"))
}

fn collect_remote_ps_snapshots_with<F>(
    root: &Path,
    mut probe_fn: F,
) -> Result<Vec<PsSnapshot>, String>
where
    F: FnMut(&str) -> Result<Value, String>,
{
    let hosts_path = fleet_dir(root).join("hosts.json");
    let text =
        fs::read_to_string(&hosts_path).map_err(|e| format!("cannot read hosts.json: {e}"))?;
    let hosts = parse_hosts(&text)?;

    let mut remote_count = 0usize;
    let mut snapshots = Vec::new();
    let mut errors = Vec::new();

    for host in hosts {
        let Some(alias) = host.ssh.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        remote_count += 1;
        match probe_fn(alias).and_then(|val| ps_snapshot_from_probe(&host.name, &val)) {
            Ok(snap) => snapshots.push(snap),
            Err(e) => errors.push(format!("{}: {e}", host.name)),
        }
    }

    if remote_count == 0 {
        return Err("no remote hosts configured in hosts.json".to_string());
    }
    if snapshots.is_empty() {
        return Err(format!("failed to probe remote hosts: {}", errors.join("; ")));
    }
    Ok(snapshots)
}

fn remote_empty_jobs_notice(task_count: usize) -> String {
    format!("远端宿主机状态（通过 SSH probe 获取，可用任务 {task_count} 个）")
}

fn render_ps_plain(snap: &PsSnapshot) -> Vec<String> {
    let mut lines = vec![format!(
        "host={} slots={}/{} availGB={:.1} load1={:.2}/{} busy=[{}]",
        snap.host,
        snap.slots_used,
        snap.slots_max,
        snap.avail_gb,
        snap.load1,
        snap.cores,
        snap.busy.join(",")
    )];

    if snap.active_jobs.is_empty() {
        if let Some(task_count) = snap.remote_tasks_count {
            lines.push(remote_empty_jobs_notice(task_count));
        } else {
            lines.push("no active jobs".to_string());
        }
    } else {
        lines.push(format!(
            "{:<28} {:<12} {:<20} {:<14} {}",
            "JOB_ID", "CALLER", "TASK", "CAPABILITY", "ELAPSED"
        ));
        for job in &snap.active_jobs {
            lines.push(format!(
                "{:<28} {:<12} {:<20} {:<14} {}s",
                job.job_id, job.caller, job.task, job.capability, job.elapsed_secs
            ));
        }
    }
    lines
}

fn render_ps_json(snap: &PsSnapshot) -> Result<String, String> {
    let mut map = serde_json::Map::new();
    map.insert("host".into(), json!(snap.host));
    map.insert("slotsUsed".into(), json!(snap.slots_used));
    map.insert("slotsMax".into(), json!(snap.slots_max));
    map.insert("availGB".into(), json!(snap.avail_gb));
    map.insert("load1".into(), json!(snap.load1));
    map.insert("cores".into(), json!(snap.cores));
    map.insert("busy".into(), json!(snap.busy));
    map.insert("devices".into(), json!(snap.devices));
    map.insert("activeJobs".into(), json!(snap.active_jobs));
    if let Some(task_count) = snap.remote_tasks_count {
        map.insert("remote".into(), json!(true));
        map.insert("tasksCount".into(), json!(task_count));
    }
    serde_json::to_string(&Value::Object(map))
        .map_err(|e| format!("failed to serialize ps json: {e}"))
}

fn format_slot_bar(used: usize, max: usize) -> String {
    let bar_len = max.clamp(1, 8);
    let filled = if max <= 8 {
        used.min(bar_len)
    } else if used == 0 {
        0
    } else {
        ((used * bar_len) / max).max(1).min(bar_len)
    };
    let empty = bar_len.saturating_sub(filled);
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

fn format_elapsed(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for nc in chars.by_ref() {
                if nc.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn visible_width(s: &str) -> usize {
    if s.contains('\x1b') {
        strip_ansi(s).width()
    } else {
        s.width()
    }
}

fn pad_right(s: &str, width: usize) -> String {
    let w = visible_width(s);
    if w >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - w))
    }
}

fn wrap_box_line(content: &str, inner_width: usize, border: &str, reset: &str) -> String {
    let pad = inner_width.saturating_sub(visible_width(content));
    format!(
        "{border}│{reset} {content}{} {border}│{reset}",
        " ".repeat(pad)
    )
}

fn render_ps_card(snap: &PsSnapshot, color: bool) -> Vec<String> {
    let (reset, bold, dim, cyan, bold_cyan, green, yellow, red, border) = if color {
        (
            "\x1b[0m",
            "\x1b[1m",
            "\x1b[90m",
            "\x1b[36m",
            "\x1b[1;36m",
            "\x1b[32m",
            "\x1b[33m",
            "\x1b[31m",
            "\x1b[36m",
        )
    } else {
        ("", "", "", "", "", "", "", "", "")
    };

    let slot_color = if snap.slots_used >= snap.slots_max && snap.slots_max > 0 {
        red
    } else if snap.slots_used > 0 {
        yellow
    } else {
        green
    };
    let bar = format_slot_bar(snap.slots_used, snap.slots_max);
    let header = format!(
        "{bold_cyan}⚡ FLEET · {}{reset}   槽位 {slot_color}[{bar}] {}/{}{reset}  {dim}│{reset}  内存 {bold}{:.1}G{reset}  {dim}│{reset}  负载 {bold}{:.2}/{}{reset}",
        snap.host, snap.slots_used, snap.slots_max, snap.avail_gb, snap.load1, snap.cores
    );

    let dev_parts: Vec<String> = snap
        .devices
        .iter()
        .map(|d| match d.status {
            "busy" => format!("{} {yellow}🔒 占用{reset}", d.label),
            "idle" => format!("{} {green}● 空闲{reset}", d.label),
            _ => format!("{dim}{} ○ 未配置{reset}", d.label),
        })
        .collect();
    let devices_line = format!("设备  {}", dev_parts.join("  "));

    let job_lines: Vec<String> = if snap.active_jobs.is_empty() {
        let notice = match snap.remote_tasks_count {
            Some(task_count) => remote_empty_jobs_notice(task_count),
            None => "当前无运行中任务（运行 fleet 进入实时交互看板）".to_string(),
        };
        vec![format!("{dim}{notice}{reset}")]
    } else {
        let caller_w = snap
            .active_jobs
            .iter()
            .map(|j| visible_width(&j.caller))
            .max()
            .unwrap_or(0)
            .max(6);
        let task_w = snap
            .active_jobs
            .iter()
            .map(|j| visible_width(&j.task))
            .max()
            .unwrap_or(0)
            .max(10);
        let cap_w = snap
            .active_jobs
            .iter()
            .map(|j| visible_width(&j.capability))
            .max()
            .unwrap_or(0)
            .max(3);
        let elapsed_strs: Vec<String> = snap
            .active_jobs
            .iter()
            .map(|j| format_elapsed(j.elapsed_secs))
            .collect();
        let elapsed_w = elapsed_strs
            .iter()
            .map(|s| visible_width(s))
            .max()
            .unwrap_or(0)
            .max(3);

        snap.active_jobs
            .iter()
            .zip(elapsed_strs)
            .map(|(job, elapsed)| {
                format!(
                    "{green}● RUN{reset}  {bold}{}{reset}  {}  {cyan}{}{reset}  {yellow}{}{reset}  {dim}{}{reset}",
                    pad_right(&job.caller, caller_w),
                    pad_right(&job.task, task_w),
                    pad_right(&job.capability, cap_w),
                    pad_right(&elapsed, elapsed_w),
                    job.job_id,
                )
            })
            .collect()
    };

    let mut inner_width = visible_width(&header).max(visible_width(&devices_line));
    for line in &job_lines {
        inner_width = inner_width.max(visible_width(line));
    }

    let horiz = "─".repeat(inner_width + 2);
    let mut out = Vec::with_capacity(6 + job_lines.len());
    out.push(format!("{border}╭{horiz}╮{reset}"));
    out.push(wrap_box_line(&header, inner_width, border, reset));
    out.push(format!("{border}├{horiz}┤{reset}"));
    out.push(wrap_box_line(&devices_line, inner_width, border, reset));
    out.push(format!("{border}├{horiz}┤{reset}"));
    for line in job_lines {
        out.push(wrap_box_line(&line, inner_width, border, reset));
    }
    out.push(format!("{border}╰{horiz}╯{reset}"));
    out
}

fn render_ps_snapshots(
    snapshots: &[PsSnapshot],
    fmt: PsFormat,
    color: bool,
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    for snap in snapshots {
        match fmt {
            PsFormat::Card => lines.extend(render_ps_card(snap, color)),
            PsFormat::Plain => lines.extend(render_ps_plain(snap)),
            PsFormat::Json => lines.push(render_ps_json(snap)?),
        }
    }
    Ok(lines)
}

fn build_ps_lines_with_probe<F>(
    root: &Path,
    now: DateTime<Utc>,
    fmt: PsFormat,
    color: bool,
    probe_fn: F,
) -> Result<Vec<String>, String>
where
    F: FnMut(&str) -> Result<Value, String>,
{
    let local_path = fleet_dir(root).join("local.json");
    let snapshots = match fs::read_to_string(&local_path) {
        Ok(local_text) => {
            let local: LocalConfig = serde_json::from_str(&local_text)
                .map_err(|e| format!("invalid local.json: {e}"))?;
            vec![collect_ps_snapshot_from_local(root, &local, now)]
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            collect_remote_ps_snapshots_with(root, probe_fn)?
        }
        Err(e) => return Err(format!("cannot read local.json: {e}")),
    };
    render_ps_snapshots(&snapshots, fmt, color)
}

fn build_ps_lines_with_format(
    root: &Path,
    now: DateTime<Utc>,
    fmt: PsFormat,
    color: bool,
) -> Result<Vec<String>, String> {
    build_ps_lines_with_probe(root, now, fmt, color, probe_via_ssh)
}

#[cfg(test)]
fn build_ps_lines(root: &Path, now: DateTime<Utc>) -> Result<Vec<String>, String> {
    build_ps_lines_with_format(root, now, PsFormat::Plain, false)
}

/// 按指定格式展示本机槽位、系统负载、设备状态及正在运行的任务（纯调用方无 local.json 时自动通过 SSH probe 获取远端宿主机状态），返回退出码 0（配置或探测异常返回 4）
pub fn run_ps_with_format(root: &Path, fmt: PsFormat) -> i32 {
    let color = fmt == PsFormat::Card
        && std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").map_or(true, |v| v.is_empty());
    match build_ps_lines_with_format(root, Utc::now(), fmt, color) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            0
        }
        Err(e) => {
            eprintln!("ps: {e}");
            4
        }
    }
}

/// 展示本机或远端宿主机槽位、系统负载、忙碌设备及正在运行的任务（默认彩色卡片），返回退出码 0（配置或探测异常返回 4）
pub fn run_ps(root: &Path) -> i32 {
    run_ps_with_format(root, PsFormat::Card)
}

fn pick_top_task(counts: &HashMap<String, usize>) -> String {
    counts
        .iter()
        .max_by(|(task_a, count_a), (task_b, count_b)| {
            count_a.cmp(count_b).then_with(|| task_b.cmp(task_a))
        })
        .map(|(task, _)| task.clone())
        .unwrap_or_else(|| "-".to_string())
}

fn collect_stats(
    runtime: &Path,
    since_days: u64,
    caller_filter: Option<&str>,
    now: DateTime<Utc>,
) -> Vec<CallerStats> {
    let cutoff = if since_days == 0 {
        None
    } else {
        now.checked_sub_days(Days::new(since_days))
    };

    let mut by_caller: BTreeMap<String, CallerAccum> = BTreeMap::new();
    for (_dir_name, job_dir) in iter_job_dirs(runtime) {
        let Some(res) = read_json_file(&job_dir.join("result.json")) else {
            continue;
        };
        let started_raw = str_field(&res, "startedAt");
        if let Some(cutoff_dt) = cutoff {
            let Some(started_dt) = started_raw.and_then(parse_rfc3339_utc) else {
                continue;
            };
            if started_dt < cutoff_dt {
                continue;
            }
        }

        let caller = resolve_caller(&res, &job_dir).unwrap_or_else(|| "unknown".to_string());
        if caller_filter.is_some_and(|f| caller != f) {
            continue;
        }

        let is_ok = res.get("exitCode").and_then(Value::as_i64) == Some(0)
            && str_field(&res, "fault").is_none();
        let secs = completed_duration_secs(started_raw, str_field(&res, "endedAt"));
        let task = str_field(&res, "task").unwrap_or("-").to_string();

        let entry = by_caller.entry(caller).or_default();
        entry.jobs += 1;
        if is_ok {
            entry.ok += 1;
        } else {
            entry.fail += 1;
        }
        entry.total_secs = entry.total_secs.saturating_add(secs);
        *entry.task_counts.entry(task).or_insert(0) += 1;
    }

    let mut rows: Vec<CallerStats> = by_caller
        .into_iter()
        .map(|(caller, acc)| CallerStats {
            caller,
            jobs: acc.jobs,
            ok: acc.ok,
            fail: acc.fail,
            total_secs: acc.total_secs,
            top_task: pick_top_task(&acc.task_counts),
        })
        .collect();
    rows.sort_by(|a, b| {
        b.jobs
            .cmp(&a.jobs)
            .then_with(|| a.caller.cmp(&b.caller))
    });
    rows
}

fn build_stats_lines(
    root: &Path,
    since_days: u64,
    caller_filter: Option<&str>,
    now: DateTime<Utc>,
) -> Vec<String> {
    let rows = collect_stats(&runtime_dir(root), since_days, caller_filter, now);
    if rows.is_empty() {
        let window = if since_days == 0 {
            "all time".to_string()
        } else {
            format!("last {since_days} days")
        };
        let msg = match caller_filter {
            Some(c) => format!("no completed jobs for caller {c} ({window})"),
            None => format!("no completed jobs ({window})"),
        };
        return vec![msg];
    }

    let mut lines = vec![format!(
        "{:<16} {:>5} {:>4} {:>4} {:>7}  {}",
        "CALLER", "JOBS", "OK", "FAIL", "MINS", "TOP_TASK"
    )];
    for row in rows {
        let mins = row.total_secs as f64 / 60.0;
        lines.push(format!(
            "{:<16} {:>5} {:>4} {:>4} {:>7.1}  {}",
            row.caller, row.jobs, row.ok, row.fail, mins, row.top_task
        ));
    }
    lines
}

/// 按 caller 汇总历史任务数、成功率、总耗时分钟与高频任务，返回退出码 0
pub fn run_stats(root: &Path, since_days: u64, caller_filter: Option<&str>) -> i32 {
    for line in build_stats_lines(root, since_days, caller_filter, Utc::now()) {
        println!("{line}");
    }
    0
}

fn is_on_local_date(started_at: Option<&str>, target_date: NaiveDate) -> Option<DateTime<Utc>> {
    let dt = started_at.and_then(parse_rfc3339_utc)?;
    if dt.with_timezone(&Local).date_naive() == target_date {
        Some(dt)
    } else {
        None
    }
}

fn check_caller_quota_at(
    root: &Path,
    policy: &PolicyConfig,
    caller: &str,
    now: DateTime<Utc>,
) -> Result<(), GateError> {
    if caller == "local" {
        return Ok(());
    }
    let Some(caller_policy) = policy.callers.as_ref().and_then(|m| m.get(caller)) else {
        return Ok(());
    };
    if caller_policy.max_concurrent.is_none()
        && caller_policy.daily_max_jobs.is_none()
        && caller_policy.daily_max_minutes.is_none()
    {
        return Ok(());
    }

    let today_local = now.with_timezone(&Local).date_naive();
    let mut active: usize = 0;
    let mut today_jobs: usize = 0;
    let mut today_secs: u64 = 0;

    for (_dir_name, job_dir) in iter_job_dirs(&runtime_dir(root)) {
        if let Some(res) = read_json_file(&job_dir.join("result.json")) {
            if resolve_caller(&res, &job_dir).as_deref() != Some(caller) {
                continue;
            }
            let started_raw = str_field(&res, "startedAt");
            if is_on_local_date(started_raw, today_local).is_some() {
                today_jobs += 1;
                today_secs = today_secs
                    .saturating_add(completed_duration_secs(started_raw, str_field(&res, "endedAt")));
            }
            continue;
        }

        if !is_executor_alive(&job_dir) {
            continue;
        }
        let Some(job) = read_json_file(&job_dir.join("job.json")) else {
            continue;
        };
        if str_field(&job, "caller") != Some(caller) {
            continue;
        }

        active += 1;
        if let Some(started_dt) = is_on_local_date(str_field(&job, "startedAt"), today_local) {
            today_jobs += 1;
            let elapsed = now.signed_duration_since(started_dt).num_seconds().max(0) as u64;
            today_secs = today_secs.saturating_add(elapsed);
        }
    }

    if let Some(limit) = caller_policy.max_concurrent {
        if active >= limit {
            return Err(GateError::policy(format!(
                "caller {caller} concurrent limit reached ({active}/{limit})"
            )));
        }
    }
    if let Some(limit) = caller_policy.daily_max_jobs {
        if today_jobs >= limit {
            return Err(GateError::policy(format!(
                "caller {caller} daily job limit reached ({today_jobs}/{limit})"
            )));
        }
    }
    if let Some(limit) = caller_policy.daily_max_minutes {
        if today_secs >= limit.saturating_mul(60) {
            return Err(GateError::policy(format!(
                "caller {caller} daily time limit reached ({}m/{limit}m)",
                today_secs / 60
            )));
        }
    }

    Ok(())
}

/// 校验 caller 的当前活跃并发与今日（本地自然日）任务次数及总耗时配额
pub fn check_caller_quota(
    root: &Path,
    policy: &PolicyConfig,
    caller: &str,
) -> Result<(), GateError> {
    check_caller_quota_at(root, policy, caller, Utc::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CallerPolicy, GateErrorCode};
    use crate::runtime::write_json_atomic;
    use chrono::Duration;
    use serde_json::json;
    use std::process::{Command, Stdio};
    use tempfile::TempDir;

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

    fn write_local_json(root: &Path, name: &str, max_concurrent: i64) {
        let path = fleet_dir(root).join("local.json");
        write_json_atomic(
            &path,
            &json!({
                "name": name,
                "policy": {
                    "enabled": true,
                    "classes": ["test"],
                    "maxConcurrent": max_concurrent
                }
            }),
        )
        .unwrap();
    }

    fn write_job_dir(
        root: &Path,
        job_id: &str,
        job_json: Option<Value>,
        pid: Option<i32>,
        result_json: Option<Value>,
    ) {
        let dir = runtime_dir(root).join(job_id);
        fs::create_dir_all(&dir).unwrap();
        if let Some(val) = job_json {
            write_json_atomic(&dir.join("job.json"), &val).unwrap();
        }
        if let Some(p) = pid {
            fs::write(dir.join("executor.pid"), format!("{p}\n")).unwrap();
        }
        if let Some(val) = result_json {
            write_json_atomic(&dir.join("result.json"), &val).unwrap();
        }
    }

    fn policy_with_caller(caller: &str, cp: CallerPolicy) -> PolicyConfig {
        let mut callers = BTreeMap::new();
        callers.insert(caller.to_string(), cp);
        PolicyConfig {
            enabled: true,
            classes: vec!["test".to_string()],
            max_concurrent: Some(4),
            callers: Some(callers),
        }
    }

    #[test]
    fn quota_local_exempt_and_no_limits_allowed() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let now = Utc::now();

        let zero_policy = policy_with_caller(
            "local",
            CallerPolicy {
                tasks: vec![],
                max_concurrent: Some(0),
                daily_max_jobs: Some(0),
                daily_max_minutes: Some(0),
            },
        );
        assert_eq!(check_caller_quota(root, &zero_policy, "local"), Ok(()));

        // Unknown caller -> allowed
        assert_eq!(check_caller_quota(root, &zero_policy, "alice"), Ok(()));

        // Caller with all three limits None -> allowed even with active jobs
        let unlimited = policy_with_caller(
            "alice",
            CallerPolicy {
                tasks: vec!["t1".to_string()],
                max_concurrent: None,
                daily_max_jobs: None,
                daily_max_minutes: None,
            },
        );
        let live_pid = std::process::id() as i32;
        write_job_dir(
            root,
            "j-live",
            Some(json!({
                "jobId": "j-live",
                "caller": "alice",
                "task": "t1",
                "startedAt": now.to_rfc3339()
            })),
            Some(live_pid),
            None,
        );
        assert_eq!(check_caller_quota(root, &unlimited, "alice"), Ok(()));
    }

    #[test]
    fn quota_concurrent_limit_rejects_live_and_ignores_dead_or_finished() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let now = Utc::now();
        let live_pid = std::process::id() as i32;
        let dead_pid = spawn_dead_pid();

        // Dead executor without result.json -> must NOT count
        write_job_dir(
            root,
            "j-dead",
            Some(json!({"jobId": "j-dead", "caller": "alice", "startedAt": now.to_rfc3339()})),
            Some(dead_pid),
            None,
        );
        // Finished job with result.json -> must NOT count
        write_job_dir(
            root,
            "j-done",
            Some(json!({"jobId": "j-done", "caller": "alice", "startedAt": now.to_rfc3339()})),
            Some(live_pid),
            Some(json!({"jobId": "j-done", "caller": "alice", "exitCode": 0, "startedAt": now.to_rfc3339(), "endedAt": now.to_rfc3339()})),
        );
        // Other caller's live job -> must NOT count for alice
        write_job_dir(
            root,
            "j-bob",
            Some(json!({"jobId": "j-bob", "caller": "bob", "startedAt": now.to_rfc3339()})),
            Some(live_pid),
            None,
        );

        let policy = policy_with_caller(
            "alice",
            CallerPolicy {
                tasks: vec![],
                max_concurrent: Some(1),
                daily_max_jobs: None,
                daily_max_minutes: None,
            },
        );
        assert_eq!(check_caller_quota(root, &policy, "alice"), Ok(()));

        // Add one live job for alice -> reaches 1/1 -> rejected
        write_job_dir(
            root,
            "j-alice-live",
            Some(json!({"jobId": "j-alice-live", "caller": "alice", "startedAt": now.to_rfc3339()})),
            Some(live_pid),
            None,
        );
        let err = check_caller_quota(root, &policy, "alice").unwrap_err();
        assert_eq!(err.code, GateErrorCode::Policy);
        assert_eq!(
            err.message,
            "caller alice concurrent limit reached (1/1)"
        );
    }

    #[test]
    fn quota_daily_jobs_limit_ignores_yesterday_and_counts_today_completed_and_active() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let live_pid = std::process::id() as i32;

        // Fix reference clock at 12:00 local today to avoid midnight boundary races
        let today = Local::now().date_naive();
        let now_local = today
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_local_timezone(Local)
            .unwrap();
        let now_utc = now_local.with_timezone(&Utc);
        let yesterday_local = today
            .checked_sub_days(Days::new(1))
            .unwrap()
            .and_hms_opt(18, 0, 0)
            .unwrap()
            .and_local_timezone(Local)
            .unwrap();

        // Yesterday completed job -> must NOT count
        write_job_dir(
            root,
            "j-yday",
            None,
            None,
            Some(json!({
                "jobId": "j-yday",
                "caller": "alice",
                "exitCode": 0,
                "startedAt": yesterday_local.to_rfc3339(),
                "endedAt": (yesterday_local + Duration::seconds(5 * 60)).to_rfc3339()
            })),
        );

        // Today completed job (1)
        write_job_dir(
            root,
            "j-today-done",
            None,
            None,
            Some(json!({
                "jobId": "j-today-done",
                "caller": "alice",
                "exitCode": 0,
                "startedAt": (now_local - Duration::seconds(30 * 60)).to_rfc3339(),
                "endedAt": (now_local - Duration::seconds(25 * 60)).to_rfc3339()
            })),
        );

        let policy = policy_with_caller(
            "alice",
            CallerPolicy {
                tasks: vec![],
                max_concurrent: None,
                daily_max_jobs: Some(2),
                daily_max_minutes: None,
            },
        );
        assert_eq!(check_caller_quota_at(root, &policy, "alice", now_utc), Ok(()));

        // Add today's active job (2) -> reaches 2/2 -> rejected
        write_job_dir(
            root,
            "j-today-live",
            Some(json!({
                "jobId": "j-today-live",
                "caller": "alice",
                "startedAt": (now_local - Duration::seconds(2 * 60)).to_rfc3339()
            })),
            Some(live_pid),
            None,
        );
        let err = check_caller_quota_at(root, &policy, "alice", now_utc).unwrap_err();
        assert_eq!(err.code, GateErrorCode::Policy);
        assert_eq!(err.message, "caller alice daily job limit reached (2/2)");
    }

    #[test]
    fn quota_daily_minutes_limit_counts_completed_and_active_elapsed() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let live_pid = std::process::id() as i32;

        let today = Local::now().date_naive();
        let now_local = today
            .and_hms_opt(15, 0, 0)
            .unwrap()
            .and_local_timezone(Local)
            .unwrap();
        let now_utc = now_local.with_timezone(&Utc);
        let yesterday_local = today
            .checked_sub_days(Days::new(1))
            .unwrap()
            .and_hms_opt(23, 0, 0)
            .unwrap()
            .and_local_timezone(Local)
            .unwrap();

        // Yesterday 60 mins -> ignored
        write_job_dir(
            root,
            "j-yday-long",
            None,
            None,
            Some(json!({
                "jobId": "j-yday-long",
                "caller": "alice",
                "exitCode": 0,
                "startedAt": yesterday_local.to_rfc3339(),
                "endedAt": (yesterday_local + Duration::seconds(60 * 60)).to_rfc3339()
            })),
        );

        // Today completed 7 mins (420s)
        write_job_dir(
            root,
            "j-today-7m",
            None,
            None,
            Some(json!({
                "jobId": "j-today-7m",
                "caller": "alice",
                "exitCode": 0,
                "startedAt": (now_local - Duration::seconds(20 * 60)).to_rfc3339(),
                "endedAt": (now_local - Duration::seconds(13 * 60)).to_rfc3339()
            })),
        );

        let policy = policy_with_caller(
            "alice",
            CallerPolicy {
                tasks: vec![],
                max_concurrent: None,
                daily_max_jobs: None,
                daily_max_minutes: Some(10),
            },
        );
        assert_eq!(check_caller_quota_at(root, &policy, "alice", now_utc), Ok(()));

        // Add today's active job running for 4 mins -> total 11m >= 10m -> rejected
        write_job_dir(
            root,
            "j-today-active-4m",
            Some(json!({
                "jobId": "j-today-active-4m",
                "caller": "alice",
                "startedAt": (now_local - Duration::seconds(4 * 60)).to_rfc3339()
            })),
            Some(live_pid),
            None,
        );
        let err = check_caller_quota_at(root, &policy, "alice", now_utc).unwrap_err();
        assert_eq!(err.code, GateErrorCode::Policy);
        assert_eq!(
            err.message,
            "caller alice daily time limit reached (11m/10m)"
        );
    }

    #[test]
    fn run_ps_shows_active_jobs_and_filters_dead_or_finished() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        write_local_json(root, "mac1", 4);

        let now = Utc::now();
        let live_pid = std::process::id() as i32;
        let dead_pid = spawn_dead_pid();

        // Empty runtime -> "no active jobs"
        let empty_lines = build_ps_lines(root, now).unwrap();
        assert!(empty_lines[0].starts_with("host=mac1 slots=0/4 "));
        assert_eq!(empty_lines[1], "no active jobs");
        assert_eq!(run_ps(root), 0);

        // Create slot and lock dirs so header shows slots=1/4 and busy=[ios]
        let slot1 = runtime_dir(root).join(".slot-1");
        fs::create_dir_all(&slot1).unwrap();
        fs::write(slot1.join("pid"), format!("{live_pid}\n")).unwrap();
        let lock_ios = runtime_dir(root).join(".lock-ios");
        fs::create_dir_all(&lock_ios).unwrap();
        fs::write(lock_ios.join("pid"), format!("{live_pid}\n")).unwrap();

        // Active job with capability
        write_job_dir(
            root,
            "20261214-120000-mac1-0001",
            Some(json!({
                "jobId": "20261214-120000-mac1-0001",
                "caller": "alice",
                "task": "midscene-ios",
                "capability": "ios",
                "startedAt": (now - Duration::seconds(42)).to_rfc3339()
            })),
            Some(live_pid),
            None,
        );
        // Active job without capability -> "-"
        write_job_dir(
            root,
            "20261214-120010-mac1-0002",
            Some(json!({
                "jobId": "20261214-120010-mac1-0002",
                "caller": "bob",
                "task": "flutter-test",
                "startedAt": (now - Duration::seconds(15)).to_rfc3339()
            })),
            Some(live_pid),
            None,
        );
        // Dead pid job -> filtered out
        write_job_dir(
            root,
            "20261214-110000-mac1-dead",
            Some(json!({
                "jobId": "20261214-110000-mac1-dead",
                "caller": "carol",
                "task": "dead-task",
                "startedAt": (now - Duration::seconds(100)).to_rfc3339()
            })),
            Some(dead_pid),
            None,
        );
        // Completed job -> filtered out
        write_job_dir(
            root,
            "20261214-110500-mac1-done",
            Some(json!({
                "jobId": "20261214-110500-mac1-done",
                "caller": "dave",
                "task": "done-task",
                "startedAt": (now - Duration::seconds(90)).to_rfc3339()
            })),
            Some(live_pid),
            Some(json!({"jobId": "20261214-110500-mac1-done", "exitCode": 0})),
        );

        let lines = build_ps_lines(root, now).unwrap();
        assert!(lines[0].contains("host=mac1 slots=1/4 "));
        assert!(lines[0].contains("busy=[ios]"));
        let joined = lines.join("\n");
        assert!(joined.contains("20261214-120000-mac1-0001"));
        assert!(joined.contains("alice"));
        assert!(joined.contains("midscene-ios"));
        assert!(joined.contains("ios"));
        assert!(joined.contains("42s"));
        assert!(joined.contains("20261214-120010-mac1-0002"));
        assert!(joined.contains("bob"));
        assert!(joined.contains("flutter-test"));
        assert!(joined.contains("15s"));
        assert!(!joined.contains("carol"));
        assert!(!joined.contains("dave"));
        assert_eq!(run_ps(root), 0);
        assert_eq!(run_ps_with_format(root, PsFormat::Plain), 0);
        assert_eq!(run_ps_with_format(root, PsFormat::Json), 0);
    }

    #[test]
    fn run_ps_formats_card_plain_and_json() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        write_json_atomic(
            &fleet_dir(root).join("local.json"),
            &json!({
                "name": "mac2",
                "policy": {
                    "enabled": true,
                    "classes": ["test", "ui"],
                    "maxConcurrent": 2
                },
                "ios": { "udid": "SIM-UDID-1" },
                "android": { "serial": "emulator-5554" }
            }),
        )
        .unwrap();

        let now = Utc::now();

        // Empty state: Card (plain & colored) and Json
        let card_empty = build_ps_lines_with_format(root, now, PsFormat::Card, false).unwrap();
        assert!(card_empty.first().unwrap().starts_with('╭'));
        assert!(card_empty.last().unwrap().starts_with('╰'));
        let card_empty_text = card_empty.join("\n");
        assert!(!card_empty_text.contains("\x1b["));
        assert!(card_empty_text.contains("⚡ FLEET · mac2"));
        assert!(card_empty_text.contains("槽位 [░░] 0/2"));
        assert!(card_empty_text.contains("iOS模拟 ● 空闲"));
        assert!(card_empty_text.contains("Android模拟 ● 空闲"));
        assert!(card_empty_text.contains("iOS真机 ○ 未配置"));
        assert!(card_empty_text.contains("Android真机 ○ 未配置"));
        assert!(card_empty_text.contains("当前无运行中任务（运行 fleet 进入实时交互看板）"));
        // All card lines share the exact same visible width
        let widths: Vec<usize> = card_empty.iter().map(|l| visible_width(l)).collect();
        assert!(widths.windows(2).all(|w| w[0] == w[1]));

        let json_empty = build_ps_lines_with_format(root, now, PsFormat::Json, false).unwrap();
        assert_eq!(json_empty.len(), 1);
        let parsed_empty: Value = serde_json::from_str(&json_empty[0]).unwrap();
        assert_eq!(parsed_empty["host"], "mac2");
        assert_eq!(parsed_empty["slotsUsed"], 0);
        assert_eq!(parsed_empty["slotsMax"], 2);
        assert_eq!(parsed_empty["devices"].as_array().unwrap().len(), 4);
        assert_eq!(parsed_empty["devices"][0]["status"], "idle");
        assert_eq!(parsed_empty["devices"][2]["status"], "unconfigured");
        assert!(parsed_empty["activeJobs"].as_array().unwrap().is_empty());

        // Active job + busy ios lock
        let live_pid = std::process::id() as i32;
        let slot1 = runtime_dir(root).join(".slot-1");
        fs::create_dir_all(&slot1).unwrap();
        fs::write(slot1.join("pid"), format!("{live_pid}\n")).unwrap();
        let lock_ios = runtime_dir(root).join(".lock-ios");
        fs::create_dir_all(&lock_ios).unwrap();
        fs::write(lock_ios.join("pid"), format!("{live_pid}\n")).unwrap();

        write_job_dir(
            root,
            "20261214-120000-mac2-0001",
            Some(json!({
                "jobId": "20261214-120000-mac2-0001",
                "caller": "alice",
                "task": "midscene-ios",
                "capability": "ios",
                "startedAt": (now - Duration::seconds(42)).to_rfc3339()
            })),
            Some(live_pid),
            None,
        );

        let card_colored = build_ps_lines_with_format(root, now, PsFormat::Card, true).unwrap();
        let card_colored_text = card_colored.join("\n");
        assert!(card_colored_text.contains("\x1b["));
        let stripped = strip_ansi(&card_colored_text);
        assert!(stripped.contains("槽位 [█░] 1/2"));
        assert!(stripped.contains("iOS模拟 🔒 占用"));
        assert!(stripped.contains("Android模拟 ● 空闲"));
        assert!(stripped.contains("● RUN"));
        assert!(stripped.contains("alice"));
        assert!(stripped.contains("midscene-ios"));
        assert!(stripped.contains("42s"));
        assert!(stripped.contains("20261214-120000-mac2-0001"));
        let colored_widths: Vec<usize> = card_colored.iter().map(|l| visible_width(l)).collect();
        assert!(colored_widths.windows(2).all(|w| w[0] == w[1]));

        let plain_active = build_ps_lines_with_format(root, now, PsFormat::Plain, false).unwrap();
        assert!(plain_active[0].starts_with("host=mac2 slots=1/2 "));
        assert!(plain_active[0].contains("busy=[ios]"));
        assert!(plain_active.join("\n").contains("20261214-120000-mac2-0001"));

        let json_active = build_ps_lines_with_format(root, now, PsFormat::Json, false).unwrap();
        assert_eq!(json_active.len(), 1);
        let parsed_active: Value = serde_json::from_str(&json_active[0]).unwrap();
        assert_eq!(parsed_active["slotsUsed"], 1);
        assert_eq!(parsed_active["slotsMax"], 2);
        assert_eq!(parsed_active["busy"], json!(["ios"]));
        assert_eq!(parsed_active["devices"][0]["status"], "busy");
        assert_eq!(parsed_active["activeJobs"][0]["jobId"], "20261214-120000-mac2-0001");
        assert_eq!(parsed_active["activeJobs"][0]["caller"], "alice");
        assert_eq!(parsed_active["activeJobs"][0]["task"], "midscene-ios");
        assert_eq!(parsed_active["activeJobs"][0]["capability"], "ios");
        assert_eq!(parsed_active["activeJobs"][0]["elapsedSecs"], 42);
    }

    #[test]
    fn run_stats_aggregates_callers_windows_and_filters() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let now = Utc::now();

        // Empty stats returns 0 and friendly message
        let empty = build_stats_lines(root, 7, None, now);
        assert_eq!(empty, vec!["no completed jobs (last 7 days)"]);
        assert_eq!(run_stats(root, 7, None), 0);

        // alice: 3 jobs within 7 days (2 ok, 1 fault fail), tasks: t1 x2, t2 x1 -> top=t1, 90s+30s+60s = 180s (3.0m)
        write_job_dir(
            root,
            "a1",
            None,
            None,
            Some(json!({
                "jobId": "a1",
                "caller": "alice",
                "task": "t1",
                "exitCode": 0,
                "startedAt": (now - Duration::seconds(86400)).to_rfc3339(),
                "endedAt": (now - Duration::seconds(86400) + Duration::seconds(90)).to_rfc3339()
            })),
        );
        write_job_dir(
            root,
            "a2",
            None,
            None,
            Some(json!({
                "jobId": "a2",
                "caller": "alice",
                "task": "t1",
                "exitCode": null,
                "fault": "executor crashed",
                "startedAt": (now - Duration::seconds(2 * 86400)).to_rfc3339(),
                "endedAt": (now - Duration::seconds(2 * 86400) + Duration::seconds(30)).to_rfc3339()
            })),
        );
        write_job_dir(
            root,
            "a3",
            None,
            None,
            Some(json!({
                "jobId": "a3",
                "caller": "alice",
                "task": "t2",
                "exitCode": 0,
                "startedAt": (now - Duration::seconds(3 * 86400)).to_rfc3339(),
                "endedAt": (now - Duration::seconds(3 * 86400) + Duration::seconds(60)).to_rfc3339()
            })),
        );
        // alice old job (10 days ago) -> excluded when since_days=7, included when since_days=0
        write_job_dir(
            root,
            "a4-old",
            None,
            None,
            Some(json!({
                "jobId": "a4-old",
                "caller": "alice",
                "task": "t1",
                "exitCode": 1,
                "startedAt": (now - Duration::seconds(10 * 86400)).to_rfc3339(),
                "endedAt": (now - Duration::seconds(10 * 86400) + Duration::seconds(120)).to_rfc3339()
            })),
        );

        // bob: 1 job within 7 days (non-zero exit -> fail), 120s (2.0m)
        write_job_dir(
            root,
            "b1",
            None,
            None,
            Some(json!({
                "jobId": "b1",
                "caller": "bob",
                "task": "build-ios",
                "exitCode": 2,
                "startedAt": (now - Duration::seconds(5 * 3600)).to_rfc3339(),
                "endedAt": (now - Duration::seconds(5 * 3600) + Duration::seconds(120)).to_rfc3339()
            })),
        );

        let rt = runtime_dir(root);
        let stats_7d = collect_stats(&rt, 7, None, now);
        assert_eq!(stats_7d.len(), 2);
        // Sorted by jobs desc: alice (3) before bob (1)
        assert_eq!(
            stats_7d[0],
            CallerStats {
                caller: "alice".to_string(),
                jobs: 3,
                ok: 2,
                fail: 1,
                total_secs: 180,
                top_task: "t1".to_string(),
            }
        );
        assert_eq!(
            stats_7d[1],
            CallerStats {
                caller: "bob".to_string(),
                jobs: 1,
                ok: 0,
                fail: 1,
                total_secs: 120,
                top_task: "build-ios".to_string(),
            }
        );

        // since_days = 0 includes the 10-day-old job
        let stats_all = collect_stats(&rt, 0, None, now);
        assert_eq!(stats_all[0].caller, "alice");
        assert_eq!(stats_all[0].jobs, 4);
        assert_eq!(stats_all[0].fail, 2);
        assert_eq!(stats_all[0].total_secs, 300);

        // caller_filter = Some("bob")
        let bob_lines = build_stats_lines(root, 7, Some("bob"), now);
        assert_eq!(bob_lines.len(), 2);
        assert!(bob_lines[1].contains("bob"));
        assert!(bob_lines[1].contains("2.0"));
        assert!(bob_lines[1].contains("build-ios"));

        // caller_filter with no matches
        let none_lines = build_stats_lines(root, 7, Some("nobody"), now);
        assert_eq!(
            none_lines,
            vec!["no completed jobs for caller nobody (last 7 days)"]
        );
        assert_eq!(run_stats(root, 7, Some("bob")), 0);
    }

    #[test]
    fn remote_ps_renders_card_plain_and_json_without_local_json() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        write_json_atomic(
            &fleet_dir(root).join("hosts.json"),
            &json!([
                { "name": "mac2", "ssh": "fleet-mac2" }
            ]),
        )
        .unwrap();

        let probe_fn = |alias: &str| -> Result<Value, String> {
            assert_eq!(alias, "fleet-mac2");
            Ok(json!({
                "enabled": true,
                "availGB": 42.5,
                "load1": 1.25,
                "cores": 10,
                "busy": ["ios"],
                "slotsFree": 1,
                "tasks": {
                    "prepare-ios": { "class": "prepare", "capability": "ios", "timeoutSecs": 1800 },
                    "midscene-ios": { "class": "ui", "capability": "ios", "timeoutSecs": 1800 },
                    "midscene-android": { "class": "ui", "capability": "android", "timeoutSecs": 1800 },
                    "agy": { "class": "caller-code", "timeoutSecs": 3600 }
                }
            }))
        };

        let snaps = collect_remote_ps_snapshots_with(root, probe_fn).unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].host, "mac2");
        assert_eq!(snaps[0].slots_used, 1);
        assert_eq!(snaps[0].slots_max, 2);
        assert_eq!(snaps[0].remote_tasks_count, Some(4));

        let now = Utc::now();

        // Card (no color & color)
        let card_lines =
            build_ps_lines_with_probe(root, now, PsFormat::Card, false, probe_fn).unwrap();
        let card_text = card_lines.join("\n");
        assert!(card_lines.first().unwrap().starts_with('╭'));
        assert!(card_lines.last().unwrap().starts_with('╰'));
        assert!(card_text.contains("⚡ FLEET · mac2"));
        assert!(card_text.contains("槽位 [█░] 1/2"));
        assert!(card_text.contains("内存 42.5G"));
        assert!(card_text.contains("负载 1.25/10"));
        assert!(card_text.contains("iOS模拟 🔒 占用"));
        assert!(card_text.contains("Android模拟 ● 空闲"));
        assert!(card_text.contains("iOS真机 ○ 未配置"));
        assert!(card_text.contains("Android真机 ○ 未配置"));
        assert!(card_text.contains("远端宿主机状态（通过 SSH probe 获取，可用任务 4 个）"));
        let widths: Vec<usize> = card_lines.iter().map(|l| visible_width(l)).collect();
        assert!(widths.windows(2).all(|w| w[0] == w[1]));

        let card_colored =
            build_ps_lines_with_probe(root, now, PsFormat::Card, true, probe_fn).unwrap();
        assert!(card_colored.join("\n").contains("\x1b["));
        let colored_widths: Vec<usize> = card_colored.iter().map(|l| visible_width(l)).collect();
        assert!(colored_widths.windows(2).all(|w| w[0] == w[1]));

        // Plain
        let plain_lines =
            build_ps_lines_with_probe(root, now, PsFormat::Plain, false, probe_fn).unwrap();
        assert_eq!(
            plain_lines[0],
            "host=mac2 slots=1/2 availGB=42.5 load1=1.25/10 busy=[ios]"
        );
        assert_eq!(
            plain_lines[1],
            "远端宿主机状态（通过 SSH probe 获取，可用任务 4 个）"
        );

        // Json
        let json_lines =
            build_ps_lines_with_probe(root, now, PsFormat::Json, false, probe_fn).unwrap();
        assert_eq!(json_lines.len(), 1);
        let parsed: Value = serde_json::from_str(&json_lines[0]).unwrap();
        assert_eq!(parsed["host"], "mac2");
        assert_eq!(parsed["slotsUsed"], 1);
        assert_eq!(parsed["slotsMax"], 2);
        assert_eq!(parsed["availGB"], 42.5);
        assert_eq!(parsed["load1"], 1.25);
        assert_eq!(parsed["cores"], 10);
        assert_eq!(parsed["busy"], json!(["ios"]));
        assert_eq!(parsed["devices"][0]["status"], "busy");
        assert_eq!(parsed["devices"][1]["status"], "idle");
        assert_eq!(parsed["devices"][2]["status"], "unconfigured");
        assert_eq!(parsed["devices"][3]["status"], "unconfigured");
        assert!(parsed["activeJobs"].as_array().unwrap().is_empty());
        assert_eq!(parsed["remote"], true);
        assert_eq!(parsed["tasksCount"], 4);
    }

    #[test]
    fn remote_ps_handles_missing_hosts_or_probe_errors_without_local_json_error() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // Neither local.json nor hosts.json -> must mention hosts.json, never local.json
        let err_no_hosts =
            build_ps_lines_with_probe(root, Utc::now(), PsFormat::Plain, false, |_| {
                unreachable!("should not probe without hosts.json")
            })
            .unwrap_err();
        assert!(err_no_hosts.contains("hosts.json"));
        assert!(!err_no_hosts.contains("local.json"));

        // hosts.json with two hosts: one fails, one succeeds -> succeeds with available host
        write_json_atomic(
            &fleet_dir(root).join("hosts.json"),
            &json!([
                { "name": "offline-box", "ssh": "fleet-offline" },
                { "name": "mac2", "ssh": "fleet-mac2" }
            ]),
        )
        .unwrap();
        let partial = collect_remote_ps_snapshots_with(root, |alias| {
            if alias == "fleet-offline" {
                Err("connection refused".to_string())
            } else {
                Ok(json!({
                    "enabled": true,
                    "availGB": 32.0,
                    "load1": 0.5,
                    "cores": 8,
                    "busy": [],
                    "slotsFree": 2,
                    "tasks": {}
                }))
            }
        })
        .unwrap();
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].host, "mac2");
        assert_eq!(partial[0].slots_used, 0);
        assert_eq!(partial[0].slots_max, 2);

        // All fail -> returns probe error, never local.json error
        let err_all_fail = collect_remote_ps_snapshots_with(root, |alias| {
            Err(format!("timeout probing {alias}"))
        })
        .unwrap_err();
        assert!(err_all_fail.contains("failed to probe remote hosts"));
        assert!(!err_all_fail.contains("local.json"));
    }

    #[test]
    fn run_stats_works_without_local_json_for_pure_caller() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let now = Utc::now();

        // Pure caller with no local.json and no runtime dir yet
        assert_eq!(
            build_stats_lines(root, 7, None, now),
            vec!["no completed jobs (last 7 days)"]
        );
        assert_eq!(run_stats(root, 7, None), 0);

        // Pure caller with dispatched job result fetched to runtime/<jobId>/result.json
        write_job_dir(
            root,
            "20261214-120000-mac2-0001",
            None,
            None,
            Some(json!({
                "jobId": "20261214-120000-mac2-0001",
                "caller": "kai",
                "task": "midscene-ios",
                "exitCode": 0,
                "startedAt": (now - Duration::seconds(180)).to_rfc3339(),
                "endedAt": (now - Duration::seconds(60)).to_rfc3339()
            })),
        );

        let lines = build_stats_lines(root, 7, None, now);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("CALLER"));
        assert!(lines[0].contains("TOP_TASK"));
        assert!(lines[1].contains("kai"));
        assert!(lines[1].contains("2.0"));
        assert!(lines[1].contains("midscene-ios"));
        assert_eq!(run_stats(root, 7, None), 0);
    }
}
