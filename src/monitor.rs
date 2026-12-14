// INPUT: crate::config（GateError, LocalConfig, PolicyConfig）；crate::runtime（count_free_slots, fleet_dir, is_pid_alive, list_busy_capabilities, read_pid_file, runtime_dir, system_metrics）；std::fs / chrono / serde_json
// OUTPUT: run_ps, run_stats, check_caller_quota
// POS: fleet 本机运行态监控、按人历史资源统计与按人配额门禁校验

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Days, Local, NaiveDate, Utc};
use serde_json::Value;

use crate::config::{GateError, LocalConfig, PolicyConfig};
use crate::runtime::{
    count_free_slots, fleet_dir, is_pid_alive, list_busy_capabilities, read_pid_file, runtime_dir,
    system_metrics,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveJob {
    job_id: String,
    caller: String,
    task: String,
    capability: String,
    elapsed_secs: u64,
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

fn build_ps_lines(root: &Path, now: DateTime<Utc>) -> Result<Vec<String>, String> {
    let local_text = fs::read_to_string(fleet_dir(root).join("local.json"))
        .map_err(|e| format!("cannot read local.json: {e}"))?;
    let local: LocalConfig =
        serde_json::from_str(&local_text).map_err(|e| format!("invalid local.json: {e}"))?;

    let rt = runtime_dir(root);
    let max_concurrent = normalize_max_concurrent(&local);
    let slots_free = count_free_slots(&rt, max_concurrent);
    let used = max_concurrent.saturating_sub(slots_free);
    let (avail_gb, load1, cores) = system_metrics();
    let busy = list_busy_capabilities(&rt);
    let host_name = if local.name.is_empty() {
        "-"
    } else {
        local.name.as_str()
    };

    let mut lines = vec![format!(
        "host={host_name} slots={used}/{max_concurrent} availGB={avail_gb:.1} load1={load1:.2}/{cores} busy=[{}]",
        busy.join(",")
    )];

    let active = collect_active_jobs(&rt, now);
    if active.is_empty() {
        lines.push("no active jobs".to_string());
    } else {
        lines.push(format!(
            "{:<28} {:<12} {:<20} {:<14} {}",
            "JOB_ID", "CALLER", "TASK", "CAPABILITY", "ELAPSED"
        ));
        for job in active {
            lines.push(format!(
                "{:<28} {:<12} {:<20} {:<14} {}s",
                job.job_id, job.caller, job.task, job.capability, job.elapsed_secs
            ));
        }
    }
    Ok(lines)
}

/// 展示本机槽位、系统负载、忙碌设备及正在运行的任务，返回退出码 0（配置异常返回 4）
pub fn run_ps(root: &Path) -> i32 {
    match build_ps_lines(root, Utc::now()) {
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
}
