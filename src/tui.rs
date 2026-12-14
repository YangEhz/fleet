// INPUT: crate::{config, runtime, update}; std::{fs, io, path, process, time}; chrono, crossterm, ratatui, serde, serde_json, unicode_width
// OUTPUT: pub fn run_tui(root: &Path) -> i32
// POS: fleet 全屏交互式 TUI 看板（实时监控、同事与限额、会话列表、资源统计及 TestBackend 单元测试）

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chrono::{DateTime, Days, Local, NaiveDate, Utc};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table,
    TableState, Wrap,
};
use ratatui::{Frame, Terminal};
use serde::Deserialize;
use serde_json::Value;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::config::{validate_report_relpath, LocalConfig};
use crate::runtime::{
    count_free_slots, fleet_dir, is_pid_alive, list_busy_capabilities, read_pid_file,
    read_running_status, runtime_dir, system_metrics,
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const TOAST_DURATION: Duration = Duration::from_secs(3);
const MAX_COMPLETED_JOBS: usize = 30;
const LOG_TAIL_LINES: usize = 25;
const LOG_TAIL_READ_BYTES: u64 = 64 * 1024;
const STATS_BAR_WIDTH: usize = 18;

const CAPABILITY_SLOTS: [(&str, &str); 4] = [
    ("ios", "iOS 模拟"),
    ("android", "Android 模拟"),
    ("ios-device", "iOS 真机"),
    ("android-device", "Android 真机"),
];

// ---------- Tokyo Night 调色板与样式辅助 ----------

const BG_BASE: Color = Color::Rgb(20, 22, 31);
const BG_PANEL: Color = Color::Rgb(26, 29, 42);
const BG_SELECTED: Color = Color::Rgb(40, 48, 77);
const BG_KEYCAP: Color = Color::Rgb(41, 46, 66);
const BORDER_DIM: Color = Color::Rgb(51, 57, 82);
const BORDER_FOCUS: Color = Color::Rgb(122, 162, 247);

const FG_PRIMARY: Color = Color::Rgb(192, 202, 245);
const FG_SUMMARY: Color = Color::Rgb(169, 177, 214);
const FG_MUTED: Color = Color::Rgb(108, 118, 153);

const COLOR_CYAN: Color = Color::Rgb(125, 207, 255);
const COLOR_GREEN: Color = Color::Rgb(158, 206, 106);
const COLOR_YELLOW: Color = Color::Rgb(224, 175, 104);
const COLOR_RED: Color = Color::Rgb(247, 118, 142);
const COLOR_PURPLE: Color = Color::Rgb(187, 154, 247);

const BG_BADGE_OK: Color = Color::Rgb(34, 56, 41);
const BG_BADGE_RUN: Color = Color::Rgb(63, 49, 29);
const BG_BADGE_FAIL: Color = Color::Rgb(66, 33, 43);
const BG_BADGE_ACTIVE: Color = Color::Rgb(35, 45, 71);
const BG_BADGE_MUTED: Color = Color::Rgb(42, 44, 56);

fn panel_block<'a>(title: Line<'a>, focused: bool) -> Block<'a> {
    let border_color = if focused { BORDER_FOCUS } else { BORDER_DIM };
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(BG_PANEL).fg(FG_PRIMARY))
        .title_top(title)
}

fn push_keycap<'a>(spans: &mut Vec<Span<'a>>, key: &'a str, label: &'a str) {
    spans.push(Span::styled(
        format!(" {key} "),
        Style::default()
            .fg(COLOR_CYAN)
            .bg(BG_KEYCAP)
            .add_modifier(Modifier::BOLD),
    ));
    spans.push(Span::styled(
        format!(" {label}  "),
        Style::default().fg(FG_MUTED),
    ));
}

fn centered_rect(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

// ---------- 终端生命周期守卫 ----------

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(e) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(e);
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(terminal) => Ok(Self { terminal }),
            Err(e) => {
                let _ = execute!(io::stdout(), LeaveAlternateScreen);
                let _ = disable_raw_mode();
                Err(e)
            }
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

// ---------- 视图与数据模型 ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Monitor,
    Callers,
    Sessions,
    Stats,
}

impl Tab {
    fn next(self) -> Self {
        match self {
            Tab::Monitor => Tab::Callers,
            Tab::Callers => Tab::Sessions,
            Tab::Sessions => Tab::Stats,
            Tab::Stats => Tab::Monitor,
        }
    }

    fn prev(self) -> Self {
        match self {
            Tab::Monitor => Tab::Stats,
            Tab::Callers => Tab::Monitor,
            Tab::Sessions => Tab::Callers,
            Tab::Stats => Tab::Sessions,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatsWindow {
    Days7,
    Days30,
    All,
}

impl StatsWindow {
    fn next(self) -> Self {
        match self {
            StatsWindow::Days7 => StatsWindow::Days30,
            StatsWindow::Days30 => StatsWindow::All,
            StatsWindow::All => StatsWindow::Days7,
        }
    }

    fn label(self) -> &'static str {
        match self {
            StatsWindow::Days7 => "7d",
            StatsWindow::Days30 => "30d",
            StatsWindow::All => "全部",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InputMode {
    Normal,
    Search,
    ConfirmCancel { job_id: String },
    ConfirmRevoke { caller: String },
    ConfirmDeleteJob { job_id: String, dir_name: String },
}

#[derive(Debug, Clone)]
struct Toast {
    message: String,
    is_error: bool,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct DeviceState {
    label: &'static str,
    configured: bool,
    busy_info: Option<(String, String, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JobStatus {
    Running,
    Ok,
    Fail(i64),
    Fault(String),
    Cancelled,
}

impl JobStatus {
    fn is_running(&self) -> bool {
        matches!(self, JobStatus::Running)
    }

    fn badge(&self) -> &'static str {
        match self {
            JobStatus::Running => "● RUN",
            JobStatus::Ok => "✓ OK",
            JobStatus::Fail(_) => "✗ FAIL",
            JobStatus::Fault(_) => "⚠ FAULT",
            JobStatus::Cancelled => "⊘ CANCEL",
        }
    }

    fn color(&self) -> Color {
        match self {
            JobStatus::Running => COLOR_YELLOW,
            JobStatus::Ok => COLOR_GREEN,
            JobStatus::Fail(_) | JobStatus::Fault(_) => COLOR_RED,
            JobStatus::Cancelled => FG_MUTED,
        }
    }

    fn badge_bg(&self) -> Color {
        match self {
            JobStatus::Running => BG_BADGE_RUN,
            JobStatus::Ok => BG_BADGE_OK,
            JobStatus::Fail(_) | JobStatus::Fault(_) => BG_BADGE_FAIL,
            JobStatus::Cancelled => BG_BADGE_MUTED,
        }
    }
}

#[derive(Debug, Clone)]
struct JobItem {
    dir_name: String,
    job_id: String,
    caller: String,
    task: String,
    capability: Option<String>,
    status: JobStatus,
    started_at: String,
    elapsed_secs: u64,
    step: Option<String>,
    report: Option<String>,
}

#[derive(Debug, Clone)]
struct CallerQuotaRow {
    caller: String,
    tasks: Vec<String>,
    active: usize,
    max_concurrent: Option<usize>,
    today_jobs: usize,
    daily_max_jobs: Option<usize>,
    today_secs: u64,
    daily_max_minutes: Option<u64>,
}

#[derive(Debug, Clone)]
struct SessionRow {
    alias: String,
    session_id: String,
    task: String,
    last_job_id: String,
    updated_at: String,
    last_prompt_preview: String,
}

#[derive(Debug, Clone)]
struct StatsRow {
    caller: String,
    jobs: usize,
    ok: usize,
    fail: usize,
    total_secs: u64,
    top_task: String,
}

#[derive(Debug, Clone)]
struct Snapshot {
    host_name: String,
    slots_used: usize,
    slots_max: usize,
    avail_gb: f64,
    load1: f64,
    cores: u32,
    devices: [DeviceState; 4],
    jobs: Vec<JobItem>,
    callers: Vec<CallerQuotaRow>,
    sessions: Vec<SessionRow>,
    stats_7d: Vec<StatsRow>,
    stats_30d: Vec<StatsRow>,
    stats_all: Vec<StatsRow>,
    config_error: Option<String>,
    update_available: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionEntryDisk {
    #[serde(default)]
    alias: String,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    task: String,
    #[serde(default)]
    last_job_id: String,
    #[serde(default)]
    updated_at: String,
    #[serde(default)]
    last_prompt_preview: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionsStoreDisk {
    #[serde(default)]
    sessions: BTreeMap<String, SessionEntryDisk>,
}

#[derive(Default)]
struct CallerUsageAccum {
    active: usize,
    today_jobs: usize,
    today_secs: u64,
}

#[derive(Default)]
struct StatsAccum {
    jobs: usize,
    ok: usize,
    fail: usize,
    total_secs: u64,
    task_counts: HashMap<String, usize>,
}

// ---------- 文本与路径辅助 ----------

fn sanitize_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // 剥离 ANSI 转义序列，避免日志破坏 TUI 排版
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch == '\t' {
            out.push_str("  ");
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
    }
    out
}

fn truncate_display(s: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    if s.width() <= max_width {
        return s.to_string();
    }
    if max_width == 1 {
        return "…".to_string();
    }
    let target = max_width - 1;
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let w = ch.width().unwrap_or(0);
        if used + w > target {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

fn format_timestamp_short(raw: &str) -> String {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return dt
            .with_timezone(&Local)
            .format("%m-%d %H:%M")
            .to_string();
    }
    sanitize_text(raw)
}

fn resolve_job_dir(root: &Path, dir_name: &str) -> Option<PathBuf> {
    if dir_name.is_empty()
        || dir_name.starts_with('.')
        || dir_name.contains('/')
        || dir_name.contains('\\')
    {
        return None;
    }
    let rt = runtime_dir(root);
    let canon_rt = fs::canonicalize(&rt).ok()?;
    let canon_job = fs::canonicalize(rt.join(dir_name)).ok()?;
    if canon_job.starts_with(&canon_rt)
        && canon_job != canon_rt
        && canon_job.parent() == Some(canon_rt.as_path())
        && canon_job
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| !n.starts_with('.'))
        && canon_job.is_dir()
    {
        Some(canon_job)
    } else {
        None
    }
}

fn delete_history_job_dir(root: &Path, dir_name: &str) -> Result<(), String> {
    let Some(job_dir) = resolve_job_dir(root, dir_name) else {
        return Err("历史目录不存在或路径非法".to_string());
    };
    let alive = read_pid_file(&job_dir.join("executor.pid"))
        .map(is_pid_alive)
        .unwrap_or(false);
    if alive {
        return Err("该任务仍有存活进程，拒绝删除".to_string());
    }
    fs::remove_dir_all(&job_dir).map_err(|e| format!("删除历史记录失败: {e}"))
}

fn read_log_tail(root: &Path, dir_name: &str, max_lines: usize) -> Vec<String> {
    let Some(job_dir) = resolve_job_dir(root, dir_name) else {
        return Vec::new();
    };
    let path = job_dir.join("job.log");
    let Ok(mut file) = File::open(&path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    if len == 0 {
        return Vec::new();
    }
    let start = len.saturating_sub(LOG_TAIL_READ_BYTES);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let body = if start > 0 {
        text.find('\n').map_or(text.as_ref(), |idx| &text[idx + 1..])
    } else {
        text.as_ref()
    };

    let mut lines: Vec<String> = body
        .lines()
        .map(|l| {
            let last_cr = l.rsplit('\r').next().unwrap_or(l);
            sanitize_text(last_cr)
        })
        .collect();
    if lines.len() > max_lines {
        let drop_n = lines.len() - max_lines;
        lines.drain(0..drop_n);
    }
    lines
}

fn resolve_valid_report(root: &Path, dir_name: &str, rel: &str) -> Option<PathBuf> {
    if !validate_report_relpath(rel) {
        return None;
    }
    let canon_job = resolve_job_dir(root, dir_name)?;
    let canon_report = fs::canonicalize(canon_job.join(rel)).ok()?;
    if canon_report.starts_with(&canon_job) && canon_report.is_file() {
        Some(canon_report)
    } else {
        None
    }
}

fn run_silent_subcommand(root: &Path, subcmd: &str, target: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法定位可执行文件: {e}"))?;
    let output = Command::new(exe)
        .arg("--root")
        .arg(root)
        .arg(subcmd)
        .arg(target)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("执行失败: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if let Some(first_line) = stderr
        .lines()
        .map(|l| sanitize_text(l.trim()))
        .find(|l| !l.is_empty())
    {
        return Err(first_line);
    }
    let code = output
        .status
        .code()
        .map_or_else(|| "signal".to_string(), |c| c.to_string());
    Err(format!("exit={code}"))
}

fn open_in_browser(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("open failed: {e}"))?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        Err("仅支持在 macOS 打开报告".to_string())
    }
}

// ---------- 快照采集 ----------

fn read_json_file(path: &Path) -> Option<Value> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str::<Value>(&text).ok()
}

fn str_field<'a>(val: &'a Value, key: &str) -> Option<&'a str> {
    val.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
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

fn is_on_local_date(started_at: Option<&str>, target_date: NaiveDate) -> Option<DateTime<Utc>> {
    let dt = started_at.and_then(parse_rfc3339_utc)?;
    if dt.with_timezone(&Local).date_naive() == target_date {
        Some(dt)
    } else {
        None
    }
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

fn pick_top_task(counts: &HashMap<String, usize>) -> String {
    counts
        .iter()
        .max_by(|(task_a, count_a), (task_b, count_b)| {
            count_a.cmp(count_b).then_with(|| task_b.cmp(task_a))
        })
        .map(|(task, _)| task.clone())
        .unwrap_or_else(|| "-".to_string())
}

fn finalize_stats(by_caller: BTreeMap<String, StatsAccum>) -> Vec<StatsRow> {
    let mut rows: Vec<StatsRow> = by_caller
        .into_iter()
        .map(|(caller, acc)| StatsRow {
            caller,
            jobs: acc.jobs,
            ok: acc.ok,
            fail: acc.fail,
            total_secs: acc.total_secs,
            top_task: pick_top_task(&acc.task_counts),
        })
        .collect();
    rows.sort_by(|a, b| b.jobs.cmp(&a.jobs).then_with(|| a.caller.cmp(&b.caller)));
    rows
}

fn record_stats(
    map: &mut BTreeMap<String, StatsAccum>,
    caller: &str,
    task: &str,
    is_ok: bool,
    secs: u64,
) {
    let entry = map.entry(caller.to_string()).or_default();
    entry.jobs += 1;
    if is_ok {
        entry.ok += 1;
    } else {
        entry.fail += 1;
    }
    entry.total_secs = entry.total_secs.saturating_add(secs);
    *entry.task_counts.entry(task.to_string()).or_insert(0) += 1;
}

fn is_capability_configured(local: &LocalConfig, cap: &str) -> bool {
    match cap {
        "ios" => local.ios.as_ref().is_some_and(|c| !c.udid.is_empty()),
        "android" => local.android.as_ref().is_some_and(|c| !c.serial.is_empty()),
        "ios-device" => local.ios_device.as_ref().is_some_and(|c| !c.udid.is_empty()),
        "android-device" => local
            .android_device
            .as_ref()
            .is_some_and(|c| !c.serial.is_empty()),
        _ => false,
    }
}

fn resolve_lock_holder(
    rt: &Path,
    cap: &str,
    active_by_id: &HashMap<String, (String, String, u64)>,
    now: DateTime<Utc>,
) -> (String, String, u64) {
    let job_file = rt.join(format!(".lock-{cap}")).join("job");
    let Ok(raw_id) = fs::read_to_string(job_file) else {
        return ("-".to_string(), "-".to_string(), 0);
    };
    let job_id = raw_id.trim();
    if job_id.is_empty() {
        return ("-".to_string(), "-".to_string(), 0);
    }
    if let Some(info) = active_by_id.get(job_id) {
        return info.clone();
    }
    if let Some(job_val) = read_json_file(&rt.join(job_id).join("job.json")) {
        let caller = str_field(&job_val, "caller").unwrap_or("-").to_string();
        let task = str_field(&job_val, "task").unwrap_or(job_id).to_string();
        let elapsed = elapsed_secs_since(str_field(&job_val, "startedAt"), now);
        return (caller, task, elapsed);
    }
    ("-".to_string(), job_id.to_string(), 0)
}

fn load_sessions_rows(rt: &Path) -> Vec<SessionRow> {
    let path = rt.join("sessions.json");
    let Ok(text) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    if text.trim().is_empty() {
        return Vec::new();
    }
    let Ok(store) = serde_json::from_str::<SessionsStoreDisk>(&text) else {
        return Vec::new();
    };
    let mut rows: Vec<SessionRow> = store
        .sessions
        .into_iter()
        .map(|(key, entry)| SessionRow {
            alias: if entry.alias.is_empty() {
                key
            } else {
                entry.alias
            },
            session_id: entry.session_id,
            task: entry.task,
            last_job_id: entry.last_job_id,
            updated_at: entry.updated_at,
            last_prompt_preview: sanitize_text(&entry.last_prompt_preview),
        })
        .collect();
    rows.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| a.alias.cmp(&b.alias))
    });
    rows
}

fn load_snapshot_at(root: &Path, now: DateTime<Utc>) -> Snapshot {
    let local_path = fleet_dir(root).join("local.json");
    let (local, config_error) = match fs::read_to_string(&local_path) {
        Ok(text) => match serde_json::from_str::<LocalConfig>(&text) {
            Ok(cfg) => (cfg, None),
            Err(e) => (LocalConfig::default(), Some(format!("local.json 无效: {e}"))),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => (LocalConfig::default(), None),
        Err(e) => (LocalConfig::default(), Some(format!("读取 local.json 失败: {e}"))),
    };

    let rt = runtime_dir(root);
    let slots_max = match local.policy.max_concurrent {
        Some(n) if (1..=16).contains(&n) => n as usize,
        _ => 1,
    };
    let slots_free = count_free_slots(&rt, slots_max);
    let slots_used = slots_max.saturating_sub(slots_free);
    let (avail_gb, load1, cores) = system_metrics();
    let busy_caps: HashSet<String> = list_busy_capabilities(&rt).into_iter().collect();

    let today_local = now.with_timezone(&Local).date_naive();
    let cutoff_7d = now.checked_sub_days(Days::new(7));
    let cutoff_30d = now.checked_sub_days(Days::new(30));

    let mut active_jobs = Vec::new();
    let mut completed_jobs = Vec::new();
    let mut active_by_id: HashMap<String, (String, String, u64)> = HashMap::new();
    let mut caller_usage: HashMap<String, CallerUsageAccum> = HashMap::new();
    let mut stats_7d_acc: BTreeMap<String, StatsAccum> = BTreeMap::new();
    let mut stats_30d_acc: BTreeMap<String, StatsAccum> = BTreeMap::new();
    let mut stats_all_acc: BTreeMap<String, StatsAccum> = BTreeMap::new();

    for (dir_name, job_dir) in iter_job_dirs(&rt) {
        let job_val = read_json_file(&job_dir.join("job.json"));
        if let Some(res) = read_json_file(&job_dir.join("result.json")) {
            let job_id = str_field(&res, "jobId")
                .or_else(|| job_val.as_ref().and_then(|v| str_field(v, "jobId")))
                .unwrap_or(&dir_name)
                .to_string();
            let caller = str_field(&res, "caller")
                .or_else(|| job_val.as_ref().and_then(|v| str_field(v, "caller")))
                .unwrap_or("unknown")
                .to_string();
            let task = str_field(&res, "task")
                .or_else(|| job_val.as_ref().and_then(|v| str_field(v, "task")))
                .unwrap_or("-")
                .to_string();
            let capability = str_field(&res, "capability")
                .or_else(|| job_val.as_ref().and_then(|v| str_field(v, "capability")))
                .map(str::to_string);
            let started_at_opt = str_field(&res, "startedAt")
                .or_else(|| job_val.as_ref().and_then(|v| str_field(v, "startedAt")));
            let ended_at_opt = str_field(&res, "endedAt");
            let secs = completed_duration_secs(started_at_opt, ended_at_opt);

            let exit_code = res.get("exitCode").and_then(Value::as_i64);
            let cancelled = res.get("cancelled").and_then(Value::as_bool) == Some(true);
            let fault = str_field(&res, "fault").map(sanitize_text);
            let report = str_field(&res, "report").map(str::to_string);

            let is_ok = exit_code == Some(0) && fault.is_none() && !cancelled;
            let status = if cancelled {
                JobStatus::Cancelled
            } else if let Some(msg) = fault {
                JobStatus::Fault(msg)
            } else if let Some(code) = exit_code {
                if code == 0 {
                    JobStatus::Ok
                } else {
                    JobStatus::Fail(code)
                }
            } else {
                JobStatus::Fault("exitCode is null".to_string())
            };

            if is_on_local_date(started_at_opt, today_local).is_some() {
                let usage = caller_usage.entry(caller.clone()).or_default();
                usage.today_jobs += 1;
                usage.today_secs = usage.today_secs.saturating_add(secs);
            }

            record_stats(&mut stats_all_acc, &caller, &task, is_ok, secs);
            if let Some(started_dt) = started_at_opt.and_then(parse_rfc3339_utc) {
                if cutoff_30d.is_none_or(|c| started_dt >= c) {
                    record_stats(&mut stats_30d_acc, &caller, &task, is_ok, secs);
                }
                if cutoff_7d.is_none_or(|c| started_dt >= c) {
                    record_stats(&mut stats_7d_acc, &caller, &task, is_ok, secs);
                }
            }

            completed_jobs.push(JobItem {
                dir_name,
                job_id,
                caller,
                task,
                capability,
                status,
                started_at: started_at_opt.unwrap_or("").to_string(),
                elapsed_secs: secs,
                step: None,
                report,
            });
            continue;
        }

        let alive = read_pid_file(&job_dir.join("executor.pid"))
            .map(is_pid_alive)
            .unwrap_or(false);
        if !alive {
            continue;
        }

        let running = read_running_status(&job_dir, &dir_name);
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
            .map(str::to_string);
        let started_at_opt = job_val.as_ref().and_then(|v| str_field(v, "startedAt"));
        let elapsed_secs = running
            .get("elapsedSecs")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| elapsed_secs_since(started_at_opt, now));
        let step = if str_field(&running, "state") == Some("waiting-human") {
            let text = str_field(&running, "text").unwrap_or("等待人工确认");
            Some(format!("waiting-human: {}", sanitize_text(text)))
        } else {
            str_field(&running, "step").map(sanitize_text)
        };

        let usage = caller_usage.entry(caller.clone()).or_default();
        usage.active += 1;
        if let Some(started_dt) = is_on_local_date(started_at_opt, today_local) {
            usage.today_jobs += 1;
            let e = now.signed_duration_since(started_dt).num_seconds().max(0) as u64;
            usage.today_secs = usage.today_secs.saturating_add(e);
        }

        active_by_id.insert(job_id.clone(), (caller.clone(), task.clone(), elapsed_secs));
        active_jobs.push(JobItem {
            dir_name,
            job_id,
            caller,
            task,
            capability,
            status: JobStatus::Running,
            started_at: started_at_opt.unwrap_or("").to_string(),
            elapsed_secs,
            step,
            report: None,
        });
    }

    active_jobs.sort_by(|a, b| {
        b.started_at
            .cmp(&a.started_at)
            .then_with(|| b.job_id.cmp(&a.job_id))
    });
    completed_jobs.sort_by(|a, b| {
        b.started_at
            .cmp(&a.started_at)
            .then_with(|| b.job_id.cmp(&a.job_id))
    });
    completed_jobs.truncate(MAX_COMPLETED_JOBS);

    let mut jobs = active_jobs;
    jobs.extend(completed_jobs);

    let devices = CAPABILITY_SLOTS.map(|(cap, label)| DeviceState {
        label,
        configured: is_capability_configured(&local, cap),
        busy_info: if busy_caps.contains(cap) {
            Some(resolve_lock_holder(&rt, cap, &active_by_id, now))
        } else {
            None
        },
    });

    let callers = local
        .policy
        .callers
        .unwrap_or_default()
        .into_iter()
        .map(|(caller, policy)| {
            let usage = caller_usage.get(&caller);
            CallerQuotaRow {
                caller,
                tasks: policy.tasks,
                active: usage.map_or(0, |u| u.active),
                max_concurrent: policy.max_concurrent,
                today_jobs: usage.map_or(0, |u| u.today_jobs),
                daily_max_jobs: policy.daily_max_jobs,
                today_secs: usage.map_or(0, |u| u.today_secs),
                daily_max_minutes: policy.daily_max_minutes,
            }
        })
        .collect();

    let host_name = if local.name.trim().is_empty() {
        "-".to_string()
    } else {
        local.name.trim().to_string()
    };

    Snapshot {
        host_name,
        slots_used,
        slots_max,
        avail_gb,
        load1,
        cores,
        devices,
        jobs,
        callers,
        sessions: load_sessions_rows(&rt),
        stats_7d: finalize_stats(stats_7d_acc),
        stats_30d: finalize_stats(stats_30d_acc),
        stats_all: finalize_stats(stats_all_acc),
        config_error,
        update_available: crate::update::cached_newer_version(root),
    }
}

// ---------- 应用状态与交互逻辑 ----------

struct App {
    root: PathBuf,
    snapshot: Snapshot,
    tab: Tab,
    stats_window: StatsWindow,
    input_mode: InputMode,
    filter_query: String,
    job_list_state: ListState,
    selected_job_id: Option<String>,
    selected_log_tail: Vec<String>,
    caller_table_state: TableState,
    selected_caller: Option<String>,
    session_list_state: ListState,
    selected_session_alias: Option<String>,
    toast: Option<Toast>,
    should_quit: bool,
    needs_clear: bool,
}

impl App {
    fn new(root: &Path) -> Self {
        let snapshot = load_snapshot_at(root, Utc::now());
        let mut app = Self {
            root: root.to_path_buf(),
            snapshot,
            tab: Tab::Monitor,
            stats_window: StatsWindow::Days7,
            input_mode: InputMode::Normal,
            filter_query: String::new(),
            job_list_state: ListState::default(),
            selected_job_id: None,
            selected_log_tail: Vec::new(),
            caller_table_state: TableState::default(),
            selected_caller: None,
            session_list_state: ListState::default(),
            selected_session_alias: None,
            toast: None,
            should_quit: false,
            needs_clear: false,
        };
        if let Some(ref err) = app.snapshot.config_error {
            app.set_toast(err.clone(), true);
        }
        app.sync_selections();
        app
    }

    fn set_toast(&mut self, message: impl Into<String>, is_error: bool) {
        self.toast = Some(Toast {
            message: message.into(),
            is_error,
            expires_at: Instant::now() + TOAST_DURATION,
        });
    }

    fn active_toast(&self) -> Option<&Toast> {
        self.toast
            .as_ref()
            .filter(|t| Instant::now() < t.expires_at)
    }

    fn reload_snapshot(&mut self) {
        self.snapshot = load_snapshot_at(&self.root, Utc::now());
        self.sync_selections();
    }

    fn filtered_jobs(&self) -> Vec<&JobItem> {
        let q = self.filter_query.trim().to_ascii_lowercase();
        self.snapshot
            .jobs
            .iter()
            .filter(|j| {
                if q.is_empty() {
                    return true;
                }
                j.caller.to_ascii_lowercase().contains(&q)
                    || j.task.to_ascii_lowercase().contains(&q)
                    || j.job_id.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    fn selected_job(&self) -> Option<&JobItem> {
        let list = self.filtered_jobs();
        let idx = self.job_list_state.selected()?;
        list.get(idx).copied()
    }

    fn selected_caller_row(&self) -> Option<&CallerQuotaRow> {
        let idx = self.caller_table_state.selected()?;
        self.snapshot.callers.get(idx)
    }

    fn selected_session_row(&self) -> Option<&SessionRow> {
        let idx = self.session_list_state.selected()?;
        self.snapshot.sessions.get(idx)
    }

    fn active_stats_rows(&self) -> &[StatsRow] {
        match self.stats_window {
            StatsWindow::Days7 => &self.snapshot.stats_7d,
            StatsWindow::Days30 => &self.snapshot.stats_30d,
            StatsWindow::All => &self.snapshot.stats_all,
        }
    }

    fn sync_selections(&mut self) {
        // 1. 同步任务列表选择并刷新选中日志尾部
        let filtered_jobs: Vec<(String, String)> = self
            .filtered_jobs()
            .into_iter()
            .map(|j| (j.job_id.clone(), j.dir_name.clone()))
            .collect();
        if filtered_jobs.is_empty() {
            self.job_list_state.select(None);
            self.selected_job_id = None;
            self.selected_log_tail.clear();
        } else {
            let idx = self
                .selected_job_id
                .as_ref()
                .and_then(|id| filtered_jobs.iter().position(|(jid, _)| jid == id))
                .unwrap_or_else(|| {
                    self.job_list_state
                        .selected()
                        .unwrap_or(0)
                        .min(filtered_jobs.len() - 1)
                });
            self.job_list_state.select(Some(idx));
            let (jid, dir_name) = filtered_jobs[idx].clone();
            self.selected_job_id = Some(jid);
            self.selected_log_tail = read_log_tail(&self.root, &dir_name, LOG_TAIL_LINES);
        }

        // 2. 同步同事表选择
        if self.snapshot.callers.is_empty() {
            self.caller_table_state.select(None);
            self.selected_caller = None;
        } else {
            let idx = self
                .selected_caller
                .as_ref()
                .and_then(|name| {
                    self.snapshot
                        .callers
                        .iter()
                        .position(|c| &c.caller == name)
                })
                .unwrap_or_else(|| {
                    self.caller_table_state
                        .selected()
                        .unwrap_or(0)
                        .min(self.snapshot.callers.len() - 1)
                });
            self.caller_table_state.select(Some(idx));
            self.selected_caller = Some(self.snapshot.callers[idx].caller.clone());
        }

        // 3. 同步会话列表选择
        if self.snapshot.sessions.is_empty() {
            self.session_list_state.select(None);
            self.selected_session_alias = None;
        } else {
            let idx = self
                .selected_session_alias
                .as_ref()
                .and_then(|alias| {
                    self.snapshot
                        .sessions
                        .iter()
                        .position(|s| &s.alias == alias)
                })
                .unwrap_or_else(|| {
                    self.session_list_state
                        .selected()
                        .unwrap_or(0)
                        .min(self.snapshot.sessions.len() - 1)
                });
            self.session_list_state.select(Some(idx));
            self.selected_session_alias = Some(self.snapshot.sessions[idx].alias.clone());
        }
    }

    fn move_selection(&mut self, delta: isize) {
        match self.tab {
            Tab::Monitor => {
                let len = self.filtered_jobs().len();
                if len == 0 {
                    return;
                }
                let cur = self.job_list_state.selected().unwrap_or(0) as isize;
                let next = (cur + delta).clamp(0, (len - 1) as isize) as usize;
                self.job_list_state.select(Some(next));
                if let Some(job) = self.filtered_jobs().get(next).copied() {
                    let jid = job.job_id.clone();
                    let dir_name = job.dir_name.clone();
                    self.selected_job_id = Some(jid);
                    self.selected_log_tail = read_log_tail(&self.root, &dir_name, LOG_TAIL_LINES);
                }
            }
            Tab::Callers => {
                let len = self.snapshot.callers.len();
                if len == 0 {
                    return;
                }
                let cur = self.caller_table_state.selected().unwrap_or(0) as isize;
                let next = (cur + delta).clamp(0, (len - 1) as isize) as usize;
                self.caller_table_state.select(Some(next));
                self.selected_caller = Some(self.snapshot.callers[next].caller.clone());
            }
            Tab::Sessions => {
                let len = self.snapshot.sessions.len();
                if len == 0 {
                    return;
                }
                let cur = self.session_list_state.selected().unwrap_or(0) as isize;
                let next = (cur + delta).clamp(0, (len - 1) as isize) as usize;
                self.session_list_state.select(Some(next));
                self.selected_session_alias = Some(self.snapshot.sessions[next].alias.clone());
            }
            Tab::Stats => {}
        }
    }

    fn handle_key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        // Ctrl-C 在任何模式都干净退出
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.should_quit = true;
            return;
        }

        match self.input_mode.clone() {
            InputMode::Search => match key.code {
                KeyCode::Esc => {
                    self.filter_query.clear();
                    self.input_mode = InputMode::Normal;
                    self.sync_selections();
                }
                KeyCode::Enter => {
                    self.input_mode = InputMode::Normal;
                }
                KeyCode::Backspace => {
                    self.filter_query.pop();
                    self.sync_selections();
                }
                KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.filter_query.push(ch);
                    self.sync_selections();
                }
                _ => {}
            },
            InputMode::ConfirmCancel { job_id } => {
                self.input_mode = InputMode::Normal;
                if matches!(key.code, KeyCode::Char('y') | KeyCode::Char('Y')) {
                    let res = run_silent_subcommand(&self.root, "cancel", &job_id);
                    self.needs_clear = true;
                    self.reload_snapshot();
                    match res {
                        Ok(()) => self.set_toast(format!("已取消任务 {job_id}"), false),
                        Err(err) => self.set_toast(format!("取消任务失败: {err}"), true),
                    }
                } else {
                    self.set_toast("已放弃取消", false);
                }
            }
            InputMode::ConfirmRevoke { caller } => {
                self.input_mode = InputMode::Normal;
                if matches!(key.code, KeyCode::Char('y') | KeyCode::Char('Y')) {
                    let res = run_silent_subcommand(&self.root, "revoke", &caller);
                    self.needs_clear = true;
                    self.reload_snapshot();
                    match res {
                        Ok(()) => self.set_toast(format!("已吊销同事 {caller}"), false),
                        Err(err) => self.set_toast(format!("吊销失败: {err}"), true),
                    }
                } else {
                    self.set_toast("已放弃吊销", false);
                }
            }
            InputMode::ConfirmDeleteJob { job_id, dir_name } => {
                self.input_mode = InputMode::Normal;
                if matches!(key.code, KeyCode::Char('y') | KeyCode::Char('Y')) {
                    let res = delete_history_job_dir(&self.root, &dir_name);
                    self.reload_snapshot();
                    match res {
                        Ok(()) => self.set_toast(format!("已删除历史记录 {job_id}"), false),
                        Err(err) => self.set_toast(err, true),
                    }
                } else {
                    self.set_toast("已放弃删除", false);
                }
            }
            InputMode::Normal => match key.code {
                KeyCode::Char('q') => self.should_quit = true,
                KeyCode::Char('1') => self.tab = Tab::Monitor,
                KeyCode::Char('2') => self.tab = Tab::Callers,
                KeyCode::Char('3') => self.tab = Tab::Sessions,
                KeyCode::Char('4') => self.tab = Tab::Stats,
                KeyCode::Tab => self.tab = self.tab.next(),
                KeyCode::BackTab => self.tab = self.tab.prev(),
                KeyCode::Char('r') => {
                    self.reload_snapshot();
                    self.set_toast("已刷新", false);
                }
                KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
                KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
                KeyCode::Esc if self.tab == Tab::Monitor && !self.filter_query.is_empty() => {
                    self.filter_query.clear();
                    self.sync_selections();
                }
                KeyCode::Char('/') if self.tab == Tab::Monitor => {
                    self.input_mode = InputMode::Search;
                }
                KeyCode::Char('c') if self.tab == Tab::Monitor => {
                    if let Some(job) = self.selected_job() {
                        if job.status.is_running() {
                            self.input_mode = InputMode::ConfirmCancel {
                                job_id: job.job_id.clone(),
                            };
                        } else {
                            self.set_toast("仅运行中任务可取消", true);
                        }
                    }
                }
                KeyCode::Char('d') if self.tab == Tab::Monitor => {
                    if let Some(job) = self.selected_job() {
                        if job.status.is_running() {
                            self.set_toast("运行中的任务不能删除，请先按 c 取消", true);
                        } else {
                            self.input_mode = InputMode::ConfirmDeleteJob {
                                job_id: job.job_id.clone(),
                                dir_name: job.dir_name.clone(),
                            };
                        }
                    }
                }
                KeyCode::Char('o') if self.tab == Tab::Monitor => {
                    if let Some(job) = self.selected_job() {
                        if let Some(ref rel) = job.report {
                            if let Some(abs_path) =
                                resolve_valid_report(&self.root, &job.dir_name, rel)
                            {
                                match open_in_browser(&abs_path) {
                                    Ok(()) => self.set_toast(format!("已打开报告: {rel}"), false),
                                    Err(e) => self.set_toast(e, true),
                                }
                            } else {
                                self.set_toast("报告文件不存在或路径非法", true);
                            }
                        } else {
                            self.set_toast("当前任务无报告文件", true);
                        }
                    }
                }
                KeyCode::Char('x') if self.tab == Tab::Callers => {
                    if let Some(row) = self.selected_caller_row() {
                        self.input_mode = InputMode::ConfirmRevoke {
                            caller: row.caller.clone(),
                        };
                    }
                }
                KeyCode::Char('t') if self.tab == Tab::Stats => {
                    self.stats_window = self.stats_window.next();
                }
                _ => {}
            },
        }
    }

    // ---------- 渲染 ----------

    fn render(&mut self, f: &mut Frame) {
        f.render_widget(Block::default().style(Style::default().bg(BG_BASE)), f.area());

        let root_chunks = Layout::default()
            .direction(Direction::Vertical)
            .spacing(1)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(6),
                Constraint::Length(1),
            ])
            .split(f.area());

        self.render_header(f, root_chunks[0]);
        match self.tab {
            Tab::Monitor => self.render_monitor(f, root_chunks[1]),
            Tab::Callers => self.render_callers(f, root_chunks[1]),
            Tab::Sessions => self.render_sessions(f, root_chunks[1]),
            Tab::Stats => self.render_stats(f, root_chunks[1]),
        }
        self.render_footer(f, root_chunks[2]);
        self.render_modal(f, f.area());
    }

    fn render_header(&self, f: &mut Frame, area: Rect) {
        let s = &self.snapshot;
        let used = s.slots_used.min(s.slots_max);
        let free = s.slots_max.saturating_sub(used);
        let slot_bar = format!("{}{}", "█".repeat(used), "░".repeat(free));
        let high_load = s.load1 > s.cores as f64 || (s.avail_gb > 0.0 && s.avail_gb < 1.5);
        let (health_label, health_color, health_bg) = if high_load {
            ("● 高负载", COLOR_YELLOW, BG_BADGE_RUN)
        } else {
            ("● 正常", COLOR_GREEN, BG_BADGE_OK)
        };

        let mut left_spans = vec![
            Span::styled(
                format!(" ⚡ FLEET · {} ", s.host_name),
                Style::default()
                    .fg(COLOR_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("(v{}) ", env!("CARGO_PKG_VERSION")),
                Style::default().fg(FG_MUTED),
            ),
        ];
        if let Some(ref ver) = s.update_available {
            left_spans.push(Span::styled(
                format!(" ↑ {ver} 可更新 "),
                Style::default()
                    .fg(COLOR_PURPLE)
                    .bg(BG_BADGE_ACTIVE)
                    .add_modifier(Modifier::BOLD),
            ));
            left_spans.push(Span::raw(" "));
        }
        let left_title = Line::from(left_spans).left_aligned();

        let right_title = Line::from(vec![
            Span::styled(" 槽位 ", Style::default().fg(FG_MUTED)),
            Span::styled(
                format!("[{slot_bar}] "),
                Style::default().fg(if used > 0 { COLOR_YELLOW } else { COLOR_GREEN }),
            ),
            Span::styled(
                format!("{}/{}", s.slots_used, s.slots_max),
                Style::default().fg(FG_PRIMARY),
            ),
            Span::styled("  │  ", Style::default().fg(BORDER_DIM)),
            Span::styled(
                format!("内存 {:.1}G", s.avail_gb),
                Style::default().fg(FG_SUMMARY),
            ),
            Span::styled("  │  ", Style::default().fg(BORDER_DIM)),
            Span::styled(
                format!("负载 {:.2}/{}", s.load1, s.cores),
                Style::default().fg(FG_SUMMARY),
            ),
            Span::styled("  │  ", Style::default().fg(BORDER_DIM)),
            Span::styled(
                format!(" {health_label} "),
                Style::default()
                    .fg(health_color)
                    .bg(health_bg)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
        ])
        .right_aligned();

        let block = panel_block(left_title, false).title_top(right_title);

        let tab_style = |active: bool| {
            if active {
                Style::default()
                    .fg(COLOR_CYAN)
                    .bg(BG_BADGE_ACTIVE)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(FG_MUTED)
            }
        };

        let tabs_line = Line::from(vec![
            Span::raw(" "),
            Span::styled(" [1] 实时监控 ", tab_style(self.tab == Tab::Monitor)),
            Span::raw("  "),
            Span::styled(
                format!(" [2] 同事与限额 ({}) ", s.callers.len()),
                tab_style(self.tab == Tab::Callers),
            ),
            Span::raw("  "),
            Span::styled(
                format!(" [3] 会话 ({}) ", s.sessions.len()),
                tab_style(self.tab == Tab::Sessions),
            ),
            Span::raw("  "),
            Span::styled(
                format!(" [4] 资源统计 ({}) ", self.stats_window.label()),
                tab_style(self.tab == Tab::Stats),
            ),
        ]);

        f.render_widget(Paragraph::new(tabs_line).block(block), area);
    }

    fn render_monitor(&mut self, f: &mut Frame, area: Rect) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .spacing(1)
            .constraints([Constraint::Length(3), Constraint::Min(4)])
            .split(area);

        self.render_device_strip(f, chunks[0]);

        let body_cols = Layout::default()
            .direction(Direction::Horizontal)
            .spacing(1)
            .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
            .split(chunks[1]);

        self.render_job_list(f, body_cols[0]);
        self.render_job_detail(f, body_cols[1]);
    }

    fn render_device_strip(&self, f: &mut Frame, area: Rect) {
        let mut spans = vec![Span::raw(" ")];
        for (i, dev) in self.snapshot.devices.iter().enumerate() {
            if i > 0 {
                spans.push(Span::styled("  │  ", Style::default().fg(BORDER_DIM)));
            }
            spans.push(Span::styled(
                dev.label,
                Style::default()
                    .fg(FG_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ));
            if let Some((ref caller, ref task, elapsed)) = dev.busy_info {
                spans.push(Span::styled(
                    format!(" 🔒 {} · {} ({}) ", caller, task, format_duration(elapsed)),
                    Style::default()
                        .fg(COLOR_YELLOW)
                        .bg(BG_BADGE_RUN)
                        .add_modifier(Modifier::BOLD),
                ));
            } else if dev.configured {
                spans.push(Span::styled(
                    " ● 空闲 ",
                    Style::default()
                        .fg(COLOR_GREEN)
                        .bg(BG_BADGE_OK)
                        .add_modifier(Modifier::BOLD),
                ));
            } else {
                spans.push(Span::styled(
                    " ○ 未配置 ",
                    Style::default().fg(FG_MUTED).bg(BG_BADGE_MUTED),
                ));
            }
        }

        let block = panel_block(
            Line::from(" 设备状态 ").style(
                Style::default()
                    .fg(COLOR_PURPLE)
                    .add_modifier(Modifier::BOLD),
            ),
            false,
        );

        f.render_widget(Paragraph::new(Line::from(spans)).block(block), area);
    }

    fn render_job_list(&mut self, f: &mut Frame, area: Rect) {
        let filtered = self.filtered_jobs();
        let total_count = self.snapshot.jobs.len();
        let title = if self.filter_query.is_empty() {
            format!(" 任务列表 ({total_count}) ")
        } else {
            format!(
                " 任务列表 ({}/{total_count} · 过滤: {}) ",
                filtered.len(),
                self.filter_query
            )
        };

        let block = panel_block(
            Line::from(title).style(
                Style::default()
                    .fg(COLOR_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            true,
        );

        if filtered.is_empty() {
            let msg = if total_count == 0 {
                "暂无任务记录"
            } else {
                "无匹配任务（按 Esc 清除过滤）"
            };
            let empty = Paragraph::new(Line::from(Span::styled(
                format!(" {msg}"),
                Style::default().fg(FG_MUTED),
            )))
            .block(block);
            f.render_widget(empty, area);
            return;
        }

        let inner_width = area.width.saturating_sub(4) as usize;
        let items: Vec<ListItem> = filtered
            .iter()
            .map(|job| {
                let badge = format!(" {:<8} ", job.status.badge());
                let dur = format!("{:>6}", format_duration(job.elapsed_secs));
                let rest_w = inner_width.saturating_sub(18);
                let label = truncate_display(&format!("{} · {}", job.caller, job.task), rest_w);
                ListItem::new(Line::from(vec![
                    Span::styled(
                        badge,
                        Style::default()
                            .fg(job.status.color())
                            .bg(job.status.badge_bg())
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(" "),
                    Span::styled(label, Style::default().fg(FG_PRIMARY)),
                    Span::raw(" "),
                    Span::styled(dur, Style::default().fg(FG_MUTED)),
                ]))
            })
            .collect();

        let list = List::new(items)
            .block(block)
            .highlight_style(
                Style::default()
                    .bg(BG_SELECTED)
                    .fg(FG_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▶ ");

        f.render_stateful_widget(list, area, &mut self.job_list_state);
    }

    fn render_job_detail(&self, f: &mut Frame, area: Rect) {
        let block = panel_block(
            Line::from(" 任务详情 + 实时日志 ").style(
                Style::default()
                    .fg(COLOR_PURPLE)
                    .add_modifier(Modifier::BOLD),
            ),
            false,
        );

        let Some(job) = self.selected_job() else {
            let empty = Paragraph::new(Line::from(Span::styled(
                " 请在左侧选择一个任务",
                Style::default().fg(FG_MUTED),
            )))
            .block(block);
            f.render_widget(empty, area);
            return;
        };

        let inner = block.inner(area);
        f.render_widget(block, area);
        if inner.height == 0 || inner.width == 0 {
            return;
        }

        let status_desc = match &job.status {
            JobStatus::Running => format!("● RUN · {}", format_duration(job.elapsed_secs)),
            JobStatus::Ok => format!("✓ OK (0) · {}", format_duration(job.elapsed_secs)),
            JobStatus::Fail(code) => {
                format!("✗ FAIL ({code}) · {}", format_duration(job.elapsed_secs))
            }
            JobStatus::Fault(msg) => format!("⚠ FAULT · {msg}"),
            JobStatus::Cancelled => format!("⊘ CANCEL · {}", format_duration(job.elapsed_secs)),
        };

        let report_line = match job.report.as_deref() {
            Some(rel) => {
                if resolve_valid_report(&self.root, &job.dir_name, rel).is_some() {
                    format!("{rel} (按 o 打开)")
                } else {
                    format!("{rel} (不可用)")
                }
            }
            None => "-".to_string(),
        };

        let meta_lines = vec![
            Line::from(vec![
                Span::styled("jobId:      ", Style::default().fg(FG_MUTED)),
                Span::styled(
                    job.job_id.clone(),
                    Style::default()
                        .fg(COLOR_CYAN)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("caller:     ", Style::default().fg(FG_MUTED)),
                Span::styled(job.caller.clone(), Style::default().fg(FG_PRIMARY)),
                Span::styled("   task: ", Style::default().fg(FG_MUTED)),
                Span::styled(job.task.clone(), Style::default().fg(FG_PRIMARY)),
            ]),
            Line::from(vec![
                Span::styled("capability: ", Style::default().fg(FG_MUTED)),
                Span::styled(
                    job.capability.as_deref().unwrap_or("-").to_string(),
                    Style::default().fg(FG_PRIMARY),
                ),
                Span::styled("   状态: ", Style::default().fg(FG_MUTED)),
                Span::styled(
                    format!(" {status_desc} "),
                    Style::default()
                        .fg(job.status.color())
                        .bg(job.status.badge_bg())
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("step:       ", Style::default().fg(FG_MUTED)),
                Span::styled(
                    job.step.as_deref().unwrap_or("-").to_string(),
                    Style::default().fg(COLOR_YELLOW),
                ),
            ]),
            Line::from(vec![
                Span::styled("report:     ", Style::default().fg(FG_MUTED)),
                Span::styled(report_line, Style::default().fg(COLOR_GREEN)),
            ]),
            Line::from(Span::styled(
                format!(
                    "{} 实时日志 (末尾 {LOG_TAIL_LINES} 行) {}",
                    "─".repeat(6),
                    "─".repeat((inner.width as usize).saturating_sub(32).max(4))
                ),
                Style::default().fg(BORDER_DIM),
            )),
        ];

        let meta_height = (meta_lines.len() as u16).min(inner.height);
        let detail_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(meta_height), Constraint::Min(0)])
            .split(inner);

        f.render_widget(Paragraph::new(meta_lines), detail_chunks[0]);

        let log_area = detail_chunks[1];
        if log_area.height == 0 {
            return;
        }
        let log_lines: Vec<Line> = if self.selected_log_tail.is_empty() {
            vec![Line::from(Span::styled(
                "(暂无日志)",
                Style::default().fg(FG_MUTED),
            ))]
        } else {
            let max_visible = log_area.height as usize;
            let skip = self.selected_log_tail.len().saturating_sub(max_visible);
            self.selected_log_tail[skip..]
                .iter()
                .map(|l| Line::from(Span::styled(l.clone(), Style::default().fg(FG_SUMMARY))))
                .collect()
        };
        f.render_widget(Paragraph::new(log_lines), log_area);
    }

    fn render_callers(&mut self, f: &mut Frame, area: Rect) {
        let block = panel_block(
            Line::from(format!(" 同事与限额 ({}) ", self.snapshot.callers.len())).style(
                Style::default()
                    .fg(COLOR_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            true,
        );

        if self.snapshot.callers.is_empty() {
            let empty = Paragraph::new(Line::from(Span::styled(
                " 暂无已授权同事（单机模式或尚未执行 fleet invite）",
                Style::default().fg(FG_MUTED),
            )))
            .block(block);
            f.render_widget(empty, area);
            return;
        }

        let header = Row::new(vec![
            Cell::from("同事"),
            Cell::from("授权任务数"),
            Cell::from("当前并发"),
            Cell::from("今日次数"),
            Cell::from("今日时长"),
            Cell::from("授权任务清单"),
        ])
        .style(
            Style::default()
                .fg(COLOR_PURPLE)
                .add_modifier(Modifier::BOLD),
        );

        let rows: Vec<Row> = self
            .snapshot
            .callers
            .iter()
            .map(|c| {
                let conc = format!(
                    "{}/{}",
                    c.active,
                    c.max_concurrent
                        .map_or_else(|| "∞".to_string(), |v| v.to_string())
                );
                let jobs = format!(
                    "{}/{}",
                    c.today_jobs,
                    c.daily_max_jobs
                        .map_or_else(|| "∞".to_string(), |v| v.to_string())
                );
                let mins = format!(
                    "{}m/{}",
                    c.today_secs / 60,
                    c.daily_max_minutes
                        .map_or_else(|| "∞".to_string(), |v| format!("{v}m"))
                );
                let tasks_str = if c.tasks.is_empty() {
                    "-".to_string()
                } else {
                    c.tasks.join(", ")
                };
                Row::new(vec![
                    Cell::from(Span::styled(c.caller.clone(), Style::default().fg(FG_PRIMARY))),
                    Cell::from(Span::styled(
                        c.tasks.len().to_string(),
                        Style::default().fg(FG_SUMMARY),
                    )),
                    Cell::from(Span::styled(conc, Style::default().fg(COLOR_YELLOW))),
                    Cell::from(Span::styled(jobs, Style::default().fg(FG_SUMMARY))),
                    Cell::from(Span::styled(mins, Style::default().fg(FG_SUMMARY))),
                    Cell::from(Span::styled(tasks_str, Style::default().fg(FG_MUTED))),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(16),
                Constraint::Length(10),
                Constraint::Length(12),
                Constraint::Length(12),
                Constraint::Length(14),
                Constraint::Min(20),
            ],
        )
        .header(header)
        .block(block)
        .row_highlight_style(
            Style::default()
                .bg(BG_SELECTED)
                .fg(COLOR_CYAN)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");

        f.render_stateful_widget(table, area, &mut self.caller_table_state);
    }

    fn render_sessions(&mut self, f: &mut Frame, area: Rect) {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .spacing(1)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(area);

        let left_block = panel_block(
            Line::from(format!(" 会话 ({}) ", self.snapshot.sessions.len())).style(
                Style::default()
                    .fg(COLOR_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            true,
        );

        let right_block = panel_block(
            Line::from(" 会话详情 ").style(
                Style::default()
                    .fg(COLOR_PURPLE)
                    .add_modifier(Modifier::BOLD),
            ),
            false,
        );

        if self.snapshot.sessions.is_empty() {
            f.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    " 暂无命名会话（使用 fleet ask \"...\" --as <alias> 创建）",
                    Style::default().fg(FG_MUTED),
                )))
                .block(left_block),
                cols[0],
            );
            f.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    " 请在左侧选择一个会话",
                    Style::default().fg(FG_MUTED),
                )))
                .block(right_block),
                cols[1],
            );
            return;
        }

        let items: Vec<ListItem> = self
            .snapshot
            .sessions
            .iter()
            .map(|s| {
                let time_short = format_timestamp_short(&s.updated_at);
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("{:<16}", s.alias),
                        Style::default()
                            .fg(COLOR_CYAN)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(" "),
                    Span::styled(format!("{:<10}", s.task), Style::default().fg(COLOR_YELLOW)),
                    Span::raw(" "),
                    Span::styled(time_short, Style::default().fg(FG_MUTED)),
                ]))
            })
            .collect();

        let list = List::new(items)
            .block(left_block)
            .highlight_style(
                Style::default()
                    .bg(BG_SELECTED)
                    .fg(FG_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▶ ");

        f.render_stateful_widget(list, cols[0], &mut self.session_list_state);

        if let Some(s) = self.selected_session_row() {
            let resume_cmd = format!("fleet ask \"...\" --as {}", s.alias);
            let lines = vec![
                Line::from(vec![
                    Span::styled("别名:       ", Style::default().fg(FG_MUTED)),
                    Span::styled(
                        s.alias.clone(),
                        Style::default()
                            .fg(COLOR_CYAN)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("task:       ", Style::default().fg(FG_MUTED)),
                    Span::styled(s.task.clone(), Style::default().fg(COLOR_YELLOW)),
                ]),
                Line::from(vec![
                    Span::styled("sessionId:  ", Style::default().fg(FG_MUTED)),
                    Span::styled(s.session_id.clone(), Style::default().fg(FG_PRIMARY)),
                ]),
                Line::from(vec![
                    Span::styled("lastJobId:  ", Style::default().fg(FG_MUTED)),
                    Span::styled(s.last_job_id.clone(), Style::default().fg(FG_PRIMARY)),
                ]),
                Line::from(vec![
                    Span::styled("更新时间:   ", Style::default().fg(FG_MUTED)),
                    Span::styled(s.updated_at.clone(), Style::default().fg(FG_MUTED)),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    "lastPromptPreview:",
                    Style::default().fg(FG_MUTED),
                )),
                Line::from(Span::styled(
                    if s.last_prompt_preview.is_empty() {
                        "-".to_string()
                    } else {
                        s.last_prompt_preview.clone()
                    },
                    Style::default().fg(FG_SUMMARY),
                )),
                Line::from(""),
                Line::from(Span::styled("快捷续接命令:", Style::default().fg(FG_MUTED))),
                Line::from(Span::styled(
                    format!(" {resume_cmd} "),
                    Style::default()
                        .fg(COLOR_GREEN)
                        .bg(BG_BADGE_OK)
                        .add_modifier(Modifier::BOLD),
                )),
            ];
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(right_block),
                cols[1],
            );
        }
    }

    fn render_stats(&self, f: &mut Frame, area: Rect) {
        let block = panel_block(
            Line::from(format!(
                " 资源统计 ({}) · 按 t 切换 7d/30d/全部 ",
                self.stats_window.label()
            ))
            .style(
                Style::default()
                    .fg(COLOR_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            true,
        );

        let stats = self.active_stats_rows();
        if stats.is_empty() {
            f.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    format!(" 当前窗口 ({}) 暂无已完成任务", self.stats_window.label()),
                    Style::default().fg(FG_MUTED),
                )))
                .block(block),
                area,
            );
            return;
        }

        let max_jobs = stats.iter().map(|r| r.jobs).max().unwrap_or(1).max(1);
        let header = Row::new(vec![
            Cell::from("同事"),
            Cell::from("次数"),
            Cell::from("成功/失败"),
            Cell::from("总耗时(分)"),
            Cell::from("最高频任务"),
            Cell::from("比例"),
        ])
        .style(
            Style::default()
                .fg(COLOR_PURPLE)
                .add_modifier(Modifier::BOLD),
        );

        let rows: Vec<Row> = stats
            .iter()
            .map(|r| {
                let mut filled =
                    ((r.jobs * STATS_BAR_WIDTH) as f64 / max_jobs as f64).round() as usize;
                if r.jobs > 0 && filled == 0 {
                    filled = 1;
                }
                filled = filled.min(STATS_BAR_WIDTH);
                let bar = Line::from(vec![
                    Span::styled("█".repeat(filled), Style::default().fg(COLOR_CYAN)),
                    Span::styled(
                        "░".repeat(STATS_BAR_WIDTH - filled),
                        Style::default().fg(BORDER_DIM),
                    ),
                ]);
                Row::new(vec![
                    Cell::from(Span::styled(r.caller.clone(), Style::default().fg(FG_PRIMARY))),
                    Cell::from(Span::styled(
                        r.jobs.to_string(),
                        Style::default().fg(FG_SUMMARY),
                    )),
                    Cell::from(Line::from(vec![
                        Span::styled(r.ok.to_string(), Style::default().fg(COLOR_GREEN)),
                        Span::styled("/", Style::default().fg(FG_MUTED)),
                        Span::styled(r.fail.to_string(), Style::default().fg(COLOR_RED)),
                    ])),
                    Cell::from(Span::styled(
                        format!("{:.1}", r.total_secs as f64 / 60.0),
                        Style::default().fg(FG_SUMMARY),
                    )),
                    Cell::from(Span::styled(
                        r.top_task.clone(),
                        Style::default().fg(FG_SUMMARY),
                    )),
                    Cell::from(bar),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(16),
                Constraint::Length(8),
                Constraint::Length(12),
                Constraint::Length(12),
                Constraint::Length(22),
                Constraint::Min(STATS_BAR_WIDTH as u16 + 2),
            ],
        )
        .header(header)
        .block(block);

        f.render_widget(table, area);
    }

    fn render_footer(&self, f: &mut Frame, area: Rect) {
        let line = match &self.input_mode {
            InputMode::Search => {
                let mut spans = vec![
                    Span::styled(
                        " 过滤: ",
                        Style::default()
                            .fg(COLOR_CYAN)
                            .bg(BG_BADGE_ACTIVE)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(" "),
                    Span::styled(self.filter_query.clone(), Style::default().fg(FG_PRIMARY)),
                    Span::styled("█", Style::default().fg(COLOR_CYAN)),
                    Span::raw("   "),
                ];
                push_keycap(&mut spans, "Enter", "确认");
                push_keycap(&mut spans, "Esc", "清除");
                Line::from(spans)
            }
            InputMode::ConfirmCancel { .. }
            | InputMode::ConfirmRevoke { .. }
            | InputMode::ConfirmDeleteJob { .. } => {
                let mut spans = vec![Span::raw(" ")];
                spans.push(Span::styled(
                    " y ",
                    Style::default()
                        .fg(COLOR_RED)
                        .bg(BG_KEYCAP)
                        .add_modifier(Modifier::BOLD),
                ));
                spans.push(Span::styled(" 确认  ", Style::default().fg(FG_MUTED)));
                push_keycap(&mut spans, "n / Esc", "取消");
                Line::from(spans)
            }
            InputMode::Normal => {
                if let Some(toast) = self.active_toast() {
                    let (fg, bg) = if toast.is_error {
                        (COLOR_RED, BG_BADGE_FAIL)
                    } else {
                        (COLOR_GREEN, BG_BADGE_OK)
                    };
                    Line::from(vec![
                        Span::raw(" "),
                        Span::styled(
                            format!(" {} ", toast.message),
                            Style::default().fg(fg).bg(bg).add_modifier(Modifier::BOLD),
                        ),
                    ])
                } else {
                    let mut spans = vec![Span::raw(" ")];
                    push_keycap(&mut spans, "1-4/Tab", "切页");
                    match self.tab {
                        Tab::Monitor => {
                            push_keycap(&mut spans, "↑↓/jk", "选择");
                            push_keycap(&mut spans, "/", "过滤");
                            push_keycap(&mut spans, "c", "取消任务");
                            push_keycap(&mut spans, "d", "删历史");
                            push_keycap(&mut spans, "o", "打开报告");
                        }
                        Tab::Callers => {
                            push_keycap(&mut spans, "↑↓/jk", "选择");
                            push_keycap(&mut spans, "x", "吊销同事");
                        }
                        Tab::Sessions => {
                            push_keycap(&mut spans, "↑↓/jk", "选择");
                        }
                        Tab::Stats => {
                            push_keycap(&mut spans, "t", "切换时间");
                        }
                    }
                    push_keycap(&mut spans, "r", "刷新");
                    push_keycap(&mut spans, "q", "退出");
                    Line::from(spans)
                }
            }
        };

        f.render_widget(
            Paragraph::new(line).style(Style::default().bg(BG_BASE)),
            area,
        );
    }

    fn render_modal(&self, f: &mut Frame, area: Rect) {
        let (prompt, detail) = match &self.input_mode {
            InputMode::ConfirmCancel { job_id } => (
                format!("确认取消任务 {job_id}？[y/N]"),
                "将向该运行中任务发送终止信号并释放锁。",
            ),
            InputMode::ConfirmRevoke { caller } => (
                format!("确认吊销 {caller}？[y/N]"),
                "将立即移除该同事在本机的调用授权。",
            ),
            InputMode::ConfirmDeleteJob { job_id, .. } => (
                format!("确认删除历史记录 {job_id}？[y/N]"),
                "将永久删除该任务目录（含日志与报告），不可恢复。",
            ),
            _ => return,
        };

        let content_width = (prompt.width().max(detail.width()) as u16 + 6).clamp(44, 68);
        let modal_area = centered_rect(area, content_width, 7);
        f.render_widget(Clear, modal_area);

        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(COLOR_RED))
            .style(Style::default().bg(BG_PANEL).fg(FG_PRIMARY))
            .title_top(
                Line::from(" 确认操作 ")
                    .style(Style::default().fg(COLOR_RED).add_modifier(Modifier::BOLD)),
            );

        let mut action_spans = vec![
            Span::styled(
                " y ",
                Style::default()
                    .fg(COLOR_RED)
                    .bg(BG_KEYCAP)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" 确认   ", Style::default().fg(FG_PRIMARY)),
        ];
        push_keycap(&mut action_spans, "n / Esc", "取消");

        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                prompt,
                Style::default().fg(FG_PRIMARY).add_modifier(Modifier::BOLD),
            ))
            .alignment(Alignment::Center),
            Line::from(Span::styled(detail, Style::default().fg(FG_MUTED)))
                .alignment(Alignment::Center),
            Line::from(""),
            Line::from(action_spans).alignment(Alignment::Center),
        ];

        f.render_widget(
            Paragraph::new(lines)
                .block(block)
                .wrap(Wrap { trim: false }),
            modal_area,
        );
    }
}

// ---------- 公共入口 ----------

fn run_event_loop(guard: &mut TerminalGuard, app: &mut App) -> Result<(), String> {
    let mut last_refresh = Instant::now();

    loop {
        if app.needs_clear {
            let _ = guard.terminal.clear();
            app.needs_clear = false;
        }
        guard
            .terminal
            .draw(|f| app.render(f))
            .map_err(|e| format!("ui: draw failed: {e}"))?;
        if app.should_quit {
            return Ok(());
        }

        match event::poll(POLL_INTERVAL) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) => app.handle_key(key),
                Ok(Event::Resize(_, _)) => {}
                Ok(_) => {}
                Err(e) => return Err(format!("ui: event read failed: {e}")),
            },
            Ok(false) => {}
            Err(e) => return Err(format!("ui: event poll failed: {e}")),
        }

        if app.should_quit {
            return Ok(());
        }

        if last_refresh.elapsed() >= REFRESH_INTERVAL {
            app.reload_snapshot();
            last_refresh = Instant::now();
        }
    }
}

/// 启动全屏交互式 TUI 看板，非 TTY 环境返回 2。
pub fn run_tui(root: &Path) -> i32 {
    if !io::stdout().is_terminal() {
        eprintln!("fleet ui requires an interactive terminal (use 'fleet ps' instead)");
        return 2;
    }

    let mut guard = match TerminalGuard::enter() {
        Ok(g) => g,
        Err(e) => {
            eprintln!("ui: failed to initialize terminal: {e}");
            return 4;
        }
    };

    let mut app = App::new(root);
    let loop_res = run_event_loop(&mut guard, &mut app);
    drop(guard);
    match loop_res {
        Ok(()) => 0,
        Err(msg) => {
            eprintln!("{msg}");
            4
        }
    }
}

// ---------- 单元测试 ----------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::write_json_atomic;
    use chrono::Duration as ChronoDuration;
    use ratatui::backend::TestBackend;
    use serde_json::json;
    use tempfile::TempDir;

    fn render_to_string(app: &mut App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| app.render(f)).unwrap();
        let buf = terminal.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buf.area.height {
            let mut x = 0;
            while x < buf.area.width {
                let sym = buf[(x, y)].symbol();
                out.push_str(sym);
                x += UnicodeWidthStr::width(sym).max(1) as u16;
            }
            out.push('\n');
        }
        out
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn setup_populated_workspace() -> TempDir {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        fs::create_dir_all(fleet_dir(root)).unwrap();
        fs::create_dir_all(runtime_dir(root)).unwrap();

        write_json_atomic(
            &fleet_dir(root).join("local.json"),
            &json!({
                "name": "mac2-studio",
                "policy": {
                    "enabled": true,
                    "classes": ["prepare", "test", "caller-code"],
                    "maxConcurrent": 4,
                    "callers": {
                        "alice": {
                            "tasks": ["midscene-ios", "flutter-test"],
                            "maxConcurrent": 2,
                            "dailyMaxJobs": 10,
                            "dailyMaxMinutes": 60
                        },
                        "bob": {
                            "tasks": ["flutter-test"]
                        }
                    }
                },
                "ios": { "udid": "SIM-UDID-1", "wdaPort": 8100 },
                "android": { "serial": "emulator-5554" }
            }),
        )
        .unwrap();

        let rt = runtime_dir(root);
        let live_pid = std::process::id() as i32;
        let now = Utc::now();
        let today_base = Local::now()
            .date_naive()
            .and_hms_opt(0, 1, 0)
            .unwrap()
            .and_local_timezone(Local)
            .unwrap()
            .with_timezone(&Utc);

        // 槽位与设备锁
        fs::create_dir_all(rt.join(".slot-1")).unwrap();
        fs::write(rt.join(".slot-1").join("pid"), format!("{live_pid}\n")).unwrap();
        fs::create_dir_all(rt.join(".lock-ios")).unwrap();
        fs::write(rt.join(".lock-ios").join("pid"), format!("{live_pid}\n")).unwrap();
        fs::write(rt.join(".lock-ios").join("job"), "job-active-1").unwrap();

        // 活跃任务 + >25 行日志
        let active_dir = rt.join("job-active-1");
        fs::create_dir_all(&active_dir).unwrap();
        fs::write(active_dir.join("executor.pid"), format!("{live_pid}\n")).unwrap();
        write_json_atomic(
            &active_dir.join("job.json"),
            &json!({
                "jobId": "job-active-1",
                "caller": "alice",
                "task": "midscene-ios",
                "capability": "ios",
                "startedAt": (today_base + ChronoDuration::seconds(240)).to_rfc3339()
            }),
        )
        .unwrap();
        let mut log_lines = vec!["recipe[ios]: begin run midscene".to_string()];
        for i in 1..=30 {
            log_lines.push(format!("log-line-{i:02}: step ok"));
        }
        fs::write(active_dir.join("job.log"), format!("{}\n", log_lines.join("\n"))).unwrap();

        // 已完成：OK + 合法 report
        let ok_dir = rt.join("job-ok-1");
        fs::create_dir_all(ok_dir.join("midscene_run").join("report")).unwrap();
        fs::write(
            ok_dir.join("midscene_run").join("report").join("r.html"),
            "<html>ok</html>",
        )
        .unwrap();
        write_json_atomic(
            &ok_dir.join("result.json"),
            &json!({
                "jobId": "job-ok-1",
                "caller": "alice",
                "task": "midscene-ios",
                "capability": "ios",
                "exitCode": 0,
                "startedAt": (today_base + ChronoDuration::seconds(180)).to_rfc3339(),
                "endedAt": (today_base + ChronoDuration::seconds(240)).to_rfc3339(),
                "report": "midscene_run/report/r.html"
            }),
        )
        .unwrap();

        // 已完成：FAIL
        let fail_dir = rt.join("job-fail-1");
        fs::create_dir_all(&fail_dir).unwrap();
        write_json_atomic(
            &fail_dir.join("result.json"),
            &json!({
                "jobId": "job-fail-1",
                "caller": "bob",
                "task": "flutter-test",
                "exitCode": 1,
                "startedAt": (today_base + ChronoDuration::seconds(120)).to_rfc3339(),
                "endedAt": (today_base + ChronoDuration::seconds(180)).to_rfc3339()
            }),
        )
        .unwrap();

        // 已完成：FAULT
        let fault_dir = rt.join("job-fault-1");
        fs::create_dir_all(&fault_dir).unwrap();
        write_json_atomic(
            &fault_dir.join("result.json"),
            &json!({
                "jobId": "job-fault-1",
                "caller": "alice",
                "task": "midscene-ios",
                "exitCode": null,
                "fault": "executor exited without result",
                "startedAt": (today_base + ChronoDuration::seconds(60)).to_rfc3339(),
                "endedAt": (today_base + ChronoDuration::seconds(70)).to_rfc3339()
            }),
        )
        .unwrap();

        // 已完成：CANCEL
        let cancel_dir = rt.join("job-cancel-1");
        fs::create_dir_all(&cancel_dir).unwrap();
        write_json_atomic(
            &cancel_dir.join("result.json"),
            &json!({
                "jobId": "job-cancel-1",
                "caller": "bob",
                "task": "flutter-test",
                "exitCode": 143,
                "cancelled": true,
                "startedAt": today_base.to_rfc3339(),
                "endedAt": (today_base + ChronoDuration::seconds(20)).to_rfc3339()
            }),
        )
        .unwrap();

        // 会话台账
        write_json_atomic(
            &rt.join("sessions.json"),
            &json!({
                "lastAlias": "feat1",
                "sessions": {
                    "feat1": {
                        "alias": "feat1",
                        "sessionId": "sess-abc-123",
                        "task": "agy",
                        "lastJobId": "job-ok-1",
                        "updatedAt": now.to_rfc3339(),
                        "lastPromptPreview": "实现 TUI 看板"
                    }
                }
            }),
        )
        .unwrap();

        tmp
    }

    #[test]
    fn renders_all_four_tabs_on_empty_workspace() {
        let tmp = TempDir::new().unwrap();
        let mut app = App::new(tmp.path());

        let t1 = render_to_string(&mut app, 120, 36);
        assert!(t1.contains("FLEET"));
        assert!(t1.contains("设备状态"));
        assert!(t1.contains("○ 未配置"));
        assert!(t1.contains("暂无任务记录"));

        app.handle_key(key(KeyCode::Char('2')));
        let t2 = render_to_string(&mut app, 120, 36);
        assert!(t2.contains("同事与限额"));
        assert!(t2.contains("暂无已授权同事"));

        app.handle_key(key(KeyCode::Char('3')));
        let t3 = render_to_string(&mut app, 120, 36);
        assert!(t3.contains("会话"));
        assert!(t3.contains("暂无命名会话"));

        app.handle_key(key(KeyCode::Char('4')));
        let t4 = render_to_string(&mut app, 120, 36);
        assert!(t4.contains("资源统计"));
        assert!(t4.contains("暂无已完成任务"));
    }

    #[test]
    fn renders_populated_tabs_search_and_confirm_states() {
        let tmp = setup_populated_workspace();
        let mut app = App::new(tmp.path());

        // Tab 1：实时监控（设备锁、任务状态徽章、详情与日志末尾）
        let t1 = render_to_string(&mut app, 120, 36);
        assert!(t1.contains("mac2-studio"));
        assert!(t1.contains("槽位"));
        assert!(t1.contains("1/4"));
        assert!(t1.contains("🔒 alice · midscene-ios"));
        assert!(t1.contains("Android 模拟 ● 空闲"));
        assert!(t1.contains("iOS 真机 ○ 未配置"));
        assert!(t1.contains("● RUN"));
        assert!(t1.contains("✓ OK"));
        assert!(t1.contains("✗ FAIL"));
        assert!(t1.contains("⚠ FAULT"));
        assert!(t1.contains("⊘ CANCEL"));
        assert!(t1.contains("job-active-1"));
        assert!(t1.contains("log-line-30: step ok"));
        assert!(!t1.contains("log-line-01: step ok"));

        // 取消确认态（选中活跃任务按 c）
        app.handle_key(key(KeyCode::Char('c')));
        let cancel_view = render_to_string(&mut app, 120, 36);
        assert!(cancel_view.contains("确认取消任务 job-active-1？[y/N]"));
        app.handle_key(key(KeyCode::Char('n')));

        // 搜索过滤态（按 / 输入 bob）
        app.handle_key(key(KeyCode::Char('/')));
        app.handle_key(key(KeyCode::Char('b')));
        app.handle_key(key(KeyCode::Char('o')));
        app.handle_key(key(KeyCode::Char('b')));
        let search_view = render_to_string(&mut app, 120, 36);
        assert!(search_view.contains("过滤: bob"));
        assert!(search_view.contains("job-fail-1"));
        assert!(!search_view.contains("job-active-1"));
        app.handle_key(key(KeyCode::Esc));

        // Tab 2：同事与限额 + 吊销确认态
        app.handle_key(key(KeyCode::Tab));
        assert_eq!(app.tab, Tab::Callers);
        let t2 = render_to_string(&mut app, 120, 36);
        assert!(t2.contains("alice"));
        assert!(t2.contains("bob"));
        assert!(t2.contains("1/2"));
        assert!(t2.contains("3/10"));
        app.handle_key(key(KeyCode::Char('x')));
        let revoke_view = render_to_string(&mut app, 120, 36);
        assert!(revoke_view.contains("确认吊销 alice？[y/N]"));
        app.handle_key(key(KeyCode::Char('n')));

        // Tab 3：会话
        app.handle_key(key(KeyCode::Tab));
        assert_eq!(app.tab, Tab::Sessions);
        let t3 = render_to_string(&mut app, 120, 36);
        assert!(t3.contains("feat1"));
        assert!(t3.contains("sess-abc-123"));
        assert!(t3.contains("job-ok-1"));
        assert!(t3.contains("实现 TUI 看板"));
        assert!(t3.contains("fleet ask \"...\" --as feat1"));

        // Tab 4：资源统计 + 时间窗口切换
        app.handle_key(key(KeyCode::Tab));
        assert_eq!(app.tab, Tab::Stats);
        let t4 = render_to_string(&mut app, 120, 36);
        assert!(t4.contains("资源统计 (7d)"));
        assert!(t4.contains("alice"));
        assert!(t4.contains("midscene-ios"));
        assert!(t4.contains("█"));

        app.handle_key(key(KeyCode::Char('t')));
        let t4_30d = render_to_string(&mut app, 120, 36);
        assert!(t4_30d.contains("资源统计 (30d)"));
        app.handle_key(key(KeyCode::Char('t')));
        let t4_all = render_to_string(&mut app, 120, 36);
        assert!(t4_all.contains("资源统计 (全部)"));
    }

    #[test]
    fn report_path_validation_rejects_traversal_and_missing_files() {
        let tmp = setup_populated_workspace();
        let outside = fleet_dir(tmp.path()).join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("r.html"), "<html>secret</html>").unwrap();
        fs::write(outside.join("job.log"), "secret log\n").unwrap();

        assert!(resolve_valid_report(tmp.path(), "job-ok-1", "midscene_run/report/r.html").is_some());
        assert!(resolve_valid_report(tmp.path(), "job-ok-1", "../job-active-1/job.log").is_none());
        assert!(resolve_valid_report(tmp.path(), "job-ok-1", "midscene_run/report/missing.html").is_none());
        assert!(resolve_valid_report(tmp.path(), "../outside", "r.html").is_none());
        assert!(resolve_valid_report(tmp.path(), ".", "job-ok-1/midscene_run/report/r.html").is_none());
        assert!(read_log_tail(tmp.path(), "../outside", LOG_TAIL_LINES).is_empty());
    }

    #[test]
    fn delete_history_job_requires_non_running_and_confirmation() {
        let tmp = setup_populated_workspace();
        let rt = runtime_dir(tmp.path());
        let mut app = App::new(tmp.path());

        // 底栏提示包含 d 删历史
        let initial_view = render_to_string(&mut app, 120, 36);
        assert!(initial_view.contains("删历史"));

        // 1. 运行中任务按 d 被拒、不进入确认态、不删目录
        assert_eq!(app.selected_job_id.as_deref(), Some("job-active-1"));
        app.handle_key(key(KeyCode::Char('d')));
        assert_eq!(app.input_mode, InputMode::Normal);
        assert!(rt.join("job-active-1").exists());
        let reject_view = render_to_string(&mut app, 120, 36);
        assert!(reject_view.contains("运行中的任务不能删除，请先按 c 取消"));

        // 2. 已完成任务按 d 弹出确认弹窗，按 n 取消不删目录
        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.selected_job_id.as_deref(), Some("job-ok-1"));
        app.handle_key(key(KeyCode::Char('d')));
        assert_eq!(
            app.input_mode,
            InputMode::ConfirmDeleteJob {
                job_id: "job-ok-1".to_string(),
                dir_name: "job-ok-1".to_string(),
            }
        );
        let modal_view = render_to_string(&mut app, 120, 36);
        assert!(modal_view.contains("确认删除历史记录 job-ok-1？[y/N]"));
        app.handle_key(key(KeyCode::Char('n')));
        assert_eq!(app.input_mode, InputMode::Normal);
        assert!(rt.join("job-ok-1").exists());

        // 3. 再次按 d 并按 y 确认后，目录被删除且快照移除该条目
        app.handle_key(key(KeyCode::Char('d')));
        app.handle_key(key(KeyCode::Char('y')));
        assert_eq!(app.input_mode, InputMode::Normal);
        assert!(!rt.join("job-ok-1").exists());
        assert!(!app.snapshot.jobs.iter().any(|j| j.job_id == "job-ok-1"));
        let after_view = render_to_string(&mut app, 120, 36);
        assert!(after_view.contains("已删除历史记录 job-ok-1"));

        // 4. 弹窗期间若目标目录出现存活 executor.pid，按 y 时二次校验拒绝删除
        assert_eq!(app.selected_job_id.as_deref(), Some("job-fail-1"));
        app.handle_key(key(KeyCode::Char('d')));
        let live_pid = std::process::id();
        fs::write(rt.join("job-fail-1").join("executor.pid"), format!("{live_pid}\n")).unwrap();
        app.handle_key(key(KeyCode::Char('y')));
        assert_eq!(app.input_mode, InputMode::Normal);
        assert!(rt.join("job-fail-1").exists());
        assert!(app.active_toast().is_some_and(|t| t.is_error));

        // 5. 安全边界：绝不删隐藏锁/槽目录、runtime 本身或外部目录
        assert!(resolve_job_dir(tmp.path(), ".slot-1").is_none());
        assert!(resolve_job_dir(tmp.path(), ".lock-ios").is_none());
        assert!(resolve_job_dir(tmp.path(), ".").is_none());
        assert!(resolve_job_dir(tmp.path(), "../outside").is_none());
        assert!(delete_history_job_dir(tmp.path(), ".slot-1").is_err());
        assert!(rt.join(".slot-1").exists());
    }

    #[test]
    fn renders_update_badge_when_cached_newer_version_exists() {
        let tmp = TempDir::new().unwrap();
        let rt = runtime_dir(tmp.path());
        fs::create_dir_all(&rt).unwrap();
        write_json_atomic(
            &rt.join(".update-check.json"),
            &json!({
                "checkedAt": 9999999999u64,
                "latest": "v9.9.9"
            }),
        )
        .unwrap();

        let mut app = App::new(tmp.path());
        let rendered = render_to_string(&mut app, 120, 36);
        assert!(rendered.contains("↑ v9.9.9 可更新"));
    }
}
