// INPUT: crate::{dispatch::run_dispatch, runtime::{runtime_dir, scripts_dir, write_json_atomic}}; scripts/ 与 runtime/sessions.json
// OUTPUT: AskOptions, run_ask, run_sessions（人类友好多会话代理调用、别名/最近会话续接与会话列表）
// POS: fleet 人类友好 CLI Agent 调用模块，封装临时请求 JSON、dispatch 调用与会话台账维护

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{Local, SecondsFormat, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::dispatch::run_dispatch;
use crate::runtime::{runtime_dir, scripts_dir, write_json_atomic};

const MAX_FILE_BYTES: u64 = 1_048_576;
const MAX_PROMPT_BYTES: usize = 1_000_000;
const MAX_REQ_BYTES: usize = 1_048_576;
const MAX_PREVIEW_CHARS: usize = 60;

const META_SESSION_KEYS: [&str; 5] = [
    "session",
    "conversationId",
    "conversation_id",
    "session_id",
    "sessionId",
];

const STDOUT_SESSION_KEYS: [&str; 5] = [
    "conversation_id",
    "conversationId",
    "session_id",
    "sessionId",
    "session",
];

#[derive(Debug, Clone)]
pub struct AskOptions {
    pub prompt: String,
    pub file: Option<PathBuf>,
    pub alias: Option<String>,
    pub session: Option<String>,
    pub last: bool,
    pub task: String,
}

impl Default for AskOptions {
    fn default() -> Self {
        Self {
            prompt: String::new(),
            file: None,
            alias: None,
            session: None,
            last: false,
            task: "agy".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct SessionEntry {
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

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct SessionsStore {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_session: Option<String>,
    #[serde(default)]
    sessions: BTreeMap<String, SessionEntry>,
}

fn is_valid_alias(alias: &str) -> bool {
    let bytes = alias.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_session(session: &str) -> bool {
    let bytes = session.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && !session.contains("..")
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..].iter().all(|&b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/' | b'-')
        })
}

/// 读取可选细则文件并拼装最终 prompt，校验非空与大小上限（文件 <= 1 MiB，最终 prompt <= 1_000_000 字节）。
pub fn build_prompt_with_file(prompt: &str, file: Option<&Path>) -> Result<String, String> {
    let combined = match file {
        None => {
            if prompt.trim().is_empty() {
                return Err("prompt cannot be empty when --file is not provided".to_string());
            }
            prompt.to_string()
        }
        Some(path) => {
            let meta = fs::metadata(path)
                .map_err(|e| format!("cannot read file {}: {e}", path.display()))?;
            if !meta.is_file() {
                return Err(format!("not a regular file: {}", path.display()));
            }
            if meta.len() > MAX_FILE_BYTES {
                return Err(format!(
                    "file exceeds 1 MiB ({MAX_FILE_BYTES} bytes) limit: {}",
                    path.display()
                ));
            }
            let content = fs::read_to_string(path)
                .map_err(|e| format!("cannot read file {}: {e}", path.display()))?;
            if prompt.trim().is_empty() {
                content
            } else {
                format!("{prompt}\n\n{content}")
            }
        }
    };

    if combined.trim().is_empty() {
        return Err("prompt cannot be empty".to_string());
    }
    if combined.len() > MAX_PROMPT_BYTES {
        return Err(format!(
            "final prompt exceeds {MAX_PROMPT_BYTES} bytes ({} bytes)",
            combined.len()
        ));
    }
    Ok(combined)
}

fn extract_session_from_value(val: &Value, keys: &[&str], depth: usize) -> Option<String> {
    if depth > 2 {
        return None;
    }
    match val {
        Value::Object(map) => {
            for &key in keys {
                if let Some(raw) = map.get(key).and_then(Value::as_str) {
                    let trimmed = raw.trim();
                    if is_valid_session(trimmed) {
                        return Some(trimmed.to_string());
                    }
                }
            }
            for child in map.values() {
                if matches!(child, Value::Object(_) | Value::Array(_)) {
                    if let Some(found) = extract_session_from_value(child, keys, depth + 1) {
                        return Some(found);
                    }
                }
            }
            None
        }
        Value::Array(items) => {
            for item in items.iter().rev() {
                if let Some(found) = extract_session_from_value(item, keys, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

/// 优先从 `agent-meta.json` 提取会话 ID，缺失或为 null 时回退从 `agent-stdout.txt` 的 JSON/NDJSON 输出中提取。
pub fn extract_session_id(meta_json: Option<&str>, stdout_text: &str) -> Option<String> {
    if let Some(meta_str) = meta_json {
        if let Ok(val) = serde_json::from_str::<Value>(meta_str) {
            if let Some(id) = extract_session_from_value(&val, &META_SESSION_KEYS, 0) {
                return Some(id);
            }
        }
    }

    let trimmed = stdout_text.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if let Some(id) = extract_session_from_value(&val, &STDOUT_SESSION_KEYS, 0) {
            return Some(id);
        }
    }

    for line in trimmed.lines().rev() {
        let candidate = line.trim();
        if !candidate.starts_with('{') || !candidate.ends_with('}') {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(candidate) {
            if let Some(id) = extract_session_from_value(&val, &STDOUT_SESSION_KEYS, 0) {
                return Some(id);
            }
        }
    }

    None
}

fn sessions_path(root: &Path) -> PathBuf {
    runtime_dir(root).join("sessions.json")
}

fn load_sessions(root: &Path) -> Result<SessionsStore, String> {
    let path = sessions_path(root);
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(SessionsStore::default()),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if text.trim().is_empty() {
        return Ok(SessionsStore::default());
    }
    let mut store: SessionsStore = serde_json::from_str(&text)
        .map_err(|e| format!("invalid {}: {e}", path.display()))?;
    for (key, entry) in &mut store.sessions {
        if entry.alias.is_empty() {
            entry.alias = key.clone();
        }
    }
    Ok(store)
}

fn save_sessions(root: &Path, store: &SessionsStore) -> Result<(), String> {
    let path = sessions_path(root);
    let val = serde_json::to_value(store)
        .map_err(|e| format!("failed to serialize sessions: {e}"))?;
    write_json_atomic(&path, &val)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

struct SessionsLock {
    file: Option<fs::File>,
}

impl SessionsLock {
    fn acquire(root: &Path) -> io::Result<Self> {
        use std::os::unix::io::AsRawFd;

        let rt = runtime_dir(root);
        fs::create_dir_all(&rt)?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(rt.join(".sessions.lock"))?;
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

impl Drop for SessionsLock {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            use std::os::unix::io::AsRawFd;
            unsafe {
                libc::flock(file.as_raw_fd(), libc::LOCK_UN);
            }
            drop(file);
        }
    }
}

fn record_session_update(
    root: &Path,
    alias: Option<&str>,
    session_id: &str,
    task: &str,
    job_id: &str,
    preview: &str,
) -> Result<(), String> {
    let lock_path = runtime_dir(root).join(".sessions.lock");
    let _lock = SessionsLock::acquire(root)
        .map_err(|e| format!("failed to lock {}: {e}", lock_path.display()))?;
    let mut fresh_store = load_sessions(root)?;
    update_sessions_record(&mut fresh_store, alias, session_id, task, job_id, preview);
    save_sessions(root, &fresh_store)
}

fn resolve_last_session(store: &SessionsStore) -> Option<String> {
    if let Some(sid) = store
        .last_session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(sid.to_string());
    }
    if let Some(sid) = store
        .last_session
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(sid.to_string());
    }
    if let Some(alias) = store.last_alias.as_deref() {
        if let Some(entry) = store.sessions.get(alias) {
            if !entry.session_id.trim().is_empty() {
                return Some(entry.session_id.clone());
            }
        }
    }
    store
        .sessions
        .values()
        .filter(|e| !e.session_id.trim().is_empty())
        .max_by(|a, b| a.updated_at.cmp(&b.updated_at))
        .map(|e| e.session_id.clone())
}

fn prompt_preview(prompt: &str) -> String {
    let collapsed = prompt.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= MAX_PREVIEW_CHARS {
        return collapsed;
    }
    let mut out: String = collapsed
        .chars()
        .take(MAX_PREVIEW_CHARS.saturating_sub(3))
        .collect();
    out.push_str("...");
    out
}

struct TempReqFile {
    path: PathBuf,
    name: String,
}

impl TempReqFile {
    fn create(sdir: &Path, prompt: &str, session: Option<&str>) -> Result<Self, String> {
        fs::create_dir_all(sdir)
            .map_err(|e| format!("cannot create scripts dir {}: {e}", sdir.display()))?;

        let mut payload = Map::new();
        payload.insert("prompt".to_string(), Value::String(prompt.to_string()));
        if let Some(sid) = session {
            payload.insert("session".to_string(), Value::String(sid.to_string()));
        }
        let mut bytes = serde_json::to_vec(&Value::Object(payload))
            .map_err(|e| format!("failed to serialize request JSON: {e}"))?;
        bytes.push(b'\n');
        if bytes.len() > MAX_REQ_BYTES {
            return Err(format!(
                "serialized request JSON exceeds {MAX_REQ_BYTES} bytes ({} bytes)",
                bytes.len()
            ));
        }

        let ts = Local::now().format("%Y%m%d-%H%M%S");
        for _ in 0..16 {
            let hex: u16 = rand::thread_rng().gen();
            let name = format!("ask-{ts}-{hex:04x}.json");
            let path = sdir.join(&name);
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    if let Err(e) = file.write_all(&bytes) {
                        let _ = fs::remove_file(&path);
                        return Err(format!("failed to write {}: {e}", path.display()));
                    }
                    return Ok(Self { path, name });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("failed to create {}: {e}", path.display())),
            }
        }
        Err("failed to allocate unique temporary request file".to_string())
    }

    fn file_name(&self) -> &str {
        &self.name
    }
}

impl Drop for TempReqFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn snapshot_job_dirs(runtime: &Path) -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(entries) = fs::read_dir(runtime) else {
        return set;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            if !name.starts_with('.') {
                set.insert(name.to_string());
            }
        }
    }
    set
}

fn read_json_value(path: &Path) -> Option<Value> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn json_params_has_req(val: &Value, expected_pair: Option<&str>) -> bool {
    let Some(params) = val.get("params").and_then(Value::as_array) else {
        return false;
    };
    params.iter().filter_map(Value::as_str).any(|s| match expected_pair {
        Some(expected) => s == expected,
        None => s.starts_with("req="),
    })
}

fn dir_matches_req(job_dir: &Path, req_name: &str) -> bool {
    let expected_pair = format!("req={req_name}");
    for filename in ["result.json", "job.json"] {
        if let Some(val) = read_json_value(&job_dir.join(filename)) {
            if json_params_has_req(&val, Some(&expected_pair)) {
                return true;
            }
        }
    }
    if let Some(meta) = read_json_value(&job_dir.join("artifacts").join("agent-meta.json")) {
        if meta.get("req").and_then(Value::as_str) == Some(req_name) {
            return true;
        }
    }
    false
}

fn dir_has_req_params(job_dir: &Path) -> bool {
    for filename in ["result.json", "job.json"] {
        if let Some(val) = read_json_value(&job_dir.join(filename)) {
            if json_params_has_req(&val, None) {
                return true;
            }
        }
    }
    false
}

fn find_new_job_dir(
    runtime: &Path,
    before: &HashSet<String>,
    req_name: &str,
) -> Option<(String, PathBuf)> {
    let entries = fs::read_dir(runtime).ok()?;
    let mut candidates: Vec<(SystemTime, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with('.') || before.contains(&name) {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        candidates.push((mtime, name, path));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    if let Some((_, name, path)) = candidates
        .iter()
        .rev()
        .find(|(_, _, path)| dir_matches_req(path, req_name))
    {
        return Some((name.clone(), path.clone()));
    }

    if candidates.iter().any(|(_, _, path)| dir_has_req_params(path)) {
        return None;
    }

    candidates.pop().map(|(_, name, path)| (name, path))
}

fn update_sessions_record(
    store: &mut SessionsStore,
    alias: Option<&str>,
    session_id: &str,
    task: &str,
    job_id: &str,
    preview: &str,
) {
    let updated_at = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    store.last_session = None;
    store.last_session_id = Some(session_id.to_string());

    if let Some(a) = alias {
        store.last_alias = Some(a.to_string());
        store.sessions.insert(
            a.to_string(),
            SessionEntry {
                alias: a.to_string(),
                session_id: session_id.to_string(),
                task: task.to_string(),
                last_job_id: job_id.to_string(),
                updated_at,
                last_prompt_preview: preview.to_string(),
            },
        );
        return;
    }

    let matched_key = store
        .last_alias
        .as_deref()
        .filter(|k| {
            store
                .sessions
                .get(*k)
                .map(|e| e.session_id == session_id)
                .unwrap_or(false)
        })
        .map(str::to_string)
        .or_else(|| {
            store
                .sessions
                .iter()
                .find(|(_, e)| e.session_id == session_id)
                .map(|(k, _)| k.clone())
        });

    if let Some(key) = matched_key {
        if let Some(entry) = store.sessions.get_mut(&key) {
            let entry_alias = if entry.alias.is_empty() {
                key.clone()
            } else {
                entry.alias.clone()
            };
            entry.alias = entry_alias.clone();
            entry.task = task.to_string();
            entry.last_job_id = job_id.to_string();
            entry.updated_at = updated_at;
            entry.last_prompt_preview = preview.to_string();
            store.last_alias = if entry_alias == "-" {
                None
            } else {
                Some(entry_alias)
            };
        }
    } else {
        store.last_alias = None;
        store.sessions.insert(
            session_id.to_string(),
            SessionEntry {
                alias: "-".to_string(),
                session_id: session_id.to_string(),
                task: task.to_string(),
                last_job_id: job_id.to_string(),
                updated_at,
                last_prompt_preview: preview.to_string(),
            },
        );
    }
}

fn run_ask_with_dispatch<F>(root: &Path, opts: &AskOptions, dispatch_fn: F) -> i32
where
    F: FnOnce(&Path, &str, &[String]) -> i32,
{
    if opts.last && opts.session.is_some() {
        eprintln!("ask: --last and --session are mutually exclusive");
        return 2;
    }
    if opts.task.trim().is_empty() || opts.task.chars().any(char::is_whitespace) {
        eprintln!("ask: invalid task name: {}", opts.task);
        return 2;
    }
    if let Some(ref alias) = opts.alias {
        if !is_valid_alias(alias) {
            eprintln!("ask: invalid alias {alias:?}");
            return 2;
        }
    }
    if let Some(ref sid) = opts.session {
        if !is_valid_session(sid) {
            eprintln!("ask: invalid session id {sid:?}");
            return 2;
        }
    }

    let final_prompt = match build_prompt_with_file(&opts.prompt, opts.file.as_deref()) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("ask: {msg}");
            return 2;
        }
    };

    let store = match load_sessions(root) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("ask: {msg}");
            return 4;
        }
    };

    let resolved_session = if let Some(ref sid) = opts.session {
        Some(sid.clone())
    } else if opts.last {
        match resolve_last_session(&store) {
            Some(sid) => Some(sid),
            None => {
                eprintln!("ask: no previous session found in runtime/sessions.json");
                return 2;
            }
        }
    } else if let Some(ref alias) = opts.alias {
        store
            .sessions
            .get(alias)
            .map(|e| e.session_id.clone())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let sdir = scripts_dir(root);
    let req_guard = match TempReqFile::create(&sdir, &final_prompt, resolved_session.as_deref()) {
        Ok(g) => g,
        Err(msg) => {
            eprintln!("ask: {msg}");
            return 2;
        }
    };

    let runtime = runtime_dir(root);
    let before_jobs = snapshot_job_dirs(&runtime);
    let req_name = req_guard.file_name().to_string();
    let pair = format!("req={req_name}");
    let exit_code = dispatch_fn(root, &opts.task, &[pair]);
    drop(req_guard);

    let Some((job_id, job_dir)) = find_new_job_dir(&runtime, &before_jobs, &req_name) else {
        eprintln!(
            "ask: session={} alias={} (no job artifacts, exit={exit_code})",
            resolved_session.as_deref().unwrap_or("-"),
            opts.alias.as_deref().unwrap_or("-")
        );
        return exit_code;
    };

    let artifacts_dir = job_dir.join("artifacts");
    let stdout_text = fs::read_to_string(artifacts_dir.join("agent-stdout.txt")).unwrap_or_default();
    if !stdout_text.is_empty() {
        print!("{stdout_text}");
        if !stdout_text.ends_with('\n') {
            println!();
        }
    }

    let meta_text = fs::read_to_string(artifacts_dir.join("agent-meta.json")).ok();
    let effective_session =
        extract_session_id(meta_text.as_deref(), &stdout_text).or(resolved_session);

    if let Some(ref sid) = effective_session {
        let preview = prompt_preview(&final_prompt);
        if let Err(msg) = record_session_update(
            root,
            opts.alias.as_deref(),
            sid,
            &opts.task,
            &job_id,
            &preview,
        ) {
            eprintln!("ask: warning: {msg}");
        }
    }

    eprintln!(
        "ask: session={} alias={} artifacts={}",
        effective_session.as_deref().unwrap_or("-"),
        opts.alias.as_deref().unwrap_or("-"),
        artifacts_dir.display()
    );
    exit_code
}

/// 发起一次人类友好的 CLI Agent 调用：组装 prompt 与临时请求文件，调用 `run_dispatch`，打印结果并更新 `runtime/sessions.json`。
pub fn run_ask(root: &Path, opts: &AskOptions) -> i32 {
    run_ask_with_dispatch(root, opts, run_dispatch)
}

fn run_sessions_to(root: &Path, out: &mut dyn Write) -> i32 {
    let store = match load_sessions(root) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("sessions: {msg}");
            return 4;
        }
    };

    if store.sessions.is_empty() {
        let _ = writeln!(out, "no recorded sessions");
        return 0;
    }

    let mut entries: Vec<&SessionEntry> = store.sessions.values().collect();
    entries.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| a.alias.cmp(&b.alias))
    });

    for entry in entries {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            entry.alias,
            entry.session_id,
            entry.task,
            entry.updated_at,
            entry.last_prompt_preview
        );
    }
    0
}

/// 列出 `<root>/runtime/sessions.json` 中记录的会话，按 `updatedAt` 倒序输出。
pub fn run_sessions(root: &Path) -> i32 {
    let mut stdout = io::stdout();
    run_sessions_to(root, &mut stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{self, AssertUnwindSafe};
    use tempfile::TempDir;

    #[test]
    fn build_prompt_with_file_handles_plain_attached_and_oversize() {
        let tmp = TempDir::new().unwrap();

        // Pure prompt
        assert_eq!(
            build_prompt_with_file("hello world", None).unwrap(),
            "hello world"
        );
        assert!(build_prompt_with_file("   \n\t ", None).is_err());

        // Prompt + file
        let doc = tmp.path().join("spec.md");
        fs::write(&doc, "# Spec\nDo X\n").unwrap();
        let combined = build_prompt_with_file("Review this:", Some(&doc)).unwrap();
        assert_eq!(combined, "Review this:\n\n# Spec\nDo X\n");

        // Empty prompt + non-empty file
        let file_only = build_prompt_with_file("", Some(&doc)).unwrap();
        assert_eq!(file_only, "# Spec\nDo X\n");

        // Missing file
        let missing = tmp.path().join("nope.md");
        assert!(build_prompt_with_file("hi", Some(&missing)).is_err());

        // File > 1 MiB rejected
        let huge = tmp.path().join("huge.txt");
        fs::write(&huge, vec![b'a'; (MAX_FILE_BYTES as usize) + 1]).unwrap();
        assert!(build_prompt_with_file("hi", Some(&huge)).is_err());

        // Combined > 1_000_000 bytes rejected
        let near_limit = tmp.path().join("near.txt");
        fs::write(&near_limit, vec![b'b'; MAX_PROMPT_BYTES - 5]).unwrap();
        assert!(build_prompt_with_file("1234567890", Some(&near_limit)).is_err());
    }

    #[test]
    fn extract_session_id_from_meta_and_stdout() {
        // From agent-meta.json directly
        let meta_with_session = r#"{"req":"ask.json","session":"sess-123","exitCode":0}"#;
        assert_eq!(
            extract_session_id(Some(meta_with_session), ""),
            Some("sess-123".to_string())
        );

        let meta_with_conv = r#"{"conversationId":"conv-abc"}"#;
        assert_eq!(
            extract_session_id(Some(meta_with_conv), ""),
            Some("conv-abc".to_string())
        );

        // Meta has null session -> fallback to agent-stdout.txt JSON
        let meta_null = r#"{"req":"ask.json","session":null,"exitCode":0}"#;
        let stdout_conv = r#"{"conversation_id":"conv-from-stdout","response":"ok"}"#;
        assert_eq!(
            extract_session_id(Some(meta_null), stdout_conv),
            Some("conv-from-stdout".to_string())
        );

        // NDJSON in stdout
        let ndjson = "{\"type\":\"start\",\"session_id\":\"nd-999\"}\n{\"type\":\"done\",\"text\":\"hi\"}\n";
        assert_eq!(
            extract_session_id(None, ndjson),
            Some("nd-999".to_string())
        );

        // Plain text yields None
        assert_eq!(extract_session_id(Some(meta_null), "plain reply text"), None);
    }

    #[test]
    fn temp_req_file_raii_cleanup_on_drop_and_unwind() {
        let tmp = TempDir::new().unwrap();
        let sdir = scripts_dir(tmp.path());

        let captured_path: PathBuf;
        {
            let guard = TempReqFile::create(&sdir, "ping", None).unwrap();
            captured_path = guard.path.clone();
            assert!(captured_path.exists());
            let raw: Value =
                serde_json::from_str(&fs::read_to_string(&captured_path).unwrap()).unwrap();
            assert_eq!(raw["prompt"], "ping");
            assert!(raw.get("session").is_none());
        }
        assert!(!captured_path.exists());

        // Verify Drop still deletes temp file during panic unwind
        let sdir_clone = sdir.clone();
        let guard = TempReqFile::create(&sdir_clone, "panic test", Some("s-1")).unwrap();
        let panic_path = guard.path.clone();
        assert!(panic_path.exists());
        let res = panic::catch_unwind(AssertUnwindSafe(move || {
            let _held = guard;
            panic!("simulated failure");
        }));
        assert!(res.is_err());
        assert!(!panic_path.exists());
    }

    #[test]
    fn ask_alias_resume_last_and_sessions_table() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        // Validation errors return 2
        assert_eq!(
            run_ask_with_dispatch(
                root,
                &AskOptions {
                    prompt: "   ".to_string(),
                    ..Default::default()
                },
                |_, _, _| panic!("should not dispatch")
            ),
            2
        );
        assert_eq!(
            run_ask_with_dispatch(
                root,
                &AskOptions {
                    prompt: "hi".to_string(),
                    last: true,
                    session: Some("s1".to_string()),
                    ..Default::default()
                },
                |_, _, _| panic!("should not dispatch")
            ),
            2
        );
        assert_eq!(
            run_ask_with_dispatch(
                root,
                &AskOptions {
                    prompt: "hi".to_string(),
                    alias: Some("-bad".to_string()),
                    ..Default::default()
                },
                |_, _, _| panic!("should not dispatch")
            ),
            2
        );
        assert_eq!(
            run_ask_with_dispatch(
                root,
                &AskOptions {
                    prompt: "hi".to_string(),
                    last: true,
                    ..Default::default()
                },
                |_, _, _| panic!("should not dispatch when no session exists")
            ),
            2
        );

        // Empty sessions output returns 0
        let mut empty_out = Vec::new();
        assert_eq!(run_sessions_to(root, &mut empty_out), 0);
        assert!(String::from_utf8(empty_out).unwrap().contains("no recorded sessions"));

        // 1) First call with --as work: no session in req, agent returns conversation_id
        let mut seen_req_1: Option<Value> = None;
        let rc1 = run_ask_with_dispatch(
            root,
            &AskOptions {
                prompt: "first question".to_string(),
                alias: Some("work".to_string()),
                ..Default::default()
            },
            |r, task, pairs| {
                assert_eq!(task, "agy");
                let req_name = pairs[0].strip_prefix("req=").unwrap();
                let req_path = scripts_dir(r).join(req_name);
                assert!(req_path.exists());
                seen_req_1 = Some(serde_json::from_str(&fs::read_to_string(&req_path).unwrap()).unwrap());

                let artifacts = runtime_dir(r).join("20261214-100000-local-0001").join("artifacts");
                fs::create_dir_all(&artifacts).unwrap();
                fs::write(
                    artifacts.join("agent-meta.json"),
                    r#"{"req":"x.json","session":null,"exitCode":0}"#,
                )
                .unwrap();
                fs::write(
                    artifacts.join("agent-stdout.txt"),
                    r#"{"conversation_id":"conv-work-1","text":"ans1"}"#,
                )
                .unwrap();
                0
            },
        );
        assert_eq!(rc1, 0);
        assert!(seen_req_1.as_ref().unwrap().get("session").is_none());
        // Temp req file must be removed after run
        assert_eq!(fs::read_dir(scripts_dir(root)).unwrap().count(), 0);

        // 2) Second call with --as work: automatically passes conv-work-1
        let mut seen_req_2: Option<Value> = None;
        let rc2 = run_ask_with_dispatch(
            root,
            &AskOptions {
                prompt: "follow up".to_string(),
                alias: Some("work".to_string()),
                ..Default::default()
            },
            |r, _, pairs| {
                let req_name = pairs[0].strip_prefix("req=").unwrap();
                let req_path = scripts_dir(r).join(req_name);
                seen_req_2 = Some(serde_json::from_str(&fs::read_to_string(&req_path).unwrap()).unwrap());

                let artifacts = runtime_dir(r).join("20261214-100001-local-0002").join("artifacts");
                fs::create_dir_all(&artifacts).unwrap();
                fs::write(
                    artifacts.join("agent-meta.json"),
                    r#"{"session":"conv-work-1","exitCode":0}"#,
                )
                .unwrap();
                fs::write(artifacts.join("agent-stdout.txt"), "ans2").unwrap();
                0
            },
        );
        assert_eq!(rc2, 0);
        assert_eq!(seen_req_2.as_ref().unwrap()["session"], "conv-work-1");

        // 3) Third call with another alias --as review
        let rc3 = run_ask_with_dispatch(
            root,
            &AskOptions {
                prompt: "check PR".to_string(),
                alias: Some("review".to_string()),
                ..Default::default()
            },
            |r, _, _| {
                let artifacts = runtime_dir(r).join("20261214-100002-local-0003").join("artifacts");
                fs::create_dir_all(&artifacts).unwrap();
                fs::write(
                    artifacts.join("agent-stdout.txt"),
                    r#"{"session":"conv-review-1"}"#,
                )
                .unwrap();
                0
            },
        );
        assert_eq!(rc3, 0);

        // 4) Fourth call with --last resumes most recent session (conv-review-1)
        let mut seen_req_4: Option<Value> = None;
        let rc4 = run_ask_with_dispatch(
            root,
            &AskOptions {
                prompt: "continue last".to_string(),
                last: true,
                ..Default::default()
            },
            |r, _, pairs| {
                let req_name = pairs[0].strip_prefix("req=").unwrap();
                let req_path = scripts_dir(r).join(req_name);
                seen_req_4 = Some(serde_json::from_str(&fs::read_to_string(&req_path).unwrap()).unwrap());

                let artifacts = runtime_dir(r).join("20261214-100003-local-0004").join("artifacts");
                fs::create_dir_all(&artifacts).unwrap();
                fs::write(
                    artifacts.join("agent-meta.json"),
                    r#"{"session":"conv-review-1","exitCode":1}"#,
                )
                .unwrap();
                1
            },
        );
        assert_eq!(rc4, 1);
        assert_eq!(seen_req_4.as_ref().unwrap()["session"], "conv-review-1");
        assert_eq!(fs::read_dir(scripts_dir(root)).unwrap().count(), 0);

        // Verify sessions.json structure and run_sessions ordering
        let store = load_sessions(root).unwrap();
        assert_eq!(store.last_alias.as_deref(), Some("review"));
        assert_eq!(store.last_session_id.as_deref(), Some("conv-review-1"));
        assert_eq!(store.sessions.len(), 2);
        assert_eq!(store.sessions["work"].session_id, "conv-work-1");
        assert_eq!(store.sessions["review"].last_job_id, "20261214-100003-local-0004");

        let mut table_buf = Vec::new();
        assert_eq!(run_sessions_to(root, &mut table_buf), 0);
        let table = String::from_utf8(table_buf).unwrap();
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("review\tconv-review-1\tagy\t"));
        assert!(lines[1].starts_with("work\tconv-work-1\tagy\t"));
    }

    #[test]
    fn resolve_last_session_supports_legacy_last_session_field() {
        let tmp = TempDir::new().unwrap();
        let rt = runtime_dir(tmp.path());
        fs::create_dir_all(&rt).unwrap();
        fs::write(rt.join("sessions.json"), r#"{"lastSession":"legacy-s1"}"#).unwrap();
        let store = load_sessions(tmp.path()).unwrap();
        assert_eq!(resolve_last_session(&store).as_deref(), Some("legacy-s1"));
    }

    #[test]
    fn find_new_job_dir_matches_req_param_under_concurrent_jobs() {
        let tmp = TempDir::new().unwrap();
        let rt = runtime_dir(tmp.path());
        fs::create_dir_all(&rt).unwrap();

        let existing = rt.join("20261214-100000-local-0000");
        fs::create_dir_all(&existing).unwrap();
        fs::write(
            existing.join("job.json"),
            r#"{"jobId":"20261214-100000-local-0000","params":["req=ask-mine.json"]}"#,
        )
        .unwrap();
        let before = snapshot_job_dirs(&rt);

        // Two new job dirs appear concurrently: 0001 matches ask-mine.json,
        // while 0002 (later name and later write/mtime) belongs to ask-other.json.
        let mine = rt.join("20261214-100001-local-0001");
        fs::create_dir_all(&mine).unwrap();
        fs::write(
            mine.join("job.json"),
            r#"{"jobId":"20261214-100001-local-0001","params":["req=ask-mine.json"]}"#,
        )
        .unwrap();

        let other = rt.join("20261214-100002-local-0002");
        fs::create_dir_all(&other).unwrap();
        fs::write(
            other.join("result.json"),
            r#"{"jobId":"20261214-100002-local-0002","params":["req=ask-other.json"]}"#,
        )
        .unwrap();

        let picked = find_new_job_dir(&rt, &before, "ask-mine.json").unwrap();
        assert_eq!(picked.0, "20261214-100001-local-0001");
        assert_eq!(picked.1, mine);

        // When only another request's job dir exists, do not fall back to stealing it.
        assert_eq!(find_new_job_dir(&rt, &before, "ask-missing.json"), None);
    }

    #[test]
    fn run_ask_reloads_sessions_under_lock_without_clobbering_concurrent_writes() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let rc = run_ask_with_dispatch(
            root,
            &AskOptions {
                prompt: "mine prompt".to_string(),
                alias: Some("mine".to_string()),
                ..Default::default()
            },
            |r, _, pairs| {
                // Simulate a concurrent `fleet ask` writing its own session while dispatch runs.
                record_session_update(
                    r,
                    Some("other"),
                    "conv-other",
                    "agy",
                    "20261214-100001-local-0001",
                    "other prompt",
                )
                .unwrap();

                let req_name = pairs[0].strip_prefix("req=").unwrap();
                let job_dir = runtime_dir(r).join("20261214-100002-local-0002");
                fs::create_dir_all(job_dir.join("artifacts")).unwrap();
                fs::write(
                    job_dir.join("job.json"),
                    format!(
                        r#"{{"jobId":"20261214-100002-local-0002","params":["req={req_name}"]}}"#
                    ),
                )
                .unwrap();
                fs::write(
                    job_dir.join("artifacts").join("agent-meta.json"),
                    r#"{"session":"conv-mine","exitCode":0}"#,
                )
                .unwrap();
                0
            },
        );
        assert_eq!(rc, 0);

        let store = load_sessions(root).unwrap();
        assert_eq!(store.sessions.len(), 2);
        assert_eq!(store.sessions["other"].session_id, "conv-other");
        assert_eq!(store.sessions["mine"].session_id, "conv-mine");
    }
}
