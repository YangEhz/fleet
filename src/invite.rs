// INPUT: crate::{archive::ssh_exec, config::{validate_caller_name, LocalConfig, TaskRegistry}, runtime::{append_audit, fleet_dir, runtime_dir, scripts_dir, write_json_atomic}}; std::net::{TcpListener, TcpStream, UdpSocket}; libc::flock / ureq / serde / serde_json / rand / chrono / regex
// OUTPUT: send_macos_notification, run_invite, run_join, run_callers, run_revoke
// POS: 无常驻一次性邀请/加入配对（HTTP 一次握手 + SSH 密钥与 config 幂等写入 + macOS 原生通知 + callers/revoke 管理）

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use rand::Rng;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::archive::{ssh_exec, SshOutput};
use crate::config::{validate_caller_name, LocalConfig, TaskRegistry};
use crate::runtime::{append_audit, fleet_dir, runtime_dir, scripts_dir, write_json_atomic};

const MAX_HTTP_BYTES: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const JOIN_TIMEOUT_SECS: u64 = 15;
const ACCEPT_POLL_MS: u64 = 25;
const HOST_ED25519_PUB_PATH: &str = "/etc/ssh/ssh_host_ed25519_key.pub";

fn host_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$").expect("valid regex"))
}

// ---------- 1. macOS 原生通知 ----------

fn escape_applescript_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => {}
            _ => out.push(ch),
        }
    }
    out
}

/// 在 macOS 上触发原生通知；设 `FLEET_NO_NOTIFY=1` 或非 macOS 平台跳过；失败静默忽略。
pub fn send_macos_notification(title: &str, body: &str) {
    #[cfg(target_os = "macos")]
    {
        if std::env::var("FLEET_NO_NOTIFY").as_deref() == Ok("1") {
            return;
        }
        let title_esc = escape_applescript_string(title);
        let body_esc = escape_applescript_string(body);
        let script = format!("display notification \"{body_esc}\" with title \"{title_esc}\"");
        let _ = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (title, body);
    }
}

// ---------- 2. 通用环境与文件辅助 ----------

fn default_home_dir() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME environment variable is not set".to_string())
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

fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return false;
    }
    let octets = ip.octets();
    // 拒绝 Clash / 代理 TUN 虚拟网段 198.18.0.0/15
    !(octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
}

fn extract_inet_ipv4_candidates(output: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for line in output.lines() {
        let mut tokens = line.split_whitespace();
        while let Some(tok) = tokens.next() {
            if tok == "inet" {
                if let Some(raw_ip) = tokens.next() {
                    let cleaned = raw_ip.strip_prefix("addr:").unwrap_or(raw_ip);
                    let ip_part = cleaned.split('/').next().unwrap_or(cleaned);
                    if let Ok(ip) = ip_part.parse::<Ipv4Addr>() {
                        out.push(ip);
                    }
                }
                break;
            }
        }
    }
    out
}

fn pick_best_lan_ipv4(candidates: &[Ipv4Addr]) -> Option<String> {
    if let Some(ip) = candidates
        .iter()
        .copied()
        .find(|ip| is_usable_lan_ipv4(*ip) && ip.is_private())
    {
        return Some(ip.to_string());
    }
    candidates
        .iter()
        .copied()
        .find(|ip| is_usable_lan_ipv4(*ip))
        .map(|ip| ip.to_string())
}

fn detect_lan_ip() -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if let IpAddr::V4(v4) = addr.ip() {
                    if is_usable_lan_ipv4(v4) {
                        return v4.to_string();
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        for iface in ["en0", "en1", "en2", "en3", "en4", "en5"] {
            if let Ok(out) = Command::new("/usr/sbin/ipconfig")
                .args(["getifaddr", iface])
                .stdin(Stdio::null())
                .output()
            {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout);
                    if let Ok(ip) = s.trim().parse::<Ipv4Addr>() {
                        if is_usable_lan_ipv4(ip) {
                            return ip.to_string();
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    if let Ok(out) = Command::new("ip")
        .args(["-4", "-o", "addr", "show"])
        .stdin(Stdio::null())
        .output()
    {
        if out.status.success() {
            let candidates = extract_inet_ipv4_candidates(&String::from_utf8_lossy(&out.stdout));
            if let Some(ip) = pick_best_lan_ipv4(&candidates) {
                return ip;
            }
        }
    }

    for cmd in ["ifconfig", "/sbin/ifconfig"] {
        if let Ok(out) = Command::new(cmd).stdin(Stdio::null()).output() {
            if out.status.success() {
                let candidates =
                    extract_inet_ipv4_candidates(&String::from_utf8_lossy(&out.stdout));
                if let Some(ip) = pick_best_lan_ipv4(&candidates) {
                    return ip;
                }
                break;
            }
        }
    }

    "127.0.0.1".to_string()
}

fn detect_current_user() -> Result<String, String> {
    if let Ok(u) = std::env::var("USER") {
        let trimmed = u.trim();
        if is_safe_ssh_token(trimmed, 64) {
            return Ok(trimmed.to_string());
        }
    }
    if let Ok(out) = Command::new("whoami").stdin(Stdio::null()).output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if is_safe_ssh_token(&s, 64) {
                return Ok(s);
            }
        }
    }
    Err("cannot determine valid current username".to_string())
}

fn is_safe_ssh_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '#')
}

fn is_safe_path_for_forced_cmd(s: &str) -> bool {
    !s.is_empty()
        && s.starts_with('/')
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '"' | '\'' | '\\' | '$' | '`' | ';' | '|' | '&' | '\n' | '\r' | '\0'
                )
        })
}

fn resolve_abs_root(root: &Path) -> PathBuf {
    if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(root))
            .unwrap_or_else(|_| root.to_path_buf())
    }
}

fn normalize_root_str(root: &Path) -> String {
    let abs = resolve_abs_root(root);
    let s = abs.to_string_lossy();
    if s == "/" {
        "/".to_string()
    } else {
        s.trim_end_matches('/').to_string()
    }
}

struct InviteLockGuard {
    file: Option<fs::File>,
}

impl InviteLockGuard {
    fn acquire(root: &Path) -> io::Result<Self> {
        let rt = runtime_dir(root);
        fs::create_dir_all(&rt)?;
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(rt.join(".invite.guard"))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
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
        }
        Ok(Self { file: Some(file) })
    }
}

impl Drop for InviteLockGuard {
    fn drop(&mut self) {
        drop(self.file.take());
    }
}

fn ensure_ssh_dir(home: &Path) -> io::Result<PathBuf> {
    let ssh_dir = home.join(".ssh");
    let existed = ssh_dir.exists();
    fs::create_dir_all(&ssh_dir)?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(ssh_dir)
}

fn write_bytes_atomic_mode(path: &Path, content: &[u8], mode: Option<u32>) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tmp");
    let pid = std::process::id();
    let rnd: u32 = rand::thread_rng().gen();
    let tmp = parent.join(format!(".{name}.{pid}.{rnd:08x}.tmp"));

    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(m))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        fs::rename(&tmp, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn write_file_atomic_mode(path: &Path, content: &str, mode: u32) -> io::Result<()> {
    write_bytes_atomic_mode(path, content.as_bytes(), Some(mode))
}

fn extract_forced_command(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("command=\"")?;
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => return Some(&rest[..idx]),
            _ => {}
        }
    }
    None
}

fn cmd_has_exact_flag(cmd: &str, flag: &str, value: &str) -> bool {
    let prefix = format!("{flag} {value}");
    if let Some(after) = cmd.strip_prefix(&prefix) {
        if after.is_empty() || after.starts_with(' ') {
            return true;
        }
    }
    let mid = format!(" {flag} {value}");
    let mut start = 0;
    while let Some(pos) = cmd[start..].find(&mid) {
        let end = start + pos + mid.len();
        if end == cmd.len() || cmd[end..].starts_with(' ') {
            return true;
        }
        start = end;
    }
    false
}

fn line_matches_caller(line: &str, root: &Path, caller: &str) -> bool {
    let Some(cmd) = extract_forced_command(line) else {
        return false;
    };
    if !cmd_has_exact_flag(cmd, "--caller", caller) {
        return false;
    }
    let root_str = normalize_root_str(root);
    let quoted_root = format!("'{root_str}'");
    cmd_has_exact_flag(cmd, "--root", &quoted_root) || cmd_has_exact_flag(cmd, "--root", &root_str)
}

fn update_authorized_keys(
    home: &Path,
    root: &Path,
    caller: &str,
    new_line: Option<&str>,
) -> Result<usize, String> {
    let ssh_dir = ensure_ssh_dir(home).map_err(|e| format!("cannot create ~/.ssh: {e}"))?;
    let auth_path = ssh_dir.join("authorized_keys");

    let existing = match fs::read_to_string(&auth_path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if new_line.is_none() {
                return Ok(0);
            }
            String::new()
        }
        Err(e) => return Err(format!("cannot read {}: {e}", auth_path.display())),
    };

    let mut kept = Vec::new();
    let mut removed = 0usize;
    for line in existing.lines() {
        if line_matches_caller(line, root, caller) {
            removed += 1;
        } else {
            kept.push(line.to_string());
        }
    }

    if let Some(entry) = new_line {
        kept.push(entry.to_string());
    } else if removed == 0 {
        return Ok(0);
    }

    let rendered = if kept.is_empty() {
        String::new()
    } else {
        format!("{}\n", kept.join("\n"))
    };
    write_file_atomic_mode(&auth_path, &rendered, 0o600)
        .map_err(|e| format!("cannot write {}: {e}", auth_path.display()))?;
    Ok(removed)
}

fn update_local_json_caller(
    root: &Path,
    caller: &str,
    tasks: Option<&[String]>,
) -> Result<bool, String> {
    let local_path = fleet_dir(root).join("local.json");
    let text = fs::read_to_string(&local_path)
        .map_err(|e| format!("cannot read local.json: {e}"))?;
    let mut val: Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid local.json: {e}"))?;
    let root_obj = val
        .as_object_mut()
        .ok_or_else(|| "invalid local.json: root must be an object".to_string())?;

    let policy_val = root_obj
        .entry("policy".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !policy_val.is_object() {
        return Err("invalid local.json: policy must be an object".to_string());
    }
    let policy_obj = policy_val.as_object_mut().expect("checked is_object");

    let changed = match tasks {
        Some(task_list) => {
            let callers_val = policy_obj
                .entry("callers".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if callers_val.is_null() {
                *callers_val = Value::Object(Map::new());
            }
            let callers_obj = callers_val
                .as_object_mut()
                .ok_or_else(|| "invalid local.json: policy.callers must be an object".to_string())?;
            callers_obj.insert(caller.to_string(), json!({ "tasks": task_list }));
            true
        }
        None => {
            if let Some(callers_obj) = policy_obj.get_mut("callers").and_then(Value::as_object_mut)
            {
                callers_obj.remove(caller).is_some()
            } else {
                false
            }
        }
    };

    if changed {
        write_json_atomic(&local_path, &val)
            .map_err(|e| format!("cannot write local.json: {e}"))?;
    }
    Ok(changed)
}

// ---------- 3. HTTP 请求解析与响应（invite 服务端） ----------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JoinRequest {
    pubkey: String,
    client_host: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JoinResponse {
    host_name: String,
    ssh_user: String,
    ssh_host: String,
    ssh_port: u16,
    caller: String,
    tasks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_key: Option<String>,
}

enum HttpReadError {
    TooLarge,
    BadRequest(&'static str),
    #[allow(dead_code)]
    Io(io::Error),
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, 4));
    }
    if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
        return Some((pos, 2));
    }
    None
}

fn read_http_request(
    stream: &mut TcpStream,
    req_deadline: Instant,
) -> Result<ParsedHttpRequest, HttpReadError> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let (hdr_end, sep_len) = loop {
        if let Some(found) = find_header_end(&buf) {
            break found;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(HttpReadError::TooLarge);
        }
        let remaining = req_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HttpReadError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline exceeded",
            )));
        }
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
        let n = stream.read(&mut chunk).map_err(HttpReadError::Io)?;
        if n == 0 {
            return Err(HttpReadError::BadRequest("unexpected EOF"));
        }
        if buf.len() + n > MAX_HTTP_BYTES {
            return Err(HttpReadError::TooLarge);
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..hdr_end])
        .map_err(|_| HttpReadError::BadRequest("non-utf8 headers"))?;
    let mut lines = header_str.lines();
    let req_line = lines
        .next()
        .ok_or(HttpReadError::BadRequest("empty request"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(HttpReadError::BadRequest("missing method"))?
        .to_string();
    let path = parts
        .next()
        .ok_or(HttpReadError::BadRequest("missing path"))?
        .to_string();
    let _version = parts
        .next()
        .ok_or(HttpReadError::BadRequest("missing http version"))?;
    if parts.next().is_some() {
        return Err(HttpReadError::BadRequest("malformed request line"));
    }

    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                let parsed = val
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| HttpReadError::BadRequest("invalid content-length"))?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(HttpReadError::BadRequest("conflicting content-length"));
                    }
                }
                content_length = Some(parsed);
            }
        }
    }
    let content_length = content_length.unwrap_or(0);

    let body_start = hdr_end + sep_len;
    if content_length > MAX_HTTP_BYTES.saturating_sub(body_start) {
        return Err(HttpReadError::TooLarge);
    }

    let total_len = body_start + content_length;
    while buf.len() < total_len {
        let remaining_time = req_deadline.saturating_duration_since(Instant::now());
        if remaining_time.is_zero() {
            return Err(HttpReadError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "request deadline exceeded",
            )));
        }
        let _ = stream.set_read_timeout(Some(remaining_time.max(Duration::from_millis(1))));
        let remaining = total_len - buf.len();
        let to_read = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..to_read]).map_err(HttpReadError::Io)?;
        if n == 0 {
            return Err(HttpReadError::BadRequest("truncated request body"));
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let body = buf[body_start..total_len].to_vec();
    Ok(ParsedHttpRequest { method, path, body })
}

fn write_http_json(stream: &mut TcpStream, status: u16, reason: &str, body: &Value) {
    let body_str = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string());
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
        body_str.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

fn validate_pubkey(pubkey: &str) -> Result<(), &'static str> {
    if pubkey.is_empty()
        || pubkey.len() > 8192
        || pubkey.contains('\n')
        || pubkey.contains('\r')
        || pubkey.contains('\0')
        || pubkey.chars().any(|c| c.is_control())
    {
        return Err("pubkey must be a single line without control characters");
    }
    if !(pubkey.starts_with("ssh-ed25519 ")
        || pubkey.starts_with("ssh-rsa ")
        || pubkey.starts_with("ecdsa-sha2-"))
    {
        return Err("unsupported pubkey type");
    }
    Ok(())
}

// ---------- 4. invite 核心逻辑 ----------

fn resolve_invite_tasks(
    local: &LocalConfig,
    reg: &TaskRegistry,
    tasks_opt: Option<&str>,
) -> Result<Vec<String>, String> {
    match tasks_opt {
        None => {
            let classes: HashSet<&str> = local.policy.classes.iter().map(String::as_str).collect();
            let list: Vec<String> = reg
                .iter()
                .filter(|(_, def)| classes.contains(def.class.as_str()))
                .map(|(name, _)| name.to_string())
                .collect();
            Ok(list)
        }
        Some(raw) => {
            if raw.trim().is_empty() {
                return Err("tasks list must not be empty".to_string());
            }
            let mut seen = HashSet::new();
            let mut list = Vec::new();
            for item in raw.split(',') {
                let name = item.trim();
                if name.is_empty() {
                    return Err("tasks list contains an empty task name".to_string());
                }
                if !reg.contains(name) {
                    return Err(format!("unknown task in tasks.json: {name}"));
                }
                if seen.insert(name.to_string()) {
                    list.push(name.to_string());
                }
            }
            Ok(list)
        }
    }
}

fn build_forced_command_line(
    exe_path: &Path,
    root: &Path,
    caller: &str,
    pubkey: &str,
) -> Result<String, String> {
    let exe_str = exe_path.to_string_lossy();
    let root_str = normalize_root_str(root);
    if !is_safe_path_for_forced_cmd(&exe_str) {
        return Err("executable path contains unsafe characters".to_string());
    }
    if !is_safe_path_for_forced_cmd(&root_str) {
        return Err("root path contains unsafe characters".to_string());
    }
    Ok(format!(
        "command=\"'{exe_str}' --root '{root_str}' gate --caller {caller}\",restrict {pubkey}"
    ))
}

fn parse_host_ed25519_key(s: &str) -> Result<(&str, &str), &'static str> {
    if s.is_empty()
        || s.len() > 8192
        || s.contains('\n')
        || s.contains('\r')
        || s.contains('\0')
        || s.chars().any(|c| c.is_control())
    {
        return Err("hostKey must be a single line without control characters");
    }
    if !s.starts_with("ssh-ed25519 ") {
        return Err("hostKey must start with 'ssh-ed25519 '");
    }
    let mut parts = s.split_whitespace();
    let key_type = parts.next().ok_or("hostKey missing key type")?;
    let key_data = parts.next().ok_or("hostKey missing key data")?;
    if key_data.is_empty()
        || !key_data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err("hostKey contains invalid base64 key data");
    }
    Ok((key_type, key_data))
}

fn read_ssh_host_ed25519_pubkey(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if parse_host_ed25519_key(trimmed).is_ok() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn rollback_local_json(local_path: &Path, backup: &[u8]) {
    if let Err(e) = write_bytes_atomic_mode(local_path, backup, None) {
        eprintln!("invite: rollback local.json failed: {e}");
    }
}

#[allow(clippy::too_many_arguments)]
fn invite_with_opts<F>(
    root: &Path,
    caller: &str,
    tasks_opt: Option<&str>,
    ttl_secs: u64,
    bind_ip: &str,
    port: u16,
    home: &Path,
    advertise_host: Option<&str>,
    host_key_path: Option<&Path>,
    on_ready: F,
) -> i32
where
    F: FnOnce(&str),
{
    if let Err(e) = validate_caller_name(caller) {
        eprintln!("invite: {e}");
        return 2;
    }

    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("invite: cannot determine current executable path: {e}");
            return 4;
        }
    };
    if let Err(e) = build_forced_command_line(&exe_path, root, caller, "ssh-ed25519 AAAA") {
        eprintln!("invite: {e}");
        return 2;
    }

    let local_text = match fs::read_to_string(fleet_dir(root).join("local.json")) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("invite: cannot read local.json: {e}");
            return 4;
        }
    };
    let local: LocalConfig = match serde_json::from_str(&local_text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("invite: invalid local.json: {e}");
            return 4;
        }
    };

    let tasks_text = match fs::read_to_string(fleet_dir(root).join("tasks.json")) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("invite: cannot read tasks.json: {e}");
            return 4;
        }
    };
    let reg = match TaskRegistry::from_json_str(&tasks_text) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("invite: {e}");
            return 4;
        }
    };

    let tasks = match resolve_invite_tasks(&local, &reg, tasks_opt) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("invite: {e}");
            return 2;
        }
    };

    let ssh_user = match detect_current_user() {
        Ok(u) => u,
        Err(e) => {
            eprintln!("invite: {e}");
            return 4;
        }
    };

    let host_name = if local.name.trim().is_empty() {
        detect_local_hostname()
    } else {
        local.name.trim().to_string()
    };

    let mut token_bytes = [0u8; 16];
    rand::thread_rng().fill(&mut token_bytes);
    let token: String = token_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let expected_path = format!("/join/{token}");

    let lan_ip = advertise_host
        .map(str::to_string)
        .unwrap_or_else(detect_lan_ip);

    let listener = match TcpListener::bind((bind_ip, port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("invite: bind {bind_ip}:{port} failed: {e}");
            return 4;
        }
    };
    let actual_port = match listener.local_addr() {
        Ok(addr) => addr.port(),
        Err(e) => {
            eprintln!("invite: local_addr failed: {e}");
            return 4;
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        eprintln!("invite: set_nonblocking failed: {e}");
        return 4;
    }

    let join_url = format!("http://{lan_ip}:{actual_port}{expected_path}");
    println!("fleet join {join_url}");
    let _ = io::stdout().flush();
    eprintln!(
        "waiting for caller '{caller}' ({} task(s), valid for {ttl_secs}s, single-use)...",
        tasks.len()
    );
    on_ready(&join_url);

    let deadline = Instant::now() + Duration::from_secs(ttl_secs);
    loop {
        let now = Instant::now();
        if now >= deadline {
            eprintln!("invite: timed out after {ttl_secs}s");
            return 3;
        }

        match listener.accept() {
            Ok((mut stream, _)) => {
                // macOS/BSD 上 nonblocking listener accept 出的 socket 会继承 O_NONBLOCK
                let _ = stream.set_nonblocking(false);
                let io_timeout = deadline
                    .saturating_duration_since(Instant::now())
                    .clamp(Duration::from_millis(200), Duration::from_secs(5));
                let _ = stream.set_write_timeout(Some(io_timeout));
                let req_deadline = deadline.min(Instant::now() + Duration::from_secs(5));

                let req = match read_http_request(&mut stream, req_deadline) {
                    Ok(r) => r,
                    Err(HttpReadError::TooLarge) => {
                        write_http_json(
                            &mut stream,
                            413,
                            "Payload Too Large",
                            &json!({"error": "request too large"}),
                        );
                        continue;
                    }
                    Err(HttpReadError::BadRequest(msg)) => {
                        write_http_json(
                            &mut stream,
                            400,
                            "Bad Request",
                            &json!({"error": msg}),
                        );
                        continue;
                    }
                    Err(HttpReadError::Io(_)) => continue,
                };

                if !req.path.starts_with("/join/") {
                    write_http_json(&mut stream, 404, "Not Found", &json!({"error": "not found"}));
                    continue;
                }
                if req.path != expected_path {
                    write_http_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        &json!({"error": "invalid token"}),
                    );
                    continue;
                }
                if req.method != "POST" {
                    write_http_json(
                        &mut stream,
                        403,
                        "Forbidden",
                        &json!({"error": "method must be POST"}),
                    );
                    continue;
                }

                let join_req: JoinRequest = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => {
                        write_http_json(
                            &mut stream,
                            400,
                            "Bad Request",
                            &json!({"error": "invalid JSON body"}),
                        );
                        continue;
                    }
                };

                let pubkey = join_req.pubkey.trim_end_matches(['\r', '\n']);
                if let Err(msg) = validate_pubkey(pubkey) {
                    write_http_json(&mut stream, 400, "Bad Request", &json!({"error": msg}));
                    continue;
                }

                let client_host_clean: String = join_req
                    .client_host
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(128)
                    .collect();
                if client_host_clean.trim().is_empty() {
                    write_http_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        &json!({"error": "clientHost must not be empty"}),
                    );
                    continue;
                }

                let auth_line = match build_forced_command_line(&exe_path, root, caller, pubkey) {
                    Ok(line) => line,
                    Err(e) => {
                        write_http_json(
                            &mut stream,
                            500,
                            "Internal Server Error",
                            &json!({"error": e}),
                        );
                        eprintln!("invite: {e}");
                        return 4;
                    }
                };

                if Instant::now() >= deadline {
                    write_http_json(
                        &mut stream,
                        410,
                        "Gone",
                        &json!({"error": "invite expired"}),
                    );
                    eprintln!("invite: timed out after {ttl_secs}s");
                    return 3;
                }

                let lock_guard = match InviteLockGuard::acquire(root) {
                    Ok(g) => g,
                    Err(e) => {
                        let msg = format!("cannot acquire invite lock: {e}");
                        write_http_json(
                            &mut stream,
                            500,
                            "Internal Server Error",
                            &json!({"error": msg}),
                        );
                        eprintln!("invite: {msg}");
                        return 4;
                    }
                };

                if Instant::now() >= deadline {
                    drop(lock_guard);
                    write_http_json(
                        &mut stream,
                        410,
                        "Gone",
                        &json!({"error": "invite expired"}),
                    );
                    eprintln!("invite: timed out after {ttl_secs}s");
                    return 3;
                }

                let local_path = fleet_dir(root).join("local.json");
                let local_backup = match fs::read(&local_path) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        let msg = format!("cannot read local.json: {e}");
                        write_http_json(
                            &mut stream,
                            500,
                            "Internal Server Error",
                            &json!({"error": msg}),
                        );
                        eprintln!("invite: {msg}");
                        return 4;
                    }
                };

                if let Err(e) = update_local_json_caller(root, caller, Some(&tasks)) {
                    write_http_json(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        &json!({"error": e}),
                    );
                    eprintln!("invite: {e}");
                    return 4;
                }

                let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
                let audit = json!({
                    "ts": ts,
                    "caller": caller,
                    "verb": "invite",
                    "clientHost": client_host_clean,
                    "tasks": tasks,
                    "decision": "allow",
                });
                if let Err(e) = append_audit(root, &audit.to_string()) {
                    rollback_local_json(&local_path, &local_backup);
                    let msg = format!("cannot write audit.log: {e}");
                    write_http_json(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        &json!({"error": msg}),
                    );
                    eprintln!("invite: {msg}");
                    return 4;
                }

                if let Err(e) = update_authorized_keys(home, root, caller, Some(&auth_line)) {
                    rollback_local_json(&local_path, &local_backup);
                    write_http_json(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        &json!({"error": e}),
                    );
                    eprintln!("invite: {e}");
                    return 4;
                }

                drop(lock_guard);

                send_macos_notification(
                    "Fleet",
                    &format!("{caller} ({client_host_clean}) 已加入本机"),
                );

                let host_key = host_key_path.and_then(read_ssh_host_ed25519_pubkey);
                let resp_payload = JoinResponse {
                    host_name,
                    ssh_user,
                    ssh_host: lan_ip,
                    ssh_port: 22,
                    caller: caller.to_string(),
                    tasks,
                    host_key,
                };
                let resp_val = serde_json::to_value(&resp_payload).unwrap_or_else(|_| json!({}));
                write_http_json(&mut stream, 200, "OK", &resp_val);
                eprintln!("invite: caller '{caller}' ({client_host_clean}) joined successfully");
                return 0;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    continue;
                }
                std::thread::sleep(remaining.min(Duration::from_millis(ACCEPT_POLL_MS)));
            }
            Err(e) => {
                eprintln!("invite: accept failed: {e}");
                return 4;
            }
        }
    }
}

/// 启动一次性 HTTP 邀请监听并等待单个调用方加入。
pub fn run_invite(
    root: &Path,
    caller: &str,
    tasks_opt: Option<&str>,
    ttl_secs: u64,
    port: u16,
    host_opt: Option<&str>,
) -> i32 {
    if let Some(h) = host_opt {
        if !is_safe_ssh_token(h, 255) {
            eprintln!("invite: invalid host '{h}'");
            return 2;
        }
    }
    let home = match default_home_dir() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("invite: {e}");
            return 4;
        }
    };
    invite_with_opts(
        root,
        caller,
        tasks_opt,
        ttl_secs,
        "0.0.0.0",
        port,
        &home,
        host_opt,
        Some(Path::new(HOST_ED25519_PUB_PATH)),
        |_| {},
    )
}

// ---------- 5. join 核心逻辑 ----------

fn validate_invite_url(url: &str) -> Result<(), String> {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("invite URL must not contain whitespace or control characters".to_string());
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "invite URL must start with http://".to_string())?;
    let (authority, path) = rest
        .split_once('/')
        .ok_or_else(|| "invite URL must have /join/<token> path".to_string())?;
    if authority.contains('@') || authority.contains('?') || authority.contains('#') {
        return Err("invite URL contains disallowed authority characters".to_string());
    }
    let (host, port_str) = authority
        .rsplit_once(':')
        .ok_or_else(|| "invite URL must include :<port>".to_string())?;
    if host.is_empty() {
        return Err("invite URL host is empty".to_string());
    }
    if host.starts_with('[') && !host.ends_with(']') {
        return Err("invite URL has malformed IPv6 host".to_string());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "invite URL has invalid port".to_string())?;
    if port == 0 {
        return Err("invite URL port must be > 0".to_string());
    }
    let token = path
        .strip_prefix("join/")
        .ok_or_else(|| "invite URL path must be /join/<token>".to_string())?;
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invite URL has invalid token".to_string());
    }
    Ok(())
}

fn ensure_fleet_ssh_key(home: &Path, local_host: &str) -> Result<(PathBuf, String), String> {
    let ssh_dir = ensure_ssh_dir(home).map_err(|e| format!("cannot create ~/.ssh: {e}"))?;
    let key_path = ssh_dir.join("id_ed25519_fleet");
    let pub_path = ssh_dir.join("id_ed25519_fleet.pub");

    if !key_path.exists() {
        let safe_host: String = local_host
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
            .collect();
        let comment = if safe_host.is_empty() {
            "fleet-local".to_string()
        } else {
            format!("fleet-{safe_host}")
        };
        let out = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .args(["-C", &comment])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("failed to run ssh-keygen: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!("ssh-keygen failed: {}", stderr.trim()));
        }
    }

    let raw_pub = fs::read_to_string(&pub_path)
        .map_err(|e| format!("cannot read {}: {e}", pub_path.display()))?;
    let pubkey = raw_pub.trim_end_matches(['\r', '\n']).to_string();
    validate_pubkey(&pubkey).map_err(|e| format!("invalid generated pubkey: {e}"))?;
    Ok((key_path, pubkey))
}

fn validate_join_response(resp: &JoinResponse) -> Result<(), String> {
    if !host_name_re().is_match(&resp.host_name) {
        return Err(format!("invalid hostName from invite host: {}", resp.host_name));
    }
    if !is_safe_ssh_token(&resp.ssh_user, 64) {
        return Err("invalid sshUser from invite host".to_string());
    }
    if !is_safe_ssh_token(&resp.ssh_host, 253) {
        return Err("invalid sshHost from invite host".to_string());
    }
    if resp.ssh_port == 0 {
        return Err("invalid sshPort from invite host".to_string());
    }
    if let Some(ref hk) = resp.host_key {
        parse_host_ed25519_key(hk).map_err(|e| format!("invalid hostKey from invite host: {e}"))?;
    }
    Ok(())
}

fn upsert_known_hosts(home: &Path, resp: &JoinResponse, host_key: &str) -> Result<(), String> {
    let (key_type, key_data) = parse_host_ed25519_key(host_key)
        .map_err(|e| format!("invalid hostKey from invite host: {e}"))?;
    let host_pattern = if resp.ssh_port == 22 {
        resp.ssh_host.clone()
    } else {
        format!("[{}]:{}", resp.ssh_host, resp.ssh_port)
    };
    let ssh_dir = ensure_ssh_dir(home).map_err(|e| format!("cannot create ~/.ssh: {e}"))?;
    let kh_path = ssh_dir.join("known_hosts");
    let existing = match fs::read_to_string(&kh_path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("cannot read {}: {e}", kh_path.display())),
    };

    let mut kept = Vec::new();
    for line in existing.lines() {
        let mut cols = line.split_whitespace();
        let matches_existing = cols.next() == Some(host_pattern.as_str())
            && cols.next() == Some(key_type);
        if !matches_existing {
            kept.push(line.to_string());
        }
    }
    kept.push(format!("{host_pattern} {key_type} {key_data}"));

    let rendered = format!("{}\n", kept.join("\n"));
    write_file_atomic_mode(&kh_path, &rendered, 0o600)
        .map_err(|e| format!("cannot write {}: {e}", kh_path.display()))?;
    Ok(())
}

fn upsert_ssh_config_block(
    home: &Path,
    resp: &JoinResponse,
    key_path: &Path,
) -> Result<(), String> {
    let key_str = key_path.to_string_lossy();
    if key_str.contains('\n') || key_str.contains('\r') || key_str.contains('\0') {
        return Err("SSH identity key path contains unsafe newline".to_string());
    }
    let ssh_dir = ensure_ssh_dir(home).map_err(|e| format!("cannot create ~/.ssh: {e}"))?;
    let cfg_path = ssh_dir.join("config");
    let existing = match fs::read_to_string(&cfg_path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("cannot read {}: {e}", cfg_path.display())),
    };

    let alias = format!("fleet-{}", resp.host_name);
    let begin_marker = format!("# fleet-begin: {alias}");
    let end_marker = format!("# fleet-end: {alias}");

    let mut kept_lines = Vec::new();
    let mut in_block = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if !in_block && trimmed == begin_marker {
            in_block = true;
            continue;
        }
        if in_block {
            if trimmed == end_marker {
                in_block = false;
            }
            continue;
        }
        kept_lines.push(line.to_string());
    }
    if in_block {
        return Err(format!(
            "unclosed marker block '{begin_marker}' in {}",
            cfg_path.display()
        ));
    }

    while kept_lines.last().map_or(false, |l| l.trim().is_empty()) {
        kept_lines.pop();
    }

    let strict_checking = if resp.host_key.is_some() {
        "yes"
    } else {
        "accept-new"
    };
    let block = format!(
        "{begin_marker}\n\
Host {alias}\n\
  HostName {}\n\
  User {}\n\
  Port {}\n\
  IdentityFile {key_str}\n\
  IdentitiesOnly yes\n\
  StrictHostKeyChecking {strict_checking}\n\
{end_marker}",
        resp.ssh_host, resp.ssh_user, resp.ssh_port
    );

    let rendered = if kept_lines.is_empty() {
        format!("{block}\n")
    } else {
        format!("{}\n\n{block}\n", kept_lines.join("\n"))
    };

    write_file_atomic_mode(&cfg_path, &rendered, 0o600)
        .map_err(|e| format!("cannot write {}: {e}", cfg_path.display()))?;
    Ok(())
}

fn upsert_hosts_json(root: &Path, host_name: &str) -> Result<(), String> {
    for dir in [fleet_dir(root), scripts_dir(root), runtime_dir(root)] {
        fs::create_dir_all(&dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }

    let hosts_path = fleet_dir(root).join("hosts.json");
    let mut entries: Vec<Value> = match fs::read_to_string(&hosts_path) {
        Ok(text) => {
            let val: Value =
                serde_json::from_str(&text).map_err(|e| format!("invalid hosts.json: {e}"))?;
            val.as_array()
                .cloned()
                .ok_or_else(|| "hosts.json must be a JSON array".to_string())?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("cannot read hosts.json: {e}")),
    };

    let alias = format!("fleet-{host_name}");
    let new_entry = json!({
        "name": host_name,
        "ssh": alias,
    });

    let mut replaced = false;
    for entry in &mut entries {
        if entry.get("name").and_then(Value::as_str) == Some(host_name) {
            *entry = new_entry.clone();
            replaced = true;
            break;
        }
    }
    if !replaced {
        entries.push(new_entry);
    }

    write_json_atomic(&hosts_path, &Value::Array(entries))
        .map_err(|e| format!("cannot write hosts.json: {e}"))?;
    Ok(())
}

fn join_with_opts<F>(root: &Path, invite_url: &str, home: &Path, ssh_probe: F) -> i32
where
    F: FnOnce(&str) -> io::Result<SshOutput>,
{
    if let Err(e) = validate_invite_url(invite_url) {
        eprintln!("join: {e}");
        return 2;
    }

    let local_host = detect_local_hostname();
    let (key_path, pubkey) = match ensure_fleet_ssh_key(home, &local_host) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("join: {e}");
            return 4;
        }
    };

    let req_body = json!({
        "pubkey": pubkey,
        "clientHost": local_host,
    })
    .to_string();

    let resp_text = match ureq::post(invite_url)
        .timeout(Duration::from_secs(JOIN_TIMEOUT_SECS))
        .set("Content-Type", "application/json")
        .send_string(&req_body)
    {
        Ok(resp) => {
            let mut limited = resp.into_reader().take(MAX_HTTP_BYTES as u64);
            let mut text = String::new();
            if let Err(e) = limited.read_to_string(&mut text) {
                eprintln!("join: failed reading response body: {e}");
                return 4;
            }
            text
        }
        Err(ureq::Error::Status(code, resp)) => {
            let err_body = resp.into_string().unwrap_or_default();
            eprintln!("join: server rejected invite (HTTP {code}): {err_body}");
            return if code == 403 || code == 404 || code == 400 {
                2
            } else {
                4
            };
        }
        Err(ureq::Error::Transport(e)) => {
            eprintln!("join: request failed: {e}");
            return 4;
        }
    };

    let parsed: JoinResponse = match serde_json::from_str(&resp_text) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("join: invalid response JSON: {e}");
            return 2;
        }
    };

    if let Err(e) = validate_join_response(&parsed) {
        eprintln!("join: {e}");
        return 2;
    }

    if let Some(ref hk) = parsed.host_key {
        if let Err(e) = upsert_known_hosts(home, &parsed, hk) {
            eprintln!("join: {e}");
            return 4;
        }
    }

    if let Err(e) = upsert_ssh_config_block(home, &parsed, &key_path) {
        eprintln!("join: {e}");
        return 4;
    }

    if let Err(e) = upsert_hosts_json(root, &parsed.host_name) {
        eprintln!("join: {e}");
        return 4;
    }

    let ssh_alias = format!("fleet-{}", parsed.host_name);
    match ssh_probe(&ssh_alias) {
        Ok(out) if out.exit_code == 0 => {
            println!(
                "joined {} (ssh={}, caller={}, tasks={})",
                parsed.host_name,
                ssh_alias,
                parsed.caller,
                parsed.tasks.len()
            );
            0
        }
        Ok(out) => {
            eprintln!(
                "join: config saved for {} ({ssh_alias}), but ssh probe exited {}: {}",
                parsed.host_name,
                out.exit_code,
                out.stderr.trim()
            );
            4
        }
        Err(e) => {
            eprintln!(
                "join: config saved for {} ({ssh_alias}), but ssh probe failed: {e}",
                parsed.host_name
            );
            4
        }
    }
}

/// 向邀请 URL 提交本机 SSH 公钥，并在本地写入 `~/.ssh/config` 与 `fleet/hosts.json`。
pub fn run_join(root: &Path, invite_url: &str) -> i32 {
    let home = match default_home_dir() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("join: {e}");
            return 4;
        }
    };
    join_with_opts(root, invite_url, &home, |alias| ssh_exec(alias, "probe", None))
}

// ---------- 6. callers 与 revoke ----------

/// 读取 `<root>/fleet/local.json` 并列出 `policy.callers` 中所有调用方与任务数。
pub fn run_callers(root: &Path) -> i32 {
    let text = match fs::read_to_string(fleet_dir(root).join("local.json")) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("callers: cannot read local.json: {e}");
            return 4;
        }
    };
    let local: LocalConfig = match serde_json::from_str(&text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("callers: invalid local.json: {e}");
            return 4;
        }
    };

    match local.policy.callers {
        None => {
            println!("no callers configured (single-host mode)");
        }
        Some(ref map) if map.is_empty() => {
            println!("no callers configured (0 callers)");
        }
        Some(ref map) => {
            for (caller, policy) in map {
                println!(
                    "{caller}\t{} task(s): {}",
                    policy.tasks.len(),
                    policy.tasks.join(", ")
                );
            }
        }
    }
    0
}

fn revoke_with_home(root: &Path, caller: &str, home: &Path) -> i32 {
    if let Err(e) = validate_caller_name(caller) {
        eprintln!("revoke: {e}");
        return 2;
    }

    let _lock_guard = match InviteLockGuard::acquire(root) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("revoke: cannot acquire invite lock: {e}");
            return 4;
        }
    };

    let local_path = fleet_dir(root).join("local.json");
    let local_backup = match fs::read(&local_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("revoke: cannot read local.json: {e}");
            return 4;
        }
    };

    let removed_local = match update_local_json_caller(root, caller, None) {
        Ok(changed) => changed,
        Err(e) => {
            eprintln!("revoke: {e}");
            return 4;
        }
    };

    let removed_keys = match update_authorized_keys(home, root, caller, None) {
        Ok(n) => n,
        Err(e) => {
            if removed_local {
                rollback_local_json(&local_path, &local_backup);
            }
            eprintln!("revoke: {e}");
            return 4;
        }
    };

    let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let audit = json!({
        "ts": ts,
        "caller": caller,
        "verb": "revoke",
        "decision": "allow",
    });
    if let Err(e) = append_audit(root, &audit.to_string()) {
        eprintln!("revoke: cannot write audit.log: {e}");
        return 4;
    }

    println!(
        "revoked caller '{caller}' (local.json removed={removed_local}, authorized_keys removed={removed_keys})"
    );
    0
}

/// 撤销指定调用方权限：从 `local.json` 与 `~/.ssh/authorized_keys` 移除对应条目。
pub fn run_revoke(root: &Path, caller: &str) -> i32 {
    let home = match default_home_dir() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("revoke: {e}");
            return 4;
        }
    };
    revoke_with_home(root, caller, &home)
}

// ---------- 单元测试 ----------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use tempfile::TempDir;

    fn write_host_fixtures(root: &Path) {
        fs::create_dir_all(fleet_dir(root)).unwrap();
        write_json_atomic(
            &fleet_dir(root).join("local.json"),
            &json!({
                "name": "mini-2",
                "policy": {
                    "enabled": true,
                    "classes": ["prepare", "test", "ui"],
                    "maxConcurrent": 2
                },
                "ios": { "udid": "UDID-123" },
                "facts": { "chip": "M4", "ramGB": 24 },
                "customExtra": "keep-me"
            }),
        )
        .unwrap();
        write_json_atomic(
            &fleet_dir(root).join("tasks.json"),
            &json!({
                "tasks": {
                    "smoke-ios": {
                        "class": "test",
                        "cmd": ["echo", "ok"]
                    },
                    "prep-repo": {
                        "class": "prepare",
                        "cmd": ["echo", "prep"]
                    },
                    "build-app": {
                        "class": "build",
                        "cmd": ["echo", "build"]
                    }
                }
            }),
        )
        .unwrap();
    }

    fn ok_probe(_alias: &str) -> io::Result<SshOutput> {
        Ok(SshOutput {
            exit_code: 0,
            stdout: b"{}".to_vec(),
            stderr: String::new(),
        })
    }

    #[test]
    fn escape_applescript_strips_newlines_and_escapes_quotes() {
        assert_eq!(
            escape_applescript_string("a\"b\\c\nd\re\0"),
            "a\\\"b\\\\cde"
        );
    }

    #[test]
    fn invite_and_join_full_flow_and_idempotency() {
        std::env::set_var("FLEET_NO_NOTIFY", "1");

        let server_ws = TempDir::new().unwrap();
        let server_home = TempDir::new().unwrap();
        let client_ws = TempDir::new().unwrap();
        let client_home = TempDir::new().unwrap();

        write_host_fixtures(server_ws.path());

        // 预置 client 已有 hosts.json 与 ~/.ssh/config，验证不被覆盖破坏
        fs::create_dir_all(fleet_dir(client_ws.path())).unwrap();
        write_json_atomic(
            &fleet_dir(client_ws.path()).join("hosts.json"),
            &json!([
                { "name": "existing-box", "ssh": "existing-ssh" },
                { "name": "mini-2", "ssh": "old-alias" }
            ]),
        )
        .unwrap();
        let client_ssh = client_home.path().join(".ssh");
        fs::create_dir_all(&client_ssh).unwrap();
        fs::write(
            client_ssh.join("config"),
            "Host manual\n  HostName 10.0.0.1\n\n\
             # fleet-begin: fleet-mini-2\n\
             Host fleet-mini-2\n  HostName 10.0.0.99\n\
             # fleet-end: fleet-mini-2\n",
        )
        .unwrap();

        // 预置 server authorized_keys 有另一位 caller 及同一个 caller 的旧条目
        let server_ssh = server_home.path().join(".ssh");
        fs::create_dir_all(&server_ssh).unwrap();
        let old_alice_line = format!(
            "command=\"/old/fleet --root {} gate --caller alice\",restrict ssh-ed25519 AAAA_OLD_ALICE\n",
            server_ws.path().display()
        );
        fs::write(
            server_ssh.join("authorized_keys"),
            format!(
                "command=\"/bin/fleet gate --caller bob\",restrict ssh-ed25519 AAAA_BOB\n{old_alice_line}"
            ),
        )
        .unwrap();

        // 第一次 invite + join
        for round in 0..2 {
            let (tx, rx) = mpsc::channel::<String>();
            let s_ws = server_ws.path().to_path_buf();
            let s_home = server_home.path().to_path_buf();
            let handle = std::thread::spawn(move || {
                invite_with_opts(
                    &s_ws,
                    "alice",
                    None,
                    10,
                    "127.0.0.1",
                    0,
                    &s_home,
                    Some("127.0.0.1"),
                    None,
                    move |url| {
                        let _ = tx.send(url.to_string());
                    },
                )
            });

            let url = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let join_code = join_with_opts(client_ws.path(), &url, client_home.path(), ok_probe);
            let inv_code = handle.join().unwrap();
            assert_eq!(join_code, 0, "round {round} join failed");
            assert_eq!(inv_code, 0, "round {round} invite failed");
        }

        // 1. 验证 authorized_keys 幂等（只有一条 alice，且保留 bob）
        let auth_text = fs::read_to_string(server_ssh.join("authorized_keys")).unwrap();
        let auth_lines: Vec<&str> = auth_text.lines().collect();
        assert_eq!(auth_lines.len(), 2, "auth_lines={auth_lines:?}");
        assert!(auth_lines[0].contains("--caller bob"));
        assert!(auth_lines[1].contains("--caller alice\""));
        assert!(auth_lines[1].contains("gate --caller alice\",restrict "));
        assert!(!auth_text.contains("AAAA_OLD_ALICE"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let auth_mode = fs::metadata(server_ssh.join("authorized_keys"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(auth_mode, 0o600);
        }

        // 2. 验证 local.json 更新 callers 且保留所有原字段
        let local_val: Value = serde_json::from_str(
            &fs::read_to_string(fleet_dir(server_ws.path()).join("local.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(local_val["customExtra"], "keep-me");
        assert_eq!(local_val["ios"]["udid"], "UDID-123");
        assert_eq!(local_val["facts"]["ramGB"], 24);
        let alice_tasks: Vec<&str> = local_val["policy"]["callers"]["alice"]["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(alice_tasks, vec!["smoke-ios", "prep-repo"]);

        // 3. 验证 audit.log 写入了一行记录
        let audit_text =
            fs::read_to_string(runtime_dir(server_ws.path()).join("audit.log")).unwrap();
        assert_eq!(audit_text.lines().count(), 2);
        let last_audit: Value =
            serde_json::from_str(audit_text.lines().last().unwrap()).unwrap();
        assert_eq!(last_audit["caller"], "alice");
        assert_eq!(last_audit["verb"], "invite");
        assert_eq!(last_audit["decision"], "allow");

        // 4. 验证 client ~/.ssh/config 仅保留一块 fleet-mini-2 且保留 Host manual
        let ssh_cfg = fs::read_to_string(client_ssh.join("config")).unwrap();
        assert!(ssh_cfg.contains("Host manual"));
        assert_eq!(ssh_cfg.matches("# fleet-begin: fleet-mini-2").count(), 1);
        assert_eq!(ssh_cfg.matches("# fleet-end: fleet-mini-2").count(), 1);
        assert!(!ssh_cfg.contains("10.0.0.99"));
        assert!(ssh_cfg.contains("HostName 127.0.0.1"));
        assert!(ssh_cfg.contains("StrictHostKeyChecking accept-new"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cfg_mode = fs::metadata(client_ssh.join("config"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(cfg_mode, 0o600);
        }

        // 5. 验证 client hosts.json 更新了 mini-2 并保留 existing-box
        let hosts_val: Value = serde_json::from_str(
            &fs::read_to_string(fleet_dir(client_ws.path()).join("hosts.json")).unwrap(),
        )
        .unwrap();
        let hosts_arr = hosts_val.as_array().unwrap();
        assert_eq!(hosts_arr.len(), 2);
        assert_eq!(hosts_arr[0]["name"], "existing-box");
        assert_eq!(hosts_arr[1]["name"], "mini-2");
        assert_eq!(hosts_arr[1]["ssh"], "fleet-mini-2");

        // 6. 验证 callers 与 revoke 完整清理
        assert_eq!(run_callers(server_ws.path()), 0);
        assert_eq!(revoke_with_home(server_ws.path(), "alice", server_home.path()), 0);

        let local_after: Value = serde_json::from_str(
            &fs::read_to_string(fleet_dir(server_ws.path()).join("local.json")).unwrap(),
        )
        .unwrap();
        assert!(local_after["policy"]["callers"]
            .as_object()
            .unwrap()
            .get("alice")
            .is_none());
        let auth_after = fs::read_to_string(server_ssh.join("authorized_keys")).unwrap();
        assert!(!auth_after.contains("--caller alice"));
        assert!(auth_after.contains("--caller bob"));

        let audit_after =
            fs::read_to_string(runtime_dir(server_ws.path()).join("audit.log")).unwrap();
        assert_eq!(audit_after.lines().count(), 3);
        let revoke_audit: Value =
            serde_json::from_str(audit_after.lines().last().unwrap()).unwrap();
        assert_eq!(revoke_audit["caller"], "alice");
        assert_eq!(revoke_audit["verb"], "revoke");
        assert_eq!(revoke_audit["decision"], "allow");
    }

    #[test]
    fn wrong_token_returns_403_and_server_keeps_waiting_for_valid_join() {
        std::env::set_var("FLEET_NO_NOTIFY", "1");

        let server_ws = TempDir::new().unwrap();
        let server_home = TempDir::new().unwrap();
        let client_ws = TempDir::new().unwrap();
        let client_home = TempDir::new().unwrap();
        write_host_fixtures(server_ws.path());

        let (tx, rx) = mpsc::channel::<String>();
        let s_ws = server_ws.path().to_path_buf();
        let s_home = server_home.path().to_path_buf();
        let handle = std::thread::spawn(move || {
            invite_with_opts(
                &s_ws,
                "alice",
                Some("smoke-ios"),
                10,
                "127.0.0.1",
                0,
                &s_home,
                Some("127.0.0.1"),
                None,
                move |url| {
                    let _ = tx.send(url.to_string());
                },
            )
        });

        let valid_url = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let (prefix, _) = valid_url.rsplit_once('/').unwrap();
        let wrong_url = format!("{prefix}/00000000000000000000000000000000");

        let bad_resp = ureq::post(&wrong_url)
            .timeout(Duration::from_secs(5))
            .set("Content-Type", "application/json")
            .send_string(r#"{"pubkey":"ssh-ed25519 AAAA","clientHost":"attacker"}"#);
        match bad_resp {
            Err(ureq::Error::Status(code, _)) => assert_eq!(code, 403),
            other => panic!("expected HTTP 403 for wrong token, got {other:?}"),
        }

        // 服务器继续等待并接受正确 join
        let join_code = join_with_opts(client_ws.path(), &valid_url, client_home.path(), ok_probe);
        assert_eq!(join_code, 0);
        assert_eq!(handle.join().unwrap(), 0);

        let local_val: Value = serde_json::from_str(
            &fs::read_to_string(fleet_dir(server_ws.path()).join("local.json")).unwrap(),
        )
        .unwrap();
        let alice_tasks: Vec<&str> = local_val["policy"]["callers"]["alice"]["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(alice_tasks, vec!["smoke-ios"]);
    }

    #[test]
    fn join_rejects_ssh_config_injection_with_newline() {
        for malicious_payload in [
            json!({
                "hostName": "mini-2",
                "sshUser": "rick",
                "sshHost": "10.0.0.2\nProxyCommand sh -c evil",
                "sshPort": 22,
                "caller": "alice",
                "tasks": ["smoke-ios"]
            }),
            json!({
                "hostName": "mini-2",
                "sshUser": "rick\nPermitLocalCommand yes",
                "sshHost": "10.0.0.2",
                "sshPort": 22,
                "caller": "alice",
                "tasks": ["smoke-ios"]
            }),
        ] {
            let client_ws = TempDir::new().unwrap();
            let client_home = TempDir::new().unwrap();

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();

            let srv = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = read_http_request(&mut stream, Instant::now() + Duration::from_secs(5));
                write_http_json(&mut stream, 200, "OK", &malicious_payload);
            });

            let url = format!("http://127.0.0.1:{port}/join/deadbeef12345678");
            let code = join_with_opts(client_ws.path(), &url, client_home.path(), ok_probe);
            srv.join().unwrap();
            assert_eq!(code, 2);
            assert!(!client_home.path().join(".ssh/config").exists());
            assert!(!fleet_dir(client_ws.path()).join("hosts.json").exists());
        }
    }

    #[test]
    fn invite_rejects_reserved_caller_and_handles_ttl_timeout() {
        std::env::set_var("FLEET_NO_NOTIFY", "1");
        send_macos_notification("Fleet", "test skipped");

        let ws = TempDir::new().unwrap();
        let home = TempDir::new().unwrap();
        write_host_fixtures(ws.path());

        assert_eq!(run_invite(ws.path(), "local", None, 1, 0, None), 2);
        assert_eq!(run_invite(ws.path(), "unnamed", None, 1, 0, None), 2);
        assert_eq!(
            run_invite(ws.path(), "alice", None, 1, 0, Some("bad host")),
            2
        );
        assert_eq!(run_invite(ws.path(), "alice", None, 1, 0, Some("")), 2);
        assert_eq!(run_revoke(ws.path(), "local"), 2);

        let code = invite_with_opts(
            ws.path(),
            "alice",
            None,
            0,
            "127.0.0.1",
            0,
            home.path(),
            Some("127.0.0.1"),
            None,
            |_| {},
        );
        assert_eq!(code, 3);
    }

    #[test]
    fn http_huge_content_length_returns_413_without_overflow_panic() {
        std::env::set_var("FLEET_NO_NOTIFY", "1");

        let server_ws = TempDir::new().unwrap();
        let server_home = TempDir::new().unwrap();
        let client_ws = TempDir::new().unwrap();
        let client_home = TempDir::new().unwrap();
        write_host_fixtures(server_ws.path());

        let (tx, rx) = mpsc::channel::<String>();
        let s_ws = server_ws.path().to_path_buf();
        let s_home = server_home.path().to_path_buf();
        let handle = std::thread::spawn(move || {
            invite_with_opts(
                &s_ws,
                "alice",
                Some("smoke-ios"),
                10,
                "127.0.0.1",
                0,
                &s_home,
                Some("127.0.0.1"),
                None,
                move |url| {
                    let _ = tx.send(url.to_string());
                },
            )
        });

        let valid_url = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let rest = valid_url.strip_prefix("http://").unwrap();
        let (addr, path_tail) = rest.split_once('/').unwrap();

        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let raw_req = format!(
            "POST /{path_tail} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 18446744073709551615\r\n\r\n"
        );
        tcp.write_all(raw_req.as_bytes()).unwrap();
        tcp.flush().unwrap();

        let mut resp = String::new();
        tcp.read_to_string(&mut resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 413 "),
            "expected HTTP 413 response, got: {resp}"
        );

        // 服务器未 panic 且继续正常服务后续合法 join
        let join_code = join_with_opts(client_ws.path(), &valid_url, client_home.path(), ok_probe);
        assert_eq!(join_code, 0);
        assert_eq!(handle.join().unwrap(), 0);
    }

    #[test]
    fn line_matches_caller_ignores_pubkey_comments_and_other_roots() {
        let root_a = Path::new("/srv/fleet-a");
        let root_b = Path::new("/srv/fleet-b");
        let root_a2 = Path::new("/srv/fleet-a2");

        // 1. 合法匹配（单引号包裹的 root 与无引号旧格式 root）
        assert!(line_matches_caller(
            "command=\"'/usr/bin/fleet' --root '/srv/fleet-a' gate --caller alice\",restrict ssh-ed25519 AAAA",
            root_a,
            "alice"
        ));
        assert!(line_matches_caller(
            "command=\"/usr/bin/fleet --root /srv/fleet-a gate --caller alice\",restrict ssh-ed25519 AAAA",
            root_a,
            "alice"
        ));

        // 2. 不得误匹配公钥注释里的 --caller alice 或 command= 之外的内容
        assert!(!line_matches_caller(
            "command=\"'/usr/bin/fleet' --root '/srv/fleet-a' gate --caller bob\",restrict ssh-ed25519 AAAA --caller alice",
            root_a,
            "alice"
        ));
        assert!(!line_matches_caller(
            "ssh-ed25519 AAAA --root '/srv/fleet-a' --caller alice",
            root_a,
            "alice"
        ));

        // 3. 不得跨 root 误删，也不得前缀误匹配 caller/root 名
        assert!(!line_matches_caller(
            "command=\"'/usr/bin/fleet' --root '/srv/fleet-b' gate --caller alice\",restrict ssh-ed25519 AAAA",
            root_a,
            "alice"
        ));
        assert!(!line_matches_caller(
            "command=\"'/usr/bin/fleet' --root '/srv/fleet-a2' gate --caller alice\",restrict ssh-ed25519 AAAA",
            root_a,
            "alice"
        ));
        assert!(!line_matches_caller(
            "command=\"'/usr/bin/fleet' --root '/srv/fleet-a' gate --caller alice2\",restrict ssh-ed25519 AAAA",
            root_a,
            "alice"
        ));
        assert!(!line_matches_caller(
            "command=\"'/usr/bin/fleet' --root '/srv/fleet-a' gate --caller alice\",restrict ssh-ed25519 AAAA",
            root_b,
            "alice"
        ));
        assert!(!line_matches_caller(
            "command=\"'/usr/bin/fleet' --root '/srv/fleet-a' gate --caller alice\",restrict ssh-ed25519 AAAA",
            root_a2,
            "alice"
        ));

        // 4. update_authorized_keys 仅移除本 root 的 alice，保留其他 root 与注释欺骗行
        let home = TempDir::new().unwrap();
        let ssh_dir = home.path().join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        let line_other_root = "command=\"'/usr/bin/fleet' --root '/srv/fleet-b' gate --caller alice\",restrict ssh-ed25519 AAAA_OTHER";
        let line_bob_comment = "command=\"'/usr/bin/fleet' --root '/srv/fleet-a' gate --caller bob\",restrict ssh-ed25519 AAAA_BOB --caller alice";
        let line_this_root = "command=\"'/usr/bin/fleet' --root '/srv/fleet-a' gate --caller alice\",restrict ssh-ed25519 AAAA_THIS";
        fs::write(
            ssh_dir.join("authorized_keys"),
            format!("{line_other_root}\n{line_bob_comment}\n{line_this_root}\n"),
        )
        .unwrap();

        let removed = update_authorized_keys(home.path(), root_a, "alice", None).unwrap();
        assert_eq!(removed, 1);
        let after = fs::read_to_string(ssh_dir.join("authorized_keys")).unwrap();
        assert!(after.contains("AAAA_OTHER"));
        assert!(after.contains("AAAA_BOB"));
        assert!(!after.contains("AAAA_THIS"));
    }

    #[test]
    fn join_with_host_key_writes_known_hosts_and_sets_strict_checking_yes() {
        std::env::set_var("FLEET_NO_NOTIFY", "1");

        let server_ws = TempDir::new().unwrap();
        let server_home = TempDir::new().unwrap();
        let client_ws = TempDir::new().unwrap();
        let client_home = TempDir::new().unwrap();
        write_host_fixtures(server_ws.path());

        let host_key_file = server_ws.path().join("ssh_host_ed25519_key.pub");
        let mock_key_data = "AAAAC3NzaC1lZDI1NTE5AAAAIMockHostEd25519KeyDataForUnitTest";
        fs::write(&host_key_file, format!("ssh-ed25519 {mock_key_data} root@mini-2\n")).unwrap();

        for round in 0..2 {
            let (tx, rx) = mpsc::channel::<String>();
            let s_ws = server_ws.path().to_path_buf();
            let s_home = server_home.path().to_path_buf();
            let hk_path = host_key_file.clone();
            let handle = std::thread::spawn(move || {
                invite_with_opts(
                    &s_ws,
                    "alice",
                    Some("smoke-ios"),
                    10,
                    "127.0.0.1",
                    0,
                    &s_home,
                    Some("127.0.0.1"),
                    Some(&hk_path),
                    move |url| {
                        let _ = tx.send(url.to_string());
                    },
                )
            });

            let url = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let join_code = join_with_opts(client_ws.path(), &url, client_home.path(), ok_probe);
            assert_eq!(join_code, 0, "round {round} join failed");
            assert_eq!(handle.join().unwrap(), 0, "round {round} invite failed");
        }

        let client_ssh = client_home.path().join(".ssh");
        let kh_text = fs::read_to_string(client_ssh.join("known_hosts")).unwrap();
        let kh_lines: Vec<&str> = kh_text.lines().collect();
        assert_eq!(kh_lines, vec![format!("127.0.0.1 ssh-ed25519 {mock_key_data}")]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let kh_mode = fs::metadata(client_ssh.join("known_hosts"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(kh_mode, 0o600);
        }

        let ssh_cfg = fs::read_to_string(client_ssh.join("config")).unwrap();
        assert!(ssh_cfg.contains("StrictHostKeyChecking yes"));
        assert!(!ssh_cfg.contains("StrictHostKeyChecking accept-new"));

        // 非 22 端口写入 [<sshHost>]:<sshPort> 格式并保持幂等
        let custom_port_resp = JoinResponse {
            host_name: "mini-2".to_string(),
            ssh_user: "lbz".to_string(),
            ssh_host: "10.0.0.8".to_string(),
            ssh_port: 2222,
            caller: "alice".to_string(),
            tasks: vec!["smoke-ios".to_string()],
            host_key: Some(format!("ssh-ed25519 {mock_key_data}")),
        };
        upsert_known_hosts(
            client_home.path(),
            &custom_port_resp,
            custom_port_resp.host_key.as_deref().unwrap(),
        )
        .unwrap();
        let kh_after_port = fs::read_to_string(client_ssh.join("known_hosts")).unwrap();
        assert!(kh_after_port.contains(&format!("[10.0.0.8]:2222 ssh-ed25519 {mock_key_data}")));
    }

    #[test]
    fn forced_command_quotes_spaces_and_rejects_shell_metacharacters() {
        let line = build_forced_command_line(
            Path::new("/opt/My Fleet/fleet"),
            Path::new("/Users/test/My Root"),
            "alice",
            "ssh-ed25519 AAAA",
        )
        .unwrap();
        assert_eq!(
            line,
            "command=\"'/opt/My Fleet/fleet' --root '/Users/test/My Root' gate --caller alice\",restrict ssh-ed25519 AAAA"
        );

        assert!(
            build_forced_command_line(
                Path::new("relative/path"),
                Path::new("/tmp/ws"),
                "alice",
                "ssh-ed25519 AAAA"
            )
            .is_err(),
            "expected relative exe path to be rejected"
        );

        for bad in [
            "/tmp/$(id)",
            "/tmp/`id`",
            "/tmp/a;rm",
            "/tmp/a|cat",
            "/tmp/a&bg",
            "/tmp/a\"b",
            "/tmp/a'b",
            "/tmp/a\\b",
            "/tmp/a\nb",
        ] {
            assert!(
                build_forced_command_line(Path::new(bad), Path::new("/tmp/ws"), "alice", "ssh-ed25519 AAAA")
                    .is_err(),
                "expected exe path '{bad}' to be rejected"
            );
            assert!(
                build_forced_command_line(Path::new("/usr/bin/fleet"), Path::new(bad), "alice", "ssh-ed25519 AAAA")
                    .is_err(),
                "expected root path '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn invite_rolls_back_local_json_on_audit_or_authorized_keys_failure() {
        std::env::set_var("FLEET_NO_NOTIFY", "1");

        // Case 1: append_audit 失败 -> 回滚 local.json，返回 500，不写 authorized_keys
        {
            let server_ws = TempDir::new().unwrap();
            let server_home = TempDir::new().unwrap();
            write_host_fixtures(server_ws.path());
            let local_path = fleet_dir(server_ws.path()).join("local.json");
            let original_local = fs::read(&local_path).unwrap();

            // 把 runtime/audit.log 建为目录迫使 append_audit 失败
            fs::create_dir_all(runtime_dir(server_ws.path()).join("audit.log")).unwrap();

            let (tx, rx) = mpsc::channel::<String>();
            let s_ws = server_ws.path().to_path_buf();
            let s_home = server_home.path().to_path_buf();
            let handle = std::thread::spawn(move || {
                invite_with_opts(
                    &s_ws,
                    "alice",
                    Some("smoke-ios"),
                    10,
                    "127.0.0.1",
                    0,
                    &s_home,
                    Some("127.0.0.1"),
                    None,
                    move |url| {
                        let _ = tx.send(url.to_string());
                    },
                )
            });

            let url = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let resp = ureq::post(&url)
                .timeout(Duration::from_secs(5))
                .set("Content-Type", "application/json")
                .send_string(r#"{"pubkey":"ssh-ed25519 AAAA","clientHost":"mac1"}"#);
            match resp {
                Err(ureq::Error::Status(code, _)) => assert_eq!(code, 500),
                other => panic!("expected HTTP 500, got {other:?}"),
            }
            assert_eq!(handle.join().unwrap(), 4);
            assert_eq!(fs::read(&local_path).unwrap(), original_local);
            assert!(!server_home.path().join(".ssh/authorized_keys").exists());
        }

        // Case 2: update_authorized_keys 失败 -> 回滚 local.json，返回 500
        {
            let server_ws = TempDir::new().unwrap();
            let server_home = TempDir::new().unwrap();
            write_host_fixtures(server_ws.path());
            let local_path = fleet_dir(server_ws.path()).join("local.json");
            let original_local = fs::read(&local_path).unwrap();

            // 把 ~/.ssh 建为普通文件迫使 update_authorized_keys 失败
            fs::write(server_home.path().join(".ssh"), b"not-a-dir").unwrap();

            let (tx, rx) = mpsc::channel::<String>();
            let s_ws = server_ws.path().to_path_buf();
            let s_home = server_home.path().to_path_buf();
            let handle = std::thread::spawn(move || {
                invite_with_opts(
                    &s_ws,
                    "alice",
                    Some("smoke-ios"),
                    10,
                    "127.0.0.1",
                    0,
                    &s_home,
                    Some("127.0.0.1"),
                    None,
                    move |url| {
                        let _ = tx.send(url.to_string());
                    },
                )
            });

            let url = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let resp = ureq::post(&url)
                .timeout(Duration::from_secs(5))
                .set("Content-Type", "application/json")
                .send_string(r#"{"pubkey":"ssh-ed25519 AAAA","clientHost":"mac1"}"#);
            match resp {
                Err(ureq::Error::Status(code, _)) => assert_eq!(code, 500),
                other => panic!("expected HTTP 500, got {other:?}"),
            }
            assert_eq!(handle.join().unwrap(), 4);
            assert_eq!(fs::read(&local_path).unwrap(), original_local);
        }
    }

    #[test]
    fn usable_lan_ipv4_rejects_clash_tun_and_special_ranges() {
        for rejected in [
            "198.18.0.1",
            "198.19.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            let ip: Ipv4Addr = rejected.parse().unwrap();
            assert!(!is_usable_lan_ipv4(ip), "expected {rejected} to be rejected");
        }

        for accepted in ["192.168.5.207", "10.0.0.5", "172.16.1.1"] {
            let ip: Ipv4Addr = accepted.parse().unwrap();
            assert!(is_usable_lan_ipv4(ip), "expected {accepted} to be accepted");
        }

        let ifconfig_sample = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.5.207 netmask 0xffffff00 broadcast 192.168.5.255
";
        let candidates = extract_inet_ipv4_candidates(ifconfig_sample);
        assert_eq!(
            pick_best_lan_ipv4(&candidates).as_deref(),
            Some("192.168.5.207")
        );
    }
}
