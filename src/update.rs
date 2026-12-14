// INPUT: FLEET_REPO, FLEET_NO_UPDATE_CHECK, env!("CARGO_PKG_VERSION"), <root>/runtime/.update-check.json, GitHub Releases API
// OUTPUT: pub fn parse_semver, pub fn is_newer, pub fn detect_target, pub fn sha256_hex, pub fn run_update, pub fn maybe_print_update_notice, pub fn cached_newer_version
// POS: CLI 自更新（fleet update [--check]）与 24 小时自动版本检查提醒

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tar::{Archive, EntryType};

const DEFAULT_REPO: &str = "YangEhz/fleet";
const API_TIMEOUT_SECS: u64 = 10;
const DOWNLOAD_TIMEOUT_SECS: u64 = 60;
const NOTICE_TIMEOUT_SECS: u64 = 2;
const UPDATE_CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;
const MAX_API_BYTES: u64 = 1024 * 1024;
const MAX_SHA256_BYTES: u64 = 4096;
const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SKILL_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct UpdateCheckCache {
    #[serde(rename = "checkedAt")]
    checked_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    latest: Option<String>,
}

/// Parse a `major.minor.patch` version string with an optional leading `v`.
pub fn parse_semver(s: &str) -> Option<(u64, u64, u64)> {
    let trimmed = s.trim();
    let rest = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let mut parts = rest.split('.');
    let major = parse_u64_strict(parts.next()?)?;
    let minor = parse_u64_strict(parts.next()?)?;
    let patch = parse_u64_strict(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_u64_strict(part: &str) -> Option<u64> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

/// Return `true` if `latest` parses to a strictly greater semver than `current`.
pub fn is_newer(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

/// Return the release target triple corresponding to the current OS/arch.
pub fn detect_target() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("aarch64-apple-darwin"),
        ("macos", "x86_64") => Some("x86_64-apple-darwin"),
        ("linux", "x86_64") => Some("x86_64-unknown-linux-gnu"),
        _ => None,
    }
}

/// Compute lowercase hex SHA-256 digest per FIPS 180-4.
pub fn sha256_hex(data: &[u8]) -> String {
    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut state = H0;
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = String::with_capacity(64);
    for word in state {
        use std::fmt::Write as _;
        let _ = write!(out, "{word:08x}");
    }
    out
}

/// Check for or perform self-update against GitHub Releases.
pub fn run_update(check_only: bool) -> i32 {
    let current = env!("CARGO_PKG_VERSION");
    let repo = resolve_repo();

    let latest = match fetch_latest_tag(&repo, current, Duration::from_secs(API_TIMEOUT_SECS)) {
        Ok(tag) => tag,
        Err(e) => {
            eprintln!("update: 检查最新版本失败: {e}");
            return 4;
        }
    };

    if !is_newer(current, &latest) {
        println!("fleet v{current} 已是最新版本");
        return 0;
    }

    if check_only {
        println!("发现新版本 {latest}（当前 v{current}），运行 fleet update 自动升级");
        return 0;
    }

    let target = match detect_target() {
        Some(t) => t,
        None => {
            eprintln!(
                "update: 不支持的平台: {}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            return 1;
        }
    };

    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("update: 无法获取当前可执行文件路径: {e}");
            return 4;
        }
    };

    let archive_name = format!("fleet-{target}.tar.gz");
    let base_url = format!("https://github.com/{repo}/releases/download/{latest}");
    let archive_url = format!("{base_url}/{archive_name}");
    let sha_url = format!("{archive_url}.sha256");
    let ua = format!("fleet/{current}");

    let tar_bytes = match download_bytes(
        &archive_url,
        &ua,
        Duration::from_secs(DOWNLOAD_TIMEOUT_SECS),
        MAX_ARCHIVE_BYTES,
    ) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("update: 下载 {archive_name} 失败: {e}");
            return 4;
        }
    };

    let sha_bytes = match download_bytes(
        &sha_url,
        &ua,
        Duration::from_secs(API_TIMEOUT_SECS),
        MAX_SHA256_BYTES,
    ) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("update: 下载 {archive_name}.sha256 失败: {e}");
            return 4;
        }
    };

    let sha_text = match std::str::from_utf8(&sha_bytes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("update: .sha256 文件编码无效: {e}");
            return 4;
        }
    };

    let expected_hex = match parse_sha256_file(sha_text) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("update: .sha256 文件格式无效: {e}");
            return 4;
        }
    };

    let skill_bytes = match extract_binary_and_atomic_replace(&tar_bytes, &expected_hex, &exe_path) {
        Ok(skill) => skill,
        Err(e) => {
            eprintln!("update: {e}");
            return 4;
        }
    };

    println!("fleet 已升级到 {latest}（原版本 v{current}）");

    if let Some(bytes) = skill_bytes {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            if let Some(dest) = sync_skill_md(&home, &bytes) {
                println!("Updated Agent skill: {}", dest.display());
            }
        }
    }

    0
}

/// Read `<root>/runtime/.update-check.json` without network I/O and return a newer version with `v` prefix.
pub fn cached_newer_version(root: &Path) -> Option<String> {
    let cache_path = root.join("runtime").join(".update-check.json");
    let cached = read_update_cache(&cache_path)?;
    let latest = cached.latest?;
    let trimmed = latest.trim();
    if !is_newer(env!("CARGO_PKG_VERSION"), trimmed) {
        return None;
    }
    if trimmed.starts_with('v') {
        Some(trimmed.to_string())
    } else {
        Some(format!("v{trimmed}"))
    }
}

/// Check cached update status (max once per 24h) and print notice to stderr if a newer release exists.
pub fn maybe_print_update_notice(root: &Path) {
    let no_check = std::env::var("FLEET_NO_UPDATE_CHECK")
        .ok()
        .as_deref()
        == Some("1");
    let current = env!("CARGO_PKG_VERSION");
    let repo = resolve_repo();
    let now_secs = current_unix_secs();

    check_notice_with(root, current, now_secs, no_check, io::stderr(), || {
        fetch_latest_tag(&repo, current, Duration::from_secs(NOTICE_TIMEOUT_SECS))
    });
}

fn check_notice_with<W, F>(
    root: &Path,
    current: &str,
    now_secs: u64,
    no_check_env: bool,
    mut err_out: W,
    fetch_latest: F,
) where
    W: Write,
    F: FnOnce() -> Result<String, String>,
{
    if no_check_env {
        return;
    }

    let cache_path = root.join("runtime").join(".update-check.json");
    let cached = read_update_cache(&cache_path);

    if let Some(ref c) = cached {
        if now_secs >= c.checked_at && (now_secs - c.checked_at) < UPDATE_CHECK_INTERVAL_SECS {
            if let Some(ref latest) = c.latest {
                if is_newer(current, latest) {
                    let _ = writeln!(
                        err_out,
                        "fleet: 发现新版本 {latest}（当前 v{current}），运行 fleet update 自动升级"
                    );
                }
            }
            return;
        }
    }

    match fetch_latest() {
        Ok(latest) => {
            let new_cache = UpdateCheckCache {
                checked_at: now_secs,
                latest: Some(latest.clone()),
            };
            let _ = write_update_cache_atomic(&cache_path, &new_cache);
            if is_newer(current, &latest) {
                let _ = writeln!(
                    err_out,
                    "fleet: 发现新版本 {latest}（当前 v{current}），运行 fleet update 自动升级"
                );
            }
        }
        Err(_) => {
            let fallback_cache = UpdateCheckCache {
                checked_at: now_secs,
                latest: cached.and_then(|c| c.latest),
            };
            let _ = write_update_cache_atomic(&cache_path, &fallback_cache);
        }
    }
}

fn resolve_repo() -> String {
    std::env::var("FLEET_REPO")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_REPO.to_string())
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn read_update_cache(path: &Path) -> Option<UpdateCheckCache> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_update_cache_atomic(path: &Path, cache: &UpdateCheckCache) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let body = serde_json::to_vec(cache).map_err(io::Error::other)?;
    if let Err(e) = fs::write(&tmp_path, body) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn fetch_latest_tag(repo: &str, current: &str, timeout: Duration) -> Result<String, String> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let ua = format!("fleet/{current}");
    let resp = ureq::get(&url)
        .timeout(timeout)
        .set("User-Agent", &ua)
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| format!("GitHub API request failed: {e}"))?;

    let mut body = String::new();
    resp.into_reader()
        .take(MAX_API_BYTES)
        .read_to_string(&mut body)
        .map_err(|e| format!("failed reading GitHub API response: {e}"))?;

    let json: Value =
        serde_json::from_str(&body).map_err(|e| format!("invalid GitHub API JSON: {e}"))?;
    json.get("tag_name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "GitHub release JSON missing tag_name".to_string())
}

fn download_bytes(
    url: &str,
    user_agent: &str,
    timeout: Duration,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let resp = ureq::get(url)
        .timeout(timeout)
        .set("User-Agent", user_agent)
        .call()
        .map_err(|e| format!("request failed: {e}"))?;

    let mut buf = Vec::new();
    resp.into_reader()
        .take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading response body: {e}"))?;

    if buf.len() as u64 > max_bytes {
        return Err(format!("response exceeds max size ({max_bytes} bytes)"));
    }
    Ok(buf)
}

fn parse_sha256_file(contents: &str) -> Result<String, String> {
    let token = contents
        .split_whitespace()
        .next()
        .ok_or_else(|| "empty sha256 file".to_string())?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid sha256 digest: {token}"));
    }
    Ok(token.to_ascii_lowercase())
}

fn is_top_level_file(path: &Path, expected: &str) -> bool {
    let mut comps = path.components().filter(|c| *c != Component::CurDir);
    matches!(
        (comps.next(), comps.next()),
        (Some(Component::Normal(name)), None) if name == expected
    )
}

fn read_entry_bounded<R: Read>(
    reader: R,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    reader
        .take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取 {label} 失败: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!("{label} 超过大小上限 ({max_bytes} bytes)"));
    }
    Ok(buf)
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn sync_skill_md(home: &Path, skill_bytes: &[u8]) -> Option<PathBuf> {
    if !home.join(".claude").is_dir() {
        return None;
    }

    let skill_dir = home.join(".claude").join("skills").join("fleet");
    let dest_path = skill_dir.join("SKILL.md");

    if is_symlink(&skill_dir) || is_symlink(&dest_path) {
        return None;
    }

    fs::create_dir_all(&skill_dir).ok()?;

    let tmp_path = skill_dir.join(format!("SKILL.md.tmp.{}", std::process::id()));
    if fs::write(&tmp_path, skill_bytes).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return None;
    }
    if fs::rename(&tmp_path, &dest_path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return None;
    }

    Some(dest_path)
}

fn extract_binary_and_atomic_replace(
    tar_gz_bytes: &[u8],
    expected_sha256: &str,
    target_exe: &Path,
) -> Result<Option<Vec<u8>>, String> {
    let actual_hex = sha256_hex(tar_gz_bytes);
    let expected_lower = expected_sha256.to_ascii_lowercase();
    if actual_hex != expected_lower {
        return Err(format!(
            "SHA-256 校验失败: expected {expected_lower}, actual {actual_hex}"
        ));
    }

    let decoder = GzDecoder::new(tar_gz_bytes);
    let mut archive = Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|e| format!("解压归档失败: {e}"))?;

    let mut binary_bytes: Option<Vec<u8>> = None;
    let mut skill_bytes: Option<Vec<u8>> = None;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| format!("读取归档条目失败: {e}"))?;
        if entry.header().entry_type() != EntryType::Regular {
            continue;
        }
        let path = entry
            .path()
            .map_err(|e| format!("归档路径无效: {e}"))?;
        if binary_bytes.is_none() && is_top_level_file(&path, "fleet") {
            binary_bytes = Some(read_entry_bounded(
                &mut entry,
                MAX_BINARY_BYTES,
                "fleet 二进制",
            )?);
        } else if skill_bytes.is_none() && is_top_level_file(&path, "SKILL.md") {
            skill_bytes = Some(read_entry_bounded(&mut entry, MAX_SKILL_BYTES, "SKILL.md")?);
        }
        if binary_bytes.is_some() && skill_bytes.is_some() {
            break;
        }
    }

    let bytes = binary_bytes.ok_or_else(|| "归档中未找到顶层普通文件 fleet".to_string())?;

    let parent = target_exe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target_exe
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("无效的目标路径: {}", target_exe.display()))?;
    let staging_path = parent.join(format!("{file_name}.new.{}", std::process::id()));

    let write_res = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&staging_path)
            .map_err(|e| format!("创建临时文件 {} 失败: {e}", staging_path.display()))?;
        file.write_all(&bytes)
            .map_err(|e| format!("写入临时文件 {} 失败: {e}", staging_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("刷盘临时文件 {} 失败: {e}", staging_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&staging_path, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("设置权限 {} 失败: {e}", staging_path.display()))?;
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&staging_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&staging_path, target_exe) {
        let _ = fs::remove_file(&staging_path);
        return Err(format!(
            "原子替换 {} 失败: {e}",
            target_exe.display()
        ));
    }

    Ok(skill_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use tar::Builder;
    use tempfile::tempdir;

    fn build_tar_gz(entries: &[(&str, EntryType, &[u8])]) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut builder = Builder::new(encoder);
        for (name, etype, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*etype);
            header.set_mode(0o755);
            header.set_size(if *etype == EntryType::Regular {
                data.len() as u64
            } else {
                0
            });
            header.set_cksum();
            if *etype == EntryType::Regular {
                builder.append_data(&mut header, *name, *data).unwrap();
            } else {
                builder
                    .append_data(&mut header, *name, &[][..])
                    .unwrap();
            }
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn sha256_hex_standard_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let long_input = vec![b'a'; 1000];
        assert_eq!(
            sha256_hex(&long_input),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn parse_semver_and_is_newer_cases() {
        assert_eq!(parse_semver("0.1.0"), Some((0, 1, 0)));
        assert_eq!(parse_semver("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_semver(" v10.20.30 "), Some((10, 20, 30)));
        assert_eq!(parse_semver("1.2"), None);
        assert_eq!(parse_semver("1.2.3.4"), None);
        assert_eq!(parse_semver("v1.2.x"), None);
        assert_eq!(parse_semver("v+1.0.0"), None);
        assert_eq!(parse_semver(""), None);

        assert!(is_newer("0.1.0", "v0.2.0"));
        assert!(is_newer("v0.1.0", "0.1.1"));
        assert!(is_newer("0.9.9", "v1.0.0"));
        assert!(!is_newer("0.1.0", "v0.1.0"));
        assert!(!is_newer("0.2.0", "v0.1.9"));
        assert!(!is_newer("0.1.0", "invalid"));
    }

    #[test]
    fn detect_target_supported_or_known() {
        let target = detect_target();
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", "aarch64") => assert_eq!(target, Some("aarch64-apple-darwin")),
            ("macos", "x86_64") => assert_eq!(target, Some("x86_64-apple-darwin")),
            ("linux", "x86_64") => assert_eq!(target, Some("x86_64-unknown-linux-gnu")),
            _ => assert_eq!(target, None),
        }
    }

    #[test]
    fn extract_binary_and_atomic_replace_success_and_failures() {
        let dir = tempdir().unwrap();
        let exe_path = dir.path().join("fleet");
        fs::write(&exe_path, b"old-binary").unwrap();

        let tar_gz = build_tar_gz(&[
            ("nested", EntryType::Directory, b""),
            ("nested/fleet", EntryType::Regular, b"wrong-nested"),
            ("fleet", EntryType::Regular, b"new-fleet-binary"),
        ]);
        let expected_sha = sha256_hex(&tar_gz);

        // SHA-256 mismatch leaves original binary intact
        let bad_sha = "0".repeat(64);
        assert!(extract_binary_and_atomic_replace(&tar_gz, &bad_sha, &exe_path).is_err());
        assert_eq!(fs::read(&exe_path).unwrap(), b"old-binary");

        // Missing top-level `fleet` entry fails without replacing binary
        let nested_only = build_tar_gz(&[("nested/fleet", EntryType::Regular, b"only-nested")]);
        let nested_sha = sha256_hex(&nested_only);
        assert!(extract_binary_and_atomic_replace(&nested_only, &nested_sha, &exe_path).is_err());
        assert_eq!(fs::read(&exe_path).unwrap(), b"old-binary");

        // Valid archive + matching SHA-256 atomically replaces binary with 0755 permissions
        extract_binary_and_atomic_replace(&tar_gz, &expected_sha, &exe_path).unwrap();
        assert_eq!(fs::read(&exe_path).unwrap(), b"new-fleet-binary");
        let staging_path = dir
            .path()
            .join(format!("fleet.new.{}", std::process::id()));
        assert!(!staging_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&exe_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[test]
    fn maybe_print_update_notice_cache_hit_and_silent_cases() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let cache_path = root.join("runtime").join(".update-check.json");
        let now = 1_750_000_000u64;

        // 1. Fresh cache hit with newer version prints notice to stderr without network fetch
        write_update_cache_atomic(
            &cache_path,
            &UpdateCheckCache {
                checked_at: now - 60,
                latest: Some("v9.9.9".to_string()),
            },
        )
        .unwrap();

        let mut err_buf = Vec::new();
        check_notice_with(root, "0.1.0", now, false, &mut err_buf, || {
            panic!("should not fetch when cache is fresh");
        });
        let msg = String::from_utf8(err_buf).unwrap();
        assert_eq!(
            msg,
            "fleet: 发现新版本 v9.9.9（当前 v0.1.0），运行 fleet update 自动升级\n"
        );

        // 2. Fresh cache hit with same version stays completely silent
        write_update_cache_atomic(
            &cache_path,
            &UpdateCheckCache {
                checked_at: now - 60,
                latest: Some("v0.1.0".to_string()),
            },
        )
        .unwrap();
        let mut err_buf = Vec::new();
        check_notice_with(root, "0.1.0", now, false, &mut err_buf, || {
            panic!("should not fetch when cache is fresh");
        });
        assert!(err_buf.is_empty());

        // Public wrapper also handles a fresh cache hit without network access
        write_update_cache_atomic(
            &cache_path,
            &UpdateCheckCache {
                checked_at: current_unix_secs(),
                latest: Some(format!("v{}", env!("CARGO_PKG_VERSION"))),
            },
        )
        .unwrap();
        maybe_print_update_notice(root);

        // 3. Expired cache fetches new release, updates cache, and prints notice
        write_update_cache_atomic(
            &cache_path,
            &UpdateCheckCache {
                checked_at: now - UPDATE_CHECK_INTERVAL_SECS - 1,
                latest: Some("v0.1.0".to_string()),
            },
        )
        .unwrap();
        let mut err_buf = Vec::new();
        check_notice_with(root, "0.1.0", now, false, &mut err_buf, || {
            Ok("v0.2.0".to_string())
        });
        let msg = String::from_utf8(err_buf).unwrap();
        assert_eq!(
            msg,
            "fleet: 发现新版本 v0.2.0（当前 v0.1.0），运行 fleet update 自动升级\n"
        );
        let updated = read_update_cache(&cache_path).unwrap();
        assert_eq!(updated.checked_at, now);
        assert_eq!(updated.latest.as_deref(), Some("v0.2.0"));

        // 4. Missing cache + network failure stays silent and records checkedAt
        fs::remove_file(&cache_path).unwrap();
        let mut err_buf = Vec::new();
        check_notice_with(root, "0.1.0", now + 100, false, &mut err_buf, || {
            Err("offline".to_string())
        });
        assert!(err_buf.is_empty());
        let recorded = read_update_cache(&cache_path).unwrap();
        assert_eq!(recorded.checked_at, now + 100);
        assert_eq!(recorded.latest, None);

        // 5. FLEET_NO_UPDATE_CHECK=1 skips even with expired/missing cache
        fs::remove_file(&cache_path).unwrap();
        let mut err_buf = Vec::new();
        check_notice_with(root, "0.1.0", now + 200, true, &mut err_buf, || {
            panic!("should not fetch when disabled");
        });
        assert!(err_buf.is_empty());
        assert!(!cache_path.exists());
    }

    #[test]
    fn cached_newer_version_cases() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let cache_path = root.join("runtime").join(".update-check.json");

        // Missing file -> None
        assert_eq!(cached_newer_version(root), None);

        // Newer version with v prefix -> Some("v9.9.9")
        write_update_cache_atomic(
            &cache_path,
            &UpdateCheckCache {
                checked_at: 100,
                latest: Some("v9.9.9".to_string()),
            },
        )
        .unwrap();
        assert_eq!(cached_newer_version(root), Some("v9.9.9".to_string()));

        // Newer version without v prefix -> adds v prefix
        write_update_cache_atomic(
            &cache_path,
            &UpdateCheckCache {
                checked_at: 100,
                latest: Some("9.9.9".to_string()),
            },
        )
        .unwrap();
        assert_eq!(cached_newer_version(root), Some("v9.9.9".to_string()));

        // Same version -> None
        write_update_cache_atomic(
            &cache_path,
            &UpdateCheckCache {
                checked_at: 100,
                latest: Some(format!("v{}", env!("CARGO_PKG_VERSION"))),
            },
        )
        .unwrap();
        assert_eq!(cached_newer_version(root), None);

        // Older version -> None
        write_update_cache_atomic(
            &cache_path,
            &UpdateCheckCache {
                checked_at: 100,
                latest: Some("v0.0.1".to_string()),
            },
        )
        .unwrap();
        assert_eq!(cached_newer_version(root), None);

        // Missing latest field -> None
        write_update_cache_atomic(
            &cache_path,
            &UpdateCheckCache {
                checked_at: 100,
                latest: None,
            },
        )
        .unwrap();
        assert_eq!(cached_newer_version(root), None);
    }

    #[test]
    fn extract_binary_and_optional_skill_md() {
        let dir = tempdir().unwrap();
        let exe_path = dir.path().join("fleet");
        fs::write(&exe_path, b"old").unwrap();

        let no_skill = build_tar_gz(&[("fleet", EntryType::Regular, b"bin-1")]);
        let sha1 = sha256_hex(&no_skill);
        assert_eq!(
            extract_binary_and_atomic_replace(&no_skill, &sha1, &exe_path).unwrap(),
            None
        );

        let with_skill = build_tar_gz(&[
            ("fleet", EntryType::Regular, b"bin-2"),
            ("nested/SKILL.md", EntryType::Regular, b"nested-skill"),
            ("SKILL.md", EntryType::Regular, b"top-level-skill"),
        ]);
        let sha2 = sha256_hex(&with_skill);
        assert_eq!(
            extract_binary_and_atomic_replace(&with_skill, &sha2, &exe_path).unwrap(),
            Some(b"top-level-skill".to_vec())
        );
        assert_eq!(fs::read(&exe_path).unwrap(), b"bin-2");
    }

    #[test]
    fn sync_skill_md_writes_updates_and_preserves_symlinks() {
        // Without .claude directory -> skips cleanly
        let no_claude_dir = tempdir().unwrap();
        assert_eq!(sync_skill_md(no_claude_dir.path(), b"v1"), None);
        assert!(!no_claude_dir.path().join(".claude").exists());

        // With .claude directory -> creates and updates regular SKILL.md
        let dir = tempdir().unwrap();
        let home = dir.path();
        fs::create_dir(home.join(".claude")).unwrap();

        let dest = sync_skill_md(home, b"skill-v1").unwrap();
        assert_eq!(dest, home.join(".claude/skills/fleet/SKILL.md"));
        assert_eq!(fs::read(&dest).unwrap(), b"skill-v1");

        let dest2 = sync_skill_md(home, b"skill-v2").unwrap();
        assert_eq!(dest2, dest);
        assert_eq!(fs::read(&dest).unwrap(), b"skill-v2");
        let tmp_path = home
            .join(".claude/skills/fleet")
            .join(format!("SKILL.md.tmp.{}", std::process::id()));
        assert!(!tmp_path.exists());

        // Symlinked SKILL.md -> skips and keeps symlink + target untouched
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let target_file = home.join("real-skill.md");
            fs::write(&target_file, b"managed-by-symlink").unwrap();
            fs::remove_file(&dest).unwrap();
            symlink(&target_file, &dest).unwrap();

            assert_eq!(sync_skill_md(home, b"overwrite-attempt"), None);
            assert!(fs::symlink_metadata(&dest)
                .unwrap()
                .file_type()
                .is_symlink());
            assert_eq!(fs::read(&target_file).unwrap(), b"managed-by-symlink");

            // Symlinked skill_dir -> skips and keeps directory symlink + target untouched
            let target_dir = home.join("real-skill-dir");
            fs::create_dir(&target_dir).unwrap();
            fs::write(target_dir.join("SKILL.md"), b"dir-symlink-target").unwrap();
            let skill_dir = home.join(".claude/skills/fleet");
            fs::remove_dir_all(&skill_dir).unwrap();
            symlink(&target_dir, &skill_dir).unwrap();

            assert_eq!(sync_skill_md(home, b"overwrite-attempt"), None);
            assert!(fs::symlink_metadata(&skill_dir)
                .unwrap()
                .file_type()
                .is_symlink());
            assert_eq!(
                fs::read(target_dir.join("SKILL.md")).unwrap(),
                b"dir-symlink-target"
            );
        }
    }
}
