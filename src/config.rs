// INPUT: std, regex, fancy_regex, serde, serde_json
// OUTPUT: Protocol types, LocalConfig, HostEntry, TaskRegistry, RefSpec, GateCmd, Policy & Recipe output parsers
// POS: Pure configuration, registry, refspec, gate parsing, and policy validation layer for fleet

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

pub const VALID_CLASSES: [&str; 5] = ["prepare", "test", "build", "ui", "caller-code"];
pub const VALID_CAPABILITIES: [&str; 4] = ["ios", "android", "ios-device", "android-device"];
pub const VALID_DEVICES: [&str; 3] = ["none", "boot", "wda"];

const DEFAULT_MAX_LIST: usize = 16;
const DEFAULT_TIMEOUT_SECS: u64 = 3600;
const MAX_TIMEOUT_SECS: u64 = 86400;
const MAX_RECORD_CAP_SECS: u64 = 3600;
const MAX_REFSPEC_LEN: usize = 600;
const MAX_REFSPEC_ITEMS: usize = 8;
const MAX_PAIRS: usize = 32;

fn cached_regex<'a>(cell: &'a OnceLock<Regex>, pattern: &str) -> &'a Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("static regex must be valid"))
}

fn task_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    cached_regex(&RE, r"^[a-z][a-z0-9-]{0,63}$")
}

fn caller_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    cached_regex(&RE, r"^[a-z][a-z0-9-]{0,31}$")
}

fn repo_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    cached_regex(&RE, r"^[a-z][a-z0-9_-]{0,31}$")
}

fn sha_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    cached_regex(&RE, r"^[0-9a-f]{40}$")
}

fn bundle_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    cached_regex(&RE, r"^[A-Za-z0-9][A-Za-z0-9_.-]*\.bundle$")
}

fn job_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    cached_regex(&RE, r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
}

fn pair_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    cached_regex(&RE, r"^[a-z][a-zA-Z0-9_]{0,31}=[A-Za-z0-9_@%+=:,./-]+$")
}

fn entry_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    cached_regex(
        &RE,
        r"^[A-Za-z0-9][A-Za-z0-9_.-]*\.(mjs|json|bundle|apk)$|^[A-Za-z0-9][A-Za-z0-9_.-]*\.app\.zip$",
    )
}

fn human_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    cached_regex(&RE, r"^[A-Za-z0-9_-]{1,32}$")
}

fn safe_report_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    cached_regex(&RE, r"^[A-Za-z0-9_][A-Za-z0-9._/-]*\.html$")
}

fn placeholder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    cached_regex(&RE, r"\{\{(\.\.\.)?([^{}]*)\}\}")
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

// --- Errors ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateErrorCode {
    Denied,
    Policy,
}

impl GateErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            GateErrorCode::Denied => "denied",
            GateErrorCode::Policy => "policy",
        }
    }
}

impl fmt::Display for GateErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateError {
    pub code: GateErrorCode,
    pub message: String,
}

impl GateError {
    pub fn denied(msg: impl Into<String>) -> Self {
        Self {
            code: GateErrorCode::Denied,
            message: msg.into(),
        }
    }

    pub fn policy(msg: impl Into<String>) -> Self {
        Self {
            code: GateErrorCode::Policy,
            message: msg.into(),
        }
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for GateError {}

// --- Hosts ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEntry {
    pub name: String,
    #[serde(default)]
    pub ssh: Option<String>,
}

pub fn parse_hosts(json_str: &str) -> Result<Vec<HostEntry>, String> {
    let hosts: Vec<HostEntry> =
        serde_json::from_str(json_str).map_err(|e| format!("hosts.json: {e}"))?;
    for h in &hosts {
        if h.name.is_empty() {
            return Err("hosts.json: host name must not be empty".to_string());
        }
    }
    Ok(hosts)
}

// --- LocalConfig ---

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerPolicy {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tasks: Vec<String>,
    #[serde(default, rename = "maxConcurrent")]
    pub max_concurrent: Option<usize>,
    #[serde(default, rename = "dailyMaxJobs")]
    pub daily_max_jobs: Option<usize>,
    #[serde(default, rename = "dailyMaxMinutes")]
    pub daily_max_minutes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub classes: Vec<String>,
    #[serde(default, rename = "maxConcurrent")]
    pub max_concurrent: Option<i64>,
    #[serde(default)]
    pub callers: Option<BTreeMap<String, CallerPolicy>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosConfig {
    pub udid: String,
    #[serde(default, rename = "wdaPort")]
    pub wda_port: Option<u16>,
    #[serde(default, rename = "shutdownAfter")]
    pub shutdown_after: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidConfig {
    pub serial: String,
    #[serde(default)]
    pub avd: Option<String>,
    #[serde(default, rename = "shutdownAfter")]
    pub shutdown_after: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosDeviceConfig {
    pub udid: String,
    #[serde(default, rename = "wdaPort")]
    pub wda_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndroidDeviceConfig {
    pub serial: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub ios: Option<IosConfig>,
    #[serde(default)]
    pub android: Option<AndroidConfig>,
    #[serde(default, rename = "iosDevice")]
    pub ios_device: Option<IosDeviceConfig>,
    #[serde(default, rename = "androidDevice")]
    pub android_device: Option<AndroidDeviceConfig>,
    #[serde(
        default,
        rename = "pathPrepend",
        deserialize_with = "deserialize_null_default"
    )]
    pub path_prepend: Vec<String>,
    #[serde(default)]
    pub facts: Option<Value>,
}

// --- Task Registry ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamSpec {
    pub pattern: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub list: bool,
    #[serde(default)]
    pub max: Option<usize>,
    #[serde(default)]
    pub validator: Option<String>,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default, rename = "allowDash")]
    pub allow_dash: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordCapSpec {
    #[serde(rename = "default")]
    pub default_secs: u64,
    pub max: u64,
    #[serde(default)]
    pub package: Option<String>,
    pub stop: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskDef {
    pub class: String,
    #[serde(default)]
    pub capability: Option<String>,
    #[serde(default, rename = "exclusiveDevice")]
    pub exclusive_device: bool,
    #[serde(default, rename = "alsoLock")]
    pub also_lock: Option<Vec<String>>,
    pub cmd: Vec<String>,
    #[serde(default)]
    pub params: BTreeMap<String, ParamSpec>,
    #[serde(default = "default_device")]
    pub device: String,
    #[serde(default = "default_timeout_secs", rename = "timeoutSecs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub records: Option<String>,
    #[serde(default, rename = "recordCap")]
    pub record_cap: Option<RecordCapSpec>,
}

fn default_device() -> String {
    "none".to_string()
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskRegistry {
    pub tasks: Vec<(String, TaskDef)>,
}

impl TaskRegistry {
    pub fn new() -> Self {
        Self { tasks: Vec::new() }
    }

    pub fn get(&self, name: &str) -> Option<&TaskDef> {
        self.tasks.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.tasks.iter().any(|(k, _)| k == name)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &TaskDef)> {
        self.tasks.iter().map(|(k, v)| (k.as_str(), v))
    }

    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub fn len(&self) -> usize {
        self.tasks.len()
    }

    pub fn from_json_str(s: &str) -> Result<Self, String> {
        let val: Value =
            serde_json::from_str(s).map_err(|e| format!("invalid tasks.json: {e}"))?;
        load_tasks(&val)
    }
}

fn as_pos_int(v: &Value) -> Option<u64> {
    let n = v.as_number()?;
    if let Some(u) = n.as_u64() {
        return (u > 0).then_some(u);
    }
    if let Some(i) = n.as_i64() {
        return (i > 0).then_some(i as u64);
    }
    if let Some(f) = n.as_f64() {
        if f.is_finite() && f >= 1.0 && f.fract() == 0.0 && f <= (i64::MAX as f64) {
            return Some(f as u64);
        }
    }
    None
}

fn compile_param_pattern(pattern: &str) -> Result<fancy_regex::Regex, fancy_regex::Error> {
    fancy_regex::Regex::new(&format!("^(?:{pattern})$"))
}

fn check_param(label: &str, name: &str, v: &Value) -> Result<ParamSpec, String> {
    let at = format!("{label}: param {name}");
    let obj = v.as_object().ok_or_else(|| format!("{at} must be an object"))?;
    let pattern = obj
        .get("pattern")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{at}: pattern must be a string"))?
        .to_string();
    compile_param_pattern(&pattern)
        .map_err(|_| format!("{at}: pattern is not a valid regular expression"))?;

    let parse_opt_bool = |key: &str| -> Result<bool, String> {
        match obj.get(key) {
            None => Ok(false),
            Some(bv) => bv
                .as_bool()
                .ok_or_else(|| format!("{at}: {key} must be a boolean")),
        }
    };
    let required = parse_opt_bool("required")?;
    let list = parse_opt_bool("list")?;
    let allow_dash = parse_opt_bool("allowDash")?;

    let max = match obj.get("max") {
        None => None,
        Some(mv) => {
            if !list {
                return Err(format!("{at}: max only applies to list params"));
            }
            let m = as_pos_int(mv).ok_or_else(|| format!("{at}: max must be a positive integer"))?;
            let m_usize =
                usize::try_from(m).map_err(|_| format!("{at}: max must be a positive integer"))?;
            Some(m_usize)
        }
    };

    let validator = match obj.get("validator") {
        None => None,
        Some(vv) => {
            if vv.as_str() != Some("refspec") {
                return Err(format!("{at}: validator must be \"refspec\""));
            }
            Some("refspec".to_string())
        }
    };

    let file = match obj.get("file") {
        None => None,
        Some(fv) => {
            if fv.as_str() != Some("scripts") {
                return Err(format!("{at}: file must be \"scripts\""));
            }
            Some("scripts".to_string())
        }
    };

    Ok(ParamSpec {
        pattern,
        required,
        list,
        max,
        validator,
        file,
        allow_dash,
    })
}

fn check_placeholders(
    label: &str,
    params: &BTreeMap<String, ParamSpec>,
    cmd: &[String],
) -> Result<(), String> {
    let re = placeholder_re();
    for element in cmd {
        for caps in re.captures_iter(element) {
            let whole = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let spread = caps.get(1).is_some();
            let name = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            let p = params
                .get(name)
                .ok_or_else(|| format!("{label}: placeholder {name} is not a declared param"))?;
            let alone = element == whole;
            if spread && !p.list {
                return Err(format!("{label}: {{{{...{name}}}}} needs a list param"));
            }
            if spread && !alone {
                return Err(format!(
                    "{label}: {{{{...{name}}}}} must be a whole cmd element"
                ));
            }
            if !spread && p.list {
                return Err(format!(
                    "{label}: {{{{{name}}}}} cannot be used for list param {name}"
                ));
            }
            if !spread && !p.required && !alone {
                return Err(format!(
                    "{label}: optional param {name} must be a whole cmd element"
                ));
            }
        }
    }
    Ok(())
}

fn check_records(
    label: &str,
    records: Option<&str>,
    capability: Option<&str>,
    params: &BTreeMap<String, ParamSpec>,
) -> Result<(), String> {
    let Some(rec) = records else {
        return Ok(());
    };
    if rec != "installed" {
        return Err(format!("{label}: records must be \"installed\""));
    }
    if capability.is_none() {
        return Err(format!("{label}: records needs a capability"));
    }
    if !params.contains_key("ref") {
        return Err(format!("{label}: records needs a param named ref"));
    }
    Ok(())
}

fn check_record_cap(label: &str, val: Option<&Value>) -> Result<Option<RecordCapSpec>, String> {
    let Some(v) = val else {
        return Ok(None);
    };
    let at = format!("{label}: recordCap");
    let obj = v
        .as_object()
        .ok_or_else(|| format!("{at}: expected positive default <= max <= 3600"))?;
    let default_secs = obj
        .get("default")
        .and_then(as_pos_int)
        .ok_or_else(|| format!("{at}: expected positive default <= max <= 3600"))?;
    let max = obj
        .get("max")
        .and_then(as_pos_int)
        .ok_or_else(|| format!("{at}: expected positive default <= max <= 3600"))?;
    if default_secs > max || max > MAX_RECORD_CAP_SECS {
        return Err(format!("{at}: expected positive default <= max <= 3600"));
    }

    let stop_arr = obj
        .get("stop")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{at}: stop must be a non-empty array of non-empty strings"))?;
    if stop_arr.is_empty() {
        return Err(format!(
            "{at}: stop must be a non-empty array of non-empty strings"
        ));
    }
    let mut stop = Vec::with_capacity(stop_arr.len());
    for item in stop_arr {
        let s = item
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{at}: stop must be a non-empty array of non-empty strings"))?;
        stop.push(s.to_string());
    }

    let package = match obj.get("package") {
        None => None,
        Some(pv) => {
            let s = pv
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("{at}: package must be a non-empty string"))?;
            Some(s.to_string())
        }
    };

    if stop[0].contains("{{") {
        return Err(format!("{at}: stop[0] must not contain placeholders"));
    }
    let re = placeholder_re();
    for arg in &stop {
        let stripped = re.replace_all(arg, "");
        if stripped.contains("{{") {
            return Err(format!("{at}: malformed placeholder"));
        }
        for caps in re.captures_iter(arg) {
            let spread = caps.get(1).is_some();
            let name = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if spread || !matches!(name, "serial" | "udid" | "package") {
                return Err(format!("{at}: unknown placeholder {name}"));
            }
            if name == "package" && package.as_deref().map_or(true, str::is_empty) {
                return Err(format!("{at}: package placeholder needs package"));
            }
        }
    }

    Ok(Some(RecordCapSpec {
        default_secs,
        max,
        package,
        stop,
    }))
}

fn check_task(name: &str, val: &Value) -> Result<TaskDef, String> {
    let label = format!("task {name}");
    if !task_name_re().is_match(name) {
        return Err(format!("{label}: bad task name"));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{label} must be an object"))?;

    let class = obj
        .get("class")
        .and_then(Value::as_str)
        .filter(|c| VALID_CLASSES.contains(c))
        .ok_or_else(|| format!("{label}: class must be one of {}", VALID_CLASSES.join(" / ")))?
        .to_string();

    let capability = match obj.get("capability") {
        None => None,
        Some(cv) => {
            let c = cv
                .as_str()
                .filter(|c| VALID_CAPABILITIES.contains(c))
                .ok_or_else(|| {
                    format!(
                        "{label}: capability must be {}",
                        VALID_CAPABILITIES.join(" / ")
                    )
                })?;
            Some(c.to_string())
        }
    };

    let cmd_arr = obj
        .get("cmd")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| format!("{label}: cmd must be a non-empty array of strings"))?;
    let mut cmd = Vec::with_capacity(cmd_arr.len());
    for item in cmd_arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("{label}: cmd must be a non-empty array of strings"))?;
        cmd.push(s.to_string());
    }
    if cmd[0].contains("{{") {
        return Err(format!("{label}: cmd[0] must not contain a placeholder"));
    }

    let exclusive_device = match obj.get("exclusiveDevice") {
        None => false,
        Some(ev) => ev
            .as_bool()
            .ok_or_else(|| format!("{label}: exclusiveDevice must be a boolean"))?,
    };
    if exclusive_device && capability.is_none() {
        return Err(format!("{label}: exclusiveDevice needs a capability"));
    }

    let also_lock = match obj.get("alsoLock") {
        None => None,
        Some(av) => {
            let arr = av.as_array().ok_or_else(|| {
                format!(
                    "{label}: alsoLock must be an array of capability names ({})",
                    VALID_CAPABILITIES.join(" / ")
                )
            })?;
            let mut list = Vec::with_capacity(arr.len());
            let mut seen = HashSet::with_capacity(arr.len());
            for item in arr {
                let c = item
                    .as_str()
                    .filter(|c| VALID_CAPABILITIES.contains(c))
                    .ok_or_else(|| {
                        format!(
                            "{label}: alsoLock must be an array of capability names ({})",
                            VALID_CAPABILITIES.join(" / ")
                        )
                    })?;
                if !seen.insert(c) {
                    return Err(format!("{label}: alsoLock must not contain duplicates"));
                }
                list.push(c.to_string());
            }
            if let Some(ref own_cap) = capability {
                if list.iter().any(|c| c == own_cap) {
                    return Err(format!(
                        "{label}: alsoLock must not contain the task's own capability"
                    ));
                }
            }
            if !exclusive_device {
                return Err(format!("{label}: alsoLock needs exclusiveDevice true"));
            }
            Some(list)
        }
    };

    let timeout_secs = match obj.get("timeoutSecs") {
        None => DEFAULT_TIMEOUT_SECS,
        Some(tv) => {
            let secs = as_pos_int(tv)
                .ok_or_else(|| format!("{label}: timeoutSecs must be a positive integer"))?;
            if secs > MAX_TIMEOUT_SECS {
                return Err(format!(
                    "{label}: timeoutSecs must not exceed {MAX_TIMEOUT_SECS}"
                ));
            }
            secs
        }
    };

    let device = match obj.get("device") {
        None | Some(Value::Null) => "none".to_string(),
        Some(dv) => {
            let d = dv
                .as_str()
                .filter(|d| VALID_DEVICES.contains(d))
                .ok_or_else(|| format!("{label}: device must be none / boot / wda"))?;
            d.to_string()
        }
    };
    if capability
        .as_deref()
        .map_or(false, |c| c.ends_with("-device"))
        && device == "boot"
    {
        return Err(format!("{label}: real devices cannot use boot"));
    }
    if device != "none" && capability.is_none() {
        return Err(format!("{label}: device {device} needs a capability"));
    }

    let mut params = BTreeMap::new();
    match obj.get("params") {
        None | Some(Value::Null) => {}
        Some(pv) => {
            let p_obj = pv
                .as_object()
                .ok_or_else(|| format!("{label}: params must be an object"))?;
            for (pname, pval) in p_obj {
                let spec = check_param(&label, pname, pval)?;
                params.insert(pname.clone(), spec);
            }
        }
    }

    check_placeholders(&label, &params, &cmd)?;

    let records = match obj.get("records") {
        None => None,
        Some(rv) => {
            let s = rv
                .as_str()
                .ok_or_else(|| format!("{label}: records must be \"installed\""))?;
            Some(s.to_string())
        }
    };
    check_records(&label, records.as_deref(), capability.as_deref(), &params)?;
    let record_cap = check_record_cap(&label, obj.get("recordCap"))?;

    Ok(TaskDef {
        class,
        capability,
        exclusive_device,
        also_lock,
        cmd,
        params,
        device,
        timeout_secs,
        records,
        record_cap,
    })
}

pub fn load_tasks(val: &Value) -> Result<TaskRegistry, String> {
    let root = val
        .as_object()
        .ok_or_else(|| "tasks.json: expected an object with a \"tasks\" object".to_string())?;
    let tasks_obj = root
        .get("tasks")
        .and_then(Value::as_object)
        .ok_or_else(|| "tasks.json: expected an object with a \"tasks\" object".to_string())?;

    let mut tasks = Vec::with_capacity(tasks_obj.len());
    for (name, task_val) in tasks_obj {
        let task = check_task(name, task_val)?;
        tasks.push((name.clone(), task));
    }
    Ok(TaskRegistry { tasks })
}

fn split_pairs<'a>(
    params: &BTreeMap<String, ParamSpec>,
    pairs: &'a [String],
) -> Result<BTreeMap<&'a str, Vec<&'a str>>, GateError> {
    let mut values: BTreeMap<&'a str, Vec<&'a str>> = BTreeMap::new();
    for pair in pairs {
        let Some(eq) = pair.find('=') else {
            return Err(GateError::denied(format!(
                "bad param item: {}",
                serde_json::to_string(pair).unwrap_or_else(|_| format!("\"{pair}\""))
            )));
        };
        if eq < 1 {
            return Err(GateError::denied(format!(
                "bad param item: {}",
                serde_json::to_string(pair).unwrap_or_else(|_| format!("\"{pair}\""))
            )));
        }
        let name = &pair[..eq];
        let val = &pair[eq + 1..];
        let spec = params
            .get(name)
            .ok_or_else(|| GateError::denied(format!("undeclared param: {name}")))?;
        let list = values.entry(name).or_default();
        if !list.is_empty() && !spec.list {
            return Err(GateError::denied(format!(
                "param {name} given more than once"
            )));
        }
        list.push(val);
    }
    Ok(values)
}

fn check_value(name: &str, p: &ParamSpec, value: &str) -> Result<(), GateError> {
    let re = compile_param_pattern(&p.pattern)
        .map_err(|_| GateError::denied(format!("param {name}: invalid pattern")))?;
    let matched = re.is_match(value).unwrap_or(false);
    if !matched {
        return Err(GateError::denied(format!(
            "param {name}: value does not match pattern"
        )));
    }
    if p.validator.as_deref() == Some("refspec") && value.contains(':') {
        if value.encode_utf16().count() > MAX_REFSPEC_LEN {
            return Err(GateError::denied(format!(
                "param {name}: ref list too long"
            )));
        }
        if let Err(e) = parse_refspec(value) {
            return Err(GateError::denied(format!("param {name}: {}", e.message)));
        }
    }
    Ok(())
}

fn check_values(
    params: &BTreeMap<String, ParamSpec>,
    values: &BTreeMap<&str, Vec<&str>>,
) -> Result<(), GateError> {
    for (name, p) in params {
        let given = values.get(name.as_str()).map(Vec::as_slice).unwrap_or(&[]);
        if given.is_empty() && p.required {
            return Err(GateError::denied(format!("missing required param: {name}")));
        }
        if p.list && given.len() > p.max.unwrap_or(DEFAULT_MAX_LIST) {
            return Err(GateError::denied(format!("param {name}: too many values")));
        }
        for &v in given {
            check_value(name, p, v)?;
        }
    }
    Ok(())
}

fn expand_cmd_element(
    element: &str,
    params: &BTreeMap<String, ParamSpec>,
    values: &BTreeMap<&str, Vec<&str>>,
) -> Result<Vec<String>, GateError> {
    let re = placeholder_re();
    let whole_match = re.captures_iter(element).find(|caps| {
        caps.get(0)
            .map_or(false, |m| m.as_str() == element)
    });

    if let Some(caps) = whole_match {
        let spread = caps.get(1).is_some();
        let name = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let given = values.get(name).map(Vec::as_slice);
        let out: Vec<String> = if spread {
            given
                .unwrap_or(&[])
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            given
                .and_then(|g| g.first())
                .map(|s| vec![(*s).to_string()])
                .unwrap_or_default()
        };
        let allow_dash = params.get(name).map_or(false, |p| p.allow_dash);
        if !allow_dash && out.iter().any(|v| v.starts_with('-')) {
            return Err(GateError::denied(format!(
                "param {name}: value must not start with \"-\""
            )));
        }
        return Ok(out);
    }

    // Literal replacement for embedded placeholders (immune to $& / $1 expansion)
    let mut rendered = String::with_capacity(element.len());
    let mut last_end = 0;
    for caps in re.captures_iter(element) {
        let full = caps.get(0).expect("group 0 exists");
        rendered.push_str(&element[last_end..full.start()]);
        let name = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let val = values
            .get(name)
            .and_then(|g| g.first().copied())
            .unwrap_or("");
        rendered.push_str(val);
        last_end = full.end();
    }
    rendered.push_str(&element[last_end..]);
    Ok(vec![rendered])
}

pub fn bind_params(task: &TaskDef, pairs: &[String]) -> Result<Vec<String>, GateError> {
    let mut effective_params;
    let params = if task.record_cap.is_some() {
        effective_params = task.params.clone();
        effective_params.insert(
            "recordCapSecs".to_string(),
            ParamSpec {
                pattern: "^[0-9]+$".to_string(),
                required: false,
                list: false,
                max: None,
                validator: None,
                file: None,
                allow_dash: false,
            },
        );
        &effective_params
    } else {
        &task.params
    };

    let values = split_pairs(params, pairs)?;

    if let Some(cap) = &task.record_cap {
        if let Some(secs_str) = values.get("recordCapSecs").and_then(|v| v.first().copied()) {
            let valid = secs_str.bytes().all(|b| b.is_ascii_digit())
                && !secs_str.is_empty()
                && secs_str
                    .parse::<u64>()
                    .map_or(false, |n| n >= 1 && n <= cap.max);
            if !valid {
                return Err(GateError::denied(
                    "param recordCapSecs: expected integer from 1 to recordCap.max",
                ));
            }
        }
    }

    check_values(params, &values)?;

    let mut argv = Vec::with_capacity(task.cmd.len());
    for element in &task.cmd {
        argv.extend(expand_cmd_element(element, params, &values)?);
    }
    Ok(argv)
}

pub fn task_allowed(
    policy: &PolicyConfig,
    task: Option<&TaskDef>,
    task_name: &str,
    caller: &str,
) -> Result<(), &'static str> {
    if !policy.enabled {
        return Err("disabled");
    }
    let Some(task) = task else {
        return Err("unknown-task");
    };
    if !policy.classes.iter().any(|c| c == &task.class) {
        return Err("class-not-enabled");
    }
    if caller != "local" {
        if let Some(callers) = &policy.callers {
            let authorized = callers
                .get(caller)
                .map_or(false, |cp| cp.tasks.iter().any(|t| t == task_name));
            if !authorized {
                return Err("caller-not-authorized");
            }
        }
    }
    Ok(())
}

// --- RefSpec ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefSpec {
    Single(String),
    Map {
        commits: Vec<(String, String)>,
        bundles: Option<Vec<(String, String)>>,
    },
}

pub fn parse_refspec(r: &str) -> Result<RefSpec, GateError> {
    if !r.contains(':') {
        return Ok(RefSpec::Single(r.to_string()));
    }
    if r.encode_utf16().count() > MAX_REFSPEC_LEN {
        return Err(GateError::denied("refspec: ref list too long"));
    }
    let items: Vec<&str> = r.split(',').collect();
    if items.len() > MAX_REFSPEC_ITEMS {
        return Err(GateError::denied("refspec: too many items"));
    }
    let mut commits: Vec<(String, String)> = Vec::with_capacity(items.len());
    let mut bundles: Vec<(String, String)> = Vec::new();
    let r_re = repo_re();
    let s_re = sha_re();
    let b_re = bundle_name_re();

    for item in items {
        let plus: Vec<&str> = item.split('+').collect();
        if plus.len() > 2 {
            return Err(GateError::denied("refspec: bad item"));
        }
        let parts: Vec<&str> = plus[0].split(':').collect();
        if parts.len() != 2 {
            return Err(GateError::denied("refspec: bad item"));
        }
        let (repo, sha) = (parts[0], parts[1]);
        if !r_re.is_match(repo) {
            return Err(GateError::denied("refspec: bad repo name"));
        }
        if !s_re.is_match(sha) {
            return Err(GateError::denied("refspec: bad sha"));
        }
        if commits.iter().any(|(k, _)| k == repo) {
            return Err(GateError::denied("refspec: duplicate repo"));
        }
        commits.push((repo.to_string(), sha.to_string()));
        if plus.len() == 2 {
            let Some(name) = plus[1].strip_prefix("bundle:") else {
                return Err(GateError::denied("refspec: bad item"));
            };
            if !b_re.is_match(name) {
                return Err(GateError::denied("refspec: bad bundle name"));
            }
            bundles.push((repo.to_string(), name.to_string()));
        }
    }

    Ok(RefSpec::Map {
        commits,
        bundles: if bundles.is_empty() {
            None
        } else {
            Some(bundles)
        },
    })
}

// --- Gate Command & Policy ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateCmd {
    Probe,
    Push,
    Run {
        job_id: String,
        task: String,
        pairs: Vec<String>,
    },
    Status {
        job_id: String,
    },
    Ack {
        job_id: String,
        id: String,
    },
    Fetch {
        job_id: String,
    },
    Cancel {
        job_id: String,
    },
}

impl GateCmd {
    pub fn verb(&self) -> &'static str {
        match self {
            GateCmd::Probe => "probe",
            GateCmd::Push => "push",
            GateCmd::Run { .. } => "run",
            GateCmd::Status { .. } => "status",
            GateCmd::Ack { .. } => "ack",
            GateCmd::Fetch { .. } => "fetch",
            GateCmd::Cancel { .. } => "cancel",
        }
    }

    pub fn job_id(&self) -> Option<&str> {
        match self {
            GateCmd::Probe | GateCmd::Push => None,
            GateCmd::Run { job_id, .. }
            | GateCmd::Status { job_id }
            | GateCmd::Ack { job_id, .. }
            | GateCmd::Fetch { job_id }
            | GateCmd::Cancel { job_id } => Some(job_id.as_str()),
        }
    }
}

fn tokenize_gate(original: &str) -> Result<Vec<&str>, GateError> {
    if original.contains('\r') || original.contains('\n') {
        return Err(GateError::denied("newline in command"));
    }
    let trimmed = original.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed.is_empty() {
        return Err(GateError::denied("empty command"));
    }
    Ok(trimmed
        .split(|c| c == ' ' || c == '\t')
        .filter(|s| !s.is_empty())
        .collect())
}

fn parse_run_cmd(rest: &[&str]) -> Result<GateCmd, GateError> {
    if rest.len() < 2 {
        return Err(GateError::denied("run: missing arguments"));
    }
    let job_id = rest[0];
    let task = rest[1];
    let pairs = &rest[2..];
    if !job_id_re().is_match(job_id) {
        return Err(GateError::denied("run: bad jobId"));
    }
    if !task_name_re().is_match(task) {
        return Err(GateError::denied("run: bad task name"));
    }
    if pairs.len() > MAX_PAIRS {
        return Err(GateError::denied("run: too many params"));
    }
    let p_re = pair_re();
    if !pairs.iter().all(|p| p_re.is_match(p)) {
        return Err(GateError::denied("run: bad name=value item"));
    }
    Ok(GateCmd::Run {
        job_id: job_id.to_string(),
        task: task.to_string(),
        pairs: pairs.iter().map(|s| (*s).to_string()).collect(),
    })
}

pub fn parse_gate_command(original: &str) -> Result<GateCmd, GateError> {
    let tokens = tokenize_gate(original)?;
    let verb = tokens[0];
    let rest = &tokens[1..];
    match verb {
        "probe" => {
            if !rest.is_empty() {
                return Err(GateError::denied("probe: unexpected arguments"));
            }
            Ok(GateCmd::Probe)
        }
        "push" => {
            if !rest.is_empty() {
                return Err(GateError::denied("push: unexpected arguments"));
            }
            Ok(GateCmd::Push)
        }
        "run" => parse_run_cmd(rest),
        "ack" => {
            if rest.len() != 2 || !job_id_re().is_match(rest[0]) || !human_id_re().is_match(rest[1])
            {
                return Err(GateError::denied("ack: expected <jobId> <id>"));
            }
            Ok(GateCmd::Ack {
                job_id: rest[0].to_string(),
                id: rest[1].to_string(),
            })
        }
        "status" => {
            if rest.len() != 1 || !job_id_re().is_match(rest[0]) {
                return Err(GateError::denied("status: expected <jobId>"));
            }
            Ok(GateCmd::Status {
                job_id: rest[0].to_string(),
            })
        }
        "fetch" => {
            if rest.len() != 1 || !job_id_re().is_match(rest[0]) {
                return Err(GateError::denied("fetch: expected <jobId>"));
            }
            Ok(GateCmd::Fetch {
                job_id: rest[0].to_string(),
            })
        }
        "cancel" => {
            if rest.len() != 1 || !job_id_re().is_match(rest[0]) {
                return Err(GateError::denied("cancel: expected <jobId>"));
            }
            Ok(GateCmd::Cancel {
                job_id: rest[0].to_string(),
            })
        }
        _ => Err(GateError::denied("unknown command")),
    }
}

pub fn check_policy(
    policy: &PolicyConfig,
    cmd: &GateCmd,
    caller: &str,
    tasks: &TaskRegistry,
) -> Result<(), GateError> {
    let scoped = caller != "local" && policy.callers.is_some();
    if scoped
        && !policy
            .callers
            .as_ref()
            .map_or(false, |c| c.contains_key(caller))
    {
        return Err(GateError::policy(format!(
            "caller not authorized: {caller}"
        )));
    }
    if matches!(cmd, GateCmd::Probe) {
        return Ok(());
    }
    if !policy.enabled {
        return Err(GateError::policy("this host is disabled"));
    }
    match cmd {
        GateCmd::Push => {
            if !policy.classes.iter().any(|c| c == "caller-code") {
                return Err(GateError::policy("class caller-code is not enabled"));
            }
            if caller != "local" {
                if let Some(callers) = &policy.callers {
                    let mine = callers.get(caller).map(|c| c.tasks.as_slice()).unwrap_or(&[]);
                    let has_code = mine.iter().any(|name| {
                        tasks
                            .get(name)
                            .map_or(false, |t| t.class == "caller-code")
                    });
                    if !has_code {
                        return Err(GateError::policy(format!(
                            "caller {caller} has no caller-code task"
                        )));
                    }
                }
            }
        }
        GateCmd::Run { task, .. } => {
            let Some(task_def) = tasks.get(task) else {
                return Err(GateError::denied(format!("unknown task: {task}")));
            };
            if let Err(reason) = task_allowed(policy, Some(task_def), task, caller) {
                return Err(GateError::policy(format!(
                    "task {task} not allowed for {caller}: {reason}"
                )));
            }
        }
        GateCmd::Probe
        | GateCmd::Status { .. }
        | GateCmd::Ack { .. }
        | GateCmd::Fetch { .. }
        | GateCmd::Cancel { .. } => {}
    }
    Ok(())
}

pub fn validate_caller_name(name: &str) -> Result<(), GateError> {
    if !caller_name_re().is_match(name) {
        return Err(GateError::denied("bad caller name"));
    }
    if name == "local" || name == "unnamed" {
        return Err(GateError::denied(format!("reserved caller name: {name}")));
    }
    Ok(())
}

pub fn validate_archive_entries(names: &[String]) -> Result<(), GateError> {
    if names.is_empty() {
        return Err(GateError::denied("archive: empty"));
    }
    let re = entry_re();
    for name in names {
        if !re.is_match(name) {
            return Err(GateError::denied(format!(
                "archive: bad entry {}",
                serde_json::to_string(name).unwrap_or_else(|_| format!("\"{name}\""))
            )));
        }
    }
    Ok(())
}

pub fn validate_report_relpath(rel: &str) -> bool {
    if !safe_report_re().is_match(rel) {
        return false;
    }
    rel.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

// --- Recipe Output ---

pub fn parse_recipe_output(
    stdout: &str,
    exit_code: Option<i32>,
    signal: Option<&str>,
) -> Result<Vec<(String, String)>, String> {
    if let Some(sig) = signal {
        return Err(format!("recipe killed by {sig}"));
    }
    match exit_code {
        Some(0) => {}
        Some(code) => return Err(format!("recipe exited with code {code}")),
        None => return Err("recipe exited with code null".to_string()),
    }
    let line = stdout
        .split('\n')
        .filter(|l| !l.trim().is_empty())
        .last()
        .ok_or_else(|| "recipe printed nothing on stdout".to_string())?;

    let parsed: Value = serde_json::from_str(line)
        .map_err(|_| "last stdout line of recipe is not JSON".to_string())?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| "last stdout line of recipe is not a JSON object".to_string())?;
    let commits_obj = obj
        .get("commits")
        .and_then(Value::as_object)
        .ok_or_else(|| "recipe output lacks valid commits (40-hex sha per repo)".to_string())?;
    if commits_obj.is_empty() {
        return Err("recipe output lacks valid commits (40-hex sha per repo)".to_string());
    }
    let s_re = sha_re();
    let mut commits = Vec::with_capacity(commits_obj.len());
    for (repo, val) in commits_obj {
        let sha = val
            .as_str()
            .filter(|s| s_re.is_match(s))
            .ok_or_else(|| "recipe output lacks valid commits (40-hex sha per repo)".to_string())?;
        commits.push((repo.clone(), sha.to_string()));
    }
    Ok(commits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SHA_C: &str = "0123456789abcdef0123456789abcdef01234567";

    fn sample_tasks() -> TaskRegistry {
        let val = json!({
            "tasks": {
                "midscene-ios": {
                    "class": "caller-code",
                    "capability": "ios",
                    "exclusiveDevice": true,
                    "alsoLock": ["android"],
                    "cmd": ["node", "scripts/{{script}}", "--mode={{mode}}", "{{...arg}}"],
                    "params": {
                        "script": { "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]*\\.mjs$", "required": true, "file": "scripts" },
                        "mode": { "pattern": "^(fast|full)$", "required": true },
                        "arg": { "pattern": "^[A-Za-z0-9_@%+=:,.-]+$", "list": true, "max": 4 }
                    },
                    "device": "wda",
                    "timeoutSecs": 1800
                },
                "flutter-test": {
                    "class": "test",
                    "cmd": ["recipes/test.sh", "{{ref}}", "{{skip}}"],
                    "params": {
                        "ref": {
                            "pattern": "(?=[A-Za-z0-9])(?!.*(?:\\.\\.|//|\\.lock$|[/.]$))[A-Za-z0-9._/-]{1,200}|[a-z][a-z0-9_-]{0,31}:[0-9a-f]{40}(?:\\+bundle:[A-Za-z0-9][A-Za-z0-9_.-]*\\.bundle)?(?:,[a-z][a-z0-9_-]{0,31}:[0-9a-f]{40}(?:\\+bundle:[A-Za-z0-9][A-Za-z0-9_.-]*\\.bundle)?){0,7}",
                            "required": true,
                            "validator": "refspec"
                        },
                        "skip": {
                            "pattern": "^[a-z-]+$"
                        }
                    }
                },
                "prepare-ios": {
                    "class": "prepare",
                    "capability": "ios",
                    "exclusiveDevice": true,
                    "cmd": ["recipes/prep.sh", "{{ref}}"],
                    "params": {
                        "ref": { "pattern": "[A-Za-z0-9._/-]+", "required": true, "validator": "refspec" }
                    },
                    "device": "boot",
                    "records": "installed"
                }
            }
        });
        load_tasks(&val).expect("sample tasks must load")
    }

    fn base_policy() -> PolicyConfig {
        PolicyConfig {
            enabled: true,
            classes: vec![
                "prepare".into(),
                "test".into(),
                "build".into(),
                "ui".into(),
                "caller-code".into(),
            ],
            max_concurrent: Some(2),
            callers: None,
        }
    }

    // --- GateError ---

    #[test]
    fn gate_error_formatting_and_codes() {
        let d = GateError::denied("bad arg");
        assert_eq!(d.code, GateErrorCode::Denied);
        assert_eq!(d.code.as_str(), "denied");
        assert_eq!(d.to_string(), "denied: bad arg");

        let p = GateError::policy("no access");
        assert_eq!(p.code, GateErrorCode::Policy);
        assert_eq!(p.code.as_str(), "policy");
        assert_eq!(p.to_string(), "policy: no access");
    }

    // --- parse_hosts ---

    #[test]
    fn parse_hosts_happy_and_errors() {
        let hosts = parse_hosts(r#"[{"name":"peer1","ssh":"fleet-peer1"},{"name":"self","ssh":null}]"#)
            .expect("valid hosts");
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].name, "peer1");
        assert_eq!(hosts[0].ssh.as_deref(), Some("fleet-peer1"));
        assert_eq!(hosts[1].name, "self");
        assert_eq!(hosts[1].ssh, None);

        assert!(parse_hosts(r#"[{"name":"","ssh":null}]"#).is_err());
        assert!(parse_hosts(r#"{"name":"not-array"}"#).is_err());
    }

    // --- LocalConfig ---

    #[test]
    fn local_config_deserialization_and_defaults() {
        let full = r#"{
            "name": "chuhao",
            "policy": {
                "enabled": true,
                "classes": ["prepare", "test"],
                "maxConcurrent": 4,
                "callers": {
                    "alice": { "tasks": ["flutter-test"] },
                    "bob": {},
                    "carol": {
                        "tasks": ["flutter-test"],
                        "maxConcurrent": 2,
                        "dailyMaxJobs": 15,
                        "dailyMaxMinutes": 90
                    }
                }
            },
            "facts": { "xcode": "16.1", "flutter": "3.24" },
            "ios": { "udid": "SIM-1", "wdaPort": 8100, "shutdownAfter": false },
            "android": { "serial": "emulator-5554", "avd": "Pixel_7", "shutdownAfter": true },
            "androidDevice": { "serial": "R58M123" },
            "iosDevice": { "udid": "REAL-1", "wdaPort": 8101 },
            "pathPrepend": ["/opt/homebrew/bin"]
        }"#;
        let cfg: LocalConfig = serde_json::from_str(full).expect("full local.json");
        assert_eq!(cfg.name, "chuhao");
        assert!(cfg.policy.enabled);
        assert_eq!(cfg.policy.classes, vec!["prepare", "test"]);
        assert_eq!(cfg.policy.max_concurrent, Some(4));
        let callers = cfg.policy.callers.as_ref().unwrap();
        assert_eq!(callers["alice"].tasks, vec!["flutter-test"]);
        assert_eq!(callers["alice"].max_concurrent, None);
        assert_eq!(callers["alice"].daily_max_jobs, None);
        assert_eq!(callers["alice"].daily_max_minutes, None);
        assert!(callers["bob"].tasks.is_empty());
        assert_eq!(callers["carol"].max_concurrent, Some(2));
        assert_eq!(callers["carol"].daily_max_jobs, Some(15));
        assert_eq!(callers["carol"].daily_max_minutes, Some(90));
        assert_eq!(cfg.ios.as_ref().unwrap().wda_port, Some(8100));
        assert_eq!(cfg.ios.as_ref().unwrap().shutdown_after, Some(false));
        assert_eq!(cfg.android.as_ref().unwrap().serial, "emulator-5554");
        assert_eq!(cfg.android.as_ref().unwrap().avd.as_deref(), Some("Pixel_7"));
        assert_eq!(cfg.android.as_ref().unwrap().shutdown_after, Some(true));
        assert_eq!(cfg.ios_device.as_ref().unwrap().udid, "REAL-1");
        assert_eq!(cfg.android_device.as_ref().unwrap().serial, "R58M123");
        assert_eq!(cfg.path_prepend, vec!["/opt/homebrew/bin"]);
        assert_eq!(cfg.facts.as_ref().unwrap()["xcode"], "16.1");

        let minimal: LocalConfig =
            serde_json::from_str(r#"{"name":"m2","policy":{"enabled":false,"classes":null}}"#)
                .expect("minimal local.json");
        assert!(!minimal.policy.enabled);
        assert!(minimal.policy.classes.is_empty());
        assert!(minimal.policy.callers.is_none());
        assert!(minimal.path_prepend.is_empty());
    }

    // --- load_tasks ---

    #[test]
    fn load_tasks_preserves_order_and_applies_defaults() {
        let reg = sample_tasks();
        let names: Vec<&str> = reg.iter().map(|(k, _)| k).collect();
        assert_eq!(names, vec!["midscene-ios", "flutter-test", "prepare-ios"]);
        let ft = reg.get("flutter-test").unwrap();
        assert_eq!(ft.device, "none");
        assert_eq!(ft.timeout_secs, 3600);
        assert!(!ft.exclusive_device);
    }

    #[test]
    fn load_tasks_validation_errors() {
        // Bad top-level
        assert!(load_tasks(&json!([])).is_err());
        assert!(load_tasks(&json!({})).is_err());

        // Bad task name / class / capability
        assert!(load_tasks(&json!({"tasks": {"BadName": {"class": "test", "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "bogus", "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "capability": "gpu", "cmd": ["a"]}}})).is_err());

        // cmd & cmd[0]
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": []}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["{{bin}}"], "params": {"bin": {"pattern": "a", "required": true}}}}})).is_err());

        // exclusiveDevice & alsoLock
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "exclusiveDevice": true, "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "capability": "ios", "alsoLock": ["android"], "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "capability": "ios", "exclusiveDevice": true, "alsoLock": ["ios"], "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "capability": "ios", "exclusiveDevice": true, "alsoLock": ["android", "android"], "cmd": ["a"]}}})).is_err());

        // timeoutSecs & device
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "timeoutSecs": 0, "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "timeoutSecs": 86401, "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "timeoutSecs": 1.5, "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "device": "boot", "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "capability": "ios-device", "device": "boot", "cmd": ["a"]}}})).is_err());

        // params & placeholders
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a"], "params": {"p": {"pattern": "["}}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a"], "params": {"p": {"pattern": "a", "max": 2}}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a"], "params": {"p": {"pattern": "a", "validator": "other"}}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a"], "params": {"p": {"pattern": "a", "file": "other"}}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a", "{{missing}}"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a", "{{...s}}"], "params": {"s": {"pattern": "a"}}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a", "--x={{...l}}"], "params": {"l": {"pattern": "a", "list": true}}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a", "{{l}}"], "params": {"l": {"pattern": "a", "list": true}}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a", "--x={{opt}}"], "params": {"opt": {"pattern": "a"}}}}})).is_err());

        // records & recordCap
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "prepare", "capability": "ios", "records": "other", "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "prepare", "records": "installed", "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "prepare", "capability": "ios", "records": "installed", "cmd": ["a"]}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a"], "recordCap": {"default": 20, "max": 10, "stop": ["echo"]}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a"], "recordCap": {"default": 10, "max": 3601, "stop": ["echo"]}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a"], "recordCap": {"default": 10, "max": 60, "stop": ["echo", "{{package}}"]}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a"], "recordCap": {"default": 10, "max": 60, "stop": ["{{serial}}"]}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a"], "recordCap": {"default": 10, "max": 60, "stop": ["adb", "{{bad}}"]}}}})).is_err());
        assert!(load_tasks(&json!({"tasks": {"t": {"class": "test", "cmd": ["a"], "recordCap": {"default": 10, "max": 60, "package": "ai.test", "stop": ["adb", "{{serial}}", "{{package}}"]}}}})).is_ok());
    }

    // --- bind_params ---

    #[test]
    fn bind_params_happy_optional_list_and_literal_dollar() {
        let reg = sample_tasks();
        let ms = reg.get("midscene-ios").unwrap();
        let argv = bind_params(
            ms,
            &[
                "script=run.mjs".into(),
                "mode=fast".into(),
                "arg=a".into(),
                "arg=b".into(),
            ],
        )
        .expect("bind midscene-ios");
        assert_eq!(
            argv,
            vec!["node", "scripts/run.mjs", "--mode=fast", "a", "b"]
        );

        let ft = reg.get("flutter-test").unwrap();
        let argv_opt_omitted = bind_params(ft, &["ref=main".into()]).expect("optional omitted");
        assert_eq!(argv_opt_omitted, vec!["recipes/test.sh", "main"]);

        // Literal $& replacement test
        let dollar_task = load_tasks(&json!({
            "tasks": {
                "echo": {
                    "class": "test",
                    "cmd": ["echo", "prefix:{{v}}"],
                    "params": { "v": { "pattern": "[A-Za-z0-9$&]+", "required": true } }
                }
            }
        }))
        .unwrap();
        let argv_dollar = bind_params(dollar_task.get("echo").unwrap(), &["v=$&1".into()]).unwrap();
        assert_eq!(argv_dollar, vec!["echo", "prefix:$&1"]);
    }

    #[test]
    fn bind_params_errors_dash_lookahead_and_record_cap() {
        let reg = sample_tasks();
        let ms = reg.get("midscene-ios").unwrap();
        assert_eq!(
            bind_params(ms, &["script=run.mjs".into()]).unwrap_err().code,
            GateErrorCode::Denied
        );
        assert!(bind_params(ms, &["baditem".into()]).is_err());
        assert!(bind_params(ms, &["=val".into()]).is_err());
        assert!(bind_params(ms, &["unknown=1".into()]).is_err());
        assert!(bind_params(ms, &["script=a.mjs".into(), "script=a.mjs".into(), "mode=fast".into()]).is_err());
        // Dash rejected on standalone list arg
        assert!(bind_params(ms, &["script=run.mjs".into(), "mode=fast".into(), "arg=-v".into()]).is_err());
        // Too many list items (max = 4)
        assert!(bind_params(
            ms,
            &[
                "script=run.mjs".into(),
                "mode=fast".into(),
                "arg=1".into(),
                "arg=2".into(),
                "arg=3".into(),
                "arg=4".into(),
                "arg=5".into(),
            ]
        )
        .is_err());

        // Lookahead rejection (`..` or trailing `/`)
        let ft = reg.get("flutter-test").unwrap();
        assert!(bind_params(ft, &["ref=feat/../bad".into()]).is_err());
        assert!(bind_params(ft, &["ref=feat/".into()]).is_err());
        assert!(bind_params(ft, &["ref=feat.lock".into()]).is_err());
        assert!(bind_params(ft, &[format!("ref=flutter:{SHA_A}+bundle:patch.bundle")]).is_ok());
        assert!(bind_params(ft, &[format!("ref=flutter:{SHA_A}+bundle:../evil.bundle")]).is_err());

        // allowDash: true & embedded dash
        let dash_task = load_tasks(&json!({
            "tasks": {
                "d": {
                    "class": "test",
                    "cmd": ["cmd", "{{allowed}}", "--out={{embedded}}"],
                    "params": {
                        "allowed": { "pattern": "-[a-z]+", "required": true, "allowDash": true },
                        "embedded": { "pattern": "-[a-z]+", "required": true }
                    },
                    "recordCap": { "default": 10, "max": 60, "stop": ["stop"] }
                }
            }
        }))
        .unwrap();
        let d = dash_task.get("d").unwrap();
        let argv = bind_params(
            d,
            &[
                "allowed=-foo".into(),
                "embedded=-bar".into(),
                "recordCapSecs=30".into(),
            ],
        )
        .expect("allowDash & valid recordCapSecs");
        assert_eq!(argv, vec!["cmd", "-foo", "--out=-bar"]);
        assert!(bind_params(d, &["allowed=-foo".into(), "embedded=-bar".into(), "recordCapSecs=0".into()]).is_err());
        assert!(bind_params(d, &["allowed=-foo".into(), "embedded=-bar".into(), "recordCapSecs=61".into()]).is_err());
    }

    // --- task_allowed ---

    #[test]
    fn task_allowed_priority_and_callers() {
        let reg = sample_tasks();
        let ft = reg.get("flutter-test");

        let mut policy = base_policy();
        policy.enabled = false;
        assert_eq!(task_allowed(&policy, None, "x", "alice"), Err("disabled"));

        policy.enabled = true;
        assert_eq!(task_allowed(&policy, None, "x", "alice"), Err("unknown-task"));

        policy.classes = vec!["build".into()];
        assert_eq!(task_allowed(&policy, ft, "flutter-test", "alice"), Err("class-not-enabled"));

        policy.classes = vec!["test".into()];
        let mut callers = BTreeMap::new();
        callers.insert("alice".into(), CallerPolicy { tasks: vec!["other".into()], ..Default::default() });
        policy.callers = Some(callers);
        assert_eq!(task_allowed(&policy, ft, "flutter-test", "alice"), Err("caller-not-authorized"));
        assert_eq!(task_allowed(&policy, ft, "flutter-test", "bob"), Err("caller-not-authorized"));
        assert_eq!(task_allowed(&policy, ft, "flutter-test", "local"), Ok(()));

        policy.callers.as_mut().unwrap().get_mut("alice").unwrap().tasks.push("flutter-test".into());
        assert_eq!(task_allowed(&policy, ft, "flutter-test", "alice"), Ok(()));
    }

    // --- parse_refspec ---

    #[test]
    fn parse_refspec_single_map_bundles_and_errors() {
        assert_eq!(
            parse_refspec("feature/login").unwrap(),
            RefSpec::Single("feature/login".into())
        );

        let spec = format!("flutter:{SHA_A}+bundle:f.bundle,android:{SHA_B}");
        assert_eq!(
            parse_refspec(&spec).unwrap(),
            RefSpec::Map {
                commits: vec![
                    ("flutter".into(), SHA_A.into()),
                    ("android".into(), SHA_B.into()),
                ],
                bundles: Some(vec![("flutter".into(), "f.bundle".into())]),
            }
        );

        let no_bundle = format!("ios:{SHA_C}");
        assert_eq!(
            parse_refspec(&no_bundle).unwrap(),
            RefSpec::Map {
                commits: vec![("ios".into(), SHA_C.into())],
                bundles: None,
            }
        );

        // Errors
        assert!(parse_refspec(&format!("flutter:{}", "A".repeat(40))).is_err());
        assert!(parse_refspec(&format!("flutter:{}", "a".repeat(39))).is_err());
        assert!(parse_refspec(&format!("flutter:{SHA_A},flutter:{SHA_B}")).is_err());
        assert!(parse_refspec(&format!("flutter:{SHA_A},")).is_err());
        assert!(parse_refspec(&format!("flutter:{SHA_A}+Bundle:x.bundle")).is_err());
        assert!(parse_refspec(&format!("flutter:{SHA_A}+bundle:.hidden.bundle")).is_err());
        assert!(parse_refspec(&format!("flutter:{SHA_A}+bundle:a/b.bundle")).is_err());
        assert!(parse_refspec("feature+bundle:x.bundle:bad").is_err());

        // 8 items ok, 9 items rejected
        let eight: Vec<String> = (0..8).map(|i| format!("repo{i}:{SHA_A}")).collect();
        assert!(parse_refspec(&eight.join(",")).is_ok());
        let nine: Vec<String> = (0..9).map(|i| format!("repo{i}:{SHA_A}")).collect();
        assert!(parse_refspec(&nine.join(",")).is_err());

        // > 600 chars rejected
        let long_bundle = format!("flutter:{SHA_A}+bundle:{}.bundle", "a".repeat(580));
        assert!(long_bundle.len() > 600);
        assert!(parse_refspec(&long_bundle).is_err());
    }

    // --- parse_gate_command & check_policy ---

    #[test]
    fn parse_gate_command_all_verbs_and_errors() {
        assert_eq!(parse_gate_command("  probe \t ").unwrap(), GateCmd::Probe);
        assert_eq!(parse_gate_command("push").unwrap(), GateCmd::Push);
        assert_eq!(
            parse_gate_command("run job-1 flutter-test ref=main").unwrap(),
            GateCmd::Run {
                job_id: "job-1".into(),
                task: "flutter-test".into(),
                pairs: vec!["ref=main".into()],
            }
        );
        let ack = parse_gate_command("ack job-1 step_01").unwrap();
        assert_eq!(ack.verb(), "ack");
        assert_eq!(ack.job_id(), Some("job-1"));
        assert_eq!(parse_gate_command("status job-1").unwrap(), GateCmd::Status { job_id: "job-1".into() });
        assert_eq!(parse_gate_command("fetch job-1").unwrap(), GateCmd::Fetch { job_id: "job-1".into() });
        assert_eq!(parse_gate_command("cancel job-1").unwrap(), GateCmd::Cancel { job_id: "job-1".into() });

        assert!(parse_gate_command("").is_err());
        assert!(parse_gate_command("probe\n").is_err());
        assert!(parse_gate_command("probe extra").is_err());
        assert!(parse_gate_command("push extra").is_err());
        assert!(parse_gate_command("run job-1").is_err());
        assert!(parse_gate_command("run bad:id flutter-test").is_err());
        assert!(parse_gate_command("run job-1 BadTask").is_err());
        assert!(parse_gate_command("run job-1 flutter-test bad;pair").is_err());
        assert!(parse_gate_command("ack job-1").is_err());
        assert!(parse_gate_command("status").is_err());
        assert!(parse_gate_command("prepare ios main").is_err());

        let thirty_two: Vec<String> = (0..32).map(|i| format!("p{i}=v")).collect();
        let cmd_32 = format!("run job-1 flutter-test {}", thirty_two.join(" "));
        assert!(parse_gate_command(&cmd_32).is_ok());
        let cmd_33 = format!("{cmd_32} p32=v");
        assert!(parse_gate_command(&cmd_33).is_err());
    }

    #[test]
    fn check_policy_enforces_callers_classes_and_unknown_tasks() {
        let reg = sample_tasks();
        let mut policy = base_policy();
        let mut callers = BTreeMap::new();
        callers.insert("alice".into(), CallerPolicy { tasks: vec!["flutter-test".into()], ..Default::default() });
        policy.callers = Some(callers);

        // Unlisted remote caller rejected even for probe
        assert_eq!(
            check_policy(&policy, &GateCmd::Probe, "eve", &reg).unwrap_err().code,
            GateErrorCode::Policy
        );
        // Listed remote caller can probe even when disabled
        policy.enabled = false;
        assert!(check_policy(&policy, &GateCmd::Probe, "alice", &reg).is_ok());
        assert_eq!(
            check_policy(&policy, &GateCmd::Push, "alice", &reg).unwrap_err().code,
            GateErrorCode::Policy
        );

        // Enabled: alice has no caller-code task -> push denied with Policy
        policy.enabled = true;
        assert_eq!(
            check_policy(&policy, &GateCmd::Push, "alice", &reg).unwrap_err().code,
            GateErrorCode::Policy
        );
        // local can push when caller-code is in classes
        assert!(check_policy(&policy, &GateCmd::Push, "local", &reg).is_ok());

        // Unknown task -> Denied (not Policy)
        let run_unknown = GateCmd::Run { job_id: "j1".into(), task: "no-such-task".into(), pairs: vec![] };
        assert_eq!(
            check_policy(&policy, &run_unknown, "alice", &reg).unwrap_err().code,
            GateErrorCode::Denied
        );
        let run_ok = GateCmd::Run { job_id: "j1".into(), task: "flutter-test".into(), pairs: vec![] };
        assert!(check_policy(&policy, &run_ok, "alice", &reg).is_ok());
    }

    // --- caller, archive, report, recipe ---

    #[test]
    fn caller_archive_and_report_validators() {
        assert!(validate_caller_name("ci-runner-1").is_ok());
        assert!(validate_caller_name("local").is_err());
        assert!(validate_caller_name("unnamed").is_err());
        assert!(validate_caller_name("").is_err());
        assert!(validate_caller_name("Alice").is_err());

        assert!(validate_archive_entries(&[
            "run.mjs".into(),
            "cfg.json".into(),
            "patch.bundle".into(),
            "app.apk".into(),
            "MyApp.app.zip".into(),
        ])
        .is_ok());
        assert!(validate_archive_entries(&[]).is_err());
        assert!(validate_archive_entries(&["../evil.mjs".into()]).is_err());
        assert!(validate_archive_entries(&[".hidden.mjs".into()]).is_err());
        assert!(validate_archive_entries(&["bad.sh".into()]).is_err());

        assert!(validate_report_relpath("report.html"));
        assert!(validate_report_relpath("midscene/run_1/index.html"));
        assert!(!validate_report_relpath("../secret.html"));
        assert!(!validate_report_relpath("a/../b.html"));
        assert!(!validate_report_relpath("/abs.html"));
        assert!(!validate_report_relpath(".dot.html"));
        assert!(!validate_report_relpath("report.txt"));
    }

    #[test]
    fn parse_recipe_output_happy_and_faults() {
        let out = format!(
            "building...\n{{\"commits\":{{\"ios\":\"{SHA_A}\",\"flutter\":\"{SHA_B}\"}}}}\n\n"
        );
        let commits = parse_recipe_output(&out, Some(0), None).expect("valid recipe output");
        assert_eq!(
            commits,
            vec![("ios".into(), SHA_A.into()), ("flutter".into(), SHA_B.into())]
        );

        assert!(parse_recipe_output(&out, None, Some("SIGTERM"))
            .unwrap_err()
            .contains("SIGTERM"));
        assert!(parse_recipe_output(&out, Some(1), None)
            .unwrap_err()
            .contains("code 1"));
        assert!(parse_recipe_output("   \n\n", Some(0), None).is_err());
        assert!(parse_recipe_output("not json", Some(0), None).is_err());
        assert!(parse_recipe_output("[1,2]", Some(0), None).is_err());
        assert!(parse_recipe_output(r#"{"commits":{}}"#, Some(0), None).is_err());
        assert!(parse_recipe_output(r#"{"commits":{"ios":"not-a-sha"}}"#, Some(0), None).is_err());
    }
}
