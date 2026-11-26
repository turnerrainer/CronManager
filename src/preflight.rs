//! Banned-defaults preflight — pentest-readiness Tier-1.
//!
//! Loads the fleet-wide `preflight/banned-defaults.json` registry
//! (vendored into the binary via `include_str!`) and refuses boot
//! when any config leaf or env var matches a default / demo /
//! placeholder credential.
//!
//! Called from `main.rs` after config load, before any listener
//! bind or DSL walk. Any `Kind::Fatal` finding under
//! `APP_ENV in {prod, staging}` causes `std::process::exit(78)`
//! (EX_CONFIG).
//!
//! The registry lives in `preflight/banned-defaults.json` at the
//! repository root — the file is intentionally duplicated here (vs
//! dynamic loading at runtime) so the binary always boots with the
//! same checks the CI was gated against.

use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// Vendored registry — one source of truth per binary. Keep in
/// sync with `h2ck.me/projects/_pentest-prep/startup-guard/BANNED-DEFAULTS.json`
/// via `preflight/banned-defaults.json`.
const BANNED_DEFAULTS_JSON: &str = include_str!("../preflight/banned-defaults.json");

#[derive(Debug, Clone, Deserialize)]
pub struct Registry {
    #[serde(default)]
    pub banned_literal_values: Vec<String>,
    #[serde(default)]
    pub banned_substrings: Vec<String>,
    #[serde(default)]
    pub banned_env_combinations: Vec<EnvCombo>,
    #[serde(default)]
    pub banned_url_defaults: Vec<String>,
    #[serde(default)]
    pub min_entropy_bits_by_field: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EnvCombo {
    pub component: String,
    pub env: String,
    #[serde(default)]
    pub missing_in_prod: Option<String>,
    #[serde(default)]
    pub banned_values_match: Option<String>,
    #[serde(default)]
    pub min_entropy_bits: Option<u32>,
    // Other fields exist (listener_scope_check, set_when_release_build) —
    // those are Ruuter / XTR-specific and don't apply to CronManager.
    #[serde(flatten)]
    pub _other: BTreeMap<String, Value>,
}

/// Preflight-run envelope. Dev downgrades most Fatals to Warn; prod
/// and staging stay strict. The Component field pins the scope — a
/// CronManager boot never evaluates TIM-only or Ruuter-only rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvMode {
    Dev,
    Staging,
    Prod,
}

impl EnvMode {
    /// Resolve `APP_ENV` / fallbacks into a strict tri-state. Any
    /// unrecognised value lands on `Prod` — safety default.
    pub fn from_env_string(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "dev" | "development" | "local" => Self::Dev,
            "staging" | "stage" | "preprod" | "pre-prod" => Self::Staging,
            _ => Self::Prod,
        }
    }

    fn is_strict(self) -> bool {
        !matches!(self, Self::Dev)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Fatal,
    Warn,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub path: String,
    pub kind: Kind,
    pub preview: String,
    pub msg: String,
}

/// Drive the full check. `cfg_json` is the serialised `AppConfig`;
/// callers that want to pre-filter (e.g. drop known-safe subtrees)
/// should do so on a cloned JSON value before passing it in.
///
/// Component scope — only rules tagged `CronManager` in
/// `banned_env_combinations` are evaluated; rules for other
/// Buerostack components are silently ignored. This keeps the
/// shared registry usable by every component without bleed-over.
pub fn run(cfg_json: &Value, env_mode: EnvMode) -> Vec<Finding> {
    let reg: Registry = match serde_json::from_str(BANNED_DEFAULTS_JSON) {
        Ok(r) => r,
        Err(e) => {
            // Vendored registry failed to parse — build-time bug.
            // Return a single Fatal so boot refuses rather than
            // silently skipping the whole preflight.
            return vec![Finding {
                path: "<registry>".into(),
                kind: Kind::Fatal,
                preview: String::new(),
                msg: format!("preflight: vendored banned-defaults.json is malformed: {e}"),
            }];
        }
    };
    let mut out = Vec::new();
    walk(cfg_json, "", &reg, env_mode, &mut out);
    check_env_rules(&reg, env_mode, &mut out);
    check_url_defaults(cfg_json, &reg, env_mode, &mut out);
    out
}

/// Convenience wrapper for the boot path — logs every finding and
/// `exit(78)` on any Fatal when env_mode is strict.
///
/// Returns normally if no Fatal was raised. Infallible otherwise:
/// the function CALLS `std::process::exit`.
pub fn run_or_exit(cfg_json: &Value, env_mode: EnvMode) {
    let findings = run(cfg_json, env_mode);
    let mut any_fatal = false;
    for f in &findings {
        match f.kind {
            Kind::Fatal => {
                any_fatal = true;
                tracing::error!(
                    path = %f.path,
                    preview = %f.preview,
                    "preflight FATAL: {}",
                    f.msg,
                );
            }
            Kind::Warn => {
                tracing::warn!(
                    path = %f.path,
                    preview = %f.preview,
                    "preflight WARN: {}",
                    f.msg,
                );
            }
        }
    }
    if any_fatal && env_mode.is_strict() {
        eprintln!(
            "FATAL: preflight banned-defaults check failed under APP_ENV={:?} \
             ({} finding(s)); refusing to boot. See preceding log lines for paths.",
            env_mode,
            findings.len(),
        );
        std::process::exit(78);
    }
}

fn walk(v: &Value, path: &str, reg: &Registry, env_mode: EnvMode, out: &mut Vec<Finding>) {
    match v {
        Value::Object(m) => {
            for (k, v2) in m {
                walk(v2, &format!("{path}/{k}"), reg, env_mode, out);
            }
        }
        Value::Array(a) => {
            for (i, v2) in a.iter().enumerate() {
                walk(v2, &format!("{path}/{i}"), reg, env_mode, out);
            }
        }
        Value::String(s) => check_leaf(path, s, reg, env_mode, out),
        _ => {}
    }
}

fn is_secret_suffix(suffix: &str) -> bool {
    matches!(
        suffix,
        "password" | "secret" | "token" | "key" | "bearer" | "api_key" | "client_secret"
    ) || suffix.ends_with("_password")
        || suffix.ends_with("_secret")
        || suffix.ends_with("_token")
        || suffix.ends_with("_key")
}

fn check_leaf(path: &str, s: &str, reg: &Registry, env_mode: EnvMode, out: &mut Vec<Finding>) {
    let suffix = path.rsplit('/').next().unwrap_or("");
    if !is_secret_suffix(suffix) {
        return;
    }
    if s.is_empty() {
        // Empty + env-missing is handled by `check_env_rules`.
        return;
    }
    // Literal match — case-insensitive.
    if reg
        .banned_literal_values
        .iter()
        .any(|b| b.eq_ignore_ascii_case(s))
    {
        out.push(Finding {
            path: path.into(),
            kind: fatal_or_warn(env_mode),
            preview: redact(s),
            msg: "value matches banned-defaults registry".into(),
        });
    }
    // Substring match — case-sensitive (markers like FIXME are
    // usually upper-case; lowercase variants are deliberate).
    if reg.banned_substrings.iter().any(|b| s.contains(b)) {
        out.push(Finding {
            path: path.into(),
            kind: Kind::Fatal,
            preview: redact(s),
            msg: "value contains banned substring".into(),
        });
    }
    // Entropy check — only apply the `any_field_named_*_{suffix}`
    // rule shape to avoid false-positives on well-known short
    // placeholder values (which already tripped the literal check).
    for (rule_name, &min_bits) in &reg.min_entropy_bits_by_field {
        let matches_rule = rule_name
            .strip_prefix("any_field_named_*_")
            .map(|want_suffix| {
                suffix == want_suffix || suffix.ends_with(&format!("_{want_suffix}"))
            })
            .unwrap_or(false);
        if !matches_rule {
            continue;
        }
        let bits = shannon_bits(s);
        if bits < f64::from(min_bits) {
            out.push(Finding {
                path: path.into(),
                kind: fatal_or_warn(env_mode),
                preview: redact(s),
                msg: format!("entropy {bits:.0} bits < required {min_bits}"),
            });
            break;
        }
    }
}

fn check_env_rules(reg: &Registry, env_mode: EnvMode, out: &mut Vec<Finding>) {
    for combo in &reg.banned_env_combinations {
        if !combo.component.eq_ignore_ascii_case("CronManager") {
            continue;
        }
        let val = std::env::var(&combo.env).ok();
        // `missing_in_prod`: FATAL when the var is unset under a
        // strict env_mode. Empty counts as unset for this check.
        if let Some(sev) = &combo.missing_in_prod {
            let is_missing = val.as_deref().map(str::is_empty).unwrap_or(true);
            if is_missing && env_mode.is_strict() {
                out.push(Finding {
                    path: format!("$ENV/{}", combo.env),
                    kind: if sev.eq_ignore_ascii_case("FATAL") {
                        Kind::Fatal
                    } else {
                        Kind::Warn
                    },
                    preview: String::new(),
                    msg: format!(
                        "required env '{}' is unset under env_mode={env_mode:?}",
                        combo.env,
                    ),
                });
            }
        }
        // `banned_values_match`: check the env VALUE itself against
        // the literal-banned list. Catches
        // `CRONMANAGER_DB_PASSWORD=changeme` even when the value
        // is sourced entirely from env (not in the config tree).
        if let Some(list_name) = &combo.banned_values_match {
            if list_name == "banned_literal_values" {
                if let Some(v) = &val {
                    if !v.is_empty()
                        && reg
                            .banned_literal_values
                            .iter()
                            .any(|b| b.eq_ignore_ascii_case(v))
                    {
                        out.push(Finding {
                            path: format!("$ENV/{}", combo.env),
                            kind: fatal_or_warn(env_mode),
                            preview: redact(v),
                            msg: format!(
                                "env '{}' value matches banned-defaults registry",
                                combo.env,
                            ),
                        });
                    }
                }
            }
        }
        // `min_entropy_bits`: entropy gate on the env value.
        if let Some(min_bits) = combo.min_entropy_bits {
            if let Some(v) = &val {
                if !v.is_empty() {
                    let bits = shannon_bits(v);
                    if bits < f64::from(min_bits) {
                        out.push(Finding {
                            path: format!("$ENV/{}", combo.env),
                            kind: fatal_or_warn(env_mode),
                            preview: redact(v),
                            msg: format!(
                                "env '{}' entropy {bits:.0} bits < required {min_bits}",
                                combo.env,
                            ),
                        });
                    }
                }
            }
        }
    }
}

fn check_url_defaults(cfg_json: &Value, reg: &Registry, env_mode: EnvMode, out: &mut Vec<Finding>) {
    walk_urls(cfg_json, "", reg, env_mode, out);
}

fn walk_urls(v: &Value, path: &str, reg: &Registry, env_mode: EnvMode, out: &mut Vec<Finding>) {
    match v {
        Value::Object(m) => {
            for (k, v2) in m {
                walk_urls(v2, &format!("{path}/{k}"), reg, env_mode, out);
            }
        }
        Value::Array(a) => {
            for (i, v2) in a.iter().enumerate() {
                walk_urls(v2, &format!("{path}/{i}"), reg, env_mode, out);
            }
        }
        Value::String(s) => {
            // Only check URL-ish fields to avoid false positives on
            // arbitrary strings that happen to contain `localhost`.
            let suffix = path.rsplit('/').next().unwrap_or("");
            let looks_urlish = suffix.ends_with("url")
                || suffix.ends_with("_url")
                || suffix == "endpoint"
                || suffix.ends_with("_endpoint");
            if !looks_urlish {
                return;
            }
            for banned in &reg.banned_url_defaults {
                if s.contains(banned) {
                    out.push(Finding {
                        path: path.into(),
                        kind: match env_mode {
                            EnvMode::Prod => Kind::Fatal,
                            EnvMode::Staging | EnvMode::Dev => Kind::Warn,
                        },
                        preview: s.chars().take(80).collect(),
                        msg: format!("URL contains banned default '{banned}'"),
                    });
                    break;
                }
            }
        }
        _ => {}
    }
}

fn fatal_or_warn(env_mode: EnvMode) -> Kind {
    match env_mode {
        EnvMode::Dev => Kind::Warn,
        EnvMode::Staging | EnvMode::Prod => Kind::Fatal,
    }
}

fn redact(s: &str) -> String {
    if s.len() <= 4 {
        "[REDACTED]".into()
    } else {
        format!("{}***{}", &s[..2], &s[s.len() - 2..])
    }
}

fn shannon_bits(s: &str) -> f64 {
    let n = s.len() as f64;
    if n == 0.0 {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
    }
    let mut h = 0.0;
    for c in counts.iter().filter(|&&x| x > 0) {
        let p = (*c as f64) / n;
        h -= p * p.log2();
    }
    h * n
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    // Tests that mutate CRONMANAGER_DB_PASSWORD share process state;
    // cargo runs them on multiple threads by default. Serialise them
    // via a module-level mutex so a parallel neighbour can't yank
    // the var out from under us between the `set_var` and the `run`.
    // Only the three env-mutating tests need this — other tests pass
    // a config JSON directly and never read process env.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn without_db_pw() {
        std::env::remove_var("CRONMANAGER_DB_PASSWORD");
    }

    #[test]
    fn env_mode_from_string_safety_default_is_prod() {
        assert_eq!(EnvMode::from_env_string(""), EnvMode::Prod);
        assert_eq!(EnvMode::from_env_string("whatever"), EnvMode::Prod);
        assert_eq!(EnvMode::from_env_string("DEV"), EnvMode::Dev);
        assert_eq!(EnvMode::from_env_string("local"), EnvMode::Dev);
        assert_eq!(EnvMode::from_env_string("staging"), EnvMode::Staging);
        assert_eq!(EnvMode::from_env_string("prod"), EnvMode::Prod);
    }

    #[test]
    fn registry_parses() {
        let reg: Registry = serde_json::from_str(BANNED_DEFAULTS_JSON).unwrap();
        assert!(!reg.banned_literal_values.is_empty());
        assert!(reg
            .banned_env_combinations
            .iter()
            .any(|c| c.component == "CronManager"));
    }

    #[test]
    fn empty_config_under_prod_requires_db_pw() {
        let _g = ENV_LOCK.lock().unwrap();
        without_db_pw();
        let cfg = json!({});
        let findings = run(&cfg, EnvMode::Prod);
        assert!(
            findings
                .iter()
                .any(|f| f.path == "$ENV/CRONMANAGER_DB_PASSWORD" && matches!(f.kind, Kind::Fatal)),
            "expected FATAL on missing CRONMANAGER_DB_PASSWORD under prod, got: {findings:?}",
        );
    }

    #[test]
    fn empty_config_under_dev_only_warns() {
        let _g = ENV_LOCK.lock().unwrap();
        without_db_pw();
        let cfg = json!({});
        let findings = run(&cfg, EnvMode::Dev);
        // In dev, missing CRONMANAGER_DB_PASSWORD doesn't raise at
        // all (the "missing_in_prod" rule is scoped to strict envs).
        assert!(
            !findings
                .iter()
                .any(|f| f.path == "$ENV/CRONMANAGER_DB_PASSWORD"),
            "dev shouldn't flag missing CRONMANAGER_DB_PASSWORD, got: {findings:?}",
        );
    }

    #[test]
    fn env_value_in_banned_literals_is_fatal_under_prod() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("CRONMANAGER_DB_PASSWORD", "cronmanager_password");
        let cfg = json!({});
        let findings = run(&cfg, EnvMode::Prod);
        assert!(
            findings
                .iter()
                .any(|f| f.path == "$ENV/CRONMANAGER_DB_PASSWORD"
                    && matches!(f.kind, Kind::Fatal)
                    && f.msg.contains("banned-defaults registry")),
            "expected FATAL on CRONMANAGER_DB_PASSWORD=cronmanager_password, got: {findings:?}",
        );
        std::env::remove_var("CRONMANAGER_DB_PASSWORD");
    }

    #[test]
    fn env_value_in_banned_literals_is_warn_under_dev() {
        let _g = ENV_LOCK.lock().unwrap();
        std::env::set_var("CRONMANAGER_DB_PASSWORD", "changeme");
        let cfg = json!({});
        let findings = run(&cfg, EnvMode::Dev);
        assert!(
            findings
                .iter()
                .any(|f| f.path == "$ENV/CRONMANAGER_DB_PASSWORD" && matches!(f.kind, Kind::Warn)),
            "expected WARN under dev, got: {findings:?}",
        );
        std::env::remove_var("CRONMANAGER_DB_PASSWORD");
    }

    #[test]
    fn config_leaf_with_banned_literal_flagged() {
        let _g = ENV_LOCK.lock().unwrap();
        without_db_pw();
        let cfg = json!({
            "database": { "password": "changeme" },
        });
        let findings = run(&cfg, EnvMode::Prod);
        assert!(
            findings
                .iter()
                .any(|f| f.path.ends_with("/password") && matches!(f.kind, Kind::Fatal)),
            "expected FATAL on /database/password=changeme, got: {findings:?}",
        );
    }

    #[test]
    fn config_leaf_with_fixme_substring_flagged() {
        let _g = ENV_LOCK.lock().unwrap();
        without_db_pw();
        let cfg = json!({
            "admin": { "token": "some-token-FIXME" },
        });
        let findings = run(&cfg, EnvMode::Prod);
        assert!(
            findings
                .iter()
                .any(|f| f.path.ends_with("/token") && f.msg.contains("banned substring")),
            "expected substring hit on FIXME, got: {findings:?}",
        );
    }

    #[test]
    fn non_secret_suffix_is_not_checked() {
        // A field called `description` or `url` must never be
        // checked against the credential rules — those are the
        // user's prose. URLs ARE checked by the URL walker but
        // against a different list.
        let cfg = json!({
            "description": "changeme",
            "note": "this project is secret"
        });
        let findings = run(&cfg, EnvMode::Prod);
        for f in &findings {
            assert!(
                !f.path.ends_with("/description") && !f.path.ends_with("/note"),
                "non-secret field was flagged: {f:?}",
            );
        }
    }

    #[test]
    fn url_endpoint_with_banned_default_is_fatal_under_prod() {
        let _g = ENV_LOCK.lock().unwrap();
        without_db_pw();
        std::env::set_var(
            "CRONMANAGER_DB_PASSWORD",
            "ActualProdPassword_X7qZ2vN!pL5aB",
        );
        let cfg = json!({
            "upstream": { "url": "https://httpbin.org/get" }
        });
        let findings = run(&cfg, EnvMode::Prod);
        assert!(
            findings
                .iter()
                .any(|f| f.path.ends_with("/url") && matches!(f.kind, Kind::Fatal)),
            "expected FATAL on httpbin.org URL under prod, got: {findings:?}",
        );
        std::env::remove_var("CRONMANAGER_DB_PASSWORD");
    }

    #[test]
    fn url_endpoint_in_dev_is_warn() {
        let cfg = json!({
            "upstream": { "url": "http://localhost:8080/health" }
        });
        let findings = run(&cfg, EnvMode::Dev);
        assert!(
            findings
                .iter()
                .any(|f| f.path.ends_with("/url") && matches!(f.kind, Kind::Warn)),
            "expected WARN on localhost URL under dev, got: {findings:?}",
        );
    }

    #[test]
    fn redact_preserves_short_prefix_suffix() {
        assert_eq!(redact("abc"), "[REDACTED]");
        assert_eq!(redact("abcdef"), "ab***ef");
        // Preview must never reveal the full secret.
        let masked = redact("super-secret-value-123");
        assert!(!masked.contains("super-secret"));
        assert!(masked.starts_with("su") && masked.ends_with("23"));
    }
}
