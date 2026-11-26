//! DSL types shared by loader + scheduler + executors.
//!
//! Wire shape: see book/src/configuration.md §"YAML job file
//! shape". Every JVM DSL field has a Rust equivalent here.

use crate::error::CronManagerError;
use serde::Serialize;
use std::time::Duration;

pub mod loader;

/// Fully-qualified job identity. `(group, name)` matches the
/// JVM CronManager's Quartz-style key. Group is derived from the
/// file's path relative to `dsl_path`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct JobKey {
    pub group: String,
    pub name: String,
}

impl JobKey {
    /// Infallible constructor — used by unit tests and by code
    /// paths where the group / name have ALREADY been validated by
    /// [`JobKey::validated`]. Prefer [`JobKey::validated`] for any
    /// value flowing in from a DSL file, HTTP request path
    /// segment, or other external source.
    ///
    /// Kept infallible because every call site in the scheduler /
    /// executor / router already receives values that were checked
    /// at the load boundary; propagating a Result through those
    /// paths would be noise.
    pub fn new(group: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            group: group.into(),
            name: name.into(),
        }
    }

    /// Validating constructor — rejects group / name values that
    /// don't match `^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$`. Called at
    /// DSL load time (per-job record) and by the `/execute`,
    /// `/stop`, `/reload/{group}` admin paths before the string
    /// hits the scheduler map lookup.
    ///
    /// D2-JobName-1: the JVM accepted any string including
    /// `../../../etc/passwd`, `job\r\nX-Injected: evil`, and NUL
    /// bytes. On its own that only corrupted log lines, but once
    /// the group name is derived from a file path and used to
    /// derive filesystem-adjacent identifiers, a job named
    /// `../secret` is a directory-traversal primitive at any
    /// future caller that joins it onto a path. Fail at the
    /// boundary.
    pub fn validated(
        group: impl Into<String>,
        name: impl Into<String>,
        source_path: &str,
    ) -> Result<Self, CronManagerError> {
        let group = group.into();
        let name = name.into();
        validate_identifier("group", &group, source_path)?;
        validate_identifier("name", &name, source_path)?;
        Ok(Self { group, name })
    }
}

/// Validate a single identifier (group or job name) against the
/// `^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$` rule. The first character
/// must be alnum or `_` (no dash — defends against `--help` style
/// argv confusion if the name ever flows into argv); every
/// subsequent char may additionally be `-`; max length 64.
fn validate_identifier(
    which: &'static str,
    value: &str,
    source_path: &str,
) -> Result<(), CronManagerError> {
    if value.is_empty() {
        return Err(CronManagerError::InvalidJobDefinition {
            source_path: source_path.to_string(),
            reason: format!("empty {which}; must match ^[a-zA-Z0-9_][a-zA-Z0-9_-]{{0,63}}$"),
        });
    }
    if value.len() > 64 {
        return Err(CronManagerError::InvalidJobDefinition {
            source_path: source_path.to_string(),
            reason: format!(
                "{which} '{value}' is {} bytes; max 64 (must match ^[a-zA-Z0-9_][a-zA-Z0-9_-]{{0,63}}$)",
                value.len(),
            ),
        });
    }
    let mut chars = value.chars();
    let first = chars.next().expect("non-empty checked above");
    if !(first.is_ascii_alphanumeric() || first == '_') {
        return Err(CronManagerError::InvalidJobDefinition {
            source_path: source_path.to_string(),
            reason: format!(
                "{which} '{value}' first char '{first}' is not [a-zA-Z0-9_] \
                 (must match ^[a-zA-Z0-9_][a-zA-Z0-9_-]{{0,63}}$)"
            ),
        });
    }
    for c in chars {
        if !(c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err(CronManagerError::InvalidJobDefinition {
                source_path: source_path.to_string(),
                reason: format!(
                    "{which} '{value}' contains disallowed char '{c}' \
                     (must match ^[a-zA-Z0-9_][a-zA-Z0-9_-]{{0,63}}$)"
                ),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod key_tests {
    use super::*;

    #[test]
    fn job_key_validated_accepts_normal_names() {
        for (g, n) in [
            ("ops", "nightly-backup"),
            ("http", "hc"),
            ("_internal", "job1"),
            ("A", "B"),
            ("a1-b2_c3", "x_y-z"),
        ] {
            JobKey::validated(g, n, "<test>").unwrap_or_else(|e| {
                panic!("expected '{g}' / '{n}' to validate, got: {e}")
            });
        }
    }

    #[test]
    fn job_key_validated_rejects_path_traversal() {
        // The task's canonical pentest input.
        let err = JobKey::validated("../etc/passwd", "name", "<test>").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("first char '.'") || msg.contains("disallowed"),
            "err was: {msg}",
        );

        let err = JobKey::validated("ok", "../../../etc/passwd", "<test>").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("first char '.'") || msg.contains("disallowed"),
            "err was: {msg}",
        );
    }

    #[test]
    fn job_key_validated_rejects_control_and_special_chars() {
        for bad in [
            "name with space",
            "name\r\ninject",
            "name\0nul",
            "name/slash",
            "name\\backslash",
            "name;cmd",
            "name|pipe",
            "name$env",
            "name`backtick`",
            "name#hash",
            "ümlaut",
            "", // empty
        ] {
            let err = JobKey::validated("g", bad, "<test>").unwrap_err();
            assert!(
                err.to_string().contains("name")
                    || err.to_string().contains("empty"),
                "bad name '{bad}' should be rejected, got: {err}"
            );
        }
    }

    #[test]
    fn job_key_validated_rejects_leading_dash() {
        // Belt-and-braces: a job named `--help` flowing into an argv
        // position is bad news. The first-char rule bans leading `-`.
        let err = JobKey::validated("g", "--help", "<test>").unwrap_err();
        assert!(err.to_string().contains("first char '-'"), "err: {err}");
    }

    #[test]
    fn job_key_validated_rejects_oversize_name() {
        let huge = "a".repeat(65);
        let err = JobKey::validated("g", &huge, "<test>").unwrap_err();
        assert!(err.to_string().contains("max 64"), "err: {err}");
    }

    #[test]
    fn job_key_validated_rejects_null_bytes() {
        let err = JobKey::validated("g", "name\0nul", "<test>").unwrap_err();
        assert!(err.to_string().contains("disallowed"), "err: {err}");
    }
}

/// Two firing modes: a Quartz-style cron expression, or "manual
/// only". The JVM version accepted the literals `off` and
/// `false` (both bool and string) for manual mode; the loader
/// normalises all four onto `Trigger::Manual`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// The raw expression, retained so `/jobs` can display it
    /// unmodified. Validation happened at load time.
    Cron(String),
    Manual,
}

/// Optional wall-clock window. Both bounds are Unix epoch
/// millis, matching the JVM DSL's `startDate`/`endDate` fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimeWindow {
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
}

impl TimeWindow {
    pub fn allows(&self, now_ms: i64) -> bool {
        if let Some(s) = self.start_ms {
            if now_ms < s {
                return false;
            }
        }
        if let Some(e) = self.end_ms {
            if now_ms > e {
                return false;
            }
        }
        true
    }
}

/// Retry policy per-attempt. `count` is the number of retries
/// AFTER the first attempt — total attempts = `count + 1`.
/// Matches JVM `HttpHelper.doRequestWithRetry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    pub count: u32,
    pub delay: Duration,
    pub ignore_failures: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            count: 0,
            delay: Duration::from_millis(1000),
            ignore_failures: false,
        }
    }
}

/// One extra request header on an HTTP job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHeader {
    pub name: String,
    pub source: HeaderSource,
}

/// Where a header value comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderSource {
    /// Literal value from the DSL (`headers:`). Not for secrets.
    Literal(String),
    /// Name of an environment variable read at fire time (`headerEnvs:`).
    /// The value is never stored, logged or persisted.
    Env(String),
}

/// The two job kinds CronManager knows about. Every other
/// dimension (schedule, window, retry) is shared via `JobSpec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobKind {
    Http {
        method: String,
        url: String,
        /// Extra request headers, in YAML order of `headers` then
        /// `headerEnvs`. Secrets never live here: an `Env` source
        /// holds only the env-var NAME and is resolved at fire time.
        headers: Vec<HttpHeader>,
    },
    Exec {
        /// Executable + arguments as an argv vector. The DSL
        /// loader accepts EITHER a whitespace-tokenised string
        /// (JVM-parity form: `command: /bin/foo --flag`) OR an
        /// explicit list (`command: ['/bin/sh', '-c', 'sleep 30']`
        /// — h2ck.me FN7/FN8). Both are normalised to argv here.
        /// The shell executor never invokes a shell interpreter;
        /// operators who need shell semantics use the list form
        /// with an explicit `sh -c` prefix.
        argv: Vec<String>,
        allowed_envs: Vec<String>,
    },
}

impl JobKind {
    /// Space-join the argv for display / logging. Preserves the
    /// human-readable view emitted before the list-form landed.
    /// Not a valid shell command — use argv directly for exec.
    pub fn exec_command_display(&self) -> Option<String> {
        match self {
            JobKind::Exec { argv, .. } => Some(argv.join(" ")),
            _ => None,
        }
    }

    pub fn type_label(&self) -> &'static str {
        match self {
            JobKind::Http { .. } => "http",
            JobKind::Exec { .. } => "exec",
        }
    }
}

/// One scheduled unit of work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSpec {
    pub key: JobKey,
    pub trigger: Trigger,
    pub window: TimeWindow,
    pub retry: RetryPolicy,
    pub kind: JobKind,
}

/// Path from which this job was loaded — retained for error
/// messages and log lines. Not part of `JobSpec` equality.
#[derive(Debug, Clone)]
pub struct LoadedJob {
    pub spec: JobSpec,
    pub source_path: std::path::PathBuf,
}
