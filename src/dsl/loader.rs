//! DSL loader — walks `dsl_path`, parses every `.yaml`/`.yml`
//! file, validates each job's cron expression, produces a list
//! of `LoadedJob`s.
//!
//! Group name derivation matches JVM CronManager:
//! `DSL/samples/http/health-check.yaml` under `dsl_path = DSL`
//! → group `samples-http-health-check`.

use crate::dsl::{
    HeaderSource, HttpHeader, JobKey, JobKind, JobSpec, LoadedJob, RetryPolicy, TimeWindow, Trigger,
};
use crate::env_safety::DevFixtureAction;
use crate::error::CronManagerError;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

/// Per-load hardening knobs. Callers construct one of these from
/// `SecurityConfig` and pass it through — putting the caps on the
/// signature keeps the loader deterministic and unit-testable.
#[derive(Debug, Clone, Copy)]
pub struct LoadPolicy {
    pub max_file_bytes: u64,
    pub max_retry_count: u32,
    pub min_cron_interval_secs: i64,
    pub block_private_networks: bool,
    /// What to do when a file path matches
    /// [`crate::env_safety::dev_fixture_pattern`]. Set by main.rs
    /// from the detected environment + the
    /// `security.allow_dev_fixture_dsls` opt-out flag.
    pub dev_fixture_action: DevFixtureAction,
    /// YAML billion-laughs defence: max anchor DEFINITIONS (`&name`)
    /// per file before refusing to parse.
    pub max_anchors_per_file: usize,
    /// YAML billion-laughs defence: max alias-chain depth.
    pub max_anchor_depth: usize,
}

impl LoadPolicy {
    /// Test/legacy default — high enough to be transparent to the
    /// existing test corpus. Production callers should build via
    /// `SecurityConfig` in main.rs / the /reload handler.
    pub fn permissive() -> Self {
        Self {
            max_file_bytes: 8 * 1024 * 1024,
            max_retry_count: u32::MAX,
            min_cron_interval_secs: 0,
            block_private_networks: false,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        }
    }
}

/// Sync legacy entry point — kept because a handful of unit tests
/// call it directly. Uses [`LoadPolicy::permissive`] and does NOT
/// enforce the runtime hardening knobs. Production code paths
/// (main.rs, the /reload handler) should always go through
/// [`load_all_bounded`].
pub fn load_all(root: &Path) -> Result<Vec<LoadedJob>, CronManagerError> {
    load_all_with_policy(root, &LoadPolicy::permissive())
}

/// Bounded load: applies per-file size cap, retry cap, cron freq
/// WARN, and SSRF pre-flight on every HTTP job URL. Wraps the
/// whole traversal in a wall-clock timeout so a pathological YAML
/// parser bug (or a very deep directory) can't pin the runtime.
///
/// The load itself is I/O-heavy and synchronous under the hood —
/// we hand it to `spawn_blocking` so the timeout is a real
/// wall-clock bound, not a courtesy await point.
///
/// Signature carries the full `LoadPolicy` field set as positional
/// args because every production caller builds the policy from
/// `SecurityConfig` at the call site. Clippy's `too_many_arguments`
/// is suppressed here; refactoring to pass a `LoadPolicy` directly
/// would touch every integration test.
#[allow(clippy::too_many_arguments)]
pub async fn load_all_bounded(
    root: &Path,
    max_file_bytes: u64,
    load_timeout: Duration,
    max_retry_count: u32,
    min_cron_interval_secs: i64,
    block_private_networks: bool,
    dev_fixture_action: DevFixtureAction,
    max_anchors_per_file: usize,
    max_anchor_depth: usize,
) -> Result<Vec<LoadedJob>, CronManagerError> {
    let policy = LoadPolicy {
        max_file_bytes,
        max_retry_count,
        min_cron_interval_secs,
        block_private_networks,
        dev_fixture_action,
        max_anchors_per_file,
        max_anchor_depth,
    };
    let root = root.to_path_buf();
    let handle = tokio::task::spawn_blocking(move || load_all_with_policy(&root, &policy));
    match tokio::time::timeout(load_timeout, handle).await {
        Ok(join_result) => join_result
            .map_err(|e| CronManagerError::Internal(format!("dsl load task panicked: {e}")))?,
        Err(_) => Err(CronManagerError::Internal(format!(
            "dsl load exceeded {}s wall clock — investigate DSL file sizes / anchor use",
            load_timeout.as_secs()
        ))),
    }
}

/// Shared traversal. Every caller flows through here so the
/// hardening rules are enforced exactly once and identically.
///
/// **Per-file skip-and-warn (h2ck.me RUNTIME-FINDINGS v1 FN2)** —
/// a single malformed DSL file no longer aborts the entire boot.
/// The bad file is logged at ERROR (with the specific reason) and
/// the walk continues; the rest of the tree loads normally.
/// Rationale: an operator adding a new job with a typo should not
/// stop every other scheduled job in the fleet from firing.
/// Directory-walk errors (`read_dir`) remain fatal — those signal
/// a broken filesystem posture, not a per-file typo.
pub fn load_all_with_policy(
    root: &Path,
    policy: &LoadPolicy,
) -> Result<Vec<LoadedJob>, CronManagerError> {
    let mut out = Vec::new();
    if !root.exists() {
        tracing::warn!(
            "dsl_path {} does not exist; no jobs will be loaded",
            root.display()
        );
        return Ok(out);
    }
    let mut yaml_files_seen: usize = 0;
    let mut files_failed: usize = 0;
    walk(
        root,
        root,
        policy,
        &mut out,
        &mut yaml_files_seen,
        &mut files_failed,
    )?;
    if files_failed > 0 {
        tracing::warn!(
            files_failed,
            files_seen = yaml_files_seen,
            "dsl: {}/{} file(s) failed to load — see preceding ERROR lines. Other files loaded successfully; scheduler continues.",
            files_failed,
            yaml_files_seen,
        );
    }
    if yaml_files_seen > 0 && out.is_empty() {
        tracing::warn!(
            "dsl: no jobs loaded — every DSL file under {} failed to parse. Scheduler has 0 jobs registered.",
            root.display(),
        );
    }
    tracing::info!("loaded {} job(s) from {}", out.len(), root.display());
    Ok(out)
}

fn walk(
    root: &Path,
    current: &Path,
    policy: &LoadPolicy,
    out: &mut Vec<LoadedJob>,
    yaml_files_seen: &mut usize,
    files_failed: &mut usize,
) -> Result<(), CronManagerError> {
    let entries = std::fs::read_dir(current)?;
    // Sort for deterministic load order — same DSL directory
    // always produces the same job list, which matters for
    // logging + fixture stability in tests.
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            walk(root, &path, policy, out, yaml_files_seen, files_failed)?;
        } else if is_yaml(&path) {
            *yaml_files_seen += 1;
            // FLEET-STRONGHOLDS §11.3 — dev-fixture DSL gate.
            // Applied per-file BEFORE the parse attempt so a
            // malformed dev-fixture in prod still refuses (rather
            // than skip-and-warning per FN2). The
            // `Refuse` branch bubbles a fatal error out of the
            // walk — it is a security-posture violation, not an
            // authoring bug.
            if let Some(pattern) =
                crate::env_safety::dev_fixture_pattern(&path.display().to_string())
            {
                match policy.dev_fixture_action {
                    DevFixtureAction::Ignore => {}
                    DevFixtureAction::Warn => {
                        tracing::warn!(
                            source_path = %path.display(),
                            pattern,
                            "dsl: loading dev-fixture DSL (dev env or explicit opt-out permitted)",
                        );
                    }
                    DevFixtureAction::Refuse => {
                        return Err(CronManagerError::InvalidJobDefinition {
                            source_path: path.display().to_string(),
                            reason: format!(
                                "REFUSING TO LOAD dev-fixture DSL in non-dev environment: matched pattern '{pattern}'. \
                                 Remove the file from the prod build, OR set APP_ENV=dev, OR set security.allow_dev_fixture_dsls=true to explicitly permit dev-fixture DSLs in this environment (WARN at boot)."
                            ),
                        });
                    }
                }
            }
            match load_file_with_policy(root, &path, policy) {
                Ok(loaded) => out.extend(loaded),
                Err(err) => {
                    *files_failed += 1;
                    tracing::error!(
                        source_path = %path.display(),
                        error = %err,
                        "dsl: skipping file due to load error; other files continue to load",
                    );
                }
            }
        }
    }
    Ok(())
}

/// Parse one YAML file into zero or more `LoadedJob`s. The file
/// is a top-level mapping from job name to job definition.
/// Legacy entry point — uses the permissive default policy.
pub fn load_file(root: &Path, file: &Path) -> Result<Vec<LoadedJob>, CronManagerError> {
    load_file_with_policy(root, file, &LoadPolicy::permissive())
}

/// Bounded per-file load. Enforces the file-size cap BEFORE
/// reading the body into memory so a 100 MiB YAML bomb never
/// reaches the parser.
pub fn load_file_with_policy(
    root: &Path,
    file: &Path,
    policy: &LoadPolicy,
) -> Result<Vec<LoadedJob>, CronManagerError> {
    tracing::info!("dsl: loading {}", file.display());
    let meta = std::fs::metadata(file)?;
    if meta.len() > policy.max_file_bytes {
        return Err(CronManagerError::InvalidJobDefinition {
            source_path: file.display().to_string(),
            reason: format!(
                "DSL file size {} bytes exceeds security.max_dsl_file_bytes cap {} — a YAML anchor bomb can amplify well past this in the parser; refuse to load",
                meta.len(),
                policy.max_file_bytes,
            ),
        });
    }
    let body = std::fs::read_to_string(file)?;
    // D1-YAML-1: billion-laughs defence. A canonical billion-laughs
    // YAML is ~100 bytes — the per-file size cap never fires.
    // Pre-scan the raw text for anchor density + alias-chain depth
    // and refuse the file BEFORE handing it to the parser.
    check_yaml_anchor_caps(&body, file, policy)?;
    let raw: BTreeMap<String, RawJob> =
        serde_yaml_ng::from_str(&body).map_err(|e| CronManagerError::YamlParse {
            path: file.display().to_string(),
            source: e,
        })?;
    let group = group_from_path(root, file);
    let mut out = Vec::with_capacity(raw.len());
    for (name, raw_job) in raw {
        // D2-JobName-1: reject group + name values that don't
        // match ^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$. Blocks
        // `../etc/passwd`, CRLF, NUL, shell meta, leading dash
        // (argv confusion), unicode, and oversize names at the
        // load boundary. Failures here flow through the normal
        // FN2 skip-and-warn path.
        let key = JobKey::validated(group.clone(), name, &file.display().to_string())?;
        let spec = raw_job.into_spec(key, file, policy)?;
        out.push(LoadedJob {
            spec,
            source_path: file.to_path_buf(),
        });
    }
    tracing::info!("dsl: group {} → {} job(s)", group, out.len());
    Ok(out)
}

/// D1-YAML-1 — YAML billion-laughs pre-parse guard.
///
/// The canonical attack is a sub-200-byte YAML that defines a few
/// anchors and references them recursively, so the parser expands
/// the document into gigabytes of in-memory nodes. The per-file
/// byte cap doesn't help (the attack file is tiny); we need to
/// refuse the file BEFORE the parser touches it.
///
/// Heuristic: scan the raw text for anchor definitions (`&name`)
/// and alias references (`*name`) outside of string literals. If
/// definitions exceed `max_anchors_per_file`, refuse. If any alias
/// is nested inside a mapping/sequence value that itself contains
/// aliases deeper than `max_anchor_depth`, refuse.
///
/// The depth check is a conservative over-estimate — it counts
/// alias occurrences per logical nesting level (indent) and flags
/// a file where any level has more than `max_anchor_depth` aliases
/// per nested level. This is coarser than a real parse-time tree
/// walk but completes in O(n) without touching the parser, which
/// is the point: no code path can OOM before the check completes.
fn check_yaml_anchor_caps(
    body: &str,
    file: &Path,
    policy: &LoadPolicy,
) -> Result<(), CronManagerError> {
    let mut anchors: usize = 0;
    let mut aliases: usize = 0;
    let mut max_aliases_on_any_line: usize = 0;
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    for line in body.lines() {
        // Trim off any trailing `#` comment (outside strings) —
        // operators sometimes write `# &foo` as a note.
        let mut line_aliases: usize = 0;
        let mut chars = line.chars().peekable();
        let mut col = 0usize;
        let bytes = line.as_bytes();
        while let Some(c) = chars.next() {
            // Track quote state so `"foo & bar"` never counts.
            match c {
                '\'' if !in_double_quote => in_single_quote = !in_single_quote,
                '"' if !in_single_quote => in_double_quote = !in_double_quote,
                '#' if !in_single_quote && !in_double_quote => break, // comment to EOL
                '&' if !in_single_quote && !in_double_quote => {
                    // Must be followed by a YAML name character (not a
                    // literal `&amp;` inside a string, caught by quote
                    // state above, but belt-and-braces).
                    if let Some(&next) = chars.peek() {
                        if next.is_ascii_alphanumeric() || next == '_' || next == '-' {
                            // Also require preceding whitespace, start of
                            // line, or `:`/`-` sigil — sidesteps
                            // `k&v` inside a plain scalar.
                            let preceded_by_sigil = col == 0
                                || matches!(
                                    bytes.get(col.saturating_sub(1)).copied(),
                                    Some(b' ')
                                        | Some(b'\t')
                                        | Some(b':')
                                        | Some(b'-')
                                        | Some(b'[')
                                        | Some(b'{')
                                        | Some(b',')
                                );
                            if preceded_by_sigil {
                                anchors = anchors.saturating_add(1);
                            }
                        }
                    }
                }
                '*' if !in_single_quote && !in_double_quote => {
                    if let Some(&next) = chars.peek() {
                        if next.is_ascii_alphanumeric() || next == '_' || next == '-' {
                            let preceded_by_sigil = col == 0
                                || matches!(
                                    bytes.get(col.saturating_sub(1)).copied(),
                                    Some(b' ')
                                        | Some(b'\t')
                                        | Some(b':')
                                        | Some(b'-')
                                        | Some(b'[')
                                        | Some(b'{')
                                        | Some(b',')
                                );
                            if preceded_by_sigil {
                                aliases = aliases.saturating_add(1);
                                line_aliases = line_aliases.saturating_add(1);
                            }
                        }
                    }
                }
                _ => {}
            }
            col += c.len_utf8();
        }
        if line_aliases > max_aliases_on_any_line {
            max_aliases_on_any_line = line_aliases;
        }
        // A real YAML file uses balanced quotes line-by-line; the
        // billion-laughs payloads famously do too. If a quote
        // straddles a line boundary we conservatively reset — worse
        // to over-refuse a malformed file than to under-count.
        if in_single_quote || in_double_quote {
            in_single_quote = false;
            in_double_quote = false;
        }
    }
    if anchors > policy.max_anchors_per_file {
        return Err(CronManagerError::InvalidJobDefinition {
            source_path: file.display().to_string(),
            reason: format!(
                "DSL file defines {anchors} YAML anchors (&name) which exceeds \
                 security.max_anchors_per_file cap {} — refusing to parse (billion-laughs guard)",
                policy.max_anchors_per_file,
            ),
        });
    }
    // A single line referencing more than `max_anchor_depth` aliases
    // is the amplifier signature (`lol2: [*lol1, *lol1, *lol1, *lol1, ...]`).
    if max_aliases_on_any_line > policy.max_anchor_depth {
        return Err(CronManagerError::InvalidJobDefinition {
            source_path: file.display().to_string(),
            reason: format!(
                "DSL file contains a line with {max_aliases_on_any_line} YAML aliases (*name) \
                 which exceeds security.max_anchor_depth cap {} — refusing to parse (billion-laughs guard)",
                policy.max_anchor_depth,
            ),
        });
    }
    // Aggregate signal: a file with N anchors AND >=N aliases is
    // almost always an amplifier. The per-line check above catches
    // the canonical shape; this is the belt-and-braces net for
    // vertically-spread payloads.
    if anchors > 0 && aliases > policy.max_anchors_per_file * policy.max_anchor_depth {
        return Err(CronManagerError::InvalidJobDefinition {
            source_path: file.display().to_string(),
            reason: format!(
                "DSL file contains {anchors} anchor(s) and {aliases} alias(es), \
                 total alias count exceeds max_anchors_per_file * max_anchor_depth \
                 — refusing to parse (billion-laughs guard)",
            ),
        });
    }
    Ok(())
}

/// Derive the group name from the file path. Matches JVM
/// `JobReaderService.pathToGroupName`.
pub fn group_from_path(root: &Path, file: &Path) -> String {
    let rel = file.strip_prefix(root).unwrap_or(file);
    let mut s = rel.with_extension("").to_string_lossy().into_owned();
    // Normalize both separators (Windows tolerance) and collapse
    // any accidental leading slash.
    s = s.replace(['\\', '/'], "-");
    s.trim_matches('-').to_string()
}

fn is_yaml(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("yaml") | Some("yml")
    )
}

/// YAML value shape as-loaded. The `#[serde(untagged)]` on
/// `RawTrigger` accepts both `trigger: "0 * * * * ?"` (string)
/// and `trigger: false` (bool). YAML 1.2 treats `off`/`no`/`yes`/`on`
/// as strings, not booleans; we normalise the strings too.
///
/// `deny_unknown_fields` hardens the JVM's silent-drop behaviour.
/// A typo like `retryCoun: 3` — silently ignored on JVM — is a
/// hard load error here.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJob {
    trigger: RawTrigger,
    #[serde(rename = "type")]
    ty: String,

    #[serde(default, rename = "startDate")]
    start_date: Option<i64>,
    #[serde(default, rename = "endDate")]
    end_date: Option<i64>,

    #[serde(default, rename = "retryCount")]
    retry_count: Option<u32>,
    #[serde(default, rename = "retryDelay")]
    retry_delay_ms: Option<u64>,
    #[serde(default, rename = "ignoreFailures")]
    ignore_failures: Option<bool>,

    // HTTP fields
    method: Option<String>,
    url: Option<String>,
    /// Literal extra request headers (not for secrets).
    headers: Option<std::collections::BTreeMap<String, String>>,
    /// Header name -> env-var NAME holding the value (for secrets such as
    /// service tokens). Mirrors `security.per_group_token_envs`: values
    /// are env-var names, not raw secrets.
    #[serde(default, rename = "headerEnvs")]
    header_envs: Option<std::collections::BTreeMap<String, String>>,

    // Shell fields. `command:` accepts EITHER a whitespace-
    // tokenised string (JVM parity) OR an explicit YAML list
    // (h2ck.me FN7/FN8). Both normalise to argv at load time.
    command: Option<RawCommand>,
    #[serde(default, rename = "allowedEnvs")]
    allowed_envs: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawTrigger {
    Bool(bool),
    Str(String),
}

/// `command:` field shape. The string form is whitespace-
/// tokenised (JVM `Runtime.exec(String)` parity — no shell
/// interpretation, no quoting). The list form is passed through
/// verbatim as argv, so an operator who genuinely needs shell
/// semantics writes `command: ['/bin/sh', '-c', 'sleep 30']`.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawCommand {
    String(String),
    List(Vec<String>),
}

impl RawCommand {
    /// Normalise both forms to argv. Empty inputs (empty string,
    /// whitespace-only string, empty list) are rejected — those
    /// are almost certainly authoring bugs.
    fn into_argv(self, key: &JobKey, source: &Path) -> Result<Vec<String>, CronManagerError> {
        let argv: Vec<String> = match self {
            RawCommand::String(s) => s.split_whitespace().map(str::to_string).collect(),
            RawCommand::List(v) => v,
        };
        if argv.is_empty() || argv[0].is_empty() {
            return Err(CronManagerError::InvalidJobDefinition {
                source_path: source.display().to_string(),
                reason: format!(
                    "job '{}' has type: exec but the command field is empty; specify at least the program name",
                    key.name
                ),
            });
        }
        Ok(argv)
    }
}

impl RawJob {
    fn into_spec(
        self,
        key: JobKey,
        source: &Path,
        policy: &LoadPolicy,
    ) -> Result<JobSpec, CronManagerError> {
        let trigger = normalise_trigger(&self.trigger, source)?;
        // Validate cron at load time so a typo becomes a startup
        // error, not a first-fire crash. DEV-REQUIREMENTS §13.4.
        if let Trigger::Cron(expr) = &trigger {
            let schedule =
                cron::Schedule::from_str(expr).map_err(|e| CronManagerError::InvalidCron {
                    expression: expr.clone(),
                    reason: e.to_string(),
                })?;
            // High-frequency WARN — a `* * * * * * *` cron fires
            // every second and will saturate the executor pool as
            // soon as any single fire takes longer than the
            // interval. Not fatal (some ops jobs genuinely poll
            // every 5s) but visible in the boot log.
            if policy.min_cron_interval_secs > 0 {
                let mut it = schedule.upcoming(chrono::Utc);
                if let (Some(a), Some(b)) = (it.next(), it.next()) {
                    let interval = (b - a).num_seconds();
                    if interval < policy.min_cron_interval_secs {
                        tracing::warn!(
                            job = %format!("{}/{}", key.group, key.name),
                            interval_secs = interval,
                            source = %source.display(),
                            "cron fires more than once every {}s — scheduler may saturate if fires overlap",
                            policy.min_cron_interval_secs,
                        );
                    }
                }
            }
        }
        let window = TimeWindow {
            start_ms: self.start_date,
            end_ms: self.end_date,
        };

        // retryCount cap — a `retryCount: 4294967295` locks up an
        // executor slot for hours even with per-attempt timeouts.
        // Cap at security.max_retry_count.
        let retry_count = self.retry_count.unwrap_or(0);
        if retry_count > policy.max_retry_count {
            return Err(CronManagerError::InvalidJobDefinition {
                source_path: source.display().to_string(),
                reason: format!(
                    "job '{}' has retryCount {} which exceeds security.max_retry_count cap {}",
                    key.name, retry_count, policy.max_retry_count,
                ),
            });
        }
        if retry_count > 5 {
            tracing::warn!(
                job = %format!("{}/{}", key.group, key.name),
                retry_count,
                source = %source.display(),
                "retryCount above 5 is unusual — pin any real workload at 3 or less unless upstream is known-flaky",
            );
        }
        let retry = RetryPolicy {
            count: retry_count,
            delay: Duration::from_millis(self.retry_delay_ms.unwrap_or(1000)),
            ignore_failures: self.ignore_failures.unwrap_or(false),
        };
        let kind = match self.ty.as_str() {
            "http" => {
                let method = self
                    .method
                    .ok_or_else(|| CronManagerError::InvalidJobDefinition {
                        source_path: source.display().to_string(),
                        reason: format!("job '{}' has type: http but no method field", key.name),
                    })?;
                let url = self
                    .url
                    .ok_or_else(|| CronManagerError::InvalidJobDefinition {
                        source_path: source.display().to_string(),
                        reason: format!("job '{}' has type: http but no url field", key.name),
                    })?;
                // Validate method against the JVM-supported set.
                // reqwest::Method::from_bytes accepts any RFC-7230
                // token, so a typo like `FLOOP` would pass its
                // check but fail at first fire.
                const KNOWN_METHODS: &[&str] =
                    &["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
                if !KNOWN_METHODS.contains(&method.to_ascii_uppercase().as_str()) {
                    return Err(CronManagerError::InvalidJobDefinition {
                        source_path: source.display().to_string(),
                        reason: format!("job '{}' has unknown HTTP method '{}'", key.name, method),
                    });
                }
                // SSRF pre-flight — reject non-http(s) schemes and
                // literal private IPs at load. Hostnames resolve
                // at fire time (see executor/http.rs) because DNS
                // can change between load and fire.
                validate_http_url(&url, policy, source, &key)?;
                let headers = build_http_headers(
                    self.headers.unwrap_or_default(),
                    self.header_envs.unwrap_or_default(),
                    source,
                    &key,
                )?;
                JobKind::Http {
                    method,
                    url,
                    headers,
                }
            }
            "exec" => {
                let raw_command =
                    self.command
                        .ok_or_else(|| CronManagerError::InvalidJobDefinition {
                            source_path: source.display().to_string(),
                            reason: format!(
                                "job '{}' has type: exec but no command field",
                                key.name
                            ),
                        })?;
                let argv = raw_command.into_argv(&key, source)?;
                JobKind::Exec {
                    argv,
                    allowed_envs: self.allowed_envs.unwrap_or_default(),
                }
            }
            other => {
                return Err(CronManagerError::InvalidJobDefinition {
                    source_path: source.display().to_string(),
                    reason: format!("job '{}' has unknown type: '{}'", key.name, other),
                });
            }
        };
        Ok(JobSpec {
            key,
            trigger,
            window,
            retry,
            kind,
        })
    }
}

/// Reject non-http(s) schemes and literal private IPs at load
/// time. Hostnames are re-validated at fire time (DNS TOCTOU) by
/// the HTTP executor. See `AUDIT.md` finding H1.
/// Headers CronManager owns; letting a DSL set them would break framing or
/// the SSRF pre-flight (Host).
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
];

/// Validate and normalise `headers:` + `headerEnvs:`. Fails the file load
/// on a bad header name, a forbidden header, a name set in both maps, a
/// malformed env-var name, a literal value that is not a valid header
/// value, or an env var that is unset / not a valid header value at load
/// (fail early rather than on first fire). The env value itself is not
/// kept.
fn build_http_headers(
    literal: std::collections::BTreeMap<String, String>,
    envs: std::collections::BTreeMap<String, String>,
    source: &Path,
    key: &JobKey,
) -> Result<Vec<HttpHeader>, CronManagerError> {
    let bad = |reason: String| CronManagerError::InvalidJobDefinition {
        source_path: source.display().to_string(),
        reason: format!("job '{}' {reason}", key.name),
    };
    let check_name = |name: &str| -> Result<String, CronManagerError> {
        let parsed = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| bad(format!("has invalid header name '{name}'")))?;
        if FORBIDDEN_HEADERS.contains(&parsed.as_str()) {
            return Err(bad(format!("may not set header '{name}'")));
        }
        Ok(parsed.as_str().to_string())
    };
    let mut out: Vec<HttpHeader> = Vec::new();
    for (name, value) in literal {
        let name = check_name(&name)?;
        reqwest::header::HeaderValue::from_str(&value)
            .map_err(|_| bad(format!("has invalid value for header '{name}'")))?;
        out.push(HttpHeader {
            name,
            source: HeaderSource::Literal(value),
        });
    }
    for (name, env_name) in envs {
        let name = check_name(&name)?;
        if out.iter().any(|h| h.name == name) {
            return Err(bad(format!(
                "sets header '{name}' in both headers and headerEnvs"
            )));
        }
        let valid_env = !env_name.is_empty()
            && !env_name.starts_with(|c: char| c.is_ascii_digit())
            && env_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid_env {
            return Err(bad(format!(
                "headerEnvs['{name}'] is not a valid env-var name"
            )));
        }
        // Empty values are rejected together with syntactically-invalid
        // ones: an empty `Authorization:` or `X-Service-Token:` is a
        // config bug 100% of the time and must fail LOUDLY at load,
        // never silently at fire. The error message deliberately omits
        // the env VALUE (only the NAME) so a bad secret can't leak into
        // boot logs. See pentest tests `http_header_env_set_but_empty_rejected`
        // and `http_header_env_crlf_injection_rejected_at_load`.
        match std::env::var(&env_name) {
            Ok(v) if !v.is_empty() && reqwest::header::HeaderValue::from_str(&v).is_ok() => {}
            Ok(_) => {
                return Err(bad(format!(
                    "env var '{env_name}' (header '{name}') is empty or not a valid header value"
                )))
            }
            Err(_) => {
                return Err(bad(format!(
                    "header '{name}' needs env var '{env_name}', which is not set"
                )))
            }
        }
        out.push(HttpHeader {
            name,
            source: HeaderSource::Env(env_name),
        });
    }
    Ok(out)
}

fn validate_http_url(
    url_str: &str,
    policy: &LoadPolicy,
    source: &Path,
    key: &JobKey,
) -> Result<(), CronManagerError> {
    let parsed = url::Url::parse(url_str).map_err(|e| CronManagerError::InvalidJobDefinition {
        source_path: source.display().to_string(),
        reason: format!("job '{}' url '{url_str}' is not a valid URL: {e}", key.name),
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        s => {
            return Err(CronManagerError::InvalidJobDefinition {
                source_path: source.display().to_string(),
                reason: format!(
                    "job '{}' url uses scheme '{s}' — only http and https are allowed",
                    key.name
                ),
            });
        }
    }
    let host = parsed
        .host()
        .ok_or_else(|| CronManagerError::InvalidJobDefinition {
            source_path: source.display().to_string(),
            reason: format!("job '{}' url '{url_str}' has no host component", key.name),
        })?;
    if !policy.block_private_networks {
        return Ok(());
    }
    // Use the parsed `Host` enum directly — `host_str()` returns
    // bracket-wrapped IPv6 literals which don't round-trip through
    // `IpAddr::from_str`. Matching on the enum sidesteps that.
    match host {
        url::Host::Ipv4(v4) => {
            if crate::security::is_private_or_local(std::net::IpAddr::V4(v4)) {
                return Err(private_ip_error(key, source, &v4.to_string()));
            }
        }
        url::Host::Ipv6(v6) => {
            if crate::security::is_private_or_local(std::net::IpAddr::V6(v6)) {
                return Err(private_ip_error(key, source, &v6.to_string()));
            }
        }
        url::Host::Domain(_) => {
            // Hostname: defer to fire-time DNS resolution.
        }
    }
    Ok(())
}

fn private_ip_error(key: &JobKey, source: &Path, ip: &str) -> CronManagerError {
    CronManagerError::InvalidJobDefinition {
        source_path: source.display().to_string(),
        reason: format!(
            "job '{}' url host '{ip}' is a non-routable / private IP; set security.block_private_networks=false to allow (danger: SSRF against cloud metadata)",
            key.name,
        ),
    }
}

fn normalise_trigger(raw: &RawTrigger, source: &Path) -> Result<Trigger, CronManagerError> {
    match raw {
        RawTrigger::Bool(false) => Ok(Trigger::Manual),
        RawTrigger::Bool(true) => Err(CronManagerError::InvalidJobDefinition {
            source_path: source.display().to_string(),
            reason: "trigger: true is not a valid schedule; use a cron string or `off`".into(),
        }),
        RawTrigger::Str(s) => match s.to_ascii_lowercase().as_str() {
            "off" | "false" | "no" | "disabled" => Ok(Trigger::Manual),
            _ => Ok(Trigger::Cron(s.clone())),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write(root: &Path, rel: &str, body: &str) {
        let full = root.join(rel);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, body).unwrap();
    }

    #[test]
    fn group_derivation_matches_jvm_convention() {
        let root = Path::new("/dsl");
        let file = Path::new("/dsl/samples/http/health-check.yaml");
        assert_eq!(group_from_path(root, file), "samples-http-health-check");
    }

    #[test]
    fn group_derivation_flat_file() {
        let root = Path::new("/dsl");
        let file = Path::new("/dsl/simple.yml");
        assert_eq!(group_from_path(root, file), "simple");
    }

    // h2ck.me FN7 — string form (JVM parity): whitespace-tokenised
    // into argv at load, no shell interpretation.
    #[test]
    fn exec_command_string_form_tokenises_on_whitespace() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "shell/j.yaml",
            "j:\n  trigger: off\n  type: exec\n  command: /bin/echo hello world\n",
        );
        let jobs = load_all(tmp.path()).unwrap();
        assert_eq!(jobs.len(), 1);
        match &jobs[0].spec.kind {
            JobKind::Exec { argv, .. } => {
                assert_eq!(
                    argv,
                    &vec![
                        "/bin/echo".to_string(),
                        "hello".to_string(),
                        "world".to_string(),
                    ]
                );
            }
            other => panic!("expected Exec, got {other:?}"),
        }
    }

    // h2ck.me FN8 — YAML list form: passed through verbatim as
    // argv, so `sh -c "…"` semantics are available without the
    // tokeniser corrupting the payload.
    #[test]
    fn exec_command_list_form_preserves_argv() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "shell/j.yaml",
            "j:\n  trigger: off\n  type: exec\n  command: ['/bin/sh', '-c', 'sleep 30; echo done']\n",
        );
        let jobs = load_all(tmp.path()).unwrap();
        assert_eq!(jobs.len(), 1);
        match &jobs[0].spec.kind {
            JobKind::Exec { argv, .. } => {
                assert_eq!(
                    argv,
                    &vec![
                        "/bin/sh".to_string(),
                        "-c".to_string(),
                        "sleep 30; echo done".to_string(),
                    ]
                );
            }
            other => panic!("expected Exec, got {other:?}"),
        }
    }

    fn load_http(tmp: &TempDir, body: &str) -> Result<Vec<LoadedJob>, CronManagerError> {
        write(
            tmp.path(),
            "h/j.yaml",
            &format!("j:\n  trigger: off\n  type: http\n  method: POST\n  url: https://example.com/\n{body}"),
        );
        load_file(tmp.path(), &tmp.path().join("h/j.yaml"))
    }

    #[test]
    fn http_headers_literal_and_env_load() {
        std::env::set_var("CM_TEST_HDR_LOAD_OK", "tok");
        let tmp = TempDir::new().unwrap();
        let jobs = load_http(
            &tmp,
            "  headers:\n    X-Static: one\n  headerEnvs:\n    X-Internal-Service-Token: CM_TEST_HDR_LOAD_OK\n",
        )
        .unwrap();
        match &jobs[0].spec.kind {
            JobKind::Http { headers, .. } => {
                assert_eq!(headers.len(), 2);
                assert_eq!(headers[0].name, "x-static");
                assert_eq!(headers[0].source, HeaderSource::Literal("one".into()));
                assert_eq!(headers[1].name, "x-internal-service-token");
                // The secret itself is never stored, only the env-var name.
                assert_eq!(
                    headers[1].source,
                    HeaderSource::Env("CM_TEST_HDR_LOAD_OK".into())
                );
                assert!(!format!("{:?}", jobs[0].spec).contains("tok\""));
            }
            other => panic!("expected Http, got {other:?}"),
        }
    }

    #[test]
    fn http_header_env_unset_rejected_at_load() {
        let tmp = TempDir::new().unwrap();
        let err = load_http(
            &tmp,
            "  headerEnvs:\n    X-Token: CM_TEST_HDR_DEFINITELY_UNSET\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("not set"), "err was: {err}");
    }

    #[test]
    fn http_header_forbidden_and_duplicate_rejected() {
        std::env::set_var("CM_TEST_HDR_DUP", "v");
        let tmp = TempDir::new().unwrap();
        let err = load_http(&tmp, "  headers:\n    Host: evil.example\n").unwrap_err();
        assert!(err.to_string().contains("may not set"), "err was: {err}");
        let err = load_http(
            &tmp,
            "  headers:\n    X-A: one\n  headerEnvs:\n    x-a: CM_TEST_HDR_DUP\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("both"), "err was: {err}");
        let err = load_http(&tmp, "  headers:\n    \"bad name\": one\n").unwrap_err();
        assert!(
            err.to_string().contains("invalid header name"),
            "err was: {err}"
        );
    }

    // ------------------------------------------------------------------
    // Load-time coverage — the three validator branches not pinned by
    // the three tests above. See CLAUDE.md "DSL header fields" for the
    // full validator contract. These are branch-coverage tests, not
    // pentest tests (those come next).
    // ------------------------------------------------------------------

    /// Literal header values with CR/LF/NUL/control bytes trip the
    /// `HeaderValue::from_str` branch in `build_http_headers`. This is
    /// the ONLY defense between a hand-written YAML and the HTTP wire —
    /// if it ever slipped, a job author could inject a second request
    /// header line directly.
    #[test]
    fn http_header_literal_value_with_control_bytes_rejected() {
        let tmp = TempDir::new().unwrap();

        // CR / LF — classical HTTP header injection vector.
        let err = load_http(
            &tmp,
            "  headers:\n    X-A: \"legit\\r\\nX-Injected: evil\"\n",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("invalid value for header"),
            "err was: {err}"
        );

        // NUL — not valid in HTTP header values.
        let err = load_http(&tmp, "  headers:\n    X-A: \"has\\0nul\"\n").unwrap_err();
        assert!(
            err.to_string().contains("invalid value for header"),
            "err was: {err}"
        );

        // DEL (0x7F) and other C0 controls.
        let err = load_http(&tmp, "  headers:\n    X-A: \"has\\x01control\"\n").unwrap_err();
        assert!(
            err.to_string().contains("invalid value for header"),
            "err was: {err}"
        );
    }

    /// Env-var-name sanity: four distinct shapes that must all be
    /// rejected (empty, leading digit, dash, dot, space). Covers the
    /// `valid_env` guard in `build_http_headers`.
    #[test]
    fn http_header_env_var_name_malformed_rejected() {
        let tmp = TempDir::new().unwrap();
        for bad_name in [
            "\"\"",             // empty string
            "1STARTS_WITH_DIG", // leading digit
            "HAS-DASH",         // dash is not alnum/_
            "HAS.DOT",          // dot is not alnum/_
            "\"HAS SPACE\"",    // space is not alnum/_
        ] {
            let yaml = format!("  headerEnvs:\n    X-Token: {bad_name}\n");
            let err = load_http(&tmp, &yaml).unwrap_err();
            assert!(
                err.to_string().contains("not a valid env-var name"),
                "env-var name '{bad_name}' should be rejected, got: {err}"
            );
        }
    }

    /// Env is set but its CURRENT value isn't a valid header value.
    /// Covers the `Ok(_)` arm (not `Ok(v) if valid`) in
    /// `build_http_headers`. Also pins the error-string contract:
    /// name of the env var is included (for ops), value is NOT.
    #[test]
    fn http_header_env_value_invalid_rejected_at_load() {
        std::env::set_var(
            "CM_TEST_HDR_ENV_VAL_CRLF",
            "secret-stuff\r\nX-Injected: evil",
        );
        let tmp = TempDir::new().unwrap();
        let err = load_http(
            &tmp,
            "  headerEnvs:\n    X-Token: CM_TEST_HDR_ENV_VAL_CRLF\n",
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("not a valid header value"), "err was: {msg}");
        // Name goes in — operator needs it to debug.
        assert!(msg.contains("CM_TEST_HDR_ENV_VAL_CRLF"), "err was: {msg}");
        // Value never — would leak the (invalid, possibly real) secret.
        assert!(!msg.contains("secret-stuff"), "env value leaked: {msg}");
        assert!(!msg.contains("X-Injected"), "env value leaked: {msg}");
    }

    // ------------------------------------------------------------------
    // Pentest-worthy coverage. Pointed at the specific abuse paths
    // the FORBIDDEN_HEADERS list + HeaderName / HeaderValue validators
    // are designed to defend against. If any of these ever regress,
    // a job author (or anyone who can land a DSL file) can smuggle a
    // request, defeat the SSRF pre-flight, or forge an upstream
    // identity.
    // ------------------------------------------------------------------

    /// FORBIDDEN_HEADERS compares against the lower-cased canonical
    /// name reqwest returns, so every case variation must be caught.
    /// If the comparison ever regressed to a case-sensitive raw string
    /// match, `HoSt:` would smuggle past the pre-flight.
    #[test]
    fn http_header_forbidden_case_insensitive_variants() {
        let tmp = TempDir::new().unwrap();
        for name in [
            "HOST",
            "HoSt",
            "host",
            "CONNECTION",
            "CoNnEcTiOn",
            "CONTENT-LENGTH",
            "content-length",
            "Content-Length",
            "TRANSFER-ENCODING",
            "Transfer-Encoding",
            "transfer-ENCODING",
            "TE",
            "te",
            "Te",
            "TRAILER",
            "trailer",
            "UPGRADE",
            "upgrade",
            "Upgrade",
        ] {
            let yaml = format!("  headers:\n    {name}: whatever\n");
            let err = load_http(&tmp, &yaml).unwrap_err();
            assert!(
                err.to_string().contains("may not set"),
                "forbidden header '{name}' should be rejected, got: {err}"
            );
        }
    }

    /// Header NAMES containing CR / LF / NUL / space / tab must be
    /// rejected by `HeaderName::from_bytes`. Smuggling a `\r\n` into
    /// a header name would otherwise produce a second header line on
    /// the wire. This is the counterpart to
    /// `http_header_literal_value_with_control_bytes_rejected` on the
    /// name side.
    #[test]
    fn http_header_name_with_control_or_whitespace_rejected() {
        let tmp = TempDir::new().unwrap();
        for name in [
            "\"X-\\r\\n-A\"",     // CR+LF inside name
            "\"\\r\\nHost\"",     // CR+LF prefix (tries to smuggle Host)
            "\"X-\\0-A\"",        // NUL byte
            "\"X-Has Space\"",    // space
            "\"X-Has\\tTab\"",    // tab
            "\"X-Has\\x01Ctrl\"", // C0 control
        ] {
            let yaml = format!("  headers:\n    {name}: v\n");
            let err = load_http(&tmp, &yaml).unwrap_err();
            assert!(
                err.to_string().contains("invalid header name"),
                "name '{name}' should be rejected, got: {err}"
            );
        }
    }

    /// HTTP/2 pseudo-headers (`:authority`, `:method`, `:path`,
    /// `:scheme`) are protocol-internal and are never set by
    /// application headers. `HeaderName::from_bytes` rejects any name
    /// starting with `:` as invalid; this pins that behaviour so
    /// nobody can smuggle an alternate authority past the SSRF
    /// pre-flight.
    #[test]
    fn http_header_name_pseudo_header_rejected() {
        let tmp = TempDir::new().unwrap();
        for name in [":authority", ":method", ":path", ":scheme", ":status"] {
            let yaml = format!("  headers:\n    \"{name}\": v\n");
            let err = load_http(&tmp, &yaml).unwrap_err();
            assert!(
                err.to_string().contains("invalid header name"),
                "pseudo-header '{name}' should be rejected, got: {err}"
            );
        }
    }

    /// Pentest: an attacker who controls an env var (e.g. a leaked
    /// deployment-config file) could try to inject a second header
    /// line via `secret\r\nX-Forwarded-For: 1.1.1.1`. The load-time
    /// `HeaderValue::from_str` check must refuse this and the error
    /// must NOT echo the attacker-controlled value into logs.
    #[test]
    fn http_header_env_crlf_injection_rejected_at_load() {
        std::env::set_var(
            "CM_TEST_HDR_CRLF_INJECT",
            "tok\r\nX-Forwarded-For: 203.0.113.9\r\nAuthorization: Bearer stolen",
        );
        let tmp = TempDir::new().unwrap();
        let err = load_http(
            &tmp,
            "  headerEnvs:\n    X-Token: CM_TEST_HDR_CRLF_INJECT\n",
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("not a valid header value"), "err was: {msg}");
        // The injected name AND the injected value must not reach logs.
        assert!(
            !msg.contains("X-Forwarded-For"),
            "injected name leaked: {msg}"
        );
        assert!(!msg.contains("203.0.113.9"), "injected value leaked: {msg}");
        assert!(!msg.contains("Bearer stolen"), "stolen auth leaked: {msg}");
        // The env-var NAME is OK to log (operator needs it).
        assert!(msg.contains("CM_TEST_HDR_CRLF_INJECT"), "err was: {msg}");
    }

    /// An operator with `INTERNAL_SERVICE_TOKEN=` (empty) must fail
    /// LOUDLY at load, not silently at fire. An empty bearer is a
    /// 100% config bug; some upstreams accept it as "no auth" and
    /// return 200 — the worst possible outcome. See the sibling
    /// `build_http_headers` branch that rejects `Ok("")`.
    #[test]
    fn http_header_env_set_but_empty_rejected_at_load() {
        std::env::set_var("CM_TEST_HDR_EMPTY", "");
        let tmp = TempDir::new().unwrap();
        let err = load_http(&tmp, "  headerEnvs:\n    X-Token: CM_TEST_HDR_EMPTY\n").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("empty or not a valid header value"),
            "err was: {msg}"
        );
        // Clean up for sibling tests.
        std::env::remove_var("CM_TEST_HDR_EMPTY");
    }

    /// RFC 9110 §5.5: empty header values are valid. A literal
    /// `X-Trace-Id: ""` must load so an operator can intentionally
    /// send one. (This is NOT a pentest guard — it's an
    /// anti-regression for the empty-env rule above, which must
    /// apply only to `headerEnvs`, not `headers`.)
    #[test]
    fn http_header_literal_empty_value_accepted() {
        let tmp = TempDir::new().unwrap();
        let jobs = load_http(&tmp, "  headers:\n    X-A: \"\"\n").unwrap();
        match &jobs[0].spec.kind {
            JobKind::Http { headers, .. } => {
                assert_eq!(headers.len(), 1);
                assert_eq!(headers[0].name, "x-a");
                assert_eq!(headers[0].source, HeaderSource::Literal(String::new()));
            }
            other => panic!("expected Http, got {other:?}"),
        }
    }

    /// Pin: an error raised against ONE bad header must still include
    /// the job key for ops triage. This catches a future refactor that
    /// turns the structured error into a bare `anyhow!("…")` and loses
    /// the key, which has happened in sister projects.
    #[test]
    fn http_header_error_includes_job_name() {
        let tmp = TempDir::new().unwrap();
        let err = load_http(&tmp, "  headers:\n    Host: evil.example\n").unwrap_err();
        assert!(err.to_string().contains("job 'j'"), "err was: {err}");
    }

    #[test]
    fn exec_command_empty_string_rejected() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "shell/j.yaml",
            "j:\n  trigger: off\n  type: exec\n  command: \"   \"\n",
        );
        let file = tmp.path().join("shell/j.yaml");
        let err = load_file(tmp.path(), &file).unwrap_err();
        assert!(err.to_string().contains("empty"), "err was: {err}");
    }

    #[test]
    fn exec_command_empty_list_rejected() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "shell/j.yaml",
            "j:\n  trigger: off\n  type: exec\n  command: []\n",
        );
        let file = tmp.path().join("shell/j.yaml");
        let err = load_file(tmp.path(), &file).unwrap_err();
        assert!(err.to_string().contains("empty"), "err was: {err}");
    }

    #[test]
    fn loads_http_job_with_all_fields() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "http/health.yaml",
            "hc:\n  trigger: \"0 */5 * * * ?\"\n  type: http\n  method: GET\n  url: https://example.com\n  retryCount: 2\n  retryDelay: 500\n  ignoreFailures: true\n  startDate: 1000\n  endDate: 2000\n",
        );
        let jobs = load_all(tmp.path()).unwrap();
        assert_eq!(jobs.len(), 1);
        let spec = &jobs[0].spec;
        assert_eq!(spec.key.name, "hc");
        assert_eq!(spec.key.group, "http-health");
        assert!(matches!(&spec.trigger, Trigger::Cron(s) if s == "0 */5 * * * ?"));
        assert!(matches!(&spec.kind, JobKind::Http { method, url, .. }
            if method == "GET" && url == "https://example.com"));
        assert_eq!(spec.retry.count, 2);
        assert_eq!(spec.retry.delay, Duration::from_millis(500));
        assert!(spec.retry.ignore_failures);
        assert_eq!(spec.window.start_ms, Some(1000));
        assert_eq!(spec.window.end_ms, Some(2000));
    }

    #[test]
    fn manual_trigger_string_off() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "http/m.yaml",
            "m:\n  trigger: off\n  type: http\n  method: GET\n  url: https://x\n",
        );
        let jobs = load_all(tmp.path()).unwrap();
        assert_eq!(jobs[0].spec.trigger, Trigger::Manual);
    }

    #[test]
    fn manual_trigger_bool_false() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "http/m.yaml",
            "m:\n  trigger: false\n  type: http\n  method: GET\n  url: https://x\n",
        );
        let jobs = load_all(tmp.path()).unwrap();
        assert_eq!(jobs[0].spec.trigger, Trigger::Manual);
    }

    #[test]
    fn manual_trigger_string_false_and_no() {
        for lit in ["false", "no", "disabled"] {
            let tmp = TempDir::new().unwrap();
            let body = format!(
                "m:\n  trigger: \"{lit}\"\n  type: http\n  method: GET\n  url: https://x\n"
            );
            write(tmp.path(), "http/m.yaml", &body);
            let jobs = load_all(tmp.path()).unwrap();
            assert_eq!(jobs[0].spec.trigger, Trigger::Manual, "lit={lit}");
        }
    }

    #[test]
    fn bad_cron_expression_fails_per_file_load() {
        // Per-file error: load_file_with_policy returns Err. The
        // tree-level walker (load_all) SKIPS-AND-WARNS on per-file
        // errors (h2ck.me FN2) — see the tree-level tests below.
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "http/bad.yaml",
            "b:\n  trigger: \"not a cron\"\n  type: http\n  method: GET\n  url: https://x\n",
        );
        let file = tmp.path().join("http/bad.yaml");
        let err = load_file(tmp.path(), &file).unwrap_err();
        assert!(matches!(err, CronManagerError::InvalidCron { .. }));
    }

    #[test]
    fn unknown_http_method_fails_per_file_load() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "http/bad.yaml",
            "b:\n  trigger: off\n  type: http\n  method: FLOOP\n  url: https://x\n",
        );
        let file = tmp.path().join("http/bad.yaml");
        let err = load_file(tmp.path(), &file).unwrap_err();
        assert!(matches!(err, CronManagerError::InvalidJobDefinition { .. }));
    }

    #[test]
    fn unknown_job_type_fails_per_file_load() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "x.yaml",
            "b:\n  trigger: off\n  type: telnet\n  method: GET\n  url: https://x\n",
        );
        let file = tmp.path().join("x.yaml");
        let err = load_file(tmp.path(), &file).unwrap_err();
        assert!(matches!(err, CronManagerError::InvalidJobDefinition { .. }));
    }

    // h2ck.me RUNTIME-FINDINGS v1 FN2 — a single bad DSL file must
    // not abort the whole load. The bad file is logged and skipped;
    // sibling good files still register.
    #[test]
    fn load_all_skips_bad_file_and_loads_good_ones() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "http/good.yaml",
            "good:\n  trigger: off\n  type: http\n  method: GET\n  url: https://example.com/\n",
        );
        write(
            tmp.path(),
            "http/bad.yaml",
            "bad:\n  trigger: off\n  type: telnet\n  method: GET\n  url: https://x\n",
        );
        let jobs = load_all(tmp.path()).unwrap();
        assert_eq!(jobs.len(), 1, "expected only 'good' job to load");
        assert_eq!(jobs[0].spec.key.name, "good");
    }

    // h2ck.me FN2 corollary: if every file fails, load_all still
    // returns Ok(empty). The service boots with 0 jobs; ops sees the
    // ERROR / WARN lines and can fix the tree without a restart loop.
    #[test]
    fn load_all_returns_empty_when_every_file_fails() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "one.yaml",
            "b:\n  trigger: off\n  type: telnet\n  method: GET\n  url: https://x\n",
        );
        write(
            tmp.path(),
            "two.yaml",
            "b:\n  trigger: off\n  type: http\n  method: FLOOP\n  url: https://x\n",
        );
        let jobs = load_all(tmp.path()).unwrap();
        assert!(jobs.is_empty());
    }

    #[test]
    fn missing_dsl_path_is_warning_not_error() {
        let jobs = load_all(Path::new("/does/not/exist/anywhere")).unwrap();
        assert!(jobs.is_empty());
    }

    #[test]
    fn time_window_allows() {
        let win = TimeWindow {
            start_ms: Some(100),
            end_ms: Some(200),
        };
        assert!(!win.allows(99));
        assert!(win.allows(100));
        assert!(win.allows(150));
        assert!(win.allows(200));
        assert!(!win.allows(201));
    }

    #[test]
    fn file_size_cap_refuses_oversize_dsl() {
        let tmp = TempDir::new().unwrap();
        // 1 MiB + 1 byte of junk after a legit job so the parser
        // never sees the padding — the size check fires first.
        let big = format!(
            "hc:\n  trigger: off\n  type: http\n  method: GET\n  url: https://x/\n\n# {}\n",
            "A".repeat(1024 * 1024)
        );
        write(tmp.path(), "http/big.yaml", &big);
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        // Per-file error path — FN2 skips at the tree level; here
        // we assert the underlying rejection is intact.
        let file = tmp.path().join("http/big.yaml");
        let err = load_file_with_policy(tmp.path(), &file, &policy).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("max_dsl_file_bytes") && msg.contains("YAML anchor bomb"),
            "err was: {msg}"
        );
    }

    // D1-YAML-1 — canonical billion-laughs YAML. Expands into
    // ~1e9 nodes when parsed; must be refused BEFORE the parser.
    #[test]
    fn billion_laughs_yaml_refused_pre_parse() {
        let tmp = TempDir::new().unwrap();
        // Canonical billion-laughs payload. Each level references
        // the previous nine times — nine-anchor fan-out, depth 9 →
        // ~9^9 nodes if parsed.
        let payload = r#"a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]
f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]
g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]
h: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]
i: &i [*h,*h,*h,*h,*h,*h,*h,*h,*h]
"#;
        write(tmp.path(), "bomb.yaml", payload);
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024, // byte cap doesn't fire — payload is ~400B
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let file = tmp.path().join("bomb.yaml");
        let err = load_file_with_policy(tmp.path(), &file, &policy).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("billion-laughs guard"),
            "expected billion-laughs guard rejection, got: {msg}"
        );
    }

    // D1-YAML-1 — anchor-count cap. A file defining more anchors
    // than `max_anchors_per_file` is refused even without alias
    // nesting.
    #[test]
    fn yaml_anchor_count_cap_refuses_dense_anchors() {
        let tmp = TempDir::new().unwrap();
        let mut body = String::from("# dense anchors\n");
        for i in 0..40 {
            body.push_str(&format!("k{i}: &a{i} v\n"));
        }
        write(tmp.path(), "dense.yaml", &body);
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let file = tmp.path().join("dense.yaml");
        let err = load_file_with_policy(tmp.path(), &file, &policy).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("max_anchors_per_file"),
            "expected anchor-count cap rejection, got: {msg}"
        );
    }

    // D1-YAML-1 — a legit YAML with 0 anchors must load.
    #[test]
    fn yaml_without_anchors_still_loads() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "ok.yaml",
            "hc:\n  trigger: off\n  type: http\n  method: GET\n  url: https://example.com/\n",
        );
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let file = tmp.path().join("ok.yaml");
        let jobs = load_file_with_policy(tmp.path(), &file, &policy).unwrap();
        assert_eq!(jobs.len(), 1);
    }

    // D1-YAML-1 — plain-scalar `& ` or `* ` inside a comment /
    // string must NOT be counted as an anchor. Guards against
    // over-refusal regression.
    #[test]
    fn yaml_ampersand_in_string_not_counted() {
        let tmp = TempDir::new().unwrap();
        // `url:` value contains `&` — classic query-string.
        // Also a `#` comment with `& stuff` that must be ignored.
        write(
            tmp.path(),
            "ok.yaml",
            "hc:\n  trigger: off\n  type: http\n  method: GET\n  # see & docs\n  url: \"https://example.com/?a=1&b=2&c=3\"\n",
        );
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let file = tmp.path().join("ok.yaml");
        let jobs = load_file_with_policy(tmp.path(), &file, &policy).unwrap();
        assert_eq!(jobs.len(), 1);
    }

    #[test]
    fn retry_count_cap_refuses_oversize_retry() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "http/rc.yaml",
            "hc:\n  trigger: off\n  type: http\n  method: GET\n  url: https://x/\n  retryCount: 100\n",
        );
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let file = tmp.path().join("http/rc.yaml");
        let err = load_file_with_policy(tmp.path(), &file, &policy).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("retryCount") && msg.contains("max_retry_count"),
            "err was: {msg}"
        );
    }

    #[test]
    fn ssrf_load_refuses_literal_private_ip() {
        let tmp = TempDir::new().unwrap();
        // AWS metadata endpoint — the classic SSRF target.
        write(
            tmp.path(),
            "attack/meta.yaml",
            "meta:\n  trigger: off\n  type: http\n  method: GET\n  url: http://169.254.169.254/latest/meta-data/\n",
        );
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let file = tmp.path().join("attack/meta.yaml");
        let err = load_file_with_policy(tmp.path(), &file, &policy).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("169.254.169.254"), "err was: {msg}");
        assert!(msg.contains("non-routable"), "err was: {msg}");
    }

    #[test]
    fn ssrf_load_refuses_ipv6_loopback() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "attack/loop.yaml",
            "loop:\n  trigger: off\n  type: http\n  method: GET\n  url: http://[::1]/\n",
        );
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let file = tmp.path().join("attack/loop.yaml");
        let err = load_file_with_policy(tmp.path(), &file, &policy).unwrap_err();
        assert!(err.to_string().contains("non-routable"));
    }

    #[test]
    fn ssrf_load_refuses_ipv4_mapped_ipv6_private() {
        let tmp = TempDir::new().unwrap();
        // ::ffff:169.254.169.254 — same metadata endpoint via
        // IPv4-mapped IPv6. Must still be caught.
        write(
            tmp.path(),
            "attack/mapped.yaml",
            "m:\n  trigger: off\n  type: http\n  method: GET\n  url: http://[::ffff:169.254.169.254]/\n",
        );
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let file = tmp.path().join("attack/mapped.yaml");
        let err = load_file_with_policy(tmp.path(), &file, &policy).unwrap_err();
        assert!(err.to_string().contains("non-routable"));
    }

    #[test]
    fn ssrf_load_rejects_non_http_scheme() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "attack/file.yaml",
            "f:\n  trigger: off\n  type: http\n  method: GET\n  url: file:///etc/passwd\n",
        );
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let file = tmp.path().join("attack/file.yaml");
        let err = load_file_with_policy(tmp.path(), &file, &policy).unwrap_err();
        assert!(err.to_string().contains("scheme"));
    }

    #[test]
    fn ssrf_load_allows_public_hostname() {
        // A hostname is only DNS-resolved at fire time — load
        // must succeed for `example.com`.
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "ok/ex.yaml",
            "e:\n  trigger: off\n  type: http\n  method: GET\n  url: https://example.com/\n",
        );
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let out = load_all_with_policy(tmp.path(), &policy).unwrap();
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn ssrf_bypass_disabled_when_block_private_networks_false() {
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "attack/meta.yaml",
            "meta:\n  trigger: off\n  type: http\n  method: GET\n  url: http://169.254.169.254/\n",
        );
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: false,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let out = load_all_with_policy(tmp.path(), &policy).unwrap();
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn ssrf_load_rejects_userinfo_trick() {
        // http://legit.com@169.254.169.254/ — the host per RFC
        // 3986 §3.2 is 169.254.169.254, not legit.com. Common
        // SSRF filter bypass; check we're using the real host.
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "attack/ui.yaml",
            "ui:\n  trigger: off\n  type: http\n  method: GET\n  url: \"http://legit.com@169.254.169.254/\"\n",
        );
        let policy = LoadPolicy {
            max_file_bytes: 1024 * 1024,
            max_retry_count: 10,
            min_cron_interval_secs: 10,
            block_private_networks: true,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let file = tmp.path().join("attack/ui.yaml");
        let err = load_file_with_policy(tmp.path(), &file, &policy).unwrap_err();
        assert!(err.to_string().contains("169.254.169.254"));
    }

    #[tokio::test]
    async fn load_all_bounded_delegates_to_sync_loader() {
        // The wrapper's job is `spawn_blocking(load_all_with_policy)`
        // under a wall-clock cap. Test the happy path here; the
        // caps themselves have their own targeted tests above.
        let tmp = TempDir::new().unwrap();
        write(
            tmp.path(),
            "http/x.yaml",
            "hc:\n  trigger: off\n  type: http\n  method: GET\n  url: https://example.com/\n",
        );
        let out = load_all_bounded(
            tmp.path(),
            1024 * 1024,
            Duration::from_secs(15),
            10,
            10,
            true,
            DevFixtureAction::Ignore,
            32,
            4,
        )
        .await
        .unwrap();
        assert_eq!(out.len(), 1);
    }

    /// D1-YAML-1 billion-laughs regression. A YAML file with N anchors
    /// is refused BEFORE serde-yaml touches it, so an amplifier whose
    /// expansion would allocate GB of memory can never reach the
    /// parser. Pin the three distinct refusal paths of
    /// `check_yaml_anchor_caps`: over-anchor count, over-depth per
    /// line, and over-aggregate alias count.
    #[test]
    fn billion_laughs_over_anchor_count_refused_preparse() {
        let tmp = TempDir::new().unwrap();
        // 10 anchor definitions with a strict cap of 4 → refuse.
        let body: String = (0..10)
            .map(|i| format!("  key{i}: &anc{i} \"x\"\n"))
            .collect::<String>();
        let yaml = format!(
            "job:\n  trigger: off\n  type: exec\n  command: /bin/true\n  _anchors:\n{body}"
        );
        write(tmp.path(), "bomb/file.yaml", &yaml);
        let strict = LoadPolicy {
            max_file_bytes: 8 * 1024 * 1024,
            max_retry_count: u32::MAX,
            min_cron_interval_secs: 0,
            block_private_networks: false,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 4,
            max_anchor_depth: 4,
        };
        let err = load_file_with_policy(tmp.path(), &tmp.path().join("bomb/file.yaml"), &strict)
            .expect_err("over-anchor-count YAML should be refused pre-parse");
        let msg = err.to_string();
        assert!(
            msg.contains("max_anchors_per_file") || msg.contains("billion-laughs"),
            "unexpected err: {msg}",
        );
    }

    #[test]
    fn billion_laughs_over_depth_per_line_refused_preparse() {
        // The canonical YAML amplifier is a sequence of N aliases on
        // one line: `lol2: [*lol1, *lol1, *lol1, *lol1, ...]`.
        let tmp = TempDir::new().unwrap();
        // 1 anchor + 1 line with 8 aliases (cap of 4 per line) → refuse.
        let yaml = "\
job:
  trigger: off
  type: exec
  command: /bin/true
  _anchor: &lol0 \"x\"
  _amp: [*lol0, *lol0, *lol0, *lol0, *lol0, *lol0, *lol0, *lol0]
";
        write(tmp.path(), "bomb/file.yaml", yaml);
        let strict = LoadPolicy {
            max_file_bytes: 8 * 1024 * 1024,
            max_retry_count: u32::MAX,
            min_cron_interval_secs: 0,
            block_private_networks: false,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let err = load_file_with_policy(tmp.path(), &tmp.path().join("bomb/file.yaml"), &strict)
            .expect_err("per-line amplifier should be refused pre-parse");
        let msg = err.to_string();
        assert!(
            msg.contains("max_anchor_depth") || msg.contains("billion-laughs"),
            "unexpected err: {msg}",
        );
    }

    #[test]
    fn billion_laughs_canonical_payload_refused() {
        // The textbook YAML billion-laughs: 9 anchor definitions each
        // referencing the previous one 9 times. With default caps
        // (`max_anchors_per_file=32`, `max_anchor_depth=4`) this must
        // be refused.
        let tmp = TempDir::new().unwrap();
        let yaml = "\
job:
  trigger: off
  type: exec
  command: /bin/true
  lol1: &lol1 [\"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\"]
  lol2: &lol2 [*lol1, *lol1, *lol1, *lol1, *lol1, *lol1, *lol1, *lol1, *lol1]
  lol3: &lol3 [*lol2, *lol2, *lol2, *lol2, *lol2, *lol2, *lol2, *lol2, *lol2]
  lol4: &lol4 [*lol3, *lol3, *lol3, *lol3, *lol3, *lol3, *lol3, *lol3, *lol3]
  lol5: [*lol4, *lol4, *lol4, *lol4, *lol4, *lol4, *lol4, *lol4, *lol4]
";
        write(tmp.path(), "bomb/file.yaml", yaml);
        let strict = LoadPolicy {
            max_file_bytes: 8 * 1024 * 1024,
            max_retry_count: u32::MAX,
            min_cron_interval_secs: 0,
            block_private_networks: false,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        let err = load_file_with_policy(tmp.path(), &tmp.path().join("bomb/file.yaml"), &strict)
            .expect_err("canonical billion-laughs should be refused pre-parse");
        let msg = err.to_string();
        assert!(
            msg.contains("billion-laughs"),
            "err should name the guard: {msg}",
        );
    }

    #[test]
    fn benign_anchor_use_under_caps_still_loads() {
        // A legitimate single-anchor use case — defining a shared
        // structure once — must still work at the default caps.
        let tmp = TempDir::new().unwrap();
        let yaml = "\
job:
  trigger: off
  type: exec
  command: /bin/true
  _defaults: &d { retry: 1 }
  ref: *d
";
        write(tmp.path(), "ok/file.yaml", yaml);
        let strict = LoadPolicy {
            max_file_bytes: 8 * 1024 * 1024,
            max_retry_count: u32::MAX,
            min_cron_interval_secs: 0,
            block_private_networks: false,
            dev_fixture_action: DevFixtureAction::Ignore,
            max_anchors_per_file: 32,
            max_anchor_depth: 4,
        };
        // Load may still fail for unrelated reasons (unknown fields in
        // our mini-schema) — the regression we pin here is that the
        // anchor check does NOT refuse a benign single-anchor file.
        match load_file_with_policy(tmp.path(), &tmp.path().join("ok/file.yaml"), &strict) {
            Ok(_) => {}
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    !msg.contains("billion-laughs"),
                    "benign single-anchor file must not trip the billion-laughs guard; got: {msg}",
                );
            }
        }
    }

    #[test]
    fn time_window_open_ended() {
        let start_only = TimeWindow {
            start_ms: Some(100),
            end_ms: None,
        };
        assert!(!start_only.allows(50));
        assert!(start_only.allows(100));
        assert!(start_only.allows(i64::MAX));

        let end_only = TimeWindow {
            start_ms: None,
            end_ms: Some(100),
        };
        assert!(end_only.allows(i64::MIN));
        assert!(end_only.allows(100));
        assert!(!end_only.allows(101));

        let unbounded = TimeWindow::default();
        assert!(unbounded.allows(i64::MIN));
        assert!(unbounded.allows(i64::MAX));
    }
}
