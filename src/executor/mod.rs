//! Job executors — one impl per job kind.
//!
//! `dispatch` is the entry point the scheduler calls per fire:
//! it picks the right executor based on `spec.kind`, walks the
//! retry loop, and returns the final outcome. Every attempt is
//! recorded via the shared history recorder.

use crate::config::AppConfig;
use crate::dsl::{JobKind, JobSpec};
use crate::error::CronManagerError;
use crate::history::{ExecutionStatus, HistoryEntry, HistoryRecorder};
use chrono::Utc;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Notify;

pub mod http;
pub mod shell;

/// Result of a full retry sequence.
#[derive(Debug, Clone)]
pub struct DispatchOutcome {
    pub status: ExecutionStatus,
    pub attempts: u32,
    pub last_error: Option<String>,
}

/// Extra environment for a shell invocation. Comes from
/// query params on `POST /execute/{group}/{job}`; each key is
/// exported to the child only if the job's `allowedEnvs` opts
/// in.
#[derive(Debug, Clone, Default)]
pub struct DispatchExtras {
    pub env_overrides: Vec<(String, String)>,
}

/// Shared executor bundle. Cloned into each per-job scheduler
/// task; every inner client is `Arc`-backed so cloning is cheap.
#[derive(Clone)]
pub struct ExecutorBundle {
    pub http: http::HttpExecutor,
    pub shell: shell::ShellExecutor,
    pub history: Arc<dyn HistoryRecorder>,
    /// FLEET-STRONGHOLDS §9.1 / h2ck.me v1 U15 — when true,
    /// `dispatch` short-circuits every HTTP and shell job, records a
    /// history row with status=OFFLINE, and returns without touching
    /// the network or forking a process. Read from
    /// `CRONMANAGER_OFFLINE=true` at boot; see
    /// [`ExecutorBundle::offline_from_env`].
    pub offline_mode: bool,
}

impl ExecutorBundle {
    pub fn new(
        cfg: &AppConfig,
        history: Arc<dyn HistoryRecorder>,
    ) -> Result<Self, CronManagerError> {
        Ok(Self {
            http: http::HttpExecutor::with_ssrf_policy(
                &cfg.limits,
                cfg.security.block_private_networks,
            )?
            .with_allowed_private_hosts(cfg.security.split_allowed_private_hosts().0),
            shell: shell::ShellExecutor::new(cfg),
            history,
            offline_mode: Self::offline_from_env(),
        })
    }

    /// Read `CRONMANAGER_OFFLINE` and return true iff the value
    /// parses as a truthy string. Accepts `true`, `1`, `yes`, `on`
    /// (case-insensitive). Anything else — including unset — is
    /// false. Kept as an associated function so tests can drive the
    /// bundle offline by setting `offline_mode = true` directly.
    pub fn offline_from_env() -> bool {
        Self::parse_offline(std::env::var("CRONMANAGER_OFFLINE").ok().as_deref())
    }

    /// Pure parser behind [`Self::offline_from_env`]. Split out so
    /// tests can cover every accepted spelling without mutating the
    /// process-global environment (which races with any concurrent
    /// test that builds an `ExecutorBundle`).
    pub(crate) fn parse_offline(raw: Option<&str>) -> bool {
        match raw {
            Some(v) => matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "yes" | "on"
            ),
            None => false,
        }
    }

    /// Execute one full dispatch (all retries, all history rows).
    /// `cancel` is signalled by `POST /stop`; the retry loop
    /// checks it between attempts and shell/HTTP executors race
    /// it against the in-flight future.
    pub async fn dispatch(
        &self,
        spec: &JobSpec,
        extras: DispatchExtras,
        cancel: Arc<Notify>,
    ) -> DispatchOutcome {
        // h2ck.me v1 U15 / FLEET-STRONGHOLDS §9.1: bypass the
        // network / process entirely. Records one history row with
        // status=OFFLINE so downstream reports can distinguish
        // "outage lever pulled" from "job legitimately succeeded"
        // and from "job legitimately failed". Returns immediately —
        // no retry loop, no cancellation dance, no side effect.
        if self.offline_mode {
            return self.offline_stub(spec).await;
        }

        let max_attempts = spec.retry.count + 1;
        let mut last_error: Option<String> = None;

        // Snapshot for logs — group/name/method/url are cheap to
        // clone once, avoids re-borrowing spec inside the loop.
        let group = spec.key.group.clone();
        let name = spec.key.name.clone();
        let (http_method_log, http_url_log): (Option<String>, Option<String>) = match &spec.kind {
            JobKind::Http { method, url, .. } => (Some(method.clone()), Some(url.clone())),
            JobKind::Exec { .. } => (None, None),
        };

        for attempt in 1..=max_attempts {
            let started = Instant::now();
            let attempt_at = Utc::now();

            // Per-attempt DEBUG log — mirrors JVM
            // `HttpHelper.java:39`.
            match &spec.kind {
                JobKind::Http { method, url, .. } => tracing::debug!(
                    "http: attempt {}/{} for {} {} ({}/{})",
                    attempt,
                    max_attempts,
                    method,
                    url,
                    group,
                    name
                ),
                JobKind::Exec { argv, .. } => tracing::debug!(
                    "shell: attempt {}/{} for {} ({}/{})",
                    attempt,
                    max_attempts,
                    argv.join(" "),
                    group,
                    name
                ),
            }

            let result = match &spec.kind {
                JobKind::Http {
                    method,
                    url,
                    headers,
                } => self
                    .http
                    .execute(method, url, headers, cancel.clone())
                    .await
                    .map(HttpDispatchResult::from_ok)
                    .map_err(HttpDispatchResult::from_err),
                JobKind::Exec { argv, allowed_envs } => self
                    .shell
                    .execute(argv, allowed_envs, &extras.env_overrides, cancel.clone())
                    .await
                    .map(HttpDispatchResult::from_shell_ok)
                    .map_err(HttpDispatchResult::from_shell_err),
            };
            let duration_ms = started.elapsed().as_millis() as i64;

            // Structured logs mirroring the JVM `HttpHelper` /
            // shell log lines: INFO on retry-success, WARN per
            // failed retry, ERROR/WARN at end of the retry loop.
            match (&result, attempt, max_attempts) {
                (Ok(_), a, _) if a > 1 => match (&http_method_log, &http_url_log) {
                    (Some(m), Some(u)) => tracing::info!(
                        "http: request succeeded on attempt {}/{} for {} {} ({}/{})",
                        a,
                        max_attempts,
                        m,
                        u,
                        group,
                        name
                    ),
                    _ => tracing::info!(
                        "shell: request succeeded on attempt {}/{} ({}/{})",
                        a,
                        max_attempts,
                        group,
                        name
                    ),
                },
                (
                    Err(HttpDispatchResult {
                        error_message: Some(msg),
                        ..
                    }),
                    a,
                    max,
                ) if a < max => match (&http_method_log, &http_url_log) {
                    (Some(m), Some(u)) => tracing::warn!(
                        "http: attempt {}/{} failed for {} {} ({}/{}): {}",
                        a,
                        max,
                        m,
                        u,
                        group,
                        name,
                        msg
                    ),
                    _ => tracing::warn!(
                        "shell: attempt {}/{} failed ({}/{}): {}",
                        a,
                        max,
                        group,
                        name,
                        msg
                    ),
                },
                _ => {}
            }

            let (status_for_history, err_for_next_iter, response_body, http_status_code) =
                match &result {
                    Ok(HttpDispatchResult {
                        response_body,
                        http_status_code,
                        ..
                    }) => (
                        ExecutionStatus::Success,
                        None,
                        response_body.clone(),
                        *http_status_code,
                    ),
                    Err(HttpDispatchResult {
                        error_message,
                        http_status_code,
                        ..
                    }) => {
                        let s = if attempt < max_attempts {
                            ExecutionStatus::Retrying
                        } else {
                            ExecutionStatus::Failed
                        };
                        (s, error_message.clone(), None, *http_status_code)
                    }
                };

            // Special-case the shell timeout so it lands in
            // history as TIMEOUT, not FAILED.
            let status_for_history = if let Err(HttpDispatchResult {
                is_shell_timeout: true,
                ..
            }) = &result
            {
                ExecutionStatus::Timeout
            } else {
                status_for_history
            };

            let (method, url) = match &spec.kind {
                JobKind::Http { method, url, .. } => (Some(method.clone()), Some(url.clone())),
                JobKind::Exec { .. } => (None, None),
            };

            self.history
                .record(HistoryEntry {
                    execution_time: attempt_at,
                    job_name: spec.key.name.clone(),
                    job_group: spec.key.group.clone(),
                    job_type: spec.kind.type_label().to_string(),
                    duration_ms: Some(duration_ms),
                    status: status_for_history,
                    http_method: method,
                    http_url: url,
                    http_status_code,
                    attempt_number: attempt as i32,
                    max_attempts: max_attempts as i32,
                    response_body,
                    error_message: err_for_next_iter.clone(),
                })
                .await;

            match result {
                Ok(_) => {
                    return DispatchOutcome {
                        status: ExecutionStatus::Success,
                        attempts: attempt,
                        last_error: None,
                    };
                }
                Err(HttpDispatchResult {
                    is_shell_timeout, ..
                }) => {
                    last_error = err_for_next_iter;
                    if is_shell_timeout {
                        // Timeouts don't get retried — the job
                        // just hit the wall clock, retrying
                        // would hit it again.
                        return DispatchOutcome {
                            status: ExecutionStatus::Timeout,
                            attempts: attempt,
                            last_error,
                        };
                    }
                    if attempt < max_attempts {
                        // Wait, but race against cancellation.
                        let delay = spec.retry.delay;
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {},
                            _ = cancel.notified() => {
                                return DispatchOutcome {
                                    status: ExecutionStatus::Failed,
                                    attempts: attempt,
                                    last_error: Some("aborted by /stop".into()),
                                };
                            }
                        }
                    }
                }
            }
        }

        // All attempts exhausted. `ignoreFailures: true` maps
        // FAILED → SKIPPED for the caller's outcome but the
        // per-attempt history rows retain their real status.
        let final_status = if spec.retry.ignore_failures {
            match (&http_method_log, &http_url_log) {
                (Some(m), Some(u)) => tracing::warn!(
                    "http: ignoring failure after {} attempts for {} {} ({}/{})",
                    max_attempts,
                    m,
                    u,
                    group,
                    name
                ),
                _ => tracing::warn!(
                    "shell: ignoring failure after {} attempts ({}/{})",
                    max_attempts,
                    group,
                    name
                ),
            }
            ExecutionStatus::Skipped
        } else {
            let err_desc = last_error
                .clone()
                .unwrap_or_else(|| "no message".to_string());
            match (&http_method_log, &http_url_log) {
                (Some(m), Some(u)) => tracing::error!(
                    "http: all {} attempts failed for {} {} ({}/{}): {}",
                    max_attempts,
                    m,
                    u,
                    group,
                    name,
                    err_desc
                ),
                _ => tracing::error!(
                    "shell: all {} attempts failed ({}/{}): {}",
                    max_attempts,
                    group,
                    name,
                    err_desc
                ),
            }
            ExecutionStatus::Failed
        };
        DispatchOutcome {
            status: final_status,
            attempts: max_attempts,
            last_error,
        }
    }

    /// h2ck.me v1 U15 / FLEET §9.1: return an OFFLINE outcome
    /// without invoking any executor, and record it in history so
    /// downstream reports know a fire was intentionally stubbed.
    async fn offline_stub(&self, spec: &JobSpec) -> DispatchOutcome {
        let (method, url) = match &spec.kind {
            JobKind::Http { method, url, .. } => (Some(method.clone()), Some(url.clone())),
            JobKind::Exec { .. } => (None, None),
        };
        tracing::info!(
            job = %format!("{}/{}", spec.key.group, spec.key.name),
            kind = spec.kind.type_label(),
            "offline: dispatch stubbed by CRONMANAGER_OFFLINE=true — no side effect executed"
        );
        self.history
            .record(HistoryEntry {
                execution_time: Utc::now(),
                job_name: spec.key.name.clone(),
                job_group: spec.key.group.clone(),
                job_type: spec.kind.type_label().to_string(),
                duration_ms: Some(0),
                status: ExecutionStatus::Offline,
                http_method: method,
                http_url: url,
                http_status_code: None,
                attempt_number: 1,
                max_attempts: 1,
                response_body: None,
                error_message: Some("CRONMANAGER_OFFLINE=true".to_string()),
            })
            .await;
        DispatchOutcome {
            status: ExecutionStatus::Offline,
            attempts: 1,
            last_error: None,
        }
    }
}

/// Intermediate carrier used inside `dispatch` to unify HTTP + shell
/// outcomes for the history record.
struct HttpDispatchResult {
    pub response_body: Option<String>,
    pub http_status_code: Option<i32>,
    pub error_message: Option<String>,
    pub is_shell_timeout: bool,
}

impl HttpDispatchResult {
    fn from_ok(res: http::HttpAttempt) -> Self {
        Self {
            response_body: Some(res.body),
            http_status_code: Some(res.status as i32),
            error_message: None,
            is_shell_timeout: false,
        }
    }
    fn from_err(err: CronManagerError) -> Self {
        let http_status_code = match &err {
            CronManagerError::UpstreamHttpError { status, .. } => Some(*status as i32),
            _ => None,
        };
        Self {
            response_body: None,
            http_status_code,
            error_message: Some(err.to_string()),
            is_shell_timeout: false,
        }
    }
    fn from_shell_ok(res: shell::ShellAttempt) -> Self {
        Self {
            response_body: Some(res.stdout),
            http_status_code: None,
            error_message: None,
            is_shell_timeout: false,
        }
    }
    fn from_shell_err(err: CronManagerError) -> Self {
        let is_shell_timeout = matches!(err, CronManagerError::ShellTimeout { .. });
        Self {
            response_body: None,
            http_status_code: None,
            error_message: Some(err.to_string()),
            is_shell_timeout,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::dsl::{JobKey, JobSpec, RetryPolicy, TimeWindow, Trigger};
    use crate::history::{ExecutionStatus, HistoryEntry, HistoryRecorder};
    use async_trait::async_trait;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingRecorder(Arc<Mutex<Vec<HistoryEntry>>>);

    #[async_trait]
    impl HistoryRecorder for RecordingRecorder {
        async fn record(&self, entry: HistoryEntry) {
            self.0.lock().unwrap().push(entry);
        }
    }

    fn cfg() -> AppConfig {
        AppConfig {
            app_root_path: std::env::temp_dir(),
            ..AppConfig::default()
        }
    }

    fn http_job() -> JobSpec {
        JobSpec {
            key: JobKey::new("g", "http"),
            trigger: Trigger::Manual,
            window: TimeWindow::default(),
            retry: RetryPolicy::default(),
            kind: JobKind::Http {
                method: "GET".into(),
                // Non-routable IP — if offline_mode did NOT
                // short-circuit, the actual dispatch would either
                // hit SSRF pre-flight or time out on the socket.
                // With offline_mode the URL is never dialed.
                url: "http://example.invalid/".into(),
                headers: vec![],
            },
        }
    }

    fn shell_job() -> JobSpec {
        JobSpec {
            key: JobKey::new("g", "sh"),
            trigger: Trigger::Manual,
            window: TimeWindow::default(),
            retry: RetryPolicy::default(),
            kind: JobKind::Exec {
                // A command that WOULD fail if actually run — if
                // offline_mode did NOT stub, this would surface as
                // FAILED (nonexistent binary).
                argv: vec!["/definitely/nonexistent/binary".into()],
                allowed_envs: vec![],
            },
        }
    }

    #[tokio::test]
    async fn offline_mode_short_circuits_http_dispatch() {
        let rec = Arc::new(RecordingRecorder::default());
        let history: Arc<dyn HistoryRecorder> = rec.clone();
        let mut bundle = ExecutorBundle::new(&cfg(), history).unwrap();
        bundle.offline_mode = true;

        let outcome = bundle
            .dispatch(
                &http_job(),
                DispatchExtras::default(),
                Arc::new(Notify::new()),
            )
            .await;
        assert_eq!(outcome.status, ExecutionStatus::Offline);
        assert_eq!(outcome.attempts, 1);

        let rows = rec.0.lock().unwrap();
        assert_eq!(rows.len(), 1, "exactly one history row expected");
        assert_eq!(rows[0].status, ExecutionStatus::Offline);
        assert_eq!(
            rows[0].error_message.as_deref(),
            Some("CRONMANAGER_OFFLINE=true")
        );
        assert_eq!(rows[0].http_method.as_deref(), Some("GET"));
    }

    #[tokio::test]
    async fn offline_mode_short_circuits_shell_dispatch() {
        let rec = Arc::new(RecordingRecorder::default());
        let history: Arc<dyn HistoryRecorder> = rec.clone();
        let mut bundle = ExecutorBundle::new(&cfg(), history).unwrap();
        bundle.offline_mode = true;

        let outcome = bundle
            .dispatch(
                &shell_job(),
                DispatchExtras::default(),
                Arc::new(Notify::new()),
            )
            .await;
        assert_eq!(outcome.status, ExecutionStatus::Offline);

        let rows = rec.0.lock().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, ExecutionStatus::Offline);
        // Shell job → no http_* fields recorded.
        assert!(rows[0].http_method.is_none());
        assert!(rows[0].http_url.is_none());
    }

    /// Offline mode must NEVER resolve env vars for `headerEnvs`.
    /// Rationale: an offline fire is a dry-run — if an operator sets
    /// `CRONMANAGER_OFFLINE=true` precisely because the real secrets
    /// aren't provisioned yet, we can't fail the fire on a missing
    /// env. This test constructs a job that would 100% fail at fire
    /// time if offline were ever bypassed (headerEnv pointing at an
    /// unset var) and asserts the dispatch still records OFFLINE
    /// cleanly.
    #[tokio::test]
    async fn offline_mode_does_not_resolve_header_envs() {
        let rec = Arc::new(RecordingRecorder::default());
        let history: Arc<dyn HistoryRecorder> = rec.clone();
        let mut bundle = ExecutorBundle::new(&cfg(), history).unwrap();
        bundle.offline_mode = true;

        // Make sure the env is unset, even against a stray parallel
        // test that may have touched a sibling name.
        std::env::remove_var("CM_TEST_OFFLINE_HDR_UNSET");

        let spec = JobSpec {
            key: JobKey::new("g", "http-with-env"),
            trigger: Trigger::Manual,
            window: TimeWindow::default(),
            retry: RetryPolicy::default(),
            kind: JobKind::Http {
                method: "GET".into(),
                url: "http://example.invalid/".into(),
                headers: vec![crate::dsl::HttpHeader {
                    name: "x-token".into(),
                    source: crate::dsl::HeaderSource::Env("CM_TEST_OFFLINE_HDR_UNSET".into()),
                }],
            },
        };
        let outcome = bundle
            .dispatch(&spec, DispatchExtras::default(), Arc::new(Notify::new()))
            .await;
        assert_eq!(outcome.status, ExecutionStatus::Offline);
        let rows = rec.0.lock().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, ExecutionStatus::Offline);
    }

    /// A successful HTTP fire with an env-sourced header must leave
    /// NO trace of the resolved value in the persisted history row —
    /// not in `response_body`, not in `error_message`, not in the
    /// Debug formatting of the whole entry. Guards against a future
    /// refactor that accidentally captures request headers into the
    /// history record.
    #[tokio::test]
    async fn history_entry_has_no_header_env_value() {
        use crate::dsl::{HeaderSource, HttpHeader};

        let mut server = mockito::Server::new_async().await;
        let m = server
            .mock("GET", "/leak-check")
            .match_header("x-token", "sup3r-s3cr3t-xyz")
            .with_status(200)
            .with_body("ok")
            .create_async()
            .await;

        std::env::set_var("CM_TEST_HDR_HIST_LEAK", "sup3r-s3cr3t-xyz");
        let rec = Arc::new(RecordingRecorder::default());
        let history: Arc<dyn HistoryRecorder> = rec.clone();
        let mut cfg = cfg();
        // Keep the executor on the real HTTP path (not offline).
        cfg.security.block_private_networks = false;
        let bundle = ExecutorBundle::new(&cfg, history).unwrap();

        let spec = JobSpec {
            key: JobKey::new("g", "hist-leak-check"),
            trigger: Trigger::Manual,
            window: TimeWindow::default(),
            retry: RetryPolicy::default(),
            kind: JobKind::Http {
                method: "GET".into(),
                url: format!("{}/leak-check", server.url()),
                headers: vec![HttpHeader {
                    name: "x-token".into(),
                    source: HeaderSource::Env("CM_TEST_HDR_HIST_LEAK".into()),
                }],
            },
        };
        let outcome = bundle
            .dispatch(&spec, DispatchExtras::default(), Arc::new(Notify::new()))
            .await;
        assert_eq!(outcome.status, ExecutionStatus::Success);
        m.assert_async().await;

        let rows = rec.0.lock().unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        let dbg = format!("{row:?}");
        for leak in ["sup3r-s3cr3t-xyz", "sup3r", "s3cr3t"] {
            assert!(
                row.response_body
                    .as_deref()
                    .map(|b| !b.contains(leak))
                    .unwrap_or(true),
                "response_body leaked `{leak}`: {:?}",
                row.response_body
            );
            assert!(
                row.error_message
                    .as_deref()
                    .map(|e| !e.contains(leak))
                    .unwrap_or(true),
                "error_message leaked `{leak}`: {:?}",
                row.error_message
            );
            assert!(!dbg.contains(leak), "HistoryEntry Debug leaked `{leak}`");
        }
    }

    /// A FAILED HTTP fire (env unset at fire time) must still produce
    /// a history row whose error field names the env var but not any
    /// previously-cached value. Companion to the success-path test
    /// above.
    #[tokio::test]
    async fn history_entry_on_fire_time_env_failure_has_no_value() {
        use crate::dsl::{HeaderSource, HttpHeader};

        let rec = Arc::new(RecordingRecorder::default());
        let history: Arc<dyn HistoryRecorder> = rec.clone();
        let mut cfg = cfg();
        cfg.security.block_private_networks = false;
        // Avoid retry noise.
        let bundle = ExecutorBundle::new(&cfg, history).unwrap();

        std::env::remove_var("CM_TEST_HDR_HIST_FAIL");
        let spec = JobSpec {
            key: JobKey::new("g", "hist-fail"),
            trigger: Trigger::Manual,
            window: TimeWindow::default(),
            retry: RetryPolicy {
                count: 0,
                ..RetryPolicy::default()
            },
            kind: JobKind::Http {
                method: "GET".into(),
                // Routable (127.0.0.1:1) would hit a connection
                // refused; we never get there because the env check
                // fires first.
                url: "http://127.0.0.1:1/x".into(),
                headers: vec![HttpHeader {
                    name: "x-token".into(),
                    source: HeaderSource::Env("CM_TEST_HDR_HIST_FAIL".into()),
                }],
            },
        };
        let _ = bundle
            .dispatch(&spec, DispatchExtras::default(), Arc::new(Notify::new()))
            .await;
        let rows = rec.0.lock().unwrap();
        assert!(!rows.is_empty(), "expected at least one history row");
        let last = rows.last().unwrap();
        let dbg = format!("{last:?}");
        // Env NAME is OK to persist.
        if let Some(e) = &last.error_message {
            assert!(e.contains("CM_TEST_HDR_HIST_FAIL"), "name missing: {e}");
        }
        // No stale value anywhere.
        for leak in ["sup3r-s3cr3t", "s3cr3t-xyz", "v1", "v2"] {
            assert!(!dbg.contains(leak), "stale value leaked: {dbg}");
        }
    }

    /// Covers every accepted spelling of `CRONMANAGER_OFFLINE` via the
    /// pure parser. Deliberately does NOT call `std::env::set_var`:
    /// the earlier version did, and flipped the variable to `true`
    /// while other tests were building `ExecutorBundle`s, which made
    /// `history_entry_on_fire_time_env_failure_has_no_value` fail
    /// intermittently (bundle went offline, no real dispatch).
    #[test]
    fn offline_from_env_accepts_truthy_variants() {
        for v in ["true", "TRUE", "1", "yes", "on", "On", " true "] {
            assert!(
                ExecutorBundle::parse_offline(Some(v)),
                "{v:?} should be truthy"
            );
        }
        for v in ["false", "0", "no", "off", "", "banana"] {
            assert!(
                !ExecutorBundle::parse_offline(Some(v)),
                "{v:?} should be falsy"
            );
        }
        assert!(
            !ExecutorBundle::parse_offline(None),
            "unset should be falsy"
        );
    }
}
