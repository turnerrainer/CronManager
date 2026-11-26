//! CronManager entry point.
//!
//! Assembles: config → history recorder → executor bundle →
//! DSL loader → scheduler → axum router → serve.

use cronmanager::{
    config::AppConfig, doctor, dsl::loader, env_safety, executor::ExecutorBundle,
    history::postgres::PostgresRecorder, history::NoopRecorder, preflight, router,
    scheduler::Scheduler, signal::shutdown_signal,
};
use std::sync::Arc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // h2ck.me v1 T-19: `cronmanager doctor` is a synchronous
    // offline config audit — never binds a listener, never touches
    // the DB. Handled before tracing init so the operator's stdout
    // isn't polluted with the fmt subscriber's boot lines.
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "doctor") {
        let code = doctor::cli_entry()?;
        std::process::exit(code);
    }

    // Audit LOG-v1 FN-LOG-1: emit ANSI colour codes only when stderr is
    // a TTY. Under Docker / systemd, ship plain-text logs for SIEM.
    use std::io::IsTerminal;
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_ansi(std::io::stderr().is_terminal())
        .init();

    let version = env!("CARGO_PKG_VERSION");
    tracing::info!("cronmanager v{} starting", version);

    let (cfg, cfg_source) = AppConfig::load_or_default()?;
    match cfg_source {
        Some(p) => tracing::info!("loaded config from {}", p.display()),
        None => tracing::info!("using built-in defaults (no cronmanager.yaml found)"),
    }
    // Boot-time diagnostic pass — a single INFO summary of every
    // config field plus WARNs for values that would surprise an
    // operator (e.g. `allowed_origins: ["*"]`, disabled timeouts,
    // missing admin token, permissive SSRF posture).
    cfg.boot_diagnostics();

    // FLEET-STRONGHOLDS §11 — env-aware safety gates. In non-dev
    // environments (APP_ENV / ENVIRONMENT / DEPLOY_ENV) refuse to
    // start when weak/default credentials or unsafe posture flags
    // are present. In `dev` these become WARN and boot continues.
    // Unknown environment strings fail-safe to Production.
    let env = env_safety::Environment::from_env();
    tracing::info!(target: "env_safety", "detected environment: {env:?}");
    if let Err(msg) = env_safety::enforce_creds(env, &env_safety::cred_checks_for(&cfg)) {
        return Err(anyhow::anyhow!(msg));
    }
    if let Err(msg) = env_safety::enforce_posture(env, &env_safety::posture_checks_for(&cfg)) {
        return Err(anyhow::anyhow!(msg));
    }

    // Pentest-readiness Tier-1 — preflight banned-defaults check.
    // After config load, before any listener bind. Refuses to boot
    // (exit 78 / EX_CONFIG) when a known-default credential, a
    // low-entropy secret, a banned literal, or a banned-default URL
    // is in the resolved config OR the env. Under APP_ENV=dev the
    // same hits downgrade to WARN so local work isn't blocked.
    // See src/preflight.rs + preflight/banned-defaults.json.
    let preflight_mode = preflight::EnvMode::from_env_string(
        std::env::var("APP_ENV")
            .or_else(|_| std::env::var("ENVIRONMENT"))
            .or_else(|_| std::env::var("DEPLOY_ENV"))
            .unwrap_or_default()
            .as_str(),
    );
    let cfg_json = serde_json::to_value(&cfg)
        .map_err(|e| anyhow::anyhow!("preflight: failed to serialise config as JSON: {e}"))?;
    preflight::run_or_exit(&cfg_json, preflight_mode);

    let bind = format!("0.0.0.0:{}", cfg.port);
    let admin_token = cfg.resolve_admin_token();
    // Refuse-to-start check: if the bind is non-loopback AND
    // there's no admin token AND the operator hasn't opted out
    // via `admin.trust_network=true`, abort with an error that
    // names the env var + the bind so the fix is obvious. See
    // src/router.rs::refuse_to_start_without_token.
    if let Err(msg) = router::refuse_to_start_without_token(&cfg, &bind, admin_token.is_some()) {
        return Err(anyhow::anyhow!(msg));
    }

    // History recorder: Postgres if a DSN is configured and
    // reachable, otherwise Noop.
    let history: Arc<dyn cronmanager::history::HistoryRecorder> = match cfg.database_dsn()? {
        Some(dsn) => {
            let redacted = redact_password(&dsn);
            tracing::info!("history: connecting to {}", redacted);
            match PostgresRecorder::connect(&dsn, cfg.security.stored_response_body_max_bytes).await
            {
                Ok(r) => {
                    tracing::info!("history: enabled (migrations applied)");
                    Arc::new(r)
                }
                Err(e) => {
                    // A misconfigured DB should not kill the
                    // scheduler entirely — degrade to Noop
                    // with a loud WARN so ops can fix it.
                    tracing::error!("history: falling back to noop — DB unreachable: {e}");
                    Arc::new(NoopRecorder)
                }
            }
        }
        None => {
            tracing::info!("history: disabled (no database.url configured)");
            Arc::new(NoopRecorder)
        }
    };

    let bundle = ExecutorBundle::new(&cfg, history)?;
    if bundle.offline_mode {
        // FLEET-STRONGHOLDS §9.1 / h2ck.me v1 U15 — surface the
        // offline lever at boot so an operator glancing at the
        // container log immediately sees why zero jobs are firing
        // any external side effects.
        tracing::warn!(
            "CRONMANAGER_OFFLINE=true — every job dispatch will be short-circuited to status=OFFLINE; no HTTP or shell side effects will execute"
        );
    }
    let scheduler = Scheduler::new(bundle);

    // FLEET-STRONGHOLDS §11.3 — dev-fixture DSL gate. In non-dev
    // environments (APP_ENV/ENVIRONMENT/DEPLOY_ENV != dev), any
    // file whose path matches a documented dev-fixture pattern
    // (dev-login, mock-, -mock, /test/, example-, -example,
    // /dev/, /mocks/) is refused at load. The
    // `security.allow_dev_fixture_dsls=true` opt-out downgrades
    // to WARN in every environment.
    let dev_fixture_action =
        env_safety::DevFixtureAction::from_env(env, cfg.security.allow_dev_fixture_dsls);
    let jobs = loader::load_all_bounded(
        &cfg.dsl_path,
        cfg.security.max_dsl_file_bytes,
        std::time::Duration::from_secs(cfg.security.dsl_load_timeout_secs),
        cfg.security.max_retry_count,
        cfg.security.min_cron_interval_secs,
        cfg.security.block_private_networks,
        dev_fixture_action,
        cfg.security.max_anchors_per_file,
        cfg.security.max_anchor_depth,
    )
    .await?;
    let job_count = jobs.len();
    scheduler.register_all(jobs.into_iter().map(|j| j.spec));
    tracing::info!("scheduler: {} job(s) registered", job_count);

    // Resolve per-group tokens (h2ck.me F-CM-2) BEFORE moving cfg
    // into an Arc — resolve_per_group_tokens reads env vars named
    // by cfg.security.per_group_token_envs. Empty map for
    // deployments that don't opt in.
    let per_group_tokens = cfg.resolve_per_group_tokens();
    let cfg_arc = Arc::new(cfg);
    let mut state = router::AppState::new(cfg_arc.clone(), scheduler);
    if let Some(token) = admin_token {
        state = state.with_admin_token(token);
    }
    if !per_group_tokens.is_empty() {
        state = state.with_per_group_tokens(per_group_tokens);
    }
    let app = router::build(state);

    tracing::info!("listening on {}", bind);
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    // Wrap the service with `ConnectInfo<SocketAddr>` so the
    // admin_gate middleware can hash the client IP into
    // auth-failure log lines (h2ck.me FN-LOG-2). Tests use the
    // simpler `axum::serve(listener, app)` shape and get `None`
    // for the client field — the log line still emits, just
    // without the hash.
    //
    // h2ck.me v1 T-18 / FLEET §34.4 — with_graceful_shutdown lets
    // the process finish in-flight requests when the container
    // orchestrator sends SIGTERM (docker stop, k8s pod eviction).
    // Without it the receive-side would abort mid-request and job
    // history rows could be lost. See `shutdown_signal()` for the
    // event set.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    tracing::info!("shutdown complete");
    Ok(())
}

/// Redact the password field of a Postgres URL for log lines —
/// belt-and-braces defense against a config typo dumping the
/// secret into the container log. Handles both `postgres://` (the
/// scheme we build) and `jdbc:postgresql://` (in case an operator
/// pastes a JVM-style DSN while diagnosing).
fn redact_password(dsn: &str) -> String {
    // Strip the `jdbc:` prefix if present so `://` splitting works
    // on `jdbc:postgresql://host/db` as well as `postgres://…`.
    let (prefix, rest) = match dsn.strip_prefix("jdbc:") {
        Some(inner) => ("jdbc:", inner),
        None => ("", dsn),
    };
    if let Some(idx) = rest.find("://") {
        let (scheme, after) = rest.split_at(idx + 3);
        if let Some(at) = after.find('@') {
            let (userinfo, tail) = after.split_at(at);
            let user = match userinfo.find(':') {
                Some(i) => &userinfo[..i],
                None => userinfo,
            };
            return format!("{}{}{}:***{}", prefix, scheme, user, tail);
        }
    }
    dsn.to_string()
}
