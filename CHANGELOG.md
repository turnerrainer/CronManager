# Changelog

All notable changes to CronManager will be documented in
this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **Preflight banned-defaults check wired into boot**. New
  `src/preflight.rs` module (vendors
  `preflight/banned-defaults.json` via `include_str!`) runs after
  config load and before any listener bind. Checks:
  - Every config leaf with a secret-shaped suffix
    (`/password`, `/secret`, `/token`, `/key`, `/bearer`,
    `/api_key`, `/*_password`, etc.) against literals + substrings
    + Shannon entropy.
  - CronManager-scoped env rules: `CRONMANAGER_DB_PASSWORD` must
    be set under strict env_mode (prod / staging), and its value
    must not match the banned-literals registry.
  - URL-ish config fields against `banned_url_defaults`
    (`localhost`, `host.docker.internal`, `127.0.0.1`,
    `httpbin.org`) — FATAL under prod, WARN otherwise.

  `APP_ENV` (or `ENVIRONMENT` / `DEPLOY_ENV`) determines strictness:
  `dev` collapses most Fatals to Warn so local work isn't blocked;
  any unrecognised value lands on `prod` for safety. On any Fatal
  under strict env_mode, `main()` logs every finding and exits
  with code 78 (EX_CONFIG). Previews are redacted (`ab***yz`) so
  log lines never carry the full secret. Pentest-readiness Tier-1.
- **D3-DSL-Debug-1 — gate shipped sample DSL behind dev-fixture
  pattern**. Moved `DSL/samples/shell/hello-world.yaml` and
  `DSL/samples/http/health-check.yaml` (the two deep-dive-flagged
  files that fired every 10 / 5 minutes against `httpbin.org`
  without operator knowledge) to `DSL/dev-fixtures/shell/` and
  `DSL/dev-fixtures/http/`. Added `/dev-fixtures/` to
  `env_safety::DEV_ONLY_DSL_PATTERNS` so the existing
  `allow_dev_fixture_dsls=false` posture refuses them on non-dev
  `APP_ENV`. Dev deployments still get the demos (with a WARN);
  prod boots refuse them before the first fire. Pentest-readiness
  Tier-1.
- **D2-JobName-1 — validate job + group names at DSL load**. Added
  `JobKey::validated(group, name, source_path) -> Result` in
  `src/dsl/mod.rs` that enforces
  `^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$` on both identifiers.
  The DSL loader now calls `validated` per-record, so a job named
  `../../../etc/passwd`, `name\r\nX-Injected`, `--help`, `name/slash`,
  unicode, NUL byte, oversize (>64), or empty is refused with a
  clear diagnostic (flowing through the FN2 per-file skip-and-warn
  path). Leading `-` is banned so a job name can never become an
  argv flag at any downstream use. Infallible `JobKey::new` kept
  for test / internal use where values have already been validated
  at the load boundary. Pentest-readiness Tier-1.
- **D1-YAML-1 — YAML billion-laughs defence on DSL loader**. Added
  two new `SecurityConfig` knobs — `max_anchors_per_file` (default
  32) and `max_anchor_depth` (default 4) — plus a pre-parse heuristic
  in `src/dsl/loader.rs` that scans the raw YAML text for `&anchor`
  definitions and `*alias` references BEFORE handing the body to
  `serde_yaml_ng::from_str`. Files that exceed either cap are
  refused with a clear "billion-laughs guard" diagnostic. New
  tests pin the canonical nine-level nine-anchor amplifier payload
  (~400 B, ~9^9 nodes if parsed) as rejected, plus an
  anchor-density guard, plus an anti-regression test that a legit
  YAML with `&` inside a string / comment / URL query still loads.
  The pre-parse check is O(n) in the raw text size — no code path
  can OOM before the check completes. Pentest-readiness Tier-1.
- **P0-V1-2 — document secret-mount recipe in
  `docker-compose.yml`**. Added prominent `# NOTE: in production,
  mount this via Docker/K8s secrets, not env` comments at both
  password env-var sites plus a full copy-paste override recipe at
  the file tail showing `secrets:` top-level + per-service mount
  via `POSTGRES_PASSWORD_FILE`. The default compose file still
  uses env-vars (simplest for dev / zero-config), but operators
  now have the drop-in override for prod. Pentest-readiness
  Tier-1.
- **P0-V1-1 — drop `:-cronmanager_password` default from
  `docker-compose.yml`**. All three
  `${CRONMANAGER_DB_PASSWORD:-cronmanager_password}` occurrences
  (lines 10, 40, 42) now use `${CRONMANAGER_DB_PASSWORD:?...}` so
  `docker compose up` fails fast when the env var is unset instead
  of silently falling back to a hard-coded default password. No
  matching `:-password` style fallbacks found elsewhere in the
  repo. Pentest-readiness Tier-1.
- Fix the red `security` workflow (daily scheduled runs failing since
  at least 2026-11-05). Three new RustSec advisories hit an unchanged
  `Cargo.lock`:
  - `RUSTSEC-2026-0386` (tokio `AsyncFd` I/O-safety unsoundness;
    failed `cargo audit` and `cargo deny`): `tokio` 1.53.1 → 1.54.1.
    CronManager does not use `AsyncFd`.
  - `RUSTSEC-2026-0486` (rustix xattr unsoundness, dev-only via
    `tempfile`): `rustix` 1.1.4 → 1.1.6.
  - `RUSTSEC-2026-0459` (`libsqlite3-sys` bundled SQLite CVE): ignored
    in `.cargo/audit.toml` with rationale + review date. The crate is
    only in `Cargo.lock` because `sqlx` lists its optional sqlite
    backend; it is not in the build graph (`cargo tree --target all
    -e all -i libsqlite3-sys` is empty), and no fixed `sqlx-sqlite`
    exists (0.8.x and 0.9.0 pin `libsqlite3-sys` < 0.38).

## [0.3.0-alpha] - 2026-10-22

Minor bump — one feature with a potentially breaking default. 303
tests pass (was 289 on 0.2.4-alpha; +14 env_safety / loader /
YAML-parse coverage).

### Added

- **FLEET-STRONGHOLDS §11.3 — dev-fixture DSL gate** (closes #54,
  via PR #55). CronManager adopts the cross-service pattern that
  refuses dev / mock / test / example DSL files in non-dev
  environments. New config field:
  `security.allow_dev_fixture_dsls: bool` (default `false`, alias
  `allowDevFixtureDsls`). Case-insensitive, POSIX-slash normalised
  substring match against every file path under `dsl_path`.

  Fixture patterns (intentionally narrow — the shipped
  `DSL/samples/` tree walks clean):
  ```
  dev-login, mock-, -mock, /test/, example-, -example,
  /dev/, /mocks/
  ```

  Behaviour matrix:

  | `APP_ENV` | `allow_dev_fixture_dsls` | File matches a pattern → |
  |---|---|---|
  | dev / development / local | any | WARN, load continues |
  | not-dev | true | WARN, load continues (operator opt-in) |
  | not-dev | false (default) | **Fatal error**, boot refuses |

  Gate is wired through both boot (`main.rs`) and `/reload`
  (`src/router.rs`) so a mock DSL dropped at runtime is caught
  too. The pattern match bubbles a fatal error out of the walk —
  it is a security-posture violation, not an authoring bug, so
  it does NOT flow through the FN2 skip-and-warn path.

### Changed

- **BREAKING (operator-visible, config-driven)**: operators whose
  `dsl_path` contains files matching any fixture pattern will see
  those files refuse to load after upgrade under non-dev
  `APP_ENV`. Three resolution paths:

  1. **Rename** the files out of the pattern list (recommended) —
     `mock-upstream.yaml` → `upstream-stub.yaml`.
  2. **Opt out** with `security.allow_dev_fixture_dsls: true` and
     accept the doctor WEAK + env_safety §11.2 posture WARN.
  3. Set `APP_ENV=dev` (also permits weak credentials — not
     recommended for staging/prod).

  The gate does not touch deployments where no file matches a
  pattern. The shipped `DSL/samples/` tree (`hello-world`,
  `time-bounded`, `manual-trigger`, `post-webhook`, `backup`,
  `health-check`, `examples`, `manual-script`) is pattern-clean —
  `examples.yaml` is distinct from `example-` which requires a
  trailing dash.

- **`env_safety::posture_checks_for` recognises
  `allow_dev_fixture_dsls=true` as unsafe-in-prod** (same class
  as `allow_dangerous_env_overrides=true`, `trust_network=true`).
  Under `APP_ENV=production`, the opt-out trips the §11.2 posture
  WARN; `cronmanager doctor` lists it as WEAK with the full
  fixture-pattern list in the message.

## [0.2.4-alpha] - 2026-10-15

One feature on top of `0.2.3-alpha`. Not required by upgraders;
empty default = no behaviour change. 289 tests pass (was 275 on
0.2.3-alpha; +14 invariant / pentest / end-to-end coverage).

### Added

- **`security.allowed_private_hosts`** (closes #49, via PR #51
  superseding #50) — per-hostname exception to the SSRF
  pre-flight. HTTP jobs whose URL host is listed may resolve to
  RFC 1918 / loopback / CGNAT / ULA addresses while
  `block_private_networks` stays `true`, so cluster-internal
  targets (e.g. `http://ruuter-internal:8080`,
  `http://my-svc.ns.svc.cluster.local`) work under a non-dev
  `APP_ENV`. Previously the only option was
  `block_private_networks: false`, which `env_safety` refuses
  outside `dev` — the operator either lost every cluster-internal
  job or lost the posture gates.

  Exact, case-insensitive match (trailing dot folded); no
  wildcards, no suffix matching. Permitted entry characters are
  RFC 1035 hostname chars (ASCII letters/digits/hyphen/dot) plus
  underscore for k8s / DNS SRV compatibility. Entries that can
  never match a URL host (`*`, `*.svc.cluster.local`, `svc?x`,
  IP literals, scheme/port/path markers, whitespace, control
  bytes) are ignored at normalisation with a doctor WEAK + boot
  WARN. Link-local and cloud metadata addresses
  (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`,
  `::ffff:169.254.169.254`), unspecified, multicast, and
  broadcast stay refused even for listed hosts.

  Config field accepts both snake_case (`allowed_private_hosts`)
  and camelCase (`allowedPrivateHosts`) via `#[serde(alias)]`;
  `deny_unknown_fields` catches typos like
  `allowed_private_host` (singular). `cronmanager doctor` lists
  valid entries as INFO.

### Changed

- **Boot WARN when `allowed_private_hosts` is set alongside
  `block_private_networks: false`.** The allowlist is inert in
  that combination because every private address is already
  permitted; the operator most likely wanted the allowlist
  *instead of* the kill switch, not alongside it. See PR #51.

- **Error message on SSRF-refused HTTP job** now points at
  `security.allowed_private_hosts` instead of suggesting
  `block_private_networks=false`. CLAUDE.md troubleshooting
  updated to lead with the allowlist and demote the kill switch
  to a dev-only last resort.

## [0.2.3-alpha] - 2026-10-14

One headline feature + two CI unblockers on top of `0.2.2-alpha`.
Not required by upgraders; new field defaults preserve existing
behaviour. 266 tests pass (was 244 on 0.2.2-alpha; +22 header
coverage).

### Added

- **HTTP jobs accept `headers:` and `headerEnvs:`** (closes #39,
  via PR #46 superseding #40). Two optional YAML fields on
  `type: http` jobs:
  ```yaml
  headers:
    X-Source: cronmanager
  headerEnvs:
    X-Internal-Service-Token: INTERNAL_SERVICE_TOKEN
  ```
  `headerEnvs` holds env-var NAMES (same convention as
  `security.per_group_token_envs`); values are resolved at fire
  time, never stored in `JobKind`, never logged, never persisted,
  and marked sensitive on the HTTP/2 wire via
  `HeaderValue::set_sensitive(true)`. Rotating the backing env
  needs no `/reload`.

  Load-time validation refuses: invalid header name, forbidden
  framing header (`host`, `content-length`, `transfer-encoding`,
  `connection`, `upgrade`, `te`, `trailer` — case-insensitive),
  HTTP/2 pseudo-headers (`:authority`, `:method`, `:path`,
  `:scheme`, `:status`), same header set in both maps, malformed
  env-var name (empty, leading digit, non-alnum/_), literal value
  that isn't a valid header value, env var unset / empty / not a
  valid header value. Attacker-controlled CRLF-injection payloads
  in env values are refused at both load AND fire with anti-leak
  error strings. One file failing header validation is skipped
  with ERROR; sibling files load normally (per the per-file
  skip-and-warn rule).

  In-crate shape change: `JobKind::Http` gains
  `headers: Vec<HttpHeader>`; `HttpExecutor::execute` takes a
  `headers: &[HttpHeader]` argument. No external semver impact —
  CronManager ships as a binary, not a library.

### Changed

- **Empty env values are now rejected at `headerEnvs:` load**
  (new loudness). An empty `Authorization:` or service-token
  header is a 100% config bug — some upstreams accept it as
  "no auth" and return 200. Fails loudly at load, not silently
  at fire. See PR #46.

### Security

- **CI unblocker — ignore RUSTSEC-2024-0449** (closes #41, via
  PR #45). `unsafe-libyaml` is unmaintained (upstream archived
  2024-03-25). Pulled in transitively via `serde_yaml_ng`; the
  advisory itself states "No safe upgrade is available". YAML is
  only read from operator-controlled files, never over the wire —
  exposure is nil. Mirrored in `.cargo/audit.toml` and `deny.toml`
  with 2027-01-31 review date.

### Build

- **CI unblocker — bump `async-trait` 0.1.91 → 0.1.92** (closes
  #43, via PR #45). Rust 1.99.0 stabilised a new
  `clippy::double_must_use` lint that fires inside the proc-macro
  expansion of `async-trait 0.1.91`. The 0.1.92 release resolves
  the lint in generated code (upstream #303). Patch bump via
  `Cargo.lock` only; `Cargo.toml` spec `async-trait = "0.1"`
  already permits it.

## [0.2.2-alpha] - 2026-09-18

h2ck.me v1 audit-cycle round — closes six findings surfaced in
`h2ck.me/projects/CronManager-on-Rust/v1/NEXT-TASKS.md` (2026-09-17).
Every fix / feature landed as its own one-issue-one-branch-one-PR
per the project's ops policy: PRs #20, #22, #24, #26, #28, #30.

239 tests pass (was 223 on 0.2.1-alpha; added +6 lock-order pin,
+3 405 pins, +1 axum shutdown wiring, +1 SIGTERM handler unit,
+3 offline-mode dispatch/env, +7 doctor findings + render); `cargo
fmt --check` + `cargo clippy --all-targets -- -D warnings` +
`cargo audit --deny warnings` + `cargo deny check all` + `mdbook
build` all clean.

Patch version bump. CronManager ships as a binary, not a library
— there are no external Rust API consumers — so the two additive
items with in-crate shape implications (new `ExecutionStatus::Offline`
variant, new `ExecutorBundle.offline_mode: bool` field) don't
warrant a minor bump on their own. Config / DSL / HTTP / CLI
surface stays fully backward-compatible with 0.2.1-alpha; every
new lever defaults to the pre-existing behaviour
(`CRONMANAGER_OFFLINE` unset = 100% behavioural parity).

Ships on `dev` only. `main` remains at `0.1.4-alpha`.

### Added

- **`cronmanager doctor` CLI subcommand** — synchronous offline
  config audit. Loads the same config the boot path would, runs
  every check `main.rs` runs (env-safety, refuse-to-start, DSL
  path existence, database env, weak posture flags) and prints
  severity-prefixed findings (`FATAL` / `BREAK` / `WEAK` / `INFO`).
  Exits `1` on any FATAL. Never binds a listener, never touches
  the DB. Wire into container `HEALTHCHECK` or pre-deploy CI.
  Adopts FLEET-STRONGHOLDS §8.2 (XTR-pattern). (h2ck.me v1 T-19,
  PR #30.)
- **`CRONMANAGER_OFFLINE=true`** env-var lever — short-circuits
  every HTTP + shell dispatch. One history row per fire records
  `status=OFFLINE`, no network call, no child process. Boot
  emits a WARN and doctor surfaces an INFO. Truthy values:
  `true` / `1` / `yes` / `on` (case-insensitive). New
  `ExecutionStatus::Offline` variant with label `OFFLINE` — the
  `job_execution_history.status` column is `VARCHAR(50)` so no
  migration is required. New public `ExecutorBundle.offline_mode:
  bool` field. Adopts FLEET-STRONGHOLDS §9.1. (h2ck.me v1 U15,
  PR #28.)
- **Graceful shutdown on SIGTERM (unix) + SIGINT / Ctrl+C** —
  `axum::serve(..).with_graceful_shutdown(shutdown_signal())`
  drains in-flight requests when the container orchestrator
  sends SIGTERM (`docker stop`, k8s pod eviction). Before this
  change, in-flight requests were aborted mid-flight and their
  history rows lost. New `src/signal.rs` module holds the
  future. Windows: only Ctrl+C is available; tokio's ctrl_c
  handler covers both platforms. New `libc` dev-dependency
  (SIGTERM-to-self regression pin). (h2ck.me v1 T-18 /
  FLEET §34.4, PR #26.)

### Changed

- **`tower_http::RequestBodyLimitLayer` 413 body** is now
  structured JSON matching every other failure path in the
  codebase: `{"error":"request_too_large","message":"...","limit":N}`.
  Previously the layer emitted a bare-text body that JSON clients
  couldn't parse. New `structured_error_body_middleware` in
  `src/router.rs`, wired outside the body-limit layer via
  `from_fn_with_state`. Handler-generated 413s (e.g.
  `TooManyQueryParams`) that already carry `application/json`
  pass through untouched. (h2ck.me v1 T-15 /
  FLEET-STRONGHOLDS §U10, PR #22.)

### Fixed

- **`Scheduler::describe_running` lock-order inversion risk** —
  the method used to acquire `running` then `jobs` and hold both
  simultaneously, while every other acquisition site
  (`stop`, `trigger_now`, `reload_from`) takes at most one at a
  time. Any future caller going `jobs`→`running` could have
  deadlocked. `describe_running` now snapshots `running` under
  its own lock (cloning JobKey + started_at_ms + schedule),
  releases it, then takes `jobs` for the per-key `last_result`
  lookup. No method in `src/scheduler.rs` holds both
  simultaneously anymore. Regression pin
  (`describe_running_and_reload_do_not_deadlock`) hammers
  `describe_running` + `reload_from` + `stop` concurrently for
  500 ms with a 10 s timeout guard. (h2ck.me v1 T-5 /
  2026-09-17 concurrency mini-audit R-4, PR #20.)
- **mdbook-linkcheck failure on CHANGELOG version headings** —
  the linkcheck flagged `## [0.2.1-alpha]` / `## [0.2.0-alpha]`
  as "potential incomplete link" (pre-existing failure on
  `dev`). Add explicit link definitions at the bottom of
  CHANGELOG.md — the Keep-a-Changelog idiom — so linkcheck
  resolves them.

### Tests

- **405 Method Not Allowed regression pins** — axum's
  `MethodRouter` already emits 405 with the correct `Allow:`
  header when the path matches but the method doesn't, but no
  regression tests locked the behaviour. New
  `wrong_method_on_health_returns_405_with_allow_header`,
  `wrong_method_on_execute_returns_405`, and
  `unknown_path_still_returns_404` guard against a future
  `Router::fallback` refactor silently downgrading to 404 or
  vice versa. (h2ck.me v1 T-17 / RFC 7231 §7.4.1, PR #24.)

## [0.2.1-alpha] - 2026-09-14

Security-patch republish of `0.2.0-alpha`. Application code is
byte-identical to `0.2.0-alpha`; the only source change is the
Dockerfile runtime layer, which now runs `apt-get -y upgrade`
before installing runtime dependencies. This absorbs Debian
security-channel patches on top of the pinned `debian:13.6-slim`
base.

### Why

Trivy on the `0.2.0-alpha` publish flagged 12 upstream-fixed
CVEs (9 HIGH + 3 CRITICAL) in the runtime layer — `gzip`,
`libpcre2-8-0`, `libsqlite3-0`, and `perl-base`. The pinned
base image tag froze at v0.1.4-alpha release time, so any CVE
patched in Debian's security channel since then wasn't reaching
the built image. The Trivy failure blocked cosign signing —
`v0.2.0-alpha` images landed on both registries but are UNSIGNED
and carry the 12 CVEs.

### Yank notice

`v0.2.0-alpha` is **yanked**. The git tag stays in place as
historical record; the GH Release carries a yanked notice
pointing at `v0.2.1-alpha`. Registry artefacts for
`v0.2.0-alpha` remain (immutable-tag discipline) but SHOULD NOT
be pulled — they are unsigned AND carry the 12 known CVEs.

### Changed

- **`Dockerfile`** runtime layer now runs `apt-get update && apt-get
  -y upgrade` before installing runtime deps. Every build picks
  up the latest security-channel patches without moving off the
  pinned base tag. No layer-caching regression — buildx
  cache-from GHA still hits when only source (not the Dockerfile)
  changes.
- **`Cargo.toml`, `Cargo.lock`, `VERSION`, `docker-compose.yml`,
  `README.md`, `book/src/introduction.md`** — version bumped
  `0.2.0-alpha` → `0.2.1-alpha` (atomic per DEV-REQUIREMENTS §8).

### No functional change

223 tests pass (identical to `0.2.0-alpha`). `cargo fmt --check`
+ `cargo clippy --all-targets -- -D warnings` + `cargo audit`
+ `cargo deny check all` + `( cd book && mdbook build )` all
clean. No Rust source touched — every symbol / API / config
field / DSL shape from `0.2.0-alpha` carries forward unchanged.

## [0.2.0-alpha] - 2026-09-13

h2ck.me v2 audit round + Buerostack fleet-strongholds adoption.
Closes every break-test finding surfaced after `0.1.4-alpha`
merged (FN1, FN2, FN3, FN5, FN9, FN-LOG-1..4, F-CM-1, F-CM-4),
the F-CM-2 per-group-token feature request, the FN7/FN8 DSL
list-form request, and all four PR-review v2 backlog nits. Also
adopts four cross-service `FLEET-STRONGHOLDS.md` patterns (§1.6
W3C traceparent propagation, §5.1 default security response
headers, §11.1 credential-safety gate, §11.2 posture-safety
gate).

223 tests pass (was 156); `cargo audit` clean; `cargo deny check
all` clean; `cargo clippy --all-targets -- -D warnings` clean;
`mdbook build` + linkcheck clean. Minor version bump because
`JobKind::Exec` changes shape (`command: String` →
`argv: Vec<String>`) — any downstream consumer constructing a
`JobSpec` directly must update the fixture. Config / DSL / HTTP
surface stays backward-compatible: every new field defaults to
the pre-existing behaviour.

Ships on `dev` only. `main` remains at `0.1.4-alpha` until the
project reaches prod-ready state.

### Added

- **`/healthz` public alias** for `/health` — Kubernetes
  `livenessProbe` default binds cleanly without a token.
  (h2ck.me FN1 / F-CM-4.)
- **`security.expose_jobs_publicly` / `security.expose_running_publicly`**
  — optional gate on `/jobs*` and `/running*` recon endpoints.
  Default `true` for backward compat; boot WARN when left `true`
  with a token configured. (h2ck.me FN3 / F-CM-1.)
- **`security.per_group_token_envs: BTreeMap<String, String>`** —
  optional scoped tokens per group. When populated,
  `/execute/:g/:j`, `/stop/:g/:j`, `/reload/:g` accept EITHER the
  master admin token OR the group-specific token. Values are
  env-var names — no raw tokens in the config file. Missing envs
  WARN at boot and the group falls back to master-only.
  (h2ck.me F-CM-2.)
- **DSL `command:` accepts YAML list form** — explicit-argv
  passthrough for shell jobs that need `sh -c "…"` semantics.
  String form (JVM parity: whitespace-tokenised) remains
  supported. (h2ck.me FN7 + FN8.)
- **`env_safety` module** — reads `APP_ENV` / `ENVIRONMENT` /
  `DEPLOY_ENV` (first match wins, unknown values fail-safe to
  `Production`) and REFUSES to boot in non-`dev` when weak
  credentials or unsafe posture flags are present. Weak-pattern
  list covers `changeit`, `password`, `01234`, `dev-`, `-test`,
  `example`, `test-admin-token`, plus min-length checks (32 for
  tokens, 12 for passwords). In `dev` the same conditions
  produce WARN and boot continues. (FLEET-STRONGHOLDS §11.1 +
  §11.2.)
- **Default security response headers** — Content-Security-Policy,
  Strict-Transport-Security, X-Frame-Options DENY,
  X-Content-Type-Options nosniff, Referrer-Policy no-referrer on
  every response, including error paths. (FLEET §5.1.)
- **W3C Trace Context response headers** — `traceparent` +
  `x-trace-id` on every response. Inbound `traceparent` is
  inherited when well-formed (version=00, 32-hex trace-id
  ≠ all-zeros); fresh 32-hex uuid otherwise. (FLEET §1.6.)
- **Per-request access log** — one INFO line per completed
  request: `http_request_completed method=X route=Y status=Z
  duration_us=… trace_id=…`. Matched route pattern only (never
  raw URI), never headers/bodies, never client IP. SOC 2 CC7.2 /
  ISO 27001 A.12.4 compliance. (h2ck.me FN-LOG-3.)
- **Auth-fail WARN with client_ip_hash + route + reason** — every
  admin-gate reject emits a structured line with a PII-safe
  SHA-256 short-hash of the client IP, the matched route
  pattern, and a distinguishable reason (missing header vs
  wrong token). Enables blocklist derivation from logs without
  exposing raw IPs. (h2ck.me FN-LOG-2.)
- **`tower_http::TimeoutLayer`** wraps the whole request/body-
  read/handler/response-write against `limits.request_timeout_secs`.
  Kills slow-drip and slow-loris style requests that used to
  bypass the executor-level timeout. (h2ck.me FN5.)
- **`sha2` direct dep + `security::short_client_hash`** — PII-safe
  short-hash helper. `tower-http` gains the `timeout` feature.

### Changed

- **⚠️ `JobKind::Exec.command: String` → `argv: Vec<String>`** —
  shape change to the executor API. Loader normalises both DSL
  forms (string / list) to argv before the executor sees them.
  Any Rust fixture constructing a `JobSpec` directly must update
  the field. `JobKind::exec_command_display()` returns the argv
  space-joined for logs / display. (h2ck.me FN7 + FN8.)
- **DSL loader skips-and-warns on per-file errors** — one bad
  file no longer aborts the whole boot / `/reload`. Bad files
  log at ERROR (naming source path + reason); sibling good files
  register. If EVERY file fails, boot succeeds with 0 jobs plus
  a distinguishable WARN. Only `read_dir` failures remain fatal.
  (h2ck.me FN2.)
- **`PostgresRecorder` sanitises `response_body` BEFORE persist**
  — new `security::sanitize_for_persistence` runs first, then
  `truncate_response_body` applies the 64 KiB head+tail cap.
  Downstream DB-row viewers see escaped CR/LF/ANSI; raw bytes
  no longer land in the row. (h2ck.me PR-review v1 nit #3.)
- **`ReloadGate` memory bounded** — opportunistic stale eviction
  (entries older than `10 × min_interval_secs`) plus hard cap
  at 1024 distinct groups on the write path. Behavioural no-op
  for deployments with < 1024 groups. (h2ck.me PR-review v1
  nit #1.)
- **Log stream is plain-text under Docker / systemd** —
  `tracing_subscriber::fmt()` only emits ANSI colour codes when
  stderr is a TTY. SIEM parsers see clean bytes. (h2ck.me
  FN-LOG-1.)
- **`admin_gate` extracts group from URL path** and checks both
  master AND group-specific tokens in parallel via
  `subtle::ConstantTimeEq` so a caller can't time which token
  was consulted. (F-CM-2.)
- **`docker-compose.yml`**: `read_only: true` on the cronmanager
  service — rootfs is immutable; `/tmp` stays writable via
  `tmpfs` (64 MiB). Any shell job needing persistent scratch
  points at a bind-mounted volume added by the operator.
  (h2ck.me FN9.) Image tag bumped from the stale `0.1.0-alpha.1`
  to track the crate version.
- **`main.rs` uses `into_make_service_with_connect_info::<SocketAddr>`**
  so `admin_gate` receives the peer address for the auth-fail
  log line.

### Tests / hardening (in commits, not surfaced to end users)

- 14 new `env_safety::tests` unit tests (env classification,
  weak-value detection, enforce_* behaviour).
- 5 new `traceparent::tests` unit tests.
- 7 new integration tests for the F-CM-2 per-group-token accept /
  reject matrix.
- 5 new integration tests for FN3 recon-endpoint gating.
- 4 new loader tests for the two DSL command forms.
- 2 new shell-executor tests for the argv shape.
- Regression pin `trust_network_true_with_token_set_still_enforces_gate`
  (h2ck.me PR-review nit #4) locks in the invariant that
  `admin.trust_network=true` never silently disables the runtime
  token check.
- Regression pin `slow_body_upload_hits_request_deadline` drives
  a raw TCP socket to verify the FN5 fix.
- Regression pin `every_response_carries_security_headers` walks
  four routes and validates all five FLEET §5.1 headers.
- Regression pins `every_response_carries_traceparent_headers` +
  `traceparent_inherits_inbound_trace_id`.

### Documentation

- `CLAUDE.md`: new "Breaking / non-obvious changes in `0.2.0-alpha`"
  section with 15 numbered items covering every code / config /
  DSL surface change; expanded boot-log triage tables; two-form
  `command:` guide; Rust-fixture update pattern; hard rule that
  version bumps / tags / GitHub Releases require explicit
  maintainer approval regardless of invocation mode. Records
  that `main` is intentionally frozen at `0.1.4-alpha` until
  prod-ready.
- `book/src/configuration.md`: field reference gains the three
  new SecurityConfig knobs; new "Per-group admin tokens" and
  "Environment-aware boot safety gates" subsections; two-form
  `command:` documentation with worked "why the string form
  breaks for shell quoting" example; REST-API table gains an
  Auth column and the `/healthz` alias; new "Every response
  carries" / "Access logging" / "Log stream is plain-text under
  Docker / systemd" subsections.
- `book/src/failure-modes.md`: status table gains 401 / 403 / 408 /
  413 too_many_query_params / 429 too_many_requests; common
  causes gains skip-and-warn / env-safety / slow-body triage.

## [0.1.4-alpha] - 2026-09-06

Security hardening pass in response to the h2ck.me pre-publication
audit (`../h2ck.me/projects/CronManager-on-Rust/v1/AUDIT.md`). All
findings addressed and validated by h2ck.me
(`v1/PR-REVIEWS/3-89bce00.md` — ✅ approve). 156 tests pass
(was 90); `cargo audit` clean; `cargo deny check` clean;
`cargo clippy --all-targets -- -D warnings` clean; `mdbook build`
+ linkcheck clean. Also bundles the Snyk-flagged runtime base
image bump `debian:bookworm-slim` → `debian:13.6-slim` (PR #2).

Version jump `0.1.0-alpha.3` → `0.1.4-alpha` is intentional
(alignment with the fleet's shared version counter); no
intermediate alpha tags exist.

### Added

- **`admin` config block** — bearer-token gate on
  `POST /execute`, `POST /stop`, `POST /reload`. Token comes from
  the env var named by `admin.bearer_token_env`
  (default `CRONMANAGER_ADMIN_TOKEN`). Constant-time comparison
  via `subtle::ConstantTimeEq`. Case-insensitive scheme name per
  RFC 6750. Read-only endpoints (`/health`, `/jobs`, `/running`,
  `/actuator/*`) stay open. `admin.trust_network=true` disables
  the boot-time refusal to start on non-loopback binds without a
  token. (Finding C1.)
- **`security` config block** — every hardening cap is
  operator-tunable, and every cap emits a WARN at boot if
  loosened from the default. Fields: `block_private_networks`,
  `allow_dangerous_env_overrides`, `max_query_params`,
  `max_dsl_file_bytes`, `dsl_load_timeout_secs`, `max_retry_count`,
  `min_cron_interval_secs`, `stored_response_body_max_bytes`,
  `reload_min_interval_secs`.
- **Bounded query-string extractor** — `POST /execute/…` refuses
  requests with more than `security.max_query_params` pairs
  (default 64). Structured `413` naming the count + cap.
  (Finding C2.)
- **SSRF pre-flight** — HTTP job URLs are refused at load if the
  host is a literal private / loopback / link-local / ULA IP
  (IPv4, IPv6, and IPv4-mapped IPv6). At fire time, hostnames
  are DNS-resolved and refused if any returned address is
  non-routable. Reqwest redirects are DISABLED so a legit upstream
  can't 302 the executor into a metadata endpoint.
  (Finding H1.)
- **Log-injection sanitiser** — captured shell stderr / non-2xx
  HTTP response bodies are stripped of CR/LF/ANSI/control bytes
  before landing in error strings that get logged. Cap at 4 KiB
  per log stanza. DB rows retain a larger head+tail slice via
  `truncate_response_body`. (Finding H2.)
- **Dangerous-env blacklist** — `/execute` refuses env overrides
  for `PATH`, `LD_*`, `DYLD_*`, `PYTHONPATH`, `NODE_OPTIONS`,
  `RUBYOPT`, `PERL5OPT`, `JAVA_TOOL_OPTIONS`, and the loader-hook
  families. Case-insensitive. Response is `403 forbidden` naming
  the offending key. (Finding H3.)
- **`/reload` per-group throttle** — second reload within
  `security.reload_min_interval_secs` for the same group returns
  `429 too_many_requests` with `retry_after_secs`. (Finding H4.)
- **DSL file-size cap + load wall-clock timeout** — per-file YAML
  refused at load if bigger than `security.max_dsl_file_bytes`
  (default 1 MiB). Full walk wrapped in a `tokio::time::timeout`
  under `spawn_blocking`, default 15s. (Finding M1.)
- **retryCount cap** — DSL with `retryCount >
  security.max_retry_count` rejected at load. WARN above 5.
  (Finding M2.)
- **High-frequency cron WARN** — jobs whose next two fires are
  less than `security.min_cron_interval_secs` apart emit a WARN
  at load naming the job + interval. (Finding M3.)
- **Override audit log** — INFO log per `/execute` call lists the
  applied override KEYS (never values). (Finding M4.)
- **History row body truncation** — `response_body` capped at
  `security.stored_response_body_max_bytes` (default 64 KiB) per
  row via head+tail slice with an inline marker. New migration
  adds a compound `(job_group, job_name, execution_time DESC)`
  index. (Finding M5.)

### Fixed

- Reqwest client no longer follows redirects (was up to 10 by
  default). See the SSRF pre-flight addition.
- HTTP upstream error bodies were logged verbatim including
  attacker-controlled CRLF / ANSI. Now sanitised.

### Migration

Existing operators on loopback / private-network deployments need
no changes — the gate short-circuits when no token is configured
and every new default is safe. Public / internet-exposed
deployments now MUST either:

1. Set `CRONMANAGER_ADMIN_TOKEN` and pass
   `Authorization: Bearer <token>` on every state-changing call, or
2. Set `admin.trust_network=true` if a reverse proxy / service
   mesh authenticates every request before it reaches the process.

Otherwise the process refuses to start with an explanatory error.

## [0.1.0-alpha.3] - 2026-08-05

CI housekeeping. No product changes — same binary behaviour, same
image contents, same 90-test suite (0 failures).

### Changed

- Bumped all workflow actions to Node-24-native majors, silencing
  the "Node.js 20 is deprecated" annotation surfaced on the
  alpha.2 publish run:
  - `actions/checkout`              v4 → v5
  - `actions/cache`                 v4 → v6
  - `actions/upload-pages-artifact` v3 → v5
  - `actions/deploy-pages`          v4 → v5
  - `docker/build-push-action`      v6 → v7
  - `docker/login-action`           v3 → v4
  - `docker/setup-buildx-action`    v3 → v4
  - `docker/setup-qemu-action`      v3 → v4

## [0.1.0-alpha.2] - 2026-08-05

JVM-compatibility hardening pass. No breaking changes for existing
CronManager-on-Rust users. Every JVM sample DSL still loads
unchanged; the JVM `application.yml` shape now fails loudly with a
diagnostic that shows the fix.

### Added

- **JVM `application.yml` compat aliases** — the four JVM camelCase
  field names (`configPath`, `appRootPath`, `allowedOrigins`,
  `shellEnvironment`) bind to their Rust snake_case counterparts
  via `#[serde(alias)]`.
- **String-form `allowed_origins`** — the JVM comma-separated
  string form is accepted in addition to the YAML list form.
- **JVM Spring wrapper rejection** — pasting a JVM
  `application.yml` verbatim (top-level `application:` / `spring:` /
  `management:` / `logging:`) is caught at boot with a diagnostic
  that names the wrapper and shows the inline fix.
- **Actuator alias endpoints** — `GET /actuator/health` (aliased
  to `/health`) and `GET /actuator/info`.
- **Trailing-slash routes** — `GET /jobs/` and `GET /running/` now
  work in addition to the no-slash form, matching JVM Spring's
  auto-normalisation.
- **Inbound request body cap wired** — `limits.max_request_bytes`
  is now enforced via `tower_http::limit::RequestBodyLimitLayer`.
  Bodies over the cap return `413 request_too_large`. (The field
  was previously parsed but unused.)
- **Boot-time diagnostic pass** — one INFO summary of every config
  field at startup, plus WARNs for likely-footgun values
  (`allowed_origins` containing `"*"`, disabled timeouts).
- **Log-line grep parity with JVM** — per-DSL-file INFO on load,
  per-group INFO summary, per-job scheduler INFO, per-attempt
  DEBUG, per-retry WARN, success-after-retry INFO,
  all-attempts-failed ERROR, ignore-failures WARN.
- **mdBook: samples cookbook + JVM porting quickref** — two new
  book pages covering every feature and every JVM field rename.
- **JVM sample corpus in CI** — the upstream JVM `DSL/samples/**`
  fixtures mirrored verbatim under `compat/dsl/` and parsed on
  every build.

### Changed — silent-drop hardening

- `#[serde(deny_unknown_fields)]` on every config and DSL struct
  (`AppConfig`, `Limits`, `DatabaseCfg`, DSL job). A typo like
  `dslpath:` or `retryCoun: 3` is a hard load error, not a silent
  no-op.
- HTTP method whitelist enforced at load
  (`GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS` only).
- `trigger: true` explicitly rejected.

### Fixed

- `InvalidConfig` error variant replaces generic 500s when the
  config file structurally can't load. Returns
  `400 invalid_config`.

### Tests

- +7 tests in `tests/compat_parse.rs` (JVM sample corpus).
- +10 tests in `tests/deny_unknown.rs` (silent-drop regressions).
- +5 tests in `tests/router_integration.rs` (actuator aliases,
  trailing-slash routes, `413` on oversized body).
- +11 unit tests in `src/config.rs`.

Total suite: **90 tests, 0 failures.**

## [0.1.0-alpha.1] - 2026-07-31

Initial alpha. Rust reimplementation of the Spring Boot / Quartz
[CronManager](https://github.com/buerokratt/CronManager) scaffolded
per the Buerostack `DEV-REQUIREMENTS.md` ruleset.

### Added

- **Scheduler** — Quartz-style cron expression firing per job,
  built on `cron::Schedule` + per-job Tokio tasks. Supports the
  `?` day-of-month / day-of-week wildcards used by the JVM
  ancestor.
- **HTTP job executor** — GET/POST/PUT/DELETE/PATCH via `reqwest`
  with configurable timeout, retry-with-delay, and
  `ignoreFailures` semantics faithful to the JVM implementation.
- **Shell job executor** — spawns via `tokio::process::Command`
  with an opt-in `allowedEnvs` whitelist and a `shell_timeout_secs`
  wall-clock cap that SIGKILLs runaway processes.
- **YAML DSL loader** — walks `dsl_path` recursively; group names
  are derived from the relative path (`DSL/samples/http/x.yaml` →
  `samples-http-x`), matching JVM behaviour. Manual-only jobs
  supported via `trigger: off` (or `trigger: false`).
- **Time-window jobs** — `startDate`/`endDate` (Unix millis)
  silently skip fires outside the window. History records the
  skip as `SKIPPED`.
- **REST API** — `/health`, `/`, `/jobs`, `/jobs/{group}`,
  `/running`, `/running/{group}`, `POST /execute/{group}/{job}`,
  `POST /stop/{group}/{job}`, `POST /reload/{group}`. Structured
  JSON error bodies on every failure path.
- **Body size caps + timeouts** — `limits.max_request_bytes`,
  `limits.max_response_bytes`, `limits.request_timeout_secs`,
  `limits.shell_timeout_secs` per DEV-REQUIREMENTS §5.3.
- **CORS** — `tower_http::cors::CorsLayer` gated on
  `allowed_origins`. Empty list disables CORS entirely.
- **Execution history** — optional TimescaleDB persistence via
  `sqlx`. Schema mirrors the JVM Liquibase changelog: hypertable
  on `execution_time`, retention policy (90 days), hourly + daily
  continuous aggregates.
- **Container image** — multi-stage `rust:1.88-slim` →
  `debian:bookworm-slim`, non-root uid 1000, tini PID 1,
  `HEALTHCHECK` hitting `/health`.
- **Hardened compose file** — `cap_drop: ALL`,
  `no-new-privileges:true`, `tmpfs: /tmp`, cpu/memory limits.
- **CI** — four workflows: `tests.yml` (fmt + clippy + build +
  test on amd64 + arm64, docs-build with linkcheck), `security.yml`
  (`cargo audit` + `cargo deny` daily), `publish.yml` (multi-arch
  build, Trivy scan, per-arch smoke test, cosign keyless signing),
  `docs.yml` (mdBook → GitHub Pages).
- **Docs** — mdBook with introduction, getting-started,
  configuration, failure-modes, changelog. Everything runnable
  as-shown.

### Structural

- Full Buerostack Rust project layout per
  [`../DEV-REQUIREMENTS.md`](https://github.com/Buerostack/Ruuter-on-Rust/blob/dev/DEV-REQUIREMENTS.md):
  `HANDOFF.md`, `SECURITY.md`, `STANDARDS.md`, `NOTICE`,
  `VERSION`, `deny.toml`, `.cargo/audit.toml`, `book/`, `tasks/`.

[Unreleased]: https://github.com/turnerrainer/cronmanager/compare/v0.3.0-alpha...HEAD
[0.3.0-alpha]: https://github.com/turnerrainer/cronmanager/releases/tag/v0.3.0-alpha
[0.2.4-alpha]: https://github.com/turnerrainer/cronmanager/releases/tag/v0.2.4-alpha
[0.2.3-alpha]: https://github.com/turnerrainer/cronmanager/releases/tag/v0.2.3-alpha
[0.2.2-alpha]: https://github.com/turnerrainer/cronmanager/releases/tag/v0.2.2-alpha
[0.2.1-alpha]: https://github.com/turnerrainer/cronmanager/releases/tag/v0.2.1-alpha
[0.2.0-alpha]: https://github.com/turnerrainer/cronmanager/releases/tag/v0.2.0-alpha
[0.1.4-alpha]: https://github.com/turnerrainer/cronmanager/releases/tag/v0.1.4-alpha
[0.1.0-alpha.3]: https://github.com/turnerrainer/cronmanager/releases/tag/v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/turnerrainer/cronmanager/releases/tag/v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/turnerrainer/cronmanager/releases/tag/v0.1.0-alpha.1
