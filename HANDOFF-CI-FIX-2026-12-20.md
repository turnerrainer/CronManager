# HANDOFF: red `security` workflow (yanked serde) + flaky unit test

Written 2026-12-20 for an LLM that will commit, push and verify on GitHub.
Repo: `https://github.com/turnerrainer/cronmanager` (Actions URL used by the
user: `https://github.com/turnerrainer/CronManager/actions`). Branch: `dev`
(default branch). Local path: `/home/rainer/Desktop/Buerostack/CronManager-on-Rust`.

Do NOT create or push a `main` branch (see CLAUDE.md).

## 1. Initial problem

The `security` workflow (`.github/workflows/security.yml`) was failing. It runs on
push/PR to `main`/`dev` and on a daily cron (`0 6 * * *`). The latest scheduled run
is 50621463673 (2026-12-20, branch `dev`). Roughly 23 of the last 46 `security`
runs had failed; the `tests` workflow (9/9) and `docs` (4 of 5) were green.

Both jobs in that workflow failed for one cause:

- `audit` runs `cargo audit --deny warnings`. Log excerpt:
  ```
  error: 3 denied warnings found!
  Crate: serde         Version: 1.0.229  Warning: yanked
  Crate: serde_core    Version: 1.0.229  Warning: yanked
  Crate: serde_derive  Version: 1.0.229  Warning: yanked
  ```
- `deny` runs `cargo deny check all`. `deny.toml` sets `[advisories] yanked = "deny"`,
  so the same three yanked crates fail it. I reproduced this locally with
  `cargo deny check advisories` (result: "advisories FAILED").

Root cause: `Cargo.lock` pinned serde, serde_core and serde_derive at 1.0.229, and
crates.io later yanked that release. Because the lockfile is unchanged, the failure
appears on the daily schedule even with no code change. It was not caused by code,
workflow config, or any advisory ignore list. `Cargo.toml` uses `serde = "1"`, so no
manifest change is needed.

## 2. Fixes made

### 2.1 Lockfile bump (the actual CI fix)
`cargo update -p serde` moved exactly three packages, nothing else
(`Cargo.lock`: 6 insertions, 6 deletions, just version and checksum lines):

| crate | before | after |
|---|---|---|
| serde | 1.0.229 | 1.0.230 |
| serde_core | 1.0.229 | 1.0.230 |
| serde_derive | 1.0.229 | 1.0.230 |

No change to `.cargo/audit.toml` or `deny.toml`. No new advisory ignores were added;
bumping is the correct fix, ignoring a yanked crate would not be.

### 2.2 Flaky test fix (found while validating; `src/executor/mod.rs`)
During the first full `cargo test` run on the new lockfile,
`executor::tests::history_entry_on_fire_time_env_failure_has_no_value` failed once
(`assert!(!rows.is_empty(), ...)` at the old line ~725). It passed alone and in
8/8 plus 8/8 repeat runs on both old and new lockfile, so it is not caused by the serde
bump. It was a latent race:

- `offline_from_env_accepts_truthy_variants` called `std::env::set_var("CRONMANAGER_OFFLINE", "true")`.
- `ExecutorBundle::new` reads that variable. Any test building a bundle while it was
  `true` got `offline_mode = true`, which stubs dispatch, so the history test saw
  the wrong behaviour.
- The test's own mutex did not help, since no other test takes it.

It would have turned the `tests` workflow red at random, so I fixed it:

- Added `pub(crate) fn parse_offline(raw: Option<&str>) -> bool` (pure parser).
  `offline_from_env()` now calls it with `std::env::var("CRONMANAGER_OFFLINE").ok().as_deref()`.
  Behaviour is identical: trim, ASCII-lowercase, accept `true|1|yes|on`, else false.
- Rewrote the test to call `parse_offline` directly. It no longer mutates the process
  environment. It also covers `None` and a padded `" true "`.
- No production behaviour changed.

### 2.3 New regression test file `tests/lockfile_hygiene.rs`
Offline guard (no network needed) that reads `Cargo.lock`:

- `lockfile_parser_finds_packages`: guards the guard (parser must find >100 packages).
- `no_known_yanked_versions_are_locked`: fails if any pair in `KNOWN_YANKED`
  (currently the three serde 1.0.229 crates) is locked. Append to this list when a
  new yank bites.
- `serde_family_is_at_or_above_floor_and_in_lockstep`: serde, serde_core and
  serde_derive each appear once, at >= 1.0.230, and all equal.
- `serde_semver_parser_orders_correctly`: unit check of the tiny semver comparer.

It uses a hand-rolled parser, so there is no new dependency.

## 3. Validation run (all on this machine, 2026-12-20)

Fail-before / pass-after proof for the new test:
- With the original `Cargo.lock` (`git show HEAD:Cargo.lock`): `lockfile_hygiene`
  gives 2 passed, 2 FAILED. The message names `serde 1.0.229, serde_core 1.0.229, serde_derive 1.0.229`.
- With the new `Cargo.lock`: 4 passed, 0 failed.

CI-equivalent gates, using the commands from `.github/workflows/tests.yml` and `security.yml`:

| gate | result |
|---|---|
| `cargo fmt --check` | OK |
| `cargo clippy --all-targets -- -D warnings` | exit 0 (a non-fatal manifest note about an unused `tower` dependency was printed; it was already there and I did not touch it) |
| `cargo build --release --locked --bin cronmanager` | OK (confirms lockfile is consistent with `--locked`) |
| `cargo test --release --no-fail-fast` | all green: lib 221, allowed_private_hosts 5, claude_md_examples 3, compat_parse 7, deny_unknown 18, history_postgres 3, http_headers 4, loader 10, lockfile_hygiene 4, router 25, security_hardening 33; 0 failures |
| `cargo audit --deny warnings` | exit 0 |
| `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok` |

Flake check after the fix: `cargo test --release --lib` run 25 times, 0 failures.
(Before the fix: 1 failure observed in the first cold full run; 0/16 on repeat, so
the race is intermittent.)

Not run locally: the Postgres-backed history tests (`history_postgres` passes
3 tests but they skip without a DB, as before), the Docker build, `mdbook` docs
build, and the `publish` workflow.

## 4. Files to commit

Commit ONLY these:
- `Cargo.lock`
- `src/executor/mod.rs`
- `tests/lockfile_hygiene.rs`
- `HANDOFF-CI-FIX-2026-12-20.md` (this file; optional)

Do NOT commit these pre-existing uncommitted changes. They are not part of this work,
and I did not inspect or alter them: `.dockerignore` (modified), `.gitignore`
(modified), `.github/dependabot.yml` (untracked), `docker-compose.override.yml`
(untracked), `postman/` (untracked). Stage by explicit path, never `git add -A`.
Leave existing `HANDOFF.md` untouched.

Suggested commit message:
```
fix(security): bump serde family 1.0.229 -> 1.0.230 (yanked); de-flake offline env test

- Cargo.lock: serde, serde_core, serde_derive 1.0.229 were yanked; cargo audit
  --deny warnings and cargo deny (yanked = "deny") failed daily.
- executor: split offline_from_env into pure parse_offline so the unit test no
  longer mutates CRONMANAGER_OFFLINE and races other tests.
- tests: add tests/lockfile_hygiene.rs to pin against known-yanked locks.
```
Optionally add a line to `CHANGELOG.md` under the unreleased/current section; this
was not done.

## 5. Deployment steps for you

1. `cd /home/rainer/Desktop/Buerostack/CronManager-on-Rust && git status` and confirm the
   branch is `dev` and the file list above matches.
2. Re-verify quickly before pushing: `cargo test --release --no-fail-fast`,
   `cargo audit --deny warnings`, `cargo deny check`.
   If `cargo audit` now reports a different new yanked crate or advisory, that is a new
   issue: bump it the same way (`cargo update -p <crate>`), add it to `KNOWN_YANKED`,
   and do not add ignores without rationale (see header of `.cargo/audit.toml`).
3. `git add Cargo.lock src/executor/mod.rs tests/lockfile_hygiene.rs HANDOFF-CI-FIX-2026-12-20.md`
   then commit with the message above. Remote `origin` is
   `https://github.com/turnerrainer/cronmanager.git`.
4. `git push origin dev`. Note: pushing to `dev` triggers `tests`, `security`
   and `docs`. No tag or release is needed; do not run `publish`.
5. Verify on GitHub: `gh run list --repo turnerrainer/CronManager --branch dev --limit 6`.
   Expected: `security` (jobs `audit` and `deny`) and `tests` succeed. Then run
   `gh workflow run security --repo turnerrainer/CronManager --ref dev` (if
   `workflow_dispatch` is not enabled this will error; the push run is enough) or wait
   for the next 06:00 UTC schedule.
6. If something is still red, fetch logs with
   `gh run view <id> --repo turnerrainer/CronManager --log-failed` and compare with
   section 1.

Note on the schedule: the daily failure comes from the default branch's lockfile.
The scheduled run reads `dev` (default branch), so the fix only takes effect once
pushed there.

## 6. Residual risks / observations

- A future yank of any other locked crate will again turn `security` red; the new test
  only knows the versions in `KNOWN_YANKED`. `cargo audit` in CI remains the real
  detector.
- `cargo deny` prints a non-fatal `advisory-not-detected` warning for
  `RUSTSEC-2023-0071` in `deny.toml` (the `rsa` crate no longer matches). The check
  still passes; cleaning that ignore is a separate decision and was not done.
- Dependabot config (`.github/dependabot.yml`) exists locally but untracked; committing
  it might have caught this earlier but is outside this task.
