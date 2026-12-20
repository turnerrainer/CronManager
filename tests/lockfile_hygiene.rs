//! Lockfile hygiene pins.
//!
//! Background: the daily `security` workflow runs
//! `cargo audit --deny warnings` and `cargo deny check` (with
//! `yanked = "deny"`). On 2026-12 the maintainers yanked serde
//! 1.0.229 (plus `serde_core` / `serde_derive` 1.0.229), which left
//! `Cargo.lock` pinning yanked crates and turned both jobs red.
//!
//! `cargo audit` needs network + the advisory DB, so it cannot run in
//! a plain `cargo test`. These tests are the offline half: they read
//! `Cargo.lock` and fail if a *known-yanked* version is pinned again,
//! or if the serde family drifts out of lockstep (serde and
//! serde_derive are released together; a mismatch is how the
//! `serde_core` split once broke builds).
//!
//! When a new version is yanked, append it to `KNOWN_YANKED`.

use std::collections::BTreeMap;

/// (crate, version) pairs that crates.io has yanked and that CI
/// (`cargo deny`, `yanked = "deny"`) rejects.
const KNOWN_YANKED: &[(&str, &str)] = &[
    ("serde", "1.0.229"),
    ("serde_core", "1.0.229"),
    ("serde_derive", "1.0.229"),
];

/// Minimum serde-family version known to be published and not yanked.
const SERDE_FLOOR: (u64, u64, u64) = (1, 0, 230);

/// Parse `[[package]]` blocks out of Cargo.lock into
/// name -> list of versions. Hand-rolled to avoid adding a TOML
/// dependency just for a test.
fn locked_packages() -> BTreeMap<String, Vec<String>> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock");
    let text = std::fs::read_to_string(path).expect("Cargo.lock must be readable");
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut name: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            name = None;
        } else if let Some(v) = line.strip_prefix("name = ") {
            name = Some(v.trim_matches('"').to_string());
        } else if let Some(v) = line.strip_prefix("version = ") {
            if let Some(n) = name.take() {
                out.entry(n)
                    .or_default()
                    .push(v.trim_matches('"').to_string());
            }
        }
    }
    out
}

fn parse_semver(v: &str) -> (u64, u64, u64) {
    let core = v.split(['-', '+']).next().unwrap();
    let mut it = core
        .split('.')
        .map(|p| p.parse::<u64>().expect("numeric semver part"));
    (
        it.next().unwrap(),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    )
}

#[test]
fn lockfile_parser_finds_packages() {
    // Guards the guard: if the parser silently returned nothing, the
    // other tests would pass vacuously.
    let pkgs = locked_packages();
    assert!(pkgs.len() > 100, "parsed only {} packages", pkgs.len());
    assert!(pkgs.contains_key("cronmanager"));
    assert!(pkgs.contains_key("serde"));
}

#[test]
fn no_known_yanked_versions_are_locked() {
    let pkgs = locked_packages();
    let hits: Vec<String> = KNOWN_YANKED
        .iter()
        .filter(|(n, v)| pkgs.get(*n).is_some_and(|vs| vs.iter().any(|x| x == v)))
        .map(|(n, v)| format!("{n} {v}"))
        .collect();
    assert!(
        hits.is_empty(),
        "Cargo.lock pins yanked crate versions: {hits:?}. \
         Run `cargo update -p <crate>` and re-run `cargo audit --deny warnings`."
    );
}

#[test]
fn serde_family_is_at_or_above_floor_and_in_lockstep() {
    let pkgs = locked_packages();
    let family = ["serde", "serde_core", "serde_derive"];
    let mut seen = Vec::new();
    for name in family {
        let vs = pkgs
            .get(name)
            .unwrap_or_else(|| panic!("{name} missing from Cargo.lock"));
        assert_eq!(vs.len(), 1, "{name} locked at multiple versions: {vs:?}");
        let v = &vs[0];
        assert!(
            parse_semver(v) >= SERDE_FLOOR,
            "{name} {v} is below the known-good floor {SERDE_FLOOR:?}"
        );
        seen.push(v.clone());
    }
    assert!(
        seen.windows(2).all(|w| w[0] == w[1]),
        "serde family out of lockstep: {seen:?}"
    );
}

#[test]
fn serde_semver_parser_orders_correctly() {
    assert!(parse_semver("1.0.229") < SERDE_FLOOR);
    assert!(parse_semver("1.0.230") >= SERDE_FLOOR);
    assert!(parse_semver("1.1.0") > SERDE_FLOOR);
    assert!(parse_semver("1.0.230-rc.1") >= SERDE_FLOOR);
}
