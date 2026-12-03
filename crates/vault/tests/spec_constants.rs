//! The Quint model `specs/custody_r2_gc.qnt` uses the real constants, in
//! minutes. Its proofs hold only while they match: this fails as soon as a
//! constant changes on one side and not the other.

use std::collections::HashMap;
use std::path::PathBuf;

use custody::{CLAIM_WINDOW_SECONDS, GARBAGE_GRACE_SECONDS, Lifetime, RESERVATION_FRESH_SECONDS, RESERVATION_SECONDS};
use vault::INCOMPLETE_FILE_SECONDS;

fn repo_file(path: &str) -> String {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(path);
    std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
}

/// Every `pure val NAME = <integer>` of the model.
fn model_constants() -> HashMap<String, i64> {
    repo_file("specs/custody_r2_gc.qnt")
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("pure val ")?;
            let (name, value) = rest.split_once('=')?;
            Some((name.trim().to_string(), value.trim().parse().ok()?))
        })
        .collect()
}

fn minutes(seconds: u32) -> i64 {
    assert_eq!(seconds % 60, 0, "the model counts whole minutes");
    i64::from(seconds / 60)
}

#[test]
fn the_model_uses_the_real_constants() {
    let model = model_constants();
    let expected = [
        ("GRACE", minutes(GARBAGE_GRACE_SECONDS)),
        ("RESERVATION", minutes(RESERVATION_SECONDS)),
        ("FRESH", minutes(RESERVATION_FRESH_SECONDS)),
        ("INCOMPLETE", minutes(INCOMPLETE_FILE_SECONDS)),
        ("CLAIM_WINDOW", minutes(CLAIM_WINDOW_SECONDS)),
    ];
    for (name, value) in expected {
        assert_eq!(model.get(name), Some(&value), "{name} in specs/custody_r2_gc.qnt");
    }
}

#[test]
fn the_model_lifetimes_are_the_real_bounds() {
    let spec = repo_file("specs/custody_r2_gc.qnt");
    let line = spec.lines().find(|l| l.trim().starts_with("pure val LIFETIMES")).expect("LIFETIMES");
    for lifetime in [Lifetime::MIN, Lifetime::ONE_HOUR, Lifetime::MAX] {
        let value = minutes(lifetime.seconds()).to_string();
        assert!(line.contains(&value), "LIFETIMES lacks {value}: {line}");
    }
}

#[test]
fn the_model_cron_and_lifecycle_are_the_deployed_ones() {
    let model = model_constants();
    let wrangler = repo_file("worker/wrangler.toml");
    assert!(wrangler.contains(r#"crons = ["*/15 * * * *"]"#), "cron changed in wrangler.toml");
    assert_eq!(model.get("CRON"), Some(&15));
    let deploy = repo_file(".github/workflows/deploy.yml");
    assert!(deploy.contains("--expire-days 8"), "lifecycle rule changed in deploy.yml");
    assert_eq!(model.get("LIFECYCLE"), Some(&(8 * 24 * 60)));
}

/// The orderings the model's proofs rest on, on the real values: a chunk is
/// recorded only long before its reservation can be collected, and the
/// lifecycle rule outlives anything still live.
const _: () = assert!(RESERVATION_FRESH_SECONDS < RESERVATION_SECONDS);

#[test]
fn the_lifecycle_rule_outlives_anything_live() {
    let longest_live = Lifetime::MAX.seconds() + RESERVATION_FRESH_SECONDS;
    let lifecycle = 8 * 24 * 60 * 60;
    assert!(longest_live + GARBAGE_GRACE_SECONDS + 15 * 60 < lifecycle);
}
