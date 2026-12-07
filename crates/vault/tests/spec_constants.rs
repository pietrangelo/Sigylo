//! The Quint models use the real constants: `specs/custody_r2_gc.qnt` in
//! minutes, `specs/pq_request_handshake.qnt` and
//! `specs/accounts_volatile_do.qnt` in seconds. Their proofs hold
//! only while they match: this fails as soon as a constant changes on one
//! side and not the other.

use std::collections::HashMap;
use std::path::PathBuf;

use custody::{CLAIM_WINDOW_SECONDS, GARBAGE_GRACE_SECONDS, Lifetime, RESERVATION_FRESH_SECONDS, RESERVATION_SECONDS};
use vault::INCOMPLETE_FILE_SECONDS;
use vault::core::{
    ATTEMPT_HOUR_SECONDS, ATTEMPT_WINDOW_SECONDS, COUNTER_COST, DEVICE_RESERVE, LOGIN_ATTEMPTS_PER_HOUR,
    PARKED_LOGIN_COST, REGISTRATION_RESERVE, SHARED_POOL,
};

fn repo_file(path: &str) -> String {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(path);
    std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
}

/// Every `pure val NAME = <integer>` of a model.
fn model_constants(spec: &str) -> HashMap<String, i64> {
    repo_file(spec)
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
    let model = model_constants("specs/custody_r2_gc.qnt");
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
    let model = model_constants("specs/custody_r2_gc.qnt");
    let wrangler = repo_file("worker/wrangler.toml");
    assert!(wrangler.contains(r#"crons = ["*/15 * * * *"]"#), "cron changed in wrangler.toml");
    assert_eq!(model.get("CRON"), Some(&15));
    let deploy = repo_file(".github/workflows/deploy.yml");
    assert!(deploy.contains("--expire-days 8"), "lifecycle rule changed in deploy.yml");
    assert_eq!(model.get("LIFECYCLE"), Some(&(8 * 24 * 60)));
}

#[test]
fn the_request_model_uses_the_real_constants_in_seconds() {
    let model = model_constants("specs/pq_request_handshake.qnt");
    let expected = [
        ("GRACE", i64::from(GARBAGE_GRACE_SECONDS)),
        ("RESERVATION", i64::from(RESERVATION_SECONDS)),
        ("FRESH", i64::from(RESERVATION_FRESH_SECONDS)),
        ("INCOMPLETE", i64::from(INCOMPLETE_FILE_SECONDS)),
        ("CLAIM_WINDOW", i64::from(CLAIM_WINDOW_SECONDS)),
        ("CRON", 15 * 60),
    ];
    for (name, value) in expected {
        assert_eq!(model.get(name), Some(&value), "{name} in specs/pq_request_handshake.qnt");
    }
    let line = repo_file("specs/pq_request_handshake.qnt");
    let line = line.lines().find(|l| l.trim().starts_with("pure val LIFETIMES")).expect("LIFETIMES");
    for lifetime in [Lifetime::MIN, Lifetime::ONE_HOUR, Lifetime::MAX] {
        assert!(line.contains(&lifetime.seconds().to_string()), "LIFETIMES lacks {}: {line}", lifetime.seconds());
    }
    // The web client's margin on the incomplete-file window.
    let files = repo_file("web/src/lib/files.ts");
    let margin = model.get("RECEIPT_MARGIN").expect("RECEIPT_MARGIN");
    assert!(files.contains(&format!("const RECEIPT_MARGIN_SECONDS = {margin};")), "margin changed in files.ts");
    assert!(files.contains(&format!("const INCOMPLETE_FILE_SECONDS = {} * 60;", INCOMPLETE_FILE_SECONDS / 60)));
}

#[test]
fn the_accounts_model_uses_the_real_constants_in_seconds() {
    let model = model_constants("specs/accounts_volatile_do.qnt");
    let units = |bytes: u64| i64::try_from(bytes / COUNTER_COST).unwrap();
    let expected = [
        ("WINDOW", i64::from(ATTEMPT_WINDOW_SECONDS)),
        ("HOUR", i64::from(ATTEMPT_HOUR_SECONDS)),
        ("LOGIN_WINDOW", i64::from(access::LOGIN_WINDOW_SECONDS)),
        ("SESSION", i64::from(access::SESSION_SECONDS)),
        ("PASS", i64::from(access::PASS_SECONDS)),
        ("COUNTER", 1),
        ("LOGIN", units(PARKED_LOGIN_COST)),
    ];
    for (name, value) in expected {
        assert_eq!(model.get(name), Some(&value), "{name} in specs/accounts_volatile_do.qnt");
    }
    assert_eq!(PARKED_LOGIN_COST % COUNTER_COST, 0, "the model counts whole units");
    // The instance the traces replay holds the real pools, cap and session limit.
    let spec = repo_file("specs/accounts_volatile_do.qnt");
    let main = spec.split("module accounts_volatile_do_main").nth(1).expect("the main instance");
    let main = main.split("MUTANT").next().unwrap();
    for (name, value) in [
        ("HOURLY", i64::from(LOGIN_ATTEMPTS_PER_HOUR)),
        ("MAX_SESSIONS", i64::from(access::MAX_SESSIONS)),
        ("SHARED", units(SHARED_POOL)),
        ("REG_RESERVE", units(REGISTRATION_RESERVE)),
        ("DEV_RESERVE", units(DEVICE_RESERVE)),
    ] {
        assert!(main.contains(&format!("{name} = {value},")), "{name} = {value} in accounts_volatile_do_main");
    }
    // The web client's attempts on a Conflict.
    let account = repo_file("web/src/lib/account.ts");
    let tries = model.get("TRIES").expect("TRIES");
    assert!(account.contains(&format!("attempt < {tries}; attempt++")), "keyring retries changed in account.ts");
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
