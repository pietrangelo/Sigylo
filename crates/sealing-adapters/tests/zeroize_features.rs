//! Adversary: RustCrypto types wipe their state on drop only when their crate
//! is built with its `zeroize` feature, and feature unification could hide a
//! manifest that forgot it, so both the property and this crate's
//! declarations are checked.
//!
//! * `XChaCha20Poly1305` keeps its own copy of the key, and `poly1305` the
//!   one-time key of each message (its type wipes without the marker, so only
//!   the declaration is checked).
//! * A hash or XOF state holds what it absorbed and, once finalized, what it
//!   squeezed out: the X25519 and ML-KEM secrets expanded from a recipient
//!   seed (SHAKE256 in `sha3`), the ML-KEM seeds expanded from it (SHA3-512 in
//!   the second, newer `sha3` that `ml-kem` uses), the combined shared secret (SHA3-256), the
//!   HKDF pseudorandom key (HMAC over SHA3-256), the ML-DSA secrets expanded
//!   from a sender seed (SHAKE256 in `shake`), the Ed25519 expanded secret key
//!   (SHA-512 in `sha2`) and Argon2id's initial hash H0 (BLAKE2b in `blake2`),
//!   from which the stretched key follows without the passphrase.

use chacha20poly1305::XChaCha20Poly1305;

fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>() {}

#[test]
fn the_cipher_wipes_its_copy_of_the_key_on_drop() {
    wipes_on_drop::<XChaCha20Poly1305>();
}

#[test]
fn hash_and_xof_states_wipe_what_they_hold_on_drop() {
    use sha3::digest::consts::{U0, U136};

    wipes_on_drop::<sha3::Sha3_256>();
    wipes_on_drop::<sha3_in_ml_kem::Sha3_256>();
    wipes_on_drop::<sha3_in_ml_kem::Sha3_512>();
    wipes_on_drop::<shake::Shake256>();
    wipes_on_drop::<sha2::Sha512>();
    // `sha3::Shake256`, its reader and `blake2::Blake2b512` do not carry the
    // marker themselves; their block buffers wipe on drop with `digest`'s
    // `zeroize`, and their cores, checked here, wipe the state.
    const SHAKE_PAD: u8 = 0x1f;
    wipes_on_drop::<sha3::block_api::Sha3HasherCore<U136, U0, SHAKE_PAD>>();
    wipes_on_drop::<sha3::block_api::Sha3ReaderCore<U136>>();
    wipes_on_drop::<blake2::Blake2bVarCore>();
}

/// The declarations above only help if they name the copies the primitives
/// really use: a third version of one of these crates would come without
/// `zeroize` and leave every other test green.
#[test]
fn every_hash_in_the_lock_file_is_one_checked_here() {
    let lock = include_str!("../../../Cargo.lock");
    let versions = |name: &str| -> Vec<&str> {
        lock.split("[[package]]")
            .filter(|package| package.contains(&format!("\nname = \"{name}\"\n")))
            .filter_map(|package| package.split("\nversion = \"").nth(1)?.split('"').next())
            .collect()
    };
    let minor = |version: &str| version.rsplit_once('.').map(|(minor, _)| minor.to_owned());
    for (name, checked) in
        [("sha3", &["0.11", "0.12"][..]), ("shake", &["0.1"]), ("blake2", &["0.11"]), ("poly1305", &["0.9"])]
    {
        let found: Vec<_> = versions(name).into_iter().filter_map(minor).collect();
        assert_eq!(found, checked, "{name}: check the new copy here too");
    }
}

#[test]
fn the_manifest_asks_every_primitive_for_zeroize() {
    let manifest = include_str!("../Cargo.toml");
    for name in [
        "chacha20poly1305",
        "ml-kem",
        "ml-dsa",
        "x25519-dalek",
        "ed25519-dalek",
        "argon2",
        "poly1305",
        "sha3",
        "sha3_in_ml_kem",
        "sha2",
        "shake",
        "blake2",
    ] {
        let declaration = manifest
            .lines()
            .find(|line| line.trim_start().starts_with(&format!("{name} ")))
            .unwrap_or_else(|| panic!("{name} is a dependency"));
        assert!(declaration.contains(r#""zeroize""#), "{name} without zeroize: {declaration}");
    }
}
