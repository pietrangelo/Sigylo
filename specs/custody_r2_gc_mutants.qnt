// -*- mode: Bluespec; -*-
//
// Mutation tests for custody_r2_gc.qnt: each module injects one bug the
// Rust code guards against, and specs/check.sh requires the property named
// next to it to fail. A mutant that survives means the property no longer
// says what it claims.

/// Ledger::put_chunk without the RESERVATION_FRESH_SECONDS check: the cron
/// lists a due reservation, the late upload records it, the cron deletes it.
/// Must break S1_liveObjectsDurable.
module m1_noFreshness {
  import custody_r2_gc(CHUNKS = 1, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 14,
    MAX_R2_FAULTS = 0, MAX_EVICTIONS = 0, MUTANT = "noFreshness").* from "./custody_r2_gc"
}

/// collect_garbage forgets a batch whose R2 delete failed.
/// Must break S3_everyObjectTracked.
module m2_forgetOnFailure {
  import custody_r2_gc(CHUNKS = 1, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 14,
    MAX_R2_FAULTS = 1, MAX_EVICTIONS = 0, MUTANT = "forgetOnFailure").* from "./custody_r2_gc"
}

/// The custodian writes to R2 before the vault reserves the name: an
/// upload cut short in between leaves an object nobody will collect.
/// Must break S3_everyObjectTracked.
module m3_putBeforeReserve {
  import custody_r2_gc(CHUNKS = 1, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 14,
    MAX_R2_FAULTS = 0, MAX_EVICTIONS = 1, MUTANT = "putBeforeReserve").* from "./custody_r2_gc"
}

/// Ledger::commit_open trusts what find saw (TOCTOU across the R2 read):
/// two readers both open. Must break S4_readOnce.
module m4_noRecheck {
  import custody_r2_gc(CHUNKS = 0, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 14,
    MAX_R2_FAULTS = 0, MAX_EVICTIONS = 0, MUTANT = "noRecheck").* from "./custody_r2_gc"
}

/// Custodian::release_chunk hands a burn file's chunk out after the R2 read
/// without waiting for burn_chunk to say it counted: a chunk read before a
/// revocation or the claim's expiry still goes out.
/// Must break S5_noHandOutAfterGone.
module m5_handOutUnburned {
  import custody_r2_gc(CHUNKS = 1, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 14,
    MAX_R2_FAULTS = 0, MAX_EVICTIONS = 0, MUTANT = "handOutUnburned").* from "./custody_r2_gc"
}

/// Ledger::purge_batch drops expired records without putting their objects
/// in the garbage. Must break L1_gcConverges (and S3 on the way).
module m6_purgeNoGarbage {
  import custody_r2_gc(CHUNKS = 1, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 14,
    MAX_R2_FAULTS = 0, MAX_EVICTIONS = 0, MUTANT = "purgeNoGarbage").* from "./custody_r2_gc"
}

/// Ledger::put_chunk records a retry over a chunk already in.
/// Must break S6_noOverwrite.
module m7_overwriteSlot {
  import custody_r2_gc(CHUNKS = 1, MAX_ATTEMPTS = 2, MAX_PUT_DELAY = 14,
    MAX_R2_FAULTS = 0, MAX_EVICTIONS = 0, MUTANT = "overwriteSlot").* from "./custody_r2_gc"
}
