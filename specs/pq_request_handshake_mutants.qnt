// -*- mode: Bluespec; -*-
//
// One injected bug per module, each a guard the code relies on. check.sh
// requires every one to break the property named, so the properties of
// pq_request_handshake.qnt are strong enough to see it.

/// The relay files an answer to a request that has expired but is not purged yet.
module m1_noExpiryCheck {
  import pq_request_handshake(
    CHUNKS = 0, MAX_SENDS = 2, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 1, MAX_LOST = 1, MAX_EVICTIONS = 0, MUTANT = "noExpiryCheck"
  ).* from "./pq_request_handshake"
}

/// The request is consumed in one step and the answer filed in another.
module m2_twoSteps {
  import pq_request_handshake(
    CHUNKS = 0, MAX_SENDS = 2, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 1, MAX_LOST = 1, MAX_EVICTIONS = 1, MUTANT = "twoSteps"
  ).* from "./pq_request_handshake"
}

/// Filing an answer leaves its envelope's reservation in the garbage.
module m3_fileKeepsReservation {
  import pq_request_handshake(
    CHUNKS = 0, MAX_SENDS = 2, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 1, MAX_LOST = 1, MAX_EVICTIONS = 0, MUTANT = "fileKeepsReservation"
  ).* from "./pq_request_handshake"
}

/// Fetching a request also reveals its inbox.
module m4_fetchLeaksInbox {
  import pq_request_handshake(
    CHUNKS = 0, MAX_SENDS = 2, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 1, MAX_LOST = 1, MAX_EVICTIONS = 0, MUTANT = "fetchLeaksInbox"
  ).* from "./pq_request_handshake"
}

/// Answering does not consume the request.
module m5_keepRequest {
  import pq_request_handshake(
    CHUNKS = 0, MAX_SENDS = 2, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 1, MAX_LOST = 1, MAX_EVICTIONS = 0, MUTANT = "keepRequest"
  ).* from "./pq_request_handshake"
}

/// The client counts every 404 on a chunk as "already there".
module m6_any404Stored {
  import pq_request_handshake(
    CHUNKS = 2, MAX_SENDS = 1, MAX_ATTEMPTS = 2, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 1, MAX_LOST = 2, MAX_EVICTIONS = 0, MUTANT = "any404Stored"
  ).* from "./pq_request_handshake"
}

/// Finding F1 (2026-12-04): resumeUpload judges a 404 by the `now` it took
/// when the loop started.
module m7_staleLoopClock {
  import pq_request_handshake(
    CHUNKS = 2, MAX_SENDS = 1, MAX_ATTEMPTS = 2, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 1, MAX_LOST = 2, MAX_EVICTIONS = 0, MUTANT = "staleLoopClock"
  ).* from "./pq_request_handshake"
}

/// Finding F2 (2026-12-04): a reply lost between the Worker and the Durable
/// Object (VaultUnavailable) is not read as "may have arrived".
module m8_vaultLostNotMaybe {
  import pq_request_handshake(
    CHUNKS = 0, MAX_SENDS = 2, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 1, MAX_LOST = 1, MAX_EVICTIONS = 1, MUTANT = "vaultLostNotMaybe"
  ).* from "./pq_request_handshake"
}
