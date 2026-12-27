// -*- mode: Bluespec; -*-
//
// Mutation tests for daily_budgets.qnt: each module injects one bug, and
// specs/check.sh requires the property named next to it to fail. A mutant
// that survives means the property no longer says what it claims.

/// The ledger before 2026-12-25: every row of the day, opening and cleaning
/// up included, counted against what may still be stored, so the teardown of
/// chunks and requests ate the rows reserved for envelopes.
/// Must break D1_reserveIsForEnvelopes.
module m1_oneCounter {
  import daily_budgets(STORING = 200, RESERVE = 40, REQUESTS = 30, TEARDOWN = 200,
    SLOTS = 4, MAX_CHUNKS = 2, MUTANT = "oneCounter").* from "./daily_budgets"
}

/// Filing::Chunk and Filing::Request up to the top of the budget.
/// Must break D1_reserveIsForEnvelopes.
module m2_noReserve {
  import daily_budgets(STORING = 200, RESERVE = 40, REQUESTS = 30, TEARDOWN = 200,
    SLOTS = 4, MAX_CHUNKS = 2, MUTANT = "noReserve").* from "./daily_budgets"
}

/// Requests without REQUEST_ROWS_PER_DAY. Must break D2_requestsBounded.
module m3_noRequestBudget {
  import daily_budgets(STORING = 200, RESERVE = 40, REQUESTS = 30, TEARDOWN = 200,
    SLOTS = 4, MAX_CHUNKS = 2, MUTANT = "noRequestBudget").* from "./daily_budgets"
}

/// Purging and collecting without TEARDOWN_WRITES_PER_DAY.
/// Must break D3_cleaningBounded.
module m4_noTeardownBudget {
  import daily_budgets(STORING = 60, RESERVE = 12, REQUESTS = 9, TEARDOWN = 5,
    SLOTS = 2, MAX_CHUNKS = 1, MUTANT = "noTeardownBudget").* from "./daily_budgets"
}

/// Claiming a file rewrites its expiry even when it does not move.
/// Must break D4_storingPaysForUndoing.
module m5_claimAlwaysReindexes {
  import daily_budgets(STORING = 200, RESERVE = 40, REQUESTS = 30, TEARDOWN = 200,
    SLOTS = 4, MAX_CHUNKS = 2, MUTANT = "claimAlwaysReindexes").* from "./daily_budgets"
}

/// A cleaning step that forgets its usage record's own row.
/// Must break D5_usageIsExact.
module m6_usageRowUncounted {
  import daily_budgets(STORING = 200, RESERVE = 40, REQUESTS = 30, TEARDOWN = 200,
    SLOTS = 4, MAX_CHUNKS = 2, MUTANT = "usageRowUncounted").* from "./daily_budgets"
}
