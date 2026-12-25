// -*- mode: Bluespec; -*-
//
// The custody vault's daily row budgets: what a Durable Object charges for,
// and what a flood spends. Every action is one `Ledger` step
// (`crates/vault/src/application/ledger.rs`) and costs exactly the rows it
// writes there, its usage record included.
//
// The other models leave these budgets out. Here they are the subject: who
// may still store when, whether cleaning up can refuse a secret, and whether
// a day of cleaning pays for a day of storing.
//
// Expiry is a choice of the environment (`expire`), not a clock: only the
// UTC day matters to the budgets. Bytes and record ceilings are out of scope.
// The row costs and the budgets are checked against the real ledger by
// crates/vault/tests/spec_budgets.rs. The instances scale the budgets down,
// keeping their proportions, so that a run crosses them.
module daily_budgets {
  // ---------------------------------------------------------------------
  // Parameters
  // ---------------------------------------------------------------------

  /// vault::STORING_WRITES_PER_DAY, scaled.
  const STORING: int
  /// vault::core::DEPOSIT_WRITES_RESERVE, scaled.
  const RESERVE: int
  /// vault::core::REQUEST_ROWS_PER_DAY, scaled.
  const REQUESTS: int
  /// vault::TEARDOWN_WRITES_PER_DAY, scaled.
  const TEARDOWN: int
  /// Deposits and requests alive at once (their ids are reused).
  const SLOTS: int
  /// Most chunks of a file.
  const MAX_CHUNKS: int
  /// "none" for the real system, or the name of an injected bug (see
  /// specs/daily_budgets_mutants.qnt).
  const MUTANT: str

  // ---------------------------------------------------------------------
  // Rows each ledger step writes, the usage record's own included
  // ---------------------------------------------------------------------

  /// reserve_payload, reserve_chunk: both garbage indexes.
  pure val ROWS_RESERVE = 3
  /// deposit: the reservation out, the record and its expiry in.
  pure val ROWS_DEPOSIT = 5
  /// answer_request: the request out as well.
  pure val ROWS_ANSWER = 7
  /// post_request: the record and its expiry.
  pure val ROWS_REQUEST = 3
  /// put_chunk: the reservation out, the record rewritten.
  pure val ROWS_CHUNK = 4
  /// Moving an expiry: when a file completes, when it is claimed.
  pure val ROWS_REINDEX = 2
  /// commit_open of a burn-after-reading file: the record rewritten.
  pure val ROWS_CLAIM = 2
  /// burn_chunk, but for the last: a garbage entry, the record rewritten.
  pure val ROWS_BURN_CHUNK = 4
  /// A deposit's or a request's record and expiry out (no usage record).
  pure val ROWS_REMOVE = 2
  /// One object into, or out of, the garbage (no usage record).
  pure val ROWS_GARBAGE = 2
  /// The usage record.
  pure val ROWS_USAGE = 1

  // ---------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------

  /// st: none | reserved | live | claimed | request | expired | expiredRequest
  /// life: "short" ends within the incomplete-file window (10 minutes),
  /// "hour" within the claim window, "long" after both.
  type Item = { st: str, burn: bool, chunks: int, got: int, pending: int, life: str }

  var items: int -> Item
  /// Objects in the garbage that nothing files any more.
  var garbage: int
  /// The usage record's day counters.
  var usage: { writes: int, storing: int, requests: int }

  // Ghost state, only for the properties.
  /// Rows really written today, by purpose. `reserve` are, out of these, the
  /// ones that may use the reserve: envelopes, and chunks let in before it
  /// and recorded after.
  var today: { envelopes: int, chunks: int, requests: int, reserve: int, opening: int, cleaning: int }
  /// Rows since the beginning: written to store, and to undo.
  var paid: int
  var undone: int

  // ---------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------

  pure val IDS = 1.to(SLOTS)
  pure val EMPTY: Item = { st: "none", burn: false, chunks: 0, got: 0, pending: 0, life: "short" }
  pure val NEW_DAY = { envelopes: 0, chunks: 0, requests: 0, reserve: 0, opening: 0, cleaning: 0 }

  /// What the storing budgets look at: rows written to store. The mutant is
  /// the code before 2026-12-25, which looked at every row of the day.
  val spent: int = if (MUTANT == "oneCounter") usage.writes else usage.storing
  // Filing::writes_left
  val inReserve: bool = spent >= STORING - RESERVE
  val envelopesFit: bool = spent < STORING
  val chunksFit: bool = if (MUTANT == "noReserve") spent < STORING else not(inReserve)
  val requestsFit: bool = and {
    chunksFit,
    MUTANT == "noRequestBudget" or usage.requests < REQUESTS,
  }
  // Ledger::may_tear_down
  val mayTearDown: bool =
    if (MUTANT == "oneCounter") usage.writes < STORING + TEARDOWN
    else if (MUTANT == "noTeardownBudget") true
    else usage.writes - usage.storing < TEARDOWN

  /// Rows it takes at most to be rid of an object alone in the garbage.
  pure val FORGET_ONE = ROWS_GARBAGE + ROWS_USAGE

  /// Rows it can take at most to be rid of an item, every object apart: the
  /// steps left to it, one by one, by their most expensive path.
  pure def debt(i: Item): int = {
    val removal = ROWS_REMOVE + (1 + i.got) * ROWS_GARBAGE + ROWS_USAGE + (1 + i.got) * FORGET_ONE
    // The last chunk goes with the deposit and its envelope.
    val lastBurn = 2 * ROWS_GARBAGE + ROWS_REMOVE + ROWS_USAGE + 2 * FORGET_ONE
    val burns = if (i.got == 0) removal else (i.got - 1) * (ROWS_BURN_CHUNK + FORGET_ONE) + lastBurn
    val worst = if (burns > removal) burns else removal
    val claim = ROWS_CLAIM + (if (i.life == "long") ROWS_REINDEX else 0)
    val complete = i.chunks > 0 and i.got == i.chunks
    val own =
      if (i.st == "none") 0
      else if (i.st == "reserved") FORGET_ONE
      else if (i.st == "request" or i.st == "expiredRequest") ROWS_REMOVE + ROWS_USAGE
      else if (i.st == "claimed") worst
      else if (i.st == "live" and complete and i.burn) claim + worst
      else removal
    own + i.pending * FORGET_ONE
  }

  // ---------------------------------------------------------------------
  // Steps that store
  // ---------------------------------------------------------------------

  action store(rows: int, requestRows: int): bool = all {
    usage' = {
      writes: usage.writes + rows,
      storing: usage.storing + rows,
      requests: usage.requests + requestRows,
    },
    paid' = paid + rows,
    undone' = undone,
  }

  /// Envelope rows: past the cheap kinds' limit they use the reserve.
  action envelopeRows(rows: int): bool = all {
    store(rows, 0),
    today' = {
      ...today,
      envelopes: today.envelopes + rows,
      reserve: today.reserve + (if (inReserve) rows else 0),
    },
  }

  /// LedgerVault::store_then: Ledger::reserve_payload.
  action reserveEnvelope(id: int): bool = all {
    items.get(id).st == "none",
    envelopesFit,
    items' = items.set(id, { ...EMPTY, st: "reserved" }),
    garbage' = garbage,
    envelopeRows(ROWS_RESERVE),
  }

  /// Ledger::deposit: no budget here, its reservation was let in.
  action deposit(id: int, burn: bool, chunks: int, life: str): bool = all {
    items.get(id).st == "reserved",
    items' = items.set(id, { st: "live", burn: burn, chunks: chunks, got: 0, pending: 0, life: life }),
    garbage' = garbage,
    envelopeRows(ROWS_DEPOSIT),
  }

  /// Ledger::answer_request: the request `r` goes, its answer is filed.
  action answer(id: int, r: int, burn: bool, chunks: int, life: str): bool = all {
    items.get(id).st == "reserved",
    items.get(r).st == "request",
    items' = items
      .set(id, { st: "live", burn: burn, chunks: chunks, got: 0, pending: 0, life: life })
      .set(r, EMPTY),
    garbage' = garbage,
    envelopeRows(ROWS_ANSWER),
  }

  /// Ledger::post_request
  action postRequest(id: int): bool = all {
    items.get(id).st == "none",
    requestsFit,
    items' = items.set(id, { ...EMPTY, st: "request" }),
    garbage' = garbage,
    store(ROWS_REQUEST, ROWS_REQUEST),
    today' = { ...today, requests: today.requests + ROWS_REQUEST },
  }

  /// Ledger::reserve_chunk
  action reserveChunk(id: int): bool = {
    val entry = items.get(id)
    all {
      entry.st == "live",
      entry.got + entry.pending < entry.chunks,
      chunksFit,
      items' = items.set(id, { ...entry, pending: entry.pending + 1 }),
      garbage' = garbage,
      store(ROWS_RESERVE, 0),
      today' = { ...today, chunks: today.chunks + ROWS_RESERVE },
    }
  }

  /// Ledger::put_chunk: no budget here either. The last chunk gives the
  /// file its chosen lifetime, which moves its expiry unless it was going
  /// to end within the incomplete-file window anyway.
  action putChunk(id: int): bool = {
    val entry = items.get(id)
    val completes = entry.got + 1 == entry.chunks
    val rows = ROWS_CHUNK + (if (completes and entry.life != "short") ROWS_REINDEX else 0)
    all {
      entry.st == "live",
      entry.pending > 0,
      items' = items.set(id, { ...entry, got: entry.got + 1, pending: entry.pending - 1 }),
      garbage' = garbage,
      store(rows, 0),
      today' = {
        ...today,
        chunks: today.chunks + rows,
        reserve: today.reserve + (if (inReserve) rows else 0),
      },
    }
  }

  // ---------------------------------------------------------------------
  // Steps that open, burn and revoke: never refused, whatever was spent
  // ---------------------------------------------------------------------

  action undo(rows: int): bool = all {
    usage' = { ...usage, writes: usage.writes + rows },
    paid' = paid,
    undone' = undone + rows,
  }

  action opening(rows: int): bool = all {
    undo(rows),
    today' = { ...today, opening: today.opening + rows },
  }

  /// The rows of Ledger::remove_deposit, and the objects it leaves.
  pure def removal(i: Item): int = ROWS_REMOVE + (1 + i.got) * ROWS_GARBAGE

  /// Ledger::commit_open burning a plain secret, or Ledger::revoke. Chunks
  /// still reserved stay in the garbage on their own.
  action burnOrRevoke(id: int): bool = {
    val entry = items.get(id)
    all {
      entry.st == "live" or entry.st == "claimed",
      items' = items.set(id, EMPTY),
      garbage' = garbage + 1 + entry.got + entry.pending,
      opening(removal(entry) + ROWS_USAGE),
    }
  }

  /// Ledger::commit_open claiming a burn-after-reading file: its expiry
  /// moves if it was more than the claim window away.
  action claim(id: int): bool = {
    val entry = items.get(id)
    val moves = entry.life == "long" or MUTANT == "claimAlwaysReindexes"
    all {
      entry.st == "live",
      entry.burn,
      entry.chunks > 0,
      entry.got == entry.chunks,
      items' = items.set(id, { ...entry, st: "claimed" }),
      garbage' = garbage,
      opening(ROWS_CLAIM + (if (moves) ROWS_REINDEX else 0)),
    }
  }

  /// Ledger::burn_chunk: the last chunk takes the deposit with it.
  action burnChunk(id: int): bool = {
    val entry = items.get(id)
    all {
      entry.st == "claimed",
      entry.got > 0,
      if (entry.got > 1) all {
        items' = items.set(id, { ...entry, got: entry.got - 1 }),
        garbage' = garbage + 1,
        opening(ROWS_BURN_CHUNK),
      } else all {
        items' = items.set(id, EMPTY),
        garbage' = garbage + 2,
        opening(2 * ROWS_GARBAGE + ROWS_REMOVE + ROWS_USAGE),
      },
    }
  }

  // ---------------------------------------------------------------------
  // Steps that clean up: they wait past their budget
  // ---------------------------------------------------------------------

  action cleaning(rows: int): bool = all {
    mayTearDown,
    undo(if (MUTANT == "usageRowUncounted") rows - ROWS_USAGE else rows),
    today' = { ...today, cleaning: today.cleaning + rows },
  }

  /// Expired and not yet purged.
  val gone: Set[int] = IDS.filter(id => Set("expired", "expiredRequest").contains(items.get(id).st))

  /// Ledger::purge_batch over the expired items of one batch.
  action purge(batch: Set[int]): bool = {
    val rows = batch.fold(ROWS_USAGE, (sum, id) => {
      val entry = items.get(id)
      sum + (if (entry.st == "expiredRequest") ROWS_REMOVE else removal(entry))
    })
    val left = batch.fold(0, (sum, id) => {
      val entry = items.get(id)
      sum + (if (entry.st == "expiredRequest") 0 else 1 + entry.got + entry.pending)
    })
    all {
      batch != Set(),
      items' = items.keys().mapBy(id => if (batch.contains(id)) EMPTY else items.get(id)),
      garbage' = garbage + left,
      cleaning(rows),
    }
  }

  /// Ledger::forget_garbage for `n` objects the bucket has deleted.
  action forget(n: int): bool = all {
    garbage >= n,
    items' = items,
    garbage' = garbage - n,
    cleaning(n * ROWS_GARBAGE + ROWS_USAGE),
  }

  // ---------------------------------------------------------------------
  // The environment
  // ---------------------------------------------------------------------

  action idle: bool = all { usage' = usage, today' = today, paid' = paid, undone' = undone }

  /// An item's lifetime ends. Writes nothing.
  action expire(id: int): bool = {
    val entry = items.get(id)
    all {
      Set("live", "claimed", "request").contains(entry.st),
      items' = items.set(id, { ...entry, st: if (entry.st == "request") "expiredRequest" else "expired" }),
      garbage' = garbage,
      idle,
    }
  }

  /// An upload cut short: its reservation is ordinary garbage.
  action abandon(id: int): bool = {
    val entry = items.get(id)
    all {
      entry.st == "reserved" or entry.pending > 0,
      items' = items.set(id, if (entry.st == "reserved") EMPTY else { ...entry, pending: entry.pending - 1 }),
      garbage' = garbage + 1,
      idle,
    }
  }

  /// Ledger::usage on the first call of a new UTC day.
  action midnight: bool = all {
    items' = items,
    garbage' = garbage,
    usage' = { writes: 0, storing: 0, requests: 0 },
    today' = NEW_DAY,
    paid' = paid,
    undone' = undone,
  }

  action init: bool = all {
    items' = IDS.mapBy(_ => EMPTY),
    garbage' = 0,
    usage' = { writes: 0, storing: 0, requests: 0 },
    today' = NEW_DAY,
    paid' = 0,
    undone' = 0,
  }

  action storing: bool = {
    nondet id = IDS.oneOf()
    nondet r = IDS.oneOf()
    nondet burn = Set(true, false).oneOf()
    nondet chunks = 0.to(MAX_CHUNKS).oneOf()
    nondet life = Set("short", "hour", "long").oneOf()
    any {
      reserveEnvelope(id),
      deposit(id, burn, chunks, life),
      answer(id, r, burn, chunks, life),
      postRequest(id),
      reserveChunk(id),
      putChunk(id),
    }
  }

  action ending: bool = {
    nondet id = IDS.oneOf()
    nondet whole = Set(true, false).oneOf()
    nondet n = Set(1, 2, 5).oneOf()
    any {
      burnOrRevoke(id),
      claim(id),
      burnChunk(id),
      expire(id),
      abandon(id),
      purge(if (whole) gone else gone.intersect(Set(id))),
      forget(n),
    }
  }

  action step: bool = any { storing, ending, midnight }
  /// One long day: a random walk over `step` meets midnight too often to
  /// spend a budget. Its traces are traces of `step`.
  action stepDay: bool = any { storing, ending }
  /// The cheap floods: files (their manifests aside) and requests, expiring
  /// as they go, and nobody depositing anything else.
  action stepFlood: bool = {
    nondet id = IDS.oneOf()
    any {
      all { chunksFit, reserveEnvelope(id) },
      deposit(id, true, MAX_CHUNKS, "long"),
      reserveChunk(id),
      putChunk(id),
      postRequest(id),
      expire(id),
      purge(gone),
      forget(1),
    }
  }
  /// Files read chunk by chunk, each chunk collected on its own: the most
  /// expensive way to be rid of what was stored.
  action stepBurn: bool = {
    nondet id = IDS.oneOf()
    nondet life = Set("short", "long").oneOf()
    any {
      reserveEnvelope(id),
      deposit(id, true, MAX_CHUNKS, life),
      reserveChunk(id),
      putChunk(id),
      claim(id),
      burnChunk(id),
      forget(1),
    }
  }

  // ---------------------------------------------------------------------
  // Properties
  // ---------------------------------------------------------------------

  /// D1: the last RESERVE rows go to envelopes alone. Whenever a deposit or
  /// an answer is refused for the day's rows, envelopes have spent the
  /// reserve since the cheap kinds stopped (but for the step that crossed
  /// into it, and chunks let in before it). Cleaning up, opening and burning
  /// never refuse one.
  val D1_reserveIsForEnvelopes: bool =
    not(envelopesFit) implies today.reserve > RESERVE - ROWS_ANSWER

  /// D2: requests keep to their own budget, but for the step that crosses it.
  val D2_requestsBounded: bool = today.requests < REQUESTS + ROWS_REQUEST

  /// D3: cleaning up stops at its budget, whatever the backlog, but for the
  /// batch that crosses it: this caps the bill.
  val D3_cleaningBounded: bool = today.cleaning < TEARDOWN + SLOTS * (ROWS_REMOVE + (1 + MAX_CHUNKS) * ROWS_GARBAGE) + 5 * ROWS_GARBAGE + ROWS_USAGE

  /// D4: undoing never costs more rows than storing did, and what is still
  /// held can be undone with what it paid. So a teardown budget as large as
  /// the storing one never falls behind for good.
  val D4_storingPaysForUndoing: bool =
    paid - undone >= garbage * FORGET_ONE + IDS.fold(0, (sum, id) => sum + debt(items.get(id)))

  /// D5: the usage record counts the rows really written.
  val D5_usageIsExact: bool = and {
    usage.writes == today.envelopes + today.chunks + today.requests + today.opening + today.cleaning,
    usage.storing == today.envelopes + today.chunks + today.requests,
    usage.requests == today.requests,
  }

  val all_properties: bool = and {
    D1_reserveIsForEnvelopes,
    D2_requestsBounded,
    D3_cleaningBounded,
    D4_storingPaysForUndoing,
    D5_usageIsExact,
  }

  // ---------------------------------------------------------------------
  // Scenarios that must be reachable, and the known limit
  // ---------------------------------------------------------------------

  /// Chunks and requests are refused, and envelopes still go in although
  /// every row of the day together is past the storing budget.
  val W_floodStopsShort: bool = not(not(chunksFit) and envelopesFit and usage.writes >= STORING)
  val W_requestsRefused: bool = not(not(requestsFit) and chunksFit)
  val W_cleaningWaits: bool = not(not(mayTearDown) and garbage > 0)
  val W_openPastBudget: bool = not(not(envelopesFit) and today.opening > 0)
  /// D4 is tight: a claimed file whose undoing costs all it paid.
  val W_noRowToSpare: bool =
    not(paid > 0 and paid - undone == garbage * FORGET_ONE + IDS.fold(0, (sum, id) => sum + debt(items.get(id)))
      and IDS.exists(id => items.get(id).st == "claimed"))

  /// Known limit: envelopes share one budget, worldwide. Enough of them, from
  /// anyone, refuse everybody's until midnight.
  val K_envelopeFlood: bool = envelopesFit
}

/// The real proportions: a fifth in reserve, 15% for requests, as much for
/// cleaning as for storing.
module daily_budgets_main {
  import daily_budgets(
    STORING = 200, RESERVE = 40, REQUESTS = 30, TEARDOWN = 200,
    SLOTS = 4, MAX_CHUNKS = 2, MUTANT = "none"
  ).*
}

/// A smaller instance for Apalache: budgets a few steps cross.
module daily_budgets_small {
  import daily_budgets(
    STORING = 15, RESERVE = 5, REQUESTS = 3, TEARDOWN = 5,
    SLOTS = 2, MAX_CHUNKS = 1, MUTANT = "none"
  ).*
}
