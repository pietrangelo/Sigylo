// -*- mode: Bluespec; -*-
//
// Request mode: a recipient publishes a public key on the relay under a
// public id, a sender fetches it, seals an answer to it and posts it; the
// relay consumes the request and files the answer, in one atomic ledger
// step, in a private inbox that only the recipient's link (and the one who
// answered) knows. A file answer's chunks follow into the inbox.
//
// Two answerers race: `s1`, the sender the recipient asked (whose browser
// runs the real client logic of web/src/components/Answer.svelte and
// web/src/lib/files.ts), and `s2`, a stranger who saw the request link and
// talks to the relay directly. Replies get lost, on the client's network
// or between the Worker and the Durable Object; R2 calls fail or stay in
// flight; the Durable Object restarts; the request and the answer expire.
// Every action is one step of the code: one `Ledger` step, the moment an R2
// call takes effect, or one decision of a client. Cryptography is out of
// scope: keys, fingerprints and signatures are names.
//
// Requests cannot be revoked in the code (no route withdraws one, and an
// answer is filed without a revocation token), so there is no Revoked state.
//
// Time is in seconds (the client keeps a 30-second margin) and the
// constants are the real ones, checked by crates/vault/tests/spec_constants.rs.
module pq_request_handshake {
  // ---------------------------------------------------------------------
  // Parameters
  // ---------------------------------------------------------------------

  /// Chunks of a file answer; 0 means a plain secret.
  const CHUNKS: int
  /// Answers each answerer may post (1 plus retries).
  const MAX_SENDS: int
  /// Uploads of one chunk (1 plus retries).
  const MAX_ATTEMPTS: int
  /// Longest an R2 PUT stays in flight, and longest from a reservation to
  /// the step that records it, in seconds.
  const MAX_PUT_DELAY: int
  /// Longest between the relay deciding a call and the client seeing the
  /// reply, in seconds.
  const MAX_REPLY_DELAY: int
  /// R2 calls that may fail in one run.
  const MAX_R2_FAULTS: int
  /// Replies that may be lost in one run.
  const MAX_LOST: int
  /// Restarts of the Durable Object in one run.
  const MAX_EVICTIONS: int
  /// "none" for the real system, or the name of an injected bug (see
  /// specs/pq_request_handshake_mutants.qnt).
  const MUTANT: str

  // ---------------------------------------------------------------------
  // The real constants, in seconds
  // ---------------------------------------------------------------------

  /// custody::GARBAGE_GRACE_SECONDS
  pure val GRACE = 300
  /// custody::RESERVATION_SECONDS
  pure val RESERVATION = 900
  /// custody::RESERVATION_FRESH_SECONDS
  pure val FRESH = 300
  /// vault::INCOMPLETE_FILE_SECONDS
  pure val INCOMPLETE = 600
  /// custody::CLAIM_WINDOW_SECONDS
  pure val CLAIM_WINDOW = 3600
  /// worker/wrangler.toml: crons = ["*/15 * * * *"]
  pure val CRON = 900
  /// web/src/lib/files.ts: RECEIPT_MARGIN_SECONDS
  pure val RECEIPT_MARGIN = 30
  /// Lifetime::MIN, Lifetime::ONE_HOUR, Lifetime::MAX
  pure val LIFETIMES = Set(300, 3600, 604800)
  /// Clock jumps: around every boundary above.
  pure val JUMPS = Set(1, 10, 29, 30, 31, 60, 299, 300, 301, 570, 600, 900, 3600, 604800)

  pure val NONE = 0
  pure val ANSWERERS = Set("s1", "s2")
  /// The answerer whose browser runs the real client; the other one is a
  /// stranger with the request link and a client of its own.
  pure val HONEST = "s1"

  // ---------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------

  type Request = { present: bool, expiresAt: int }
  type Answer = {
    present: bool,
    retention: str,          // "burn" | "keep"
    expiresAt: int,
    payload: int,            // the sealed envelope's object
    claim: bool,             // a burn file claimed by the recipient
    completesAt: int,        // the chosen expiry while chunks are missing, -1 none
    slots: int -> int,       // chunk index -> object, NONE while missing
    by: str,                 // who answered (what the signature proves)
    sealedTo: str,           // "recipient" | "substituted"
  }
  /// A call from an answerer to the relay, as the relay runs it.
  /// stage: none | putting | written | consumed (mutant only) | discard |
  /// forget | replied; result: ok | notFound | unavailable.
  type Call = { kind: str, stage: str, obj: int, idx: int, result: str, at: int }
  /// An answerer's client. pc: idle | sealed | answering | uploading (a
  /// file upload waits for a retry) | pushing (resumeUpload is running) |
  /// done | gone | refused. `shown` is the last message on screen.
  type Sender = {
    pc: str, sends: int, brokeOff: bool, knowsInbox: bool, shown: str,
    sealedTo: str, retention: str, lifetime: int,
    chunks: int -> str,      // missing | unsure | stored (files.ts ChunkState)
    tries: int -> int,
    until: int,              // incompleteUntil
    loopNow: int,            // the `now` resumeUpload took when it started
  }

  /// The vault: the request record (`r id`), the answer filed in the inbox,
  /// and the garbage index, object -> due (-1 absent).
  var req: Request
  var dep: Answer
  var garbage: int -> int
  /// R2: object -> second written (-1 absent); PUTs in flight: object -> start.
  var objects: int -> int
  var puts: int -> int
  var nextObj: int
  var calls: str -> Call
  var snd: str -> Sender
  /// The recipient: none | waiting | accepted | rejected.
  var rcp: str
  /// The request's choices: its lifetime, the sender it names (or ""), the
  /// key the relay serves ("honest", or "substituted" by a hostile relay).
  var reqLifetime: int
  var expected: str
  var keyServed: str
  var cron: { pc: str, objs: Set[int], next: int }
  var now: int
  var faults: int
  var lost: int
  var evictions: int

  // Ghost state, only for the properties.
  var reqFate: str            // none | awaiting | answered | expired
  var filings: int            // answers filed for the request
  var filedBy: str            // who answered, "" none
  var recorded: int -> bool   // chunk index -> ever recorded in the inbox
  var errors: Set[str]        // violations noticed inside a step
  var notes: Set[str]         // scenarios reached, for the witnesses
  var cleanRounds: int        // cron runs since the story ended quietly

  // ---------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------

  pure val CHUNK_IDX = 0.to(CHUNKS - 1)
  pure val OBJS = 1.to(2 * MAX_SENDS + CHUNKS * MAX_ATTEMPTS)
  pure def min(a: int, b: int): int = if (a < b) a else b

  val reqLive: bool = req.present and req.expiresAt > now
  val depLive: bool = dep.present and dep.expiresAt > now
  val complete: bool = CHUNK_IDX.forall(i => dep.slots.get(i) != NONE)
  val depObjects: Set[int] =
    Set(dep.payload).union(CHUNK_IDX.map(i => dep.slots.get(i))).exclude(Set(NONE))
  val referenced: Set[int] = if (dep.present) depObjects else Set()
  val liveReferenced: Set[int] = if (depLive) depObjects else Set()

  def inR2(o: int): bool = objects.get(o) >= 0
  def inGarbage(o: int): bool = garbage.get(o) >= 0
  def putting(o: int): bool = puts.get(o) >= 0
  val faultLeft: bool = faults < MAX_R2_FAULTS

  pure def addGarbage(g: int -> int, objs: Set[int], due: int): int -> int =
    g.keys().mapBy(o => if (objs.contains(o)) due else g.get(o))
  pure def dropObjects(m: int -> int, objs: Set[int]): int -> int =
    m.keys().mapBy(o => if (objs.contains(o)) -1 else m.get(o))

  /// Ledger::remove_deposit: the record goes, its objects join the garbage.
  def removed(g: int -> int): int -> int = addGarbage(g, depObjects, now + GRACE)
  val absent: Answer = { ...dep, present: false }

  /// Whether a reservation made RESERVATION before its due is still fresh.
  def fresh(o: int): bool = inGarbage(o) and garbage.get(o) > now + RESERVATION - FRESH

  pure val NO_CALL: Call = { kind: "none", stage: "none", obj: NONE, idx: -1, result: "", at: 0 }
  val busy: Set[str] = Set("putting", "written", "consumed", "discard", "forget")

  /// Nothing can be created any more: the request and the answer are over
  /// and no call is still at work on the relay.
  val quiet: bool = and {
    rcp != "none", not(reqLive), not(depLive),
    OBJS.forall(o => not(putting(o))),
    ANSWERERS.forall(a => not(busy.contains(calls.get(a).stage))),
  }

  // ---------------------------------------------------------------------
  // Initial state
  // ---------------------------------------------------------------------

  action init = all {
    nondet rl = LIFETIMES.oneOf()
    nondet ex = Set("", HONEST).oneOf()
    nondet key = Set("honest", "substituted").oneOf()
    nondet l1 = LIFETIMES.oneOf()
    nondet l2 = LIFETIMES.oneOf()
    nondet r1 = Set("burn", "keep").oneOf()
    nondet r2 = Set("burn", "keep").oneOf()
    all {
      reqLifetime' = rl, expected' = ex, keyServed' = key,
      snd' = ANSWERERS.mapBy(a => {
        pc: "idle", sends: 0, brokeOff: false, knowsInbox: false, shown: "",
        sealedTo: "", retention: if (a == HONEST) r1 else r2,
        lifetime: if (a == HONEST) l1 else l2,
        chunks: CHUNK_IDX.mapBy(_ => "missing"), tries: CHUNK_IDX.mapBy(_ => 0),
        until: 0, loopNow: 0,
      }),
    },
    req' = { present: false, expiresAt: 0 },
    dep' = { present: false, retention: "keep", expiresAt: 0, payload: NONE, claim: false,
             completesAt: -1, slots: CHUNK_IDX.mapBy(_ => NONE), by: "", sealedTo: "" },
    garbage' = OBJS.mapBy(_ => -1),
    objects' = OBJS.mapBy(_ => -1),
    puts' = OBJS.mapBy(_ => -1),
    nextObj' = 1,
    calls' = ANSWERERS.mapBy(_ => NO_CALL),
    rcp' = "none",
    cron' = { pc: "idle", objs: Set(), next: 0 },
    now' = 0, faults' = 0, lost' = 0, evictions' = 0,
    reqFate' = "none", filings' = 0, filedBy' = "",
    recorded' = CHUNK_IDX.mapBy(_ => false),
    errors' = Set(), notes' = Set(), cleanRounds' = 0,
  }

  // Frame conditions.
  action keepVault = all { req' = req, dep' = dep, garbage' = garbage, nextObj' = nextObj }
  action keepBucket = all { objects' = objects, puts' = puts }
  action keepChoices = all { reqLifetime' = reqLifetime, expected' = expected, keyServed' = keyServed }
  action keepWorld = all { now' = now, faults' = faults, lost' = lost, evictions' = evictions }
  action keepGhost = all {
    reqFate' = reqFate, filings' = filings, filedBy' = filedBy, recorded' = recorded,
    errors' = errors, notes' = notes, cleanRounds' = cleanRounds,
  }

  // ---------------------------------------------------------------------
  // The recipient
  // ---------------------------------------------------------------------

  /// Custodian::post_request, Ledger::post_request.
  action post = all {
    rcp == "none",
    req' = { present: true, expiresAt: now + reqLifetime },
    rcp' = "waiting",
    reqFate' = "awaiting",
    dep' = dep, garbage' = garbage, nextObj' = nextObj,
    keepBucket, calls' = calls, snd' = snd, cron' = cron, keepChoices, keepWorld,
    filings' = filings, filedBy' = filedBy, recorded' = recorded,
    errors' = errors, notes' = notes, cleanRounds' = cleanRounds,
  }

  /// Custodian::open on the inbox, run to its end (its races are those of
  /// specs/custody_r2_gc.qnt): a plain burn answer is destroyed, a burn file
  /// claimed, then the client checks the sender the request named. The
  /// deletion after the reply is left to the cron. While nothing is filed
  /// the recipient's polls change nothing.
  action open = all {
    rcp == "waiting",
    depLive, not(dep.claim), complete,
    val burns = dep.retention == "burn"
    all {
      dep' = if (burns and CHUNKS == 0) absent
             else if (burns) { ...dep, claim: true, expiresAt: min(dep.expiresAt, now + CLAIM_WINDOW) }
             else dep,
      garbage' = if (burns and CHUNKS == 0) removed(garbage) else garbage,
      rcp' = if (expected == "" or dep.by == expected) "accepted" else "rejected",
      errors' = if (dep.sealedTo != "recipient") errors.union(Set("R7-wrongKey")) else errors,
    },
    req' = req, nextObj' = nextObj,
    keepBucket, calls' = calls, snd' = snd, cron' = cron, keepChoices, keepWorld,
    reqFate' = reqFate, filings' = filings, filedBy' = filedBy, recorded' = recorded,
    notes' = notes, cleanRounds' = cleanRounds,
  }

  // ---------------------------------------------------------------------
  // The answerers: Answer.svelte `send`, then LedgerVault::answer_request
  // (fetch_request, then store_then: reserve_payload, R2 PUT,
  // Ledger::answer_request), then files.ts resumeUpload for a file.
  // ---------------------------------------------------------------------

  action setSender(a: str, s: Sender): bool = snd' = snd.set(a, s)

  /// Custodian::fetch_request and the client's checks before sealing: the
  /// key must match the fingerprint in the link, and the request must not
  /// name another sender. The stranger skips both.
  action fetch(a: str): bool = all {
    val s = snd.get(a)
    all {
      rcp != "none", s.pc == "idle", s.sends < MAX_SENDS,
      calls.get(a).kind == "none",
      if (not(reqLive))
        setSender(a, { ...s, pc: "gone", shown: if (s.brokeOff) "maybeSent" else "requestGone" })
      else if (a == HONEST and keyServed != "honest")
        setSender(a, { ...s, pc: "refused", shown: "fingerprintMismatch" })
      else if (a == HONEST and expected != "" and expected != a)
        setSender(a, { ...s, pc: "refused", shown: "unexpectedSender" })
      else setSender(a, { ...s, pc: "sealed",
                          sealedTo: if (keyServed == "honest") "recipient" else "substituted",
                          knowsInbox: s.knowsInbox or MUTANT == "fetchLeaksInbox" }),
    },
    keepVault, keepBucket, calls' = calls, rcp' = rcp, cron' = cron,
    keepChoices, keepWorld, keepGhost,
  }

  /// The answer goes out: the relay's precheck (Ledger::fetch_request), then
  /// Ledger::reserve_payload and the PUT of the envelope, or NotFound at
  /// once when there is no live request.
  action startAnswer(a: str): bool = all {
    val s = snd.get(a)
    all {
      s.pc == "sealed", calls.get(a).kind == "none", nextObj <= OBJS.size(),
      setSender(a, { ...s, pc: "answering", sends: s.sends + 1 }),
      if (reqLive) all {
        val o = nextObj
        all {
          garbage' = garbage.set(o, now + RESERVATION),
          puts' = puts.set(o, now),
          nextObj' = o + 1,
          calls' = calls.set(a, { kind: "answer", stage: "putting", obj: o, idx: -1, result: "", at: now }),
        },
      } else all {
        garbage' = garbage, puts' = puts, nextObj' = nextObj,
        calls' = calls.set(a, { kind: "answer", stage: "replied", obj: NONE, idx: -1, result: "notFound", at: now }),
      },
    },
    req' = req, dep' = dep, objects' = objects,
    rcp' = rcp, cron' = cron, keepChoices, keepWorld, keepGhost,
  }

  /// An R2 PUT takes effect: written ("ok"), failed ("lost"), or written but
  /// reported as failed ("writtenErr"); it lands even after its call died.
  action land(o: int, outcome: str): bool = all {
    putting(o),
    outcome == "ok" or faultLeft,
    val waiting = ANSWERERS.filter(a => calls.get(a).obj == o and calls.get(a).stage == "putting")
    all {
      objects' = if (outcome != "lost") objects.set(o, now) else objects,
      puts' = puts.set(o, -1),
      calls' = ANSWERERS.mapBy(a =>
        val c = calls.get(a)
        if (not(waiting.contains(a))) c
        else if (outcome == "ok") { ...c, stage: "written" }
        // The call fails; the reservation has the object collected.
        else { ...c, stage: "replied", result: "unavailable", at: now }),
      faults' = if (outcome == "ok") faults else faults + 1,
      cleanRounds' = if (outcome == "ok") cleanRounds else 0,
    },
    keepVault, snd' = snd, rcp' = rcp, cron' = cron, keepChoices,
    now' = now, lost' = lost, evictions' = evictions,
    reqFate' = reqFate, filings' = filings, filedBy' = filedBy, recorded' = recorded,
    errors' = errors, notes' = notes,
  }

  /// Ledger::answer_request, one atomic step: consumes the live request and
  /// files the answer in its inbox. With no live request: NotFound; with a
  /// stale reservation the step fails and rolls back (the request stays).
  /// Either way store_then discards the envelope before replying.
  action fileAnswer(a: str): bool = all {
    val c = calls.get(a)
    val s = snd.get(a)
    val o = c.obj
    val open_ = if (MUTANT == "noExpiryCheck") req.present else reqLive
    all {
      c.kind == "answer", c.stage == "written",
      if (open_ and fresh(o)) all {
        val chosen = now + s.lifetime
        all {
          req' = if (MUTANT == "keepRequest") req else { ...req, present: false },
          dep' = if (MUTANT == "twoSteps") dep
                 else { present: true, retention: s.retention,
                        expiresAt: if (CHUNKS > 0) min(chosen, now + INCOMPLETE) else chosen,
                        payload: o, claim: false,
                        completesAt: if (CHUNKS > 0) chosen else -1,
                        slots: CHUNK_IDX.mapBy(_ => NONE), by: a, sealedTo: s.sealedTo },
          garbage' = if (MUTANT == "fileKeepsReservation" or MUTANT == "twoSteps") garbage
                     else garbage.set(o, -1),
          calls' = calls.set(a, if (MUTANT == "twoSteps") { ...c, stage: "consumed" }
                                else { ...c, stage: "replied", result: "ok", at: now }),
          reqFate' = "answered",
          filings' = if (MUTANT == "twoSteps") filings else filings + 1,
          filedBy' = if (MUTANT == "twoSteps") filedBy else a,
          errors' = errors
            .union(if (req.expiresAt <= now) Set("R4-late") else Set())
            .union(if (depLive) Set("R1-overwrite") else Set()),
        },
      } else all {
        req' = req, dep' = dep, garbage' = garbage,
        calls' = calls.set(a, { ...c, stage: "discard", result: if (open_) "unavailable" else "notFound" }),
        reqFate' = reqFate, filings' = filings, filedBy' = filedBy, errors' = errors,
      },
    },
    nextObj' = nextObj, keepBucket, snd' = snd, rcp' = rcp, cron' = cron,
    keepChoices, keepWorld, recorded' = recorded, notes' = notes, cleanRounds' = cleanRounds,
  }

  /// Mutant "twoSteps" only: the answer is filed in a second step, after
  /// the request was consumed in the first.
  action insertAnswer(a: str): bool = all {
    val c = calls.get(a)
    val s = snd.get(a)
    val chosen = now + s.lifetime
    all {
      c.stage == "consumed",
      dep' = { present: true, retention: s.retention,
               expiresAt: if (CHUNKS > 0) min(chosen, now + INCOMPLETE) else chosen,
               payload: c.obj, claim: false, completesAt: if (CHUNKS > 0) chosen else -1,
               slots: CHUNK_IDX.mapBy(_ => NONE), by: a, sealedTo: s.sealedTo },
      garbage' = garbage.set(c.obj, -1),
      calls' = calls.set(a, { ...c, stage: "replied", result: "ok", at: now }),
      filings' = filings + 1,
      filedBy' = a,
    },
    req' = req, nextObj' = nextObj, keepBucket, snd' = snd, rcp' = rcp, cron' = cron,
    keepChoices, keepWorld,
    reqFate' = reqFate, recorded' = recorded, errors' = errors, notes' = notes, cleanRounds' = cleanRounds,
  }

  /// The R2 delete of a refused call's object (store_then's discard,
  /// Custodian::discard), before the reply: all or nothing.
  action discardDelete(a: str, outcome: str): bool = all {
    val c = calls.get(a)
    all {
      c.stage == "discard",
      outcome == "ok" or faultLeft,
      objects' = if (outcome == "ok") objects.set(c.obj, -1) else objects,
      calls' = calls.set(a, if (outcome == "ok") { ...c, stage: "forget" }
                            else { ...c, stage: "replied", at: now }),
      errors' = if (outcome == "ok" and liveReferenced.contains(c.obj)) errors.union(Set("R5-deletedLive"))
                else errors,
      faults' = if (outcome == "ok") faults else faults + 1,
      cleanRounds' = if (outcome == "ok") cleanRounds else 0,
    },
    keepVault, puts' = puts, snd' = snd, rcp' = rcp, cron' = cron, keepChoices,
    now' = now, lost' = lost, evictions' = evictions,
    reqFate' = reqFate, filings' = filings, filedBy' = filedBy, recorded' = recorded, notes' = notes,
  }

  /// Ledger::forget_garbage, then the reply.
  action discardForget(a: str): bool = all {
    val c = calls.get(a)
    all {
      c.stage == "forget",
      garbage' = garbage.set(c.obj, -1),
      calls' = calls.set(a, { ...c, stage: "replied", at: now }),
    },
    req' = req, dep' = dep, nextObj' = nextObj,
    keepBucket, snd' = snd, rcp' = rcp, cron' = cron, keepChoices, keepWorld, keepGhost,
  }

  /// resumeUpload starts (right after the receipt, or on "retry"), taking
  /// `now` once for the whole loop.
  action resume(a: str): bool = all {
    val s = snd.get(a)
    all {
      s.pc == "uploading",
      setSender(a, { ...s, pc: "pushing", loopNow: now }),
    },
    keepVault, keepBucket, calls' = calls, rcp' = rcp, cron' = cron, keepChoices, keepWorld, keepGhost,
  }

  /// The next chunk the relay lacks goes up: Custodian::put_chunk reserves
  /// it (Ledger::reserve_chunk) and starts its PUT, or answers NotFound
  /// before storing anything when the inbox no longer takes it.
  action pushChunk(a: str): bool = all {
    val s = snd.get(a)
    val todo = CHUNK_IDX.filter(j => s.chunks.get(j) != "stored")
    val i = todo.fold(CHUNKS, (m, j) => min(m, j))
    val takes = i < CHUNKS and depLive and not(dep.claim) and dep.slots.get(i) == NONE
    all {
      CHUNKS > 0, s.pc == "pushing", calls.get(a).kind == "none",
      i < CHUNKS, s.tries.get(i) < MAX_ATTEMPTS, nextObj <= OBJS.size(),
      setSender(a, { ...s, tries: s.tries.set(i, s.tries.get(i) + 1) }),
      if (takes) all {
        val o = nextObj
        all {
          garbage' = garbage.set(o, now + RESERVATION),
          puts' = puts.set(o, now),
          nextObj' = o + 1,
          calls' = calls.set(a, { kind: "chunk", stage: "putting", obj: o, idx: i, result: "", at: now }),
        },
      } else all {
        // Custodian::put_chunk draws the object's name before asking.
        garbage' = garbage, puts' = puts, nextObj' = nextObj + 1,
        calls' = calls.set(a, { kind: "chunk", stage: "replied", obj: NONE, idx: i, result: "notFound", at: now }),
      },
    },
    req' = req, dep' = dep, objects' = objects,
    rcp' = rcp, cron' = cron, keepChoices, keepWorld, keepGhost,
  }

  /// Ledger::put_chunk: records the chunk if its reservation is fresh and
  /// the inbox still takes it; otherwise Custodian::put_chunk discards it
  /// and answers NotFound. The last chunk restores the expiry chosen.
  action recordChunk(a: str): bool = all {
    val c = calls.get(a)
    val i = c.idx
    val takes = depLive and not(dep.claim) and dep.slots.get(i) == NONE
    all {
      c.kind == "chunk", c.stage == "written",
      if (fresh(c.obj) and takes) all {
        val slots = dep.slots.set(i, c.obj)
        val full = CHUNK_IDX.forall(j => slots.get(j) != NONE)
        all {
          dep' = { ...dep, slots: slots,
                   expiresAt: if (full and dep.completesAt >= 0) dep.completesAt else dep.expiresAt,
                   completesAt: if (full) -1 else dep.completesAt },
          garbage' = garbage.set(c.obj, -1),
          calls' = calls.set(a, { ...c, stage: "replied", result: "ok", at: now }),
          recorded' = recorded.set(i, true),
        },
      } else all {
        dep' = dep, garbage' = garbage,
        calls' = calls.set(a, { ...c, stage: "discard", result: "notFound" }),
        recorded' = recorded,
      },
    },
    req' = req, nextObj' = nextObj, keepBucket, snd' = snd, rcp' = rcp, cron' = cron,
    keepChoices, keepWorld,
    reqFate' = reqFate, filings' = filings, filedBy' = filedBy, errors' = errors, notes' = notes,
    cleanRounds' = cleanRounds,
  }

  /// Which failures the client reads as "may have arrived" (messages.ts
  /// mayHaveArrived): a reply lost on the client's network, and
  /// VaultUnavailable, which is what a reply lost between the Worker and the
  /// Durable Object becomes (the step may have committed).
  pure def mayHaveArrived(error: str): bool =
    error == "network" or (error == "vaultLost" and MUTANT != "vaultLostNotMaybe")

  /// The client's reading of a reply to its answer (Answer.svelte `send`).
  def afterAnswer(s: Sender, error: str): Sender =
    if (error == "ok")
      if (CHUNKS > 0)
        { ...s, pc: "uploading", knowsInbox: true, shown: "",
          until: now + min(s.lifetime, INCOMPLETE) - RECEIPT_MARGIN }
      else { ...s, pc: "done", knowsInbox: true, shown: "answered" }
    else if (error == "notFound")
      { ...s, pc: "gone", shown: if (s.brokeOff and MUTANT != "neverBrokeOff") "maybeSent" else "requestGone" }
    else { ...s, pc: "idle", shown: "error", brokeOff: s.brokeOff or mayHaveArrived(error) }

  /// The client's reading of a reply to a chunk (files.ts resumeUpload): a
  /// 404 on a chunk whose earlier send may have arrived counts as arrived
  /// while the file is surely still incomplete, judged by the clock when
  /// the 404 comes back (a loop can outlast the file).
  def afterChunk(s: Sender, i: int, error: str): Sender =
    val clock = if (MUTANT == "staleLoopClock") s.loopNow else now
    val alreadyIn = error == "notFound" and
                    (MUTANT == "any404Stored" or (s.chunks.get(i) == "unsure" and clock < s.until))
    if (error == "ok" or alreadyIn)
      val chunks = s.chunks.set(i, "stored")
      if (CHUNK_IDX.forall(j => chunks.get(j) == "stored"))
        { ...s, chunks: chunks, pc: "done", shown: "answered" }
      else { ...s, chunks: chunks }
    else if (error == "notFound") { ...s, pc: "gone", shown: "uploadGone" }
    else { ...s, pc: "uploading", shown: "error", chunks: s.chunks.set(i, "unsure") }

  /// A reply reaches the client ("delivered"), or is lost on the client's
  /// network ("network") or between the Worker and the Durable Object
  /// ("vaultLost", which the client sees as VaultUnavailable).
  action receive(a: str, how: str): bool = all {
    val c = calls.get(a)
    val s = snd.get(a)
    val error = if (how == "delivered") c.result else how
    all {
      c.stage == "replied",
      how == "delivered" or lost < MAX_LOST,
      calls' = calls.set(a, NO_CALL),
      setSender(a, if (c.kind == "answer") afterAnswer(s, error) else afterChunk(s, c.idx, error)),
      lost' = if (how == "delivered") lost else lost + 1,
      notes' = notes.union(
        if (c.kind == "chunk" and error == "notFound" and s.chunks.get(c.idx) == "unsure"
            and afterChunk(s, c.idx, error).chunks.get(c.idx) == "stored") Set("trusted404")
        else Set()),
    },
    keepVault, keepBucket, rcp' = rcp, cron' = cron, keepChoices,
    now' = now, faults' = faults, evictions' = evictions,
    reqFate' = reqFate, filings' = filings, filedBy' = filedBy, recorded' = recorded,
    errors' = errors, cleanRounds' = cleanRounds,
  }

  // ---------------------------------------------------------------------
  // The cron: purge_expired, then one batch of collect_garbage.
  // ---------------------------------------------------------------------

  action purge = all {
    cron.pc == "idle", now >= cron.next,
    val reqGone = req.present and req.expiresAt <= now
    val depGone = dep.present and dep.expiresAt <= now
    all {
      req' = if (reqGone) { ...req, present: false } else req,
      dep' = if (depGone) absent else dep,
      garbage' = if (depGone) removed(garbage) else garbage,
      reqFate' = if (reqGone) "expired" else reqFate,
    },
    cron' = { pc: "purged", objs: Set(), next: now + CRON },
    cleanRounds' = if (quiet) cleanRounds + 1 else 0,
    nextObj' = nextObj, keepBucket, calls' = calls, snd' = snd, rcp' = rcp, keepChoices, keepWorld,
    filings' = filings, filedBy' = filedBy, recorded' = recorded, errors' = errors, notes' = notes,
  }

  action listGarbage = all {
    cron.pc == "purged",
    val due = OBJS.filter(o => inGarbage(o) and garbage.get(o) <= now)
    cron' = { ...cron, pc: if (due == Set()) "idle" else "listed", objs: due },
    keepVault, keepBucket, calls' = calls, snd' = snd, rcp' = rcp, keepChoices, keepWorld, keepGhost,
  }

  action gcDelete(outcome: str): bool = all {
    cron.pc == "listed",
    outcome == "ok" or faultLeft,
    objects' = if (outcome == "ok") dropObjects(objects, cron.objs) else objects,
    errors' = if (outcome == "ok" and cron.objs.exists(o => liveReferenced.contains(o)))
                errors.union(Set("R5-deletedLive")) else errors,
    cron' = if (outcome == "ok") { ...cron, pc: "deleted" } else { ...cron, pc: "idle", objs: Set() },
    faults' = if (outcome == "ok") faults else faults + 1,
    cleanRounds' = if (outcome == "ok") cleanRounds else 0,
    keepVault, puts' = puts, calls' = calls, snd' = snd, rcp' = rcp, keepChoices,
    now' = now, lost' = lost, evictions' = evictions,
    reqFate' = reqFate, filings' = filings, filedBy' = filedBy, recorded' = recorded, notes' = notes,
  }

  action gcForget = all {
    cron.pc == "deleted",
    garbage' = garbage.keys().mapBy(o => if (cron.objs.contains(o)) -1 else garbage.get(o)),
    cron' = { ...cron, pc: "idle", objs: Set() },
    req' = req, dep' = dep, nextObj' = nextObj,
    keepBucket, calls' = calls, snd' = snd, rcp' = rcp, keepChoices, keepWorld, keepGhost,
  }

  // ---------------------------------------------------------------------
  // The environment
  // ---------------------------------------------------------------------

  /// Time passes, but no PUT stays in flight longer than MAX_PUT_DELAY, no
  /// call takes longer from its reservation to its record, and no reply
  /// takes longer than MAX_REPLY_DELAY to reach its client.
  action tick(d: int): bool = all {
    OBJS.forall(o => not(putting(o)) or now + d - puts.get(o) <= MAX_PUT_DELAY),
    ANSWERERS.forall(a => calls.get(a).stage != "replied" or now + d - calls.get(a).at <= MAX_REPLY_DELAY),
    ANSWERERS.forall(a => not(Set("putting", "written").contains(calls.get(a).stage))
                          or now + d - calls.get(a).at <= MAX_PUT_DELAY),
    now' = now + d,
    faults' = faults, lost' = lost, evictions' = evictions,
    keepVault, keepBucket, calls' = calls, snd' = snd, rcp' = rcp, cron' = cron, keepChoices, keepGhost,
  }

  /// The Durable Object restarts: every call still at work on it dies, and
  /// its client gets VaultUnavailable; PUTs already sent land on their own;
  /// the cron run stops.
  action evict = all {
    evictions < MAX_EVICTIONS,
    calls' = ANSWERERS.mapBy(a =>
      val c = calls.get(a)
      if (busy.contains(c.stage)) { ...c, stage: "replied", result: "vaultLost", at: now } else c),
    cron' = { ...cron, pc: "idle", objs: Set() },
    evictions' = evictions + 1,
    cleanRounds' = 0,
    keepVault, keepBucket, snd' = snd, rcp' = rcp, keepChoices,
    now' = now, faults' = faults, lost' = lost,
    reqFate' = reqFate, filings' = filings, filedBy' = filedBy, recorded' = recorded,
    errors' = errors, notes' = notes,
  }

  // ---------------------------------------------------------------------
  // Steps
  // ---------------------------------------------------------------------

  action stepWith(puts_: Set[str], replies: Set[str], deletes: Set[str], jumps: Set[int],
                  chaos: bool): bool = any {
    post,
    open,
    nondet a = ANSWERERS.oneOf() fetch(a),
    nondet a = ANSWERERS.oneOf() startAnswer(a),
    nondet o = OBJS.oneOf()
    nondet outcome = puts_.oneOf()
    land(o, outcome),
    nondet a = ANSWERERS.oneOf() fileAnswer(a),
    all { MUTANT == "twoSteps", nondet a = ANSWERERS.oneOf() insertAnswer(a) },
    nondet a = ANSWERERS.oneOf()
    nondet outcome = deletes.oneOf()
    discardDelete(a, outcome),
    nondet a = ANSWERERS.oneOf() discardForget(a),
    nondet a = ANSWERERS.oneOf() resume(a),
    all { CHUNKS > 0, nondet a = ANSWERERS.oneOf() pushChunk(a) },
    nondet a = ANSWERERS.oneOf() recordChunk(a),
    nondet a = ANSWERERS.oneOf()
    nondet how = replies.oneOf()
    receive(a, how),
    purge,
    listGarbage,
    nondet outcome = deletes.oneOf()
    gcDelete(outcome),
    gcForget,
    nondet d = jumps.oneOf() tick(d),
    all { chaos, evict },
  }

  pure val PUTS = Set("ok", "lost", "writtenErr")
  pure val REPLIES = Set("delivered", "network", "vaultLost")
  pure val DELETES = Set("ok", "fail")
  pure val OK = Set("ok")
  pure val DELIVERED = Set("delivered")

  /// The whole model: what quint verify explores.
  action step = stepWith(PUTS, REPLIES, DELETES, JUMPS, true)

  // Restrictions of `step` for simulation only, as in custody_r2_gc.qnt:
  // seconds pass slowly against the actors, so deep interleavings happen.
  /// Nothing fails, nothing restarts, seconds pass.
  action stepCalm = stepWith(OK, DELIVERED, OK, Set(1, 10), false)
  /// As stepCalm, with now and then the minutes that expire uploads and requests.
  action stepMinutes = stepWith(OK, DELIVERED, OK, Set(1, 10, 30, 31, 300, 600, 3600), false)
  /// Replies get lost, nothing else fails.
  action stepLossy = stepWith(OK, REPLIES, OK, Set(1, 10, 30, 31, 300, 600), true)
  /// R2 PUTs fail, replies arrive late: the known limit of a slow receipt.
  action stepSlow = stepWith(PUTS, DELIVERED, OK, Set(10, 30, 31, 60, 300), false)
  /// Everything fails as it likes, but the clock moves slowly.
  action stepChaos = stepWith(PUTS, REPLIES, DELETES, Set(1, 10, 30, 31, 300, 600, 3600), true)

  // ---------------------------------------------------------------------
  // Properties
  // ---------------------------------------------------------------------

  /// R1: a request is answered at most once and an answer is never filed
  /// over another.
  val R1_answeredOnce: bool = filings <= 1 and not(errors.contains("R1-overwrite"))

  /// R2: the hand-off is atomic: the request is consumed exactly when its
  /// answer is filed. A request never disappears unanswered unless it
  /// expired, and is never still open once answered.
  val R2_atomicHandOff: bool = and {
    reqFate == "answered" implies (filings == 1 and not(req.present)),
    (rcp != "none" and not(req.present)) implies (filings == 1 or reqFate == "expired"),
    filings == 1 implies reqFate == "answered",
  }

  /// R3: the inbox stays private: only the one whose answer was filed (and
  /// the recipient) ever learns it; the request link reveals nothing.
  val R3_inboxStaysPrivate: bool =
    ANSWERERS.forall(a => snd.get(a).knowsInbox implies filedBy == a)

  /// R4: no answer is filed once the request has expired.
  val R4_noLateAnswer: bool = not(errors.contains("R4-late"))

  /// R5: no ciphertext is lost or orphaned: what a live answer maps is in
  /// R2 and out of the garbage and is never deleted; every object in R2 or
  /// on its way is mapped or waits in the garbage (refused answers, answers
  /// after expiry, an upload abandoned halfway).
  val R5_noOrphanCiphertext: bool = and {
    liveReferenced.forall(o => inR2(o) and not(inGarbage(o))),
    not(errors.contains("R5-deletedLive")),
    OBJS.forall(o => (inR2(o) or putting(o)) implies (referenced.contains(o) or inGarbage(o))),
  }

  /// R6: the honest client never believes what is false: a chunk it counts
  /// as stored was recorded, "answered" means filed with every chunk, and
  /// it warns that someone else answered only when someone else did.
  val R6_clientBeliefSound: bool = {
    val s = snd.get(HONEST)
    and {
      CHUNK_IDX.forall(i => s.chunks.get(i) == "stored" implies recorded.get(i)),
      s.shown == "answered" implies (filedBy == HONEST and CHUNK_IDX.forall(i => recorded.get(i))),
      s.shown == "requestGone" implies filedBy != HONEST,
    }
  }

  /// R7: the honest sender seals only to the recipient's key, and the
  /// recipient accepts only what the sender it named signed.
  val R7_rightKeyRightSender: bool = and {
    not(errors.contains("R7-wrongKey")) or filedBy != HONEST,
    rcp == "accepted" implies (expected == "" or filedBy == expected),
  }

  /// L1: once the story is over and nothing failed since, the third cron
  /// run finds no request, no answer, nothing in R2 and nothing in the garbage.
  val L1_converges: bool = cleanRounds >= 3 implies and {
    not(req.present), not(dep.present),
    OBJS.forall(o => not(inR2(o)) and not(inGarbage(o)) and not(putting(o))),
  }

  val safety: bool = and {
    R1_answeredOnce, R2_atomicHandOff, R3_inboxStaysPrivate, R4_noLateAnswer,
    R5_noOrphanCiphertext, R6_clientBeliefSound, R7_rightKeyRightSender,
  }
  val all_properties: bool = safety and L1_converges

  // Witnesses: each must be violated by some run, so no property holds
  // only because its scenario never happens.
  val W_answered: bool = snd.get(HONEST).shown != "answered"
  val W_recipientReads: bool = rcp != "accepted"
  val W_raceLost: bool = not(ANSWERERS.exists(a => snd.get(a).shown == "requestGone" and filedBy != "" and filedBy != a))
  /// An answer refused after its envelope went up: someone else was first.
  val W_answerRefused: bool = not(ANSWERERS.exists(a => calls.get(a).kind == "answer" and calls.get(a).stage == "discard"))
  /// An answer refused after its envelope went up: the request expired
  /// meanwhile, and the cron has not removed it yet.
  val W_lateRefused: bool = not(ANSWERERS.exists(a => and {
    calls.get(a).kind == "answer", calls.get(a).stage == "discard", filings == 0, req.present,
  }))
  val W_maybeSent: bool = not(snd.get(HONEST).shown == "maybeSent" and filedBy == HONEST)
  val W_abandonedCleaned: bool = not(filings == 1 and CHUNK_IDX.exists(i => not(recorded.get(i))) and cleanRounds >= 3)
  val W_trusted404: bool = not(notes.contains("trusted404"))
  val W_keySubstituted: bool = snd.get(HONEST).shown != "fingerprintMismatch"
  val W_converged: bool = cleanRounds < 3
  /// Known limit: a stranger holding the request link answers first. The
  /// recipient rejects the answer (it names another sender), but the
  /// request is used up.
  val K_squatting: bool = not(expected != "" and filedBy != "" and filedBy != expected)
}

/// The real system: a file answer of 2 chunks, one retry of everything.
/// A chunk's PUT ends within RESERVATION_FRESH (5 minutes): see the known
/// limit pq_request_handshake_slowput.
module pq_request_handshake_main {
  import pq_request_handshake(
    CHUNKS = 2, MAX_SENDS = 2, MAX_ATTEMPTS = 2, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 2, MAX_LOST = 2, MAX_EVICTIONS = 1, MUTANT = "none"
  ).*
}

/// A plain secret answer.
module pq_request_handshake_secret {
  import pq_request_handshake(
    CHUNKS = 0, MAX_SENDS = 2, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 2, MAX_LOST = 2, MAX_EVICTIONS = 1, MUTANT = "none"
  ).*
}

/// Known limit: a receipt that reaches the sender's client more than
/// RECEIPT_MARGIN seconds after the relay filed the answer makes the client
/// trust a 404 past the file's expiry. R6 must fail here.
module pq_request_handshake_slowreceipt {
  import pq_request_handshake(
    CHUNKS = 1, MAX_SENDS = 1, MAX_ATTEMPTS = 2, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 90,
    MAX_R2_FAULTS = 1, MAX_LOST = 1, MAX_EVICTIONS = 0, MUTANT = "none"
  ).*
}

/// Known limit: a chunk whose PUT takes longer than RESERVATION_FRESH is
/// refused as stale, and the relay says NotFound, which the client reads as
/// "already in" when an earlier send of that chunk may have arrived. R6 must
/// fail here.
module pq_request_handshake_slowput {
  import pq_request_handshake(
    CHUNKS = 2, MAX_SENDS = 1, MAX_ATTEMPTS = 2, MAX_PUT_DELAY = 840, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 2, MAX_LOST = 1, MAX_EVICTIONS = 0, MUTANT = "none"
  ).*
}

/// A smaller instance for Apalache.
module pq_request_handshake_small {
  import pq_request_handshake(
    CHUNKS = 1, MAX_SENDS = 1, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 299, MAX_REPLY_DELAY = 30,
    MAX_R2_FAULTS = 1, MAX_LOST = 1, MAX_EVICTIONS = 1, MUTANT = "none"
  ).*
}
