// -*- mode: Bluespec; -*-
//
// Custody across three boundaries: the vault Durable Object (one atomic
// ledger step per call), the R2 bucket `sigylo-chunks` (outside that
// transaction) and the garbage cron (every 15 minutes).
//
// One file deposit of CHUNKS chunks (CHUNKS = 0 is a plain secret) goes
// through its whole life while two readers, the sender and the cron race
// each other, R2 calls fail or stay in flight, and the Durable Object or the
// Worker restarts. Every action is one step of the Rust code: either one
// `Ledger` step (`crates/vault/src/application/ledger.rs`) or the moment an
// R2 call takes effect, so every interleaving the real `await`s allow is
// explored. Cryptography is out of scope: objects, claims and tokens are
// plain identifiers.
//
// Time is in minutes and the constants are the real ones, so a drift
// between this file and Rust is caught by crates/vault/tests/spec_constants.rs.
module custody_r2_gc {
  // ---------------------------------------------------------------------
  // Parameters
  // ---------------------------------------------------------------------

  /// Chunks of the one file deposit; 0 models a plain secret.
  const CHUNKS: int
  /// Upload attempts per chunk: 1 plus the client's retries.
  const MAX_ATTEMPTS: int
  /// Longest an R2 PUT stays in flight, in minutes. Below RESERVATION the
  /// collector can never miss it; at or above it, see known limit B2.
  const MAX_PUT_DELAY: int
  /// R2 calls that may fail in one run (failed, written-but-failed, partial).
  const MAX_R2_FAULTS: int
  /// Restarts of the Durable Object or the Worker in one run.
  const MAX_EVICTIONS: int
  /// "none" for the real system, or the name of an injected bug (see
  /// specs/custody_r2_gc_mutants.qnt).
  const MUTANT: str

  // ---------------------------------------------------------------------
  // The Rust constants, in minutes
  // ---------------------------------------------------------------------

  /// custody::GARBAGE_GRACE_SECONDS
  pure val GRACE = 5
  /// custody::RESERVATION_SECONDS
  pure val RESERVATION = 15
  /// custody::RESERVATION_FRESH_SECONDS
  pure val FRESH = 5
  /// vault::INCOMPLETE_FILE_SECONDS
  pure val INCOMPLETE = 10
  /// custody::CLAIM_WINDOW_SECONDS
  pure val CLAIM_WINDOW = 60
  /// worker/wrangler.toml: crons = ["*/15 * * * *"]
  pure val CRON = 15
  /// The bucket's lifecycle rule (worker/wrangler.toml): 8 days.
  pure val LIFECYCLE = 11520
  /// Lifetime::MIN, Lifetime::ONE_HOUR, Lifetime::MAX
  pure val LIFETIMES = Set(5, 60, 10080)
  /// How far the clock may jump in one step: values around every boundary.
  pure val JUMPS = Set(1, 4, 5, 6, 10, 14, 15, 16, 60, 1440, 10080)

  pure val NONE = 0
  pure val READERS = Set("r1", "r2")

  // ---------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------

  type Deposit = {
    present: bool,
    retention: str,          // "burn" (BurnAfterReading) | "keep" (UntilExpiry)
    expiresAt: int,
    payload: int,            // the sealed manifest's object, also on R2
    claim: str,              // the reader whose claim opened a burn file, "" none
    completesAt: int,        // the chosen expiry while chunks are missing, -1 none
    slots: int -> int,       // chunk index -> object, NONE while missing
  }
  type Attempt = { pc: str, idx: int }   // pc: none | putting | written | done | dead; idx -1 = payload
  type Reader = { pc: str, idx: int, obj: int, auth: bool }
  type Job = { stage: int, objs: Set[int] }  // 0 none, 1 deleting from R2, 2 forgetting

  /// The vault Durable Object: the deposit record and the garbage index
  /// (keys::object + keys::garbage), object -> due, -1 when absent.
  var dep: Deposit
  var garbage: int -> int
  /// R2: object -> minute written, -1 absent; PUTs in flight: object -> start.
  var objects: int -> int
  var puts: int -> int
  /// The sender's upload attempts, by the object each one drew.
  var uploads: int -> Attempt
  var tries: int -> int
  var nextObj: int
  /// Readers: idle | found | gotPayload | opened | chunkRef | gotChunk | done
  var readers: str -> Reader
  /// Whether the sender revoked.
  var revoked: bool
  /// The cron run: idle | purged | listed | deleted, with the listed
  /// objects, and the minute the next run may start (one every CRON).
  var cron: { pc: str, objs: Set[int], next: int }
  /// Deletions that follow a reply (Custodian::discard, LedgerVault::settle),
  /// keyed by their lowest object.
  var jobs: int -> Job
  var now: int
  var faults: int
  var evictions: int
  /// The sender's choices, fixed at the start.
  var lifetime: int
  var retention: str

  // Ghost state: what happened, only for the properties below.
  var fate: str               // none | live | burned | revoked | expired | refused
  var committed: int -> int   // chunk index -> object recorded for it
  var handCount: int -> int   // chunk index -> hand-outs
  var opens: int              // opens that burned or claimed
  var opener: str
  var errors: Set[str]        // violations noticed inside a step
  var cleanRounds: int        // cron runs since the deposit's story ended quietly

  // ---------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------

  pure val CHUNK_IDX = 0.to(CHUNKS - 1)
  pure val OBJS = 1.to(1 + CHUNKS * MAX_ATTEMPTS)

  pure def min(a: int, b: int): int = if (a < b) a else b
  pure def lowest(s: Set[int]): int = s.fold(1000000, (a, b) => min(a, b))

  val live: bool = dep.present and dep.expiresAt > now
  val complete: bool = CHUNK_IDX.forall(i => dep.slots.get(i) != NONE)
  val depObjects: Set[int] =
    Set(dep.payload).union(CHUNK_IDX.map(i => dep.slots.get(i))).exclude(Set(NONE))
  /// Objects the record maps a chunk or the payload to (live or not).
  val referenced: Set[int] = if (dep.present) depObjects else Set()
  /// Objects a reader may still be handed.
  val liveReferenced: Set[int] = if (live) depObjects else Set()

  def inR2(o: int): bool = objects.get(o) >= 0
  def inGarbage(o: int): bool = garbage.get(o) >= 0
  def putting(o: int): bool = puts.get(o) >= 0
  val faultLeft: bool = faults < MAX_R2_FAULTS

  pure def addGarbage(g: int -> int, objs: Set[int], due: int): int -> int =
    g.keys().mapBy(o => if (objs.contains(o)) due else g.get(o))
  pure def dropGarbage(g: int -> int, objs: Set[int]): int -> int =
    g.keys().mapBy(o => if (objs.contains(o)) -1 else g.get(o))
  pure def dropObjects(m: int -> int, objs: Set[int]): int -> int =
    m.keys().mapBy(o => if (objs.contains(o)) -1 else m.get(o))

  /// Ledger::remove_deposit: the record goes, its objects join the garbage.
  def removed(g: int -> int): int -> int = addGarbage(g, depObjects, now + GRACE)
  val absent: Deposit = { ...dep, present: false }

  /// Starts a deletion after a reply (stage 1), keyed by its lowest object.
  def startJob(js: int -> Job, objs: Set[int]): int -> Job =
    js.set(lowest(objs), { stage: 1, objs: objs })

  // Nothing else can be created once the deposit is over: the payload was
  // reserved, no upload is in flight and nothing is live.
  val quiet: bool = and {
    nextObj > 1,
    not(live),
    OBJS.forall(o => not(putting(o))),
    OBJS.forall(o => Set("none", "done", "dead").contains(uploads.get(o).pc)),
  }

  // ---------------------------------------------------------------------
  // Initial state
  // ---------------------------------------------------------------------

  action init = all {
    nondet l = LIFETIMES.oneOf()
    nondet r = Set("burn", "keep").oneOf()
    all {
      lifetime' = l,
      retention' = r,
      dep' = { present: false, retention: r, expiresAt: 0, payload: NONE, claim: "",
               completesAt: -1, slots: CHUNK_IDX.mapBy(_ => NONE) },
    },
    garbage' = OBJS.mapBy(_ => -1),
    objects' = OBJS.mapBy(_ => -1),
    puts' = OBJS.mapBy(_ => -1),
    uploads' = OBJS.mapBy(_ => { pc: "none", idx: -1 }),
    tries' = CHUNK_IDX.mapBy(_ => 0),
    nextObj' = 1,
    readers' = READERS.mapBy(_ => { pc: "idle", idx: -1, obj: NONE, auth: false }),
    revoked' = false,
    cron' = { pc: "idle", objs: Set(), next: 0 },
    jobs' = OBJS.mapBy(_ => { stage: 0, objs: Set() }),
    now' = 0,
    faults' = 0,
    evictions' = 0,
    fate' = "none",
    committed' = CHUNK_IDX.mapBy(_ => NONE),
    handCount' = CHUNK_IDX.mapBy(_ => 0),
    opens' = 0,
    opener' = "",
    errors' = Set(),
    cleanRounds' = 0,
  }

  // Frame conditions, so each action names only what it changes.
  action keepVault = all { dep' = dep, garbage' = garbage }
  action keepBucket = all { objects' = objects, puts' = puts }
  action keepUploads = all { uploads' = uploads, tries' = tries, nextObj' = nextObj }
  action keepActors = all { readers' = readers, revoked' = revoked, cron' = cron, jobs' = jobs }
  action keepWorld = all { now' = now, faults' = faults, evictions' = evictions, lifetime' = lifetime, retention' = retention }
  action keepGhost = all {
    fate' = fate, committed' = committed, handCount' = handCount, opens' = opens,
    opener' = opener, errors' = errors, cleanRounds' = cleanRounds,
  }

  // ---------------------------------------------------------------------
  // The sender: Custodian::deposit_file -> LedgerVault::store_then, then
  // Custodian::put_chunk for each chunk.
  // ---------------------------------------------------------------------

  /// Ledger::reserve_payload: the fresh name joins the garbage before a byte
  /// is written, then the PUT starts.
  action reservePayload = all {
    nextObj == 1,
    val o = nextObj
    all {
      garbage' = if (MUTANT == "putBeforeReserve") garbage else garbage.set(o, now + RESERVATION),
      dep' = dep,
      puts' = puts.set(o, now),
      objects' = objects,
      uploads' = uploads.set(o, { pc: "putting", idx: -1 }),
      tries' = tries,
      nextObj' = o + 1,
    },
    keepActors, keepWorld, keepGhost,
  }

  /// Ledger::reserve_chunk, then the chunk's PUT starts. A retry is a second
  /// attempt on the same index with an object of its own.
  action reserveChunk(i: int): bool = all {
    nextObj <= OBJS.size(),
    tries.get(i) < MAX_ATTEMPTS,
    // Ledger::takes
    live, dep.claim == "", dep.slots.get(i) == NONE,
    val o = nextObj
    all {
      garbage' = if (MUTANT == "putBeforeReserve") garbage else garbage.set(o, now + RESERVATION),
      dep' = dep,
      puts' = puts.set(o, now),
      objects' = objects,
      uploads' = uploads.set(o, { pc: "putting", idx: i }),
      tries' = tries.set(i, tries.get(i) + 1),
      nextObj' = o + 1,
    },
    keepActors, keepWorld, keepGhost,
  }

  /// An R2 PUT takes effect: written ("ok"), failed without writing
  /// ("lost"), or written but reported as failed ("writtenErr"). It lands
  /// even when the attempt that started it was cut short by a restart.
  action land(o: int, outcome: str): bool = all {
    putting(o),
    outcome == "ok" or faultLeft,
    val written = outcome != "lost"
    val waiting = uploads.get(o).pc == "putting"
    all {
      objects' = if (written) objects.set(o, now) else objects,
      puts' = puts.set(o, -1),
      // The "putBeforeReserve" bug reserves only once the PUT came back.
      garbage' = if (MUTANT == "putBeforeReserve" and waiting and outcome == "ok")
                   garbage.set(o, now + RESERVATION)
                 else garbage,
      uploads' = if (not(waiting)) uploads
                 else if (outcome == "ok") uploads.set(o, { ...uploads.get(o), pc: "written" })
                 // The custodian returns the error; the reservation has the object collected.
                 else uploads.set(o, { ...uploads.get(o), pc: "dead" }),
      faults' = if (outcome == "ok") faults else faults + 1,
      cleanRounds' = if (outcome == "ok") cleanRounds else 0,
    },
    tries' = tries, nextObj' = nextObj,
    dep' = dep, keepActors,
    now' = now, evictions' = evictions, lifetime' = lifetime, retention' = retention,
    fate' = fate, committed' = committed, handCount' = handCount, opens' = opens,
    opener' = opener, errors' = errors,
  }

  /// Whether a reservation made `RESERVATION` before its due is still fresh
  /// (Ledger::insert_deposit, Ledger::put_chunk).
  def fresh(o: int): bool =
    if (MUTANT == "noFreshness") inGarbage(o)
    else inGarbage(o) and garbage.get(o) > now + RESERVATION - FRESH

  /// Ledger::deposit: files the deposit if its payload's reservation is
  /// fresh; otherwise LedgerVault::store_then discards the payload.
  action commitDeposit = all {
    val o = 1
    val a = uploads.get(o)
    all {
      a.pc == "written",
      if (fresh(o)) all {
        val chosen = now + lifetime
        dep' = { ...dep, present: true,
                 expiresAt: if (CHUNKS > 0) min(chosen, now + INCOMPLETE) else chosen,
                 payload: o, claim: "",
                 completesAt: if (CHUNKS > 0) chosen else -1 },
        garbage' = garbage.set(o, -1),
        jobs' = jobs,
        uploads' = uploads.set(o, { ...a, pc: "done" }),
        fate' = "live",
      } else all {
        dep' = dep,
        garbage' = garbage,
        jobs' = startJob(jobs, Set(o)),
        uploads' = uploads.set(o, { ...a, pc: "dead" }),
        fate' = "refused",
      },
    },
    tries' = tries, nextObj' = nextObj,
    readers' = readers, revoked' = revoked, cron' = cron,
    keepBucket, keepWorld,
    committed' = committed, handCount' = handCount, opens' = opens, opener' = opener,
    errors' = errors, cleanRounds' = cleanRounds,
  }

  /// Ledger::put_chunk: records the chunk if its reservation is fresh and
  /// the deposit still takes it; otherwise Custodian::put_chunk discards it.
  /// The last chunk restores the expiry chosen.
  action recordChunk(o: int): bool = all {
    val a = uploads.get(o)
    val i = a.idx
    val takes = live and dep.claim == "" and
                (dep.slots.get(i) == NONE or MUTANT == "overwriteSlot")
    all {
      a.pc == "written", i >= 0,
      if (fresh(o) and takes) all {
        val slots = dep.slots.set(i, o)
        val full = CHUNK_IDX.forall(j => slots.get(j) != NONE)
        all {
          dep' = { ...dep, slots: slots,
                   expiresAt: if (full and dep.completesAt >= 0) dep.completesAt else dep.expiresAt,
                   completesAt: if (full) -1 else dep.completesAt },
          garbage' = garbage.set(o, -1),
          jobs' = jobs,
          committed' = committed.set(i, o),
          errors' = if (dep.slots.get(i) != NONE) errors.union(Set("S6-overwrite")) else errors,
        },
        uploads' = uploads.set(o, { ...a, pc: "done" }),
      } else all {
        keepVault,
        jobs' = startJob(jobs, Set(o)),
        committed' = committed,
        errors' = errors,
        uploads' = uploads.set(o, { ...a, pc: "dead" }),
      },
    },
    tries' = tries, nextObj' = nextObj,
    readers' = readers, revoked' = revoked, cron' = cron,
    keepBucket, keepWorld,
    fate' = fate, handCount' = handCount, opens' = opens, opener' = opener,
    cleanRounds' = cleanRounds,
  }

  /// Ledger::revoke (the sender holds the revocation token), then
  /// Custodian::revoke discards every object of the deposit at once.
  action revoke = all {
    not(revoked), live,
    dep' = absent,
    garbage' = removed(garbage),
    jobs' = startJob(jobs, depObjects),
    revoked' = true,
    fate' = "revoked",
    readers' = readers, cron' = cron,
    keepBucket, keepUploads, keepWorld,
    committed' = committed, handCount' = handCount, opens' = opens, opener' = opener,
    errors' = errors, cleanRounds' = cleanRounds,
  }

  // ---------------------------------------------------------------------
  // Readers: LedgerVault::open (find, read R2, commit), then
  // Custodian::release_chunk (find the chunk, read R2, burn) per chunk.
  // ---------------------------------------------------------------------

  action setReader(r: str, rd: Reader): bool = all {
    readers' = readers.set(r, rd),
    revoked' = revoked, cron' = cron, jobs' = jobs,
  }

  /// Ledger::find: live, complete and not claimed.
  action find(r: str): bool = all {
    val rd = readers.get(r)
    all {
      rd.pc == "idle",
      live, dep.claim == "", complete,
      setReader(r, { ...rd, pc: "found", obj: dep.payload }),
    },
    keepVault, keepBucket, keepUploads, keepWorld, keepGhost,
  }

  /// The R2 read of the payload, between find and commit. A missing object
  /// or a failing read ends the open with NotFound.
  action getPayload(r: str, outcome: str): bool = all {
    val rd = readers.get(r)
    all {
      rd.pc == "found",
      outcome == "ok" or faultLeft,
      val got = outcome == "ok" and inR2(rd.obj)
      setReader(r, { ...rd, pc: if (got) "gotPayload" else "idle" }),
      faults' = if (outcome == "ok") faults else faults + 1,
      cleanRounds' = if (outcome == "ok") cleanRounds else 0,
    },
    keepVault, keepBucket, keepUploads,
    now' = now, evictions' = evictions, lifetime' = lifetime, retention' = retention,
    fate' = fate, committed' = committed, handCount' = handCount, opens' = opens,
    opener' = opener, errors' = errors,
  }

  /// Ledger::commit_open, which checks everything again in its own step: a
  /// burn-after-reading secret goes (its payload deleted after the reply), a
  /// burn-after-reading file is claimed by this reader for CLAIM_WINDOW.
  action commitOpen(r: str): bool = all {
    val rd = readers.get(r)
    val recheck = if (MUTANT == "noRecheck") true
                  else live and dep.claim == "" and complete and dep.payload == rd.obj
    val burns = dep.retention == "burn"
    all {
      rd.pc == "gotPayload",
      if (not(recheck)) all {
        setReader(r, { ...rd, pc: "idle" }),
        keepVault, keepGhost,
      } else if (not(burns)) all {
        setReader(r, { ...rd, pc: "opened" }),
        keepVault, keepGhost,
      } else if (CHUNKS == 0) all {
        dep' = absent,
        garbage' = removed(garbage),
        readers' = readers.set(r, { ...rd, pc: "done" }),
        jobs' = startJob(jobs, Set(dep.payload)),
        revoked' = revoked, cron' = cron,
        fate' = "burned",
        opens' = opens + 1,
        opener' = r,
        committed' = committed, handCount' = handCount, errors' = errors,
        cleanRounds' = cleanRounds,
      } else all {
        dep' = { ...dep, claim: r, expiresAt: min(dep.expiresAt, now + CLAIM_WINDOW) },
        garbage' = garbage,
        setReader(r, { ...rd, pc: "opened" }),
        opens' = opens + 1,
        opener' = r,
        errors' = if (complete) errors else errors.union(Set("S6-incomplete")),
        fate' = fate, committed' = committed, handCount' = handCount,
        cleanRounds' = cleanRounds,
      },
    },
    keepBucket, keepUploads, keepWorld,
  }

  /// What the reader may be handed, decided here and never by the action:
  /// the record is live, maps chunk i to `o`, and for a burn file the reader
  /// holds the claim. Used by the ghost checks.
  def authorized(r: str, i: int, o: int): bool = and {
    live, dep.slots.get(i) == o, o != NONE,
    if (dep.retention == "burn") dep.claim == r else complete,
  }

  /// Ledger::open_chunk: a burn file's chunks only against the claim.
  action openChunk(r: str, i: int): bool = all {
    val rd = readers.get(r)
    val burns = dep.retention == "burn"
    val allowed = live and dep.slots.get(i) != NONE and
                  (if (burns) dep.claim == r else complete)
    val o = dep.slots.get(i)
    all {
      rd.pc == "opened", CHUNKS > 0,
      setReader(r, if (allowed) { pc: "chunkRef", idx: i, obj: o, auth: authorized(r, i, o) }
                   else rd),
    },
    keepVault, keepBucket, keepUploads, keepWorld, keepGhost,
  }

  /// The R2 read of a chunk. A failing read lets the reader try again.
  action getChunk(r: str, outcome: str): bool = all {
    val rd = readers.get(r)
    all {
      rd.pc == "chunkRef",
      outcome == "ok" or faultLeft,
      setReader(r, if (outcome != "ok") { ...rd, pc: "opened" }
                   else if (inR2(rd.obj)) { ...rd, pc: "gotChunk" }
                   else { ...rd, pc: "opened" }),
      faults' = if (outcome == "ok") faults else faults + 1,
      cleanRounds' = if (outcome == "ok") cleanRounds else 0,
    },
    keepVault, keepBucket, keepUploads,
    now' = now, evictions' = evictions, lifetime' = lifetime, retention' = retention,
    fate' = fate, committed' = committed, handCount' = handCount, opens' = opens,
    opener' = opener, errors' = errors,
  }

  /// A hand-out, with the ghost checks of S4, S5 and S6.
  def handOutErrors(r: str, i: int, o: int, auth: bool): Set[str] =
    errors
      .union(if (auth) Set() else Set("S5-unauthorized"))
      .union(if (committed.get(i) == o) Set() else Set("S6-content"))
      .union(if (dep.retention == "burn" and opener != r) Set("S4-holder") else Set())

  /// Custodian::release_chunk after the read: a chunk that does not burn is
  /// handed out (authorized when it was found); a burn file's chunk goes
  /// through Ledger::burn_chunk, true for one caller only, and is deleted
  /// after the reply. The deposit goes with its last chunk.
  action release(r: str): bool = all {
    val rd = readers.get(r)
    val i = rd.idx
    val o = rd.obj
    val burns = retention == "burn"
    val burnOk = if (MUTANT == "handOutUnburned") true
                 // burn_chunk checks the slot is still there, not which object
                 // it names (audit 2026-11-04, I2): S6-content checks it is the same.
                 else live and dep.claim == r and dep.slots.get(i) != NONE
    all {
      rd.pc == "gotChunk",
      if (not(burns)) all {
        setReader(r, { ...rd, pc: "opened" }),
        handCount' = handCount.set(i, handCount.get(i) + 1),
        errors' = handOutErrors(r, i, o, rd.auth),
        keepVault, fate' = fate,
      } else if (not(burnOk)) all {
        setReader(r, { ...rd, pc: "opened" }),
        handCount' = handCount, errors' = errors,
        keepVault, fate' = fate,
      } else all {
        val auth = authorized(r, i, o)
        val slots = dep.slots.set(i, NONE)
        val last = CHUNK_IDX.forall(j => slots.get(j) == NONE)
        val stillThere = dep.present and dep.slots.get(i) != NONE
        all {
          dep' = if (not(stillThere)) dep
                 else if (last) absent
                 else { ...dep, slots: slots },
          garbage' = if (not(stillThere)) garbage
                     else if (last) addGarbage(garbage, Set(dep.slots.get(i), dep.payload), now + GRACE)
                     else garbage.set(dep.slots.get(i), now + GRACE),
          readers' = readers.set(r, { ...rd, pc: "opened" }),
          jobs' = startJob(jobs, Set(o)),
          revoked' = revoked, cron' = cron,
          handCount' = handCount.set(i, handCount.get(i) + 1),
          errors' = handOutErrors(r, i, o, auth),
          fate' = if (stillThere and last) "burned" else fate,
        },
      },
    },
    keepBucket, keepUploads, keepWorld,
    committed' = committed, opens' = opens, opener' = opener,
    cleanRounds' = cleanRounds,
  }

  // ---------------------------------------------------------------------
  // Deletions after a reply: Custodian::discard, LedgerVault::settle.
  // The R2 delete first; only once it succeeded does the vault forget.
  // ---------------------------------------------------------------------

  def gcErrors(objs: Set[int]): Set[str] =
    if (objs.exists(o => liveReferenced.contains(o))) errors.union(Set("S2-deletedLive")) else errors

  /// An R2 batch delete: all ("ok"), nothing ("fail") or some ("partial").
  action discardDelete(k: int, outcome: str): bool = all {
    val job = jobs.get(k)
    all {
      job.stage == 1,
      outcome == "ok" or faultLeft,
      nondet sub = job.objs.powerset().oneOf()
      val gone = if (outcome == "ok") job.objs else if (outcome == "partial") sub else Set()
      all {
        objects' = dropObjects(objects, gone),
        errors' = gcErrors(gone),
      },
      jobs' = jobs.set(k, if (outcome == "ok") { ...job, stage: 2 } else { stage: 0, objs: Set() }),
      faults' = if (outcome == "ok") faults else faults + 1,
      cleanRounds' = if (outcome == "ok") cleanRounds else 0,
    },
    puts' = puts, keepVault, keepUploads,
    readers' = readers, revoked' = revoked, cron' = cron,
    now' = now, evictions' = evictions, lifetime' = lifetime, retention' = retention,
    fate' = fate, committed' = committed, handCount' = handCount, opens' = opens,
    opener' = opener,
  }

  /// Ledger::forget_garbage.
  action discardForget(k: int): bool = all {
    val job = jobs.get(k)
    all {
      job.stage == 2,
      garbage' = dropGarbage(garbage, job.objs),
      jobs' = jobs.set(k, { stage: 0, objs: Set() }),
    },
    dep' = dep, keepBucket, keepUploads,
    readers' = readers, revoked' = revoked, cron' = cron,
    keepWorld, keepGhost,
  }

  // ---------------------------------------------------------------------
  // The cron (`chores` in worker/src/lib.rs): purge_expired, then one
  // batch of collect_garbage: list, delete from R2, forget.
  // ---------------------------------------------------------------------

  /// A cron run starts with Ledger::purge_batch, at most once every CRON
  /// minutes (the runs are seconds long, so they never overlap). Also counts
  /// the runs that start once the deposit's story is over, for L1.
  action purge = all {
    cron.pc == "idle", now >= cron.next,
    val expired = dep.present and dep.expiresAt <= now
    all {
      dep' = if (expired) absent else dep,
      garbage' = if (expired and MUTANT != "purgeNoGarbage") removed(garbage) else garbage,
      fate' = if (expired) "expired" else fate,
    },
    cron' = { pc: "purged", objs: Set(), next: now + CRON },
    cleanRounds' = if (quiet) cleanRounds + 1 else 0,
    readers' = readers, revoked' = revoked, jobs' = jobs,
    keepBucket, keepUploads, keepWorld,
    committed' = committed, handCount' = handCount, opens' = opens, opener' = opener,
    errors' = errors,
  }

  /// Ledger::garbage: the objects whose wait is over.
  action listGarbage = all {
    cron.pc == "purged",
    val due = OBJS.filter(o => inGarbage(o) and garbage.get(o) <= now)
    cron' = { ...cron, pc: if (due == Set()) "idle" else "listed", objs: due },
    keepVault, keepBucket, keepUploads,
    readers' = readers, revoked' = revoked, jobs' = jobs,
    keepWorld, keepGhost,
  }

  /// The R2 delete of the listed batch. Collect_garbage stops on an error,
  /// leaving every listed object in the garbage for the next run, unless
  /// the "forgetOnFailure" bug forgets them anyway.
  action gcDelete(outcome: str): bool = all {
    cron.pc == "listed",
    outcome == "ok" or faultLeft,
    nondet sub = cron.objs.powerset().oneOf()
    val gone = if (outcome == "ok") cron.objs else if (outcome == "partial") sub else Set()
    all {
      objects' = dropObjects(objects, gone),
      errors' = gcErrors(gone),
    },
    cron' = if (outcome == "ok" or MUTANT == "forgetOnFailure") { ...cron, pc: "deleted" }
            else { ...cron, pc: "idle", objs: Set() },
    faults' = if (outcome == "ok") faults else faults + 1,
    cleanRounds' = if (outcome == "ok") cleanRounds else 0,
    puts' = puts, keepVault, keepUploads,
    readers' = readers, revoked' = revoked, jobs' = jobs,
    now' = now, evictions' = evictions, lifetime' = lifetime, retention' = retention,
    fate' = fate, committed' = committed, handCount' = handCount, opens' = opens,
    opener' = opener,
  }

  /// Ledger::forget_garbage for the batch.
  action gcForget = all {
    cron.pc == "deleted",
    garbage' = dropGarbage(garbage, cron.objs),
    cron' = { ...cron, pc: "idle", objs: Set() },
    dep' = dep, keepBucket, keepUploads,
    readers' = readers, revoked' = revoked, jobs' = jobs,
    keepWorld, keepGhost,
  }

  // ---------------------------------------------------------------------
  // The environment
  // ---------------------------------------------------------------------

  /// Time passes, but never past the longest an R2 PUT stays in flight.
  action tick(d: int): bool = all {
    OBJS.forall(o => not(putting(o)) or now + d - puts.get(o) <= MAX_PUT_DELAY),
    now' = now + d,
    faults' = faults, evictions' = evictions, lifetime' = lifetime, retention' = retention,
    keepVault, keepBucket, keepUploads, keepActors, keepGhost,
  }

  /// evictMemory: the Durable Object or the Worker restarts. Every call in
  /// flight is cut short and every deletion after a reply is lost; R2 PUTs
  /// already sent still land or fail on their own. Clients keep what they
  /// were already handed (an opened file, a claim).
  action evict = all {
    evictions < MAX_EVICTIONS,
    uploads' = OBJS.mapBy(o =>
      val a = uploads.get(o)
      if (Set("putting", "written").contains(a.pc)) { ...a, pc: "dead" } else a),
    readers' = READERS.mapBy(r =>
      val rd = readers.get(r)
      if (Set("found", "gotPayload").contains(rd.pc)) { ...rd, pc: "idle" }
      else if (Set("chunkRef", "gotChunk").contains(rd.pc)) { ...rd, pc: "opened" }
      else rd),
    jobs' = OBJS.mapBy(_ => { stage: 0, objs: Set() }),
    cron' = { ...cron, pc: "idle", objs: Set() },
    evictions' = evictions + 1,
    cleanRounds' = 0,
    revoked' = revoked, tries' = tries, nextObj' = nextObj,
    keepVault, keepBucket,
    now' = now, faults' = faults, lifetime' = lifetime, retention' = retention,
    fate' = fate, committed' = committed, handCount' = handCount, opens' = opens,
    opener' = opener, errors' = errors,
  }

  /// The bucket's lifecycle rule deletes what is older than 8 days.
  action lifecycleExpire(o: int): bool = all {
    inR2(o), now >= objects.get(o) + LIFECYCLE,
    objects' = objects.set(o, -1),
    errors' = if (liveReferenced.contains(o)) errors.union(Set("S7-lifecycleHitLive")) else errors,
    puts' = puts, keepVault, keepUploads, keepActors, keepWorld,
    fate' = fate, committed' = committed, handCount' = handCount, opens' = opens,
    opener' = opener, cleanRounds' = cleanRounds,
  }

  // ---------------------------------------------------------------------
  // Steps
  // ---------------------------------------------------------------------

  /// One step of any actor. `puts_`, `reads` and `deletes` are the R2
  /// outcomes allowed, `jumps` how far the clock may move, `revokes` whether
  /// the sender revokes, and `chaos` whether restarts and the lifecycle rule
  /// may strike.
  action stepWith(puts_: Set[str], reads: Set[str], deletes: Set[str], jumps: Set[int],
                  revokes: bool, chaos: bool): bool = any {
    reservePayload,
    nondet i = CHUNK_IDX.oneOf() reserveChunk(i),
    nondet o = OBJS.oneOf()
    nondet outcome = puts_.oneOf()
    land(o, outcome),
    commitDeposit,
    nondet o = OBJS.oneOf() recordChunk(o),
    all { revokes, revoke },
    nondet r = READERS.oneOf() find(r),
    nondet r = READERS.oneOf()
    nondet outcome = reads.oneOf()
    getPayload(r, outcome),
    nondet r = READERS.oneOf() commitOpen(r),
    // The static guard is for Apalache: without it, a plain secret
    // (no chunk index to pick) deadlocks the bounded checker.
    all {
      CHUNKS > 0,
      nondet r = READERS.oneOf()
      nondet i = CHUNK_IDX.oneOf()
      openChunk(r, i),
    },
    nondet r = READERS.oneOf()
    nondet outcome = reads.oneOf()
    getChunk(r, outcome),
    nondet r = READERS.oneOf() release(r),
    nondet k = OBJS.oneOf()
    nondet outcome = deletes.oneOf()
    discardDelete(k, outcome),
    nondet k = OBJS.oneOf() discardForget(k),
    purge,
    listGarbage,
    nondet outcome = deletes.oneOf()
    gcDelete(outcome),
    gcForget,
    nondet d = jumps.oneOf() tick(d),
    all { chaos, evict },
    nondet o = OBJS.oneOf()
    all { chaos, lifecycleExpire(o) },
  }

  pure val PUTS = Set("ok", "lost", "writtenErr")
  pure val READS = Set("ok", "fail")
  pure val DELETES = Set("ok", "fail", "partial")
  pure val OK = Set("ok")

  /// The whole model: what quint verify explores.
  action step = stepWith(PUTS, READS, DELETES, JUMPS, true, true)

  // Restrictions of `step` for simulation only: a uniform random walk on
  // `step` seldom gets a file all the way through (a clock jump of 5
  // minutes between two steps of one upload already makes it stale), so
  // these walks let minutes pass slowly against the actors, as they do in
  // production, and reach the deep interleavings. Every trace they make is
  // a trace of `step`.
  /// R2 never fails, nothing restarts, nobody revokes, the clock moves a
  /// minute at a time.
  action stepCalm = stepWith(OK, OK, OK, Set(1), false, false)
  /// As stepCalm, but the sender may revoke.
  action stepRevoke = stepWith(OK, OK, OK, Set(1), true, false)
  /// As stepCalm, with now and then an hour, so claims and lifetimes expire.
  action stepHours = stepWith(OK, OK, OK, Set(1, 2, 3, 4, 5, 60), false, false)
  /// R2 fails as it likes, nothing restarts.
  action stepFaulty = stepWith(PUTS, READS, DELETES, Set(1), false, false)
  /// Everything but day-long jumps: R2 fails, the sender revokes, the
  /// Durable Object restarts.
  action stepChaos = stepWith(PUTS, READS, DELETES, Set(1, 2, 3, 4, 5, 60), true, true)

  // ---------------------------------------------------------------------
  // Properties
  // ---------------------------------------------------------------------

  /// S1: whatever a live deposit maps is in R2 and not in the garbage: no
  /// collection, discard or lifecycle ever takes data still in use.
  val S1_liveObjectsDurable: bool =
    liveReferenced.forall(o => inR2(o) and not(inGarbage(o)))

  /// S2: no R2 delete (cron or discard) ever names a live object.
  val S2_noDeleteOfLiveObject: bool = not(errors.contains("S2-deletedLive"))

  /// S3: every object in R2 or on its way there is mapped by the record or
  /// waiting in the garbage: nothing is orphaned out of the collector's sight.
  val S3_everyObjectTracked: bool =
    OBJS.forall(o => (inR2(o) or putting(o)) implies (referenced.contains(o) or inGarbage(o)))

  /// S4: read once. A burn-after-reading deposit is opened (burned or
  /// claimed) once, each chunk is handed out at most once, and only to the
  /// reader who opened it.
  val S4_readOnce: bool = and {
    retention == "burn" implies opens <= 1,
    retention == "burn" implies CHUNK_IDX.forall(i => handCount.get(i) <= 1),
    not(errors.contains("S4-holder")),
  }

  /// S5: every chunk handed out was authorized by a live record at its
  /// linearization point (burn_chunk, or open_chunk for UntilExpiry): no
  /// read after the burn, the revocation or the expiry took effect.
  val S5_noHandOutAfterGone: bool = not(errors.contains("S5-unauthorized"))

  /// S6: a recorded chunk is never replaced, a file never opens before it is
  /// complete, and every hand-out carries the bytes recorded for its index.
  val S6_noOverwrite: bool = and {
    not(errors.contains("S6-overwrite")),
    not(errors.contains("S6-incomplete")),
    not(errors.contains("S6-content")),
  }

  /// S7: the 8-day lifecycle backstop never hits a live object.
  val S7_lifecycleNeverHitsLive: bool = not(errors.contains("S7-lifecycleHitLive"))

  /// L1: convergence, as a bounded safety property. Once the deposit's story
  /// is over (burned, revoked, expired or never filed) and nothing failed
  /// since, the third cron round starts with R2 and the garbage empty: two
  /// rounds CRON minutes apart always finish the cleanup, whatever was lost
  /// to restarts or half-failed deletions before.
  val L1_gcConverges: bool =
    cleanRounds >= 3 implies OBJS.forall(o => not(inR2(o)) and not(inGarbage(o)) and not(putting(o)))

  val safety: bool = and {
    S1_liveObjectsDurable, S2_noDeleteOfLiveObject, S3_everyObjectTracked, S4_readOnce,
    S5_noHandOutAfterGone, S6_noOverwrite, S7_lifecycleNeverHitsLive,
  }
  val all_properties: bool = safety and L1_gcConverges

  // Witnesses: each must be reachable (quint run --invariant reports a trace
  // that violates the negation), so the properties above are not vacuous.
  val W_fileComplete: bool = not(dep.present and complete and CHUNKS > 0)
  val W_burnedFile: bool = not(fate == "burned" and CHUNKS > 0)
  val W_claimedThenExpired: bool = not(fate == "expired" and opens == 1)
  val W_converged: bool = cleanRounds < 3
  val W_burned: bool = fate != "burned"
  val W_readersRace: bool = not(READERS.forall(r => readers.get(r).pc == "gotPayload"))
  val W_cronDuringUpload: bool = not(cron.pc == "listed" and OBJS.exists(o => putting(o)))
  /// A chunk refused for its stale reservation while its slot is still
  /// free (the discard it starts is the only way here).
  val W_staleChunkRefused: bool = not(OBJS.exists(o => and {
    uploads.get(o).pc == "dead", uploads.get(o).idx >= 0, live,
    dep.slots.get(uploads.get(o).idx) == NONE, jobs.get(o).stage == 1,
  }))
  val W_chunkReadDuringRevoke: bool = not(revoked and READERS.exists(r => readers.get(r).pc == "gotChunk"))
  val W_revokedWhileClaimed: bool = not(revoked and opens == 1)
  val W_partialDelete: bool = not(faults > 0 and OBJS.exists(o => inR2(o) and inGarbage(o)) and cron.pc == "idle" and fate == "burned")
}

/// The real system: 3 chunks, one retry, PUTs that land before their
/// reservation is due.
module custody_r2_gc_main {
  import custody_r2_gc(
    CHUNKS = 3, MAX_ATTEMPTS = 2, MAX_PUT_DELAY = 14,
    MAX_R2_FAULTS = 2, MAX_EVICTIONS = 1, MUTANT = "none"
  ).*
}

/// A smaller instance for Apalache: 2 chunks, no retry.
module custody_r2_gc_small {
  import custody_r2_gc(
    CHUNKS = 2, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 14,
    MAX_R2_FAULTS = 1, MAX_EVICTIONS = 1, MUTANT = "none"
  ).*
}

/// A plain secret (no chunks): burn after reading on the payload alone.
module custody_r2_gc_secret {
  import custody_r2_gc(
    CHUNKS = 0, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 14,
    MAX_R2_FAULTS = 2, MAX_EVICTIONS = 1, MUTANT = "none"
  ).*
}

/// Known limit B2 (audit 2026-11-04): an R2 PUT in flight for RESERVATION
/// minutes or more lands after the collector forgot its name. S3 must fail
/// here; only the bucket's lifecycle rule removes such an object.
module custody_r2_gc_b2 {
  import custody_r2_gc(
    CHUNKS = 1, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 16,
    MAX_R2_FAULTS = 0, MAX_EVICTIONS = 0, MUTANT = "none"
  ).*
}

/// The instance Apalache explores deepest: 1 chunk, no retry, one fault.
module custody_r2_gc_tiny {
  import custody_r2_gc(
    CHUNKS = 1, MAX_ATTEMPTS = 1, MAX_PUT_DELAY = 14,
    MAX_R2_FAULTS = 1, MAX_EVICTIONS = 1, MUTANT = "none"
  ).*
}
