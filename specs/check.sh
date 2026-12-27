#!/usr/bin/env bash
# Checks the Quint models in specs/: types, random simulation of every
# property under each step profile, reachability of the scenarios the
# properties are about (so none holds vacuously), the known limits, and
# that every mutant in *_mutants.qnt is caught.
#   ./check.sh [--verify] [model...]
# The models are custody_r2_gc, pq_request_handshake, accounts_volatile_do,
# daily_budgets (all by default). With --verify, also runs Apalache (bounded model
# checking, needs a JVM).
set -uo pipefail
cd "$(dirname "$0")"
QUINT=${QUINT:-./node_modules/.bin/quint}   # npm ci --ignore-scripts first
BACKEND=${QUINT_BACKEND:-typescript}
SAMPLES=${SAMPLES:-1000}
# A scenario or a mutant stops at its first counterexample: allow more runs.
HUNT=${HUNT:-5000}
STEPS=${STEPS:-100}
SEED=${SEED:-7}
failed=0
VERIFY=0
MODELS=()
for arg in "$@"; do
  if [ "$arg" = --verify ]; then VERIFY=1; else MODELS+=("$arg"); fi
done
[ ${#MODELS[@]} -gt 0 ] || MODELS=(custody_r2_gc pq_request_handshake accounts_volatile_do daily_budgets)

run() { # main step invariant [file [samples]] -> prints ok | violation | error
  local out
  out=$($QUINT run --backend="$BACKEND" --main="$1" --step="$2" --invariant="$3" --max-samples="${5:-$SAMPLES}" \
    --max-steps="$STEPS" --seed="$SEED" "${4:-custody_r2_gc.qnt}" 2>&1)
  if grep -q '^\[ok\]' <<<"$out"; then echo ok
  elif grep -q '^\[violation\]' <<<"$out"; then echo violation
  else echo error; echo "$out" | tail -5 >&2; fi
}

expect() { # what got label
  if [ "$1" = "$2" ]; then echo "  pass  $3"; else echo "  FAIL  $3 (got $2)"; failed=1; fi
}

verify() { # file instance [depth, default 8; DEPTH overrides]
  if $QUINT verify --main="$2" --invariant=all_properties --max-steps="${DEPTH:-${3:-8}}" "$1" \
    | grep -q '^\[ok\]'; then echo "  pass  $2"; else echo "  FAIL  $2"; failed=1; fi
}

typecheck() { # model
  for f in "$1.qnt" "$1_mutants.qnt"; do
    if $QUINT typecheck "$f" >/dev/null; then echo "  pass  $f"; else echo "  FAIL  $f"; failed=1; fi
  done
}

custody_r2_gc() {
echo "== custody_r2_gc: typecheck"
typecheck custody_r2_gc

echo "== custody_r2_gc: properties hold ($SAMPLES runs of $STEPS steps each)"
for main in custody_r2_gc_main custody_r2_gc_secret; do
  for step in step stepCalm stepRevoke stepHours stepFaulty stepChaos; do
    expect ok "$(run "$main" "$step" all_properties)" "$main $step"
  done
done

echo "== scenarios are reached"
for pair in stepCalm:W_fileComplete stepCalm:W_burnedFile stepHours:W_claimedThenExpired \
  stepRevoke:W_revokedWhileClaimed stepRevoke:W_chunkReadDuringRevoke stepCalm:W_readersRace \
  stepFaulty:W_partialDelete stepChaos:W_converged stepFaulty:W_cronDuringUpload \
  stepCalm:W_staleChunkRefused; do
  expect violation "$(run custody_r2_gc_main "${pair%%:*}" "${pair##*:}" custody_r2_gc.qnt "$HUNT")" "${pair##*:}"
done
expect violation "$(run custody_r2_gc_secret stepCalm W_burned custody_r2_gc.qnt "$HUNT")" "W_burned (plain secret)"

echo "== known limit B2: a PUT in flight past its reservation is orphaned"
expect violation "$(run custody_r2_gc_b2 step S3_everyObjectTracked custody_r2_gc.qnt "$HUNT")" "B2 breaks S3"

echo "== mutants are caught"
for triple in m1_noFreshness:S1_liveObjectsDurable m2_forgetOnFailure:S3_everyObjectTracked \
  m3_putBeforeReserve:S3_everyObjectTracked m4_noRecheck:S4_readOnce \
  m5_handOutUnburned:S5_noHandOutAfterGone m6_purgeNoGarbage:L1_gcConverges \
  m7_overwriteSlot:S6_noOverwrite; do
  m=${triple%%:*}; inv=${triple##*:}; got=ok
  for step in stepChaos stepRevoke stepHours step; do
    got=$(run "$m" "$step" "$inv" custody_r2_gc_mutants.qnt "$HUNT")
    [ "$got" = violation ] && break
  done
  expect violation "$got" "$m breaks $inv"
done

if [ $VERIFY = 1 ]; then
  echo "== custody_r2_gc: Apalache, every property up to ${DEPTH:-8} steps"
  verify custody_r2_gc.qnt custody_r2_gc_small
  verify custody_r2_gc.qnt custody_r2_gc_secret
fi
}

pq_request_handshake() {
R=pq_request_handshake.qnt
echo "== pq_request_handshake: typecheck"
typecheck pq_request_handshake

echo "== pq_request_handshake: properties hold ($SAMPLES runs of $STEPS steps each)"
for main in pq_request_handshake_main pq_request_handshake_secret; do
  for step in step stepCalm stepMinutes stepLossy stepSlow stepChaos; do
    expect ok "$(run "$main" "$step" all_properties $R)" "$main $step"
  done
done

echo "== scenarios are reached"
for pair in stepCalm:W_answered stepCalm:W_raceLost stepCalm:W_answerRefused stepSlow:W_lateRefused \
  stepLossy:W_maybeSent stepMinutes:W_abandonedCleaned stepLossy:W_trusted404 stepCalm:W_keySubstituted \
  stepMinutes:W_converged; do
  expect violation "$(run pq_request_handshake_main "${pair%%:*}" "${pair##*:}" $R "$HUNT")" "${pair##*:}"
done
expect violation "$(run pq_request_handshake_secret stepCalm W_recipientReads $R "$HUNT")" "W_recipientReads (plain secret)"

echo "== known limits"
expect violation "$(run pq_request_handshake_main stepCalm K_squatting $R "$HUNT")" \
  "a stranger with the request link answers first"
expect violation "$(run pq_request_handshake_slowreceipt stepSlow R6_clientBeliefSound $R "$HUNT")" \
  "a receipt slower than the margin breaks R6"
expect violation "$(run pq_request_handshake_slowput stepSlow R6_clientBeliefSound $R "$HUNT")" \
  "a chunk refused as stale breaks R6"

echo "== mutants are caught"
for triple in m1_noExpiryCheck:R4_noLateAnswer m2_twoSteps:R2_atomicHandOff \
  m3_fileKeepsReservation:R5_noOrphanCiphertext m4_fetchLeaksInbox:R3_inboxStaysPrivate \
  m5_keepRequest:R1_answeredOnce m6_any404Stored:R6_clientBeliefSound \
  m7_staleLoopClock:R6_clientBeliefSound m8_vaultLostNotMaybe:R6_clientBeliefSound; do
  m=${triple%%:*}; inv=${triple##*:}; got=ok
  for step in stepCalm stepMinutes stepLossy stepChaos step; do
    got=$(run "$m" "$step" "$inv" pq_request_handshake_mutants.qnt "$HUNT")
    [ "$got" = violation ] && break
  done
  expect violation "$got" "$m breaks $inv"
done

if [ $VERIFY = 1 ]; then
  echo "== pq_request_handshake: Apalache, every property up to ${DEPTH:-8} steps"
  verify $R pq_request_handshake_small
fi
}

accounts_volatile_do() {
A=accounts_volatile_do.qnt
echo "== accounts_volatile_do: typecheck"
typecheck accounts_volatile_do

echo "== accounts_volatile_do: properties hold ($SAMPLES runs of $STEPS steps each)"
for main in accounts_volatile_do_main accounts_volatile_do_hostile accounts_volatile_do_tight; do
  for step in step stepCalm stepHandOver stepDevices stepKeys stepMinutes stepDays stepChaos stepRestart stepGuess; do
    expect ok "$(run "$main" "$step" all_properties $A)" "$main $step"
  done
done

echo "== scenarios are reached"
for pair in stepCalm:W_signedIn stepHandOver:W_handoverRefused stepHandOver:W_nameChangedHands \
  stepDevices:W_loginAfterRevoke stepDevices:W_revokedOthers stepCalm:W_stolenRevoked \
  stepKeys:W_conflictRetried stepMinutes:W_throttled stepRestart:W_restartMidLogin stepDays:W_converged; do
  expect violation "$(run accounts_volatile_do_main "${pair%%:*}" "${pair##*:}" $A "$HUNT")" "${pair##*:}"
done
expect violation "$(STEPS=150 run accounts_volatile_do_main stepDevices W_openRaceRefused $A "$HUNT")" W_openRaceRefused
expect violation "$(run accounts_volatile_do_hostile stepKeys W_rollbackRefused $A "$HUNT")" "W_rollbackRefused (hostile)"
for pair in stepDevices:W_sessionEvicted stepCalm:W_deviceReserveSaves; do
  expect violation "$(run accounts_volatile_do_tight "${pair%%:*}" "${pair##*:}" $A "$HUNT")" "${pair##*:} (tight)"
done

echo "== known limit: restarts forget the attempt counters"
expect violation "$(run accounts_volatile_do_restarts stepGuess K_restartResets $A "$HUNT")" \
  "two restarts within a minute give three windows"

echo "== mutants are caught"
for triple in m1_aadNoRecord:A1_sessionBelongsToOwner m2_openNoRecordCheck:A1_sessionBelongsToOwner \
  m3_takeExpired:A2_loginOnce m4_shortWindow:A3_attemptsBounded m5_noHourly:A3_attemptsBounded \
  m6_loginInDeviceReserve:A4_reservesHold m7_passIgnoresRecord:A5_closeIsTotal \
  m8_closeKeepsKeyring:A5_closeIsTotal m9_closeOne:A6_revocationSticks m10_noCas:A7_noLostKeyringWrite \
  m11_noWatermark:A8_rollbackDetected; do
  m=${triple%%:*}; inv=${triple##*:}; got=ok
  for step in stepGuess stepDevices stepKeys stepHandOver stepMinutes stepCalm; do
    got=$(run "$m" "$step" "$inv" accounts_volatile_do_mutants.qnt "$HUNT")
    [ "$got" = violation ] && break
  done
  expect violation "$got" "$m breaks $inv"
done

if [ $VERIFY = 1 ]; then
  echo "== accounts_volatile_do: Apalache, every property up to ${DEPTH:-5} steps"
  verify $A accounts_volatile_do_small 5
fi
}

daily_budgets() {
B=daily_budgets.qnt
echo "== daily_budgets: typecheck"
typecheck daily_budgets

echo "== daily_budgets: properties hold ($SAMPLES runs of $STEPS steps each)"
for main in daily_budgets_main daily_budgets_small; do
  for step in stepFlood stepBurn stepDay step; do
    expect ok "$(run "$main" "$step" all_properties $B)" "$main $step"
  done
done

echo "== scenarios are reached"
for triple in main:stepFlood:W_floodStopsShort main:stepFlood:W_requestsRefused main:stepBurn:W_openPastBudget \
  main:stepBurn:W_noRowToSpare small:stepFlood:W_cleaningWaits; do
  IFS=: read -r main step witness <<<"$triple"
  expect violation "$(run "daily_budgets_$main" "$step" "$witness" $B "$HUNT")" "$witness"
done

echo "== known limit: a flood of envelopes refuses everybody's until midnight"
expect violation "$(run daily_budgets_main stepBurn K_envelopeFlood $B "$HUNT")" K_envelopeFlood

echo "== mutants are caught"
for triple in m1_oneCounter:D1_reserveIsForEnvelopes m2_noReserve:D1_reserveIsForEnvelopes \
  m3_noRequestBudget:D2_requestsBounded m4_noTeardownBudget:D3_cleaningBounded \
  m5_claimAlwaysReindexes:D4_storingPaysForUndoing m6_usageRowUncounted:D5_usageIsExact; do
  m=${triple%%:*}; inv=${triple##*:}; got=ok
  for step in stepFlood stepBurn stepDay; do
    got=$(run "$m" "$step" "$inv" daily_budgets_mutants.qnt "$HUNT")
    [ "$got" = violation ] && break
  done
  expect violation "$got" "$m breaks $inv"
done

if [ $VERIFY = 1 ]; then
  echo "== daily_budgets: Apalache, every property up to ${DEPTH:-5} steps"
  verify $B daily_budgets_small 5
fi
}

for model in "${MODELS[@]}"; do
  case $model in
    custody_r2_gc|pq_request_handshake|accounts_volatile_do|daily_budgets) "$model" ;;
    *) echo "unknown model $model" >&2; exit 2 ;;
  esac
done

exit $failed
