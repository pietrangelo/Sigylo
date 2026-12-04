#!/usr/bin/env bash
# Checks the Quint models in specs/: types, random simulation of every
# property under each step profile, reachability of the scenarios the
# properties are about (so none holds vacuously), the known limits, and
# that every mutant in *_mutants.qnt is caught.
# With --verify, also runs Apalache (bounded model checking, needs a JVM).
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

echo "== typecheck"
for f in custody_r2_gc.qnt custody_r2_gc_mutants.qnt pq_request_handshake.qnt pq_request_handshake_mutants.qnt; do
  if $QUINT typecheck "$f" >/dev/null; then echo "  pass  $f"; else echo "  FAIL  $f"; failed=1; fi
done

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

R=pq_request_handshake.qnt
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

if [ "${1:-}" = --verify ]; then
  echo "== Apalache: every property up to ${DEPTH:-8} steps"
  for pair in custody_r2_gc.qnt:custody_r2_gc_small custody_r2_gc.qnt:custody_r2_gc_secret \
    $R:pq_request_handshake_small; do
    if $QUINT verify --main="${pair##*:}" --invariant=all_properties --max-steps="${DEPTH:-8}" "${pair%%:*}" \
      | grep -q '^\[ok\]'; then echo "  pass  ${pair##*:}"; else echo "  FAIL  ${pair##*:}"; failed=1; fi
  done
fi

exit $failed
