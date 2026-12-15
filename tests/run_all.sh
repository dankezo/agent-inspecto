#!/usr/bin/env bash
# Agent Inspecto behavioral test floor - one entry point.
#
#   bash tests/run_all.sh
#
# Runs, in order:
#   1. relay integration tests   (python3, stdlib only, subprocess relay)
#   2. extension logic tests     (node, vm + stubbed chrome.*)
#   3. mutation spot-check       (18 hand mutants against copies)
#
# Exit code is 0 only when both suites pass AND every mutant is killed
# (a surviving mutant means the tests above would not notice that class
# of breakage - that is a red gate, not a footnote).
set -u
cd "$(dirname "$0")/.."

OUT="$(mktemp -d)"
status=0

echo "=== 1/5 relay integration tests ==="
python3 tests/relay/test_relay.py > "$OUT/relay.out" 2>&1
rc=$?
grep -E "^Ran [0-9]+ tests" "$OUT/relay.out" || true
if [ $rc -eq 0 ]; then echo "relay: PASS"; else
  echo "relay: FAIL (full output follows)"; cat "$OUT/relay.out"; status=1
fi

echo ""
echo "=== 2/5 extension logic tests ==="
node tests/ext/test_extension.js > "$OUT/ext.out" 2>&1
rc=$?
grep -E "^EXT SUMMARY" "$OUT/ext.out" || cat "$OUT/ext.out"
if [ $rc -eq 0 ]; then echo "ext: PASS"; else
  echo "ext: FAIL (full output follows)"; cat "$OUT/ext.out"; status=1
fi

echo ""
echo "=== 3/5 qa_gate ==="
python3 tools/qa_gate.py > "$OUT/qa.out" 2>&1
rc=$?
tail -1 "$OUT/qa.out"
if [ $rc -ne 0 ]; then cat "$OUT/qa.out"; status=1; fi

echo ""
echo "=== 4/5 client pack-verify receipt tests ==="
python3 tests/client/test_pack_verify.py > "$OUT/client.out" 2>&1
rc=$?
grep -E "^Ran [0-9]+ tests" "$OUT/client.out" || true
if [ $rc -eq 0 ]; then echo "client: PASS"; else
  echo "client: FAIL (full output follows)"; cat "$OUT/client.out"; status=1
fi

echo ""
echo "=== 5/5 mutation spot-check ==="
python3 tests/mutation_check.py > "$OUT/mut.out" 2>&1
rc=$?
grep -E "^(baseline|M-|MUTATION SUMMARY)" "$OUT/mut.out" || cat "$OUT/mut.out"
if [ $rc -ne 0 ]; then
  echo "mutation: FAIL (survivor or harness error - see FINDINGS.md)"
  status=1
else
  echo "mutation: PASS"
fi

echo ""
if [ $status -eq 0 ]; then
  echo "ALL GREEN - relay + extension suites pass, qa_gate green, all mutants killed. Wand suites run in the inspecto-wand repo."
else
  echo "RED - see output above."
fi
rm -rf "$OUT"
exit $status
