#!/usr/bin/env bash
#
# verify-test-counts.sh — asserts BOTH halves of the test suite actually ran.
#
# `xcodebuild test` prints the result of the two test runners this package
# uses in TWO SEPARATE lines:
#
#   "Executed 52 tests, with 0 failures ..."          <- XCTest only
#   "Test run with 184 tests in 14 suites passed ..."  <- Swift Testing only
#
# and xcodebuild's own exit code is 0 as long as every test THAT RAN passed.
# If test discovery breaks for one runner — a scheme misconfiguration, a
# target membership change, a Swift Testing macro that stops expanding — its
# line simply does not appear, the OTHER runner's tests still pass, and
# xcodebuild exits 0. war-council.yaml documents this exact failure mode: "A
# future migration that empties the XCTest half will make the first line
# read 'Executed 0 tests' while everything still passes." A missing line is
# just as silent as a "0" line, and neither may read as success.
#
# This script is read by BOTH the `tests` and `tsan` CI jobs
# (.github/workflows/gates.yml) against the captured xcodebuild output, and
# fails unless BOTH lines are present AND both counts meet a floor.
#
# RAISE THESE FLOORS WHEN YOU ADD TESTS, so they keep meaning something.
# They are set well below the counts actually measured on 2026-09-07 (54
# XCTest / 244 Swift Testing). The Swift Testing half has been raised three
# times: from 184 by the specification known-answer corpus, from 175 to 220 by
# the phase-two reimplementation of the crypto core, which added 22
# clause-level tests including the end-to-end PACE ceremony replay, and from
# 220 to 232 by the port of the Android twin's transport-level ceremony test
# (`CeremonyTests`, ten tests) and its `readBinary` offset guard (one), and from
# 232 to 254 on 2026-09-08 by the pre-write check seam (`PreWriteCheckTests`, ten
# tests) and the worked template (`TemplateProfileTests`, twelve). Measured that
# day: 54 XCTest / 266 Swift Testing. The gap below the real
# count is deliberate headroom so ordinary growth never trips this script, but a
# silent collapse of most of a runner's tests still does. If you deliberately remove tests and the floor
# fires, lower it here and say in the commit why the new, lower count is
# correct — do not delete this check to make a red gate green.
#
# Usage: verify-test-counts.sh <xcodebuild-output-log>
# Exit status: 0 both halves present and at/above floor; 1 a line is
# missing or a count is below floor; 2 usage/environment error.
#
# SPDX-License-Identifier: MIT

set -uo pipefail

XCTEST_FLOOR=40
SWIFT_TESTING_FLOOR=254

LOG="${1:-}"
if [[ -z "$LOG" ]]; then
    echo "usage: verify-test-counts.sh <xcodebuild-output-log>" >&2
    exit 2
fi
[[ -r "$LOG" ]] || { echo "verify-test-counts: cannot read $LOG" >&2; exit 2; }

FAIL=0

XCTEST_LINE="$(grep -E 'Executed [0-9]+ tests?, with [0-9]+ failures?' "$LOG" | tail -n1)"
if [[ -z "$XCTEST_LINE" ]]; then
    echo "verify-test-counts: FAILED — no 'Executed N tests, with M failures' line found in $LOG." >&2
    echo "  That is the XCTest half of the suite. Its absence is not zero tests passing — it means" >&2
    echo "  XCTest discovery produced no summary line at all, which xcodebuild's exit code alone" >&2
    echo "  cannot distinguish from a suite that legitimately has no XCTest tests." >&2
    FAIL=1
else
    XCTEST_COUNT="$(sed -E 's/.*Executed ([0-9]+) tests?, with.*/\1/' <<<"$XCTEST_LINE")"
    echo "verify-test-counts: XCTest line: $XCTEST_LINE"
    echo "verify-test-counts: XCTest count: $XCTEST_COUNT (floor $XCTEST_FLOOR)"
    if (( XCTEST_COUNT < XCTEST_FLOOR )); then
        echo "verify-test-counts: FAILED — XCTest ran $XCTEST_COUNT tests, below the floor of $XCTEST_FLOOR." >&2
        echo "  If tests were intentionally removed, lower XCTEST_FLOOR in this script and say why." >&2
        FAIL=1
    fi
fi

SWIFT_TESTING_LINE="$(grep -E 'Test run with [0-9]+ tests? in [0-9]+ suites? passed' "$LOG" | tail -n1)"
if [[ -z "$SWIFT_TESTING_LINE" ]]; then
    echo "verify-test-counts: FAILED — no 'Test run with N tests in M suites passed' line found in $LOG." >&2
    echo "  That is the Swift Testing half of the suite. Its absence means Swift Testing tests were" >&2
    echo "  never discovered or never ran to completion — xcodebuild's exit code alone cannot tell" >&2
    echo "  that apart from a suite that legitimately has zero Swift Testing tests." >&2
    FAIL=1
else
    SWIFT_TESTING_COUNT="$(sed -E 's/.*Test run with ([0-9]+) tests? in.*/\1/' <<<"$SWIFT_TESTING_LINE")"
    echo "verify-test-counts: Swift Testing line: $SWIFT_TESTING_LINE"
    echo "verify-test-counts: Swift Testing count: $SWIFT_TESTING_COUNT (floor $SWIFT_TESTING_FLOOR)"
    if (( SWIFT_TESTING_COUNT < SWIFT_TESTING_FLOOR )); then
        echo "verify-test-counts: FAILED — Swift Testing ran $SWIFT_TESTING_COUNT tests, below the floor of $SWIFT_TESTING_FLOOR." >&2
        echo "  If tests were intentionally removed, lower SWIFT_TESTING_FLOOR in this script and say why." >&2
        FAIL=1
    fi
fi

if [[ "$FAIL" -ne 0 ]]; then
    echo "verify-test-counts: at least one half of the suite is missing or below floor — this is exactly the 'silence reads as success' gap xcodebuild's exit code cannot see. Failing." >&2
    exit 1
fi

echo "verify-test-counts: both halves present and at/above floor ($XCTEST_COUNT XCTest, $SWIFT_TESTING_COUNT Swift Testing)."
exit 0
