#!/usr/bin/env bash
# REDACTED. This file once named the card constants it forbade, and it was excluded from the scan that should have caught that. The values were removed from every reachable commit; see NOTICE and the conventions in war-council.yaml.
#
# no-card-constants.sh — the mechanical guard.
#
# This repository is public. Card-specific identifiers, key references and
# status-word reinterpretations live only in the private profiles of consuming
# applications. This script is what makes that a property of the repository
# rather than an intention.
#
# It scans the working tree, and every commit reachable from ANY ref together
# with every commit message, because `git rm` removes nothing from a published
# history and a constant on a side branch is just as published as one on main.
#
# HOW IT IS PUT TOGETHER
#   tools/card-constants.rules   the forbidden values, as data
#   tools/lib/scan.pl            the matching engine
#   tools/constants-allowlist.txt exemptions, exact path and named value
#   tools/scanner-tests/         a corpus the engine is checked against on
#                                every run, before it is trusted with the repo
#
# THE SELF-TEST IS NOT OPTIONAL. An earlier version of this guard claimed to
# catch a constant in "ANY spelling" and in fact matched only 0x-prefixed bytes
# and same-line bracketed decimals. A certificate path written as
# UInt8(n), UInt8(n), … walked through it, and so did every octal, binary,
# escaped and split-across-lines form. It reported "clean" for months of work.
# A guard with no test is the same mistake as a gate that executes nothing, so
# this one proves itself against 39 fixtures before it will scan anything.
#
# WHY THERE IS AN ALLOWLIST
# Some watched byte sequences are generic ISO 7816 or BSI TR-03110 protocol and
# appear legitimately in specification citations. A gate that fires on those is
# a gate people learn to pass with --no-verify. So citable rules honour an
# inline `spec-cite` marker, and an allowlist entry must name an EXACT path and
# the SPECIFIC value it exempts — never a whole file.
#
# Usage:
#   tools/no-card-constants.sh              self-test, then tree and history
#   tools/no-card-constants.sh --tree       self-test, then working tree only
#   tools/no-card-constants.sh --history    self-test, then history only
#   tools/no-card-constants.sh --self-test  the engine corpus only
#   tools/no-card-constants.sh --reflog     additionally scan unreachable
#                                           objects named by the reflog
#
# Exit status: 0 clean, 1 on any real hit, 2 on a usage or environment error.
#
# SPDX-License-Identifier: MIT

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 2

SCANNER="tools/lib/scan.pl"
RULES="tools/card-constants.rules"
ALLOWLIST="tools/constants-allowlist.txt"
TESTS="tools/scanner-tests"

# These carry the forbidden values by construction and are excluded everywhere,
# in the tree and in the history.
EXCLUDED_RE='^(tools/no-card-constants\.sh|tools/card-constants\.rules|tools/lib/scan\.pl|tools/constants-allowlist\.txt|tools/scanner-tests/.*)$'

MODE="all"
SCAN_REFLOG=0
for arg in "$@"; do
    case "$arg" in
        --tree)      MODE="tree" ;;
        --history)   MODE="history" ;;
        --self-test) MODE="self-test" ;;
        --reflog)    SCAN_REFLOG=1 ;;
        *) echo "usage: $0 [--tree|--history|--self-test] [--reflog]" >&2; exit 2 ;;
    esac
done

command -v perl >/dev/null 2>&1 || { echo "no-card-constants: perl is required" >&2; exit 2; }
for f in "$SCANNER" "$RULES"; do
    [[ -r "$f" ]] || { echo "no-card-constants: missing $f" >&2; exit 2; }
done

scan() { perl "$SCANNER" "$RULES" "$ALLOWLIST"; }

# ---------------------------------------------------------------------------
# Self-test: run the engine over the fixture corpus with an INVENTED rule set.
# The corpus contains no real constant, which is exactly why it can exist.
# ---------------------------------------------------------------------------
self_test() {
    local rules="$TESTS/rules.test"
    local allow="$TESTS/allowlist.test"
    local failures=0 checked=0

    [[ -r "$rules" ]] || { echo "no-card-constants: missing $rules" >&2; return 2; }

    local f name expected output
    for f in "$TESTS"/fire/*.txt; do
        [[ -e "$f" ]] || continue
        checked=$((checked + 1))
        name="$(basename "$f")"
        expected="${name%%__*}"
        output="$(awk -v p="$f" '{ printf "self-test\t%s\t%d\t%s\n", p, NR, $0 }' "$f" \
                  | perl "$SCANNER" "$rules" "$allow")"
        if [[ -z "$output" ]]; then
            echo "SELF-TEST FAIL: $name should have fired [$expected] and did not"
            failures=$((failures + 1))
        elif ! grep -q "\[$expected:" <<<"$output"; then
            echo "SELF-TEST FAIL: $name fired, but not for [$expected]:"
            sed 's/^/    /' <<<"$output"
            failures=$((failures + 1))
        fi
    done

    for f in "$TESTS"/pass/*.txt; do
        [[ -e "$f" ]] || continue
        checked=$((checked + 1))
        name="$(basename "$f")"
        output="$(awk -v p="$f" '{ printf "self-test\t%s\t%d\t%s\n", p, NR, $0 }' "$f" \
                  | perl "$SCANNER" "$rules" "$allow")"
        if [[ -n "$output" ]]; then
            echo "SELF-TEST FAIL: $name should have stayed clean but fired:"
            sed 's/^/    /' <<<"$output"
            failures=$((failures + 1))
        fi
    done

    if [[ $failures -ne 0 ]]; then
        echo "no-card-constants: SELF-TEST FAILED ($failures of $checked). The engine is not trustworthy; refusing to scan." >&2
        return 1
    fi
    echo "no-card-constants: self-test passed ($checked fixtures)"
    return 0
}

# ---------------------------------------------------------------------------
# Record producers.
# ---------------------------------------------------------------------------
emit_tree() {
    git ls-files -z 2>/dev/null | while IFS= read -r -d '' path; do
        [[ "$path" =~ $EXCLUDED_RE ]] && continue
        if ! file --mime "$path" 2>/dev/null | grep -q 'charset=binary'; then
            awk -v p="$path" '{ printf "tree\t%s\t%d\t%s\n", p, NR, $0 }' "$path" 2>/dev/null
        fi
    done
}

# Added lines across every commit reachable from ANY ref. --all matters: the
# previous version walked HEAD ancestry only, so a constant on a side branch
# was invisible to it.
emit_history() {
    local refspec="$1"
    git log $refspec -p --no-color --no-merges --unified=0 --format='%n@@COMMIT@@ %H' 2>/dev/null \
    | awk '
        /^@@COMMIT@@ / { commit = substr($0, 12); next }
        /^\+\+\+ b\// { path = substr($0, 7); next }
        /^\+\+\+ \/dev\/null/ { path = ""; next }
        /^\+/ && !/^\+\+\+/ {
            if (path != "") {
                printf "history(%s)\t%s\t0\t%s\n", substr(commit, 1, 8), path, substr($0, 2)
            }
        }
    '
}

emit_commit_messages() {
    local refspec="$1"
    git log $refspec --no-color --format='%H%x01%B%x02' 2>/dev/null \
    | awk 'BEGIN { RS = "\002" }
           NF {
               split($0, parts, "\001")
               n = split(parts[2], lines, "\n")
               for (i = 1; i <= n; i++) {
                   if (lines[i] != "") {
                       printf "commit-message(%s)\tCOMMIT_MSG\t%d\t%s\n", substr(parts[1], 1, 8), i, lines[i]
                   }
               }
           }'
}

drop_excluded() {
    awk -F'\t' -v re="$EXCLUDED_RE" '$2 !~ re'
}

# ---------------------------------------------------------------------------

if ! self_test; then exit 1; fi
[[ "$MODE" == "self-test" ]] && exit 0

STATUS=0

if [[ "$MODE" == "tree" || "$MODE" == "all" ]]; then
    echo "no-card-constants: scanning working tree"
    if ! emit_tree | scan; then STATUS=1; fi
fi

if [[ "$MODE" == "history" || "$MODE" == "all" ]]; then
    if git rev-parse --git-dir >/dev/null 2>&1; then
        echo "no-card-constants: scanning history of all refs"
        if ! { emit_history "--all"; emit_commit_messages "--all"; } | drop_excluded | scan; then STATUS=1; fi
        if [[ $SCAN_REFLOG -eq 1 ]]; then
            echo "no-card-constants: scanning unreachable objects named by the reflog"
            if ! { emit_history "--all --reflog"; emit_commit_messages "--all --reflog"; } | drop_excluded | scan; then STATUS=1; fi
        fi
    else
        echo "no-card-constants: not a git repository, skipping history scan" >&2
    fi
fi

if [[ $STATUS -ne 0 ]]; then
    cat >&2 <<'EOF'

no-card-constants: FAILED.

A card-specific constant is present. This repository is public and must carry
none: the real profile lives only in the private application repositories.

If a hit is a genuine specification citation rather than a card constant, add
an inline `spec-cite` marker on the line, or an entry to
tools/constants-allowlist.txt naming the exact path and the specific value.
Do not widen a rule, and do not exempt a whole file, to make a real hit
disappear.

A hit reported against history cannot be fixed by editing the working tree.
Report it; do not rewrite history on your own initiative.
EOF
    exit 1
fi

echo "no-card-constants: clean"
exit 0
