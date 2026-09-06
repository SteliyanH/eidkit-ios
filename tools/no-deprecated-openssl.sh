#!/usr/bin/env bash
#
# no-deprecated-openssl.sh — the OpenSSL-deprecation guard.
#
# OpenSSL-Package, the binary xcframework distribution this project depends
# on, emits ZERO of the deprecation warnings the real OpenSSL 3 headers
# declare via OSSL_DEPRECATEDIN_3_*. The Swift compiler therefore reports
# "zero deprecated calls" no matter how many the code actually makes. That is
# not a clean bill of health, it is an instrument that cannot see the thing
# it is being read to mean. This script is the replacement instrument: it
# reads the deprecation markers out of the headers directly, the way a human
# auditor would, and checks that every deprecated call still in Sources/ is
# one this project chose to keep, for a stated reason, on purpose.
#
# HOW IT IS PUT TOGETHER
#   tools/lib/openssl-deprecation-scan.pl   the extraction + matching engine
#   tools/openssl-deprecation-allowlist.txt exemptions: symbol, exact path,
#                                            and the reason it is retained
#   tools/deprecation-tests/                a corpus of INVENTED symbols the
#                                            engine is checked against on
#                                            every run, before it is trusted
#
# THE SELF-TEST IS NOT OPTIONAL, for the same reason tools/no-card-constants.sh
# treats its own self-test as non-optional: this project has already shipped
# a scanner that claimed a coverage it did not have, twice. tools/deprecation-
# tests/ proves the engine catches an unauthorised deprecated call, stays
# quiet on an authorised one, stays quiet on the symbol appearing only in a
# comment (this codebase documents retained deprecations in prose next to the
# call — a scanner that fired on that prose would train people to stop
# writing it), stays quiet on a call to a non-deprecated sibling symbol, and
# does not mistakenly resolve a symbol name out of a macro-argument use of
# the deprecation marker it cannot actually parse.
#
# WHERE THE HEADERS COME FROM
# OpenSSL-Package ships as a prebuilt xcframework fetched by SwiftPM into
# .build/, which is gitignored — there is no header to commit. This script
# looks for it under the local package cache and Xcode's DerivedData. If
# neither has been populated (nothing has resolved packages or built yet),
# there is nothing to compare against, and this script FAILS LOUDLY rather
# than reporting a clean scan it did not actually perform.
#
# Usage:
#   tools/no-deprecated-openssl.sh              self-test, then the real scan
#   tools/no-deprecated-openssl.sh --self-test  the engine corpus only
#
# Exit status: 0 clean, 1 on a call to a deprecated symbol that is not
# allowlisted, 2 on a usage or environment error (including headers not found
# — this is failure, never a silent pass).
#
# SPDX-License-Identifier: MIT

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 2

ENGINE="tools/lib/openssl-deprecation-scan.pl"
ALLOWLIST="tools/openssl-deprecation-allowlist.txt"
TESTS="tools/deprecation-tests"

command -v perl >/dev/null 2>&1 || { echo "no-deprecated-openssl: perl is required" >&2; exit 2; }
for f in "$ENGINE" "$ALLOWLIST"; do
    [[ -r "$f" ]] || { echo "no-deprecated-openssl: missing $f" >&2; exit 2; }
done

MODE="all"
for arg in "$@"; do
    case "$arg" in
        --self-test) MODE="self-test" ;;
        *) echo "usage: $0 [--self-test]" >&2; exit 2 ;;
    esac
done

# ---------------------------------------------------------------------------
# Load an allowlist file into "<symbol>\t<path>" pairs on stdout.
# Format: <symbol>|<exact path>|<reason>   (reason is not needed for matching,
# only for the human reading the file, so it is dropped here.)
# ---------------------------------------------------------------------------
load_allowlist() {
    local path="$1"
    awk -F'|' '
        /^[[:space:]]*#/ { next }
        /^[[:space:]]*$/ { next }
        NF >= 2 { printf "%s\t%s\n", $1, $2 }
    ' "$path" | sort -u
}

# ---------------------------------------------------------------------------
# Run the engine over one (headers-dir, sources-dir) pair and report
# violations against one allowlist. Prints violating "<symbol>\t<path>"
# pairs, one per line, to stdout. Empty output means clean.
# ---------------------------------------------------------------------------
run_engine() {
    local headers_dir="$1" sources_dir="$2" allowlist_path="$3"
    local called allowed
    called="$(perl "$ENGINE" "$headers_dir" "$sources_dir" | sort -u)"
    allowed="$(load_allowlist "$allowlist_path")"
    comm -23 <(printf '%s\n' "$called") <(printf '%s\n' "$allowed") | sed '/^$/d'
}

# ---------------------------------------------------------------------------
# Self-test: the engine must fire on every fixture under fire/, and stay
# quiet on every fixture under pass/, using the INVENTED headers and
# allowlist in tools/deprecation-tests/ — never the real ones.
# ---------------------------------------------------------------------------
self_test() {
    local headers="$TESTS/headers"
    local allow="$TESTS/allowlist.test"
    local failures=0 checked=0

    [[ -d "$headers" ]] || { echo "no-deprecated-openssl: missing $headers" >&2; return 2; }
    [[ -r "$allow" ]] || { echo "no-deprecated-openssl: missing $allow" >&2; return 2; }

    local d name output
    for d in "$TESTS"/fire/*/; do
        [[ -d "$d" ]] || continue
        checked=$((checked + 1))
        name="$(basename "$d")"
        output="$(run_engine "$headers" "${d}Sources" "$allow")"
        if [[ -z "$output" ]]; then
            echo "SELF-TEST FAIL: $name should have fired and did not"
            failures=$((failures + 1))
        fi
    done

    for d in "$TESTS"/pass/*/; do
        [[ -d "$d" ]] || continue
        checked=$((checked + 1))
        name="$(basename "$d")"
        output="$(run_engine "$headers" "${d}Sources" "$allow")"
        if [[ -n "$output" ]]; then
            echo "SELF-TEST FAIL: $name should have stayed clean but fired:"
            sed 's/^/    /' <<<"$output"
            failures=$((failures + 1))
        fi
    done

    if [[ $failures -ne 0 ]]; then
        echo "no-deprecated-openssl: SELF-TEST FAILED ($failures of $checked). The engine is not trustworthy; refusing to scan." >&2
        return 1
    fi
    echo "no-deprecated-openssl: self-test passed ($checked fixtures)"
    return 0
}

# ---------------------------------------------------------------------------
# Find the real OpenSSL headers. .build/ is gitignored, so this only exists
# once something has resolved the package (swift build / xcodebuild / an IDE
# open). Checked in order: the package's local .build/, SwiftPM's global
# artifact cache, and Xcode DerivedData's SourcePackages cache. The ios-arm64
# (device) slice is preferred when more than one is present; any slice found
# is otherwise acceptable, since the deprecation markers do not vary by
# platform slice within one OpenSSL release.
# ---------------------------------------------------------------------------
find_headers_dir() {
    local roots=(
        "$REPO_ROOT/.build/artifacts"
        "$HOME/Library/Caches/org.swift.swiftpm/artifacts"
        "$HOME/Library/Developer/Xcode/DerivedData"
    )
    local root candidates preferred any
    for root in "${roots[@]}"; do
        [[ -d "$root" ]] || continue
        candidates="$(find "$root" -type d -path "*OpenSSL.framework/Headers" 2>/dev/null)"
        [[ -z "$candidates" ]] && continue
        preferred="$(grep -m1 '/ios-arm64/' <<<"$candidates")"
        if [[ -n "$preferred" ]]; then
            echo "$preferred"
            return 0
        fi
        any="$(head -n1 <<<"$candidates")"
        if [[ -n "$any" ]]; then
            echo "$any"
            return 0
        fi
    done
    return 1
}

# ---------------------------------------------------------------------------

if ! self_test; then exit 1; fi
[[ "$MODE" == "self-test" ]] && exit 0

HEADERS_DIR="$(find_headers_dir)"
if [[ -z "$HEADERS_DIR" ]]; then
    cat >&2 <<'EOF'
no-deprecated-openssl: FAILED — could not find OpenSSL headers.

Looked under:
  .build/artifacts
  ~/Library/Caches/org.swift.swiftpm/artifacts
  ~/Library/Developer/Xcode/DerivedData

None of these contain an OpenSSL.framework/Headers directory. This is not a
clean result: it means the package has never been resolved or built on this
machine, so this gate could not check anything. Run `swift package resolve`,
`swift build`, or the build gate (xcodebuild build -scheme EIDKit) first,
then re-run this gate. This script refuses to report success it did not
actually verify.
EOF
    exit 2
fi
echo "no-deprecated-openssl: using headers at $HEADERS_DIR"

VIOLATIONS="$(run_engine "$HEADERS_DIR" "Sources" "$ALLOWLIST")"

if [[ -n "$VIOLATIONS" ]]; then
    cat >&2 <<EOF
no-deprecated-openssl: FAILED.

The following calls to OpenSSL symbols marked OSSL_DEPRECATEDIN_3_* are not
in $ALLOWLIST:

$VIOLATIONS

The Swift compiler will not warn about these — OpenSSL-Package ships no
deprecation warnings at all. Either migrate off the symbol, or add an entry
to $ALLOWLIST naming the exact symbol, the exact file, and WHY it is
retained (what modern API was considered and why it does not fit). Do not
widen an entry to a whole file or a whole symbol family to make a real hit
disappear.
EOF
    exit 1
fi

# Stale allowlist entries (no longer called) are not a security problem —
# over-permission here just means unused paperwork — but they are worth
# surfacing so the allowlist stays an accurate map of what is actually
# retained and why, rather than accreting entries nobody re-checks.
CALLED="$(perl "$ENGINE" "$HEADERS_DIR" "Sources" | sort -u)"
ALLOWED="$(load_allowlist "$ALLOWLIST")"
STALE="$(comm -13 <(printf '%s\n' "$CALLED") <(printf '%s\n' "$ALLOWED") | sed '/^$/d')"
if [[ -n "$STALE" ]]; then
    echo "no-deprecated-openssl: note — allowlist entries no longer called (safe to remove):"
    sed 's/^/    /' <<<"$STALE"
fi

CALLED_COUNT=0
[[ -n "$CALLED" ]] && CALLED_COUNT="$(wc -l <<<"$CALLED" | tr -d ' ')"
echo "no-deprecated-openssl: clean ($CALLED_COUNT allowlisted deprecated call(s) in Sources/)"
exit 0
