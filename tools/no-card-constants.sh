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
# It scans BOTH the working tree AND the full commit history, including commit
# messages, because `git rm` does not remove anything from a published history.
#
# WHY THERE IS AN ALLOWLIST
# -------------------------
# Some of the byte sequences worth watching for are generic ISO 7816 or
# BSI TR-03110 protocol, and appear legitimately in specification citations —
# a gate that fires on those is a gate everyone learns to pass with --no-verify.
# So rules that can collide with spec text honour an inline `spec-cite` marker
# and a path allowlist, and rules that cannot are unconditional.
#
# Usage:
#   tools/no-card-constants.sh            scan the working tree and history
#   tools/no-card-constants.sh --tree     scan the working tree only (fast)
#   tools/no-card-constants.sh --history  scan the history only
#
# Exit status: 0 clean, 1 on any real hit, 2 on a usage or environment error.
#
# SPDX-License-Identifier: MIT

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 2

ALLOWLIST="tools/constants-allowlist.txt"
# These two files contain the forbidden sequences by construction. They are
# excluded from every scan, in the tree and in the history.
SELF_EXCLUDED='^(tools/no-card-constants\.sh|tools/constants-allowlist\.txt)$'

MODE="all"
case "${1:-}" in
    --tree)    MODE="tree" ;;
    --history) MODE="history" ;;
    "")        MODE="all" ;;
    *)         echo "usage: $0 [--tree|--history]" >&2; exit 2 ;;
esac

command -v perl >/dev/null 2>&1 || { echo "no-card-constants: perl is required" >&2; exit 2; }

# ---------------------------------------------------------------------------
# The scanner.
#
# Reads "<origin>\t<path>\t<line-number>\t<text>" records on stdin and reports
# any that carry a forbidden constant in ANY spelling: 0x-prefixed byte arrays,
# bare or space-separated hexadecimal, decimal byte arrays, or JSON strings.
# ---------------------------------------------------------------------------
scan() {
    perl -e '
use strict;
use warnings;

my $allowlist_path = shift @ARGV;

# --- allowlist -------------------------------------------------------------
# Format: <rule>|<path-prefix or *>|<reason>
my %allow;
if (-r $allowlist_path) {
    open(my $fh, "<", $allowlist_path) or die;
    while (my $l = <$fh>) {
        chomp $l;
        next if $l =~ /^\s*(#|$)/;
        my ($rule, $path, $reason) = split(/\|/, $l, 3);
        next unless defined $rule && defined $path;
        s/^\s+|\s+$//g for ($rule, $path);
        push @{ $allow{$rule} }, $path;
    }
    close $fh;
}
sub allowed {
    my ($rule, $path) = @_;
    for my $entry (@{ $allow{$rule} || [] }) {
        return 1 if $entry eq "*";
        return 1 if index($path, $entry) == 0;
    }
    return 0;
}

# --- rules -----------------------------------------------------------------
# Byte sequences that identify one particular card. Never legitimate here.
my @FILE_IDS = qw([REDACTED]);

# Full command headers. Generic protocol, so spec citations are allowed.
my @CMD_HEADERS = qw([REDACTED]);

# A status word given a card-specific meaning.
my @SW_OVERRIDE = qw([REDACTED]);

my $EXIT = 0;

# The rolling window makes one constant visible from several consecutive
# lines. Report each distinct finding once per window span, so the output
# names a place to look rather than burying it in repeats.
my %recent;
my $record_index = 0;

sub report {
    my ($rule, $origin, $path, $lineno, $text, $needle) = @_;
    my $signature = "$path\0$rule\0$needle";
    if (defined $recent{$signature} && $record_index - $recent{$signature} <= 6) {
        $recent{$signature} = $record_index;
        return;
    }
    $recent{$signature} = $record_index;
    $text =~ s/^\s+//;
    $text = substr($text, 0, 160);
    print "CARD CONSTANT [$rule:$needle] $origin $path:$lineno\n    $text\n";
    $EXIT = 1;
}

# Canonicalises a line into the byte runs it contains, uppercase, unseparated.
sub byte_runs {
    my ($line) = @_;
    my $upper = uc $line;
    my @runs;

    # 0x-prefixed arrays: 0xNN, 0xNN  /  [0xNN, 0xNN]
    while ($upper =~ /((?:0X[0-9A-F]{2}(?:\s*,\s*|\s+)?)+)/g) {
        my $run = $1;
        my $joined = join("", $run =~ /0X([0-9A-F]{2})/g);
        push @runs, $joined if length($joined) >= 4;
    }

    # Bare or separated hexadecimal: [REDACTED] / "NN NN NN NN" / NN-NN
    while ($upper =~ /((?:[0-9A-F]{2}[\s,\-_]*){2,})/g) {
        my $run = $1;
        my $joined = $run;
        $joined =~ s/[^0-9A-F]//g;
        push @runs, $joined if length($joined) >= 4;
    }

    # Decimal byte arrays: [n, n] / (n, n)
    while ($upper =~ /[\[\(]([0-9]{1,3}(?:\s*,\s*[0-9]{1,3})+)[\]\)]/g) {
        my @nums = split(/\s*,\s*/, $1);
        next if grep { $_ > 255 } @nums;
        push @runs, join("", map { sprintf("%02X", $_) } @nums);
    }
    return @runs;
}

# A constant spread over several lines — a multi-argument APDU constructor, a
# formatted byte array — must not escape by being wrapped. A rolling window of
# the last few lines of one file is scanned as though it were a single line.
my $WINDOW = 6;
my $CITE_SCOPE = 10;
my @window_tokens;
my $window_path = "";
my $cite_until = -1;

while (my $record = <STDIN>) {
    chomp $record;
    my ($origin, $path, $lineno, $text) = split(/\t/, $record, 4);
    next unless defined $text;

    $record_index++;
    if ($path ne $window_path) {
        @window_tokens = ();
        %recent = ();
        $cite_until = -1;
        $window_path = $path;
    }

    # A `spec-cite` marker exempts the line it appears on and the next
    # CITE_SCOPE lines of the same file, which is enough to cover a wrapped
    # constructor without becoming a blanket amnesty for the rest of the file.
    if ($text =~ /spec-cite/i) {
        $cite_until = $record_index + $CITE_SCOPE;
    }
    my $spec_cited = ($record_index <= $cite_until) ? 1 : 0;
    my @runs = byte_runs($text);

    # Every 0x-prefixed byte on this line, in order, regardless of separators.
    my $loose = join("", uc($text) =~ /0X([0-9A-F]{2})/g);
    push @window_tokens, $loose;
    shift @window_tokens while @window_tokens > $WINDOW;

    my $window_soup = join("", @window_tokens);

    my $soup = join("|", @runs, $loose, $window_soup);

    # RULE 1 — card file and directory identifiers. Unconditional: these
    # identify one card and have no generic meaning to cite.
    unless (allowed("fileIdentifiers", $path)) {
        for my $needle (@FILE_IDS) {
            if (index($soup, $needle) >= 0) {
                report("fileIdentifiers", $origin, $path, $lineno, $text, $needle);
                last;
            }
        }
    }

    # RULE 2 — full command headers. Generic protocol; a spec citation or an
    # allowlisted path is permitted, a bare literal is not.
    unless ($spec_cited || allowed("commandHeaders", $path)) {
        for my $needle (@CMD_HEADERS) {
            if (index($soup, $needle) >= 0) {
                report("commandHeaders", $origin, $path, $lineno, $text, $needle);
                last;
            }
        }
    }

    # RULE 3 — a status word reassigned a card-specific meaning, in bytes or
    # in words.
    unless (allowed("statusWordOverride", $path)) {
        my $hit = "";
        for my $needle (@SW_OVERRIDE) {
            $hit = $needle if index($soup, $needle) >= 0;
        }
        $hit = "not-activated-wording" if $text =~ /card[\s_\-]*not[\s_\-]*activat/i;
        report("statusWordOverride", $origin, $path, $lineno, $text, $hit) if $hit ne "";
    }

    # RULE 4 — a signing key reference bound to a literal byte. 0x[REDACTED] and 0x[REDACTED]
    # are far too common to flag alone (0x[REDACTED] is the success status word), so
    # this fires only when the line is talking about a key reference.
    unless (allowed("signingKeyRef", $path)) {
        if ($text =~ /key[\s_\-]*ref|keyRef|signing[\s_\-]*key|cardKeyType|KEY_REFERENCE|SIGNING_KEY/i) {
            if ($text =~ /0X([REDACTED])\b/i || $text =~ /["'\'']\s*([REDACTED])\s*["'\'']/ ) {
                report("signingKeyRef", $origin, $path, $lineno, $text, "[REDACTED]");
            }
        }
    }

    # RULE 5 — a PACE password reference bound to a literal byte. Same shape:
    # those bytes are meaningless alone, so the rule requires the line to
    # name the credential it is binding.
    unless (allowed("paceKeyRef", $path)) {
        if ($text =~ /(?:^|[^A-Za-z])(?:MRZ|CAN|PIN|PUK|CUK)(?![A-Za-z])/i
            && $text =~ /key[\s_\-]*ref|keyRef|KEY_REFERENCE|PACE_KEY/i) {
            if ($text =~ /0x[REDACTED]\b/i || $text =~ /["'\'']\s*[REDACTED]\s*["'\'']/ || $text =~ /=\s*[REDACTED]\b/) {
                report("paceKeyRef", $origin, $path, $lineno, $text, "[REDACTED]");
            }
        }
    }
}
exit($EXIT);
' "$ALLOWLIST"
}

# ---------------------------------------------------------------------------
# Record producers.
# ---------------------------------------------------------------------------

emit_tree() {
    git ls-files -z 2>/dev/null | while IFS= read -r -d '' path; do
        [[ "$path" =~ $SELF_EXCLUDED ]] && continue
        # Skip anything that is not text.
        if ! file --mime "$path" 2>/dev/null | grep -q 'charset=binary'; then
            awk -v p="$path" '{ printf "tree\t%s\t%d\t%s\n", p, NR, $0 }' "$path" 2>/dev/null
        fi
    done
}

emit_history() {
    # Added lines across the whole history, attributed to the file they landed
    # in. --unified=0 keeps context lines out of the scan.
    git log -p --no-color --no-merges --unified=0 --format='%n@@COMMIT@@ %H' -- . 2>/dev/null \
    | awk '
        /^@@COMMIT@@ / { commit = substr($0, 13); next }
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
    git log --no-color --format='%H%x01%B%x02' 2>/dev/null \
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

# ---------------------------------------------------------------------------

STATUS=0

if [[ "$MODE" == "tree" || "$MODE" == "all" ]]; then
    echo "no-card-constants: scanning working tree"
    if ! emit_tree | scan; then STATUS=1; fi
fi

if [[ "$MODE" == "history" || "$MODE" == "all" ]]; then
    if git rev-parse --git-dir >/dev/null 2>&1; then
        echo "no-card-constants: scanning full commit history"
        if ! { emit_history; emit_commit_messages; } \
             | grep -vE "$(printf '^[^\t]*\t(tools/no-card-constants\\.sh|tools/constants-allowlist\\.txt)\t')" \
             | scan; then STATUS=1; fi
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
tools/constants-allowlist.txt with a reason. Do not widen a rule to make a
real hit disappear.

A hit reported against history cannot be fixed by editing the working tree.
EOF
    exit 1
fi

echo "no-card-constants: clean"
exit 0
