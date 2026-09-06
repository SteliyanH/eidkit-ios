#!/usr/bin/env perl
#
# openssl-deprecation-scan.pl — the matching engine behind
# tools/no-deprecated-openssl.sh.
#
# Two jobs, in order:
#
#   1. Extract every symbol the OpenSSL headers mark OSSL_DEPRECATEDIN_3_*.
#   2. Report every (symbol, file) pair where Sources/ actually CALLS one of
#      those symbols — comments excluded, because this codebase documents its
#      retained deprecations by naming them in prose right next to the call,
#      and a scanner that fired on that prose would teach people to stop
#      writing it.
#
# The caller (tools/no-deprecated-openssl.sh) diffs the pairs this prints
# against the committed allowlist. This script does not read the allowlist
# and does not decide pass/fail — it only extracts and reports, the same
# separation of concerns tools/lib/scan.pl uses for the constants gate.
#
# EXTRACTION IS A HEURISTIC, NOT A C PARSER. It resolves the common case: the
# macro appears as a declaration PREFIX, immediately before a return type and
# function name, on one line or several:
#
#   OSSL_DEPRECATEDIN_3_0 int Thing_call(Thing *t);
#   OSSL_DEPRECATEDIN_3_0
#   int Thing_call_multiline(Thing *t,
#                             int flag);
#
# It DELIBERATELY DOES NOT resolve declaration-generating macros that take
# OSSL_DEPRECATEDIN_3_* as an ARGUMENT rather than a prefix, e.g.
# DECLARE_ASN1_DUP_FUNCTION_name_attr(OSSL_DEPRECATEDIN_3_0, DH, DHparams).
# Those expand to names this script cannot derive without knowing the
# generator macro's own definition, and guessing would risk a false
# allowlist entry for a symbol that is not actually the one at risk. Such
# occurrences are silently skipped for symbol extraction; if this ever
# matters in practice, tighten this script rather than routing around it.
#
# SPDX-License-Identifier: MIT

use strict;
use warnings;

my ($headers_dir, $sources_dir) = @ARGV;
die "usage: openssl-deprecation-scan.pl <headers-dir> <sources-dir>\n"
    unless defined $headers_dir && defined $sources_dir;

# ── Step 1: extract deprecated symbols from the headers ────────────────────

my %keywords = map { $_ => 1 } qw(
    int long char void short unsigned signed const static extern struct
    size_t double float volatile
);

sub find_files {
    my ($dir, $ext) = @_;
    my @out;
    open(my $find, "-|", "find", $dir, "-name", "*.$ext") or die "$!\n";
    while (my $f = <$find>) { chomp $f; push @out, $f; }
    close $find;
    return @out;
}

my %deprecated_symbols;

for my $file (find_files($headers_dir, "h")) {
    open(my $fh, "<", $file) or next;
    local $/;
    my $content = <$fh>;
    close $fh;

    # Strip comments so a documentation example naming a symbol cannot be
    # mistaken for a declaration of it.
    $content =~ s{/\*.*?\*/}{}gs;
    $content =~ s{//[^\n]*}{}g;

    while ($content =~ /\bOSSL_DEPRECATEDIN_3_\d+(?:_\d+)?\b/g) {
        my $macro_end = pos($content);
        my $macro_len = length($&);
        my $macro_start = $macro_end - $macro_len;

        # Skip macro-as-ARGUMENT uses: find the last statement boundary
        # before the macro, and check whether an unclosed '(' precedes the
        # macro within that statement. If so, this is a generator macro
        # invocation (e.g. DECLARE_ASN1_DUP_FUNCTION_name_attr(...)), not a
        # declaration prefix, and is not resolved here.
        my $before = substr($content, 0, $macro_start);
        my $stmt_start = 0;
        if ($before =~ /.*[;{}]/s) {
            $stmt_start = length($&);
        }
        my $stmt_prefix = substr($content, $stmt_start, $macro_start - $stmt_start);
        my $opens  = () = ($stmt_prefix =~ /\(/g);
        my $closes = () = ($stmt_prefix =~ /\)/g);
        next if $opens > $closes;

        # Bounded window: from just after the macro to the next statement
        # terminator, capped at 400 characters so a malformed or unusual
        # header can never make this scan the rest of the file.
        my $window_end = index($content, ';', $macro_end);
        if ($window_end < 0 || $window_end - $macro_end > 400) {
            $window_end = $macro_end + 400;
        }
        my $window = substr($content, $macro_end, $window_end - $macro_end);

        if ($window =~ /([A-Za-z_][A-Za-z0-9_]*)\s*\(/) {
            my $symbol = $1;
            $deprecated_symbols{$symbol} = 1 unless $keywords{$symbol};
        }
    }
}

# ── Step 2: find where Sources/ calls one of those symbols ─────────────────

my %called; # "$symbol\t$file" => 1

for my $file (find_files($sources_dir, "swift")) {
    open(my $fh, "<", $file) or next;
    local $/;
    my $content = <$fh>;
    close $fh;

    $content =~ s{/\*.*?\*/}{}gs;
    $content =~ s{//[^\n]*}{}g;

    my %words;
    while ($content =~ /\b([A-Za-z_][A-Za-z0-9_]*)\b/g) {
        $words{$1} = 1;
    }
    for my $symbol (keys %words) {
        next unless $deprecated_symbols{$symbol};
        $called{"$symbol\t$file"} = 1;
    }
}

print "$_\n" for sort keys %called;
