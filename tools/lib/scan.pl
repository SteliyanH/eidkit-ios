#!/usr/bin/env perl
# REDACTED. This file once named the card constants it forbade, and it was excluded from the scan that should have caught that. The values were removed from every reachable commit; see NOTICE and the conventions in war-council.yaml.
#
# scan.pl — the matching engine behind tools/no-card-constants.sh.
#
# Reads "<origin>\t<path>\t<line>\t<text>" records on stdin and reports any
# that carry a forbidden constant.
#
# THE THING THAT MATTERS HERE IS THE SPELLING COVERAGE. A previous version of
# this engine claimed to catch "ANY spelling" and in fact matched only
# 0x-prefixed bytes and same-line bracketed decimal lists. A citizen
# certificate path written as UInt8(n), UInt8(n), UInt8(n), UInt8(n)
# walked straight through it, as did every octal, binary, escaped and
# split-across-lines form. The engine below normalises first and then matches,
# so a new wrapper syntax is one line in normalise(), not a new regex per rule.
#
# SPDX-License-Identifier: MIT

use strict;
use warnings;

my ($rules_path, $allowlist_path) = @ARGV;
die "usage: scan.pl <rules> <allowlist>\n" unless defined $rules_path;

# ── Rules ──────────────────────────────────────────────────────────────────
my (@sequences, @wordings, @bytes);
open(my $rf, "<", $rules_path) or die "cannot read rules $rules_path: $!\n";
while (my $l = <$rf>) {
    chomp $l;
    next if $l =~ /^\s*(#|$)/;
    my ($kind, $rule, $rest) = $l =~ /^\s*(\S+)\s+(\S+)\s+(.*?)\s*$/;
    next unless defined $rest;
    if ($kind eq "sequence" || $kind eq "citable") {
        push @sequences, { rule => $rule, hex => uc($rest), citable => ($kind eq "citable") };
    } elsif ($kind eq "wording") {
        push @wordings, { rule => $rule, re => $rest };
    } elsif ($kind eq "byte") {
        my ($value, $context) = $rest =~ /^(\S+)\s+(.*)$/;
        next unless defined $context;
        push @bytes, { rule => $rule, hex => uc($value), value => hex($value), context => $context };
    } else {
        die "scan.pl: unknown rule kind '$kind' in $rules_path\n";
    }
}
close $rf;

# ── Allowlist ──────────────────────────────────────────────────────────────
# <rule>|<exact path>|<value>|<reason>
#
# EXACT path match, and the exempted VALUE must be named. The previous version
# matched paths by prefix and exempted a whole rule for a whole file, so one
# entry silently covered every constant in that file and in any path that
# merely began with the same characters.
my %allow;
if (defined $allowlist_path && -r $allowlist_path) {
    open(my $af, "<", $allowlist_path) or die;
    my $lineno = 0;
    while (my $l = <$af>) {
        $lineno++;
        chomp $l;
        next if $l =~ /^\s*(#|$)/;
        my @f = split(/\|/, $l, 4);
        if (@f != 4) {
            die "scan.pl: $allowlist_path:$lineno malformed; want <rule>|<exact path>|<value>|<reason>\n";
        }
        s/^\s+|\s+$//g for @f;
        my ($rule, $path, $value, $reason) = @f;
        die "scan.pl: $allowlist_path:$lineno path must be exact, '*' is not accepted\n" if $path eq "*";
        die "scan.pl: $allowlist_path:$lineno value must be named, '*' is not accepted\n" if $value eq "*";
        die "scan.pl: $allowlist_path:$lineno needs a reason\n" if $reason eq "";
        $allow{ join("\0", $rule, $path, uc $value) } = 1;
    }
    close $af;
}
sub allowed {
    my ($rule, $path, $value) = @_;
    return exists $allow{ join("\0", $rule, $path, uc $value) };
}

# ── Normalisation ──────────────────────────────────────────────────────────
# Strips the syntax that wraps a byte so the passes below see plain numerals.
sub normalise {
    my ($t) = @_;
    # Swift / Kotlin / Java / C byte constructors and casts.
    $t =~ s/\b(?:UInt8|Int8|Byte|byte|uint8_t|u8|UByte)\s*\(\s*([^()]*?)\s*\)/$1/g;
    $t =~ s/\.to(?:Byte|UByte)\(\)//g;
    $t =~ s/\bubyte\b//gi;
    # Swift/Kotlin numeric underscores: 0xNN, 0xNN, 1_000.
    $t =~ s/(\d|[A-Fa-f])_(?=[0-9A-Fa-f])/$1/g;
    return $t;
}

# Every distinct byte VALUE named anywhere on the line, in any spelling.
# Used by the contextual byte rules, where position is irrelevant.
sub byte_values {
    my ($t) = @_;
    my %v;
    $v{ hex($1) } = 1 while $t =~ /0x([0-9A-Fa-f]{1,2})(?![0-9A-Fa-f])/g;
    $v{ hex($1) } = 1 while $t =~ /\\x([0-9A-Fa-f]{2})/g;
    while ($t =~ /0o([0-7]{1,3})\b/gi) { my $n = oct("0$1"); $v{$n} = 1 if $n <= 255; }
    while ($t =~ /0b([01]{1,8})\b/gi)  { my $n = oct("0b$1"); $v{$n} = 1 if $n <= 255; }
    $v{ hex($1) } = 1 while $t =~ /["']\s*([0-9A-Fa-f]{2})\s*["']/g;
    $v{ hex($1) } = 1 while $t =~ /(?<![0-9A-Za-z_])([0-9A-Fa-f]{2})(?![0-9A-Za-z_])/g;
    while ($t =~ /(?<![0-9A-Za-z_.])(\d{1,3})(?![0-9A-Za-z_.])/g) { $v{$1} = 1 if $1 <= 255; }
    return \%v;
}

# ── Byte-run extraction ────────────────────────────────────────────────────
# Three independent passes. Each yields runs of canonical uppercase hex.
# Independence is deliberate: a spelling missed by one pass is caught by
# another, and a false positive costs a citation while a miss costs a leak.

# Pass 1 — explicitly prefixed bytes: 0xNN, \xNN, 0oNNN, 0bNNNNNNNN.
sub runs_prefixed {
    my ($t) = @_;
    my (@runs, @cur);
    my $tail = 0;
    while ($t =~ /(0x[0-9A-Fa-f]{1,2}(?![0-9A-Fa-f])|\\x[0-9A-Fa-f]{2}|0o[0-7]{1,3}\b|0b[01]{1,8}\b)/gi) {
        my ($tok, $start, $end) = ($1, $-[0], $+[0]);
        my $gap = $tail ? substr($t, $tail, $start - $tail) : "";
        # A run continues across separators only.
        if (@cur && $gap !~ m{^[\s,;\[\]\(\)\{\}<>+.=:"'/\\-]*$}) {
            push @runs, join("", @cur) if @cur >= 2;
            @cur = ();
        }
        my $val;
        if    ($tok =~ /^0x([0-9A-Fa-f]+)$/i) { $val = hex($1); }
        elsif ($tok =~ /^\\x([0-9A-Fa-f]+)$/i) { $val = hex($1); }
        elsif ($tok =~ /^0o([0-7]+)$/i)        { $val = oct("0$1"); }
        elsif ($tok =~ /^0b([01]+)$/i)         { $val = oct("0b$1"); }
        if (defined $val && $val <= 255) {
            push @cur, sprintf("%02X", $val);
        } else {
            push @runs, join("", @cur) if @cur >= 2;
            @cur = ();
        }
        $tail = $end;
    }
    push @runs, join("", @cur) if @cur >= 2;
    return @runs;
}

# Pass 2 — bare hexadecimal: "[REDACTED]", NN NN NN NN, NN-NN-NN-NN.
sub runs_bare_hex {
    my ($t) = @_;
    my @runs;
    while ($t =~ /((?:[0-9A-Fa-f]{2}[\s,\-_:]*){2,})/g) {
        my $joined = $1;
        $joined =~ s/[^0-9A-Fa-f]//g;
        push @runs, uc($joined) if length($joined) >= 4;
    }
    return @runs;
}

# Loose pass — every prefixed byte on the line in order, ignoring what sits
# between them. Catches a constant spread across named arguments, such as
# StatusWord(sw1: 0x6F, sw2: 0x5E), where the gap carries a label and so
# breaks the strict run above.
sub loose_prefixed {
    my ($t) = @_;
    my @out;
    while ($t =~ /(0x[0-9A-Fa-f]{1,2}(?![0-9A-Fa-f])|\\x[0-9A-Fa-f]{2}|0o[0-7]{1,3}\b|0b[01]{1,8}\b)/gi) {
        my $tok = $1;
        my $val;
        if    ($tok =~ /^0x([0-9A-Fa-f]+)$/i)  { $val = hex($1); }
        elsif ($tok =~ /^\\x([0-9A-Fa-f]+)$/i) { $val = hex($1); }
        elsif ($tok =~ /^0o([0-7]+)$/i)         { $val = oct("0$1"); }
        elsif ($tok =~ /^0b([01]+)$/i)          { $val = oct("0b$1"); }
        push @out, sprintf("%02X", $val) if defined $val && $val <= 255;
    }
    return join("", @out);
}

# Loose decimal pass — single decimal bytes that sit where a byte value sits:
# after `=`, `,`, `[` or `(`, or before `,` or `]`. Deliberately narrow, so
# prose, loop bounds and test counts contribute nothing. Feeds the rolling
# window, which is where a constant written one byte per line is reassembled.
sub loose_decimal {
    my ($t) = @_;
    my @out;
    while ($t =~ /(?:(?<=[=,\[\(])\s*(\d{1,3})(?![0-9A-Za-z_.])|(?<![0-9A-Za-z_.])(\d{1,3})\s*(?=[,\]]))/g) {
        my $n = defined $1 ? $1 : $2;
        push @out, sprintf("%02X", $n) if defined $n && $n <= 255;
    }
    return join("", @out);
}

# Pass 3 — decimal lists: [n, n, n, n] and n, n, n, n.
# Requires at least two comma-separated numerals, so prose and loop bounds do
# not produce runs. This is the pass whose absence let the blood wound through.
sub runs_decimal {
    my ($t) = @_;
    my @runs;
    while ($t =~ /((?<![0-9A-Za-z_.])\d{1,3}(?:\s*,\s*\d{1,3})+(?![0-9A-Za-z_.]))/g) {
        my @nums = ($1 =~ /(\d{1,3})/g);
        next if grep { $_ > 255 } @nums;
        push @runs, join("", map { sprintf("%02X", $_) } @nums);
    }
    return @runs;
}

# ── Scan ───────────────────────────────────────────────────────────────────
my $WINDOW = 6;       # lines a split constant may span
my $CITE_SCOPE = 10;  # lines a `spec-cite` marker covers
my $EXIT = 0;

my (@win_prefixed, @win_bare, @win_decimal);
my $win_path = "";
my $cite_until = -1;
my $index = 0;
my %recent;

sub report {
    my ($rule, $origin, $path, $lineno, $text, $needle) = @_;
    my $sig = join("\0", $path, $rule, $needle);
    if (defined $recent{$sig} && $index - $recent{$sig} <= $WINDOW) {
        $recent{$sig} = $index;
        return;
    }
    $recent{$sig} = $index;
    $text =~ s/^\s+//;
    $text = substr($text, 0, 160);
    print "CARD CONSTANT [$rule:$needle] $origin $path:$lineno\n    $text\n";
    $EXIT = 1;
}

while (my $record = <STDIN>) {
    chomp $record;
    my ($origin, $path, $lineno, $text) = split(/\t/, $record, 4);
    next unless defined $text;
    $index++;

    if ($path ne $win_path) {
        @win_prefixed = (); @win_bare = (); @win_decimal = ();
        %recent = ();
        $cite_until = -1;
        $win_path = $path;
    }

    $cite_until = $index + $CITE_SCOPE if $text =~ /spec-cite/i;
    my $cited = ($index <= $cite_until) ? 1 : 0;

    my $norm = normalise($text);

    my @p = runs_prefixed($norm);
    my @b = runs_bare_hex($norm);
    my @d = runs_decimal($norm);
    my $lp = loose_prefixed($norm);
    my $ld = loose_decimal($norm);

    # Rolling windows, one per pass, so a constant split over several lines is
    # reassembled without three passes contaminating each other. The windows
    # take the LOOSE passes: a line carrying a single byte contributes nothing
    # to a strict run, and one byte per line is exactly how a split constant
    # looks.
    push @win_prefixed, $lp;
    push @win_bare,     join("", @b);
    push @win_decimal,  $ld;
    shift @win_prefixed while @win_prefixed > $WINDOW;
    shift @win_bare     while @win_bare     > $WINDOW;
    shift @win_decimal  while @win_decimal  > $WINDOW;

    my $soup = join("|", @p, @b, @d, $lp, $ld,
                    join("", @win_prefixed), join("", @win_bare), join("", @win_decimal));

    for my $rule (@sequences) {
        next if $rule->{citable} && $cited;
        next if allowed($rule->{rule}, $path, $rule->{hex});
        report($rule->{rule}, $origin, $path, $lineno, $text, $rule->{hex})
            if index($soup, $rule->{hex}) >= 0;
    }

    for my $rule (@wordings) {
        next if allowed($rule->{rule}, $path, "wording");
        my $re = $rule->{re};
        report($rule->{rule}, $origin, $path, $lineno, $text, "wording")
            if $text =~ /$re/i;
    }

    if (@bytes) {
        my $values = byte_values($norm);
        my $lower = lc $text;
        for my $rule (@bytes) {
            next unless $values->{ $rule->{value} };
            my $ctx = $rule->{context};
            next unless $lower =~ /$ctx/;
            next if allowed($rule->{rule}, $path, $rule->{hex});
            report($rule->{rule}, $origin, $path, $lineno, $text, $rule->{hex});
        }
    }
}
exit($EXIT);
