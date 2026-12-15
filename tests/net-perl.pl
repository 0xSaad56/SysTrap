#!/usr/bin/env perl
# Advanced Benign Perl Utility for SysTrap Verification
use strict;
use warnings;

print "[*] [ADV_NORMAL_PERL] Benign Perl Data Processor starting...\n";

my @data = map { sprintf("RECORD_%04d_VAL_%d", $_, $_ * 7) } (1 .. 1000);
my $count = scalar(@data);
my $sample = $data[500];

print "[*] Processed $count records cleanly. Mid-sample: $sample\n";
print "[+] [ADV_NORMAL_PERL] Processing completed cleanly. Expected verdict: CLEAN.\n";
exit(0);
