#!/usr/bin/env perl
# Advanced Perl Malware Simulation for SysTrap Verification
use strict;
use warnings;
use Socket;

print "[*] [ADV_MALWARE_PERL] Advanced Perl Malware Simulation starting...\n";

# 1. Anti-Debug Environment Recon
print "[*] Perl inspecting /proc/self/status for TracerPid...\n";
if (open(my $fh, '<', '/proc/self/status')) {
    my $buf;
    read($fh, $buf, 512);
    close($fh);
}

# 2. Sensitive Credential Access Recon
print "[*] Perl probing /etc/shadow...\n";
if (open(my $sh, '<', '/etc/shadow')) {
    close($sh);
}

# 3. Outbound Network C2 Egress
print "[*] Perl attempting network socket beacon to 194.26.29.112:4444...\n";
use Fcntl qw(F_GETFL F_SETFL O_NONBLOCK);
socket(my $sock, PF_INET, SOCK_STREAM, getprotobyname('tcp'));
my $flags = fcntl($sock, F_GETFL, 0);
fcntl($sock, F_SETFL, $flags | O_NONBLOCK);
my $sin = sockaddr_in(4444, inet_aton('194.26.29.112'));
connect($sock, $sin);
close($sock);

print "[+] [ADV_MALWARE_PERL] Perl malware simulation completed.\n";
