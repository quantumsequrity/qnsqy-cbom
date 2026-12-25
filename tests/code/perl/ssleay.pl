#!/usr/bin/perl
# Net::SSLeay hands the functions of OpenSSL through.
use strict;
use Net::SSLeay;

my $text = shift;
my $sum = Net::SSLeay::RIPEMD160($text); # expect: RIPEMD-160
my $old = Net::SSLeay::MD4($text); # expect: MD4
print unpack('H*', $sum), "\n";
