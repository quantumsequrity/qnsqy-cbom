#!/usr/bin/perl
use strict;
use Digest::MD5 qw(md5_hex);
use Digest::SHA qw(sha1_hex hmac_sha256_hex);

# md5_hex($data)
my $description = "md5_hex(\$data) in a text";
my %aes_table = (md5 => 1, sha1 => 2);

sub fingerprint {
    my ($data) = @_;
    my $a = md5_hex($data); # expect: MD5
    my $b = sha1_hex($data); # expect: SHA-1
    my $c = Digest::MD5->new; # expect: MD5
    my $d = Digest::SHA->new(256); # expect: SHA-256
    my $e = hmac_sha256_hex($data, 'key'); # expect: HMAC-SHA-256
    my $f = crypt($data, 'ab'); # expect: Unknown (chosen at run time)
    return $a . $b;
}

my $text = q{sha1_hex('x') in a text};
print <<"EOT";
md5_hex('x')
EOT
print "the description" if $text =~ m/md5_hex\(/;

=pod

md5_hex($data) in the documentation

=cut

print $aes_table{md5};
