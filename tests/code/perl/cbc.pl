#!/usr/bin/perl
use strict;
use Crypt::CBC;
# Crypt::CBC->new(-cipher => 'IDEA') in a comment
my $key = 'made up';
my $one = Crypt::CBC->new(-key => $key, -cipher => 'Blowfish'); # expect: Blowfish-CBC, EVP_BytesToKey-MD5
my $two = Crypt::CBC->new(-pass => $key, -cipher => 'Crypt::DES', -header => 'salt'); # expect: DES-CBC, EVP_BytesToKey-MD5
my $three = Crypt::CBC->new($key, 'DES_EDE3'); # expect: 3DES-CBC, EVP_BytesToKey-MD5
my $four = Crypt::CBC->new(-pass => $key, -cipher => 'Cipher::AES', -chain_mode => 'ctr', -pbkdf => 'pbkdf2'); # expect: AES-CTR, PBKDF2-SHA-256
my $five = new Crypt::CBC($key => 'Rijndael'); # expect: AES-CBC, EVP_BytesToKey-MD5
my $six = Crypt::CBC->new({'key' => $key, 'cipher' => 'IDEA'}); # expect: IDEA-CBC, EVP_BytesToKey-MD5
my $any = Crypt::CBC->new(-key => $key, -cipher => $ARGV[0]); # expect: Unknown (chosen at run time)
print $one->encrypt("Crypt::CBC->new('x', 'CAST5')");
