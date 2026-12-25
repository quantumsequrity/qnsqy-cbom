package Field;

use Digest::MD5 ();
use Digest::SHA1;
use Crypt::CBC;

=head1 NAME

Field - Digest::MD5->new in the documentation

=cut

sub sum {
    my ($self, $fh) = @_;
    my $ctx = Digest::MD5->new(); # expect: MD5
    $ctx->addfile($fh);
    my $old = Digest::MD5::md5_hex('x', $self->{salt}); # expect: MD5
    my $cipher = Crypt::CBC->new(-key => 'made up', -cipher => 'DES'); # expect: DES-CBC, EVP_BytesToKey-MD5
    return $ctx->hexdigest . $old if $self->{md5};
    $self->{md5_hex}->('x');
    s/md5_hex\('x'\)/q/ for @_;
    return sprintf "%s", unpack('H*', Digest::SHA1::sha1('y')); # expect: SHA-1
}

sub md5_base64 { return shift }

1;
__END__
md5_hex('x') behind the end of the program
