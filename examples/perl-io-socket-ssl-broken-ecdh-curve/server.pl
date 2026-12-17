#!/usr/bin/perl
# A Perl HTTPS service on IO::Socket::SSL (the TLS layer of LWP, Mojolicious,
# HTTP::Tiny and most CPAN servers), on Ubuntu 26.04's OpenSSL 3.5.
#
# By default IO::Socket::SSL leaves the key exchange groups to OpenSSL, and
# OpenSSL 3.5 offers the hybrid post-quantum group first while keeping the
# classical groups for older clients.
use strict;
use warnings;
use IO::Socket::SSL;

# A pre-PQC hardening line: it pins classical groups only.
my %tls_groups = (SSL_ecdh_curve => 'X25519:prime256v1:secp384r1');

my $server = IO::Socket::SSL->new(
    LocalAddr     => '0.0.0.0',
    LocalPort     => 8443,
    Listen        => 64,
    ReuseAddr     => 1,
    SSL_server    => 1,
    SSL_cert_file => '/app/cert.pem',
    SSL_key_file  => '/app/key.pem',
    %tls_groups,
) or die "cannot listen: $SSL_ERROR\n";
print STDERR "listening on 8443\n";

while (1) {
    # A failed handshake returns undef here; keep serving.
    my $conn = $server->accept or next;
    $conn->timeout(5);
    while (defined(my $line = <$conn>)) {
        last if $line =~ /^\r?\n\z/;
    }
    print {$conn} "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n";
    $conn->close(SSL_fast_shutdown => 1);
}
