#!/usr/bin/perl
# One HTTPS GET using IO::Socket::SSL and the test CA.
use strict;
use warnings;
use IO::Socket::SSL qw(SSL_VERIFY_PEER);

my $url = shift || "https://subject:8443/cdn-cgi/trace";
my ($hostport) = $url =~ m{^https://([^/]+)};
my ($host, $port) = split(/:/, $hostport);
$port ||= 443;
my $ca = $ENV{PQ_INDEX_CA} || "/harness/tls/tls.crt";
my %ssl_opts = (
    PeerHost => $host,
    PeerPort => $port,
    SSL_hostname => $host,
    SSL_ca_file => $ca,
    SSL_verify_mode => SSL_VERIFY_PEER,
);
if ($ENV{PQ_CLIENT_CERT} && $ENV{PQ_CLIENT_KEY}) {
    $ssl_opts{SSL_cert_file} = $ENV{PQ_CLIENT_CERT};
    $ssl_opts{SSL_key_file} = $ENV{PQ_CLIENT_KEY};
}
my $sock = IO::Socket::SSL->new(%ssl_opts)
    or die "TLS connect failed: " . IO::Socket::SSL::errstr() . "\n";
print $sock "GET /cdn-cgi/trace HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n";
my $body = do { local $/; <$sock> };
die "unexpected response without kex\n" unless $body =~ /^kex=/m;
print $body;
