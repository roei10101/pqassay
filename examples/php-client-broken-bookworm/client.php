<?php
// A PHP client that opens one TLS connection to a service, as an API client
// would.
//
// PHP's stream wrappers (file_get_contents("https://..."), fopen, Guzzle's
// stream handler) use the ssl:// context below; the curl extension and
// Guzzle's default handler use libcurl instead. Both take their key exchange
// groups from the OpenSSL that PHP is linked against: OpenSSL 3.5 offers
// X25519MLKEM768 first and keeps X25519 and the NIST curves, OpenSSL 3.0 has
// no post-quantum groups.
$host = getenv('PQASSAY_HOST');
$port = getenv('PQASSAY_PORT');
$context = stream_context_create(['ssl' => [
    'cafile' => getenv('PQASSAY_CA_FILE'),
    'peer_name' => $host,
    'verify_peer' => true,
    'verify_peer_name' => true,
]]);

$errno = 0;
$errstr = '';
$conn = @stream_socket_client(
    "tls://$host:$port", $errno, $errstr, 10, STREAM_CLIENT_CONNECT, $context);
if ($conn === false) {
    $detail = error_get_last()['message'] ?? $errstr;
    fwrite(STDERR, "TLS connection failed: $detail\n");
    exit(1);
}
$meta = stream_get_meta_data($conn)['crypto'] ?? [];
fwrite(STDERR, sprintf("connected: %s (%s)\n", $meta['protocol'] ?? '?', OPENSSL_VERSION_TEXT));
fclose($conn);
