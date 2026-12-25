<?php
// One HTTPS GET using PHP's standard streams and the test CA.
$url = $argv[1] ?? 'https://subject:8443/cdn-cgi/trace';
$ca = getenv('PQ_INDEX_CA') ?: '/pq-index/tls/tls.crt';
$context = stream_context_create([
    'ssl' => [
        'cafile' => $ca,
        'verify_peer' => true,
        'verify_peer_name' => true,
    ],
]);
$body = file_get_contents($url, false, $context);
if ($body === false || !preg_match('/^kex=/m', $body)) {
    fwrite(STDERR, "unexpected response\n");
    exit(1);
}
fwrite(STDOUT, $body);
