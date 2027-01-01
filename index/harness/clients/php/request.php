<?php
// One HTTPS GET using PHP's standard streams and the test CA.
$url = $argv[1] ?? 'https://subject:8443/cdn-cgi/trace';
$ca = getenv('PQ_INDEX_CA') ?: '/harness/tls/tls.crt';
$ssl = [
    'cafile' => $ca,
    'verify_peer' => true,
    'verify_peer_name' => true,
];
$tmpCert = null;
if (getenv('PQ_CLIENT_CERT') && getenv('PQ_CLIENT_KEY')) {
    $tmpCert = tempnam(sys_get_temp_dir(), 'pq-client-');
    file_put_contents($tmpCert, file_get_contents(getenv('PQ_CLIENT_CERT')) . "\n" . file_get_contents(getenv('PQ_CLIENT_KEY')));
    $ssl['local_cert'] = $tmpCert;
}
$context = stream_context_create(['ssl' => $ssl]);
$body = file_get_contents($url, false, $context);
if ($tmpCert) { @unlink($tmpCert); }
if ($body === false || !preg_match('/^kex=/m', $body)) {
    fwrite(STDERR, "unexpected response\n");
    exit(1);
}
fwrite(STDOUT, $body);
