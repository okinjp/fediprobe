<?php
// php -S router serving one test vector, for the CurlTransport run.
// FEDIPROBE_STATE names a directory holding vector.json; requests are logged to requests.log.
declare(strict_types=1);

$dir = getenv('FEDIPROBE_STATE');
$v = json_decode((string) file_get_contents($dir . '/vector.json'), true);
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (str_starts_with($path, '/api/miauth/')) {
    $ok = preg_match('#^/api/miauth/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/check$#', $path);
    $path = $ok ? '/api/miauth/{uuid}/check' : $path . ' (not a UUID v4)';
}
$key = $_SERVER['REQUEST_METHOD'] . ' ' . $path;
$cred = isset($_SERVER['HTTP_AUTHORIZATION']) || isset($_SERVER['HTTP_COOKIE']) ? ' (credential)' : '';
file_put_contents($dir . '/requests.log', $key . $cred . "\n", FILE_APPEND);
$r = $v['responses'][$key] ?? $v['default'];
if (!empty($r['network_error'])) {
    sleep(2); // longer than the client's timeout
    exit;
}
http_response_code($r['status']);
header_remove('X-Powered-By');
header('Content-Type: ' . ($r['content_type'] ?? ''));
if (!empty($r['location'])) {
    header('Location: ' . $r['location']);
}
echo str_replace('{host}', $_SERVER['HTTP_HOST'], $r['body'] ?? '');
return true;
