<?php
// php -S router serving one test vector, for the CurlTransport run.
// FEDIPROBE_STATE names a directory holding vector.json; requests are logged
// to requests.log ("METHOD path") and their headers to headers.log (JSON lines).
declare(strict_types=1);

$dir = getenv('FEDIPROBE_STATE');
$v = json_decode((string) file_get_contents($dir . '/vector.json'), true);
$u = parse_url($_SERVER['REQUEST_URI']);
$path = $u['path'];
if (str_starts_with($path, '/api/miauth/')) {
    $ok = preg_match('#^/api/miauth/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/check$#', $path);
    $path = $ok ? '/api/miauth/{uuid}/check' : $path . ' (not a UUID v4)';
}
if (isset($_SERVER['HTTP_X_FEDIPROBE_HOST'])) {
    $path = 'https://' . $_SERVER['HTTP_X_FEDIPROBE_HOST'] . $path; // another host (run.php's OtherHostTransport)
}
$key = $_SERVER['REQUEST_METHOD'] . ' ' . $path . (isset($u['query']) ? '?' . $u['query'] : '');
$cred = isset($_SERVER['HTTP_AUTHORIZATION']) || isset($_SERVER['HTTP_COOKIE']) ? ' (credential)' : '';
file_put_contents($dir . '/requests.log', $key . $cred . "\n", FILE_APPEND);
file_put_contents($dir . '/headers.log', json_encode([$key, getallheaders()]) . "\n", FILE_APPEND);
$r = $v['responses'][$key] ?? $v['default'];
if (!empty($r['network_error'])) {
    sleep(2); // longer than the client's timeout
    exit;
}
$sub = fn (string $s): string => str_replace('{host}', $_SERVER['HTTP_HOST'], $s); // the test server, the probed host
http_response_code($r['status']);
header_remove('X-Powered-By');
if (($r['content_type'] ?? '') !== '') {
    header('Content-Type: ' . $r['content_type']);
} else {
    header_remove('Content-Type');
}
if (!empty($r['location'])) {
    header('Location: ' . $sub($r['location']));
}
foreach ($r['headers'] ?? [] as $k => $val) {
    header($k . ': ' . $sub($val));
}
echo $sub($r['body'] ?? '');
return true;
