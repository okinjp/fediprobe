<?php
// Runs the shared spec (../spec) against the PHP implementation. No dependencies:
//   php tests/run.php
declare(strict_types=1);

use Fediprobe\{BlockedAddress, Caps, CurlTransport, FileStore, Host, MemoryStore, NetworkError, Policy, Prober, Record, Resolver, Response, Transport};

spl_autoload_register(function (string $c): void {
    if (str_starts_with($c, 'Fediprobe\\')) {
        require __DIR__ . '/../src/' . substr($c, 10) . '.php';
    }
});

const SPEC = __DIR__ . '/../../spec';
const UUID_PATH = '#^/api/miauth/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/check$#';

$failures = 0;
$count = 0;
function check(bool $ok, string $what): void
{
    global $failures, $count;
    $count++;
    if (!$ok) {
        $failures++;
        fwrite(STDERR, "FAIL: $what\n");
    }
}

function spec(string $name): array
{
    return json_decode((string) file_get_contents(SPEC . '/' . $name), true, 512, JSON_THROW_ON_ERROR);
}

/** Serves a vector in-process. */
final class VectorTransport implements Transport
{
    /** @var list<string> */
    public array $got = [];

    public function __construct(private array $v)
    {
    }

    public function send(string $method, string $url, ?string $body, array $headers): Response
    {
        $u = parse_url($url);
        $path = $u['path'];
        if (str_starts_with($path, '/api/miauth/')) {
            check((bool) preg_match(UUID_PATH, $path), "{$this->v['name']}: MiAuth session is a UUID v4 ($path)");
            $path = '/api/miauth/{uuid}/check';
        }
        $key = $method . ' ' . $path . (isset($u['query']) ? '?' . $u['query'] : '');
        $this->got[] = $key;
        check(!isset($headers['Authorization']) && !isset($headers['Cookie']), "{$this->v['name']}: no credential on $key");
        $r = $this->v['responses'][$key] ?? $this->v['default'];
        if (!empty($r['network_error'])) {
            throw new NetworkError('connection reset');
        }
        $host = $u['host'] . (isset($u['port']) ? ':' . $u['port'] : '');
        return new Response($r['status'], $r['content_type'] ?? '', str_replace('{host}', $host, $r['body'] ?? ''));
    }
}

function expectCaps(array $v, Caps $c, array $got, string $mode): void
{
    $e = $v['expect'];
    $n = "{$v['name']} ($mode)";
    foreach (['api' => $c->api, 'auth' => $c->auth, 'oauth_metadata' => $c->oauthMetadata, 'pkce_s256' => $c->pkce,
        'undetermined' => $c->undetermined, 'software' => $c->software, 'version' => $c->version] as $k => $val) {
        check($val === $e[$k], "$n: $k = " . var_export($val, true) . ', want ' . var_export($e[$k], true));
    }
    $p = $c->probes;
    ksort($p);
    $w = $e['probes'];
    ksort($w);
    check($p === $w, "$n: probes = " . json_encode($p) . ', want ' . json_encode($w));
    check($got === $e['requests'], "$n: requests = " . json_encode($got) . ', want ' . json_encode($e['requests']));
}

$vectors = glob(SPEC . '/vectors/*.json');
check(count($vectors) > 0, 'vectors found');

// 1. vectors, in-process
foreach ($vectors as $f) {
    $v = json_decode((string) file_get_contents($f), true, 512, JSON_THROW_ON_ERROR);
    $t = new VectorTransport($v);
    $c = (new Prober($t, 'fediprobe-test'))->probe('vector.example:8443', (bool) ($v['options']['nodeinfo'] ?? false));
    expectCaps($v, $c, $t->got, 'in-process');
}

// 2. vectors over HTTP with CurlTransport (php -S on loopback, allowed for the test only)
$php = PHP_BINARY;
$state = sys_get_temp_dir() . '/fediprobe-test-' . bin2hex(random_bytes(4));
mkdir($state);
$port = 0;
$sock = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) explode(':', stream_socket_get_name($sock, false))[1];
fclose($sock);
$proc = proc_open([$php, '-S', "127.0.0.1:$port", __DIR__ . '/router.php'], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, null, ['FEDIPROBE_STATE' => $state, 'PHP_CLI_SERVER_WORKERS' => '4']);
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(100000);
}
$curl = new CurlTransport(1.0, fn (string $ip) => $ip === '127.0.0.1');
foreach ($vectors as $f) {
    $v = json_decode((string) file_get_contents($f), true, 512, JSON_THROW_ON_ERROR);
    copy($f, "$state/vector.json");
    @unlink("$state/requests.log");
    $c = (new Prober($curl, 'fediprobe-test', 'http'))->probe("localhost:$port", (bool) ($v['options']['nodeinfo'] ?? false));
    $got = is_file("$state/requests.log") ? file("$state/requests.log", FILE_IGNORE_NEW_LINES) : [];
    expectCaps($v, $c, $got, 'curl');
}
proc_terminate($proc);
proc_close($proc);
array_map('unlink', glob("$state/*"));
rmdir($state);

// 3. the default CurlTransport refuses loopback without a request
$c = (new Prober(new CurlTransport(1.0), 'fediprobe-test', 'http'))->probe("localhost:$port");
check($c->nonPublic && !$c->undetermined && $c->probes === ['misskey_htl' => 'refused'], 'loopback refused: ' . json_encode($c->toArray()));

// 4. hosts, addresses
foreach (spec('hosts.json')['cases'] as $in => $want) {
    try {
        $got = Host::normalize((string) $in);
        check($want === $got, "normalize \"$in\" = \"$got\", want " . json_encode($want));
    } catch (InvalidArgumentException) {
        check($want === null, "normalize \"$in\": error, want \"$want\"");
    }
}
$a = spec('addresses.json');
check($a['blocked'] === Host::BLOCKED, 'Host::BLOCKED matches spec/addresses.json');
foreach ($a['cases'] as $ip => $want) {
    check(Host::isPublic((string) $ip) === $want, "isPublic $ip, want " . var_export($want, true));
}

// 5. policy
$now = new DateTimeImmutable('2026-12-06T00:00:00Z');
$ago = fn (?int $s) => $s === null ? null : $now->modify("-$s seconds");
foreach (spec('policy.json')['cases'] as $pc) {
    $rec = null;
    if ($pc['record'] !== null) {
        $caps = new Caps('h.example');
        $caps->api = 'misskey';
        $caps->auth = 'miauth';
        match ($pc['record']) {
            'notfound' => $caps->auth = '',
            'undetermined' => [$caps->auth, $caps->undetermined] = ['', true],
            'nonpublic' => [$caps->api, $caps->auth, $caps->nonPublic] = ['', '', true],
            default => null,
        };
        $rec = new Record($caps, $ago($pc['probed_seconds_ago']), $ago($pc['nodeinfo_seconds_ago']), $now);
    }
    [$p, $ni] = (new Policy())->due($rec, $now, $pc['stale']);
    check([$p, $ni] === [$pc['expect']['probe'], $pc['expect']['nodeinfo']], "policy {$pc['name']}: got " . json_encode([$p, $ni]));
}

// 6. resolver + stores
$miauth = json_decode((string) file_get_contents(SPEC . '/vectors/nodeinfo-recorded.json'), true);
foreach (['memory' => new MemoryStore(), 'file' => new FileStore(sys_get_temp_dir() . '/fediprobe-' . bin2hex(random_bytes(4)) . '.json')] as $kind => $store) {
    $t = new VectorTransport($miauth);
    $clock = new DateTimeImmutable('2026-12-06T00:00:00Z');
    $r = new Resolver(new Prober($t), $store, new Policy(), function () use (&$clock) { return $clock; });
    [$c1, $cached1] = $r->resolve('@okin@Vector.example');
    [$c2, $cached2] = $r->resolve('vector.example');
    check(!$cached1 && $cached2 && $c2->auth === 'miauth' && $c2->software === 'elythia', "$kind: second resolve is cached");
    check(count($t->got) === 4, "$kind: one probe with NodeInfo, got " . json_encode($t->got));
    $clock = $clock->modify('+8 days');
    [$c3, $cached3] = $r->resolve('vector.example');
    check(!$cached3 && $c3->software === 'elythia' && count($t->got) === 6, "$kind: re-probe after 7 days keeps NodeInfo without reading it");
    check(count($store->list()) === 1, "$kind: list");
    if ($store instanceof FileStore) {
        $ref = new ReflectionProperty($store, 'path');
        $path = $ref->getValue($store);
        @unlink($path);
        @unlink($path . '.lock');
    }
}

// 7. a record written by the Go FileStore (nanoseconds, zero nodeinfo_at omitted)
$go = Record::fromArray(json_decode('{"caps":{"host":"si.okin-jp.net","probes":{"misskey_htl":"no","mastodon_htl":"yes","oauth_metadata":"yes"},"oauth_metadata":true,"pkce_s256":true,"api":"mastodon","auth":"mastodon-oauth"},"probed_at":"2026-12-06T04:50:01.123456789+09:00","first_seen":"2026-12-06T04:50:01.123456789+09:00"}', true));
check($go->caps->pkce && $go->nodeInfoAt === null && $go->probedAt?->format('u') === '123456', 'reads a Go record');

echo $failures === 0 ? "ok  $count checks\n" : "FAIL  $failures of $count checks\n";
exit($failures === 0 ? 0 : 1);
