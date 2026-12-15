<?php
// Runs the shared spec (../spec) against the PHP implementation. No dependencies:
//   php tests/run.php
declare(strict_types=1);

use Fediprobe\{AccountHostTemporary, AccountHostUnknown, CurlTransport, FileStore, Host, Input, Json, MemoryStore, NetworkError, NodeInfoCache, NonPublic, Policy, Prober, Record, Resolver, Response, Server, StoreFile, Time, Transport};

spl_autoload_register(function (string $c): void {
    if (str_starts_with($c, 'Fediprobe\\')) {
        require __DIR__ . '/../src/' . substr($c, 10) . '.php';
    }
});

const SPEC = __DIR__ . '/../../spec';
const UUID_PATH = '#^/api/miauth/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/check$#';
const VECTOR_NOW = '2026-12-06T00:00:00Z';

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
    /** @var array<string,array<string,string>> */
    public array $headers = [];

    /** @param string $target the probed host; requests to other hosts are keyed by their full URL */
    public function __construct(private array $v, private string $target = 'vector.example:8443')
    {
    }

    public function send(string $method, string $url, ?string $body, array $headers): Response
    {
        $u = parse_url($url);
        $hp = $u['host'] . (isset($u['port']) ? ':' . $u['port'] : '');
        if (empty($this->v['options']['allow_private'])
            && (!empty($this->v['private_address']) || in_array($u['host'], $this->v['private_hosts'] ?? [], true))) {
            throw new NonPublic('loopback'); // what CurlTransport does for a non-public address
        }
        $path = $u['path'] ?? '/';
        if (str_starts_with($path, '/api/miauth/')) {
            check((bool) preg_match(UUID_PATH, $path), "{$this->v['name']}: MiAuth session is a UUID v4 ($path)");
            $path = '/api/miauth/{uuid}/check';
        }
        if ($hp !== $this->target) {
            $path = 'https://' . $hp . $path; // another host
        }
        $key = $method . ' ' . $path . (isset($u['query']) ? '?' . $u['query'] : '');
        $this->got[] = $key;
        $this->headers[$key] = $headers;
        check(!isset($headers['Authorization']) && !isset($headers['Cookie']), "{$this->v['name']}: no credential on $key");
        $r = $this->v['responses'][$key] ?? $this->v['default'];
        if (!empty($r['network_error'])) {
            throw new NetworkError('connection reset');
        }
        $sub = fn (string $s) => str_replace('{host}', $this->target, $s);
        $h = [];
        if (($r['content_type'] ?? '') !== '') {
            $h['content-type'] = [$r['content_type']];
        }
        if (!empty($r['location'])) {
            $h['location'] = [$sub($r['location'])];
        }
        foreach ($r['headers'] ?? [] as $k => $val) {
            $h[strtolower($k)] = [$sub($val)];
        }
        return new Response($r['status'], $r['content_type'] ?? '', $sub($r['body'] ?? ''), $h);
    }
}

/**
 * For the CurlTransport run: a request to another host than the test
 * server goes to the test server, with that host in X-Fediprobe-Host (the
 * router keys it by its full URL); a host in private_hosts is refused.
 */
final class OtherHostTransport implements Transport
{
    public function __construct(private Transport $inner, private array $v, private string $target)
    {
    }

    public function send(string $method, string $url, ?string $body, array $headers): Response
    {
        $u = parse_url($url);
        $hp = $u['host'] . (isset($u['port']) ? ':' . $u['port'] : '');
        if ($hp === $this->target) {
            return $this->inner->send($method, $url, $body, $headers);
        }
        if (in_array($u['host'], $this->v['private_hosts'] ?? [], true) && empty($this->v['options']['allow_private'])) {
            throw new NonPublic('fediprobe: non-public address: ' . $u['host']);
        }
        $local = 'http://' . $this->target . ($u['path'] ?? '/') . (isset($u['query']) ? '?' . $u['query'] : '');
        return $this->inner->send($method, $local, $body, $headers + ['X-Fediprobe-Host' => $hp]);
    }
}

/** Every key of $want is in $got with an equal value (objects recursively). */
function contains(mixed $got, mixed $want): bool
{
    if (!is_array($want) || array_is_list($want)) {
        return $got === $want;
    }
    if (!is_array($got)) {
        return false;
    }
    foreach ($want as $k => $w) {
        if (!array_key_exists($k, $got) || !contains($got[$k], $w)) {
            return false;
        }
    }
    return true;
}

function normal(mixed $v): mixed
{
    return json_decode(json_encode($v, Json::FLAGS), true);
}

function ksortDeep(mixed $v): mixed
{
    if (!is_array($v)) {
        return $v;
    }
    if (!array_is_list($v)) {
        ksort($v);
    }
    return array_map('ksortDeep', $v);
}

/** Runs one vector against $prober; $got / $sentHeaders read the requests afterwards. */
function runVector(array $v, string $host, Prober $prober, callable $got, callable $sentHeaders, string $mode): void
{
    $n = "{$v['name']} ($mode)";
    $e = json_decode(str_replace('{host}', $host, json_encode($v['expect'], Json::FLAGS)), true);
    $now = Time::parse($v['now'] ?? VECTOR_NOW);
    $features = !empty($v['options']['features']);
    $also = !empty($v['options']['also_mastodon']);
    $noIndie = !empty($v['options']['no_indieauth']);
    $store = null;
    $err = null;
    $s = null;
    try {
        if (isset($v['previous'])) {
            $prev = Record::fromArray(json_decode(str_replace('{host}', $host, json_encode($v['previous'], Json::FLAGS)), false));
            $prev->server->host = $host;
            $store = new MemoryStore();
            $store->put($prev);
            $r = new Resolver($prober, $store, new Policy(), fn () => $now, $also, $noIndie);
            $s = $features ? $r->features($host) : $r->resolve($host);
        } else {
            $s = $prober->probe($host, !empty($v['options']['nodeinfo']), $also, $noIndie);
            if ($features) {
                $s = $prober->features($s);
            }
        }
    } catch (NonPublic $x) {
        $err = 'non_public';
    }
    $g = $got();
    check($g === $e['requests'], "$n: requests = " . json_encode($g) . ', want ' . json_encode($e['requests']));
    foreach ($e['request_headers'] ?? [] as $key => $want) {
        $sent = array_change_key_case($sentHeaders()[$key] ?? [], CASE_LOWER);
        foreach ($want as $k => $val) {
            check(($sent[strtolower($k)] ?? '') === $val, "$n: $key $k = " . json_encode($sent[strtolower($k)] ?? null) . ', want ' . json_encode($val));
        }
    }
    if (isset($e['error'])) {
        check($err === $e['error'], "$n: error = " . json_encode($err) . ", want {$e['error']}");
        return;
    }
    check($err === null && $s !== null, "$n: error $err");
    if ($s === null) {
        return;
    }
    $sw = $s->info?->software;
    $gotE = ['api' => $s->api, 'auth' => $s->preferred(), 'oauth_metadata' => ($s->probes['oauth_metadata'] ?? '') === 'yes',
        'pkce_s256' => $s->oauth?->pkceS256 ?? false, 'undetermined' => $s->undetermined(), 'reason' => $s->reason,
        'mastodon_stage' => $s->mastodonStage, 'mastodon_api_version' => $s->mastodonApiVersion, 'redirect_to' => $s->redirectTo,
        'cached' => $s->cached, 'software' => $sw['name'] ?? '', 'version' => $sw['version'] ?? ''];
    foreach ($gotE as $k => $val) {
        $want = $e[$k] ?? ($k === 'mastodon_api_version' ? 0 : ($k === 'cached' ? false : null));
        check($val === $want, "$n: $k = " . var_export($val, true) . ', want ' . var_export($want, true));
    }
    check(in_array($s->status, ['ok', 'undetermined'], true), "$n: status {$s->status}");
    $p = $s->probes;
    ksort($p);
    $w = $e['probes'];
    ksort($w);
    check($p === $w, "$n: probes = " . json_encode($p) . ', want ' . json_encode($w));
    $a = normal($s->toArray());
    foreach (['oauth', 'info', 'features'] as $k) {
        if (array_key_exists($k, $e)) {
            check(ksortDeep($a[$k] ?? null) === ksortDeep($e[$k]), "$n: $k = " . json_encode($a[$k] ?? null, Json::FLAGS) . ', want ' . json_encode($e[$k], Json::FLAGS));
        }
    }
    // secondary is always compared: not written, there is none
    check(ksortDeep($a['secondary'] ?? null) === ksortDeep($e['secondary'] ?? null), "$n: secondary = " . json_encode($a['secondary'] ?? null, Json::FLAGS) . ', want ' . json_encode($e['secondary'] ?? null, Json::FLAGS));
    check($features === array_key_exists('features', $e), "$n: features expected with options.features only");
    if (isset($e['record'])) {
        $rec = $store?->get($host);
        check($rec !== null && contains(normal($rec->toArray()), $e['record']), "$n: record = " . json_encode($rec?->toArray(), Json::FLAGS));
    }
}

$vectors = glob(SPEC . '/vectors/*.json');
check(count($vectors) > 0, 'vectors found');
$clock = fn (array $v) => fn () => Time::parse($v['now'] ?? VECTOR_NOW);

// 1. vectors, in-process
foreach ($vectors as $f) {
    $v = json_decode((string) file_get_contents($f), true, 512, JSON_THROW_ON_ERROR);
    check($v['name'] . '.json' === basename($f), "$f: name");
    $t = new VectorTransport($v);
    runVector($v, 'vector.example:8443', new Prober($t, 'fediprobe-test', 'https', $clock($v)), fn () => $t->got, fn () => $t->headers, 'in-process');
}

// 2. vectors over HTTP with CurlTransport (php -S on loopback, allowed for the test only)
$php = PHP_BINARY;
$state = sys_get_temp_dir() . '/fediprobe-test-' . bin2hex(random_bytes(4));
mkdir($state);
$sock = stream_socket_server('tcp://127.0.0.1:0');
$port = (int) explode(':', stream_socket_get_name($sock, false))[1];
fclose($sock);
$proc = proc_open([$php, '-S', "127.0.0.1:$port", __DIR__ . '/router.php'], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, null, ['FEDIPROBE_STATE' => $state, 'PHP_CLI_SERVER_WORKERS' => '4']);
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(100000);
}
$loopbackOnly = fn (string $ip) => $ip === '127.0.0.1';
foreach ($vectors as $f) {
    $v = json_decode((string) file_get_contents($f), true, 512, JSON_THROW_ON_ERROR);
    copy($f, "$state/vector.json");
    @unlink("$state/requests.log");
    @unlink("$state/headers.log");
    $curl = empty($v['private_address'])
        ? new CurlTransport(1.0, $loopbackOnly)
        : new CurlTransport(1.0, null, !empty($v['options']['allow_private'])); // the real address check
    $log = fn () => is_file("$state/requests.log") ? file("$state/requests.log", FILE_IGNORE_NEW_LINES) : [];
    $hdrs = function () use ($state): array {
        $h = [];
        foreach (is_file("$state/headers.log") ? file("$state/headers.log", FILE_IGNORE_NEW_LINES) : [] as $l) {
            [$k, $v] = json_decode($l, true);
            $h[$k] = $v;
        }
        return $h;
    };
    $curl = new OtherHostTransport($curl, $v, "localhost:$port");
    runVector($v, "localhost:$port", new Prober($curl, 'fediprobe-test', 'http', $clock($v)), $log, $hdrs, 'curl');
}
proc_terminate($proc);
proc_close($proc);
array_map('unlink', glob("$state/*"));
rmdir($state);

// 2b. spec/webfinger.json: lookupAccountHost, in-process
$wf = spec('webfinger.json');
check(count($wf['cases']) > 0, 'webfinger cases found');
foreach ($wf['cases'] as $c) {
    $c = json_decode(str_replace('{host}', 'vector.example:8443', json_encode($c, Json::FLAGS)), true);
    $t = new VectorTransport($c);
    $p = new Prober($t, 'fediprobe-test');
    $host = $kind = '';
    try {
        $host = $p->lookupAccountHost($c['user'], $c['domain']);
    } catch (NonPublic) {
        $kind = 'non_public';
    } catch (AccountHostUnknown) {
        $kind = 'unknown';
    } catch (AccountHostTemporary) {
        $kind = 'temporary';
    } catch (InvalidArgumentException) {
        $kind = 'invalid';
    }
    $e = $c['expect'];
    check($host === ($e['host'] ?? '') && $kind === ($e['error'] ?? ''), "webfinger {$c['name']}: got " . json_encode([$host, $kind]) . ', want ' . json_encode([$e['host'] ?? '', $e['error'] ?? '']));
    check($t->got === $e['requests'], "webfinger {$c['name']}: requests = " . json_encode($t->got) . ', want ' . json_encode($e['requests']));
    foreach ($t->headers as $k => $h) {
        check(($h['Accept'] ?? '') === 'application/jrd+json, application/json' && ($h['User-Agent'] ?? '') === 'fediprobe-test', "webfinger {$c['name']}: headers of $k");
    }
}

// 3. the default CurlTransport refuses loopback without a request
try {
    (new Prober(new CurlTransport(1.0), 'fediprobe-test', 'http'))->probe("localhost:$port");
    check(false, 'loopback refused');
} catch (NonPublic) {
    check(true, 'loopback refused');
}

// 3b. the injected clock is the time everywhere, and redirect_to is canonical
$fixed = Time::parse('2026-12-06T00:00:00Z');
$redir = new class implements Transport {
    public function send(string $method, string $url, ?string $body, array $headers): Response
    {
        return new Response(302, '', '', ['location' => ['https://例え.jp.:443/about']]);
    }
};
$p = new Prober($redir, 'fediprobe-test', 'https', fn () => $fixed);
check((new ReflectionProperty($p, 'now'))->getValue($p) == $fixed, 'the clock starts at the injected time');
$s = $p->probe('vector.example');
check($s->checkedAt == $fixed, 'checkedAt is the injected clock: ' . Time::format($s->checkedAt));
check($s->redirectTo === 'xn--r8jz45g.jp', "redirect_to is canonical: {$s->redirectTo}");
$s->api = Server::API_MISSKEY;
$s = $p->features($s);
check($s->features?->checkedAt == $fixed, 'features checkedAt is the injected clock: ' . Time::format($s->features?->checkedAt));
// both families from /etc/hosts (a dual-stack name keeps its IPv6 address)
$hostsFile = new ReflectionMethod(CurlTransport::class, 'hostsFileAddresses');
$both = $hostsFile->invoke(null, 'localhost', "127.0.0.1 localhost\n::1 localhost ip6-localhost\n192.0.2.1 other.example\n");
check($both === ['127.0.0.1', '::1'], 'hosts file gives both families: ' . json_encode($both));
check($hostsFile->invoke(null, 'absent.example', "127.0.0.1 localhost\n") === [], 'hosts file miss is empty');

// 4. hosts, addresses
foreach (spec('hosts.json')['cases'] as $in => $want) {
    try {
        $got = Host::normalize((string) $in);
        check($want === $got, "normalize \"$in\" = \"$got\", want " . json_encode($want));
    } catch (InvalidArgumentException) {
        check($want === null, "normalize \"$in\": error, want \"$want\"");
    }
}
foreach (spec('inputs.json')['cases'] as $in => $want) {
    try {
        $got = Input::parse((string) $in);
        $ok = $want !== null && $got->host === $want['host'] && $got->username === $want['username']
            && $got->kind === $want['kind'] && $got->scheme === $want['scheme'];
        check($ok, "parse \"$in\" = {$got->host}/{$got->username}/{$got->kind}/{$got->scheme}, want " . json_encode($want));
    } catch (InvalidArgumentException) {
        check($want === null, "parse \"$in\": error, want " . json_encode($want));
    }
}
$a = spec('addresses.json');
check($a['blocked'] === Host::BLOCKED, 'Host::BLOCKED matches spec/addresses.json');
foreach ($a['cases'] as $ip => $want) {
    check(Host::isPublic((string) $ip) === $want, "isPublic $ip, want " . var_export($want, true));
}

// external endpoints compare canonical hosts (the same cases as the Go TestExternal)
foreach ([['example.com', 'https://example.com/auth', false], ['example.com', 'HTTPS://Example.COM:443/auth', false],
    ['example.com', 'https://example.com./auth', false], ['xn--r8jz45g.jp', 'https://例え.jp/auth', false],
    ['example.com:8443', 'https://example.com:8443/auth', false], ['example.com', 'https://example.com:8443/auth', true],
    ['example.com', 'https://auth.example.com/auth', true], ['example.com', 'https://micro.blog/indieauth/auth', true]] as [$h, $e, $want]) {
    $o = new Fediprobe\OAuthServer('metadata', $e, "https://$h/token");
    check($o->isExternal($h) === $want, "external $e on $h, want " . var_export($want, true));
}
foreach (['http://example.com/auth', '/auth', '', 'https:///auth'] as $u) {
    check(Fediprobe\OAuthServer::httpsHost($u) === null, "not an https URL: $u");
}

// 5. policy
$pol = new Policy();
$ps = spec('policy.json');
foreach ($ps['ttl'] as $tc) {
    $got = $tc['kind'] === 'well_known' ? $pol->wellKnownTTL($tc['cache_control'] ?? '') : $pol->documentTTL($tc['cache_control'] ?? '');
    check($got === $tc['seconds'], "ttl {$tc['kind']} " . json_encode($tc['cache_control']) . ": $got, want {$tc['seconds']}");
}
$now = Time::parse('2026-12-06T00:00:00Z');
$ago = fn (?int $s) => $s === null ? null : Time::addSeconds($now, -$s);
foreach ($ps['cases'] as $pc) {
    $rec = null;
    if ($pc['record'] !== null) {
        $s = new Server('h.example');
        $s->api = 'misskey';
        $s->signIn = ['miauth'];
        match ($pc['record']) {
            'notfound' => $s->signIn = [],
            'undetermined' => [$s->signIn, $s->status] = [[], 'undetermined'],
            default => null,
        };
        $s->checkedAt = $ago($pc['probed_seconds_ago']);
        $rec = new Record($s, $now);
        if ($pc['invalidated_seconds_ago'] !== null) {
            $rec->invalidated = 'test';
            $rec->invalidatedAt = $ago($pc['invalidated_seconds_ago']);
        }
        if ($pc['nodeinfo'] !== null) {
            $exp = Time::addSeconds($now, $pc['nodeinfo']['expires_in_seconds']);
            $rec->nodeInfo->wellKnown['expires_at'] = $exp;
            if ($pc['nodeinfo']['href']) {
                $rec->nodeInfo->href = '/nodeinfo/2.1';
                $rec->nodeInfo->document['expires_at'] = $exp;
            }
        }
    }
    [$p, $ni] = $pol->due($rec, $now);
    check([$p, $ni] === [$pc['expect']['probe'], $pc['expect']['nodeinfo']], "policy {$pc['name']}: got " . json_encode([$p, $ni]));
}

// 6. resolver + stores
$mk = json_decode((string) file_get_contents(SPEC . '/vectors/nodeinfo-recorded.json'), true);
foreach (['memory' => new MemoryStore(), 'file' => new FileStore(sys_get_temp_dir() . '/fediprobe-' . bin2hex(random_bytes(4)) . '.json')] as $kind => $store) {
    $t = new VectorTransport($mk, 'vector.example');
    $clock = Time::parse('2026-12-01T00:00:00Z');
    $t0 = $clock;
    $r = new Resolver(new Prober($t), $store, new Policy(), function () use (&$clock) { return $clock; });
    $c1 = $r->resolve('@okin@Vector.example');
    $c2 = $r->resolve('vector.example');
    check(!$c1->cached && $c2->cached && $c2->preferred() === 'miauth' && $c2->info?->software['name'] === 'elythia', "$kind: second resolve is cached");
    check(count($t->got) === 4, "$kind: one probe with NodeInfo, got " . json_encode($t->got));
    $clock = Time::addSeconds($t0, 86400); // NodeInfo due, the decision not
    $c3 = $r->resolve('vector.example');
    check(!$c3->cached && $c3->checkedAt == $t0 && count($t->got) === 5, "$kind: NodeInfo document only, got " . json_encode($t->got));
    $clock = Time::addSeconds($t0, 8 * 86400);
    $c4 = $r->resolve('vector.example');
    check(!$c4->cached && $c4->info?->software['name'] === 'elythia' && count($t->got) === 9, "$kind: re-probe after 7 days with NodeInfo");
    $r->invalidate('vector.example', 'token endpoint 404');
    $c5 = $r->resolve('vector.example');
    check(!$c5->cached && count($t->got) === 11 && $store->get('vector.example')->invalidated === '', "$kind: invalidated re-probes");
    check(count($store->list()) === 1 && $store->get('vector.example')->firstSeen == $t0, "$kind: list, first seen");
    if ($store instanceof FileStore) {
        $path = (new ReflectionProperty($store, 'path'))->getValue($store);
        check(str_starts_with((string) file_get_contents($path), "{\n  \"schema\": 1,"), 'file: schema 1');
        @unlink($path);
        @unlink($path . '.lock');
    }
}
// features through the resolver
$ff = json_decode((string) file_get_contents(SPEC . '/vectors/firefish.json'), true);
$t = new VectorTransport($ff, 'vector.example');
$r = new Resolver(new Prober($t), new MemoryStore(), new Policy(), fn () => Time::parse('2026-12-06T00:00:00Z'));
$s1 = $r->features('vector.example');
$s2 = $r->features('vector.example');
check($s1->features?->customEmoji === 'yes' && $s1->features->search === 'no' && $s2->cached && $s2->features !== null && count($t->got) === 6,
    'features asked once: ' . json_encode($t->got));

// 7. spec/store.json: read and written back byte for byte, the same as the Go module
$sf = (string) file_get_contents(SPEC . '/store.json');
check(StoreFile::write(StoreFile::read($sf)) === $sf, "store.json written back unchanged:\n" . StoreFile::write(StoreFile::read($sf)));
check(StoreFile::read('{"mi.okin-jp.net":{"caps":{"host":"mi.okin-jp.net","probes":{}},"probed_at":"2026-12-06T04:50:00.123456789+09:00","first_seen":"0001-01-01T00:00:00Z"}}') === [], 'old format reads as empty');
try {
    StoreFile::read('{"schema":2,"hosts":{}}');
    check(false, 'schema 2 refused');
} catch (RuntimeException) {
    check(true, 'schema 2 refused');
}
$go = Record::fromArray(json_decode('{"host":"a.example","status":"ok","probes":{},"checked_at":"2026-12-06T04:50:00.123456789+09:00"}', false));
check(Time::format($go->server->checkedAt) === '2026-12-05T19:50:00Z', 'reads RFC 3339 with an offset and nanoseconds as UTC');

echo $failures === 0 ? "ok  $count checks\n" : "FAIL  $failures of $count checks\n";
exit($failures === 0 ? 0 : 1);
