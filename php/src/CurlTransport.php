<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Transport over ext-curl: resolves the host itself, refuses non-public
 * addresses (unless $allowPrivate) and pins curl to the addresses it checked
 * (no second lookup), follows no redirects, uses no proxy, and reads at most
 * 256 KiB.
 */
final class CurlTransport implements Transport
{
    private const BODY_LIMIT = 256 << 10;

    /** @var \Closure(string):bool */
    private \Closure $allow;

    /**
     * @param float $timeout seconds, per request
     * @param (callable(string):bool)|null $allowAddress default Host::isPublic; tests only
     * @param bool $allowPrivate connect to loopback, private and other non-public addresses too
     *                           (spec section 2: a server on the LAN, tests). Default: refused.
     */
    public function __construct(private readonly float $timeout = 10.0, ?callable $allowAddress = null, bool $allowPrivate = false)
    {
        $this->allow = $allowPrivate ? fn (string $ip): bool => true : \Closure::fromCallable($allowAddress ?? [Host::class, 'isPublic']);
    }

    public function send(string $method, string $url, ?string $body, array $headers): Response
    {
        $u = parse_url($url);
        if ($u === false || !isset($u['host'], $u['scheme'])) {
            throw new NetworkError('bad url: ' . $url);
        }
        $name = trim($u['host'], '[]');
        $port = $u['port'] ?? ($u['scheme'] === 'http' ? 80 : 443);
        $addrs = array_values(array_filter($this->resolve($name), $this->allow));
        if ($addrs === []) {
            throw new NonPublic('fediprobe: non-public address: ' . $name);
        }
        $pin = array_map(fn (string $a) => str_contains($a, ':') ? '[' . $a . ']' : $a, $addrs);

        $buf = '';
        $truncated = false;
        $ct = '';
        $rh = [];
        $h = [];
        foreach ($headers as $k => $v) {
            $h[] = $k . ': ' . $v;
        }
        $h[] = 'Expect:';
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL => $url,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $h,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROXY => '',
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
            CURLOPT_RESOLVE => [$name . ':' . $port . ':' . implode(',', $pin)],
            CURLOPT_CONNECTTIMEOUT_MS => (int) ($this->timeout * 1000),
            CURLOPT_TIMEOUT_MS => (int) ($this->timeout * 1000),
            CURLOPT_COOKIEFILE => '',
            CURLOPT_HEADERFUNCTION => function ($ch, string $line) use (&$ct, &$rh): int {
                $i = strpos($line, ':');
                if ($i !== false) {
                    $k = strtolower(trim(substr($line, 0, $i)));
                    $v = trim(substr($line, $i + 1));
                    $rh[$k][] = $v;
                    if ($k === 'content-type') {
                        $ct = $v;
                    }
                } elseif (str_starts_with($line, 'HTTP/')) {
                    $rh = []; // a new response (e.g. after 100 Continue)
                    $ct = '';
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => function ($ch, string $data) use (&$buf, &$truncated): int {
                $buf .= $data;
                if (strlen($buf) > self::BODY_LIMIT) {
                    $buf = substr($buf, 0, self::BODY_LIMIT);
                    $truncated = true;
                    return 0; // stop reading
                }
                return strlen($data);
            },
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        if ($ok === false && !($truncated && $status > 0)) {
            throw new NetworkError($err !== '' ? $err : 'request failed');
        }
        return new Response($status, $ct, $buf, $rh);
    }

    /** @return list<string> */
    private function resolve(string $name): array
    {
        if (filter_var($name, FILTER_VALIDATE_IP) !== false) {
            return [$name];
        }
        // Both families, as the Go resolver returns them: a dual-stack host
        // must not lose its IPv6 addresses just because IPv4 answered.
        // System resolver first for IPv4: it consults /etc/hosts, so names
        // defined there (localhost in the tests) resolve at once.
        // dns_get_record queries DNS directly and ignores /etc/hosts, so the
        // same names cost a DNS timeout (measured 5 s per request on this
        // VM); names in /etc/hosts therefore take both families from there
        // and are not asked of DNS, as getaddrinfo stops at the files entry.
        $hosts = self::hostsFileAddresses($name);
        if ($hosts !== []) {
            return $hosts;
        }
        $out = @gethostbynamel($name) ?: [];
        $recs = @dns_get_record($name, DNS_AAAA);
        foreach ($recs ?: [] as $r) {
            if (isset($r['ipv6'])) {
                $out[] = $r['ipv6'];
            }
        }
        if ($out === []) {
            throw new NetworkError('cannot resolve ' . $name);
        }
        return array_values(array_unique($out));
    }

    /**
     * The addresses /etc/hosts gives $name (both families), or [] when the
     * name is not in it. $contents is for tests; null reads the file.
     *
     * @return list<string>
     */
    private static function hostsFileAddresses(string $name, ?string $contents = null): array
    {
        $contents ??= @file_get_contents('/etc/hosts');
        if ($contents === false) {
            return [];
        }
        $out = [];
        foreach (preg_split('/\R/', $contents) ?: [] as $line) {
            $line = trim(explode('#', $line, 2)[0]);
            if ($line === '') {
                continue;
            }
            $parts = preg_split('/\s+/', $line) ?: [];
            $addr = array_shift($parts);
            if ($addr === null || filter_var($addr, FILTER_VALIDATE_IP) === false) {
                continue;
            }
            foreach ($parts as $alias) {
                if (strcasecmp($alias, $name) === 0) {
                    $out[] = $addr;
                    break;
                }
            }
        }
        return array_values(array_unique($out));
    }

}
