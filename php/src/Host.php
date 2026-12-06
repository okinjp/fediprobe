<?php

declare(strict_types=1);

namespace Fediprobe;

final class Host
{
    /** Non-public ranges, as in spec/addresses.json. */
    public const BLOCKED = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
        '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
        '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
        '::/128', '::1/128', '64:ff9b::/96', '100::/64', '2001:db8::/32', 'fc00::/7', 'fe80::/10', 'ff00::/8',
    ];

    /**
     * Turns "Host", "https://host/", "@user@host" or "user@host" into a bare
     * lower-case host[:port].
     *
     * @throws \InvalidArgumentException
     */
    public static function normalize(string $in): string
    {
        $s = ltrim(trim($in), '@');
        if (!str_contains($s, '/') && ($i = strrpos($s, '@')) !== false) {
            $s = substr($s, $i + 1);
        }
        if (!str_contains($s, '://')) {
            $s = 'https://' . $s;
        }
        $u = parse_url($s);
        $path = $u['path'] ?? '';
        if (
            $u === false || !in_array(strtolower($u['scheme'] ?? ''), ['http', 'https'], true)
            || ($u['host'] ?? '') === '' || isset($u['user']) || isset($u['pass'])
            || ($path !== '' && $path !== '/') || isset($u['query']) || str_contains($s, '#')
            || preg_match('/[\s\x00-\x1f\x7f]/', $s)
        ) {
            throw new \InvalidArgumentException(sprintf('fediprobe: not a host: "%s"', $in));
        }
        try {
            return self::canonical($u['host'], isset($u['port']) ? (string) $u['port'] : '');
        } catch (\InvalidArgumentException) {
            throw new \InvalidArgumentException(sprintf('fediprobe: not a host: "%s"', $in));
        }
    }

    /**
     * One cache key per server (SPEC.md section 1): lower case, no trailing
     * dot, no :443, non-ASCII labels as Punycode (RFC 3492, "xn--"). No UTS 46
     * mapping or normalization, so every implementation gives the same key.
     *
     * @throws \InvalidArgumentException
     */
    public static function canonical(string $host, string $port): string
    {
        if ($port === '443') {
            $port = '';
        }
        if (str_starts_with($host, '[')) {
            $host = strtolower($host);
        } else {
            $host = str_ends_with($host, '.') ? substr($host, 0, -1) : $host;
            if ($host === '') {
                throw new \InvalidArgumentException('bad host');
            }
            $labels = explode('.', $host);
            foreach ($labels as $i => $l) {
                $l = mb_strtolower($l, 'UTF-8');
                if ($l === '') {
                    throw new \InvalidArgumentException('empty label');
                }
                if (preg_match('/[^\x00-\x7f]/', $l)) {
                    $l = 'xn--' . self::punycode($l);
                }
                if (strlen($l) > 63 || strpbrk($l, " \t\r\n\0\x7f/\\@:?#%[]") !== false) {
                    throw new \InvalidArgumentException('bad label');
                }
                $labels[$i] = $l;
            }
            $host = implode('.', $labels);
        }
        return $port !== '' ? $host . ':' . $port : $host;
    }

    /** RFC 3492 section 6.3, one label. */
    private static function punycode(string $label): string
    {
        if (!mb_check_encoding($label, 'UTF-8')) {
            throw new \InvalidArgumentException('bad label');
        }
        $cps = array_map('mb_ord', mb_str_split($label, 1, 'UTF-8'));
        $out = '';
        foreach ($cps as $c) {
            if ($c < 0x80) {
                $out .= chr($c);
            } elseif ($c < 0xa0 || ($c >= 0xd800 && $c <= 0xdfff)) {
                throw new \InvalidArgumentException('bad label');
            }
        }
        $b = $h = strlen($out);
        if ($b > 0) {
            $out .= '-';
        }
        $n = 128;
        $delta = 0;
        $bias = 72;
        $digit = static fn (int $d): string => chr($d < 26 ? ord('a') + $d : ord('0') + $d - 26);
        $adapt = static function (int $delta, int $num, bool $first): int {
            $delta = $first ? intdiv($delta, 700) : intdiv($delta, 2);
            $delta += intdiv($delta, $num);
            $k = 0;
            while ($delta > intdiv(35 * 26, 2)) {
                $delta = intdiv($delta, 35);
                $k += 36;
            }
            return $k + intdiv(36 * $delta, $delta + 38);
        };
        $total = count($cps);
        while ($h < $total) {
            $m = PHP_INT_MAX;
            foreach ($cps as $c) {
                if ($c >= $n && $c < $m) {
                    $m = $c;
                }
            }
            $delta += ($m - $n) * ($h + 1);
            $n = $m;
            foreach ($cps as $c) {
                if ($c < $n) {
                    $delta++;
                }
                if ($c === $n) {
                    $q = $delta;
                    for ($k = 36; ; $k += 36) {
                        $t = max(1, min(26, $k - $bias));
                        if ($q < $t) {
                            break;
                        }
                        $out .= $digit($t + ($q - $t) % (36 - $t));
                        $q = intdiv($q - $t, 36 - $t);
                    }
                    $out .= $digit($q);
                    $bias = $adapt($delta, $h + 1, $h === $b);
                    $delta = 0;
                    $h++;
                }
            }
            $delta++;
            $n++;
        }
        return $out;
    }

    /** Whether $ip may be contacted. An IPv4-mapped IPv6 address is judged as IPv4. */
    public static function isPublic(string $ip): bool
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return false;
        }
        if (strlen($bin) === 16 && str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff")) {
            $bin = substr($bin, 12);
        }
        foreach (self::BLOCKED as $cidr) {
            [$net, $bits] = explode('/', $cidr);
            $n = inet_pton($net);
            if (strlen($n) === strlen($bin) && self::inPrefix($bin, $n, (int) $bits)) {
                return false;
            }
        }
        return true;
    }

    private static function inPrefix(string $a, string $net, int $bits): bool
    {
        $full = intdiv($bits, 8);
        if (substr($a, 0, $full) !== substr($net, 0, $full)) {
            return false;
        }
        $rest = $bits % 8;
        if ($rest === 0) {
            return true;
        }
        $mask = (0xff << (8 - $rest)) & 0xff;
        return (ord($a[$full]) & $mask) === (ord($net[$full]) & $mask);
    }
}
