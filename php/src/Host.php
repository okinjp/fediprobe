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
        $host = strtolower($u['host']);
        return isset($u['port']) ? $host . ':' . $u['port'] : $host;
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
