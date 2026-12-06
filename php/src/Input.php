<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * A user-typed Fediverse identifier interpreted by Input::parse: a bare
 * host, an acct (@user@host), a profile URL, or any other URL on a
 * server. The optional front door to Resolver, whose own input stays
 * host-only (spec/SPEC.md section 1); parsing only interprets the
 * string, it never looks anything up.
 */
final class Input
{
    public function __construct(
        public readonly string $host,     // normalized host[:port] (lower-case)
        public readonly string $username, // as typed, when named; else ''
        public readonly string $kind,     // 'host' | 'acct' | 'profile-url' | 'url'
        public readonly string $scheme,   // 'https' | 'http' | '' when none was typed
    ) {
    }

    /**
     * Interprets $s as a host, an acct, or a URL (with or without a
     * scheme) and extracts the server host and, when present, the
     * username. A profile URL of a remote account
     * (https://host/@user@remote) yields the remote host. http input is
     * not rejected: $scheme reports it and the caller decides.
     *
     * @throws \InvalidArgumentException
     */
    public static function parse(string $s): self
    {
        $t = trim($s);
        if ($t === '' || preg_match('/[\s\x00-\x1f\x7f]/', $t)) {
            throw new \InvalidArgumentException(sprintf('fediprobe: not an input: "%s"', $s));
        }
        if (str_contains($t, '://') || str_contains($t, '/')) {
            return self::parseUrl($t, $s);
        }
        if (str_contains($t, '@')) {
            return self::parseAcct($t, $s);
        }
        return new self(Host::normalize($t), '', 'host', '');
    }

    private static function parseAcct(string $t, string $orig): self
    {
        $rest = str_starts_with($t, '@') ? substr($t, 1) : $t;
        $i = strrpos($rest, '@');
        if ($i === false || $i <= 0) {
            throw new \InvalidArgumentException(sprintf('fediprobe: not an acct: "%s"', $orig));
        }
        $user = substr($rest, 0, $i);
        if (!self::validUsername($user)) {
            throw new \InvalidArgumentException(sprintf('fediprobe: not an acct: "%s"', $orig));
        }
        return new self(Host::normalize(substr($rest, $i + 1)), $user, 'acct', '');
    }

    private static function parseUrl(string $t, string $orig): self
    {
        $scheme = '';
        $raw = $t;
        if (($i = strpos($t, '://')) !== false) {
            $scheme = strtolower(substr($t, 0, $i));
            if ($scheme !== 'https' && $scheme !== 'http') {
                throw new \InvalidArgumentException(sprintf('fediprobe: not an input: "%s"', $orig));
            }
        } else {
            $raw = 'https://' . $t;
        }
        if (preg_match('/%(?![0-9a-fA-F]{2})/', $raw)) {
            throw new \InvalidArgumentException(sprintf('fediprobe: not an input: "%s"', $orig));
        }
        $u = parse_url($raw);
        if ($u === false || ($u['host'] ?? '') === '' || isset($u['user']) || isset($u['pass'])) {
            throw new \InvalidArgumentException(sprintf('fediprobe: not an input: "%s"', $orig));
        }
        try {
            $host = Host::canonical($u['host'], isset($u['port']) ? (string) $u['port'] : '');
        } catch (\InvalidArgumentException) {
            throw new \InvalidArgumentException(sprintf('fediprobe: not an input: "%s"', $orig));
        }
        $trimmed = trim($u['path'] ?? '', '/');
        if ($trimmed === '') {
            return new self($host, '', 'url', $scheme);
        }
        $segs = array_map('rawurldecode', explode('/', $trimmed));
        $profile = function (string $host, string $user, int $exact) use ($scheme, $segs, $orig): self {
            if (!self::validUsername($user)) {
                throw new \InvalidArgumentException(sprintf('fediprobe: not an input: "%s"', $orig));
            }
            return new self($host, $user, count($segs) === $exact ? 'profile-url' : 'url', $scheme);
        };
        if (str_starts_with($segs[0], '@')) {
            $rest = substr($segs[0], 1);
            if (($i = strrpos($rest, '@')) !== false) {
                $host = Host::normalize(substr($rest, $i + 1));
                return $profile($host, substr($rest, 0, $i), 1);
            }
            return $profile($host, $rest, 1);
        }
        if (in_array($segs[0], ['users', 'profile', 'u'], true) && count($segs) >= 2) {
            return $profile($host, $segs[1], 2);
        }
        return new self($host, '', 'url', $scheme);
    }

    /** Deliberately loose: no existence or per-implementation charset check. */
    private static function validUsername(string $u): bool
    {
        return $u !== '' && $u !== '.' && $u !== '..' && !preg_match('/[@\/\\\\:\s\x00-\x1f\x7f]/', $u);
    }
}
