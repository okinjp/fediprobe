<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Runs the probes of spec/SPEC.md against one host, one request at a time,
 * stopping as soon as the answer is known.
 */
final class Prober
{
    private const BODY_LIMIT = 256 << 10;
    private const NODEINFO_REL = 'http://nodeinfo.diaspora.software/ns/schema/2.';

    private string $host = '';
    private bool $stopped = false;
    private bool $refused = false;

    public function __construct(
        private readonly Transport $transport,
        private readonly string $userAgent = '',
        private readonly string $scheme = 'https',
    ) {
    }

    /** $host must already be normalized (Host::normalize). */
    public function probe(string $host, bool $nodeInfo = false): Caps
    {
        $this->host = $host;
        $this->stopped = $this->refused = false;
        $c = new Caps($host);
        $step = function (string $name, callable $f) use ($c): string {
            if ($this->stopped) {
                return '';
            }
            return $c->probes[$name] = $f();
        };
        $meta = function () use ($step, $c): void {
            $step(Caps::PROBE_OAUTH_META, function () use ($c): string {
                [$v, $pkce] = $this->oauthMeta();
                $c->oauthMetadata = $v === Caps::YES;
                $c->pkce = $pkce;
                return $v;
            });
        };

        if ($step(Caps::PROBE_MISSKEY_HTL, fn () => $this->misskeyHTL()) === Caps::YES) {
            if ($step(Caps::PROBE_MIAUTH, fn () => $this->miauth()) !== Caps::YES) {
                $meta();
            }
        } elseif ($step(Caps::PROBE_MASTODON_HTL, fn () => $this->mastodonHTL()) === Caps::YES) {
            $meta();
        }
        if ($nodeInfo) {
            $step(Caps::PROBE_NODEINFO, function () use ($c): string {
                [$v, $name, $ver] = $this->nodeInfo();
                $c->software = $name;
                $c->version = $ver;
                return $v;
            });
        }
        self::decide($c);
        if ($this->refused) {
            $c->nonPublic = true;
            $c->undetermined = false;
        } elseif ($this->stopped && $c->auth === '') {
            $c->undetermined = true;
        }
        return $c;
    }

    /** Picks the API and the sign-in method from the probe outcomes. */
    public static function decide(Caps $c): void
    {
        $p = $c->probes;
        if (($p[Caps::PROBE_MISSKEY_HTL] ?? '') === Caps::YES) {
            $c->api = Caps::API_MISSKEY;
            if (($p[Caps::PROBE_MIAUTH] ?? '') === Caps::YES) {
                $c->auth = Caps::AUTH_MIAUTH;
            } elseif ($c->oauthMetadata && $c->pkce) {
                $c->auth = Caps::AUTH_MISSKEY_OAUTH2; // PKCE is mandatory there
            } else {
                $c->undetermined = ($p[Caps::PROBE_MIAUTH] ?? '') === Caps::UNKNOWN
                    || ($p[Caps::PROBE_OAUTH_META] ?? '') === Caps::UNKNOWN;
            }
        } elseif (($p[Caps::PROBE_MASTODON_HTL] ?? '') === Caps::YES) {
            $c->api = Caps::API_MASTODON;
            $c->auth = Caps::AUTH_MASTODON_OAUTH; // registration at the first sign-in confirms it
        } else {
            $c->undetermined = ($p[Caps::PROBE_MISSKEY_HTL] ?? '') === Caps::UNKNOWN
                || ($p[Caps::PROBE_MASTODON_HTL] ?? '') === Caps::UNKNOWN;
        }
    }

    // ---- probes ----

    private function miauth(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40); // UUID v4
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        $h = bin2hex($b);
        $id = substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20);
        [$st, $v, $out] = $this->request('POST', '/api/miauth/' . $id . '/check', '{}');
        if ($out !== '') {
            return $out;
        }
        return $st === 200 && $v instanceof \stdClass && is_bool($v->ok ?? null) ? Caps::YES : Caps::NO;
    }

    private function misskeyHTL(): string
    {
        [$st, $v, $out] = $this->request('POST', '/api/notes/timeline', '{"limit":1}');
        if ($out !== '') {
            return $out;
        }
        if ($st === 200) {
            return is_array($v) ? Caps::YES : Caps::NO;
        }
        return self::misskeyError($v) ? Caps::YES : Caps::NO;
    }

    private function mastodonHTL(): string
    {
        [$st, $v, $out] = $this->request('GET', '/api/v1/timelines/home', null);
        if ($out !== '') {
            return $out;
        }
        if (in_array($st, [401, 403, 422], true) && self::mastodonError($v)) {
            return Caps::YES;
        }
        return $st === 200 && is_array($v) ? Caps::YES : Caps::NO;
    }

    /** @return array{string,bool} */
    private function oauthMeta(): array
    {
        [$st, $v, $out] = $this->request('GET', '/.well-known/oauth-authorization-server', null);
        if ($out !== '') {
            return [$out, false];
        }
        if (
            $st !== 200 || !$v instanceof \stdClass
            || !self::nonEmptyString($v->authorization_endpoint ?? null)
            || !self::nonEmptyString($v->token_endpoint ?? null)
        ) {
            return [Caps::NO, false];
        }
        $methods = $v->code_challenge_methods_supported ?? [];
        return [Caps::YES, is_array($methods) && in_array('S256', $methods, true)];
    }

    /** @return array{string,string,string} */
    private function nodeInfo(): array
    {
        [$st, $v, $out] = $this->request('GET', '/.well-known/nodeinfo', null);
        if ($out !== '') {
            return [$out, '', ''];
        }
        if ($st !== 200 || !$v instanceof \stdClass || !is_array($v->links ?? null)) {
            return [Caps::NO, '', ''];
        }
        $best = '';
        $bestRel = '';
        foreach ($v->links as $l) {
            $rel = $l instanceof \stdClass && is_string($l->rel ?? null) ? $l->rel : '';
            $href = $l instanceof \stdClass && is_string($l->href ?? null) ? $l->href : '';
            if (str_starts_with($rel, self::NODEINFO_REL) && strcmp($rel, $bestRel) > 0) {
                [$best, $bestRel] = [$href, $rel];
            }
        }
        $u = $best === '' ? false : parse_url($best);
        if ($u === false || !isset($u['host'])) {
            return [Caps::NO, '', ''];
        }
        $h = $u['host'] . (isset($u['port']) ? ':' . $u['port'] : '');
        if (strcasecmp($h, $this->host) !== 0) {
            return [Caps::NO, '', '']; // only the host itself is fetched
        }
        $path = ($u['path'] ?? '') . (isset($u['query']) ? '?' . $u['query'] : '');
        if ($path === '' || $path[0] !== '/') {
            return [Caps::NO, '', ''];
        }
        [$st, $v, $out] = $this->request('GET', $path, null);
        if ($out !== '') {
            return [$out, '', ''];
        }
        $sw = $v instanceof \stdClass ? ($v->software ?? null) : null;
        $name = $sw instanceof \stdClass && is_string($sw->name ?? null) ? $sw->name : '';
        $ver = $sw instanceof \stdClass && is_string($sw->version ?? null) ? $sw->version : '';
        if ($st !== 200 || $name === '') {
            return [Caps::NO, '', ''];
        }
        return [Caps::YES, mb_substr($name, 0, 100), mb_substr($ver, 0, 100)];
    }

    /**
     * Sends one request (SPEC.md section 3). $out is '' when a JSON body came
     * back with a status worth reading (then $value is the decoded body);
     * otherwise it is the outcome itself.
     *
     * @return array{int,mixed,string}
     */
    private function request(string $method, string $path, ?string $jsonBody): array
    {
        $headers = ['Accept' => 'application/json'];
        if ($jsonBody !== null) {
            $headers['Content-Type'] = 'application/json';
        }
        if ($this->userAgent !== '') {
            $headers['User-Agent'] = $this->userAgent;
        }
        try {
            $r = $this->transport->send($method, $this->scheme . '://' . $this->host . $path, $jsonBody, $headers);
        } catch (BlockedAddress) {
            $this->stopped = $this->refused = true;
            return [0, null, Caps::REFUSED];
        } catch (NetworkError) {
            $this->stopped = true;
            return [0, null, Caps::UNKNOWN];
        }
        $st = $r->status;
        if (in_array($st, [404, 405, 410, 501], true)) {
            return [$st, null, Caps::NO];
        }
        if ($st === 429 || $st >= 500) {
            $this->stopped = true;
            return [$st, null, Caps::UNKNOWN];
        }
        if ($st >= 300 && $st < 400) {
            return [$st, null, Caps::NO]; // redirects are not followed
        }
        $body = substr($r->body, 0, self::BODY_LIMIT);
        $value = null;
        $ok = self::isJSON($r->contentType);
        if ($ok) {
            try {
                $value = json_decode($body, false, 512, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                $ok = false;
            }
        }
        if (!$ok) {
            // a WAF or challenge page in front, or an SPA's 200 HTML for any path
            return [$st, null, $st === 401 || $st === 403 ? Caps::UNKNOWN : Caps::NO];
        }
        return [$st, $value, ''];
    }

    private static function isJSON(string $ct): bool
    {
        $mt = strtolower(trim(explode(';', $ct, 2)[0]));
        return $mt === 'application/json' || (str_ends_with($mt, '+json') && str_contains($mt, '/'));
    }

    private static function misskeyError(mixed $v): bool
    {
        $e = $v instanceof \stdClass ? ($v->error ?? null) : null;
        return $e instanceof \stdClass && self::nonEmptyString($e->code ?? null);
    }

    private static function mastodonError(mixed $v): bool
    {
        return $v instanceof \stdClass && self::nonEmptyString($v->error ?? null);
    }

    private static function nonEmptyString(mixed $v): bool
    {
        return is_string($v) && $v !== '';
    }
}
