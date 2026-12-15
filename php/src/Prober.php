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
    private const HOME_LIMIT = 64 << 10;
    private const NODEINFO_REL = 'http://nodeinfo.diaspora.software/ns/schema/2.';

    // the run in progress
    private string $host = '';
    private bool $stopped = false;
    private bool $refused = false;
    private string $lastReason = '';
    private string $reason = '';
    private string $redirectTo = '';
    /** the Mastodon side of a Misskey host is being asked (secondary) */
    private bool $secondary = false;
    private \DateTimeImmutable $now;

    /** @var \Closure():\DateTimeImmutable */
    private \Closure $clock;

    /**
     * @param Transport $transport e.g. CurlTransport (allowPrivate there lets the probe reach non-public addresses)
     * @param (callable():\DateTimeImmutable)|null $now the clock
     */
    public function __construct(
        private readonly Transport $transport,
        private readonly string $userAgent = '',
        private readonly string $scheme = 'https',
        ?callable $now = null,
    ) {
        $this->clock = \Closure::fromCallable($now ?? fn () => new \DateTimeImmutable());
        $this->now = Time::utc(($this->clock)());
    }

    /**
     * Probes $host (already normalized, Host::normalize) and decides API and
     * sign-in; NodeInfo is read last when $nodeInfo. $alsoMastodon: once a
     * Misskey host's sign-in is found, also probe its Mastodon API and record
     * it as the secondary (spec section 5). $noIndieAuth skips the IndieAuth
     * home page check of a host answering neither API; the probes then have
     * no indieauth entry.
     *
     * @throws NonPublic the host has no address that may be contacted
     */
    public function probe(string $host, bool $nodeInfo = false, bool $alsoMastodon = false, bool $noIndieAuth = false): Server
    {
        return $this->probeRecord($host, null, $nodeInfo, new Policy(), Time::utc(($this->clock)()), $alsoMastodon, $noIndieAuth)->server;
    }

    /**
     * Asks $s->host for its features through $s->api (two requests, plus
     * /api/v1/instance for a Mastodon host that has declared emoji
     * reactions nowhere yet; none for a host without a known API) and
     * returns a copy of $s with them. For a Mastodon host it reads
     * /api/v2/instance, which also fills the info's mastodon_version /
     * api_versions and can raise the stage. Emoji reaction declarations
     * already in $s->info (NodeInfo metadata) are read without a request.
     *
     * @throws NonPublic
     */
    public function features(Server $s, ?\DateTimeImmutable $now = null): Server
    {
        $s = $s->copy();
        $this->begin($s->host, $now ?? Time::utc(($this->clock)()));
        $f = new Features(Server::NO, '', Server::NO, Server::NO, [], $this->now);
        $emoji = function (string $method, string $path) use ($f): void {
            $r = $this->request($method, $path, ['body' => $method === 'POST' ? '{}' : null, 'limit' => -1]);
            if ($r['out'] === Server::UNKNOWN) {
                $f->customEmoji = Server::UNKNOWN;
            } elseif ($r['out'] === '' && $r['st'] === 200) {
                $f->customEmoji = Server::YES;
                $f->customEmojiEndpoint = "$method $path";
            }
        };
        if ($s->api === Server::API_MISSKEY) {
            $f->search = Server::UNKNOWN;
            $f->emojiReaction = Server::YES;
            $f->emojiReactionSources = ['misskey_api', ...self::nodeInfoReactionSources($s->info)];
            $emoji('POST', '/api/emojis');
            if (!$this->stopped) {
                $r = $this->request('POST', '/api/meta', ['body' => '{}']);
                $pol = $r['out'] === '' && $r['st'] === 200 ? Json::arr(Json::arr($r['v'])['policies'] ?? null) : null;
                if (is_bool($pol['canSearchNotes'] ?? null)) {
                    $f->search = $pol['canSearchNotes'] ? Server::YES : Server::NO;
                }
            }
        } elseif ($s->api === Server::API_MASTODON) {
            $f->search = Server::UNKNOWN;
            $f->emojiReaction = Server::UNKNOWN;
            $f->emojiReactionSources = self::nodeInfoReactionSources($s->info);
            $emoji('GET', '/api/v1/custom_emojis');
            if (!$this->stopped) {
                [$v, $v2] = $this->v2Instance();
                if ($v === Server::YES) {
                    $f->search = $v2['search'];
                    $f->emojiReactionSources = [...$f->emojiReactionSources, ...$v2['reaction']];
                    $s->info = self::addV2($s->info, $v2);
                    if ($v2['apiVersion'] > 0) {
                        $s->mastodonApiVersion = $v2['apiVersion'];
                    }
                    if ($s->mastodonStage === Server::STAGE_V1) {
                        $s->mastodonStage = Server::STAGE_V2;
                    } elseif ($s->mastodonStage === Server::STAGE_METADATA && $v2['apiVersion'] > 0) {
                        $s->mastodonStage = Server::STAGE_API_VERSIONS;
                    }
                }
            }
            // Some hosts declare emoji reactions only in /api/v1/instance
            // (their v2 instance is missing or silent). Ask it once, and
            // only while no declaration has been seen anywhere.
            if (!$this->stopped && $f->emojiReactionSources === []) {
                $f->emojiReactionSources = $this->v1InstanceReaction();
            }
            if ($f->emojiReactionSources !== []) {
                $f->emojiReaction = Server::YES;
            }
        }
        if ($this->refused) {
            throw new NonPublic('fediprobe: non-public address: ' . $s->host);
        }
        $s->features = $f;
        return $s;
    }

    /**
     * Asks WebFinger which server hosts the account $user@$domain (spec
     * section 1): a domain may delegate to another host (Mastodon's
     * LOCAL_DOMAIN and WEB_DOMAIN). A separate step from Resolver::resolve,
     * for an acct input; the returned host (normalized) is what to resolve.
     * Requests go under the limits of spec section 2; a redirect to an https
     * URL is followed once. Nothing is cached.
     *
     * @throws \InvalidArgumentException an invalid user or domain
     * @throws NonPublic|AccountHostUnknown|AccountHostTemporary
     */
    public function lookupAccountHost(string $user, string $domain): string
    {
        $dom = Host::normalize($domain);
        if ($user === '' || preg_match('#[@/?\#\s]#u', $user)) {
            throw new \InvalidArgumentException('fediprobe: not a user name: ' . $user);
        }
        $this->begin($dom, Time::utc(($this->clock)()));
        $o = ['accept' => 'application/jrd+json, application/json'];
        $user = preg_replace_callback('/[^A-Za-z0-9._~-]/', fn ($m) => sprintf('%%%02X', ord($m[0])), $user);
        $r = $this->request('GET', '/.well-known/webfinger?resource=acct:' . $user . '@' . $dom, $o);
        if ($this->refused) {
            throw new NonPublic('fediprobe: non-public address: ' . $dom);
        }
        if ($r['st'] >= 300 && $r['st'] < 400 && !$this->stopped) {
            $loc = $r['h']('location');
            if (!self::isHTTPS($loc)) {
                throw new AccountHostUnknown('fediprobe: account host not known: redirect to ' . $loc);
            }
            $hash = strpos($loc, '#');
            $r = $this->request('GET', $hash === false ? $loc : substr($loc, 0, $hash), $o + ['other' => true]);
            if ($r['refused']) {
                throw new NonPublic('fediprobe: non-public address: ' . $loc);
            }
            if ($r['st'] >= 300 && $r['st'] < 400 && !$this->stopped) {
                throw new AccountHostUnknown('fediprobe: account host not known: a second redirect');
            }
        }
        if ($this->stopped) {
            throw new AccountHostTemporary($this->lastReason);
        }
        if ($r['out'] !== '' || $r['st'] !== 200) {
            throw new AccountHostUnknown('fediprobe: account host not known: status ' . $r['st']);
        }
        $links = Json::arr($r['v'])['links'] ?? null;
        foreach (is_array($links) && array_is_list($links) ? $links : [] as $l) {
            $l = Json::arr($l);
            if (Json::str($l['rel'] ?? null) !== 'self' || !self::activityType(Json::str($l['type'] ?? null))) {
                continue;
            }
            $h = OAuthServer::httpsHost(Json::str($l['href'] ?? null));
            if ($h !== null) {
                return $h;
            }
        }
        throw new AccountHostUnknown('fediprobe: account host not known: no https self link');
    }

    /** application/activity+json, or application/ld+json with the ActivityStreams profile. */
    private static function activityType(string $t): bool
    {
        $parts = explode(';', $t);
        $mt = self::mediaType($t);
        if ($mt === 'application/activity+json') {
            return true;
        }
        if ($mt !== 'application/ld+json') {
            return false;
        }
        foreach (array_slice($parts, 1) as $p) {
            $kv = explode('=', $p, 2);
            if (count($kv) === 2 && strtolower(trim($kv[0])) === 'profile') {
                $v = trim($kv[1]);
                if (strlen($v) >= 2 && $v[0] === '"' && $v[-1] === '"') {
                    $v = substr($v, 1, -1);
                }
                return $v === 'https://www.w3.org/ns/activitystreams';
            }
        }
        return false;
    }

    /**
     * @internal Runs the decision probes (and NodeInfo when $withNI) and builds
     * the next record from $prev. Resolver's part.
     * @throws NonPublic
     */
    public function probeRecord(string $host, ?Record $prev, bool $withNI, Policy $pol, \DateTimeImmutable $now, bool $alsoMastodon = false, bool $noIndieAuth = false): Record
    {
        $this->begin($host, $now);
        $s = new Server($host);
        $s->checkedAt = $this->now;
        $meta = $v2 = $ia = null;
        if ($this->step($s, Server::PROBE_MISSKEY_HTL, fn () => $this->misskeyHTL()) === Server::YES) {
            if ($this->step($s, Server::PROBE_MIAUTH, fn () => $this->miauth()) !== Server::YES) {
                $this->metaStep($s, $meta);
            }
            [$signIn, , $open] = self::misskeySignIn($host, $s->probes, $meta);
            if ($this->stopped || $open) {
                // undetermined: the Mastodon side is not asked
            } elseif ($signIn === []) {
                $this->mastodonSide($s, $meta, $v2); // no usable sign-in: the Mastodon API may offer one
            } elseif ($alsoMastodon) {
                $this->secondary = true;
                $this->mastodonSide($s, $meta, $v2);
            }
        } elseif ($this->step($s, Server::PROBE_MASTODON_HTL, fn () => $this->mastodonHTL()) === Server::YES) {
            $this->mastodonRest($s, $meta, $v2);
        } elseif (!$noIndieAuth) {
            $this->step($s, Server::PROBE_INDIEAUTH, function () use (&$ia): string {
                [$v, $ia] = $this->indieAuth();
                return $v;
            });
        }
        // A back-off on the secondary side leaves the decision as it is: no
        // secondary is recorded, and its probes show why.
        $undetermined = self::decide($s, $meta, $v2, $ia, $this->secondary && $this->stopped);
        // A back-off during the decision probes leaves the answer open, even when
        // an API was found. NodeInfo is not part of the decision.
        $undetermined = $undetermined || ($this->stopped && !$this->secondary);

        $rec = new Record($s, $this->now);
        if ($prev !== null) {
            $rec->firstSeen = $prev->firstSeen ?? $this->now;
            $rec->nodeInfo = clone $prev->nodeInfo;
            if ($prev->server->info !== null) {
                $s->info = $prev->server->info->nodeInfoPart();
            }
            if (!$withNI && isset($prev->server->probes[Server::PROBE_NODEINFO])) {
                $s->probes[Server::PROBE_NODEINFO] = $prev->server->probes[Server::PROBE_NODEINFO];
            }
        }
        if ($v2 !== null) {
            $s->info = self::addV2($s->info, $v2);
        }
        if ($withNI && !$this->stopped) {
            $this->nodeInfo($rec, $prev, $pol);
        }
        if ($this->refused) {
            throw new NonPublic('fediprobe: non-public address: ' . $host);
        }
        $s->redirectTo = $this->redirectTo;
        $s->status = Server::STATUS_OK;
        if ($undetermined) {
            $s->status = Server::STATUS_UNDETERMINED;
            $s->reason = $this->reason;
        }
        if ($s->info !== null && $s->info->isEmpty()) {
            $s->info = null;
        }
        return $rec;
    }

    /**
     * @internal Checks NodeInfo only (Resolver's part, when only NodeInfo is
     * due). Returns whether the software name or version changed.
     * @throws NonPublic
     */
    public function refreshNodeInfo(Record $next, Record $prev, Policy $pol, \DateTimeImmutable $now): bool
    {
        $this->begin($next->server->host, $now);
        $changed = $this->nodeInfo($next, $prev, $pol);
        if ($this->refused) {
            throw new NonPublic('fediprobe: non-public address: ' . $next->server->host);
        }
        return $changed;
    }

    /**
     * @internal Probes the Mastodon side of a recorded Misskey host with a
     * sign-in into $rec (Resolver's alsoMastodon, spec section 8), without
     * probing the Misskey side again. The OAuth metadata is read again when
     * the Mastodon timeline answers, also for a misskey-oauth2 record.
     * @throws NonPublic
     */
    public function addSecondary(Record $rec, \DateTimeImmutable $now): void
    {
        $s = $rec->server;
        $this->begin($s->host, $now);
        $this->secondary = true;
        // The metadata is read again when the Mastodon timeline answers, also
        // for a misskey-oauth2 record (its oauth does not keep the
        // app_registration_endpoint). Not read, a misskey-oauth2 record keeps
        // its oauth_metadata; a MiAuth record's (the Mastodon side's own) goes.
        $prevMeta = $s->probes[Server::PROBE_OAUTH_META] ?? null;
        $keepMeta = $prevMeta !== null && $s->preferred() === Server::AUTH_MISSKEY_OAUTH2;
        unset($s->probes[Server::PROBE_MASTODON_HTL], $s->probes[Server::PROBE_V2_INSTANCE], $s->probes[Server::PROBE_OAUTH_META]);
        $meta = $v2 = null;
        $this->mastodonSide($s, $meta, $v2);
        if ($this->refused) {
            throw new NonPublic('fediprobe: non-public address: ' . $s->host);
        }
        if (!isset($s->probes[Server::PROBE_OAUTH_META]) && $keepMeta) {
            $s->probes[Server::PROBE_OAUTH_META] = $prevMeta;
        }
        $s->secondary = null;
        if (($s->probes[Server::PROBE_MASTODON_HTL] ?? '') === Server::YES && !$this->stopped) {
            $s->secondary = self::mastodonSecondary($s->host, $s->probes, $meta, $v2);
        }
        if ($v2 !== null) {
            $s->info = self::addV2($s->info, $v2);
        }
        $rec->secondaryCheckedAt = $this->now;
    }

    private function metaStep(Server $s, ?array &$meta): void
    {
        $this->step($s, Server::PROBE_OAUTH_META, function () use (&$meta): string {
            [$v, $meta] = $this->oauthMeta();
            return $v;
        });
    }

    /** The Mastodon timeline of a Misskey host, and when it answers, the rest of the stages. */
    private function mastodonSide(Server $s, ?array &$meta, ?array &$v2): void
    {
        if ($this->step($s, Server::PROBE_MASTODON_HTL, fn () => $this->mastodonHTL()) === Server::YES) {
            $this->mastodonRest($s, $meta, $v2);
        }
    }

    /**
     * The OAuth metadata unless already read (by the Misskey side), and
     * /api/v2/instance without metadata the Mastodon side can use (mastodonMeta).
     */
    private function mastodonRest(Server $s, ?array &$meta, ?array &$v2): void
    {
        if (!isset($s->probes[Server::PROBE_OAUTH_META])) {
            $this->metaStep($s, $meta);
        }
        if (!self::mastodonMeta($s->probes, $meta)) {
            $this->step($s, Server::PROBE_V2_INSTANCE, function () use (&$v2): string {
                [$v, $v2] = $this->v2Instance();
                return $v;
            });
        }
    }

    /**
     * Picks the API and the sign-in method (spec section 6): a host speaking
     * both APIs is read through its native Misskey API when that has a usable
     * sign-in, and through its Mastodon API otherwise. Returns whether a
     * missing answer may be a block.
     */
    private static function decide(Server $s, ?array $meta, ?array $v2, ?OAuthServer $ia, bool $secStopped): bool
    {
        $p = fn (string $k) => $s->probes[$k] ?? '';
        if ($p(Server::PROBE_MISSKEY_HTL) === Server::YES) {
            [$signIn, $oauth, $open] = self::misskeySignIn($s->host, $s->probes, $meta);
            if ($signIn === [] && !$open && $p(Server::PROBE_MASTODON_HTL) === Server::YES) {
                $s->api = Server::API_MASTODON;
                $s->signIn = [Server::AUTH_MASTODON_OAUTH];
                [$s->mastodonStage, $s->oauth, $s->mastodonApiVersion] = self::mastodonStage($s->host, $s->probes, $meta, $v2);
                $s->secondary = new Secondary(Server::API_MISSKEY);
                return false;
            }
            $s->api = Server::API_MISSKEY;
            $s->signIn = $signIn;
            $s->oauth = $oauth;
            if ($signIn === []) {
                return $open || $p(Server::PROBE_MASTODON_HTL) === Server::UNKNOWN;
            }
            if ($p(Server::PROBE_MASTODON_HTL) === Server::YES && !$secStopped) {
                $s->secondary = self::mastodonSecondary($s->host, $s->probes, $meta, $v2);
            }
        } elseif ($p(Server::PROBE_MASTODON_HTL) === Server::YES) {
            $s->api = Server::API_MASTODON;
            $s->signIn = [Server::AUTH_MASTODON_OAUTH]; // registration at the first sign-in confirms it
            [$s->mastodonStage, $s->oauth, $s->mastodonApiVersion] = self::mastodonStage($s->host, $s->probes, $meta, $v2);
        } elseif ($p(Server::PROBE_INDIEAUTH) === Server::YES) {
            $s->signIn = [Server::AUTH_INDIEAUTH];
            $s->oauth = $ia;
            $s->oauth->external = $ia->isExternal($s->host);
        } else {
            return $p(Server::PROBE_MISSKEY_HTL) === Server::UNKNOWN || $p(Server::PROBE_MASTODON_HTL) === Server::UNKNOWN
                || $p(Server::PROBE_INDIEAUTH) === Server::UNKNOWN;
        }
        return false;
    }

    /** The Misskey side's sign-in: [signIn, oauth, open (miauth or oauth_metadata unknown)]. */
    private static function misskeySignIn(string $host, array $pr, ?array $meta): array
    {
        if (($pr[Server::PROBE_MIAUTH] ?? '') === Server::YES) {
            return [[Server::AUTH_MIAUTH], null, false];
        }
        if (($pr[Server::PROBE_OAUTH_META] ?? '') === Server::YES && $meta !== null && $meta['pkce']) {
            $o = self::metaServer($host, $meta, false); // PKCE is mandatory there
            $o->external = $o->isExternal($host);
            return [[Server::AUTH_MISSKEY_OAUTH2], $o, false];
        }
        return [[], null, ($pr[Server::PROBE_MIAUTH] ?? '') === Server::UNKNOWN || ($pr[Server::PROBE_OAUTH_META] ?? '') === Server::UNKNOWN];
    }

    /** [stage, oauth, api_versions.mastodon] of a host whose Mastodon timeline answered. */
    private static function mastodonStage(string $host, array $pr, ?array $meta, ?array $v2): array
    {
        if (self::mastodonMeta($pr, $meta)) {
            $stage = Server::STAGE_METADATA;
            $o = self::metaServer($host, $meta, true);
            $o->external = $o->isExternal($host);
        } else {
            $stage = ($pr[Server::PROBE_V2_INSTANCE] ?? '') === Server::YES ? Server::STAGE_V2 : Server::STAGE_V1;
            $o = OAuthServer::convention($host);
        }
        return [$stage, $o, $v2 !== null && $v2['apiVersion'] > 0 ? $v2['apiVersion'] : 0];
    }

    /**
     * Whether the OAuth metadata was read and is for the Mastodon API (spec
     * section 4): scopes_supported lists "read" or "write", or no scope at all
     * (nothing to judge by, taken as before). A Misskey fork's metadata lists
     * only Misskey scopes; the Mastodon side then goes on without metadata.
     * The oauth_metadata probe stays yes.
     */
    private static function mastodonMeta(array $pr, ?array $meta): bool
    {
        return ($pr[Server::PROBE_OAUTH_META] ?? '') === Server::YES && $meta !== null && $meta['mastodonScopes'];
    }

    private static function mastodonSecondary(string $host, array $pr, ?array $meta, ?array $v2): Secondary
    {
        [$stage, $o, $n] = self::mastodonStage($host, $pr, $meta, $v2);
        return new Secondary(Server::API_MASTODON, $stage, $n, [Server::AUTH_MASTODON_OAUTH], $o);
    }

    private static function metaServer(string $host, array $m, bool $mastodon): OAuthServer
    {
        $o = new OAuthServer(OAuthServer::SOURCE_METADATA, $m['auth'], $m['token'], '', $m['scopes'], $m['pkce']);
        $o->revocationEndpoint = $m['revoke'];
        if ($mastodon) {
            $o->registrationEndpoint = $m['apps'] !== '' ? $m['apps'] : "https://$host/api/v1/apps";
        }
        return $o;
    }

    private static function addV2(?Info $i, array $v2): Info
    {
        $i = $i === null ? new Info() : clone $i;
        $i->mastodonVersion = $v2['version'];
        $i->apiVersions = $v2['apiVersions'];
        return $i;
    }

    private function begin(string $host, \DateTimeImmutable $now): void
    {
        $this->host = $host;
        $this->now = Time::utc($now);
        $this->stopped = $this->refused = $this->secondary = false;
        $this->lastReason = $this->reason = $this->redirectTo = '';
    }

    private function step(Server $s, string $name, callable $f): string
    {
        if ($this->stopped) {
            return '';
        }
        $v = $f();
        if ($this->refused) {
            return '';
        }
        $s->probes[$name] = $v;
        if ($v === Server::UNKNOWN && $this->reason === '') {
            $this->reason = $this->lastReason;
        }
        return $v;
    }

    // ---- probes ----

    private function miauth(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40); // UUID v4
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        $h = bin2hex($b);
        $id = substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20);
        $r = $this->request('POST', '/api/miauth/' . $id . '/check', ['body' => '{}']);
        if ($r['out'] !== '') {
            return $r['out'];
        }
        return $r['st'] === 200 && $r['v'] instanceof \stdClass && is_bool($r['v']->ok ?? null) ? Server::YES : Server::NO;
    }

    private function misskeyHTL(): string
    {
        $r = $this->request('POST', '/api/notes/timeline', ['body' => '{"limit":1}']);
        if ($r['out'] !== '') {
            return $r['out'];
        }
        if ($r['st'] === 200) {
            return is_array($r['v']) ? Server::YES : Server::NO;
        }
        return self::misskeyError($r['v']) ? Server::YES : Server::NO;
    }

    /** A 401 whose text/plain body is Mastodon's error JSON counts too (Mitra). */
    private function mastodonHTL(): string
    {
        $r = $this->request('GET', '/api/v1/timelines/home', []);
        if ($r['out'] === Server::UNKNOWN && $r['st'] === 401 && self::mediaType($r['ct']) === 'text/plain') {
            try {
                if (self::mastodonError(json_decode($r['body'], false, 512, JSON_THROW_ON_ERROR))) {
                    return Server::YES;
                }
            } catch (\JsonException) {
            }
        }
        if ($r['out'] !== '') {
            return $r['out'];
        }
        if (in_array($r['st'], [401, 403, 422], true) && self::mastodonError($r['v'])) {
            return Server::YES;
        }
        return $r['st'] === 200 && is_array($r['v']) ? Server::YES : Server::NO;
    }

    /** RFC 8414 metadata; endpoints must be https URLs, on any host (else no). */
    private function oauthMeta(): array
    {
        $r = $this->request('GET', '/.well-known/oauth-authorization-server', []);
        if ($r['out'] !== '') {
            return [$r['out'], null];
        }
        $v = Json::arr($r['v']);
        $m = ['auth' => Json::str($v['authorization_endpoint'] ?? null), 'token' => Json::str($v['token_endpoint'] ?? null),
            'revoke' => Json::str($v['revocation_endpoint'] ?? null),
            'apps' => Json::str($v['app_registration_endpoint'] ?? null), 'scopes' => [], 'pkce' => false, 'mastodonScopes' => true];
        if ($r['st'] !== 200 || $v === null || $m['auth'] === '' || $m['token'] === '') {
            return [Server::NO, null];
        }
        if (!self::isHTTPS($m['auth']) || !self::isHTTPS($m['token'])) {
            return [Server::NO, null];
        }
        // The revocation endpoint is optional. One that is not an https
        // URL is dropped and the metadata is used without it, as with the
        // app registration endpoint below.
        if (!self::isHTTPS($m['revoke'])) {
            $m['revoke'] = '';
        }
        if (!self::isHTTPS($m['apps'])) {
            $m['apps'] = '';
        }
        $m['pkce'] = in_array('S256', Json::strs($v['code_challenge_methods_supported'] ?? null), true);
        $m['scopes'] = Json::strs($v['scopes_supported'] ?? null, Json::SCOPES_LIMIT);
        // read or write in the whole array (before the limit), or no scope at all
        $all = Json::strs($v['scopes_supported'] ?? null);
        $m['mastodonScopes'] = $all === [] || in_array('read', $all, true) || in_array('write', $all, true);
        return [Server::YES, $m];
    }

    /** GET /api/v2/instance answers a JSON object. */
    private function v2Instance(): array
    {
        $r = $this->request('GET', '/api/v2/instance', []);
        if ($r['out'] !== '') {
            return [$r['out'], null];
        }
        if ($r['st'] !== 200 || !$r['v'] instanceof \stdClass) {
            return [Server::NO, null];
        }
        $m = Json::arr($r['v']);
        $v = ['version' => Json::clip(Json::str($m['version'] ?? null)), 'apiVersion' => 0, 'apiVersions' => [], 'search' => Server::UNKNOWN, 'reaction' => []];
        $av = Json::arr($m['api_versions'] ?? null);
        if ($av !== null) {
            ksort($av, SORT_STRING);
            foreach ($av as $k => $n) {
                if (count($v['apiVersions']) >= Json::ARRAY_LIMIT) {
                    break;
                }
                if (($n = Json::int($n)) !== null) {
                    $v['apiVersions'][Json::clip((string) $k)] = $n;
                }
            }
            if (($n = Json::int($av['mastodon'] ?? null)) !== null && $n > 0) {
                $v['apiVersion'] = $n;
            }
        }
        $search = Json::arr(Json::arr($m['configuration'] ?? null)['search'] ?? null);
        if (is_bool($search['enabled'] ?? null)) {
            $v['search'] = $search['enabled'] ? Server::YES : Server::NO;
        }
        $v['reaction'] = self::instanceReactionSources($m, 'instance_v2');
        return [Server::YES, $v];
    }

    /**
     * Emoji reaction declarations a Mastodon-style instance document may
     * carry, as source names under $prefix ('instance_v1' / 'instance_v2').
     * Shapes that do not match are ignored, not read as declarations.
     *
     * @param array<string,mixed> $m
     * @return list<string>
     */
    private static function instanceReactionSources(array $m, string $prefix): array
    {
        $out = [];
        if (in_array('emoji_reaction', Json::strs($m['fedibird_capabilities'] ?? null), true)) {
            $out[] = "$prefix:fedibird_capabilities";
        }
        $p = Json::arr($m['pleroma'] ?? null);
        if ($p !== null) {
            $feats = [...Json::strs(Json::arr($p['metadata'] ?? null)['features'] ?? null), ...Json::strs($p['features'] ?? null)];
            foreach (['pleroma_emoji_reactions', 'custom_emoji_reactions', 'pleroma_custom_emoji_reactions'] as $want) {
                if (in_array($want, $feats, true)) {
                    $out[] = "$prefix:pleroma_features";
                    break;
                }
            }
        }
        $configuration = Json::arr($m['configuration'] ?? null);
        if (Json::arr($configuration['emoji_reactions'] ?? null) !== null) {
            $out[] = "$prefix:configuration_emoji_reactions";
        }
        // Glitch-style: configuration.reactions.max_reactions > 0.
        $maxReactions = Json::arr($configuration['reactions'] ?? null)['max_reactions'] ?? null;
        if ((is_int($maxReactions) || is_float($maxReactions)) && $maxReactions > 0) {
            $out[] = "$prefix:configuration_reactions";
        }
        return $out;
    }

    /**
     * Emoji reaction declarations in the NodeInfo metadata already in $info
     * (no request). Self-reported; here it only ever adds a source.
     *
     * @return list<string>
     */
    private static function nodeInfoReactionSources(?Info $info): array
    {
        $feats = Json::strs(Json::arr($info?->metadata)['features'] ?? null);
        $out = [];
        foreach (['emoji_reaction', 'pleroma_emoji_reactions', 'custom_emoji_reactions'] as $want) {
            if (in_array($want, $feats, true)) {
                $out[] = "nodeinfo_features:$want";
            }
        }
        return $out;
    }

    /**
     * GET /api/v1/instance, read only for its emoji reaction declarations.
     *
     * @return list<string>
     */
    private function v1InstanceReaction(): array
    {
        $r = $this->request('GET', '/api/v1/instance', []);
        if ($r['out'] !== '' || $r['st'] !== 200 || !$r['v'] instanceof \stdClass) {
            return [];
        }
        return self::instanceReactionSources(Json::arr($r['v']), 'instance_v1');
    }

    /** IndieAuth (spec section 4): the home page's head, Link headers first. */
    private function indieAuth(): array
    {
        $r = $this->request('GET', '/', ['accept' => 'text/html, application/xhtml+xml', 'limit' => self::HOME_LIMIT, 'raw' => true]);
        if ($r['out'] !== '') {
            return [$r['out'], null];
        }
        if ($r['st'] === 401 || $r['st'] === 403) {
            $this->lastReason = Server::REASON_BLOCKED;
            return [Server::UNKNOWN, null];
        }
        if ($r['st'] < 200 || $r['st'] >= 300) {
            return [Server::NO, null];
        }
        $rels = [];
        $add = function (string $rel, string $href) use (&$rels): void {
            foreach (preg_split('/\s+/', strtolower($rel), -1, PREG_SPLIT_NO_EMPTY) as $x) {
                if (!isset($rels[$x]) && $href !== '') {
                    $rels[$x] = $this->absolute($href);
                }
            }
        };
        foreach ($r['hdr']['link'] ?? [] as $h) {
            preg_match_all('/<([^>]*)>((?:\s*;\s*[^;,]*)*)/', $h, $ms, PREG_SET_ORDER);
            foreach ($ms as $m) {
                if (preg_match('/(?:^|;)\s*rel\s*=\s*(?:"([^"]*)"|([^\s;,]+))/i', $m[2], $p)) {
                    $add(($p[1] ?? '') . ($p[2] ?? ''), trim($m[1]));
                }
            }
        }
        $mt = self::mediaType($r['ct']);
        if ($mt === 'text/html' || $mt === 'application/xhtml+xml') {
            preg_match_all('/<link\b[^>]*>/is', $r['body'], $tags);
            foreach ($tags[0] as $tag) {
                $rel = $href = '';
                preg_match_all('/([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'=<>`]+))/s', substr($tag, 5), $as, PREG_SET_ORDER);
                foreach ($as as $a) {
                    $v = html_entity_decode(($a[2] ?? '') . ($a[3] ?? '') . ($a[4] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8');
                    match (strtolower($a[1])) {
                        'rel' => $rel = $v,
                        'href' => $href = trim($v),
                        default => null,
                    };
                }
                $add($rel, $href);
            }
        }
        // The metadata document, when it is an https URL: on the host itself
        // through request(), on another host fetched once under the same
        // limits. An http one is not fetched. Another host that has
        // non-public addresses only is like no metadata: the rels are used.
        $m = $rels['indieauth-metadata'] ?? '';
        if (self::isHTTPS($m)) {
            [$v, $o, $refused] = $this->indieAuthMeta($m);
            if (!$refused) {
                return [$v, $o];
            }
        }
        $a = $rels['authorization_endpoint'] ?? '';
        $t = $rels['token_endpoint'] ?? '';
        if (!self::isHTTPS($a) || !self::isHTTPS($t)) {
            return [Server::NO, null]; // missing, or not https
        }
        return [Server::YES, new OAuthServer(OAuthServer::SOURCE_LINK, $a, $t)];
    }

    /** The IndieAuth metadata document at $url (https); refused: on another host with non-public addresses only. */
    private function indieAuthMeta(string $url): array
    {
        $u = parse_url($url);
        if (OAuthServer::httpsHost($url) === $this->host) {
            $path = ($u['path'] ?? '') === '' ? '/' : $u['path'];
            if (isset($u['query'])) {
                $path .= '?' . $u['query'];
            }
            $r = $this->request('GET', $path, []);
        } else {
            $hash = strpos($url, '#');
            $r = $this->request('GET', $hash === false ? $url : substr($url, 0, $hash), ['other' => true]);
            if ($r['refused']) {
                return ['', null, true];
            }
        }
        if ($r['out'] !== '') {
            return [$r['out'], null, false];
        }
        $v = Json::arr($r['v']);
        $a = Json::str($v['authorization_endpoint'] ?? null);
        $t = Json::str($v['token_endpoint'] ?? null);
        if ($r['st'] !== 200 || !self::isHTTPS($a) || !self::isHTTPS($t)) {
            return [Server::NO, null, false]; // also endpoints that are missing or not https
        }
        $revoke = Json::str($v['revocation_endpoint'] ?? null);
        $o = new OAuthServer(OAuthServer::SOURCE_METADATA, $a, $t, '',
            Json::strs($v['scopes_supported'] ?? null, Json::SCOPES_LIMIT),
            in_array('S256', Json::strs($v['code_challenge_methods_supported'] ?? null), true));
        if (self::isHTTPS($revoke)) {
            $o->revocationEndpoint = $revoke;
        }
        return [Server::YES, $o, false];
    }

    /** Resolves $href against https://host/. */
    private function absolute(string $href): string
    {
        $base = 'https://' . $this->host;
        return match (true) {
            (bool) preg_match('#^[a-zA-Z][a-zA-Z0-9+.-]*:#', $href) => $href,
            str_starts_with($href, '//') => 'https:' . $href,
            str_starts_with($href, '/') => $base . $href,
            default => $base . '/' . $href,
        };
    }

    /** An absolute https URL, on any host. */
    private static function isHTTPS(string $url): bool
    {
        return OAuthServer::httpsHost($url) !== null;
    }

    /**
     * NodeInfo (spec sections 4 and 8) into $rec, conditionally when $prev
     * left validators. Returns whether the software name or version changed.
     */
    private function nodeInfo(Record $rec, ?Record $prev, Policy $pol): bool
    {
        $s = $rec->server;
        $c = $rec->nodeInfo;
        $set = function (string $v) use ($s): void {
            $s->probes[Server::PROBE_NODEINFO] = $v;
            if ($v === Server::UNKNOWN && $this->reason === '') {
                $this->reason = $this->lastReason;
            }
        };
        $backoff = function () use ($c, $set, $pol): bool {
            $c->wellKnown['expires_at'] = Time::addSeconds($this->now, $pol->undetermined);
            $c->document['expires_at'] = Time::addSeconds($this->now, $pol->undetermined);
            $set(Server::UNKNOWN);
            return false;
        };
        $clear = function (string $out) use ($s, $set, $prev, $rec): bool {
            $i = new Info();
            $i->nodeInfoCheckedAt = $this->now;
            if ($s->info !== null) {
                $i->mastodonVersion = $s->info->mastodonVersion;
                $i->apiVersions = $s->info->apiVersions;
            }
            $s->info = $i;
            $set($out);
            return self::changed($prev, $rec);
        };
        $validators = fn (array $r, int $ttl, bool $keep): array => [
            'etag' => $keep ? Json::clip($r['h']('etag')) : '', 'last_modified' => $keep ? Json::clip($r['h']('last-modified')) : '',
            'checked_at' => $this->now, 'expires_at' => Time::addSeconds($this->now, $ttl)];

        if ($c->href === '' || Time::reached($this->now, $c->wellKnown['expires_at'])) {
            $cond = NodeInfoCache::conditional($c->wellKnown);
            $r = $this->request('GET', '/.well-known/nodeinfo', ['headers' => $cond]);
            if ($this->refused) {
                return false;
            }
            if ($r['st'] === 304 && $c->href !== '' && $cond !== []) {
                $c->wellKnown['checked_at'] = $this->now;
                $c->wellKnown['expires_at'] = Time::addSeconds($this->now, $pol->wellKnownTTL($r['h']('cache-control')));
            } elseif ($r['out'] === Server::UNKNOWN) {
                return $backoff();
            } else {
                [$href, $out] = $this->nodeInfoHref($r);
                $c->wellKnown = $validators($r, $pol->wellKnownTTL($r['h']('cache-control')), $href !== '');
                if ($href !== $c->href) {
                    $c->document = NodeInfoCache::EMPTY;
                }
                $c->href = $href;
                if ($href === '') {
                    return $clear($out);
                }
            }
        }
        $cond = NodeInfoCache::conditional($c->document);
        $r = $this->request('GET', $c->href, ['headers' => $cond]);
        if ($this->refused) {
            return false;
        }
        if ($r['st'] === 304 && $cond !== [] && $s->info?->software !== null) {
            $c->document['checked_at'] = $this->now;
            $c->document['expires_at'] = Time::addSeconds($this->now, $pol->documentTTL($r['h']('cache-control')));
            $s->info->nodeInfoCheckedAt = $this->now;
            $set(Server::YES);
            return false;
        }
        if ($r['out'] === Server::UNKNOWN) {
            return $backoff();
        }
        $info = $r['out'] === '' && $r['st'] === 200 ? Info::fromNodeInfo($r['v']) : null;
        $c->document = $validators($r, $pol->documentTTL($r['h']('cache-control')), $info !== null);
        if ($info === null) {
            return $clear(Server::NO);
        }
        $info->nodeInfoCheckedAt = $this->now;
        if ($s->info !== null) {
            $info->mastodonVersion = $s->info->mastodonVersion;
            $info->apiVersions = $s->info->apiVersions;
        }
        $s->info = $info;
        $set(Server::YES);
        return self::changed($prev, $rec);
    }

    private static function changed(?Record $prev, Record $rec): bool
    {
        $pi = $prev?->server->info;
        if ($pi === null || $pi->nodeInfoCheckedAt === null) {
            return false;
        }
        $ri = $rec->server->info;
        return [$pi->software['name'] ?? '', $pi->software['version'] ?? ''] !== [$ri?->software['name'] ?? '', $ri?->software['version'] ?? ''];
    }

    /** The newest 2.x document's path on the host, or '' with the outcome. */
    private function nodeInfoHref(array $r): array
    {
        $v = Json::arr($r['v']);
        if ($r['out'] !== '' || $r['st'] !== 200 || $v === null || !is_array($v['links'] ?? null)) {
            return ['', Server::NO];
        }
        $best = '';
        $bestRel = '';
        foreach ($v['links'] as $l) {
            $l = Json::arr($l);
            $rel = Json::str($l['rel'] ?? null);
            if (str_starts_with($rel, self::NODEINFO_REL) && strcmp($rel, $bestRel) > 0) {
                [$best, $bestRel] = [Json::str($l['href'] ?? null), $rel];
            }
        }
        $u = $best === '' ? false : parse_url($best);
        if ($u === false) {
            return ['', Server::NO];
        }
        $h = ($u['host'] ?? '') . (isset($u['port']) ? ':' . $u['port'] : '');
        if (strcasecmp($h, $this->host) !== 0) {
            return ['', Server::OTHER_HOST]; // only the host itself is asked
        }
        $path = $u['path'] ?? '';
        if ($path === '' || $path[0] !== '/') {
            return ['', Server::NO];
        }
        return [$path . (isset($u['query']) ? '?' . $u['query'] : ''), ''];
    }

    /**
     * Sends one request and classifies the answer (SPEC.md section 3).
     * 'out' is '' when the answer is to be read (then 'v' is the decoded
     * JSON, or nothing with 'raw' / limit -1); otherwise it is the outcome.
     *
     * With 'other', $path is a full URL on another host (an IndieAuth
     * metadata document), sent under the same limits: a non-public address
     * there sets 'refused' instead of refusing the probed host, and its
     * redirects are not recorded as redirect_to.
     *
     * @param array{body?:?string,accept?:string,limit?:int,raw?:bool,headers?:array<string,string>,other?:bool} $o
     * @return array{st:int,v:mixed,out:string,body:string,ct:string,hdr:array<string,list<string>>,h:\Closure(string):string,refused:bool}
     */
    private function request(string $method, string $path, array $o): array
    {
        $headers = ['Accept' => $o['accept'] ?? 'application/json'];
        $body = $o['body'] ?? null;
        if ($body !== null) {
            $headers['Content-Type'] = 'application/json';
        }
        if ($this->userAgent !== '') {
            $headers['User-Agent'] = $this->userAgent;
        }
        $headers += $o['headers'] ?? [];
        $other = !empty($o['other']);
        $res = ['st' => 0, 'v' => null, 'out' => '', 'body' => '', 'ct' => '', 'hdr' => [], 'refused' => false];
        try {
            $r = $this->transport->send($method, $other ? $path : $this->scheme . '://' . $this->host . $path, $body, $headers);
        } catch (NonPublic) {
            if ($other) {
                $res['refused'] = true;
                return self::withH($res, Server::UNKNOWN);
            }
            $this->stopped = $this->refused = true;
            return self::withH($res, Server::UNKNOWN);
        } catch (NetworkError) {
            return $this->stop(Server::REASON_NETWORK, $res);
        }
        $limit = $o['limit'] ?? 0;
        $res['st'] = $st = $r->status;
        $res['body'] = $limit < 0 ? '' : substr($r->body, 0, $limit === 0 ? self::BODY_LIMIT : $limit);
        $res['ct'] = $r->contentType;
        $res['hdr'] = $r->headers;
        if (in_array($st, [404, 405, 410, 501], true)) {
            return self::withH($res, Server::NO);
        }
        if ($st === 429) {
            return $this->stop(Server::REASON_RATE_LIMITED, $res);
        }
        if ($st >= 500) {
            return $this->stop(Server::REASON_SERVER_ERROR, $res);
        }
        if ($st >= 300 && $st < 400) {
            if (!$other) {
                $this->noteRedirect($r->header('location'));
            }
            return self::withH($res, Server::NO); // redirects are not followed
        }
        if (!empty($o['raw'])) {
            return self::withH($res, '');
        }
        $ok = self::isJSON($r->contentType);
        if ($ok && $limit >= 0) {
            try {
                $res['v'] = json_decode($res['body'], false, 512, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                $ok = false;
            }
        }
        if (!$ok) {
            // a WAF or challenge page in front, or an SPA's 200 HTML for any path
            if ($st === 401 || $st === 403) {
                $this->lastReason = Server::REASON_BLOCKED;
                return self::withH($res, Server::UNKNOWN);
            }
            return self::withH($res, Server::NO);
        }
        return self::withH($res, '');
    }

    private function stop(string $reason, array $res): array
    {
        $this->stopped = true;
        $this->lastReason = $reason;
        return self::withH($res, Server::UNKNOWN);
    }

    private static function withH(array $res, string $out): array
    {
        $res['out'] = $out;
        $hdr = $res['hdr'];
        $res['h'] = fn (string $n): string => $hdr[$n][0] ?? '';
        return $res;
    }

    /** Records the first Location that points to another host. */
    private function noteRedirect(string $loc): void
    {
        if ($this->redirectTo !== '' || $loc === '') {
            return;
        }
        $u = parse_url($loc);
        $scheme = strtolower($u['scheme'] ?? '');
        if ($u === false || !isset($u['host']) || ($scheme !== 'https' && $scheme !== 'http')) {
            return;
        }
        $port = $u['port'] ?? null;
        if (($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80)) {
            $port = null;
        }
        try {
            $h = Host::canonical($u['host'], $port === null ? '' : (string) $port);
        } catch (\InvalidArgumentException) {
            return;
        }
        if ($h !== $this->host) {
            $this->redirectTo = $h;
        }
    }

    private static function mediaType(string $ct): string
    {
        return strtolower(trim(explode(';', $ct, 2)[0]));
    }

    private static function isJSON(string $ct): bool
    {
        $mt = self::mediaType($ct);
        return $mt === 'application/json' || (str_ends_with($mt, '+json') && str_contains($mt, '/'));
    }

    private static function misskeyError(mixed $v): bool
    {
        $e = $v instanceof \stdClass ? ($v->error ?? null) : null;
        return $e instanceof \stdClass && is_string($e->code ?? null) && $e->code !== '';
    }

    private static function mastodonError(mixed $v): bool
    {
        return $v instanceof \stdClass && is_string($v->error ?? null) && $v->error !== '';
    }
}
