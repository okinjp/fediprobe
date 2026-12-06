<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * What is known about one host (spec/SPEC.md). Its toArray() is the JSON
 * the Go module's Server marshals to; a Record adds the store's fields.
 */
final class Server
{
    // probe outcomes
    public const YES = 'yes';
    public const NO = 'no';
    public const UNKNOWN = 'unknown';
    public const OTHER_HOST = 'other_host';

    public const API_MISSKEY = 'misskey';
    public const API_MASTODON = 'mastodon';

    public const AUTH_MIAUTH = 'miauth';
    public const AUTH_MISSKEY_OAUTH2 = 'misskey-oauth2';
    public const AUTH_MASTODON_OAUTH = 'mastodon-oauth';
    public const AUTH_INDIEAUTH = 'indieauth';

    public const STATUS_OK = 'ok';
    public const STATUS_UNDETERMINED = 'undetermined';

    public const REASON_BLOCKED = 'blocked';
    public const REASON_RATE_LIMITED = 'rate_limited';
    public const REASON_SERVER_ERROR = 'server_error';
    public const REASON_NETWORK = 'network';

    public const STAGE_V1 = 'v1';
    public const STAGE_V2 = 'v2';
    public const STAGE_METADATA = 'metadata';
    public const STAGE_API_VERSIONS = 'api_versions';

    public const PROBE_MISSKEY_HTL = 'misskey_htl';
    public const PROBE_MIAUTH = 'miauth';
    public const PROBE_MASTODON_HTL = 'mastodon_htl';
    public const PROBE_OAUTH_META = 'oauth_metadata';
    public const PROBE_V2_INSTANCE = 'v2_instance';
    public const PROBE_INDIEAUTH = 'indieauth';
    public const PROBE_NODEINFO = 'nodeinfo';

    public string $status = self::STATUS_OK;
    /** with STATUS_UNDETERMINED */
    public string $reason = '';
    public string $api = '';
    public string $mastodonStage = '';
    /** api_versions.mastodon of /api/v2/instance, as is (0: not known) */
    public int $mastodonApiVersion = 0;
    /** @var list<string> sign-in methods found, preferred first */
    public array $signIn = [];
    public ?OAuthServer $oauth = null;
    /** the other API the host also speaks (spec section 6), or null */
    public ?Secondary $secondary = null;
    /** a host a probe was redirected to (not followed) */
    public string $redirectTo = '';
    public ?Info $info = null;
    public ?Features $features = null;
    /** @var array<string,string> probe name => outcome (evidence; keys may grow) */
    public array $probes = [];
    public ?\DateTimeImmutable $checkedAt = null;
    /** the stored record was returned without asking the server */
    public bool $cached = false;

    public function __construct(public string $host)
    {
    }

    /** The first sign-in method, or ''. */
    public function preferred(): string
    {
        return $this->signIn[0] ?? '';
    }

    public function undetermined(): bool
    {
        return $this->status === self::STATUS_UNDETERMINED;
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        $a = ['host' => $this->host, 'status' => $this->status];
        foreach (['reason' => $this->reason, 'api' => $this->api, 'mastodon_stage' => $this->mastodonStage] as $k => $v) {
            if ($v !== '') {
                $a[$k] = $v;
            }
        }
        if ($this->mastodonApiVersion !== 0) {
            $a['mastodon_api_version'] = $this->mastodonApiVersion;
        }
        if ($this->signIn !== []) {
            $a['sign_in'] = $this->signIn;
        }
        if ($this->oauth !== null) {
            $a['oauth'] = $this->oauth->toArray();
        }
        if ($this->secondary !== null) {
            $a['secondary'] = $this->secondary->toArray();
        }
        if ($this->redirectTo !== '') {
            $a['redirect_to'] = $this->redirectTo;
        }
        if ($this->info !== null && !$this->info->isEmpty()) {
            $a['info'] = $this->info->toArray();
        }
        if ($this->features !== null) {
            $a['features'] = $this->features->toArray();
        }
        $p = $this->probes;
        ksort($p, SORT_STRING);
        $a['probes'] = (object) $p;
        if ($this->checkedAt !== null) {
            $a['checked_at'] = Time::format($this->checkedAt);
        }
        if ($this->cached) {
            $a['cached'] = true;
        }
        return $a;
    }

    /** @param array<string,mixed>|\stdClass $a */
    public static function fromArray(array|\stdClass $a): self
    {
        $a = Json::arr($a) ?? [];
        $s = new self(Json::str($a['host'] ?? null));
        $s->status = Json::str($a['status'] ?? null) ?: self::STATUS_OK;
        $s->reason = Json::str($a['reason'] ?? null);
        $s->api = Json::str($a['api'] ?? null);
        $s->mastodonStage = Json::str($a['mastodon_stage'] ?? null);
        $s->mastodonApiVersion = Json::int($a['mastodon_api_version'] ?? null) ?? 0;
        $s->signIn = Json::strs($a['sign_in'] ?? null);
        $s->oauth = OAuthServer::fromArray($a['oauth'] ?? null);
        $s->secondary = Secondary::fromArray($a['secondary'] ?? null);
        $s->redirectTo = Json::str($a['redirect_to'] ?? null);
        $s->info = Info::fromArray($a['info'] ?? null);
        $s->features = Features::fromArray($a['features'] ?? null);
        foreach (Json::arr($a['probes'] ?? null) ?? [] as $k => $v) {
            $s->probes[(string) $k] = Json::str($v);
        }
        $s->checkedAt = Time::parse($a['checked_at'] ?? null);
        $s->cached = ($a['cached'] ?? false) === true;
        return $s;
    }

    /** A deep copy. */
    public function copy(): self
    {
        return self::fromArray(json_decode(json_encode($this->toArray(), Json::FLAGS), false, 512, JSON_THROW_ON_ERROR));
    }
}
