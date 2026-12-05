<?php

declare(strict_types=1);

namespace Fediprobe;

/** What one host offers. Field names match the Go module and spec/SPEC.md. */
final class Caps
{
    public const YES = 'yes';
    public const NO = 'no';
    public const UNKNOWN = 'unknown';
    public const REFUSED = 'refused';

    public const API_MISSKEY = 'misskey';
    public const API_MASTODON = 'mastodon';

    public const AUTH_MIAUTH = 'miauth';
    public const AUTH_MISSKEY_OAUTH2 = 'misskey-oauth2';
    public const AUTH_MASTODON_OAUTH = 'mastodon-oauth';

    public const PROBE_MIAUTH = 'miauth';
    public const PROBE_MISSKEY_HTL = 'misskey_htl';
    public const PROBE_MASTODON_HTL = 'mastodon_htl';
    public const PROBE_OAUTH_META = 'oauth_metadata';
    public const PROBE_NODEINFO = 'nodeinfo';

    /** @var array<string,string> probe name => outcome */
    public array $probes = [];
    public bool $oauthMetadata = false;
    public bool $pkce = false;
    /** recorded only, never decided on */
    public string $software = '';
    public string $version = '';
    public string $api = '';
    public string $auth = '';
    /** a probe that mattered could not be read: a missing api / auth may be a block */
    public bool $undetermined = false;
    /** the host resolves to a non-public address and was not contacted */
    public bool $nonPublic = false;

    public function __construct(public string $host)
    {
    }

    /** @return array<string,mixed> the JSON shape the Go module uses */
    public function toArray(): array
    {
        $a = [
            'host' => $this->host,
            'probes' => (object) $this->probes,
            'oauth_metadata' => $this->oauthMetadata,
            'pkce_s256' => $this->pkce,
        ];
        foreach (['software' => $this->software, 'version' => $this->version, 'api' => $this->api, 'auth' => $this->auth] as $k => $v) {
            if ($v !== '') {
                $a[$k] = $v;
            }
        }
        if ($this->undetermined) {
            $a['undetermined'] = true;
        }
        if ($this->nonPublic) {
            $a['non_public'] = true;
        }
        return $a;
    }

    /** @param array<string,mixed> $a */
    public static function fromArray(array $a): self
    {
        $c = new self((string) ($a['host'] ?? ''));
        $c->probes = array_map('strval', (array) ($a['probes'] ?? []));
        $c->oauthMetadata = (bool) ($a['oauth_metadata'] ?? false);
        $c->pkce = (bool) ($a['pkce_s256'] ?? false);
        $c->software = (string) ($a['software'] ?? '');
        $c->version = (string) ($a['version'] ?? '');
        $c->api = (string) ($a['api'] ?? '');
        $c->auth = (string) ($a['auth'] ?? '');
        $c->undetermined = (bool) ($a['undetermined'] ?? false);
        $c->nonPublic = (bool) ($a['non_public'] ?? false);
        return $c;
    }
}
