<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Where an OAuth-style sign-in goes. Endpoints are https URLs; they may be
 * on another host (an authorization server the host delegates to), and
 * then $external is set.
 */
final class OAuthServer
{
    public const SOURCE_METADATA = 'metadata';
    public const SOURCE_CONVENTION = 'convention';
    public const SOURCE_LINK = 'link';

    /** @param list<string> $scopes */
    public function __construct(
        public string $source,
        public string $authorizationEndpoint,
        public string $tokenEndpoint,
        public string $registrationEndpoint = '',
        public array $scopes = [],
        public bool $pkceS256 = false,
        /** an endpoint is on a host other than the probed one */
        public bool $external = false,
        /**
         * the token revocation endpoint the metadata declared; empty when
         * it declared none, and for the convention and link sources. No
         * conventional path is filled in here.
         */
        public string $revocationEndpoint = '',
    ) {
    }

    /** Whether an endpoint is on a host other than $host (canonical). */
    public function isExternal(string $host): bool
    {
        foreach ([$this->authorizationEndpoint, $this->tokenEndpoint, $this->revocationEndpoint, $this->registrationEndpoint] as $e) {
            $h = self::httpsHost($e);
            if ($h !== null && $h !== $host) {
                return true;
            }
        }
        return false;
    }

    /** The canonical host (SPEC.md section 1) of an absolute https URL, or null for anything else. */
    public static function httpsHost(string $url): ?string
    {
        $u = $url === '' ? false : parse_url($url);
        if ($u === false || strtolower($u['scheme'] ?? '') !== 'https' || ($u['host'] ?? '') === '') {
            return null;
        }
        try {
            return Host::canonical($u['host'], isset($u['port']) ? (string) $u['port'] : '');
        } catch (\InvalidArgumentException) {
            return null;
        }
    }

    /** The Mastodon paths, for a host without metadata. */
    public static function convention(string $host): self
    {
        return new self(self::SOURCE_CONVENTION, "https://$host/oauth/authorize", "https://$host/oauth/token", "https://$host/api/v1/apps");
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        $a = ['source' => $this->source, 'authorization_endpoint' => $this->authorizationEndpoint, 'token_endpoint' => $this->tokenEndpoint];
        if ($this->revocationEndpoint !== '') {
            $a['revocation_endpoint'] = $this->revocationEndpoint;
        }
        if ($this->registrationEndpoint !== '') {
            $a['registration_endpoint'] = $this->registrationEndpoint;
        }
        if ($this->scopes !== []) {
            $a['scopes'] = $this->scopes;
        }
        $a['pkce_s256'] = $this->pkceS256;
        if ($this->external) {
            $a['external'] = true;
        }
        return $a;
    }

    public static function fromArray(mixed $a): ?self
    {
        $a = Json::arr($a);
        if ($a === null) {
            return null;
        }
        return new self(
            Json::str($a['source'] ?? null),
            Json::str($a['authorization_endpoint'] ?? null),
            Json::str($a['token_endpoint'] ?? null),
            Json::str($a['registration_endpoint'] ?? null),
            Json::strs($a['scopes'] ?? null),
            ($a['pkce_s256'] ?? false) === true,
            ($a['external'] ?? false) === true,
            Json::str($a['revocation_endpoint'] ?? null),
        );
    }
}
