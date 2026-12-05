<?php

declare(strict_types=1);

namespace Fediprobe;

/** Where an OAuth-style sign-in goes. Endpoints are https on the host itself only. */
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
    ) {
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
        if ($this->registrationEndpoint !== '') {
            $a['registration_endpoint'] = $this->registrationEndpoint;
        }
        if ($this->scopes !== []) {
            $a['scopes'] = $this->scopes;
        }
        $a['pkce_s256'] = $this->pkceS256;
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
        );
    }
}
