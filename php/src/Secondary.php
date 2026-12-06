<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * The other API of a host that speaks both (spec section 6). With api
 * mastodon it carries the Mastodon sign-in as a Server would; with api
 * misskey only the API (the Misskey side had no usable sign-in).
 */
final class Secondary
{
    /** @param list<string> $signIn */
    public function __construct(
        public string $api,
        public string $mastodonStage = '',
        public int $mastodonApiVersion = 0,
        public array $signIn = [],
        public ?OAuthServer $oauth = null,
    ) {
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        $a = ['api' => $this->api];
        if ($this->mastodonStage !== '') {
            $a['mastodon_stage'] = $this->mastodonStage;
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
        return $a;
    }

    public static function fromArray(mixed $a): ?self
    {
        $a = Json::arr($a);
        if ($a === null) {
            return null;
        }
        return new self(Json::str($a['api'] ?? null), Json::str($a['mastodon_stage'] ?? null),
            Json::int($a['mastodon_api_version'] ?? null) ?? 0, Json::strs($a['sign_in'] ?? null), OAuthServer::fromArray($a['oauth'] ?? null));
    }
}
