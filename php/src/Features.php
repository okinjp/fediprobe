<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Whether the host offers what a client needs beyond the sign-in (spec
 * section 13): Server::YES, NO or UNKNOWN. The emoji list itself is not
 * kept, only whether there is one and where ("METHOD path").
 */
final class Features
{
    public function __construct(
        public string $customEmoji = Server::NO,
        public string $customEmojiEndpoint = '',
        public string $search = Server::NO,
        public ?\DateTimeImmutable $checkedAt = null,
    ) {
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        $a = ['custom_emoji' => $this->customEmoji];
        if ($this->customEmojiEndpoint !== '') {
            $a['custom_emoji_endpoint'] = $this->customEmojiEndpoint;
        }
        $a['search'] = $this->search;
        if ($this->checkedAt !== null) {
            $a['checked_at'] = Time::format($this->checkedAt);
        }
        return $a;
    }

    public static function fromArray(mixed $a): ?self
    {
        $a = Json::arr($a);
        if ($a === null) {
            return null;
        }
        return new self(Json::str($a['custom_emoji'] ?? null), Json::str($a['custom_emoji_endpoint'] ?? null),
            Json::str($a['search'] ?? null), Time::parse($a['checked_at'] ?? null));
    }
}
