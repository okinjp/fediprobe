<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Whether the host offers what a client needs beyond the sign-in (spec
 * section 7): Server::YES, NO or UNKNOWN. The emoji list itself is not
 * kept, only whether there is one and where ("METHOD path").
 * $emojiReaction is YES when the host declares emoji reactions (or speaks
 * the Misskey API, where they are a plain feature), UNKNOWN when no
 * declaration was found (no declaration does not mean no support, so a
 * known API never gets NO here), NO only without a known API, and '' in a
 * record from before the field. $emojiReactionSources names where the
 * declaration was seen.
 */
final class Features
{
    /** @param list<string> $emojiReactionSources */
    public function __construct(
        public string $customEmoji = Server::NO,
        public string $customEmojiEndpoint = '',
        public string $search = Server::NO,
        public string $emojiReaction = Server::NO,
        public array $emojiReactionSources = [],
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
        $a['emoji_reaction'] = $this->emojiReaction;
        if ($this->emojiReactionSources !== []) {
            $a['emoji_reaction_sources'] = $this->emojiReactionSources;
        }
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
            Json::str($a['search'] ?? null), Json::str($a['emoji_reaction'] ?? null),
            Json::strs($a['emoji_reaction_sources'] ?? null), Time::parse($a['checked_at'] ?? null));
    }
}
