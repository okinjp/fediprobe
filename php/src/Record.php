<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * What a Store keeps about one host: the Server (cached unset) and what is
 * needed to ask it again considerately. toArray() is the store's record
 * shape, the same as the Go module's Record.
 */
final class Record
{
    public NodeInfoCache $nodeInfo;

    public function __construct(
        public Server $server,
        public ?\DateTimeImmutable $firstSeen = null,
        /** the app's report that the record was wrong (Resolver::invalidate) */
        public string $invalidated = '',
        public ?\DateTimeImmutable $invalidatedAt = null,
        ?NodeInfoCache $nodeInfo = null,
        /** when the Mastodon side alone was asked after the probe (null: with the probe, at checked_at) */
        public ?\DateTimeImmutable $secondaryCheckedAt = null,
    ) {
        $this->nodeInfo = $nodeInfo ?? new NodeInfoCache();
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        $s = clone $this->server;
        $s->cached = false;
        $a = $s->toArray();
        if ($this->firstSeen !== null) {
            $a['first_seen'] = Time::format($this->firstSeen);
        }
        if ($this->secondaryCheckedAt !== null) {
            $a['secondary_checked_at'] = Time::format($this->secondaryCheckedAt);
        }
        if ($this->invalidated !== '') {
            $a['invalidated'] = $this->invalidated;
        }
        if ($this->invalidatedAt !== null) {
            $a['invalidated_at'] = Time::format($this->invalidatedAt);
        }
        if (!$this->nodeInfo->isEmpty()) {
            $a['nodeinfo_cache'] = $this->nodeInfo->toArray();
        }
        return $a;
    }

    /** @param array<string,mixed>|\stdClass $a */
    public static function fromArray(array|\stdClass $a): self
    {
        $s = Server::fromArray($a);
        $s->cached = false;
        $a = Json::arr($a) ?? [];
        return new self($s, Time::parse($a['first_seen'] ?? null), Json::str($a['invalidated'] ?? null),
            Time::parse($a['invalidated_at'] ?? null), NodeInfoCache::fromArray($a['nodeinfo_cache'] ?? null),
            Time::parse($a['secondary_checked_at'] ?? null));
    }

    /** A deep copy. */
    public function copy(): self
    {
        return self::fromArray(json_decode(json_encode($this->toArray(), Json::FLAGS), false, 512, JSON_THROW_ON_ERROR));
    }
}
