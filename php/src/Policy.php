<?php

declare(strict_types=1);

namespace Fediprobe;

/** When a host recorded before is asked again (SPEC.md section 8). Durations in seconds. */
final class Policy
{
    public function __construct(
        public readonly int $found = 7 * 86400,
        public readonly int $notFound = 86400,
        public readonly int $undetermined = 3600,
        /** the least time a NodeInfo document is kept */
        public readonly int $nodeInfo = 86400,
        /** the most a NodeInfo document is kept; default and limit for the well-known index */
        public readonly int $nodeInfoMax = 7 * 86400,
    ) {
    }

    /**
     * Whether the host of $rec (null: never probed) is probed now, and
     * whether NodeInfo is checked now (also without a probe). A record
     * invalidated after it was probed is due at once when it found a
     * sign-in; an invalidated undetermined or unsupported record still waits.
     *
     * @return array{bool,bool}
     */
    public function due(?Record $rec, \DateTimeImmutable $now): array
    {
        if ($rec === null || $rec->server->checkedAt === null) {
            return [true, true];
        }
        $s = $rec->server;
        if ($s->undetermined()) {
            $ttl = $this->undetermined;
        } elseif ($s->signIn === []) {
            $ttl = $this->notFound;
        } else {
            $ttl = $this->found;
            if ($rec->invalidatedAt !== null && $rec->invalidatedAt->getTimestamp() >= $s->checkedAt->getTimestamp()) {
                $ttl = 0;
            }
        }
        return [$now->getTimestamp() - $s->checkedAt->getTimestamp() >= $ttl, $rec->nodeInfo->due($now)];
    }

    /**
     * Whether the features kept with a record (null: none) are asked again
     * now. Features that are all yes or no are kept until the host is probed
     * again; an unknown customEmoji or search is kept for $undetermined
     * only, counted from their checked_at. An unknown emojiReaction does
     * not expire them: no declaration is a stable, expected answer, and
     * expiring on it would re-ask declaration-less hosts every
     * $undetermined forever. An empty emojiReaction (a record from before
     * the field) is due once, so old records pick the field up.
     */
    public function featuresDue(?Features $f, \DateTimeImmutable $now): bool
    {
        if ($f === null || $f->emojiReaction === '') {
            return true;
        }
        if ($f->customEmoji !== Server::UNKNOWN && $f->search !== Server::UNKNOWN) {
            return false;
        }
        return $f->checkedAt === null || $now->getTimestamp() - $f->checkedAt->getTimestamp() >= $this->undetermined;
    }

    /**
     * Whether the Mastodon side of a recorded Misskey host is asked now
     * (Resolver's alsoMastodon; spec section 8): a Misskey record with a
     * sign-in whose Mastodon timeline was never asked, or whose Mastodon side
     * was cut off or blocked (mastodon_htl unknown, or yes without a
     * secondary) $undetermined ago, counted from secondary_checked_at
     * (null: checked_at).
     */
    public function secondaryDue(?Record $rec, \DateTimeImmutable $now): bool
    {
        $s = $rec?->server;
        if ($s === null || $s->api !== Server::API_MISSKEY || $s->status !== Server::STATUS_OK || $s->signIn === []) {
            return false;
        }
        $v = $s->probes[Server::PROBE_MASTODON_HTL] ?? null;
        if ($v === null) {
            return true;
        }
        if ($v === Server::NO || $s->secondary !== null) {
            return false;
        }
        $at = $rec->secondaryCheckedAt ?? $s->checkedAt;
        return $at === null || $now->getTimestamp() - $at->getTimestamp() >= $this->undetermined;
    }

    /** How long a NodeInfo document is kept, given its Cache-Control. */
    public function documentTTL(string $cacheControl): int
    {
        $ma = self::maxAge($cacheControl);
        return min(max($this->nodeInfo, $ma ?? 0), $this->nodeInfoMax);
    }

    /** How long /.well-known/nodeinfo is kept: its max-age, at most (and by default) nodeInfoMax. */
    public function wellKnownTTL(string $cacheControl): int
    {
        $ma = self::maxAge($cacheControl);
        return $ma === null ? $this->nodeInfoMax : min($ma, $this->nodeInfoMax);
    }

    /** Cache-Control max-age in seconds; no-store / no-cache are 0; null when absent. */
    public static function maxAge(string $cc): ?int
    {
        $d = null;
        foreach (explode(',', $cc) as $part) {
            $p = strtolower(trim($part));
            if ($p === 'no-store' || $p === 'no-cache') {
                return 0;
            }
            if (str_starts_with($p, 'max-age=') && preg_match('/^\d+$/', $n = trim(substr($p, 8), '"'))) {
                $d = (int) min((float) $n, 2147483648.0);
            }
        }
        return $d;
    }
}
