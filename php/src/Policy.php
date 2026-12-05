<?php

declare(strict_types=1);

namespace Fediprobe;

/** When a host recorded before is probed again (SPEC.md section 7). Durations in seconds. */
final class Policy
{
    public function __construct(
        public readonly int $found = 7 * 86400,
        public readonly int $notFound = 86400,
        public readonly int $undetermined = 3600,
        public readonly int $nodeInfo = 30 * 86400,
    ) {
    }

    /**
     * Whether the host of $rec (null: never probed) is probed now, and whether
     * that probe also reads NodeInfo. $stale is the caller's evidence that the
     * record is wrong (a sign-in on the recorded method failed).
     *
     * @return array{bool,bool}
     */
    public function due(?Record $rec, \DateTimeImmutable $now, bool $stale): array
    {
        if ($rec === null || $rec->probedAt === null || $rec->caps->nonPublic) {
            return [true, true];
        }
        $c = $rec->caps;
        if ($c->undetermined) {
            $ttl = $this->undetermined;
        } elseif ($c->auth === '') {
            $ttl = $this->notFound;
        } else {
            $ttl = $stale ? 0 : $this->found;
        }
        if (self::seconds($rec->probedAt, $now) < $ttl) {
            return [false, false];
        }
        return [true, $rec->nodeInfoAt === null || self::seconds($rec->nodeInfoAt, $now) >= $this->nodeInfo];
    }

    private static function seconds(\DateTimeImmutable $from, \DateTimeImmutable $to): float
    {
        return (float) $to->format('U.u') - (float) $from->format('U.u');
    }
}
