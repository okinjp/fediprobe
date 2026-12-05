<?php

declare(strict_types=1);

namespace Fediprobe;

/** @internal Times are RFC 3339 in UTC, to the second, as the Go module writes them. */
final class Time
{
    public static function now(): \DateTimeImmutable
    {
        return self::utc(new \DateTimeImmutable());
    }

    public static function utc(\DateTimeImmutable $t): \DateTimeImmutable
    {
        return (new \DateTimeImmutable('@' . $t->getTimestamp()))->setTimezone(new \DateTimeZone('UTC'));
    }

    public static function format(?\DateTimeImmutable $t): ?string
    {
        return $t?->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z');
    }

    public static function parse(mixed $s): ?\DateTimeImmutable
    {
        if (!is_string($s) || $s === '' || str_starts_with($s, '0001-01-01')) {
            return null;
        }
        $s = preg_replace('/(\.\d{6})\d+/', '$1', $s); // Go may write nanoseconds
        try {
            return self::utc(new \DateTimeImmutable($s));
        } catch (\Exception) {
            return null;
        }
    }

    public static function addSeconds(\DateTimeImmutable $t, int $s): \DateTimeImmutable
    {
        return (new \DateTimeImmutable('@' . ($t->getTimestamp() + $s)))->setTimezone(new \DateTimeZone('UTC'));
    }

    /** $a is at or after $b ($b null: always). */
    public static function reached(\DateTimeImmutable $a, ?\DateTimeImmutable $b): bool
    {
        return $b === null || $a->getTimestamp() >= $b->getTimestamp();
    }
}
