<?php

declare(strict_types=1);

namespace Fediprobe;

/** What is kept about one host. The JSON shape matches the Go module's FileStore. */
final class Record
{
    public function __construct(
        public Caps $caps,
        public ?\DateTimeImmutable $probedAt = null,
        public ?\DateTimeImmutable $nodeInfoAt = null,
        public ?\DateTimeImmutable $firstSeen = null,
    ) {
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        $a = ['caps' => $this->caps->toArray(), 'probed_at' => self::time($this->probedAt)];
        if ($this->nodeInfoAt !== null) {
            $a['nodeinfo_at'] = self::time($this->nodeInfoAt);
        }
        $a['first_seen'] = self::time($this->firstSeen);
        return $a;
    }

    /** @param array<string,mixed> $a */
    public static function fromArray(array $a): self
    {
        $t = static function (mixed $s): ?\DateTimeImmutable {
            if (!is_string($s) || $s === '' || str_starts_with($s, '0001-01-01')) {
                return null;
            }
            // Go writes up to nanoseconds; PHP keeps microseconds
            $s = preg_replace('/(\.\d{6})\d+/', '$1', $s);
            return new \DateTimeImmutable($s);
        };
        return new self(
            Caps::fromArray((array) ($a['caps'] ?? [])),
            $t($a['probed_at'] ?? null),
            $t($a['nodeinfo_at'] ?? null),
            $t($a['first_seen'] ?? null),
        );
    }

    private static function time(?\DateTimeImmutable $t): string
    {
        return $t === null ? '0001-01-01T00:00:00Z' : $t->format('Y-m-d\TH:i:s.uP');
    }
}
