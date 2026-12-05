<?php

declare(strict_types=1);

namespace Fediprobe;

/** What a conditional NodeInfo request needs: validators and times per document. */
final class NodeInfoCache
{
    /** @var array{etag:string,last_modified:string,checked_at:?\DateTimeImmutable,expires_at:?\DateTimeImmutable} */
    public array $wellKnown = self::EMPTY;
    /** path?query of the document on the host */
    public string $href = '';
    /** @var array{etag:string,last_modified:string,checked_at:?\DateTimeImmutable,expires_at:?\DateTimeImmutable} */
    public array $document = self::EMPTY;

    public const EMPTY = ['etag' => '', 'last_modified' => '', 'checked_at' => null, 'expires_at' => null];

    /** Whether NodeInfo is to be checked again. */
    public function due(\DateTimeImmutable $now): bool
    {
        return Time::reached($now, $this->href !== '' ? $this->document['expires_at'] : $this->wellKnown['expires_at']);
    }

    /** @return array<string,string> */
    public static function conditional(array $v): array
    {
        $h = [];
        if ($v['etag'] !== '') {
            $h['If-None-Match'] = $v['etag'];
        }
        if ($v['last_modified'] !== '') {
            $h['If-Modified-Since'] = $v['last_modified'];
        }
        return $h;
    }

    public function isEmpty(): bool
    {
        return $this->wellKnown === self::EMPTY && $this->href === '' && $this->document === self::EMPTY;
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        $a = [];
        if ($this->wellKnown !== self::EMPTY) {
            $a['well_known'] = self::v($this->wellKnown);
        }
        if ($this->href !== '') {
            $a['href'] = $this->href;
        }
        if ($this->document !== self::EMPTY) {
            $a['document'] = self::v($this->document);
        }
        return $a;
    }

    public static function fromArray(mixed $a): self
    {
        $c = new self();
        $a = Json::arr($a) ?? [];
        $c->wellKnown = self::readV($a['well_known'] ?? null);
        $c->href = Json::str($a['href'] ?? null);
        $c->document = self::readV($a['document'] ?? null);
        return $c;
    }

    private static function v(array $v): array
    {
        $o = [];
        if ($v['etag'] !== '') {
            $o['etag'] = $v['etag'];
        }
        if ($v['last_modified'] !== '') {
            $o['last_modified'] = $v['last_modified'];
        }
        if ($v['checked_at'] !== null) {
            $o['checked_at'] = Time::format($v['checked_at']);
        }
        if ($v['expires_at'] !== null) {
            $o['expires_at'] = Time::format($v['expires_at']);
        }
        return $o;
    }

    private static function readV(mixed $a): array
    {
        $a = Json::arr($a) ?? [];
        return ['etag' => Json::str($a['etag'] ?? null), 'last_modified' => Json::str($a['last_modified'] ?? null),
            'checked_at' => Time::parse($a['checked_at'] ?? null), 'expires_at' => Time::parse($a['expires_at'] ?? null)];
    }
}
