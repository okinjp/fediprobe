<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Reference information, never decided on (spec section 13): what NodeInfo
 * and /api/v2/instance said, when they were read anyway.
 */
final class Info
{
    /** @var array{name:string,version:string,repository:string,homepage:string}|null */
    public ?array $software = null;
    /** @var list<string> */
    public array $protocols = [];
    public ?bool $openRegistrations = null;
    /** @var array{total:?int,activeMonth:?int,localPosts:?int}|null self-reported */
    public ?array $usage = null;
    /** NodeInfo's metadata as decoded (objects as \stdClass), at most 16 KiB of JSON */
    public mixed $metadata = null;
    public string $mastodonVersion = '';
    /** @var array<string,int> */
    public array $apiVersions = [];
    public ?\DateTimeImmutable $nodeInfoCheckedAt = null;

    public function isEmpty(): bool
    {
        return $this->software === null && $this->protocols === [] && $this->openRegistrations === null && $this->usage === null
            && $this->metadata === null && $this->mastodonVersion === '' && $this->apiVersions === [] && $this->nodeInfoCheckedAt === null;
    }

    /** A copy holding only what NodeInfo gave. */
    public function nodeInfoPart(): self
    {
        $i = clone $this;
        $i->mastodonVersion = '';
        $i->apiVersions = [];
        return $i;
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        $a = [];
        if ($this->software !== null) {
            $s = ['name' => $this->software['name']];
            foreach (['version', 'repository', 'homepage'] as $k) {
                if ($this->software[$k] !== '') {
                    $s[$k] = $this->software[$k];
                }
            }
            $a['software'] = $s;
        }
        if ($this->protocols !== []) {
            $a['protocols'] = $this->protocols;
        }
        if ($this->openRegistrations !== null) {
            $a['open_registrations'] = $this->openRegistrations;
        }
        if ($this->usage !== null) {
            $u = [];
            $users = array_filter(['total' => $this->usage['total'], 'activeMonth' => $this->usage['activeMonth']], fn ($v) => $v !== null);
            if ($users !== []) {
                $u['users'] = $users;
            }
            if ($this->usage['localPosts'] !== null) {
                $u['localPosts'] = $this->usage['localPosts'];
            }
            $a['usage'] = $u;
        }
        if ($this->metadata !== null) {
            $a['metadata'] = $this->metadata;
        }
        if ($this->mastodonVersion !== '') {
            $a['mastodon_version'] = $this->mastodonVersion;
        }
        if ($this->apiVersions !== []) {
            $v = $this->apiVersions;
            ksort($v, SORT_STRING);
            $a['api_versions'] = (object) $v;
        }
        if ($this->nodeInfoCheckedAt !== null) {
            $a['nodeinfo_checked_at'] = Time::format($this->nodeInfoCheckedAt);
        }
        return $a;
    }

    public static function fromArray(mixed $a): ?self
    {
        $a = Json::arr($a);
        if ($a === null) {
            return null;
        }
        $i = new self();
        $s = Json::arr($a['software'] ?? null);
        if ($s !== null) {
            $i->software = ['name' => Json::str($s['name'] ?? null), 'version' => Json::str($s['version'] ?? null),
                'repository' => Json::str($s['repository'] ?? null), 'homepage' => Json::str($s['homepage'] ?? null)];
        }
        $i->protocols = Json::strs($a['protocols'] ?? null);
        $i->openRegistrations = is_bool($a['open_registrations'] ?? null) ? $a['open_registrations'] : null;
        $u = Json::arr($a['usage'] ?? null);
        if ($u !== null) {
            $users = Json::arr($u['users'] ?? null) ?? [];
            $i->usage = ['total' => Json::int($users['total'] ?? null), 'activeMonth' => Json::int($users['activeMonth'] ?? null),
                'localPosts' => Json::int($u['localPosts'] ?? null)];
        }
        $i->metadata = $a['metadata'] ?? null;
        $i->mastodonVersion = Json::str($a['mastodon_version'] ?? null);
        foreach (Json::arr($a['api_versions'] ?? null) ?? [] as $k => $v) {
            if (($n = Json::int($v)) !== null) {
                $i->apiVersions[(string) $k] = $n;
            }
        }
        $i->nodeInfoCheckedAt = Time::parse($a['nodeinfo_checked_at'] ?? null);
        return $i;
    }

    /** Reads a NodeInfo 2.x document; null without software.name. */
    public static function fromNodeInfo(mixed $v): ?self
    {
        $m = Json::arr($v);
        $sw = Json::arr($m['software'] ?? null);
        $name = Json::str($sw['name'] ?? null);
        if ($name === '') {
            return null;
        }
        $i = new self();
        $i->software = ['name' => Json::clip($name), 'version' => Json::clip(Json::str($sw['version'] ?? null)),
            'repository' => Json::clip(Json::str($sw['repository'] ?? null)), 'homepage' => Json::clip(Json::str($sw['homepage'] ?? null))];
        $i->protocols = Json::strs($m['protocols'] ?? null, Json::ARRAY_LIMIT);
        $i->openRegistrations = is_bool($m['openRegistrations'] ?? null) ? $m['openRegistrations'] : null;
        $u = Json::arr($m['usage'] ?? null);
        if ($u !== null) {
            $users = Json::arr($u['users'] ?? null) ?? [];
            $count = fn (mixed $x): ?int => ($n = Json::int($x)) !== null && $n >= 0 ? $n : null;
            $us = ['total' => $count($users['total'] ?? null), 'activeMonth' => $count($users['activeMonth'] ?? null), 'localPosts' => $count($u['localPosts'] ?? null)];
            if ($us['total'] !== null || $us['activeMonth'] !== null || $us['localPosts'] !== null) {
                $i->usage = $us;
            }
        }
        $md = $m['metadata'] ?? null;
        if ($md !== null) {
            try {
                if (strlen(json_encode($md, Json::FLAGS)) <= 16 << 10) {
                    $i->metadata = $md;
                }
            } catch (\JsonException) {
            }
        }
        return $i;
    }
}
