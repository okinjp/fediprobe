<?php

declare(strict_types=1);

namespace Fediprobe;

/** The store's JSON, schema 1 (spec/SPEC.md section 8): {"schema": 1, "hosts": {...}}. */
final class StoreFile
{
    public const SCHEMA = 1;

    /**
     * A file of the format before schema 1 (a map of hosts at the top) reads
     * as empty: it is a cache and is probed again. A newer schema is an error.
     *
     * @return array<string,Record>
     */
    public static function read(string $json): array
    {
        if (trim($json) === '') {
            return [];
        }
        $v = json_decode($json, false, 512, JSON_THROW_ON_ERROR);
        if (!$v instanceof \stdClass || !property_exists($v, 'schema')) {
            return []; // the old format
        }
        if ($v->schema !== self::SCHEMA) {
            throw new \RuntimeException('fediprobe: store schema ' . json_encode($v->schema) . ' is not supported');
        }
        $m = [];
        foreach (Json::arr($v->hosts ?? null) ?? [] as $h => $r) {
            if ($r instanceof \stdClass) {
                $m[(string) $h] = Record::fromArray($r);
            }
        }
        return $m;
    }

    /**
     * The same bytes the Go module writes for the same records.
     *
     * @param array<string,Record> $records
     */
    public static function write(array $records): string
    {
        ksort($records, SORT_STRING);
        $hosts = [];
        foreach ($records as $h => $r) {
            $hosts[(string) $h] = $r->toArray();
        }
        return Json::encode(['schema' => self::SCHEMA, 'hosts' => (object) $hosts]) . "\n";
    }
}
