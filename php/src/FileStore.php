<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Keeps Records in one JSON file (the same format as the Go module's
 * FileStore), read and rewritten on every call under an exclusive lock.
 * A small cache for a CLI or a single site, not a database.
 */
final class FileStore implements Store
{
    public function __construct(private readonly string $path)
    {
    }

    public function get(string $host): ?Record
    {
        return $this->locked(fn (array $m) => $m[$host] ?? null);
    }

    public function put(Record $rec): void
    {
        $this->locked(function (array $m) use ($rec) {
            $m[$rec->caps->host] = $rec;
            ksort($m, SORT_STRING);
            $out = [];
            foreach ($m as $h => $r) {
                $out[$h] = $r->toArray();
            }
            $json = json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
            $tmp = tempnam(dirname($this->path), '.fediprobe-');
            if ($tmp === false || file_put_contents($tmp, $json . "\n") === false || !rename($tmp, $this->path)) {
                if ($tmp !== false) {
                    @unlink($tmp);
                }
                throw new \RuntimeException('fediprobe: cannot write ' . $this->path);
            }
            return null;
        });
    }

    public function list(): array
    {
        return $this->locked(function (array $m) {
            ksort($m, SORT_STRING);
            return array_values($m);
        });
    }

    /**
     * @template T
     * @param callable(array<string,Record>):T $f
     * @return T
     */
    private function locked(callable $f): mixed
    {
        $lock = fopen($this->path . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            throw new \RuntimeException('fediprobe: cannot lock ' . $this->path);
        }
        try {
            return $f($this->load());
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** @return array<string,Record> */
    private function load(): array
    {
        if (!is_file($this->path)) {
            return [];
        }
        $b = file_get_contents($this->path);
        if ($b === false) {
            throw new \RuntimeException('fediprobe: cannot read ' . $this->path);
        }
        if (trim($b) === '') {
            return [];
        }
        $m = [];
        foreach ((array) json_decode($b, true, 512, JSON_THROW_ON_ERROR) as $h => $a) {
            $m[(string) $h] = Record::fromArray((array) $a);
        }
        return $m;
    }
}
