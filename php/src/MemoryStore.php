<?php

declare(strict_types=1);

namespace Fediprobe;

final class MemoryStore implements Store
{
    /** @var array<string,Record> */
    private array $m = [];

    public function get(string $host): ?Record
    {
        return isset($this->m[$host]) ? clone $this->m[$host] : null;
    }

    public function put(Record $rec): void
    {
        $this->m[$rec->caps->host] = clone $rec;
    }

    public function list(): array
    {
        ksort($this->m, SORT_STRING);
        return array_values($this->m);
    }
}
