<?php

declare(strict_types=1);

namespace Fediprobe;

final class MemoryStore implements Store
{
    /** @var array<string,Record> */
    private array $m = [];

    public function get(string $host): ?Record
    {
        return isset($this->m[$host]) ? $this->m[$host]->copy() : null;
    }

    public function put(Record $rec): void
    {
        $this->m[$rec->server->host] = $rec->copy();
    }

    public function list(): array
    {
        ksort($this->m, SORT_STRING);
        return array_map(fn (Record $r) => $r->copy(), array_values($this->m));
    }
}
