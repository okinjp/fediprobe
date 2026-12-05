<?php

declare(strict_types=1);

namespace Fediprobe;

/** Keeps Records by host. get() returns null for a host never seen. */
interface Store
{
    public function get(string $host): ?Record;

    public function put(Record $rec): void;

    /** @return list<Record> sorted by host */
    public function list(): array;
}
