<?php

declare(strict_types=1);

namespace Fediprobe;

final class Response
{
    public function __construct(
        public readonly int $status,
        public readonly string $contentType,
        public readonly string $body,
    ) {
    }
}
