<?php

declare(strict_types=1);

namespace Fediprobe;

final class Response
{
    /** @param array<string,list<string>> $headers lower-case name => values */
    public function __construct(
        public readonly int $status,
        public readonly string $contentType,
        public readonly string $body,
        public readonly array $headers = [],
    ) {
    }

    /** The first value of a header, or ''. */
    public function header(string $name): string
    {
        return $this->headers[strtolower($name)][0] ?? '';
    }
}
