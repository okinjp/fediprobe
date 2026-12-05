<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Sends one request. Implementations must not follow redirects, must not
 * send credentials, and must refuse non-public addresses (BlockedAddress).
 */
interface Transport
{
    /**
     * @param array<string,string> $headers
     * @throws NetworkError    connection failure or timeout
     * @throws BlockedAddress  the host has no public address
     */
    public function send(string $method, string $url, ?string $body, array $headers): Response;
}
