<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Prober::lookupAccountHost: a 429, a 5xx or a network error; the reason
 * (rate_limited, server_error, network) is the message. Try later, or
 * Resolve the domain as it is for now. Go: ErrAccountHostTemporary.
 */
final class AccountHostTemporary extends \RuntimeException
{
}
