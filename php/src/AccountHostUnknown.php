<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Prober::lookupAccountHost: WebFinger did not name the server (404, not
 * JSON, no usable self link, a redirect that is not followed). Resolve the
 * account's domain as it is. Go: ErrAccountHostUnknown.
 */
final class AccountHostUnknown extends \RuntimeException
{
}
