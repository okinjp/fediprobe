<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * The host resolves only to non-public addresses (spec/addresses.json) and
 * private addresses are not allowed: nothing was asked and nothing is
 * recorded. Go: ErrNonPublic.
 */
final class NonPublic extends \RuntimeException
{
}
