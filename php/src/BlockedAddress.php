<?php

declare(strict_types=1);

namespace Fediprobe;

/** The host resolves only to non-public addresses (spec/addresses.json). */
final class BlockedAddress extends \RuntimeException
{
}
