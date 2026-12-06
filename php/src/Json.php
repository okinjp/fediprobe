<?php

declare(strict_types=1);

namespace Fediprobe;

/** @internal Reading decoded JSON (objects as \stdClass) tolerantly. */
final class Json
{
    public const STRING_LIMIT = 200;
    public const ARRAY_LIMIT = 32;
    /** scopes_supported (kmyblue lists 32 and more) */
    public const SCOPES_LIMIT = 128;
    public const FLAGS = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR;

    /** @return array<string,mixed>|null an object's properties */
    public static function arr(mixed $v): ?array
    {
        return $v instanceof \stdClass ? get_object_vars($v) : (is_array($v) && !array_is_list($v) ? $v : ($v === [] ? [] : null));
    }

    public static function str(mixed $v): string
    {
        return is_string($v) ? $v : '';
    }

    public static function clip(string $s, int $n = self::STRING_LIMIT): string
    {
        return mb_strlen($s) > $n ? mb_substr($s, 0, $n) : $s;
    }

    /** @return list<string> the strings of an array, each clipped, at most $max (0: all) */
    public static function strs(mixed $v, int $max = 0): array
    {
        $out = [];
        foreach (is_array($v) && array_is_list($v) ? $v : [] as $x) {
            if (is_string($x)) {
                if ($max > 0 && count($out) >= $max) {
                    break;
                }
                $out[] = self::clip($x);
            }
        }
        return $out;
    }

    /** A JSON number that is a whole number. */
    public static function int(mixed $v): ?int
    {
        if (is_int($v)) {
            return $v;
        }
        if (is_float($v) && floor($v) === $v && abs($v) < 9.0e18) {
            return (int) $v;
        }
        return null;
    }

    /** Encodes as the Go module does (two-space indent, no HTML escaping). */
    public static function encode(mixed $v): string
    {
        $s = json_encode($v, self::FLAGS | JSON_PRETTY_PRINT);
        return (string) preg_replace_callback('/^( +)/m', fn (array $m) => str_repeat(' ', intdiv(strlen($m[1]), 2)), $s);
    }
}
