<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Answers "which API and sign-in method does this host offer" from its
 * Store, and probes only when the Policy says the record is due.
 *
 * PHP serves one request per process, so concurrent sign-ins to one host
 * are not merged here as the Go Resolver does; a FileStore's lock keeps the
 * file consistent, and a database Store can add a per-host lock.
 */
final class Resolver
{
    /** @var \Closure():\DateTimeImmutable */
    private \Closure $now;

    public function __construct(
        private readonly Prober $prober,
        private readonly Store $store,
        private readonly Policy $policy = new Policy(),
        ?callable $now = null,
    ) {
        $this->now = \Closure::fromCallable($now ?? fn () => new \DateTimeImmutable());
    }

    /**
     * @param string $input a host, @user@host or a URL
     * @param bool $stale the caller's evidence that the record is wrong
     * @return array{Caps,bool} the capabilities, and whether they came from the store
     * @throws \InvalidArgumentException for input that is not a host
     */
    public function resolve(string $input, bool $stale = false): array
    {
        $host = Host::normalize($input);
        $rec = $this->store->get($host);
        $t = ($this->now)();
        [$probe, $withNI] = $this->policy->due($rec, $t, $stale);
        if (!$probe) {
            return [$rec->caps, true];
        }
        $c = $this->prober->probe($host, $withNI);
        if ($c->nonPublic) {
            return [$c, false]; // never recorded
        }
        $next = new Record($c, $t, null, $t);
        if ($rec !== null) {
            $next->firstSeen = $rec->firstSeen ?? $t;
            $next->nodeInfoAt = $rec->nodeInfoAt;
        }
        $ni = $c->probes[Caps::PROBE_NODEINFO] ?? '';
        if ($ni !== '' && $ni !== Caps::UNKNOWN) {
            $next->nodeInfoAt = $t;
        } elseif ($rec !== null) {
            $c->software = $rec->caps->software;
            $c->version = $rec->caps->version;
        }
        $this->store->put($next);
        return [$c, false];
    }
}
