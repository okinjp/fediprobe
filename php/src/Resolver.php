<?php

declare(strict_types=1);

namespace Fediprobe;

/**
 * Answers "which API and sign-in method does this host offer" from its
 * Store, and asks the host only when the Policy says the record is due.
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
        /**
         * also probe the Mastodon side of Misskey hosts with a sign-in
         * (Prober::probe's $alsoMastodon); a record kept without it gets the
         * Mastodon side added on the next resolve (Policy::secondaryDue).
         * Off, records are returned as they are.
         */
        private readonly bool $alsoMastodon = false,
        /**
         * skip the IndieAuth home page check of a host answering neither
         * API (Prober::probe's $noIndieAuth). Records are returned as they
         * are: one probed with the check may still carry an IndieAuth
         * sign-in, and one probed without it may call an IndieAuth host
         * unsupported until it is due or invalidated.
         */
        private readonly bool $noIndieAuth = false,
    ) {
        $this->now = \Closure::fromCallable($now ?? fn () => new \DateTimeImmutable());
    }

    /**
     * What is known about the host of $input (a host, @user@host or a URL).
     * A due record is probed again; when only NodeInfo is due, NodeInfo is
     * checked (conditionally) and a changed software name or version
     * probes again.
     *
     * @throws \InvalidArgumentException input that is not a host
     * @throws NonPublic                 non-public address (not recorded)
     */
    public function resolve(string $input): Server
    {
        return $this->resolveHost(Host::normalize($input));
    }

    /**
     * The host's features (spec section 7), asked once per probe of the
     * host: they are kept with the record until it is probed again. Features
     * with an unknown customEmoji or search are kept for the Policy's undetermined
     * interval only, and then asked again (Policy::featuresDue).
     *
     * @throws \InvalidArgumentException|NonPublic
     */
    public function features(string $input): Server
    {
        $host = Host::normalize($input);
        $s = $this->resolveHost($host);
        if (!$this->policy->featuresDue($s->features, $this->now())) {
            return $s;
        }
        $s = $this->prober->features($s, $this->now());
        $s->cached = false;
        $rec = $this->store->get($host);
        if ($rec !== null) {
            $rec->server->features = $s->features;
            $rec->server->info = $s->info;
            $rec->server->mastodonStage = $s->mastodonStage;
            $rec->server->mastodonApiVersion = $s->mastodonApiVersion;
            $this->store->put($rec);
        }
        return $s;
    }

    /**
     * Reports that the record of the host was wrong (a sign-in on the
     * recorded method failed, an endpoint answered 404): the next resolve
     * probes again. An undetermined record is left as it is (a blocked host
     * is not asked sooner); an unsupported one keeps its interval.
     */
    public function invalidate(string $input, string $reason): void
    {
        $rec = $this->store->get(Host::normalize($input));
        if ($rec === null || $rec->server->undetermined()) {
            return;
        }
        $rec->invalidated = Json::clip($reason) ?: 'invalidated';
        $rec->invalidatedAt = $this->now();
        $this->store->put($rec);
    }

    private function now(): \DateTimeImmutable
    {
        return Time::utc(($this->now)());
    }

    private function resolveHost(string $host): Server
    {
        $rec = $this->store->get($host);
        $now = $this->now();
        [$probe, $withNI] = $this->policy->due($rec, $now);
        $addSec = !$probe && $this->alsoMastodon && $this->policy->secondaryDue($rec, $now);
        if (!$probe && !$withNI && !$addSec) {
            $s = $rec->server;
            $s->cached = true;
            return $s;
        }
        if (!$probe) {
            $next = $rec->copy();
            if (!$withNI || !$this->prober->refreshNodeInfo($next, $rec, $this->policy, $now)) {
                if ($addSec) {
                    $this->prober->addSecondary($next, $now);
                }
                $this->store->put($next);
                return $next->server;
            }
            [$rec, $withNI] = [$next, false]; // the software changed: probe again
        }
        $next = $this->prober->probeRecord($host, $rec, $withNI, $this->policy, $now, $this->alsoMastodon, $this->noIndieAuth);
        $this->store->put($next);
        return $next->server;
    }
}
