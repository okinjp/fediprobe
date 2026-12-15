package fediprobe

import (
	"context"
	"sync"
	"time"
)

// Record is what a Store keeps about one host: the Server (Cached unset)
// and what is needed to ask it again considerately.
type Record struct {
	Server
	FirstSeen time.Time `json:"first_seen,omitzero"`
	// SecondaryCheckedAt is when the Mastodon side alone was asked after the
	// record was probed (Resolver.AlsoMastodon); zero: with the probe, at
	// CheckedAt.
	SecondaryCheckedAt time.Time `json:"secondary_checked_at,omitzero"`
	// Invalidated is the app's report that the record was wrong (Invalidate).
	Invalidated   string        `json:"invalidated,omitempty"`
	InvalidatedAt time.Time     `json:"invalidated_at,omitzero"`
	NodeInfo      NodeInfoCache `json:"nodeinfo_cache,omitzero"`
}

// Store keeps Records by host. Get returns nil, nil for a host never seen.
// A shared probe service is a Store behind an HTTP API; nothing else here
// changes.
type Store interface {
	Get(ctx context.Context, host string) (*Record, error)
	Put(ctx context.Context, rec Record) error
}

// Lister is a Store that can list everything it keeps (for statistics).
type Lister interface {
	List(ctx context.Context) ([]Record, error)
}

// Resolver answers "which API and sign-in method does this host offer" from
// its Store, and asks the host only when Policy says the record is due.
// Concurrent calls for one host share one probe.
type Resolver struct {
	Prober *Prober
	Store  Store
	Policy Policy
	Now    func() time.Time // nil: time.Now
	// AlsoMastodon also probes the Mastodon side of Misskey hosts with a
	// sign-in (Options.AlsoMastodon). A record kept without it gets the
	// Mastodon side added on the next Resolve, without probing the Misskey
	// side again (Policy.SecondaryDue). Set it before use. Off, records are
	// returned as they are, with or without a Secondary.
	AlsoMastodon bool
	// NoIndieAuth skips the IndieAuth home page check of a host answering
	// neither API (Options.NoIndieAuth). Set it before use. Records are
	// returned as they are: one probed with the check may still carry an
	// IndieAuth sign-in, and one probed without it may call an IndieAuth
	// host unsupported until it is due or invalidated.
	NoIndieAuth bool

	mu       sync.Mutex
	inflight map[string]*flight
}

type flight struct {
	done chan struct{}
	res  Server
	err  error
}

// NewResolver returns a Resolver with DefaultPolicy.
func NewResolver(p *Prober, s Store) *Resolver {
	return &Resolver{Prober: p, Store: s, Policy: DefaultPolicy}
}

func (r *Resolver) now() time.Time {
	t := time.Now()
	if r.Now != nil {
		t = r.Now()
	}
	return t.UTC().Truncate(time.Second)
}

// Resolve normalizes input (a host, @user@host or a URL) and returns what
// is known about the host. Errors: an invalid input, ErrNonPublic (not
// recorded), or the Store's.
//
// A due record is probed again. When only NodeInfo is due, NodeInfo is
// checked (conditionally); a changed software name or version probes again.
func (r *Resolver) Resolve(ctx context.Context, input string) (Server, error) {
	host, err := NormalizeHost(input)
	if err != nil {
		return Server{}, err
	}
	return r.once(ctx, "resolve "+host, func() (Server, error) { return r.resolve(ctx, host) })
}

// Features returns the host's Features (spec section 7), asking the host
// once per probe of it: they are kept with the record until it is probed
// again. Features with an Unknown CustomEmoji or Search are kept for
// Policy.Undetermined only, and then asked again (Policy.FeaturesDue).
func (r *Resolver) Features(ctx context.Context, input string) (Server, error) {
	host, err := NormalizeHost(input)
	if err != nil {
		return Server{}, err
	}
	return r.once(ctx, "features "+host, func() (Server, error) {
		s, err := r.resolve(ctx, host)
		if err != nil || !r.Policy.FeaturesDue(s.Features, r.now()) {
			return s, err
		}
		p := *r.Prober
		p.Now = r.now
		s, err = p.Features(ctx, s)
		if err != nil {
			return s, err
		}
		rec, err := r.Store.Get(ctx, host)
		if err != nil || rec == nil {
			return s, err
		}
		rec.Features, rec.Info, rec.MastodonStage, rec.MastodonAPIVersion = s.Features, s.Info, s.MastodonStage, s.MastodonAPIVersion
		s.Cached = false
		return s, r.Store.Put(ctx, *rec)
	})
}

// Invalidate reports that the record of host was wrong: a sign-in on the
// recorded method failed, an endpoint answered 404. The next Resolve probes
// again. An undetermined record is left as it is (a blocked host is not
// asked sooner); an unsupported one keeps its interval.
func (r *Resolver) Invalidate(ctx context.Context, input, reason string) error {
	host, err := NormalizeHost(input)
	if err != nil {
		return err
	}
	rec, err := r.Store.Get(ctx, host)
	if err != nil || rec == nil || rec.Status == StatusUndetermined {
		return err
	}
	rec.Invalidated, rec.InvalidatedAt = clip(reason, stringLimit), r.now()
	if rec.Invalidated == "" {
		rec.Invalidated = "invalidated"
	}
	return r.Store.Put(ctx, *rec)
}

func (r *Resolver) once(ctx context.Context, key string, f func() (Server, error)) (Server, error) {
	r.mu.Lock()
	if fl, ok := r.inflight[key]; ok {
		r.mu.Unlock()
		select {
		case <-fl.done:
			return fl.res, fl.err
		case <-ctx.Done():
			return Server{}, ctx.Err()
		}
	}
	if r.inflight == nil {
		r.inflight = map[string]*flight{}
	}
	fl := &flight{done: make(chan struct{})}
	r.inflight[key] = fl
	r.mu.Unlock()

	fl.res, fl.err = f()
	r.mu.Lock()
	delete(r.inflight, key)
	r.mu.Unlock()
	close(fl.done)
	return fl.res, fl.err
}

func (r *Resolver) resolve(ctx context.Context, host string) (Server, error) {
	rec, err := r.Store.Get(ctx, host)
	if err != nil {
		return Server{}, err
	}
	now := r.now()
	probe, withNI := r.Policy.Due(rec, now)
	addSec := !probe && r.AlsoMastodon && r.Policy.SecondaryDue(rec, now)
	if !probe && !withNI && !addSec {
		s := rec.Server
		s.Cached = true
		return s, nil
	}
	p := *r.Prober
	p.Now = func() time.Time { return now }
	if !probe {
		next := rec.clone()
		changed := false
		if withNI {
			run := p.newRun(ctx, host)
			changed = run.nodeInfo(&next, rec, r.Policy)
			if run.refused {
				return Server{}, ErrNonPublic
			}
		}
		if !changed {
			if addSec {
				if err := p.addSecondary(ctx, &next); err != nil {
					return Server{}, err
				}
			}
			next.Cached = false
			return next.Server, r.Store.Put(ctx, next)
		}
		rec, withNI = &next, false // the software changed: probe again
	}
	next, err := p.probe(ctx, host, rec, withNI, r.AlsoMastodon, r.NoIndieAuth, r.Policy)
	if err != nil {
		return Server{}, err
	}
	return next.Server, r.Store.Put(ctx, next)
}
