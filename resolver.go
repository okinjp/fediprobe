package fediprobe

import (
	"context"
	"sync"
	"time"
)

// Record is what is kept about one host: the latest probe, and the software
// name / version last read from NodeInfo (Caps.Software / Caps.Version are
// carried over when a probe did not read NodeInfo). The name is kept for
// statistics only.
type Record struct {
	Caps       Caps      `json:"caps"`
	ProbedAt   time.Time `json:"probed_at"`
	NodeInfoAt time.Time `json:"nodeinfo_at,omitzero"`
	FirstSeen  time.Time `json:"first_seen"`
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

// Result is what Resolve returns.
type Result struct {
	Caps
	// Cached: the record was fresh and the server was not contacted.
	Cached bool `json:"cached,omitempty"`
}

// Resolver answers "which API and sign-in method does this host offer" from
// its Store, and probes only when Policy says the record is due. Concurrent
// Resolve calls for one host share one probe.
type Resolver struct {
	Prober *Prober
	Store  Store
	Policy Policy
	Now    func() time.Time // nil: time.Now

	mu       sync.Mutex
	inflight map[string]*flight
}

type flight struct {
	done chan struct{}
	res  Result
	err  error
}

// NewResolver returns a Resolver with DefaultPolicy.
func NewResolver(p *Prober, s Store) *Resolver {
	return &Resolver{Prober: p, Store: s, Policy: DefaultPolicy}
}

// Resolve normalizes input (a host, @user@host or a URL) and returns the
// host's capabilities. stale is the caller's evidence that the record is
// wrong (see Policy.Due). A non-public host is answered (NonPublic) but not
// recorded.
func (r *Resolver) Resolve(ctx context.Context, input string, stale bool) (Result, error) {
	host, err := NormalizeHost(input)
	if err != nil {
		return Result{}, err
	}
	r.mu.Lock()
	if f, ok := r.inflight[host]; ok {
		r.mu.Unlock()
		select {
		case <-f.done:
			return f.res, f.err
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
	}
	if r.inflight == nil {
		r.inflight = map[string]*flight{}
	}
	f := &flight{done: make(chan struct{})}
	r.inflight[host] = f
	r.mu.Unlock()

	f.res, f.err = r.resolve(ctx, host, stale)
	r.mu.Lock()
	delete(r.inflight, host)
	r.mu.Unlock()
	close(f.done)
	return f.res, f.err
}

func (r *Resolver) resolve(ctx context.Context, host string, stale bool) (Result, error) {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	rec, err := r.Store.Get(ctx, host)
	if err != nil {
		return Result{}, err
	}
	t := now()
	probe, withNI := r.Policy.Due(rec, t, stale)
	if !probe {
		return Result{Caps: rec.Caps, Cached: true}, nil
	}
	c := r.Prober.Probe(ctx, host, Options{NodeInfo: withNI})
	if c.NonPublic {
		return Result{Caps: c}, nil
	}
	next := Record{Caps: c, ProbedAt: t, FirstSeen: t}
	if rec != nil {
		next.FirstSeen, next.NodeInfoAt = rec.FirstSeen, rec.NodeInfoAt
	}
	if v := c.Probes[ProbeNodeInfo]; v != "" && v != Unknown {
		next.NodeInfoAt = t // read (Software may be "" if NodeInfo had none)
	} else if rec != nil {
		next.Caps.Software, next.Caps.Version = rec.Caps.Software, rec.Caps.Version
	}
	if err := r.Store.Put(ctx, next); err != nil {
		return Result{Caps: next.Caps}, err
	}
	return Result{Caps: next.Caps}, nil
}
