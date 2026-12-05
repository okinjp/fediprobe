package fediprobe

import "time"

// Policy says when a host recorded before is probed again. Probing is the
// only traffic a client sends a server before anyone signs in from it, so
// the result is kept and reused: a sign-in reads the record, not the server.
type Policy struct {
	Found        time.Duration // an API and a sign-in method were found
	NotFound     time.Duration // the host answered, but with nothing supported
	Undetermined time.Duration // blocked, rate limited or down: back off
	NodeInfo     time.Duration // software name / version (recorded only)
}

// DefaultPolicy: a week for a working host (a sign-in that fails on the
// recorded method re-probes at once, see Due's stale argument), a day for an
// unsupported one, an hour after a block, a month for NodeInfo.
var DefaultPolicy = Policy{
	Found:        7 * 24 * time.Hour,
	NotFound:     24 * time.Hour,
	Undetermined: time.Hour,
	NodeInfo:     30 * 24 * time.Hour,
}

// Due reports whether the host of rec (nil: never probed) is probed now, and
// whether that probe also reads NodeInfo. stale is the caller's evidence
// that the record is wrong (the recorded API answered 404, a sign-in on the
// recorded method failed); it re-probes a found host at once, but never
// sooner than Undetermined after a blocked probe.
func (p Policy) Due(rec *Record, now time.Time, stale bool) (probe, nodeInfo bool) {
	if rec == nil || rec.ProbedAt.IsZero() || rec.Caps.NonPublic {
		return true, true
	}
	var ttl time.Duration
	switch c := rec.Caps; {
	case c.Undetermined:
		ttl = p.Undetermined
	case c.Auth == "":
		ttl = p.NotFound
	default:
		ttl = p.Found
		if stale {
			ttl = 0
		}
	}
	if now.Sub(rec.ProbedAt) < ttl {
		return false, false
	}
	return true, rec.NodeInfoAt.IsZero() || now.Sub(rec.NodeInfoAt) >= p.NodeInfo
}
