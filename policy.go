package fediprobe

import "time"

// Policy says when a host recorded before is asked again (spec section 8).
// Probing is the only traffic a client sends a server before anyone signs
// in from it, so the result is kept and reused: a sign-in reads the record,
// not the server.
type Policy struct {
	Found        time.Duration // an API and a sign-in method were found
	NotFound     time.Duration // the host answered, but with nothing supported
	Undetermined time.Duration // blocked, rate limited or down: back off
	// NodeInfo is the least time a NodeInfo document is kept; a longer
	// Cache-Control max-age is followed up to NodeInfoMax. The well-known
	// index follows its max-age (default and limit NodeInfoMax).
	NodeInfo    time.Duration
	NodeInfoMax time.Duration
}

// DefaultPolicy: a week for a working host, a day for an unsupported one,
// an hour after a block; NodeInfo for a day to a week.
var DefaultPolicy = Policy{
	Found:        7 * 24 * time.Hour,
	NotFound:     24 * time.Hour,
	Undetermined: time.Hour,
	NodeInfo:     24 * time.Hour,
	NodeInfoMax:  7 * 24 * time.Hour,
}

// Due reports whether the host of rec (nil: never probed) is probed now,
// and whether NodeInfo is checked now (also without a probe). A record
// invalidated after it was probed is due at once when it found a sign-in;
// an invalidated undetermined or unsupported record still waits.
func (p Policy) Due(rec *Record, now time.Time) (probe, nodeInfo bool) {
	if rec == nil || rec.CheckedAt.IsZero() {
		return true, true
	}
	var ttl time.Duration
	switch {
	case rec.Status == StatusUndetermined:
		ttl = p.Undetermined
	case len(rec.SignIn) == 0:
		ttl = p.NotFound
	default:
		ttl = p.Found
		if !rec.InvalidatedAt.IsZero() && !rec.InvalidatedAt.Before(rec.CheckedAt) {
			ttl = 0
		}
	}
	return now.Sub(rec.CheckedAt) >= ttl, rec.NodeInfo.due(now)
}

// FeaturesDue reports whether the features kept with a record (nil: none)
// are asked again now. Features that are all Yes or No are kept until the
// host is probed again; an Unknown CustomEmoji or Search is kept for
// Undetermined only, counted from f.CheckedAt. An Unknown EmojiReaction
// does not expire them: no declaration is a stable, expected answer, and
// expiring on it would re-ask declaration-less hosts every Undetermined
// forever. An empty EmojiReaction (a record from before the field) is due
// once, so old records pick the field up.
func (p Policy) FeaturesDue(f *Features, now time.Time) bool {
	if f == nil || f.EmojiReaction == "" {
		return true
	}
	if f.CustomEmoji != Unknown && f.Search != Unknown {
		return false
	}
	return f.CheckedAt.IsZero() || now.Sub(f.CheckedAt) >= p.Undetermined
}

// SecondaryDue reports whether the Mastodon side of a recorded Misskey host
// is asked now (Resolver.AlsoMastodon; spec section 8): a Misskey record
// with a sign-in whose Mastodon timeline was never asked, or whose Mastodon
// side was cut off or blocked (mastodon_htl unknown, or yes without a
// Secondary) Undetermined ago, counted from SecondaryCheckedAt (zero:
// CheckedAt). Other records are not (a Misskey host without a sign-in
// asked the Mastodon timeline in its probe).
func (p Policy) SecondaryDue(rec *Record, now time.Time) bool {
	if rec == nil || rec.API != APIMisskey || rec.Status != StatusOK || len(rec.SignIn) == 0 {
		return false
	}
	v, ok := rec.Probes[ProbeMastodonHTL]
	if !ok {
		return true
	}
	if v == No || rec.Secondary != nil {
		return false
	}
	at := rec.SecondaryCheckedAt
	if at.IsZero() {
		at = rec.CheckedAt
	}
	return at.IsZero() || now.Sub(at) >= p.Undetermined
}

// DocumentTTL is how long a NodeInfo document is kept, given its
// Cache-Control: NodeInfo, or a longer max-age up to NodeInfoMax.
func (p Policy) DocumentTTL(cacheControl string) time.Duration {
	ttl := p.NodeInfo
	if ma, ok := maxAge(cacheControl); ok && ma > ttl {
		ttl = ma
	}
	return min(ttl, p.NodeInfoMax)
}

// WellKnownTTL is how long /.well-known/nodeinfo is kept: its max-age, at
// most (and by default) NodeInfoMax.
func (p Policy) WellKnownTTL(cacheControl string) time.Duration {
	if ma, ok := maxAge(cacheControl); ok {
		return min(ma, p.NodeInfoMax)
	}
	return p.NodeInfoMax
}
