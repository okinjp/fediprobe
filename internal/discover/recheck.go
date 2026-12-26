package discover

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"
)

// The vector recheck rotation. A name registered as "vector" in
// known.json used to never be probed again: a checked name comes back
// after -recheck, a vector name did not, so when an implementation
// changed its responses (a new API, a new sign-in method) nothing
// noticed and the test vectors quietly stopped covering the current
// shape. The production probe judges live responses, so a stale
// vector is not a wrong verdict — it is a coverage hole nobody sees.
//
// The rotation closes that hole cheaply: every run re-probes a few
// vector names (Config.VectorRecheck, oldest confirmation first) on
// one host each, in a budget separate from the unknown queue's
// -max-hosts, and compares the verdict with the one recorded in
// known.json. A match only advances the rotation (the date lives in
// the queue state, never in known.json: checked_at is the adoption
// date and stays). A mismatch is flagged in the report for a person
// to judge; nothing is rewritten automatically.

// VectorTarget is one vector-registered name that can be rechecked:
// what known.json says about it. Only entries with a recorded verdict
// are targets — without one there is nothing to compare against.
type VectorTarget struct {
	Name      string   // as written in known.json
	Verdict   string   // the verdict recorded in known.json
	CheckedAt string   // adoption date (YYYY-MM-DD)
	Version   string   // version recorded in its vector, "" when none
	Aliases   []string // other names of the same software
}

// Recheck results.
const (
	RecheckMatch        = "match"          // the observed verdict equals the recorded one
	RecheckMismatch     = "mismatch"       // it differs: a person should look
	RecheckUndetermined = "undetermined"   // the host gave no verdict (error, blocked, …)
	RecheckNoCandidate  = "no_candidate"   // no recent, responding host
	RecheckSourceError  = "source_error"   // candidate hosts could not be read
	RecheckNotInSources = "not_in_sources" // no source listed the name this run
)

// RecheckResult is one rechecked name in the report.
type RecheckResult struct {
	Name            string `json:"name"`
	KnownVerdict    string `json:"known_verdict"`
	ObservedVerdict string `json:"observed_verdict,omitempty"`
	Result          string `json:"result"` // one of the Recheck* results
	KnownVersion    string `json:"known_version,omitempty"`
	ObservedVersion string `json:"observed_version,omitempty"`
	VersionChanged  bool   `json:"version_changed,omitempty"` // reference only; a new version alone is not a mismatch
	Host            string `json:"host,omitempty"`
	Requests        int    `json:"requests,omitempty"`
	Draft           string `json:"draft,omitempty"`
}

// RecheckState is the rotation's memory for one name, carried in the
// queue state (metadata only, like the rest of the state). It is what
// lets the rotation advance without touching known.json.
type RecheckState struct {
	Key             string `json:"key"`
	Name            string `json:"name,omitempty"`
	KnownVerdict    string `json:"known_verdict,omitempty"`
	ObservedVerdict string `json:"observed_verdict,omitempty"`
	Result          string `json:"result,omitempty"` // last attempt's Recheck* result
	KnownVersion    string `json:"known_version,omitempty"`
	ObservedVersion string `json:"observed_version,omitempty"`
	// LastCheckedAt is the last conclusive recheck (match or
	// mismatch). The rotation orders by it, falling back to the
	// known.json checked_at.
	LastCheckedAt string `json:"last_checked_at,omitempty"` // RFC 3339, UTC
	// LastAttemptAt is the last attempt of any kind; an inconclusive
	// attempt (undetermined, no candidate, …) spaces the next one by
	// the undetermined deferral instead of consuming the frame every
	// week.
	LastAttemptAt string `json:"last_attempt_at,omitempty"` // RFC 3339, UTC
	// Attempts counts consecutive undetermined rechecks.
	Attempts int `json:"attempts,omitempty"`
}

// verdictString renders one probed host's verdict the way known.json
// records it ("mastodon / mastodon-oauth(v1)", "misskey / miauth",
// "none / indieauth", "none", "misskey"), so a recheck can compare
// like with like.
func verdictString(h Host) string {
	if h.Server == nil {
		return ""
	}
	s := h.Server
	api := s.API
	if api == "" {
		api = "none"
	}
	v := api
	if p := s.Preferred(); p != "" {
		v += " / " + p
	}
	if s.MastodonStage != "" {
		v += "(" + s.MastodonStage + ")"
	}
	if s.RedirectTo != "" {
		v += " → " + s.RedirectTo
	}
	return v
}

// selectVectorTargets picks this run's recheck frame: the targets
// whose confirmation is oldest first. The confirmation date is the
// known.json checked_at, or the last conclusive recheck when it was
// against the same recorded verdict (a person updating the verdict
// in known.json resets the clock: the new basis has not been
// confirmed since adoption). A target whose last attempt was
// inconclusive is skipped until retryWait has passed since that
// attempt, so one unreachable implementation cannot hold the frame.
func selectVectorTargets(targets []VectorTarget, prev map[string]RecheckState, limit int, retryWait time.Duration, now time.Time) []VectorTarget {
	if limit <= 0 {
		return nil
	}
	type item struct {
		t    VectorTarget
		when time.Time
	}
	items := make([]item, 0, len(targets))
	for _, t := range targets {
		if t.Verdict == "" {
			continue // nothing recorded to compare against
		}
		when, _ := time.Parse(time.DateOnly, t.CheckedAt)
		if p, ok := prev[Key(t.Name)]; ok {
			if p.Result == RecheckUndetermined || p.Result == RecheckNoCandidate ||
				p.Result == RecheckSourceError || p.Result == RecheckNotInSources {
				if at, err := time.Parse(time.RFC3339, p.LastAttemptAt); err == nil &&
					retryWait > 0 && now.Before(at.Add(retryWait)) {
					continue
				}
			}
			if p.KnownVerdict == t.Verdict {
				if at, err := time.Parse(time.RFC3339, p.LastCheckedAt); err == nil && at.After(when) {
					when = at
				}
			}
		}
		items = append(items, item{t, when})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].when.Equal(items[j].when) {
			return items[i].when.Before(items[j].when)
		}
		return Key(items[i].t.Name) < Key(items[j].t.Name)
	})
	out := make([]VectorTarget, 0, limit)
	for _, it := range items {
		if len(out) == limit {
			break
		}
		out = append(out, it.t)
	}
	return out
}

// nextRecheckState merges this run's recheck results into the
// rotation state. Entries for names that are no longer vector
// targets drop out (registered differently, or removed). A name not
// attempted this run keeps its entry. An inconclusive attempt never
// overwrites the recorded verdicts: it only moves LastAttemptAt and,
// for undetermined, the attempt count.
func nextRecheckState(results []RecheckResult, prev map[string]RecheckState, targets []VectorTarget, now time.Time) []RecheckState {
	nowS := now.UTC().Format(time.RFC3339)
	current := map[string]VectorTarget{}
	for _, t := range targets {
		current[Key(t.Name)] = t
	}
	out := map[string]RecheckState{}
	for key, p := range prev {
		if _, ok := current[key]; ok {
			out[key] = p
		}
	}
	for _, r := range results {
		key := Key(r.Name)
		t, ok := current[key]
		if !ok {
			continue
		}
		se := out[key]
		se.Key, se.Name = key, t.Name
		se.Result = r.Result
		se.LastAttemptAt = nowS
		switch r.Result {
		case RecheckMatch, RecheckMismatch:
			se.KnownVerdict = r.KnownVerdict
			se.ObservedVerdict = r.ObservedVerdict
			se.KnownVersion = r.KnownVersion
			se.ObservedVersion = r.ObservedVersion
			se.LastCheckedAt = nowS
			se.Attempts = 0
		case RecheckUndetermined:
			se.Attempts++
		}
		out[key] = se
	}
	list := make([]RecheckState, 0, len(out))
	for _, se := range out {
		list = append(list, se)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Key < list[j].Key })
	return list
}

// sameVerdict compares a recorded verdict with an observed one.
func sameVerdict(known, observed string) bool {
	return strings.TrimSpace(known) == strings.TrimSpace(observed)
}

// recheckOne probes one host of one rotation target and compares
// what it answers with what known.json recorded. The candidate
// reading mirrors the unknown loop's: FediDB candidates are fetched
// (unless FediDB already stopped this run), the most recently seen
// responding host is picked, and the probe is the core Prober's, so
// the consideration rules are the core's own. An inconclusive probe
// is reported as undetermined and never overwrites the recorded
// verdict anywhere.
func (d *run) recheckOne(ctx context.Context, e *nameEntry, t VectorTarget, fedidbOK *bool,
	addCandidate func(*nameEntry, candidate), exclude func(*nameEntry, string)) RecheckResult {
	res := RecheckResult{Name: t.Name, KnownVerdict: t.Verdict, KnownVersion: t.Version}
	sourceErr := false
	if e.fedidb != nil {
		if *fedidbOK {
			cs, notHosts, err := d.fedidbCandidates(ctx, *e.fedidb)
			for _, c := range cs {
				addCandidate(e, c)
			}
			for i := 0; i < notHosts; i++ {
				exclude(e, "not_a_host")
			}
			if err != nil {
				sourceErr = true
				var st *errStop
				if errors.As(err, &st) {
					*fedidbOK = false
				}
				d.sourceError(&d.report.Sources.FediDB.Error, "fedidb", err)
			}
		} else {
			sourceErr = true
		}
	}
	picked := d.pickN(e, 1)
	if len(picked) == 0 {
		if sourceErr {
			res.Result = RecheckSourceError
		} else {
			res.Result = RecheckNoCandidate
		}
		return res
	}
	h := d.probe(ctx, e, picked[0])
	res.Host, res.Requests, res.Draft = h.Host, h.Requests, h.Draft
	if h.Error != "" || h.Server == nil || h.Server.Status == "undetermined" {
		res.Result = RecheckUndetermined
		return res
	}
	res.ObservedVerdict = verdictString(h)
	if h.Server.Info != nil && h.Server.Info.Software != nil {
		res.ObservedVersion = h.Server.Info.Software.Version
	}
	res.VersionChanged = t.Version != "" && res.ObservedVersion != "" && t.Version != res.ObservedVersion
	if sameVerdict(t.Verdict, res.ObservedVerdict) {
		res.Result = RecheckMatch
	} else {
		res.Result = RecheckMismatch
	}
	return res
}
