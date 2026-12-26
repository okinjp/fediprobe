package discover

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"
)

// State is the queue state carried between discover runs. It holds
// metadata only — software name keys, a class, times, a verdict class
// and counts. It never holds response bodies, draft vectors, host names
// or anything a person wrote, so it can live on a dedicated branch
// (discover-state) that CI commits to, while drafts stay in the run
// artifact for a person to review.
//
// The point is that the queue advances even when adopting a run's
// results (registering names in known.json) lags: a name that was
// probed but not registered yet is deferred for a while instead of
// being probed again next week, and it becomes a candidate again after
// the deferral so a forgotten registration surfaces instead of being
// lost.
type State struct {
	Schema      int          `json:"schema"` // 1
	GeneratedAt string       `json:"generated_at,omitempty"`
	Entries     []StateEntry `json:"entries"`
	// Rechecks is the vector recheck rotation's memory (see
	// recheck.go). It is an optional addition under schema 1: a
	// reader that does not know it ignores it, and a state file
	// without it (every file written before the rotation existed)
	// reads as an empty rotation. The schema number stays 1 because
	// nothing already in the file changed meaning.
	Rechecks []RecheckState `json:"rechecks,omitempty"`
}

// State classes. The schema can grow more classes later (for example a
// recheck rotation for known names) without breaking older readers:
// unknown classes are kept as-is and never deferred.
const (
	// StateSeen: the name appeared in a source but has not been probed
	// or scanned for candidates yet (for example past the host limit).
	StateSeen = "seen"
	// StateProbed: hosts were probed and at least one gave a verdict.
	// Deferred for Config.DeferProbed while it is not in known.json.
	StateProbed = "probed"
	// StatePartial: probing started but the host limit (or a cancel)
	// stopped it before every picked host was probed. Deferred only
	// briefly so the next run can finish the set.
	StatePartial = "partial"
	// StateUndetermined: every probed host was undetermined or an
	// error. Never treated as checked; retried after
	// Config.DeferUndetermined, with the attempt count kept so a name
	// that stays undetermined can be shown as needing a person's call.
	StateUndetermined = "undetermined"
	// StateNoCandidate: scanned, but no recent, responding host was
	// available. Deferred for Config.DeferNoCandidate so the source
	// candidate lookups are not repeated every week.
	StateNoCandidate = "no_candidate"
)

// StateEntry is one software name in the queue state.
type StateEntry struct {
	Key   string `json:"key"`            // comparison form, as UnknownName.Key
	Name  string `json:"name,omitempty"` // as a source wrote it
	Class string `json:"class"`          // one of the State* classes
	// Verdict is the verdict class of the last probe: an API name
	// ("misskey", "mastodon"), a sign-in method ("indieauth"), "none"
	// or "undetermined". It is a class, never a response body.
	Verdict string `json:"verdict,omitempty"`
	// Hosts is how many hosts the last probe covered.
	Hosts int `json:"hosts,omitempty"`
	// UndeterminedAttempts counts consecutive runs whose probes were
	// all undetermined. Reset when a host gives a verdict.
	UndeterminedAttempts int    `json:"undetermined_attempts,omitempty"`
	FirstSeen            string `json:"first_seen,omitempty"`     // RFC 3339, UTC
	LastSeen             string `json:"last_seen,omitempty"`      // last run a source listed it
	LastProbedAt         string `json:"last_probed_at,omitempty"` // last run hosts were probed
	LastAttemptAt        string `json:"last_attempt_at,omitempty"`
	// DeferredUntil is when the name becomes a candidate again,
	// recomputed from the class and the deferral durations on every
	// run. It is written for readers of the state branch; the next run
	// recomputes it rather than trusting it.
	DeferredUntil string `json:"deferred_until,omitempty"`
}

// Default deferral durations. These are the starting values from the
// redesign discussion (2026-12-15), not measured optima: probed but
// unregistered names wait about a month so adoption can lag a few
// weeks without re-probing, names without a candidate host and
// undetermined names retry after about two weeks, and a partial probe
// is finished on the next weekly run. Adjust from the first CI runs'
// data; the flags exist for that.
const (
	DefaultDeferProbed       = 28 * 24 * time.Hour
	DefaultDeferPartial      = 7 * 24 * time.Hour
	DefaultDeferUndetermined = 14 * 24 * time.Hour
	DefaultDeferNoCandidate  = 14 * 24 * time.Hour
)

// deferral returns how long an entry of this class is deferred, given
// the run's configured durations (already defaulted).
func (d *run) deferral(class string) time.Duration {
	switch class {
	case StateProbed:
		return d.cfg.DeferProbed
	case StatePartial:
		return d.cfg.DeferPartial
	case StateUndetermined:
		return d.cfg.DeferUndetermined
	case StateNoCandidate:
		return d.cfg.DeferNoCandidate
	}
	return 0
}

// deferredUntil is when e becomes a candidate again, or zero when it
// already is one (or its class is never deferred).
func (d *run) deferredUntil(e StateEntry, now time.Time) time.Time {
	wait := d.deferral(e.Class)
	if wait <= 0 {
		return time.Time{}
	}
	base := e.LastProbedAt
	if e.Class == StateNoCandidate {
		base = e.LastAttemptAt
	}
	t, err := time.Parse(time.RFC3339, base)
	if err != nil {
		return time.Time{}
	}
	until := t.Add(wait)
	if !now.Before(until) {
		return time.Time{}
	}
	return until
}

func stateEntries(s *State) int {
	if s == nil {
		return 0
	}
	return len(s.Entries)
}

// LoadState reads a state file. A missing file is not an error: it is
// the first run, and an empty state comes back with found=false. A
// file that exists but does not parse, or has an unknown schema, is an
// error; the caller decides whether to fall back to no state (the
// command does, so a broken state never blocks discovery).
func LoadState(path string) (state State, found bool, err error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return State{Schema: 1}, false, nil
	}
	if err != nil {
		return State{Schema: 1}, false, err
	}
	if err := json.Unmarshal(b, &state); err != nil {
		return State{Schema: 1}, true, fmt.Errorf("%s: %w", path, err)
	}
	if state.Schema != 1 {
		return State{Schema: 1}, true, fmt.Errorf("%s: schema %d, want 1", path, state.Schema)
	}
	return state, true, nil
}

// Bytes is the state file content, entries sorted by key so weekly
// commits on the state branch diff cleanly.
func (s State) Bytes() []byte {
	s.Schema = 1
	sort.Slice(s.Entries, func(i, j int) bool { return s.Entries[i].Key < s.Entries[j].Key })
	sort.Slice(s.Rechecks, func(i, j int) bool { return s.Rechecks[i].Key < s.Rechecks[j].Key })
	if s.Entries == nil {
		s.Entries = []StateEntry{}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(s)
	return b.Bytes()
}

// verdictClass reduces one name's probed hosts to a class for the
// state and the summary: an API name when a host has one, else a
// sign-in method, else "none" when a host answered conclusively, else
// "undetermined".
func verdictClass(hosts []Host) string {
	none := false
	signIn := ""
	for _, h := range hosts {
		if h.Server == nil {
			continue
		}
		if h.Server.API != "" {
			return h.Server.API
		}
		if p := h.Server.Preferred(); p != "" && signIn == "" {
			signIn = p
		}
		if h.Server.Status != "undetermined" {
			none = true
		}
	}
	if signIn != "" {
		return signIn
	}
	if none {
		return "none"
	}
	return "undetermined"
}
