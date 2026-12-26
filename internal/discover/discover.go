// Package discover looks for Fediverse software that fediprobe has not been
// checked against yet: it collects software names from FediDB and from a
// Misskey server's federation list, drops the known ones, probes a few
// hosts of each unknown name with the fediprobe Prober and writes a report
// with draft test vectors. It is a feedback loop outside the core; the
// fediprobe package does not import it.
//
// It is as considerate as the core: one request at a time, at most one per
// Config.Interval across the whole run (sources and probes), the core's
// non-public address refusal and no redirects, and a probe stops at the
// first 429 or 5xx (the Prober's own rule). Only hosts and URLs the sources
// returned are contacted.
package discover

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/okinjp/fediprobe"
)

// UserAgent is the default User-Agent of every request.
const UserAgent = "fediprobe-survey/0.1 (+https://github.com/okinjp/fediprobe)"

// Config is one run.
type Config struct {
	FediDB       string   // FediDB API base (https://api.fedidb.org); "" skips FediDB
	Misskey      string   // Misskey server base; "" skips it
	MisskeyPages int      // pages of 100 instances at most; 0 reads all
	Known        []string // software names not probed (names and aliases)
	Recheck      []string // names probed again because their check is old (report only)
	// Names, when not empty, are the only candidates (compared by Key, the
	// FediDB display name, its slug or the Misskey softwareName). A name
	// given here is probed even when it is in Known; a name no source
	// lists is reported with Skipped "not in sources".
	Names []string
	// AlsoMastodon probes with fediprobe.Options.AlsoMastodon: a Misskey
	// host whose sign-in is found is also sent the Mastodon paths and the
	// result is Server.Secondary. Off by default.
	AlsoMastodon bool
	MaxHosts     int           // hosts probed in total at most
	PerName      int           // hosts per unknown name at most
	Recent       time.Duration // a candidate must have been seen this recently
	Interval     time.Duration // between the starts of two requests
	Timeout      time.Duration // per request
	BodyLimit    int           // bytes of each body kept in a draft
	UserAgent    string

	// State is the previous run's queue state (see state.go); nil is a
	// first run. Names still inside their deferral are reported as
	// Skipped "deferred" and not probed or scanned for candidates, so
	// the queue advances past names whose adoption is still pending.
	// A named run (Names set) ignores deferral: the names were asked
	// for explicitly.
	State *State
	// StateError is why the previous state could not be read, when the
	// caller fell back to no state. It is copied into the report so
	// the fallback is visible instead of silent.
	StateError string
	// Deferral durations by state class. Zero takes the Default*
	// value; a negative duration disables deferral for that class.
	DeferProbed       time.Duration
	DeferPartial      time.Duration
	DeferUndetermined time.Duration
	DeferNoCandidate  time.Duration

	// VectorRecheck is the vector recheck rotation's frame: how many
	// vector-registered names (VectorTargets) one run re-probes on a
	// single host each, in a budget separate from MaxHosts (see
	// recheck.go). 0 disables the rotation. A named run (Names set)
	// ignores it: the names asked for are the whole run.
	VectorRecheck int
	VectorTargets []VectorTarget

	// Base is the transport under the pacing and recording; nil uses the
	// core's (fediprobe.New: non-public addresses refused, no proxy).
	// Tests set it with AllowPrivate.
	Base         http.RoundTripper
	AllowPrivate bool
	Scheme       string           // "https" except in tests
	Now          func() time.Time // nil: time.Now
}

// Report is report.json.
type Report struct {
	GeneratedAt string         `json:"generated_at"` // RFC 3339, UTC
	UserAgent   string         `json:"user_agent"`
	Options     map[string]any `json:"options"`
	Sources     Sources        `json:"sources"`
	KnownNames  int            `json:"known_names"`
	Recheck     []string       `json:"recheck,omitempty"` // known names whose check is old, candidates again
	Names       int            `json:"names"`             // distinct software names collected
	Unknown     []UnknownName  `json:"unknown"`
	// VectorRecheck holds the vector recheck rotation's results
	// (known names, so not part of Unknown).
	VectorRecheck []RecheckResult `json:"vector_recheck,omitempty"`
	Probed        int             `json:"probed_hosts"`
	// Scanned is how many unknown names the probe loop examined
	// (probed, deferred, without a candidate, or stopped by a source
	// error). Names past the host limit are not scanned, so this is
	// the number the candidate lookups were spent on.
	Scanned int `json:"scanned_names"`
	// Summary counts the run by outcome; see Summary.
	Summary    Summary  `json:"summary"`
	StateError string   `json:"state_error,omitempty"`
	Errors     []string `json:"errors,omitempty"`
}

// Summary counts one run by outcome, for report.md and the CI step
// summary. Skipped is by UnknownName.Skipped reason; Verdicts is per
// probed host (an API name, a sign-in method, "none", "undetermined"
// or "error").
type Summary struct {
	Unknown     int            `json:"unknown"`
	ProbedNames int            `json:"probed_names"`
	ProbedHosts int            `json:"probed_hosts"`
	Partial     int            `json:"partial_names,omitempty"`
	Scanned     int            `json:"scanned_names"`
	Skipped     map[string]int `json:"skipped,omitempty"`
	Verdicts    map[string]int `json:"verdicts,omitempty"`
	// The recheck rotation, counted apart from the unknown queue:
	// names attempted, hosts probed, requests spent, and how many
	// came back different from known.json (a person's call).
	Rechecked       int `json:"rechecked_names,omitempty"`
	RecheckHosts    int `json:"recheck_hosts,omitempty"`
	RecheckRequests int `json:"recheck_requests,omitempty"`
	RecheckMismatch int `json:"recheck_mismatches,omitempty"`
}

// Sources says what each source gave.
type Sources struct {
	FediDB  SourceFediDB  `json:"fedidb"`
	Misskey SourceMisskey `json:"misskey"`
}

type SourceFediDB struct {
	URL      string `json:"url,omitempty"`
	Software int    `json:"software"` // names in /v1/software
	Requests int    `json:"server_requests"`
	Error    string `json:"error,omitempty"`
}

type SourceMisskey struct {
	URL       string `json:"url,omitempty"`
	Pages     int    `json:"pages"`
	Instances int    `json:"instances"`
	Partial   bool   `json:"partial,omitempty"` // stopped at the page limit
	Error     string `json:"error,omitempty"`
}

// UnknownName is one software name not in the known list.
type UnknownName struct {
	Key             string   `json:"key"`   // the comparison form
	Names           []string `json:"names"` // as the sources wrote it
	FediDBSlug      string   `json:"fedidb_slug,omitempty"`
	FediDBInstances int64    `json:"fedidb_instances,omitempty"`
	FediDBUsers     int64    `json:"fedidb_users,omitempty"`
	MisskeyHosts    int      `json:"misskey_hosts,omitempty"`
	Recheck         bool     `json:"recheck,omitempty"` // a known name whose check is old
	// Skipped is why no host was probed: "host limit", "deferred",
	// "no recent, responding host", "source error", "canceled" or
	// "not in sources".
	Skipped string `json:"skipped,omitempty"`
	// Partial: probing started but stopped (host limit or cancel)
	// before every picked host was probed.
	Partial bool `json:"partial,omitempty"`
	// DeferredUntil, with Skipped "deferred", is when the name
	// becomes a candidate again (RFC 3339, UTC).
	DeferredUntil string `json:"deferred_until,omitempty"`
	// StateClass is the queue-state class the name carried into this
	// run, when it had one.
	StateClass string `json:"state_class,omitempty"`
	// UndeterminedAttempts is the consecutive all-undetermined run
	// count from the queue state, after this run.
	UndeterminedAttempts int `json:"undetermined_attempts,omitempty"`
	// Excluded counts the hosts not used as candidates, by reason
	// (not_responding, suspended, stale, no_last_seen, not_a_host).
	Excluded map[string]int `json:"excluded,omitempty"`
	Hosts    []Host         `json:"hosts,omitempty"`
}

// Host is one probed host.
type Host struct {
	Host     string            `json:"host"`
	Sources  []string          `json:"sources"`
	LastSeen string            `json:"last_seen,omitempty"`
	Reported string            `json:"reported_version,omitempty"` // by the source
	Server   *fediprobe.Server `json:"server,omitempty"`
	Error    string            `json:"error,omitempty"`
	Requests int               `json:"requests,omitempty"` // requests the probe spent on this host
	Draft    string            `json:"draft,omitempty"`    // vectors-draft/<name>.json
	Replay   string            `json:"replay,omitempty"`   // "ok" or why the draft does not reproduce the verdict
}

// Key is the comparison form of a software name: lower case, letters and
// digits only ("Iceshrimp.NET" and "iceshrimp-net" are the same).
func Key(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r > 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

type run struct {
	cfg          Config
	report       *Report
	tr           *transport
	sourceClient *http.Client
	prober       *fediprobe.Prober
	drafts       map[string][]byte
	// vtargets maps every key (name and aliases) of this run's
	// recheck rotation frame to its target; vselected keeps the
	// frame's order.
	vtargets  map[string]*VectorTarget
	vselected []VectorTarget
}

// Result is a finished run: the report, the draft files by name and
// the queue state to carry into the next run.
type Result struct {
	Report Report
	Drafts map[string][]byte // file name in vectors-draft/ → content
	State  State
}

type nameEntry struct {
	UnknownName
	fedidb     *fedidbSoftware
	candidates map[string]*candidate
	// prev is the queue-state entry this name carried into the run.
	prev     *StateEntry
	deferred time.Time // when it becomes a candidate again; zero: now
	// vtarget is set when this name is in the run's vector recheck
	// frame: it is a known name collected only so the rotation can
	// probe one of its hosts, and never joins the unknown queue.
	vtarget *VectorTarget
}

// Run collects, compares and probes. A failing source is reported and the
// run goes on with what the other gave; only a canceled ctx ends it early.
func Run(ctx context.Context, cfg Config) Result {
	if cfg.UserAgent == "" {
		cfg.UserAgent = UserAgent
	}
	if cfg.Scheme == "" {
		cfg.Scheme = "https"
	}
	if cfg.PerName <= 0 {
		cfg.PerName = 3
	}
	// Deferral durations: zero takes the default, negative disables.
	for _, f := range []struct {
		p   *time.Duration
		def time.Duration
	}{
		{&cfg.DeferProbed, DefaultDeferProbed},
		{&cfg.DeferPartial, DefaultDeferPartial},
		{&cfg.DeferUndetermined, DefaultDeferUndetermined},
		{&cfg.DeferNoCandidate, DefaultDeferNoCandidate},
	} {
		if *f.p == 0 {
			*f.p = f.def
		} else if *f.p < 0 {
			*f.p = 0
		}
	}
	now := time.Now
	if cfg.Now != nil {
		now = cfg.Now
	}
	core := fediprobe.New(cfg.Timeout, cfg.UserAgent)
	core.AllowPrivate = cfg.AllowPrivate
	base := cfg.Base
	if base == nil {
		base = core.Client.Transport
	}
	tr := &transport{base: base, pacer: &pacer{interval: cfg.Interval}, bodyLimit: cfg.BodyLimit}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	d := &run{
		cfg:          cfg,
		tr:           tr,
		sourceClient: &http.Client{Transport: tr, Timeout: 4 * cfg.Timeout, CheckRedirect: noRedirect},
		prober: &fediprobe.Prober{
			Client:    &http.Client{Transport: tr, Timeout: cfg.Timeout, CheckRedirect: noRedirect},
			UserAgent: cfg.UserAgent, Scheme: cfg.Scheme, AllowPrivate: cfg.AllowPrivate, Now: now,
		},
		drafts: map[string][]byte{},
		report: &Report{
			GeneratedAt: now().UTC().Format(time.RFC3339),
			UserAgent:   cfg.UserAgent,
			Options: map[string]any{
				"misskey_pages": cfg.MisskeyPages, "max_hosts": cfg.MaxHosts, "per_name": cfg.PerName,
				"recent": cfg.Recent.String(), "interval": cfg.Interval.String(), "timeout": cfg.Timeout.String(),
				"body_limit": cfg.BodyLimit, "names": cfg.Names, "also_mastodon": cfg.AlsoMastodon,
				"defer_probed": cfg.DeferProbed.String(), "defer_partial": cfg.DeferPartial.String(),
				"defer_undetermined": cfg.DeferUndetermined.String(), "defer_no_candidate": cfg.DeferNoCandidate.String(),
				"state_entries": stateEntries(cfg.State), "vector_recheck": cfg.VectorRecheck,
			},
			Sources:    Sources{FediDB: SourceFediDB{URL: cfg.FediDB}, Misskey: SourceMisskey{URL: cfg.Misskey}},
			KnownNames: len(cfg.Known),
			Recheck:    cfg.Recheck,
			StateError: cfg.StateError,
		},
	}
	// The vector recheck rotation's frame for this run, picked
	// before collecting: the picked names are collected like unknown
	// ones (their candidate hosts are needed) instead of being
	// dropped as known. The retry spacing for an inconclusive
	// recheck is the undetermined deferral, the same interval the
	// unknown side gives an undetermined name. A named run has no
	// rotation: the names asked for are the whole run.
	prevRechecks := map[string]RecheckState{}
	if cfg.State != nil {
		for _, rs := range cfg.State.Rechecks {
			prevRechecks[rs.Key] = rs
		}
	}
	if len(cfg.Names) == 0 {
		d.vselected = selectVectorTargets(cfg.VectorTargets, prevRechecks, cfg.VectorRecheck, cfg.DeferUndetermined, now())
	}
	d.vtargets = map[string]*VectorTarget{}
	for i := range d.vselected {
		t := &d.vselected[i]
		d.vtargets[Key(t.Name)] = t
		for _, a := range t.Aliases {
			d.vtargets[Key(a)] = t
		}
	}

	known := map[string]bool{}
	for _, n := range cfg.Known {
		known[Key(n)] = true
	}
	for k := range d.vtargets {
		delete(known, k) // collected for the rotation, not as unknown
	}
	only := map[string]string{} // Key → the name as given
	for _, n := range cfg.Names {
		if k := Key(n); k != "" {
			only[k] = n
		}
	}
	if len(only) > 0 {
		// the names asked for are probed whether known or not
		known = map[string]bool{}
	}
	recheck := map[string]bool{}
	for _, n := range cfg.Recheck {
		recheck[Key(n)] = true
	}
	names := map[string]*nameEntry{}
	entry := func(raw string) *nameEntry {
		k := Key(raw)
		if k == "" {
			return nil
		}
		e := names[k]
		if e == nil {
			e = &nameEntry{UnknownName: UnknownName{Key: k, Recheck: recheck[k]}, candidates: map[string]*candidate{}}
			names[k] = e
		}
		if !contains(e.Names, raw) {
			e.Names = append(e.Names, raw)
		}
		return e
	}
	recent := func(t time.Time) bool { return cfg.Recent <= 0 || (!t.IsZero() && now().Sub(t) <= cfg.Recent) }
	exclude := func(e *nameEntry, why string) {
		if e.Excluded == nil {
			e.Excluded = map[string]int{}
		}
		e.Excluded[why]++
	}
	addCandidate := func(e *nameEntry, c candidate) {
		if !recent(c.LastSeen) {
			if c.LastSeen.IsZero() {
				exclude(e, "no_last_seen")
			} else {
				exclude(e, "stale")
			}
			return
		}
		if old := e.candidates[c.Host]; old != nil {
			for _, s := range c.Sources {
				if !contains(old.Sources, s) {
					old.Sources = append(old.Sources, s)
				}
			}
			if c.LastSeen.After(old.LastSeen) {
				old.LastSeen = c.LastSeen
			}
			return
		}
		cc := c
		e.candidates[c.Host] = &cc
	}

	// 1. collect
	seenKnown := map[string]bool{}
	if cfg.FediDB != "" {
		l, err := d.fedidbSoftwareList(ctx)
		if err != nil {
			d.sourceError(&d.report.Sources.FediDB.Error, "fedidb", err)
		}
		d.report.Sources.FediDB.Software = len(l)
		for i := range l {
			s := l[i]
			key := s.slug()
			if key == "" {
				key = s.Name
			}
			if len(only) > 0 {
				// keep the name as asked for, so the Misskey side joins it
				if n, ok := only[Key(key)]; ok {
					key = n
				} else if n, ok := only[Key(s.Name)]; ok {
					key = n
				} else {
					continue
				}
			}
			// known under either the display name or the slug
			if known[Key(s.Name)] || known[Key(key)] {
				seenKnown[Key(s.Name)], seenKnown[Key(key)] = true, true
				continue
			}
			e := entry(key)
			if e == nil {
				continue
			}
			if Key(s.Name) != e.Key && !contains(e.Names, s.Name) {
				e.Names = append(e.Names, s.Name)
			}
			e.fedidb = &s
			e.FediDBSlug, e.FediDBInstances, e.FediDBUsers = s.slug(), s.InstanceCount, s.UserCount
		}
	}
	if cfg.Misskey != "" {
		l, err := d.misskeyInstances(ctx)
		if err != nil {
			d.sourceError(&d.report.Sources.Misskey.Error, "misskey", err)
		}
		d.report.Sources.Misskey.Instances = len(l)
		seen := map[string]bool{}
		for _, m := range l {
			if m.SoftwareName == nil || seen[m.Host] {
				continue
			}
			seen[m.Host] = true
			if _, ok := only[Key(*m.SoftwareName)]; len(only) > 0 && !ok {
				continue
			}
			if known[Key(*m.SoftwareName)] {
				seenKnown[Key(*m.SoftwareName)] = true
				continue
			}
			e := entry(strings.ToLower(*m.SoftwareName))
			if e == nil {
				continue
			}
			e.MisskeyHosts++
			h, err := fediprobe.NormalizeHost(m.Host)
			switch {
			case err != nil || h != strings.ToLower(m.Host):
				exclude(e, "not_a_host")
				continue
			case m.IsNotResponding:
				exclude(e, "not_responding")
				continue
			case !m.usable():
				exclude(e, "suspended")
				continue
			}
			v := ""
			if m.SoftwareVersion != nil {
				v = *m.SoftwareVersion
			}
			addCandidate(e, candidate{Host: h, Sources: []string{"misskey"}, LastSeen: m.lastSeen(), Version: v})
		}
	}
	n := 0
	for k := range seenKnown {
		if known[k] {
			n++
		}
	}
	d.report.Names = len(names) + n
	for k, raw := range only {
		if names[k] == nil {
			e := entry(raw)
			e.Skipped = "not in sources"
		}
	}

	// Attach the previous queue state. A name still inside its
	// deferral is not probed or scanned this run, so the queue moves
	// past names whose adoption is pending; after the deferral it is
	// a candidate again. A named run ignores deferral.
	prevState := map[string]*StateEntry{}
	if cfg.State != nil {
		for i := range cfg.State.Entries {
			prevState[cfg.State.Entries[i].Key] = &cfg.State.Entries[i]
		}
	}
	for _, e := range names {
		if p := prevState[e.Key]; p != nil {
			e.prev = p
			e.StateClass = p.Class
			if len(only) == 0 {
				e.deferred = d.deferredUntil(*p, now())
			}
		}
		if t := d.vtargets[e.Key]; t != nil {
			e.vtarget = t
		}
	}

	// 2. order the unknown names: candidates now first, deferred
	// names after them; within each, most hosts first (FediDB
	// instances + hosts the Misskey server knows), then name.
	list := make([]*nameEntry, 0, len(names))
	for _, e := range names {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool {
		if di, dj := !list[i].deferred.IsZero(), !list[j].deferred.IsZero(); di != dj {
			return dj
		}
		a, b := list[i].FediDBInstances+int64(list[i].MisskeyHosts), list[j].FediDBInstances+int64(list[j].MisskeyHosts)
		if a != b {
			return a > b
		}
		return list[i].Key < list[j].Key
	})

	// 3. probe up to PerName hosts of each, MaxHosts in all
	fedidbOK := d.report.Sources.FediDB.Error == ""
	for _, e := range list {
		if e.vtarget != nil {
			continue // the recheck rotation probes it below, apart from the queue
		}
		if e.Skipped != "" {
			continue
		}
		if !e.deferred.IsZero() {
			// Not scanned either: repeating the source candidate
			// lookups for a deferred name is the cost deferral
			// exists to save.
			e.Skipped = "deferred"
			e.DeferredUntil = e.deferred.UTC().Format(time.RFC3339)
			d.report.Scanned++
			continue
		}
		if ctx.Err() != nil {
			e.Skipped = "canceled"
			continue
		}
		if d.report.Probed >= cfg.MaxHosts {
			e.Skipped = "host limit"
			continue
		}
		d.report.Scanned++
		sourceErr := false
		if e.fedidb != nil {
			if fedidbOK {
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
						// an error answer (429, 5xx, a refused parameter) would
						// repeat for every name: stop asking FediDB in this run
						fedidbOK = false
					}
					d.sourceError(&d.report.Sources.FediDB.Error, "fedidb", err)
				}
			} else {
				// FediDB already stopped this run, so this name's
				// candidates could not be read. That is not the
				// same as having no candidate host.
				sourceErr = true
			}
		}
		picked := d.pick(e)
		if len(picked) == 0 {
			if sourceErr {
				e.Skipped = "source error"
			} else {
				e.Skipped = "no recent, responding host"
			}
			continue
		}
		for _, c := range picked {
			if d.report.Probed >= cfg.MaxHosts || ctx.Err() != nil {
				e.Partial = true
				break
			}
			e.Hosts = append(e.Hosts, d.probe(ctx, e, c))
			d.report.Probed++
		}
	}
	// The recheck rotation, after the unknown queue: its budget is
	// its own frame, so the queue's host limit does not starve it
	// and it does not slow the queue. A target no source listed is
	// recorded as not_in_sources (an attempt, so it does not hold
	// the frame next week either).
	var rechecks []RecheckResult
	for i := range d.vselected {
		t := d.vselected[i]
		if ctx.Err() != nil {
			break // the rest are simply not attempted this run
		}
		var e *nameEntry
		for _, k := range append([]string{t.Name}, t.Aliases...) {
			if x := names[Key(k)]; x != nil {
				e = x
				break
			}
		}
		if e == nil {
			rechecks = append(rechecks, RecheckResult{
				Name: t.Name, KnownVerdict: t.Verdict, KnownVersion: t.Version,
				Result: RecheckNotInSources,
			})
			continue
		}
		rechecks = append(rechecks, d.recheckOne(ctx, e, t, &fedidbOK, addCandidate, exclude))
	}
	d.report.VectorRecheck = rechecks

	for _, e := range list {
		if e.vtarget != nil {
			continue // known names are not part of the unknown list
		}
		d.report.Unknown = append(d.report.Unknown, e.UnknownName)
	}
	state := d.nextState(list, prevState, known, now())
	state.Rechecks = nextRecheckState(rechecks, prevRechecks, cfg.VectorTargets, now())
	// The report's undetermined attempt counts come from the new
	// state, so a name that needs a person's call is visible there.
	byKey := map[string]StateEntry{}
	for _, se := range state.Entries {
		byKey[se.Key] = se
	}
	for i := range d.report.Unknown {
		if se, ok := byKey[d.report.Unknown[i].Key]; ok {
			d.report.Unknown[i].UndeterminedAttempts = se.UndeterminedAttempts
		}
	}
	d.report.Summary = summarize(*d.report)
	return Result{Report: *d.report, Drafts: d.drafts, State: state}
}

// nextState merges this run's outcomes into the previous queue state.
// Names registered in known.json since the last run drop out (their
// adoption finished). Names a source did not list this run keep their
// entry unchanged, so a source failure does not erase the queue. A
// name stopped by a source error keeps its previous class: not being
// scanned is not evidence about its hosts.
func (d *run) nextState(list []*nameEntry, prev map[string]*StateEntry, known map[string]bool, now time.Time) State {
	nowS := now.UTC().Format(time.RFC3339)
	out := map[string]StateEntry{}
	for key, p := range prev {
		if known[key] || d.vtargets[key] != nil {
			continue
		}
		out[key] = *p
	}
	for _, e := range list {
		if e.vtarget != nil {
			continue // a known name in the recheck frame is not queue state
		}
		se := StateEntry{Key: e.Key, Class: StateSeen, FirstSeen: nowS}
		if e.prev != nil {
			se = *e.prev
		}
		if len(e.Names) > 0 {
			se.Name = e.Names[0]
		}
		if se.FirstSeen == "" {
			se.FirstSeen = nowS
		}
		se.LastSeen = nowS
		switch {
		case len(e.Hosts) > 0:
			se.Verdict = verdictClass(e.Hosts)
			se.Hosts = len(e.Hosts)
			se.LastProbedAt = nowS
			se.LastAttemptAt = nowS
			switch {
			case se.Verdict == "undetermined":
				se.Class = StateUndetermined
				se.UndeterminedAttempts++
			case e.Partial:
				se.Class = StatePartial
				se.UndeterminedAttempts = 0
			default:
				se.Class = StateProbed
				se.UndeterminedAttempts = 0
			}
		case e.Skipped == "no recent, responding host":
			se.Class = StateNoCandidate
			se.LastAttemptAt = nowS
		case e.Skipped == "deferred" || e.Skipped == "source error" ||
			e.Skipped == "host limit" || e.Skipped == "canceled" ||
			e.Skipped == "not in sources":
			// No new evidence: keep the previous class and times.
			// A name with no previous entry stays "seen".
		}
		se.DeferredUntil = ""
		if until := d.deferredUntil(se, now); !until.IsZero() {
			se.DeferredUntil = until.UTC().Format(time.RFC3339)
		}
		out[e.Key] = se
	}
	state := State{Schema: 1, GeneratedAt: nowS}
	for _, se := range out {
		state.Entries = append(state.Entries, se)
	}
	sort.Slice(state.Entries, func(i, j int) bool { return state.Entries[i].Key < state.Entries[j].Key })
	return state
}

// summarize counts a finished report by outcome.
func summarize(r Report) Summary {
	s := Summary{
		Unknown: len(r.Unknown), ProbedHosts: r.Probed, Scanned: r.Scanned,
		Skipped: map[string]int{}, Verdicts: map[string]int{},
	}
	for _, rc := range r.VectorRecheck {
		s.Rechecked++
		if rc.Host != "" {
			s.RecheckHosts++
		}
		s.RecheckRequests += rc.Requests
		if rc.Result == RecheckMismatch {
			s.RecheckMismatch++
		}
	}
	for _, u := range r.Unknown {
		if len(u.Hosts) > 0 {
			s.ProbedNames++
		}
		if u.Partial {
			s.Partial++
		}
		if u.Skipped != "" {
			s.Skipped[u.Skipped]++
		}
		for _, h := range u.Hosts {
			s.Verdicts[verdictClass([]Host{h})]++
			if h.Error != "" {
				s.Verdicts["undetermined"]--
				s.Verdicts["error"]++
			}
		}
	}
	if len(s.Skipped) == 0 {
		s.Skipped = nil
	}
	if len(s.Verdicts) == 0 {
		s.Verdicts = nil
	}
	return s
}

func (d *run) sourceError(field *string, source string, err error) {
	msg := source + ": " + err.Error()
	if *field == "" {
		*field = err.Error()
	}
	d.report.Errors = append(d.report.Errors, msg)
}

// sortedCandidates: most recently seen first, then host.
func sortedCandidates(m map[string]*candidate) []*candidate {
	l := make([]*candidate, 0, len(m))
	for _, c := range m {
		l = append(l, c)
	}
	sort.Slice(l, func(i, j int) bool {
		if !l[i].LastSeen.Equal(l[j].LastSeen) {
			return l[i].LastSeen.After(l[j].LastSeen)
		}
		return l[i].Host < l[j].Host
	})
	return l
}

// pick takes up to PerName candidates from different registrable domains.
func (d *run) pick(e *nameEntry) []*candidate {
	return d.pickN(e, d.cfg.PerName)
}

// pickN takes up to n candidates from different registrable domains.
func (d *run) pickN(e *nameEntry, n int) []*candidate {
	var out []*candidate
	domains := map[string]bool{}
	for _, c := range sortedCandidates(e.candidates) {
		r := registrable(c.Host)
		if domains[r] {
			continue
		}
		domains[r] = true
		out = append(out, c)
		if len(out) == n {
			break
		}
	}
	return out
}

// eligibleDomains counts the distinct registrable domains among recent cs.
func (d *run) eligibleDomains(cs []candidate) int {
	now := time.Now
	if d.cfg.Now != nil {
		now = d.cfg.Now
	}
	m := map[string]bool{}
	for _, c := range cs {
		if d.cfg.Recent <= 0 || (!c.LastSeen.IsZero() && now().Sub(c.LastSeen) <= d.cfg.Recent) {
			m[registrable(c.Host)] = true
		}
	}
	return len(m)
}

var unsafeName = regexp.MustCompile(`[^a-z0-9]+`)

// probe probes one host with NodeInfo, recording what it answers.
func (d *run) probe(ctx context.Context, e *nameEntry, c *candidate) Host {
	h := Host{Host: c.Host, Sources: c.Sources, Reported: c.Version}
	if !c.LastSeen.IsZero() {
		h.LastSeen = c.LastSeen.UTC().Format(time.RFC3339)
	}
	var tape []exchange
	d.tr.record(&tape)
	opts := fediprobe.Options{NodeInfo: true, AlsoMastodon: d.cfg.AlsoMastodon}
	s, err := d.prober.Probe(ctx, c.Host, opts)
	d.tr.record(nil)
	h.Requests = len(tape)
	if err != nil {
		if errors.Is(err, fediprobe.ErrNonPublic) {
			h.Error = "non_public"
		} else {
			h.Error = err.Error()
		}
		return h
	}
	h.Server = &s
	name := "draft-" + strings.Trim(unsafeName.ReplaceAllString(e.Key, "-"), "-") + "-" +
		strings.Trim(unsafeName.ReplaceAllString(strings.ToLower(c.Host), "-"), "-")
	sw := e.Names[0]
	v, _ := buildDraft(name, sw, s, tape, opts)
	d.drafts[name+".json"] = marshal(v)
	h.Draft = "vectors-draft/" + name + ".json"
	if r := replay(v, c.Host, d.cfg.UserAgent); r == "" {
		h.Replay = "ok"
	} else {
		h.Replay = r
	}
	return h
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
