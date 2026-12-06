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

	"gitlab.com/okin-jp-group/fediprobe"
)

// UserAgent is the default User-Agent of every request.
const UserAgent = "fediprobe-survey/0.1 (+https://gitlab.com/okin-jp-group/fediprobe)"

// Config is one run.
type Config struct {
	FediDB       string   // FediDB API base (https://api.fedidb.org); "" skips FediDB
	Misskey      string   // Misskey server base (https://mi.okin-jp.net); "" skips it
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
	Probed      int            `json:"probed_hosts"`
	Errors      []string       `json:"errors,omitempty"`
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
	Skipped         string   `json:"skipped,omitempty"` // why no host was probed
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
	Draft    string            `json:"draft,omitempty"`  // vectors-draft/<name>.json
	Replay   string            `json:"replay,omitempty"` // "ok" or why the draft does not reproduce the verdict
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
}

// Result is a finished run: the report and the draft files by name.
type Result struct {
	Report Report
	Drafts map[string][]byte // file name in vectors-draft/ → content
}

type nameEntry struct {
	UnknownName
	fedidb     *fedidbSoftware
	candidates map[string]*candidate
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
			},
			Sources:    Sources{FediDB: SourceFediDB{URL: cfg.FediDB}, Misskey: SourceMisskey{URL: cfg.Misskey}},
			KnownNames: len(cfg.Known),
			Recheck:    cfg.Recheck,
		},
	}
	known := map[string]bool{}
	for _, n := range cfg.Known {
		known[Key(n)] = true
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

	// 2. order the unknown names: most hosts first (FediDB instances +
	// hosts the Misskey server knows), then name.
	list := make([]*nameEntry, 0, len(names))
	for _, e := range names {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i].FediDBInstances+int64(list[i].MisskeyHosts), list[j].FediDBInstances+int64(list[j].MisskeyHosts)
		if a != b {
			return a > b
		}
		return list[i].Key < list[j].Key
	})

	// 3. probe up to PerName hosts of each, MaxHosts in all
	fedidbOK := d.report.Sources.FediDB.Error == ""
	for _, e := range list {
		if ctx.Err() != nil {
			e.Skipped = "canceled"
			continue
		}
		if e.Skipped != "" {
			continue
		}
		if d.report.Probed >= cfg.MaxHosts {
			e.Skipped = "host limit"
			continue
		}
		if e.fedidb != nil && fedidbOK {
			cs, err := d.fedidbCandidates(ctx, *e.fedidb)
			for _, c := range cs {
				addCandidate(e, c)
			}
			if err != nil {
				var st *errStop
				if errors.As(err, &st) {
					// an error answer (429, 5xx, a refused parameter) would
					// repeat for every name: stop asking FediDB in this run
					fedidbOK = false
				}
				d.sourceError(&d.report.Sources.FediDB.Error, "fedidb", err)
			}
		}
		picked := d.pick(e)
		if len(picked) == 0 {
			e.Skipped = "no recent, responding host"
			continue
		}
		for _, c := range picked {
			if d.report.Probed >= cfg.MaxHosts || ctx.Err() != nil {
				break
			}
			e.Hosts = append(e.Hosts, d.probe(ctx, e, c))
			d.report.Probed++
		}
	}
	for _, e := range list {
		d.report.Unknown = append(d.report.Unknown, e.UnknownName)
	}
	return Result{Report: *d.report, Drafts: d.drafts}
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
	var out []*candidate
	domains := map[string]bool{}
	for _, c := range sortedCandidates(e.candidates) {
		r := registrable(c.Host)
		if domains[r] {
			continue
		}
		domains[r] = true
		out = append(out, c)
		if len(out) == d.cfg.PerName {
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
