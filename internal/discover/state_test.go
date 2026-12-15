package discover

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// queueNet is a FediDB-only fake with three unknown names: alpha and
// beta have one host each that answers "none", gamma's only host is
// stale, and delta's server list fails with a 500 (which stops FediDB
// for the rest of the run). Order by instance count: alpha, beta,
// gamma, delta.
type queueNet struct {
	t *testing.T
}

func (q *queueNet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	js := func(st int, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(st)
		if s, ok := v.(string); ok {
			io.WriteString(w, s)
			return
		}
		json.NewEncoder(w).Encode(v)
	}
	switch r.Host {
	case "api.fedidb.test":
		switch r.URL.Path {
		case "/v1/software":
			var l []map[string]any
			for _, s := range []struct {
				slug string
				n    int
			}{{"alpha", 40}, {"beta", 30}, {"gamma", 20}, {"delta", 10}} {
				l = append(l, map[string]any{
					"name": s.slug, "url": "https://fedidb.org/software/" + s.slug,
					"details_url":    "http://api.fedidb.test/v1/software/" + s.slug,
					"instance_count": s.n,
				})
			}
			js(200, l)
		case "/v1/software/alpha/servers":
			js(200, map[string]any{"data": []map[string]any{
				{"domain": "a.alpha.example", "last_seen_at": recentTS},
				{"domain": "not a host", "last_seen_at": recentTS},
			}})
		case "/v1/software/beta/servers":
			js(200, map[string]any{"data": []map[string]any{
				{"domain": "b.beta.example", "last_seen_at": recentTS},
			}})
		case "/v1/software/gamma/servers":
			js(200, map[string]any{"data": []map[string]any{
				{"domain": "g.gamma.example", "last_seen_at": oldTS},
			}})
		case "/v1/software/delta/servers":
			js(500, `{"error":"down"}`)
		default:
			js(404, `{}`)
		}
	case "a.alpha.example", "b.beta.example":
		switch r.URL.Path {
		case "/.well-known/nodeinfo":
			js(200, `{"links":[{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.0","href":"http://`+r.Host+`/nodeinfo/2.0"}]}`)
		case "/nodeinfo/2.0":
			name := strings.Split(r.Host, ".")[1]
			js(200, `{"version":"2.0","software":{"name":"`+name+`","version":"1.0"},"protocols":["activitypub"]}`)
		default:
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(404)
			io.WriteString(w, "<html>secret body text</html>")
		}
	default:
		q.t.Errorf("request to %s%s", r.Host, r.URL.Path)
		w.WriteHeader(404)
	}
}

func queueConfig(srv *httptest.Server, now time.Time) Config {
	addr := srv.Listener.Addr().String()
	return Config{
		FediDB: "http://api.fedidb.test",
		// One host per run, so the queue has to advance by deferral.
		MaxHosts: 1, PerName: 3, Recent: 30 * 24 * time.Hour,
		Timeout: 5 * time.Second, BodyLimit: 1 << 10,
		Base: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}},
		AllowPrivate: true, Scheme: "http", Now: func() time.Time { return now },
	}
}

func stateOf(s State, key string) *StateEntry {
	for i := range s.Entries {
		if s.Entries[i].Key == key {
			return &s.Entries[i]
		}
	}
	return nil
}

// The queue advances past a probed but unregistered name, a name
// without a candidate and a source-error name are told apart, and
// after the deferral the probed name is a candidate again.
func TestQueueAdvancesAndReturns(t *testing.T) {
	srv := httptest.NewServer(&queueNet{t: t})
	defer srv.Close()

	// Week 1: alpha is probed (1 host budget), beta waits at the host
	// limit, gamma and delta are not reached.
	r1 := Run(context.Background(), queueConfig(srv, testNow))
	if u := find(r1.Report, "alpha"); u == nil || len(u.Hosts) != 1 || u.Excluded["not_a_host"] != 1 {
		t.Fatalf("week1 alpha %+v", u)
	}
	if u := find(r1.Report, "beta"); u == nil || u.Skipped != "host limit" {
		t.Fatalf("week1 beta %+v", u)
	}
	if r1.Report.Scanned != 1 || r1.Report.Summary.Skipped["host limit"] != 3 {
		t.Errorf("week1 summary %+v scanned %d", r1.Report.Summary, r1.Report.Scanned)
	}
	if e := stateOf(r1.State, "alpha"); e == nil || e.Class != StateProbed || e.Verdict != "none" || e.DeferredUntil == "" {
		t.Fatalf("week1 state alpha %+v", e)
	}

	// Week 2: alpha is deferred, so beta is probed. Gamma and delta
	// are past the host limit this week.
	cfg := queueConfig(srv, testNow.Add(7*24*time.Hour))
	cfg.State = &r1.State
	r2 := Run(context.Background(), cfg)
	if u := find(r2.Report, "alpha"); u == nil || u.Skipped != "deferred" || u.DeferredUntil == "" || len(u.Hosts) != 0 {
		t.Fatalf("week2 alpha %+v", u)
	}
	if u := find(r2.Report, "beta"); u == nil || len(u.Hosts) != 1 {
		t.Fatalf("week2 beta %+v", u)
	}
	if u := find(r2.Report, "gamma"); u == nil || u.Skipped != "host limit" {
		t.Fatalf("week2 gamma %+v", u)
	}
	md := Markdown(r2.Report)
	for _, want := range []string{"deferred 1", "走査"} {
		if !strings.Contains(md, want) {
			t.Errorf("report.md missing %q:\n%s", want, md)
		}
	}

	// Week 3: alpha and beta are deferred, so gamma is scanned and
	// has no candidate host, and delta stops FediDB, which is a
	// source error, not "no candidate". Nothing is probed.
	cfg = queueConfig(srv, testNow.Add(14*24*time.Hour))
	cfg.State = &r2.State
	r3 := Run(context.Background(), cfg)
	if r3.Report.Probed != 0 {
		t.Errorf("week3 probed %d", r3.Report.Probed)
	}
	if u := find(r3.Report, "gamma"); u == nil || u.Skipped != "no recent, responding host" {
		t.Fatalf("week3 gamma %+v", u)
	}
	if u := find(r3.Report, "delta"); u == nil || u.Skipped != "source error" {
		t.Fatalf("week3 delta %+v", u)
	}
	if e := stateOf(r3.State, "gamma"); e == nil || e.Class != StateNoCandidate {
		t.Errorf("week3 state gamma %+v", e)
	}
	if e := stateOf(r3.State, "delta"); e == nil || e.Class != StateSeen {
		t.Errorf("week3 state delta %+v (a source error is not evidence)", e)
	}
	if md := Markdown(r3.Report); !strings.Contains(md, "source error 1") {
		t.Errorf("report.md missing source error count:\n%s", md)
	}

	// Week 4: gamma is deferred too, delta is scanned again and
	// FediDB fails again. No name is lost.
	cfg = queueConfig(srv, testNow.Add(21*24*time.Hour))
	cfg.State = &r3.State
	r3 = Run(context.Background(), cfg)
	if u := find(r3.Report, "gamma"); u == nil || u.Skipped != "deferred" {
		t.Errorf("week4 gamma %+v", u)
	}
	if u := find(r3.Report, "delta"); u == nil || u.Skipped != "source error" {
		t.Errorf("week4 delta %+v", u)
	}

	// After the probed deferral (4 weeks) alpha is a candidate again:
	// a forgotten registration surfaces instead of being lost. Beta
	// was probed a week later, so it is still deferred.
	cfg = queueConfig(srv, testNow.Add(28*24*time.Hour+time.Hour))
	cfg.State = &r3.State
	r4 := Run(context.Background(), cfg)
	if u := find(r4.Report, "alpha"); u == nil || len(u.Hosts) != 1 || u.Skipped != "" {
		t.Fatalf("week5 alpha %+v", u)
	}
	if u := find(r4.Report, "beta"); u == nil || u.Skipped != "deferred" {
		t.Errorf("week5 beta %+v", u)
	}
}

// A name registered in known.json drops out of the state, and a name a
// source stops listing keeps its entry.
func TestStateKnownDropAndKeep(t *testing.T) {
	srv := httptest.NewServer(&queueNet{t: t})
	defer srv.Close()
	r1 := Run(context.Background(), queueConfig(srv, testNow))

	cfg := queueConfig(srv, testNow.Add(7*24*time.Hour))
	cfg.State = &r1.State
	cfg.Known = []string{"alpha"}
	r2 := Run(context.Background(), cfg)
	if stateOf(r2.State, "alpha") != nil {
		t.Error("alpha stayed in state after known registration")
	}
	if find(r2.Report, "alpha") != nil {
		t.Error("alpha listed as unknown while known")
	}
}

// State files round-trip, a missing file is a first run, and a broken
// file is an error the caller can fall back from.
func TestLoadState(t *testing.T) {
	dir := t.TempDir()
	if _, found, err := LoadState(filepath.Join(dir, "none.json")); found || err != nil {
		t.Errorf("missing: found %v err %v", found, err)
	}
	s := State{Schema: 1, Entries: []StateEntry{{Key: "alpha", Class: StateProbed}}}
	p := filepath.Join(dir, "state.json")
	if err := os.WriteFile(p, s.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	got, found, err := LoadState(p)
	if !found || err != nil || len(got.Entries) != 1 || got.Entries[0].Key != "alpha" {
		t.Errorf("round trip %+v found %v err %v", got, found, err)
	}
	if err := os.WriteFile(p, []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadState(p); err == nil {
		t.Error("broken state accepted")
	}
	if err := os.WriteFile(p, []byte(`{"schema":99,"entries":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadState(p); err == nil {
		t.Error("unknown schema accepted")
	}
}

// The state file holds metadata only: no host names, no response
// bodies, and no fields beyond the schema's.
func TestStateMetadataOnly(t *testing.T) {
	srv := httptest.NewServer(&queueNet{t: t})
	defer srv.Close()
	r := Run(context.Background(), queueConfig(srv, testNow))
	b := r.State.Bytes()
	for _, leak := range []string{"alpha.example", "secret body", "nodeinfo", "vectors-draft"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("state contains %q:\n%s", leak, b)
		}
	}
	var raw struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		"key": true, "name": true, "class": true, "verdict": true,
		"hosts": true, "undetermined_attempts": true, "first_seen": true,
		"last_seen": true, "last_probed_at": true, "last_attempt_at": true,
		"deferred_until": true,
	}
	for _, e := range raw.Entries {
		for k := range e {
			if !allowed[k] {
				t.Errorf("state entry has field %q", k)
			}
		}
	}
	// Write puts the state and the summary beside the report.
	dir := t.TempDir()
	if err := Write(dir, r); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"report.json", "report.md", "summary.md", "state.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Error(err)
		}
	}
	sum, _ := os.ReadFile(filepath.Join(dir, "summary.md"))
	if !strings.Contains(string(sum), "未知 4") || !strings.Contains(string(sum), "host limit 3") {
		t.Errorf("summary.md:\n%s", sum)
	}
}

// A probe stopped by the host limit is partial, in the report and in
// the state class.
func TestPartialProbe(t *testing.T) {
	f := &fakeNet{t: t, fedidbUp: true}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := testConfig(srv)
	cfg.MaxHosts = 1 // newsoft picks 3 hosts, only 1 is probed
	r := Run(context.Background(), cfg)
	u := find(r.Report, "newsoft")
	if u == nil || len(u.Hosts) != 1 || !u.Partial {
		t.Fatalf("newsoft %+v", u)
	}
	if r.Report.Summary.Partial != 1 {
		t.Errorf("summary %+v", r.Report.Summary)
	}
	if e := stateOf(r.State, "newsoft"); e == nil || e.Class != StatePartial {
		t.Errorf("state newsoft %+v", e)
	}
	if !strings.Contains(Markdown(r.Report), "一部のみ") {
		t.Error("report.md does not mark the partial probe")
	}
}

// All-undetermined names retry after the undetermined deferral and
// count attempts; they are never silently treated as checked.
func TestUndeterminedRetry(t *testing.T) {
	f := &fakeNet{t: t, fedidbUp: true}
	srv := httptest.NewServer(f)
	defer srv.Close()
	// busy.example (429) is newsoft's third host; limit the run to
	// names=... is not per-host, so instead seed the state directly:
	// a name whose last probe was all undetermined two weeks ago is a
	// candidate again, one from yesterday is deferred.
	seed := func(at time.Time) *State {
		return &State{Schema: 1, Entries: []StateEntry{{
			Key: "newsoft", Name: "newsoft", Class: StateUndetermined,
			Verdict: "undetermined", Hosts: 3, UndeterminedAttempts: 1,
			FirstSeen: at.Format(time.RFC3339), LastSeen: at.Format(time.RFC3339),
			LastProbedAt: at.Format(time.RFC3339), LastAttemptAt: at.Format(time.RFC3339),
		}}}
	}
	cfg := testConfig(srv)
	cfg.State = seed(testNow.Add(-24 * time.Hour))
	r := Run(context.Background(), cfg)
	if u := find(r.Report, "newsoft"); u == nil || u.Skipped != "deferred" {
		t.Errorf("yesterday undetermined: %+v", u)
	}
	cfg = testConfig(srv)
	cfg.State = seed(testNow.Add(-15 * 24 * time.Hour))
	r = Run(context.Background(), cfg)
	if u := find(r.Report, "newsoft"); u == nil || len(u.Hosts) == 0 {
		t.Errorf("two weeks later undetermined: %+v", u)
	}
}
