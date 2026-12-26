package discover

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// recheckNet is a FediDB-only fake for the vector recheck rotation:
// alpha is unknown, oldvec / thirdvec answer "none" (oldvec at a
// newer version than its vector recorded), changedvec now answers
// as Misskey, and flakyvec fails every request with a 500.
type recheckNet struct {
	t *testing.T
}

func (q *recheckNet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	js := func(st int, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(st)
		if s, ok := v.(string); ok {
			io.WriteString(w, s)
			return
		}
		json.NewEncoder(w).Encode(v)
	}
	none := func(name, version string) {
		switch r.URL.Path {
		case "/.well-known/nodeinfo":
			js(200, `{"links":[{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.0","href":"http://`+r.Host+`/nodeinfo/2.0"}]}`)
		case "/nodeinfo/2.0":
			js(200, `{"version":"2.0","software":{"name":"`+name+`","version":"`+version+`"},"protocols":["activitypub"]}`)
		default:
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(404)
			io.WriteString(w, "<html>secret body text</html>")
		}
	}
	switch r.Host {
	case "api.fedidb.test":
		switch r.URL.Path {
		case "/v1/software":
			var l []map[string]any
			for _, s := range []struct {
				slug string
				n    int
			}{{"alpha", 40}, {"oldvec", 30}, {"changedvec", 20}, {"thirdvec", 15}, {"flakyvec", 10}} {
				l = append(l, map[string]any{
					"name": s.slug, "url": "https://fedidb.org/software/" + s.slug,
					"details_url":    "http://api.fedidb.test/v1/software/" + s.slug,
					"instance_count": s.n,
				})
			}
			js(200, l)
		case "/v1/software/alpha/servers":
			js(200, map[string]any{"data": []map[string]any{{"domain": "a.alpha.example", "last_seen_at": recentTS}}})
		case "/v1/software/oldvec/servers":
			js(200, map[string]any{"data": []map[string]any{{"domain": "o.oldvec.example", "last_seen_at": recentTS}}})
		case "/v1/software/changedvec/servers":
			js(200, map[string]any{"data": []map[string]any{{"domain": "c.changedvec.example", "last_seen_at": recentTS}}})
		case "/v1/software/thirdvec/servers":
			js(200, map[string]any{"data": []map[string]any{{"domain": "t.thirdvec.example", "last_seen_at": recentTS}}})
		case "/v1/software/flakyvec/servers":
			js(200, map[string]any{"data": []map[string]any{{"domain": "f.flakyvec.example", "last_seen_at": recentTS}}})
		default:
			js(404, `{}`)
		}
	case "a.alpha.example":
		none("alpha", "1.0")
	case "o.oldvec.example":
		none("oldvec", "2.0")
	case "t.thirdvec.example":
		none("thirdvec", "1.0")
	case "c.changedvec.example":
		switch r.URL.Path {
		case "/.well-known/nodeinfo":
			js(200, `{"links":[{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.0","href":"http://`+r.Host+`/nodeinfo/2.0"}]}`)
		case "/nodeinfo/2.0":
			js(200, `{"version":"2.0","software":{"name":"changedvec","version":"3.0"},"protocols":["activitypub"]}`)
		case "/api/notes/timeline":
			js(401, `{"error":{"message":"Credential required.","code":"CREDENTIAL_REQUIRED","id":"1384574d-a912-4b81-8601-c7b1c4085df1","kind":"client"}}`)
		default:
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(404)
			io.WriteString(w, "<html></html>")
		}
	case "f.flakyvec.example":
		js(500, `{"error":"down"}`)
	default:
		q.t.Errorf("request to %s%s", r.Host, r.URL.Path)
		w.WriteHeader(404)
	}
}

func recheckConfig(srv *httptest.Server, now time.Time) Config {
	cfg := queueConfig(srv, now)
	cfg.MaxHosts = 30
	cfg.Known = []string{"oldvec", "changedvec", "thirdvec", "flakyvec"}
	cfg.VectorTargets = []VectorTarget{
		{Name: "oldvec", Verdict: "none", CheckedAt: "2026-11-01", Version: "1.0"},
		{Name: "changedvec", Verdict: "none", CheckedAt: "2026-11-02"},
		{Name: "thirdvec", Verdict: "none", CheckedAt: "2026-11-03"},
		{Name: "flakyvec", Verdict: "none", CheckedAt: "2026-11-04"},
		{Name: "noverdict", Verdict: "", CheckedAt: "2026-10-01"}, // no basis to compare: never a target
	}
	cfg.VectorRecheck = 2
	return cfg
}

func recheckOf(s State, key string) *RecheckState {
	for i := range s.Rechecks {
		if s.Rechecks[i].Key == key {
			return &s.Rechecks[i]
		}
	}
	return nil
}

func resultNames(rs []RecheckResult) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Name)
	}
	return out
}

// The rotation picks the oldest confirmations first, a match only
// advances the state (known.json is not an input the run can
// change), a changed verdict is flagged, and the next run moves on
// to the names not yet rechecked.
func TestVectorRecheckRotation(t *testing.T) {
	srv := httptest.NewServer(&recheckNet{t: t})
	defer srv.Close()

	r1 := Run(context.Background(), recheckConfig(srv, testNow))
	if got := resultNames(r1.Report.VectorRecheck); strings.Join(got, ",") != "oldvec,changedvec" {
		t.Fatalf("frame = %v", got)
	}
	old, changed := r1.Report.VectorRecheck[0], r1.Report.VectorRecheck[1]
	if old.Result != RecheckMatch || !old.VersionChanged || old.ObservedVersion != "2.0" {
		t.Errorf("oldvec %+v", old) // a newer version alone is not a mismatch
	}
	if changed.Result != RecheckMismatch || changed.ObservedVerdict != "misskey" {
		t.Errorf("changedvec %+v", changed)
	}
	if r1.Report.Summary.Rechecked != 2 || r1.Report.Summary.RecheckHosts != 2 ||
		r1.Report.Summary.RecheckMismatch != 1 || r1.Report.Summary.RecheckRequests == 0 {
		t.Errorf("summary %+v", r1.Report.Summary)
	}
	if sum := SummaryMarkdown(r1.Report); !strings.Contains(sum, "要確認(ベクタ再確認): changedvec") ||
		!strings.Contains(sum, "ベクタ再確認: 2 実装") {
		t.Errorf("summary.md:\n%s", sum)
	}
	if md := Markdown(r1.Report); !strings.Contains(md, "## ベクタ再確認") || !strings.Contains(md, "要確認(mismatch)") {
		t.Errorf("report.md:\n%s", md)
	}
	// The unknown side is untouched by the frame: alpha was probed,
	// the vector names are not unknown and not queue state.
	if find(r1.Report, "alpha") == nil || find(r1.Report, "oldvec") != nil {
		t.Errorf("unknown %+v", r1.Report.Unknown)
	}
	if stateOf(r1.State, "oldvec") != nil {
		t.Error("oldvec in queue entries")
	}
	if e := recheckOf(r1.State, "oldvec"); e == nil || e.Result != RecheckMatch || e.LastCheckedAt == "" {
		t.Errorf("state oldvec %+v", e)
	}
	if e := recheckOf(r1.State, "changedvec"); e == nil || e.Result != RecheckMismatch || e.ObservedVerdict != "misskey" {
		t.Errorf("state changedvec %+v", e)
	}
	if recheckOf(r1.State, "thirdvec") != nil || recheckOf(r1.State, "noverdict") != nil {
		t.Error("unattempted name in recheck state")
	}

	// A week later with a frame of one, the rotation has moved on to
	// thirdvec, the oldest confirmation not yet rechecked.
	cfg := recheckConfig(srv, testNow.AddDate(0, 0, 7))
	cfg.State = &r1.State
	cfg.VectorRecheck = 1
	r2 := Run(context.Background(), cfg)
	if got := resultNames(r2.Report.VectorRecheck); strings.Join(got, ",") != "thirdvec" {
		t.Fatalf("week 2 frame = %v", got)
	}
	if e := recheckOf(r2.State, "oldvec"); e == nil || e.Result != RecheckMatch {
		t.Errorf("week 2 state oldvec %+v", e) // kept, not attempted
	}
}

// An undetermined recheck records the attempt only: the recorded
// verdict is not overwritten, the name is spaced by the undetermined
// deferral, and after that it is tried again.
func TestVectorRecheckUndeterminedSpacing(t *testing.T) {
	srv := httptest.NewServer(&recheckNet{t: t})
	defer srv.Close()

	cfg := recheckConfig(srv, testNow)
	cfg.VectorRecheck = 4
	r1 := Run(context.Background(), cfg)
	if got := resultNames(r1.Report.VectorRecheck); strings.Join(got, ",") != "oldvec,changedvec,thirdvec,flakyvec" {
		t.Fatalf("frame = %v", got)
	}
	flaky := r1.Report.VectorRecheck[3]
	if flaky.Result != RecheckUndetermined {
		t.Errorf("flakyvec %+v", flaky)
	}
	if e := recheckOf(r1.State, "flakyvec"); e == nil || e.Attempts != 1 || e.LastCheckedAt != "" || e.ObservedVerdict != "" {
		t.Errorf("state flakyvec %+v", e)
	}

	// The next day flakyvec is spaced out; the others rotate.
	cfg = recheckConfig(srv, testNow.AddDate(0, 0, 1))
	cfg.State = &r1.State
	cfg.VectorRecheck = 4
	r2 := Run(context.Background(), cfg)
	for _, name := range resultNames(r2.Report.VectorRecheck) {
		if name == "flakyvec" {
			t.Errorf("flakyvec rechecked inside the spacing: %v", resultNames(r2.Report.VectorRecheck))
		}
	}

	// After the spacing (14 days) it is attempted again.
	cfg = recheckConfig(srv, testNow.AddDate(0, 0, 15))
	cfg.State = &r1.State
	cfg.VectorRecheck = 4
	r3 := Run(context.Background(), cfg)
	found := false
	for _, name := range resultNames(r3.Report.VectorRecheck) {
		found = found || name == "flakyvec"
	}
	if !found {
		t.Errorf("flakyvec not retried: %v", resultNames(r3.Report.VectorRecheck))
	}
	if e := recheckOf(r3.State, "flakyvec"); e == nil || e.Attempts != 2 {
		t.Errorf("state flakyvec after retry %+v", e)
	}
}

// The frame is separate from -max-hosts: the unknown queue can
// exhaust its budget and the rotation still probes its one host.
func TestVectorRecheckSeparateBudget(t *testing.T) {
	srv := httptest.NewServer(&recheckNet{t: t})
	defer srv.Close()
	cfg := recheckConfig(srv, testNow)
	cfg.MaxHosts = 1 // alpha takes it
	cfg.VectorRecheck = 1
	r := Run(context.Background(), cfg)
	if r.Report.Probed != 1 {
		t.Errorf("unknown probed %d", r.Report.Probed)
	}
	if r.Report.Summary.RecheckHosts != 1 || len(r.Report.VectorRecheck) != 1 {
		t.Errorf("recheck %+v", r.Report.Summary)
	}
}

// A frame of 0 disables the rotation (the state is carried over),
// and a named run never rotates: the names asked for are probed as
// before, known or not.
func TestVectorRecheckDisabledAndNamedRun(t *testing.T) {
	srv := httptest.NewServer(&recheckNet{t: t})
	defer srv.Close()

	prev := State{Schema: 1, Rechecks: []RecheckState{
		{Key: "oldvec", Name: "oldvec", Result: RecheckMatch, LastCheckedAt: "2026-11-20T00:00:00Z"},
	}}
	cfg := recheckConfig(srv, testNow)
	cfg.VectorRecheck = 0
	cfg.State = &prev
	r := Run(context.Background(), cfg)
	if len(r.Report.VectorRecheck) != 0 {
		t.Errorf("frame 0 rechecked: %+v", r.Report.VectorRecheck)
	}
	if e := recheckOf(r.State, "oldvec"); e == nil || e.LastCheckedAt != "2026-11-20T00:00:00Z" {
		t.Errorf("state not carried: %+v", e)
	}

	cfg = recheckConfig(srv, testNow)
	cfg.Names = []string{"oldvec"}
	r = Run(context.Background(), cfg)
	if len(r.Report.VectorRecheck) != 0 {
		t.Errorf("named run rotated: %+v", r.Report.VectorRecheck)
	}
	if u := find(r.Report, "oldvec"); u == nil || len(u.Hosts) == 0 {
		t.Errorf("named run did not probe oldvec: %+v", r.Report.Unknown)
	}
}

// The rotation state rides in the state file under schema 1: a file
// without it (every file written before the rotation) loads, a file
// with it round-trips, and it holds metadata only.
func TestStateRechecksCompat(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "state.json")
	if err := os.WriteFile(p, []byte(`{"schema":1,"generated_at":"2026-12-06T00:00:00Z","entries":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	s, found, err := LoadState(p)
	if !found || err != nil || len(s.Rechecks) != 0 {
		t.Fatalf("old state: %+v found %v err %v", s, found, err)
	}
	s.Rechecks = []RecheckState{{Key: "oldvec", Name: "oldvec", Result: RecheckMatch,
		KnownVerdict: "none", ObservedVerdict: "none", LastCheckedAt: "2026-12-06T12:00:00Z"}}
	if err := os.WriteFile(p, s.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	got, _, err := LoadState(p)
	if err != nil || len(got.Rechecks) != 1 || got.Rechecks[0].Key != "oldvec" {
		t.Fatalf("round trip: %+v err %v", got, err)
	}
	var raw struct {
		Rechecks []map[string]any `json:"rechecks"`
	}
	if err := json.Unmarshal(s.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		"key": true, "name": true, "known_verdict": true, "observed_verdict": true,
		"result": true, "known_version": true, "observed_version": true,
		"last_checked_at": true, "last_attempt_at": true, "attempts": true,
	}
	for _, e := range raw.Rechecks {
		for k := range e {
			if !allowed[k] {
				t.Errorf("recheck state has field %q", k)
			}
		}
	}
	if strings.Contains(string(s.Bytes()), "oldvec.example") {
		t.Error("recheck state contains a host name")
	}
}
