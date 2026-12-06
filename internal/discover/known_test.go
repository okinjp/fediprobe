package discover

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func parseKnown(t *testing.T, s string) Known {
	t.Helper()
	var k Known
	if err := json.Unmarshal([]byte(s), &k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKnownOldFormat(t *testing.T) {
	k := parseKnown(t, `{"description": "x", "names": ["mastodon", "Iceshrimp.NET"]}`)
	if len(k.Entries) != 2 || k.Entries[1].Name != "Iceshrimp.NET" || k.Entries[1].Status != StatusVector {
		t.Fatalf("%+v", k.Entries)
	}
	known, due := k.Names(testNow.AddDate(10, 0, 0), 180*24*time.Hour)
	if !slices.Equal(known, []string{"mastodon", "Iceshrimp.NET"}) || len(due) != 0 {
		t.Errorf("known %v due %v", known, due)
	}
}

func TestKnownAliasesAndRecheck(t *testing.T) {
	k := parseKnown(t, `{"names": [
		"mastodon",
		{"name": "firefish", "status": "vector", "aliases": ["calckey"], "vectors": ["firefish", "calckey"]},
		{"name": "forgejo", "status": "checked", "verdict": "none", "checked_at": "2026-12-06"},
		{"name": "clipsymphony", "status": "checked", "verdict": "none", "checked_at": "2026-06-01", "aliases": ["clipsymphonyactivitypubservice"]},
		{"name": "lemmy", "status": "vector", "checked_at": "2020-01-01"}
	]}`)
	day := 24 * time.Hour
	now := time.Date(2026, 12, 7, 1, 0, 0, 0, time.UTC)
	known, due := k.Names(now, 180*day)
	// clipsymphony was checked 189 days ago: it and its alias are due
	if !slices.Equal(due, []string{"clipsymphony", "clipsymphonyactivitypubservice"}) {
		t.Errorf("due %v", due)
	}
	if !slices.Equal(known, []string{"mastodon", "firefish", "calckey", "forgejo", "lemmy"}) {
		t.Errorf("known %v", known)
	}

	// exactly 180 days after checked_at (00:00 UTC) it is due, a moment before it is not
	f := k.Entries[2]
	at := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC).Add(180 * day)
	if f.Due(at.Add(-time.Second), 180*day) || !f.Due(at, 180*day) {
		t.Error("forgejo: boundary")
	}
	// a vector entry is never due, nor anything with rechecking off
	if k.Entries[4].Due(now, 180*day) || k.Entries[3].Due(now, 0) {
		t.Error("vector or recheck 0 due")
	}
	if _, due := k.Names(now, 0); len(due) != 0 {
		t.Errorf("recheck 0: due %v", due)
	}
}

func TestKnownInvalid(t *testing.T) {
	for _, s := range []string{
		`{"names": [{"name": "x", "status": "maybe"}]}`,
		`{"names": [{"name": "x", "status": "checked"}]}`,
		`{"names": [{"name": "x", "status": "checked", "checked_at": "06/12/2026"}]}`,
		`{"names": ["iceshrimp.net", "iceshrimp-net"]}`,
		`{"names": ["calckey", {"name": "firefish", "status": "vector", "aliases": ["Calckey"]}]}`,
		`{"names": [{"name": "..", "status": "vector"}]}`,
		`{"names": [42]}`,
	} {
		var k Known
		if err := json.Unmarshal([]byte(s), &k); err == nil {
			t.Errorf("%s: no error", s)
		}
	}
}

// The repository's known.json loads, and what the first discover run
// probed is in it.
func TestKnownFile(t *testing.T) {
	k, err := LoadKnown(filepath.Join("..", "..", "discover", "known.json"))
	if err != nil {
		t.Fatal(err)
	}
	known, due := k.Names(time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC), 180*24*time.Hour)
	if len(due) != 0 {
		t.Errorf("due right after the check: %v", due)
	}
	keys := map[string]bool{}
	for _, n := range known {
		keys[Key(n)] = true
	}
	for _, n := range []string{"littlefedi", "snapsmack", "calckey", "microblogpub", "owncast", "sutty-distributed-press",
		"forgejo", "flohmarkt", "aoderelay", "clipsymphonyactivitypubservice", "activity-relay", "Iceshrimp.NET"} {
		if !keys[Key(n)] {
			t.Errorf("%s not known", n)
		}
	}
	// every vector an entry names exists
	for _, e := range k.Entries {
		for _, v := range e.Vectors {
			if _, err := os.Stat(filepath.Join("..", "..", "spec", "vectors", v+".json")); err != nil {
				t.Errorf("%s: %v", e.Name, err)
			}
		}
	}
}

// Run skips aliases like names, and a due name comes back marked.
func TestRunKnownAliasAndRecheck(t *testing.T) {
	f := &fakeNet{t: t, fedidbUp: true}
	srv := httptest.NewServer(f)
	defer srv.Close()
	k := parseKnown(t, `{"names": ["mastodon", "misskey", "stale", "elsewhere", "some relay",
		{"name": "oldsoft", "status": "checked", "verdict": "none", "checked_at": "2026-12-01", "aliases": ["NewSoft"]}]}`)

	cfg := testConfig(srv)
	cfg.Known, cfg.Recheck = k.Names(testNow, 180*24*time.Hour)
	r := Run(context.Background(), cfg).Report
	if len(r.Unknown) != 0 || r.Probed != 0 || len(r.Recheck) != 0 {
		t.Errorf("alias not known: %+v", r.Unknown)
	}

	cfg = testConfig(srv)
	cfg.Known, cfg.Recheck = k.Names(testNow.AddDate(0, 7, 0), 180*24*time.Hour)
	r = Run(context.Background(), cfg).Report
	n := find(r, "newsoft")
	if n == nil || !n.Recheck || len(n.Hosts) == 0 || !slices.Equal(r.Recheck, []string{"oldsoft", "NewSoft"}) {
		t.Fatalf("recheck: %+v %v", r.Unknown, r.Recheck)
	}
	if md := Markdown(r); !strings.Contains(md, "(再確認)") || !strings.Contains(md, "oldsoft, NewSoft") {
		t.Error(md)
	}
}
