package fediprobe

import (
	"testing"
	"time"
)

func TestPolicyDue(t *testing.T) {
	h, d := time.Hour, 24*time.Hour
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rec := func(c Caps, ni bool) *Record {
		r := &Record{Caps: c, ProbedAt: t0}
		if ni {
			r.NodeInfoAt = t0
		}
		return r
	}
	found := Caps{API: APIMisskey, Auth: AuthMiAuth}
	none := Caps{}
	blocked := Caps{Undetermined: true}
	for _, tc := range []struct {
		name              string
		r                 *Record
		after             time.Duration
		stale             bool
		wantProbe, wantNI bool
	}{
		{"never", nil, 0, false, true, true},
		{"found, fresh", rec(found, true), 6 * d, false, false, false},
		{"found, stale evidence", rec(found, true), h, true, true, false},
		{"found, a week old", rec(found, true), 7 * d, false, true, false},
		{"found, nodeinfo a month old", rec(found, true), 30 * d, false, true, true},
		{"not found, fresh", rec(none, true), 23 * h, false, false, false},
		{"not found, a day old", rec(none, true), d, false, true, false},
		{"blocked, stale evidence still waits", rec(blocked, false), h / 2, true, false, false},
		{"blocked, an hour old, nodeinfo never read", rec(blocked, false), h, false, true, true},
		{"non-public is never reused", rec(Caps{NonPublic: true}, false), 0, false, true, true},
	} {
		gp, gn := DefaultPolicy.Due(tc.r, t0.Add(tc.after), tc.stale)
		if gp != tc.wantProbe || gn != tc.wantNI {
			t.Errorf("%s: got %v %v", tc.name, gp, gn)
		}
	}
}

func TestPolicySpec(t *testing.T) {
	var spec struct {
		Cases []struct {
			Name     string
			Record   *string
			Probed   *int64 `json:"probed_seconds_ago"`
			NodeInfo *int64 `json:"nodeinfo_seconds_ago"`
			Stale    bool
			Expect   struct{ Probe, NodeInfo bool }
		}
	}
	readSpec(t, "spec/policy.json", &spec)
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	for _, c := range spec.Cases {
		var rec *Record
		if c.Record != nil {
			rec = &Record{Caps: Caps{API: APIMisskey, Auth: AuthMiAuth}}
			switch *c.Record {
			case "notfound":
				rec.Caps.Auth = ""
			case "undetermined":
				rec.Caps.Auth, rec.Caps.Undetermined = "", true
			case "nonpublic":
				rec.Caps = Caps{NonPublic: true}
			}
			if c.Probed != nil {
				rec.ProbedAt = now.Add(-time.Duration(*c.Probed) * time.Second)
			}
			if c.NodeInfo != nil {
				rec.NodeInfoAt = now.Add(-time.Duration(*c.NodeInfo) * time.Second)
			}
		}
		p, ni := DefaultPolicy.Due(rec, now, c.Stale)
		if p != c.Expect.Probe || ni != c.Expect.NodeInfo {
			t.Errorf("%s: got probe %v nodeinfo %v, want %+v", c.Name, p, ni, c.Expect)
		}
	}
}
