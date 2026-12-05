package fediprobe

import (
	"testing"
	"time"
)

func TestPolicySpec(t *testing.T) {
	var spec struct {
		TTL []struct {
			Kind         string
			CacheControl *string `json:"cache_control"`
			Seconds      int64
		}
		Cases []struct {
			Name        string
			Record      *string
			Probed      *int64 `json:"probed_seconds_ago"`
			Invalidated *int64 `json:"invalidated_seconds_ago"`
			NodeInfo    *struct {
				Href      bool
				ExpiresIn int64 `json:"expires_in_seconds"`
			}
			Expect struct{ Probe, NodeInfo bool }
		}
	}
	readSpec(t, "spec/policy.json", &spec)
	for _, c := range spec.TTL {
		cc := ""
		if c.CacheControl != nil {
			cc = *c.CacheControl
		}
		got := DefaultPolicy.DocumentTTL(cc)
		if c.Kind == "well_known" {
			got = DefaultPolicy.WellKnownTTL(cc)
		}
		if got != time.Duration(c.Seconds)*time.Second {
			t.Errorf("ttl %s %q: %v, want %ds", c.Kind, cc, got, c.Seconds)
		}
	}
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	ago := func(s int64) time.Time { return now.Add(-time.Duration(s) * time.Second) }
	for _, c := range spec.Cases {
		var rec *Record
		if c.Record != nil {
			rec = &Record{Server: Server{API: APIMisskey, SignIn: []string{AuthMiAuth}, Status: StatusOK}}
			switch *c.Record {
			case "notfound":
				rec.SignIn = nil
			case "undetermined":
				rec.SignIn, rec.Status = nil, StatusUndetermined
			}
			if c.Probed != nil {
				rec.CheckedAt = ago(*c.Probed)
			}
			if c.Invalidated != nil {
				rec.Invalidated, rec.InvalidatedAt = "test", ago(*c.Invalidated)
			}
			if n := c.NodeInfo; n != nil {
				exp := now.Add(time.Duration(n.ExpiresIn) * time.Second)
				rec.NodeInfo.WellKnown.ExpiresAt = exp
				if n.Href {
					rec.NodeInfo.Href = "/nodeinfo/2.1"
					rec.NodeInfo.Document.ExpiresAt = exp
				}
			}
		}
		p, ni := DefaultPolicy.Due(rec, now)
		if p != c.Expect.Probe || ni != c.Expect.NodeInfo {
			t.Errorf("%s: got probe %v nodeinfo %v, want %+v", c.Name, p, ni, c.Expect)
		}
	}
}
