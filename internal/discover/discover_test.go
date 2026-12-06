package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

const recentTS = "2026-12-05T10:00:00.000Z"
const oldTS = "2025-01-01T00:00:00.000Z"

// fakeNet serves every host from one test server: FediDB at
// api.fedidb.test, a Misskey server at mi.test and the probed hosts.
type fakeNet struct {
	t        *testing.T
	fedidbUp bool
	mu       sync.Mutex
	requests []string
}

func (f *fakeNet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.Host+r.URL.RequestURI())
	f.mu.Unlock()
	if r.Header.Get("User-Agent") != UserAgent {
		f.t.Errorf("User-Agent %q", r.Header.Get("User-Agent"))
	}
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
		if !f.fedidbUp {
			js(500, `{"error":"down"}`)
			return
		}
		switch r.URL.Path {
		case "/v1/software":
			js(200, []map[string]any{
				{"name": "Mastodon", "url": "https://fedidb.org/software/mastodon", "details_url": "http://api.fedidb.test/v1/software/mastodon", "instance_count": 9000},
				{"name": "NewSoft", "url": "https://fedidb.org/software/newsoft", "details_url": "http://api.fedidb.test/v1/software/newsoft", "instance_count": 5, "user_count": 50},
				{"name": "Stale", "url": "https://fedidb.org/software/stale", "details_url": "http://api.fedidb.test/v1/software/stale", "instance_count": 1},
				{"name": "Elsewhere", "url": "https://fedidb.org/software/elsewhere", "details_url": "http://evil.test/v1/software/elsewhere", "instance_count": 1,
					"description": strings.Repeat("a long list, larger than a probe body ", 10000)},
			})
		case "/v1/software/newsoft/servers":
			if r.URL.Query().Get("limit") != "20" {
				js(422, `{"message":"The limit may not be greater than 20."}`)
				return
			}
			if r.URL.Query().Get("cursor") == "" {
				js(200, map[string]any{
					"data": []map[string]any{
						{"domain": "a.newsoft.example", "software": map[string]any{"version": "1.0"}, "last_seen_at": recentTS},
						{"domain": "b.newsoft.example", "software": map[string]any{"version": "1.0"}, "last_seen_at": recentTS},
					},
					"links": map[string]any{"next": "http://api.fedidb.test/v1/software/newsoft/servers?limit=20&cursor=x"},
				})
				return
			}
			js(200, map[string]any{
				"data": []map[string]any{
					{"domain": "busy.example", "software": map[string]any{"version": "1.1"}, "last_seen_at": "2026-12-05T09:00:00.000Z"},
					{"domain": "not a host/x", "last_seen_at": recentTS},
				},
				"links": map[string]any{"next": nil},
			})
		case "/v1/software/stale/servers":
			js(200, map[string]any{"data": []map[string]any{{"domain": "old.example", "last_seen_at": oldTS}}})
		default:
			js(404, `{}`)
		}
	case "mi.test":
		if r.Method != http.MethodPost || r.URL.Path != "/api/federation/instances" {
			js(404, `{}`)
			return
		}
		var q struct{ Limit, Offset int }
		json.NewDecoder(r.Body).Decode(&q)
		if q.Limit != 100 {
			f.t.Errorf("limit %d", q.Limit)
		}
		var l []map[string]any
		switch q.Offset {
		case 0:
			for i := 0; i < 100; i++ {
				l = append(l, map[string]any{"host": fmt.Sprintf("m%d.example", i), "softwareName": "misskey", "latestRequestReceivedAt": recentTS})
			}
		case 100:
			l = []map[string]any{
				{"host": "d.third.example", "softwareName": "newsoft", "softwareVersion": "0.9", "infoUpdatedAt": recentTS, "suspensionState": "none"},
				{"host": "relay.example", "softwareName": "Some Relay", "isNotResponding": true, "infoUpdatedAt": recentTS},
				{"host": "nil.example", "softwareName": nil},
			}
		}
		js(200, l)
	case "a.newsoft.example", "d.third.example":
		switch r.URL.Path {
		case "/.well-known/nodeinfo":
			js(200, `{"links":[{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.0","href":"http://`+r.Host+`/nodeinfo/2.0"}]}`)
		case "/nodeinfo/2.0":
			js(200, `{"version":"2.0","software":{"name":"newsoft","version":"1.0"},"protocols":["activitypub"]}`)
		default:
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(404)
			io.WriteString(w, "<html>"+r.Host+"</html>")
		}
	case "busy.example":
		js(429, `{"error":"slow down"}`)
	default:
		f.t.Errorf("request to %s%s", r.Host, r.URL.Path)
		w.WriteHeader(404)
	}
}

func testConfig(srv *httptest.Server) Config {
	addr := srv.Listener.Addr().String()
	return Config{
		FediDB: "http://api.fedidb.test", Misskey: "http://mi.test",
		Known: []string{"mastodon", "misskey"}, MaxHosts: 30, PerName: 3, Recent: 30 * 24 * time.Hour,
		Timeout: 5 * time.Second, BodyLimit: 1 << 10,
		Base: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}},
		AllowPrivate: true, Scheme: "http", Now: func() time.Time { return testNow },
	}
}

func find(r Report, key string) *UnknownName {
	for i := range r.Unknown {
		if r.Unknown[i].Key == key {
			return &r.Unknown[i]
		}
	}
	return nil
}

func TestRun(t *testing.T) {
	f := &fakeNet{t: t, fedidbUp: true}
	srv := httptest.NewServer(f)
	defer srv.Close()
	res := Run(context.Background(), testConfig(srv))
	r := res.Report

	if r.Sources.FediDB.Software != 4 || r.Sources.Misskey.Instances != 103 || r.Sources.Misskey.Pages != 2 {
		t.Errorf("sources %+v", r.Sources)
	}
	if find(r, "mastodon") != nil || find(r, "misskey") != nil {
		t.Error("a known name is listed as unknown")
	}
	n := find(r, "newsoft")
	if n == nil {
		t.Fatalf("newsoft missing: %+v", r.Unknown)
	}
	if n.FediDBInstances != 5 || n.MisskeyHosts != 1 {
		t.Errorf("newsoft counts %+v", n)
	}
	var hosts []string
	for _, h := range n.Hosts {
		hosts = append(hosts, h.Host)
	}
	// most recent first, one per registrable domain: b.newsoft.example is
	// the same domain as a.newsoft.example
	if strings.Join(hosts, ",") != "a.newsoft.example,d.third.example,busy.example" {
		t.Errorf("hosts %v", hosts)
	}
	for _, h := range n.Hosts {
		if h.Error != "" || h.Server == nil {
			t.Fatalf("%s: %+v", h.Host, h)
		}
		if h.Replay != "ok" {
			t.Errorf("%s: replay %s", h.Host, h.Replay)
		}
		draft := res.Drafts[strings.TrimPrefix(h.Draft, "vectors-draft/")]
		var v vector
		if err := json.Unmarshal(draft, &v); err != nil || v.Name+".json" != filepath.Base(h.Draft) {
			t.Errorf("%s: draft %v %q", h.Host, err, v.Name)
		}
		rest, _ := json.Marshal([]any{v.Responses, v.Expect})
		if strings.Contains(string(rest), h.Host) {
			t.Errorf("%s: host not templated in draft", h.Host)
		}
	}
	if s := n.Hosts[0].Server; s.Status != "ok" || s.API != "" || s.Info == nil || s.Info.Software.Name != "newsoft" {
		t.Errorf("a.newsoft: %+v", s)
	}
	if s := n.Hosts[2].Server; s.Status != "undetermined" || s.Reason != "rate_limited" {
		t.Errorf("busy: %+v", s)
	}
	if u := find(r, "stale"); u == nil || u.Skipped == "" || len(u.Hosts) != 0 || u.Excluded["stale"] != 1 {
		t.Errorf("stale %+v", u)
	}
	if u := find(r, "somerelay"); u == nil || u.Skipped == "" || u.MisskeyHosts != 1 || u.Excluded["not_responding"] != 1 {
		t.Errorf("relay %+v", u)
	}
	if u := find(r, "elsewhere"); u == nil || len(u.Hosts) != 0 {
		t.Errorf("elsewhere %+v", u)
	}
	if len(r.Errors) != 1 || !strings.Contains(r.Errors[0], "details_url") {
		t.Errorf("errors %v", r.Errors)
	}
	if r.Probed != 3 {
		t.Errorf("probed %d", r.Probed)
	}
	for _, q := range f.requests {
		if strings.Contains(q, "evil.test") || strings.Contains(q, "b.newsoft") || strings.Contains(q, "old.example") || strings.Contains(q, "relay.example") {
			t.Errorf("unexpected request %s", q)
		}
	}

	dir := t.TempDir()
	if err := Write(dir, res); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"report.json", "report.md", "vectors-draft/draft-newsoft-a-newsoft-example.json"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			t.Error(err)
		}
	}
	md, _ := os.ReadFile(filepath.Join(dir, "report.md"))
	if !strings.Contains(string(md), "a.newsoft.example") || !strings.Contains(string(md), "未判定(rate_limited)") {
		t.Errorf("report.md:\n%s", md)
	}
}

func TestRunSourceFailsAndLimits(t *testing.T) {
	f := &fakeNet{t: t}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := testConfig(srv)
	cfg.MisskeyPages = 1
	cfg.MaxHosts = 1
	res := Run(context.Background(), cfg)
	r := res.Report
	if r.Sources.FediDB.Error == "" || len(r.Errors) == 0 {
		t.Errorf("FediDB failure not reported: %+v", r)
	}
	if !r.Sources.Misskey.Partial || r.Sources.Misskey.Pages != 1 || r.Sources.Misskey.Instances != 100 {
		t.Errorf("misskey %+v", r.Sources.Misskey)
	}
	if len(r.Unknown) != 0 || r.Probed != 0 {
		t.Errorf("page 1 only has known names: %+v", r.Unknown)
	}

	cfg.MisskeyPages = 0
	res = Run(context.Background(), cfg)
	if res.Report.Probed != 1 || len(find(res.Report, "newsoft").Hosts) != 1 {
		t.Errorf("max-hosts: %+v", res.Report)
	}
}

func TestPacer(t *testing.T) {
	p := &pacer{interval: 50 * time.Millisecond}
	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := p.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Errorf("3 requests in %v", d)
	}
}

func TestKey(t *testing.T) {
	for in, want := range map[string]string{"Iceshrimp.NET": "iceshrimpnet", "iceshrimp-net": "iceshrimpnet", "Bridgy Fed": "bridgyfed", "micro.blog": "microblog"} {
		if g := Key(in); g != want {
			t.Errorf("Key(%q) = %q", in, g)
		}
	}
}

func TestRegistrable(t *testing.T) {
	for in, want := range map[string]string{
		"a.b.example.com": "example.com", "example.com": "example.com", "mi.okin-jp.net": "okin-jp.net",
		"social.example.co.jp": "example.co.jp", "x.github.io": "x.github.io", "host.example:8443": "host.example", "192.0.2.1": "192.0.2.1",
	} {
		if g := registrable(in); g != want {
			t.Errorf("registrable(%q) = %q, want %q", in, g, want)
		}
	}
}

func TestRequestKey(t *testing.T) {
	for _, c := range [][3]string{
		{"POST", "https://h.example/api/notes/timeline", "POST /api/notes/timeline"},
		{"POST", "https://h.example/api/miauth/0b0c0d0e-0000-4000-8000-000000000000/check", "POST /api/miauth/{uuid}/check"},
		{"GET", "https://h.example/.well-known/x?resource=a", "GET /.well-known/x?resource=a"},
		{"GET", "https://auth.other.example/meta", "GET https://auth.other.example/meta"},
	} {
		if g := requestKey(c[0], c[1], "h.example"); g != c[2] {
			t.Errorf("%q", g)
		}
	}
}

func TestRunNames(t *testing.T) {
	f := &fakeNet{t: t, fedidbUp: true}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := testConfig(srv)
	cfg.Known = append(cfg.Known, "stale")
	cfg.Names = []string{"NewSoft", "STALE", "nosuch"}
	cfg.AlsoMastodon = true
	res := Run(context.Background(), cfg)
	r := res.Report

	var keys []string
	for _, u := range r.Unknown {
		keys = append(keys, u.Key)
	}
	if strings.Join(keys, ",") != "newsoft,stale,nosuch" {
		t.Errorf("only the names given, known or not: %v", keys)
	}
	if u := find(r, "newsoft"); u == nil || len(u.Hosts) != 3 || u.FediDBInstances != 5 || u.MisskeyHosts != 1 {
		t.Errorf("newsoft %+v", u)
	} else {
		for _, h := range u.Hosts[:2] {
			var v vector
			if err := json.Unmarshal(res.Drafts[strings.TrimPrefix(h.Draft, "vectors-draft/")], &v); err != nil || !v.Options.AlsoMastodon {
				t.Errorf("%s: draft options %+v %v", h.Host, v.Options, err)
			}
			if h.Replay != "ok" {
				t.Errorf("%s: replay %s", h.Host, h.Replay)
			}
		}
	}
	if u := find(r, "stale"); u == nil || u.Excluded["stale"] != 1 || len(u.Hosts) != 0 {
		t.Errorf("stale (known, but named) %+v", u)
	}
	if u := find(r, "nosuch"); u == nil || u.Skipped != "not in sources" {
		t.Errorf("nosuch %+v", u)
	}
	if r.Options["also_mastodon"] != true {
		t.Errorf("options %v", r.Options)
	}
	for _, q := range f.requests {
		if strings.Contains(q, "evil.test") || strings.Contains(q, "relay.example") || strings.Contains(q, "/software/mastodon") {
			t.Errorf("request for a name not given: %s", q)
		}
	}
	if md := Markdown(r); !strings.Contains(md, "名前を指定した実行: NewSoft, STALE, nosuch") || !strings.Contains(md, "not in sources") {
		t.Errorf("report.md:\n%s", md)
	}
}
