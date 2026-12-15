package fediprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The shared test vectors in spec/vectors are the language-neutral
// definition of the flow; every implementation (Go, PHP, ...) runs them.
// The format is spec/SPEC.md section 10.

type vecResponse struct {
	Status       int               `json:"status"`
	ContentType  string            `json:"content_type"`
	Body         string            `json:"body"`
	Location     string            `json:"location"`
	Headers      map[string]string `json:"headers"`
	NetworkError bool              `json:"network_error"`
}

type vector struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Options     struct {
		NodeInfo     bool `json:"nodeinfo"`
		Features     bool `json:"features"`
		AllowPrivate bool `json:"allow_private"`
		AlsoMastodon bool `json:"also_mastodon"`
		NoIndieAuth  bool `json:"no_indieauth"`
	} `json:"options"`
	PrivateAddress bool                   `json:"private_address"`
	PrivateHosts   []string               `json:"private_hosts"`
	Now            string                 `json:"now"`
	Previous       json.RawMessage        `json:"previous"`
	Responses      map[string]vecResponse `json:"responses"`
	Default        vecResponse            `json:"default"`
	Expect         json.RawMessage        `json:"expect"`
}

type vecExpect struct {
	Error              string                       `json:"error"`
	API                string                       `json:"api"`
	Auth               string                       `json:"auth"`
	OAuthMetadata      bool                         `json:"oauth_metadata"`
	PKCE               bool                         `json:"pkce_s256"`
	Undetermined       bool                         `json:"undetermined"`
	Reason             string                       `json:"reason"`
	MastodonStage      string                       `json:"mastodon_stage"`
	MastodonAPIVersion int                          `json:"mastodon_api_version"`
	RedirectTo         string                       `json:"redirect_to"`
	Cached             bool                         `json:"cached"`
	Software           string                       `json:"software"`
	Version            string                       `json:"version"`
	OAuth              json.RawMessage              `json:"oauth"`
	Secondary          json.RawMessage              `json:"secondary"`
	Info               json.RawMessage              `json:"info"`
	Features           json.RawMessage              `json:"features"`
	Record             json.RawMessage              `json:"record"`
	Probes             map[string]string            `json:"probes"`
	Requests           []string                     `json:"requests"`
	RequestHeaders     map[string]map[string]string `json:"request_headers"`
}

const vectorNow = "2026-12-06T00:00:00Z"

var uuidPath = regexp.MustCompile(`^/api/miauth/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/check$`)

func TestVectors(t *testing.T) {
	files, err := filepath.Glob("spec/vectors/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no vectors: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v vector
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if v.Name+".json" != filepath.Base(f) {
			t.Errorf("%s: name %q", f, v.Name)
		}
		t.Run(v.Name, func(t *testing.T) { runVector(t, v) })
	}
}

func runVector(t *testing.T, v vector) {
	var mu sync.Mutex
	var got []string
	var host string // the test server's host:port, the probed host
	gotHeaders := map[string]http.Header{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasPrefix(path, "/api/miauth/") {
			if !uuidPath.MatchString(path) {
				t.Errorf("MiAuth session is not a UUID v4: %s", path)
			}
			path = "/api/miauth/{uuid}/check"
		}
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}
		if r.Host != host {
			path = "https://" + r.Host + path // another host, routed to the test server
		}
		key := r.Method + " " + path
		mu.Lock()
		got = append(got, key)
		gotHeaders[key] = r.Header.Clone()
		mu.Unlock()
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("%s: sent a credential", key)
		}
		res, ok := v.Responses[key]
		if !ok {
			res = v.Default
		}
		if res.NetworkError {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		sub := func(s string) string { return strings.ReplaceAll(s, "{host}", host) }
		if res.ContentType != "" {
			w.Header().Set("Content-Type", res.ContentType)
		}
		if res.Location != "" {
			w.Header().Set("Location", sub(res.Location))
		}
		for k, val := range res.Headers {
			w.Header().Set(k, sub(val))
		}
		w.WriteHeader(res.Status)
		_, _ = io.WriteString(w, sub(res.Body))
	})
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	host = strings.TrimPrefix(srv.URL, "https://")

	var p *Prober
	if v.PrivateAddress {
		// the real dialer, which refuses the loopback test server unless allowed
		p = New(5*time.Second, "fediprobe-test")
		p.Client.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	} else {
		p = &Prober{Client: srv.Client(), Scheme: "https", UserAgent: "fediprobe-test"}
		p.Client.Timeout = 5 * time.Second
		p.Client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	// Every host is served by the test server (its certificate covers
	// example.com and *.example.com); a host in private_hosts is refused
	// as a non-public address unless allowed.
	tr := p.Client.Transport.(*http.Transport)
	dial := tr.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		name, _, _ := net.SplitHostPort(addr)
		if slices.Contains(v.PrivateHosts, name) && !v.Options.AllowPrivate {
			return nil, fmt.Errorf("%w: %s", ErrNonPublic, name)
		}
		return dial(ctx, network, srv.Listener.Addr().String())
	}
	p.AllowPrivate = v.Options.AllowPrivate
	nowS := v.Now
	if nowS == "" {
		nowS = vectorNow
	}
	now, err := time.Parse(time.RFC3339, nowS)
	if err != nil {
		t.Fatal(err)
	}
	p.Now = func() time.Time { return now }

	var e vecExpect
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(v.Expect), "{host}", host)), &e); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var s Server
	var st *MemoryStore
	if v.Previous != nil {
		var prev Record
		if err := json.Unmarshal([]byte(strings.ReplaceAll(string(v.Previous), "{host}", host)), &prev); err != nil {
			t.Fatal(err)
		}
		prev.Host = host
		st = &MemoryStore{}
		_ = st.Put(ctx, prev)
		r := NewResolver(p, st)
		r.Now = p.Now
		r.AlsoMastodon = v.Options.AlsoMastodon
		r.NoIndieAuth = v.Options.NoIndieAuth
		if v.Options.Features {
			s, err = r.Features(ctx, host)
		} else {
			s, err = r.Resolve(ctx, host)
		}
	} else {
		s, err = p.Probe(ctx, host, Options{NodeInfo: v.Options.NodeInfo, AlsoMastodon: v.Options.AlsoMastodon, NoIndieAuth: v.Options.NoIndieAuth})
		if err == nil && v.Options.Features {
			s, err = p.Features(ctx, s)
		}
	}

	if !reflect.DeepEqual(got, e.Requests) && !(len(got) == 0 && len(e.Requests) == 0) {
		t.Errorf("requests = %q, want %q", got, e.Requests)
	}
	for key, want := range e.RequestHeaders {
		for k, val := range want {
			if g := gotHeaders[key].Get(k); g != val {
				t.Errorf("%s: %s = %q, want %q", key, k, g, val)
			}
		}
	}
	if e.Error != "" {
		if e.Error != "non_public" || !errors.Is(err, ErrNonPublic) {
			t.Errorf("err = %v, want %s", err, e.Error)
		}
		return
	}
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	name, ver := s.Info.software()
	gotE := vecExpect{
		API: s.API, Auth: s.Preferred(), OAuthMetadata: s.Probes[ProbeOAuthMeta] == Yes,
		PKCE: s.OAuth != nil && s.OAuth.PKCES256, Undetermined: s.Status == StatusUndetermined, Reason: s.Reason,
		MastodonStage: s.MastodonStage, MastodonAPIVersion: s.MastodonAPIVersion, RedirectTo: s.RedirectTo,
		Cached: s.Cached, Software: name, Version: ver,
	}
	wantE := e
	wantE.OAuth, wantE.Secondary, wantE.Info, wantE.Features, wantE.Record, wantE.Probes, wantE.Requests, wantE.RequestHeaders, wantE.Error = nil, nil, nil, nil, nil, nil, nil, nil, ""
	if !reflect.DeepEqual(gotE, wantE) {
		t.Errorf("got  %+v\nwant %+v", gotE, wantE)
	}
	if s.Status != StatusOK && s.Status != StatusUndetermined {
		t.Errorf("status %q", s.Status)
	}
	if !reflect.DeepEqual(s.Probes, e.Probes) {
		t.Errorf("probes = %v, want %v", s.Probes, e.Probes)
	}
	compare := func(what string, gotV any, want json.RawMessage, subset bool) {
		if want == nil {
			return
		}
		b, _ := json.Marshal(gotV)
		var g, w any
		_ = json.Unmarshal(b, &g)
		_ = json.Unmarshal(want, &w)
		if subset && !contains(g, w) || !subset && !reflect.DeepEqual(g, w) {
			t.Errorf("%s = %s\nwant %s", what, b, want)
		}
	}
	compare("oauth", s.OAuth, e.OAuth, false)
	// secondary is always compared: not written, there is none
	if e.Secondary == nil {
		if s.Secondary != nil {
			b, _ := json.Marshal(s.Secondary)
			t.Errorf("secondary = %s, want none", b)
		}
	} else {
		compare("secondary", s.Secondary, e.Secondary, false)
	}
	compare("info", s.Info, e.Info, false)
	compare("features", s.Features, e.Features, false)
	if v.Options.Features == (e.Features == nil) {
		t.Errorf("features expected with options.features only")
	}
	if e.Record != nil {
		if st == nil {
			t.Fatal("expect.record needs previous")
		}
		rec, _ := st.Get(ctx, host)
		compare("record", rec, e.Record, true)
	}
}

// contains: every key of want is in got with an equal value (objects
// recursively; arrays and scalars exactly).
func contains(got, want any) bool {
	wm, ok := want.(map[string]any)
	if !ok {
		return reflect.DeepEqual(got, want)
	}
	gm, ok := got.(map[string]any)
	if !ok {
		return false
	}
	for k, wv := range wm {
		gv, ok := gm[k]
		if !ok || !contains(gv, wv) {
			return false
		}
	}
	return true
}
