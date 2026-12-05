package fediprobe

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// The shared test vectors in spec/vectors are the language-neutral
// definition of the flow; every implementation (Go, PHP, ...) runs them.

type vecResponse struct {
	Status       int    `json:"status"`
	ContentType  string `json:"content_type"`
	Body         string `json:"body"`
	Location     string `json:"location"`
	NetworkError bool   `json:"network_error"`
}

type vector struct {
	Name      string                  `json:"name"`
	Options   struct{ NodeInfo bool } `json:"options"`
	Responses map[string]vecResponse  `json:"responses"`
	Default   vecResponse             `json:"default"`
	Expect    struct {
		API           string            `json:"api"`
		Auth          string            `json:"auth"`
		OAuthMetadata bool              `json:"oauth_metadata"`
		PKCE          bool              `json:"pkce_s256"`
		Undetermined  bool              `json:"undetermined"`
		Software      string            `json:"software"`
		Version       string            `json:"version"`
		Probes        map[string]string `json:"probes"`
		Requests      []string          `json:"requests"`
	} `json:"expect"`
}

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
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		t.Run(v.Name, func(t *testing.T) { runVector(t, v) })
	}
}

func runVector(t *testing.T, v vector) {
	var mu sync.Mutex
	var got []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasPrefix(path, "/api/miauth/") {
			if !uuidPath.MatchString(path) {
				t.Errorf("MiAuth session is not a UUID v4: %s", path)
			}
			path = "/api/miauth/{uuid}/check"
		}
		key := r.Method + " " + path
		mu.Lock()
		got = append(got, key)
		mu.Unlock()
		if r.Header.Get("Authorization") != "" {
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
		body := strings.ReplaceAll(res.Body, "{host}", r.Host)
		if res.ContentType != "" {
			w.Header().Set("Content-Type", res.ContentType)
		}
		if res.Location != "" {
			w.Header().Set("Location", res.Location)
		}
		w.WriteHeader(res.Status)
		_, _ = io.WriteString(w, body)
	})
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	p := &Prober{Client: srv.Client(), Scheme: "https"}
	p.Client.Timeout = 5 * time.Second
	p.Client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	host := strings.TrimPrefix(srv.URL, "https://")
	c := p.Probe(context.Background(), host, Options{NodeInfo: v.Options.NodeInfo})

	e := v.Expect
	if c.API != e.API || c.Auth != e.Auth || c.OAuthMetadata != e.OAuthMetadata || c.PKCE != e.PKCE ||
		c.Undetermined != e.Undetermined || c.Software != e.Software || c.Version != e.Version {
		t.Errorf("caps = api %q auth %q meta %v pkce %v undetermined %v software %q %q; want %+v",
			c.API, c.Auth, c.OAuthMetadata, c.PKCE, c.Undetermined, c.Software, c.Version, e)
	}
	if !reflect.DeepEqual(c.Probes, e.Probes) {
		t.Errorf("probes = %v, want %v", c.Probes, e.Probes)
	}
	if !reflect.DeepEqual(got, e.Requests) {
		t.Errorf("requests = %q, want %q", got, e.Requests)
	}
}
