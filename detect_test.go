package fediprobe

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeJSON(w http.ResponseWriter, st int, body string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(st)
	_, _ = w.Write([]byte(body))
}

func writeHTML(w http.ResponseWriter, st int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(st)
	_, _ = w.Write([]byte("<!DOCTYPE html><html></html>"))
}

// misskeyLike answers like Misskey / CherryPick; meta adds RFC 8414 metadata.
func misskeyLike(miauth, meta bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/miauth/") && strings.HasSuffix(r.URL.Path, "/check") && miauth:
			writeJSON(w, 200, `{"ok":false}`)
		case r.URL.Path == "/api/notes/timeline":
			writeJSON(w, 401, `{"error":{"message":"Credential required.","code":"CREDENTIAL_REQUIRED","id":"1384574d"}}`)
		case r.URL.Path == "/.well-known/oauth-authorization-server" && meta:
			writeJSON(w, 200, `{"issuer":"https://`+host+`","authorization_endpoint":"https://`+host+`/oauth/authorize","token_endpoint":"https://`+host+`/oauth/token","code_challenge_methods_supported":["S256"]}`)
		case r.URL.Path == "/.well-known/nodeinfo":
			writeJSON(w, 200, `{"links":[{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.0","href":"https://`+host+`/nodeinfo/2.0"},{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.1","href":"https://`+host+`/nodeinfo/2.1"}]}`)
		case r.URL.Path == "/nodeinfo/2.1":
			writeJSON(w, 200, `{"software":{"name":"elythia","version":"0.1.0"}}`)
		case strings.HasPrefix(r.URL.Path, "/api/"):
			writeJSON(w, 404, `{"error":{"message":"Unknown API endpoint.","code":"UNKNOWN_API_ENDPOINT"}}`)
		default:
			writeHTML(w, 200) // SPA fallback
		}
	}
}

func mastodonLike(meta, pkce bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/apps" && r.Method == http.MethodPost:
			writeJSON(w, 422, `{"error":"Validation failed: Application name can't be blank"}`)
		case r.URL.Path == "/api/v1/timelines/home":
			writeJSON(w, 401, `{"error":"The access token is invalid"}`)
		case r.URL.Path == "/.well-known/oauth-authorization-server" && meta:
			m := `["S256"]`
			if !pkce {
				m = `[]`
			}
			writeJSON(w, 200, `{"authorization_endpoint":"https://x/oauth/authorize","token_endpoint":"https://x/oauth/token","code_challenge_methods_supported":`+m+`}`)
		case r.URL.Path == "/.well-known/nodeinfo":
			// another host: not followed
			writeJSON(w, 200, `{"links":[{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.0","href":"https://elsewhere.example/nodeinfo/2.0"}]}`)
		default:
			writeHTML(w, 404)
		}
	}
}

func probe(t *testing.T, h http.Handler) Caps {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p := &Prober{Client: srv.Client(), Scheme: "https"}
	p.Client.Timeout = 5 * time.Second
	p.Client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	host := strings.TrimPrefix(srv.URL, "https://")
	return p.Probe(context.Background(), host, Options{NodeInfo: true})
}

func TestProbe(t *testing.T) {
	both := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/") {
			mastodonLike(false, false)(w, r)
			return
		}
		misskeyLike(true, false)(w, r)
	}
	cases := []struct {
		name         string
		h            http.HandlerFunc
		api, auth    string
		pkce         bool
		software     string
		undetermined bool
	}{
		{"misskey miauth (metadata not asked)", misskeyLike(true, true), APIMisskey, AuthMiAuth, false, "elythia", false},
		{"misskey oauth2 only", misskeyLike(false, true), APIMisskey, AuthMisskeyOAuth2, true, "elythia", false},
		{"mastodon 4.3+", mastodonLike(true, true), APIMastodon, AuthMastodonOAuth, true, "", false},
		{"mastodon old", mastodonLike(false, false), APIMastodon, AuthMastodonOAuth, false, "", false},
		{"friendica-like: metadata 501", friendicaLike, APIMastodon, AuthMastodonOAuth, false, "friendica", false},
		{"both APIs: misskey native wins", both, APIMisskey, AuthMiAuth, false, "elythia", false},
		{"spa 200 html everywhere", func(w http.ResponseWriter, r *http.Request) { writeHTML(w, 200) }, "", "", false, "", false},
		{"waf 403 html", func(w http.ResponseWriter, r *http.Request) { writeHTML(w, 403) }, "", "", false, "", true},
		{"503", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 503, `{}`) }, "", "", false, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := probe(t, tc.h)
			if c.API != tc.api || c.Auth != tc.auth || c.PKCE != tc.pkce || c.Software != tc.software || c.Undetermined != tc.undetermined {
				t.Fatalf("got api=%q auth=%q pkce=%v software=%q undetermined=%v probes=%v",
					c.API, c.Auth, c.PKCE, c.Software, c.Undetermined, c.Probes)
			}
		})
	}
}

func TestMisskeyAnonymousTimeline(t *testing.T) {
	// CherryPick serves notes/timeline without a token
	c := probe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/notes/timeline" {
			writeJSON(w, 200, `[{"id":"a"}]`)
			return
		}
		misskeyLike(true, false)(w, r)
	}))
	if c.API != APIMisskey || c.Auth != AuthMiAuth {
		t.Fatalf("%+v", c)
	}
}

func TestNoRedirect(t *testing.T) {
	c := probe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example"+r.URL.Path, http.StatusFound)
	}))
	if c.API != "" || c.Undetermined {
		t.Fatalf("%+v", c)
	}
}

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"Mi.Okin-JP.net":          "mi.okin-jp.net",
		"https://mi.okin-jp.net/": "mi.okin-jp.net",
		"@okin_p@mi.okin-jp.net":  "mi.okin-jp.net",
		"okin_p@mi.okin-jp.net":   "mi.okin-jp.net",
		"example.com:8443":        "example.com:8443",
	} {
		got, err := NormalizeHost(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "https://a.example/path", "https://u:p@a.example", "https://a.example/?q=1"} {
		if _, err := NormalizeHost(in); err == nil {
			t.Errorf("%q: want error", in)
		}
	}
}

func TestPublic(t *testing.T) {
	for s, want := range map[string]bool{
		"8.8.8.8": true, "2001:4860:4860::8888": true,
		"127.0.0.1": false, "10.0.0.1": false, "192.168.1.1": false, "172.16.0.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "::1": false,
		"fe80::1": false, "fc00::1": false,
	} {
		if Public(net.ParseIP(s)) != want {
			t.Errorf("%s: want %v", s, want)
		}
	}
}

func TestNewRefusesPrivate(t *testing.T) {
	srv := httptest.NewTLSServer(misskeyLike(true, true))
	defer srv.Close()
	p := New(2*time.Second, "test")
	c := p.Probe(context.Background(), strings.TrimPrefix(srv.URL, "https://"), Options{})
	if c.API != "" || !c.NonPublic || c.Undetermined || c.Probes[ProbeMisskeyHTL] != Refused || len(c.Probes) != 1 {
		t.Fatalf("loopback was probed: %+v", c)
	}
}

// recorder counts the requests a server received, by "METHOD path".
type recorder struct {
	mu  sync.Mutex
	got []string
	h   http.Handler
}

func (rc *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc.mu.Lock()
	rc.got = append(rc.got, r.Method+" "+r.URL.Path)
	rc.mu.Unlock()
	rc.h.ServeHTTP(w, r)
}

func (rc *recorder) asked(prefix string) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	for _, g := range rc.got {
		if strings.HasPrefix(g, prefix) {
			return true
		}
	}
	return false
}

func TestOrderSparesServer(t *testing.T) {
	t.Run("misskey is never asked mastodon paths", func(t *testing.T) {
		rc := &recorder{h: misskeyLike(true, true)}
		c := probe(t, rc)
		if c.Auth != AuthMiAuth || rc.asked("POST /api/v1/") || rc.asked("GET /api/v1/") {
			t.Fatalf("%+v %v", c, rc.got)
		}
	})
	t.Run("misskey with miauth: two requests, no nodeinfo unless asked", func(t *testing.T) {
		rc := &recorder{h: misskeyLike(true, true)}
		srv := httptest.NewUnstartedServer(rc)
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		defer srv.Close()
		p := &Prober{Client: srv.Client(), Scheme: "https"}
		c := p.Probe(context.Background(), strings.TrimPrefix(srv.URL, "https://"), Options{})
		if c.Auth != AuthMiAuth || len(rc.got) != 2 {
			t.Fatalf("%+v %v", c, rc.got)
		}
	})
	t.Run("mastodon: never asked to register an app", func(t *testing.T) {
		rc := &recorder{h: mastodonLike(true, true)}
		c := probe(t, rc)
		if c.Auth != AuthMastodonOAuth || !c.PKCE || rc.asked("POST /api/v1/apps") || rc.asked("POST /api/miauth/") {
			t.Fatalf("%+v %v", c, rc.got)
		}
	})
	t.Run("429 stops at the first answer", func(t *testing.T) {
		rc := &recorder{h: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "60")
			writeJSON(w, 429, `{}`)
		})}
		c := probe(t, rc)
		if len(rc.got) != 1 || !c.Undetermined {
			t.Fatalf("%+v %v", c, rc.got)
		}
	})
	t.Run("timeline asked for one note", func(t *testing.T) {
		var body string
		rc := &recorder{h: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/notes/timeline" {
				b, _ := io.ReadAll(r.Body)
				body = string(b)
			}
			misskeyLike(true, false)(w, r)
		})}
		probe(t, rc)
		if body != `{"limit":1}` {
			t.Fatalf("body %q", body)
		}
	})
}

// friendicaLike answers like Friendica: Mastodon API, 501 JSON for the
// OAuth metadata, a 404 HTML page for the Misskey paths.
func friendicaLike(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/timelines/home":
		writeJSON(w, 401, `{"error":"This API requires login"}`)
	case "/.well-known/oauth-authorization-server":
		writeJSON(w, 501, `{"error":"not implemented"}`)
	case "/.well-known/nodeinfo":
		writeJSON(w, 200, `{"links":[{"rel":"http://nodeinfo.diaspora.software/ns/schema/1.0","href":"https://`+r.Host+`/nodeinfo/1.0"},{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.0","href":"https://`+r.Host+`/nodeinfo/2.0"}]}`)
	case "/nodeinfo/2.0":
		writeJSON(w, 200, `{"software":{"name":"friendica","version":"2026.08"}}`)
	default:
		writeHTML(w, 404)
	}
}
