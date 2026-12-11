package fediprobe

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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
			writeJSON(w, 200, `{"authorization_endpoint":"https://`+r.Host+`/oauth/authorize","token_endpoint":"https://`+r.Host+`/oauth/token","code_challenge_methods_supported":`+m+`}`)
		case r.URL.Path == "/.well-known/nodeinfo":
			// another host: not followed
			writeJSON(w, 200, `{"links":[{"rel":"http://nodeinfo.diaspora.software/ns/schema/2.0","href":"https://elsewhere.example/nodeinfo/2.0"}]}`)
		default:
			writeHTML(w, 404)
		}
	}
}

func probe(t *testing.T, h http.Handler) Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p := &Prober{Client: srv.Client(), Scheme: "https"}
	p.Client.Timeout = 5 * time.Second
	p.Client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	host := strings.TrimPrefix(srv.URL, "https://")
	s, err := p.Probe(context.Background(), host, Options{NodeInfo: true})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pkce(s Server) bool { return s.OAuth != nil && s.OAuth.PKCES256 }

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
			sw, _ := c.Info.software()
			if c.API != tc.api || c.Preferred() != tc.auth || pkce(c) != tc.pkce || sw != tc.software || (c.Status == StatusUndetermined) != tc.undetermined {
				t.Fatalf("got %+v", c)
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
	if c.API != APIMisskey || c.Preferred() != AuthMiAuth {
		t.Fatalf("%+v", c)
	}
}

func TestNoRedirect(t *testing.T) {
	c := probe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example"+r.URL.Path, http.StatusFound)
	}))
	if c.API != "" || c.Status != StatusOK || c.RedirectTo != "elsewhere.example" {
		t.Fatalf("%+v", c)
	}
}

func TestRedirectCanonical(t *testing.T) {
	c := probe(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://\u4f8b\u3048.jp.:443"+r.URL.Path, http.StatusFound)
	}))
	if c.RedirectTo != "xn--r8jz45g.jp" {
		t.Fatalf("redirect_to = %q, want the canonical punycode host", c.RedirectTo)
	}
}

func TestNormalizeHost(t *testing.T) {
	var spec struct{ Cases map[string]*string }
	readSpec(t, "spec/hosts.json", &spec)
	for in, want := range spec.Cases {
		got, err := NormalizeHost(in)
		switch {
		case want == nil && err == nil:
			t.Errorf("%q: got %q, want error", in, got)
		case want != nil && (err != nil || got != *want):
			t.Errorf("%q: got %q %v, want %q", in, got, err, *want)
		}
	}
}

func TestPublic(t *testing.T) {
	var spec struct{ Cases map[string]bool }
	readSpec(t, "spec/addresses.json", &spec)
	for s, want := range spec.Cases {
		if Public(net.ParseIP(s)) != want {
			t.Errorf("%s: want %v", s, want)
		}
	}
}

func readSpec(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func TestNewRefusesPrivate(t *testing.T) {
	rc := &recorder{h: misskeyLike(true, true)}
	srv := httptest.NewUnstartedServer(rc)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	p := New(2*time.Second, "test")
	p.Client.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	c, err := p.Probe(context.Background(), strings.TrimPrefix(srv.URL, "https://"), Options{})
	if !errors.Is(err, ErrNonPublic) || rc.count() != 0 {
		t.Fatalf("loopback was probed: %+v %v", c, err)
	}
	// allowed for one probe: it connects
	_, err = p.Probe(context.Background(), strings.TrimPrefix(srv.URL, "https://"), Options{AllowPrivate: true})
	if errors.Is(err, ErrNonPublic) || rc.count() == 0 {
		t.Fatalf("AllowPrivate did not connect: %v", err)
	}
	// and the next probe without it is refused again (no pooled connection)
	if _, err = p.Probe(context.Background(), strings.TrimPrefix(srv.URL, "https://"), Options{}); !errors.Is(err, ErrNonPublic) || rc.count() != 0 {
		t.Fatalf("refused again: %v", err)
	}
	// the same for the prober-wide switch: on, it connects; off again, the
	// connection made while it was on must not be reused from the pool
	p.AllowPrivate = true
	if _, err = p.Probe(context.Background(), strings.TrimPrefix(srv.URL, "https://"), Options{}); errors.Is(err, ErrNonPublic) || rc.count() == 0 {
		t.Fatalf("AllowPrivate on did not connect: %v", err)
	}
	p.AllowPrivate = false
	if _, err = p.Probe(context.Background(), strings.TrimPrefix(srv.URL, "https://"), Options{}); !errors.Is(err, ErrNonPublic) || rc.count() != 0 {
		t.Fatalf("refused after AllowPrivate off: %v", err)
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
		if c.Preferred() != AuthMiAuth || rc.asked("POST /api/v1/") || rc.asked("GET /api/v1/") {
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
		c, _ := p.Probe(context.Background(), strings.TrimPrefix(srv.URL, "https://"), Options{})
		if c.Preferred() != AuthMiAuth || len(rc.got) != 2 {
			t.Fatalf("%+v %v", c, rc.got)
		}
	})
	t.Run("mastodon: never asked to register an app", func(t *testing.T) {
		rc := &recorder{h: mastodonLike(true, true)}
		c := probe(t, rc)
		if c.Preferred() != AuthMastodonOAuth || !pkce(c) || rc.asked("POST /api/v1/apps") || rc.asked("POST /api/miauth/") || rc.asked("GET /api/v2/instance") {
			t.Fatalf("%+v %v", c, rc.got)
		}
	})
	t.Run("429 stops at the first answer", func(t *testing.T) {
		rc := &recorder{h: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "60")
			writeJSON(w, 429, `{}`)
		})}
		c := probe(t, rc)
		if len(rc.got) != 1 || c.Status != StatusUndetermined || c.Reason != ReasonRateLimited {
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

// External compares canonical hosts (spec section 1): :443, a trailing dot,
// upper case and non-ASCII labels do not make an endpoint external.
func TestExternal(t *testing.T) {
	for _, c := range []struct {
		host, endpoint string
		want           bool
	}{
		{"example.com", "https://example.com/auth", false},
		{"example.com", "HTTPS://Example.COM:443/auth", false},
		{"example.com", "https://example.com./auth", false},
		{"xn--r8jz45g.jp", "https://例え.jp/auth", false},
		{"example.com:8443", "https://example.com:8443/auth", false},
		{"example.com", "https://example.com:8443/auth", true},
		{"example.com", "https://auth.example.com/auth", true},
		{"example.com", "https://micro.blog/indieauth/auth", true},
	} {
		o := &OAuthServer{AuthorizationEndpoint: c.endpoint, TokenEndpoint: "https://" + c.host + "/token"}
		if got := o.external(c.host); got != c.want {
			t.Errorf("%s on %s: external = %v, want %v", c.endpoint, c.host, got, c.want)
		}
	}
	for _, s := range []string{"http://example.com/auth", "/auth", "", "https:///auth"} {
		if isHTTPS(s) {
			t.Errorf("isHTTPS(%q)", s)
		}
	}
}
