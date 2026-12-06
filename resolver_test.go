package fediprobe

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testResolver(t *testing.T, h http.Handler, s Store) (*Resolver, string, *time.Time) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p := &Prober{Client: srv.Client(), Scheme: "https"}
	p.Client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	r := NewResolver(p, s)
	r.Now = func() time.Time { return now }
	return r, strings.TrimPrefix(srv.URL, "https://"), &now
}

func (rc *recorder) count() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	n := len(rc.got)
	rc.got = nil
	return n
}

func TestResolverReuses(t *testing.T) {
	ctx := context.Background()
	rc := &recorder{h: misskeyLike(true, true)}
	st := &FileStore{Path: filepath.Join(t.TempDir(), "cache.json")}
	r, host, now := testResolver(t, rc, st)
	t0 := *now

	res, err := r.Resolve(ctx, "@someone@"+host)
	if err != nil || res.Cached || res.Preferred() != AuthMiAuth || res.Info == nil || res.Info.Software == nil {
		t.Fatalf("first: %+v %v", res, err)
	}
	if n := rc.count(); n != 4 { // timeline, miauth, nodeinfo x2
		t.Fatalf("first: %d requests", n)
	}

	*now = now.Add(23 * time.Hour)
	res, err = r.Resolve(ctx, host)
	if err != nil || !res.Cached || res.Info.Software.Name != "elythia" || rc.count() != 0 {
		t.Fatalf("fresh: %+v %v", res, err)
	}

	*now = now.Add(time.Hour) // NodeInfo is due (a day), the decision is not
	res, err = r.Resolve(ctx, host)
	if err != nil || res.Cached || !res.CheckedAt.Equal(t0) {
		t.Fatalf("nodeinfo due: %+v %v", res, err)
	}
	if n := rc.count(); n != 1 { // the document only: the well-known index is kept a week
		t.Fatalf("nodeinfo due: %d requests", n)
	}

	*now = t0.Add(8 * 24 * time.Hour) // a week passed: probe, and NodeInfo
	res, err = r.Resolve(ctx, host)
	if err != nil || res.Cached || res.Info.Software.Name != "elythia" {
		t.Fatalf("due: %+v %v", res, err)
	}
	if n := rc.count(); n != 4 { // timeline, miauth, nodeinfo x2
		t.Fatalf("due: %d requests", n)
	}
	rec, _ := st.Get(ctx, host)
	if rec == nil || !rec.FirstSeen.Equal(t0) {
		t.Fatalf("record: %+v", rec)
	}

	if err := r.Invalidate(ctx, host, "token endpoint 404"); err != nil {
		t.Fatal(err)
	}
	res, _ = r.Resolve(ctx, host) // the app saw the record fail
	if res.Cached || rc.count() != 2 {
		t.Fatalf("invalidated: %+v", res)
	}
	if rec, _ := st.Get(ctx, host); rec.Invalidated != "" {
		t.Fatalf("invalidation kept after the probe: %+v", rec)
	}
	if l, _ := st.List(ctx); len(l) != 1 {
		t.Fatalf("list: %+v", l)
	}
	b, _ := os.ReadFile(st.Path)
	if !strings.HasPrefix(string(b), "{\n  \"schema\": 1,") {
		t.Fatalf("store file: %s", b)
	}
}

func TestResolverFeatures(t *testing.T) {
	ctx := context.Background()
	rc := &recorder{h: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/emojis":
			writeJSON(w, 200, `{"emojis":[]}`)
		case "/api/meta":
			writeJSON(w, 200, `{"policies":{"canSearchNotes":false}}`)
		default:
			misskeyLike(true, false)(w, r)
		}
	})}
	r, host, _ := testResolver(t, rc, &MemoryStore{})
	s, err := r.Features(ctx, host)
	if err != nil || s.Features == nil || s.Features.CustomEmoji != Yes || s.Features.Search != No || s.Features.CustomEmojiEndpoint != "POST /api/emojis" {
		t.Fatalf("%+v %+v %v", s, s.Features, err)
	}
	if n := rc.count(); n != 6 {
		t.Fatalf("%d requests", n)
	}
	s, err = r.Features(ctx, host)
	if err != nil || !s.Cached || s.Features == nil || rc.count() != 0 {
		t.Fatalf("again: %+v %v", s, err)
	}
}

func TestResolverOneProbePerHost(t *testing.T) {
	gate := make(chan struct{})
	rc := &recorder{h: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-gate
		mastodonLike(true, true)(w, r)
	})}
	r, host, _ := testResolver(t, rc, &MemoryStore{})
	var wg sync.WaitGroup
	results := make([]Server, 8)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], _ = r.Resolve(context.Background(), host)
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()
	for _, res := range results {
		if res.Preferred() != AuthMastodonOAuth {
			t.Fatalf("%+v", res)
		}
	}
	one := &recorder{h: mastodonLike(true, true)}
	probe(t, one)
	if n, want := rc.count(), one.count(); n != want {
		t.Fatalf("%d requests for 8 concurrent resolves, one probe is %d", n, want)
	}
}

func TestResolverNonPublicNotRecorded(t *testing.T) {
	st := &MemoryStore{}
	r := NewResolver(New(2*time.Second, "test"), st)
	_, err := r.Resolve(context.Background(), "http://127.0.0.1/")
	if !errors.Is(err, ErrNonPublic) {
		t.Fatalf("%v", err)
	}
	if l, _ := st.List(context.Background()); len(l) != 0 {
		t.Fatalf("recorded: %+v", l)
	}
	if _, err := r.Resolve(context.Background(), "a.example/path"); err == nil {
		t.Fatal("path accepted")
	}
}

func TestStoreSpec(t *testing.T) {
	// spec/store.json: a schema 1 file both implementations read and write back unchanged
	b, err := os.ReadFile("spec/store.json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := ReadStoreFile(b)
	if err != nil || len(m) == 0 {
		t.Fatalf("%v %v", m, err)
	}
	out, err := WriteStoreFile(m)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != string(b) {
		t.Errorf("not written back unchanged:\n%s", out)
	}
	old, err := ReadStoreFile([]byte(`{"mi.okin-jp.net":{"caps":{"host":"mi.okin-jp.net","probes":{}},"probed_at":"2026-12-06T04:50:00.123456789+09:00","first_seen":"0001-01-01T00:00:00Z"}}`))
	if err != nil || len(old) != 0 {
		t.Errorf("old format: %v %v", old, err)
	}
	if _, err := ReadStoreFile([]byte(`{"schema":2,"hosts":{}}`)); err == nil {
		t.Error("schema 2 read")
	}
}

// A misskey-oauth2 record gets its Mastodon side added later with the
// metadata read again: its app_registration_endpoint is kept, and a 429 on
// that read adds nothing until an hour later (spec section 8).
func TestResolverAddSecondaryRefetchesMetadata(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	metaStatus, metaReads := http.StatusOK, 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/notes/timeline":
			writeJSON(w, 401, `{"error":{"code":"CREDENTIAL_REQUIRED"}}`)
		case "/api/v1/timelines/home":
			writeJSON(w, 401, `{"error":"The access token is invalid"}`)
		case "/.well-known/oauth-authorization-server":
			mu.Lock()
			st := metaStatus
			metaReads++
			mu.Unlock()
			if st != http.StatusOK {
				writeJSON(w, st, `{"error":"slow down"}`)
				return
			}
			host := r.Host
			writeJSON(w, 200, `{"authorization_endpoint":"https://`+host+`/oauth/authorize","token_endpoint":"https://`+host+
				`/oauth/token","code_challenge_methods_supported":["S256"],"app_registration_endpoint":"https://`+host+`/api/mastodon/v1/apps"}`)
		default:
			writeHTML(w, 404)
		}
	})
	st := &MemoryStore{}
	r, host, now := testResolver(t, h, st)
	reads := func() int { mu.Lock(); defer mu.Unlock(); n := metaReads; metaReads = 0; return n }

	res, err := r.Resolve(ctx, host)
	if err != nil || res.Preferred() != AuthMisskeyOAuth2 || res.Secondary != nil || reads() != 1 {
		t.Fatalf("first: %+v %v", res, err)
	}

	r.AlsoMastodon = true
	mu.Lock()
	metaStatus = http.StatusTooManyRequests
	mu.Unlock()
	*now = now.Add(time.Minute)
	res, err = r.Resolve(ctx, host)
	if err != nil || res.Status != StatusOK || res.Preferred() != AuthMisskeyOAuth2 || res.Secondary != nil || reads() != 1 ||
		res.Probes[ProbeOAuthMeta] != Unknown || res.Probes[ProbeMastodonHTL] != Yes {
		t.Fatalf("429: %+v %v", res, err)
	}

	mu.Lock()
	metaStatus = http.StatusOK
	mu.Unlock()
	*now = now.Add(59 * time.Minute)
	if res, err = r.Resolve(ctx, host); err != nil || !res.Cached || reads() != 0 {
		t.Fatalf("wait: %+v %v", res, err)
	}
	*now = now.Add(time.Minute)
	res, err = r.Resolve(ctx, host)
	if err != nil || res.Secondary == nil || res.Secondary.OAuth == nil || reads() != 1 {
		t.Fatalf("retry: %+v %v", res, err)
	}
	if got, want := res.Secondary.OAuth.RegistrationEndpoint, "https://"+host+"/api/mastodon/v1/apps"; got != want {
		t.Fatalf("registration endpoint %q, want %q", got, want)
	}
	if res.OAuth == nil || res.OAuth.RegistrationEndpoint != "" || res.Probes[ProbeOAuthMeta] != Yes {
		t.Fatalf("primary: %+v", res)
	}
}
