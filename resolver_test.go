package fediprobe

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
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

	res, err := r.Resolve(ctx, "@someone@"+host, false)
	if err != nil || res.Cached || res.Auth != AuthMiAuth || res.Software == "" {
		t.Fatalf("first: %+v %v", res, err)
	}
	if n := rc.count(); n != 4 { // timeline, miauth, nodeinfo x2
		t.Fatalf("first: %d requests", n)
	}
	soft := res.Software

	*now = now.Add(6 * 24 * time.Hour)
	res, err = r.Resolve(ctx, host, false)
	if err != nil || !res.Cached || res.Software != soft || rc.count() != 0 {
		t.Fatalf("fresh: %+v %v", res, err)
	}

	*now = now.Add(2 * 24 * time.Hour) // a week passed: probe, no NodeInfo
	res, err = r.Resolve(ctx, host, false)
	if err != nil || res.Cached || res.Software != soft {
		t.Fatalf("due: %+v %v", res, err)
	}
	if n := rc.count(); n != 2 {
		t.Fatalf("due: %d requests", n)
	}
	rec, _ := st.Get(ctx, host)
	if rec == nil || !rec.FirstSeen.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) || rec.Caps.Software != soft {
		t.Fatalf("record: %+v", rec)
	}

	res, _ = r.Resolve(ctx, host, true) // the caller saw the record fail
	if res.Cached || rc.count() != 2 {
		t.Fatalf("stale: %+v", res)
	}
	if l, _ := st.List(ctx); len(l) != 1 {
		t.Fatalf("list: %+v", l)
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
	results := make([]Result, 8)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], _ = r.Resolve(context.Background(), host, false)
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()
	for _, res := range results {
		if res.Auth != AuthMastodonOAuth {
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
	res, err := r.Resolve(context.Background(), "http://127.0.0.1/", false)
	if err != nil || !res.NonPublic {
		t.Fatalf("%+v %v", res, err)
	}
	if l, _ := st.List(context.Background()); len(l) != 0 {
		t.Fatalf("recorded: %+v", l)
	}
	if _, err := r.Resolve(context.Background(), "a.example/path", false); err == nil {
		t.Fatal("path accepted")
	}
}
