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
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// spec/webfinger.json: LookupAccountHost, shared with the PHP implementation.
func TestWebFingerSpec(t *testing.T) {
	raw, err := os.ReadFile("spec/webfinger.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []json.RawMessage `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Cases) == 0 {
		t.Fatalf("%v", err)
	}
	for _, c := range doc.Cases {
		var name struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(c, &name)
		t.Run(name.Name, func(t *testing.T) { runWebFinger(t, c) })
	}
}

func runWebFinger(t *testing.T, raw json.RawMessage) {
	var mu sync.Mutex
	var got []string
	var host string
	var c struct {
		Name           string                 `json:"name"`
		Description    string                 `json:"description"`
		User           string                 `json:"user"`
		Domain         string                 `json:"domain"`
		PrivateAddress bool                   `json:"private_address"`
		PrivateHosts   []string               `json:"private_hosts"`
		Responses      map[string]vecResponse `json:"responses"`
		Default        vecResponse            `json:"default"`
		Expect         struct {
			Host     string   `json:"host"`
			Error    string   `json:"error"`
			Requests []string `json:"requests"`
		} `json:"expect"`
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}
		if r.Host != host {
			path = "https://" + r.Host + path
		}
		key := r.Method + " " + path
		mu.Lock()
		got = append(got, key)
		mu.Unlock()
		if r.Header.Get("Accept") != webfingerAccept || r.Header.Get("User-Agent") != "fediprobe-test" {
			t.Errorf("%s: headers %v", key, r.Header)
		}
		res, ok := c.Responses[key]
		if !ok {
			res = c.Default
		}
		if res.ContentType != "" {
			w.Header().Set("Content-Type", res.ContentType)
		}
		if res.Location != "" {
			w.Header().Set("Location", res.Location)
		}
		w.WriteHeader(res.Status)
		_, _ = io.WriteString(w, res.Body)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	host = strings.TrimPrefix(srv.URL, "https://")
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(raw), "{host}", host)), &c); err != nil {
		t.Fatal(err)
	}

	var p *Prober
	if c.PrivateAddress {
		p = New(5*time.Second, "fediprobe-test")
		p.Client.Transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	} else {
		p = &Prober{Client: srv.Client(), Scheme: "https", UserAgent: "fediprobe-test"}
		p.Client.Timeout = 5 * time.Second
		p.Client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	tr := p.Client.Transport.(*http.Transport)
	dial := tr.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		name, _, _ := net.SplitHostPort(addr)
		if slices.Contains(c.PrivateHosts, name) {
			return nil, fmt.Errorf("%w: %s", ErrNonPublic, name)
		}
		return dial(ctx, network, srv.Listener.Addr().String())
	}

	h, err := p.LookupAccountHost(context.Background(), c.User, c.Domain)
	if !reflect.DeepEqual(got, c.Expect.Requests) && !(len(got) == 0 && len(c.Expect.Requests) == 0) {
		t.Errorf("requests = %q, want %q", got, c.Expect.Requests)
	}
	kind := ""
	switch {
	case err == nil:
	case errors.Is(err, ErrNonPublic):
		kind = "non_public"
	case errors.Is(err, ErrAccountHostUnknown):
		kind = "unknown"
	case errors.Is(err, ErrAccountHostTemporary):
		kind = "temporary"
	default:
		kind = "invalid"
	}
	if h != c.Expect.Host || kind != c.Expect.Error {
		t.Errorf("got %q %q (%v), want %q %q", h, kind, err, c.Expect.Host, c.Expect.Error)
	}
}
