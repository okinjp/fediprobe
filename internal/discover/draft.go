package discover

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"

	"gitlab.com/okin-jp-group/fediprobe"
)

// The draft is a spec/vectors file (spec/SPEC.md section 10) written from
// what one host answered during the probe, with the actual verdict as
// expect. A person reviews it and moves it to spec/vectors; nothing here
// adds vectors by itself.

type vecResponse struct {
	Status       int               `json:"status"`
	ContentType  string            `json:"content_type,omitempty"`
	Body         string            `json:"body"`
	Location     string            `json:"location,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	NetworkError bool              `json:"network_error,omitempty"`
}

type vecOptions struct {
	NodeInfo     bool `json:"nodeinfo"`
	AlsoMastodon bool `json:"also_mastodon,omitempty"`
}

type vector struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Options     vecOptions             `json:"options"`
	Now         string                 `json:"now"`
	Responses   map[string]vecResponse `json:"responses"`
	Default     vecResponse            `json:"default"`
	Expect      json.RawMessage        `json:"expect"`
}

type vecExpect struct {
	API                string            `json:"api"`
	Auth               string            `json:"auth"`
	OAuthMetadata      bool              `json:"oauth_metadata"`
	PKCE               bool              `json:"pkce_s256"`
	Undetermined       bool              `json:"undetermined"`
	Reason             string            `json:"reason"`
	MastodonStage      string            `json:"mastodon_stage"`
	MastodonAPIVersion int               `json:"mastodon_api_version,omitempty"`
	RedirectTo         string            `json:"redirect_to"`
	Software           string            `json:"software"`
	Version            string            `json:"version"`
	OAuth              any               `json:"oauth,omitempty"`
	Secondary          any               `json:"secondary,omitempty"`
	Info               any               `json:"info,omitempty"`
	Probes             map[string]string `json:"probes"`
	Requests           []string          `json:"requests"`
}

var defaultResponse = vecResponse{Status: 404, ContentType: "text/html; charset=utf-8", Body: "<!DOCTYPE html><html></html>"}

var miauthPath = regexp.MustCompile(`^/api/miauth/[^/]+/check$`)

// requestKey is the vector key of a request: "METHOD path[?query]" on the
// probed host, "METHOD https://other/path" elsewhere.
func requestKey(method, rawURL, host string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return method + " " + rawURL
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if miauthPath.MatchString(p) {
		p = "/api/miauth/{uuid}/check"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	if !strings.EqualFold(u.Host, host) {
		return method + " https://" + u.Host + p
	}
	return method + " " + p
}

// expectOf is what spec/vectors expect for s, as the Go vector test checks.
func expectOf(s fediprobe.Server, requests []string) vecExpect {
	e := vecExpect{
		API: s.API, Auth: s.Preferred(), OAuthMetadata: s.Probes[fediprobe.ProbeOAuthMeta] == fediprobe.Yes,
		PKCE: s.OAuth != nil && s.OAuth.PKCES256, Undetermined: s.Status == fediprobe.StatusUndetermined,
		Reason: s.Reason, MastodonStage: s.MastodonStage, MastodonAPIVersion: s.MastodonAPIVersion,
		RedirectTo: s.RedirectTo, Probes: s.Probes, Requests: requests,
	}
	if s.Info != nil && s.Info.Software != nil {
		e.Software, e.Version = s.Info.Software.Name, s.Info.Software.Version
	}
	if s.OAuth != nil {
		e.OAuth = s.OAuth
	}
	if s.Secondary != nil {
		e.Secondary = s.Secondary
	}
	if s.Info != nil {
		e.Info = s.Info
	}
	if e.Probes == nil {
		e.Probes = map[string]string{}
	}
	if e.Requests == nil {
		e.Requests = []string{}
	}
	return e
}

// templ puts {host} in place of the probed host.
func templ(s, host string) string { return strings.ReplaceAll(s, host, "{host}") }

func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	return b.Bytes()
}

// buildDraft turns the exchanges of one probe into a draft vector.
func buildDraft(name, swName string, s fediprobe.Server, tape []exchange, opts fediprobe.Options) (vector, []string) {
	host := s.Host
	var notes []string
	responses := map[string]vecResponse{}
	var requests []string
	other := false
	for _, x := range tape {
		key := requestKey(x.Method, x.URL, host)
		requests = append(requests, key)
		if !strings.EqualFold(x.Host, host) {
			other = true
		}
		if _, dup := responses[key]; dup {
			continue
		}
		r := vecResponse{Status: x.Status, ContentType: x.ContentType, Body: templ(string(x.Body), host),
			Location: templ(x.Location, host), NetworkError: x.NetworkError}
		for k, v := range x.Headers {
			if r.Headers == nil {
				r.Headers = map[string]string{}
			}
			r.Headers[k] = templ(v, host)
		}
		if x.Truncated {
			notes = append(notes, fmt.Sprintf("%s の本文を %d バイトで切った", key, len(x.Body)))
		}
		responses[key] = r
	}
	if other {
		notes = append(notes, "別ホストへのリクエストがある。Go の試験サーバーの証明書に合わせ、別ホストは *.example.com に書き換える")
	}
	e := expectOf(s, requests)
	exp := []byte(templ(string(marshal(e)), host))
	desc := fmt.Sprintf("下書き(fediprobe-discover、%s): %s(実装 %s)で受けた応答と、そのときの判定。採用するときは名前・説明を直し、本文を必要な部分だけに縮めて spec/vectors に移す",
		s.CheckedAt.Format("2006-01-02"), host, swName)
	if len(notes) > 0 {
		desc += "。注意: " + strings.Join(notes, "、")
	}
	return vector{
		Name: name, Description: desc, Options: vecOptions{NodeInfo: true, AlsoMastodon: opts.AlsoMastodon},
		Now: s.CheckedAt.UTC().Format(time.RFC3339), Responses: responses, Default: defaultResponse,
		Expect: exp,
	}, notes
}

// replay serves the draft from a local test server, probes it again and
// compares the verdict with the draft's expect. "" means it matches, so the
// draft will pass as a vector (modulo the other-host certificate note).
func replay(v vector, host, userAgent string) string {
	var mu sync.Mutex
	var got []string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := requestKey(r.Method, "https://"+r.Host+r.URL.RequestURI(), host)
		mu.Lock()
		got = append(got, key)
		mu.Unlock()
		res, ok := v.Responses[key]
		if !ok {
			res = v.Default
		}
		if res.NetworkError {
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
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
	addr := srv.Listener.Addr().String()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // a local server standing in for every host
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()
	now, err := time.Parse(time.RFC3339, v.Now)
	if err != nil {
		return "now: " + err.Error()
	}
	p := &fediprobe.Prober{
		Client: &http.Client{Transport: tr, Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Scheme: "https", UserAgent: userAgent, AllowPrivate: true,
		Now: func() time.Time { return now },
	}
	s, err := p.Probe(context.Background(), host, fediprobe.Options{NodeInfo: v.Options.NodeInfo, AlsoMastodon: v.Options.AlsoMastodon})
	if err != nil {
		return "probe: " + err.Error()
	}
	a := []byte(templ(string(marshal(expectOf(s, got))), host))
	var x, y any
	_ = json.Unmarshal(a, &x)
	_ = json.Unmarshal(v.Expect, &y)
	if reflect.DeepEqual(x, y) {
		return ""
	}
	return "replayed verdict differs: " + strings.Join(strings.Fields(string(a)), " ")
}
