// Package fediprobe finds out which API and which sign-in method a Fediverse
// server offers by probing the endpoints themselves, not by its software
// name: minor forks and compatible implementations report names no list
// keeps up with. NodeInfo is still read, but only to be recorded
// (Caps.Software / Caps.Version); nothing here decides on it.
//
// Every probe is a request that creates nothing: an unknown MiAuth session
// check, a one-note timeline read without a token, and well-known documents.
// Requests go one at a time and stop as soon as the answer is known; use a
// Resolver to keep the results and probe each host again only when due.
package fediprobe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Probe outcomes.
const (
	Yes     = "yes"     // the endpoint answered as the feature does
	No      = "no"      // 404, HTML, or a body of another shape
	Unknown = "unknown" // network error, 5xx, 429, or a non-JSON 401/403 (WAF, challenge page)
	Refused = "refused" // the host resolves to a non-public address: not asked at all
)

// API and sign-in choices.
const (
	APIMisskey  = "misskey"
	APIMastodon = "mastodon"

	AuthMiAuth        = "miauth"
	AuthMisskeyOAuth2 = "misskey-oauth2"
	AuthMastodonOAuth = "mastodon-oauth"
)

// Caps is what one host offers. Probes holds every probe's outcome by name.
type Caps struct {
	Host   string            `json:"host"`
	Probes map[string]string `json:"probes"`
	// OAuth server metadata (RFC 8414), when the host serves it
	OAuthMetadata bool `json:"oauth_metadata"`
	PKCE          bool `json:"pkce_s256"`
	// recorded only, never decided on
	Software string `json:"software,omitempty"`
	Version  string `json:"version,omitempty"`
	API      string `json:"api,omitempty"`
	Auth     string `json:"auth,omitempty"`
	// Undetermined: some probe that mattered could not be read, so a
	// missing API / Auth may be a block rather than an absence.
	Undetermined bool `json:"undetermined,omitempty"`
	// NonPublic: the host resolves to a loopback / private / link-local
	// address and was not contacted.
	NonPublic bool `json:"non_public,omitempty"`
}

// Probe names.
const (
	ProbeMiAuth      = "miauth"
	ProbeMisskeyHTL  = "misskey_htl"
	ProbeMastodonHTL = "mastodon_htl"
	ProbeOAuthMeta   = "oauth_metadata"
	ProbeNodeInfo    = "nodeinfo"
)

// Prober runs the probes. The zero value is not usable; use New.
type Prober struct {
	Client    *http.Client
	UserAgent string
	// Scheme is "https" except in tests.
	Scheme string
}

// New returns a Prober whose client refuses loopback, private, link-local
// and other non-public addresses (the host comes from user input), follows
// no redirects, and gives each request timeout.
func New(timeout time.Duration, userAgent string) *Prober {
	d := &net.Dialer{Timeout: timeout, Control: publicOnly}
	tr := &http.Transport{
		DialContext:           d.DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConnsPerHost:   2,
		Proxy:                 nil,
	}
	return &Prober{
		Client: &http.Client{
			Transport:     tr,
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		UserAgent: userAgent,
		Scheme:    "https",
	}
}

// ErrBlockedAddress is returned when a host resolves to a non-public address.
var ErrBlockedAddress = errors.New("fediprobe: non-public address")

func publicOnly(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !Public(ip) {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, host)
	}
	return nil
}

// blocked lists the non-public ranges (spec/addresses.json).
var blocked = func() []netip.Prefix {
	var ps []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}()

// Public reports whether ip may be contacted: not in any non-public range.
// An IPv4-mapped IPv6 address is judged as IPv4.
func Public(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// NormalizeHost turns "Host", "https://host/", "@user@host" or "user@host"
// into a bare lower-case host[:port]. It rejects paths, userinfo and empty input.
func NormalizeHost(in string) (string, error) {
	s := strings.TrimSpace(in)
	s = strings.TrimPrefix(s, "@")
	if i := strings.LastIndex(s, "@"); i >= 0 && !strings.Contains(s, "/") {
		s = s[i+1:]
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || strings.Contains(s, "#") {
		return "", fmt.Errorf("fediprobe: not a host: %q", in)
	}
	return strings.ToLower(u.Host), nil
}

// Probe probes host (already normalized) and decides API and Auth.
//
// It asks as little as it can, one request at a time, and stops as soon as
// the answer is known (a caller caches the result per host, so a host is
// probed once, not on every sign-in):
//
//	Misskey API + MiAuth      timeline, miauth                 2 requests
//	Misskey API, no MiAuth    timeline, miauth, OAuth metadata 3
//	Mastodon API              timeline (404), timeline, OAuth metadata 3
//	neither                   timeline, timeline               2
//
// The timelines are asked for one note without a token. The Mastodon app
// registration is not probed: registering at the first sign-in is the probe
// (POST /api/v1/apps, once per host). A Misskey-API server is never asked the
// Mastodon paths. NodeInfo (two requests) is read last and only when
// opts.NodeInfo is set, since it is recorded and never decided on; the caller
// asks for it when its record of the host lacks it or is old.
//
// A 429, a 5xx or a network error stops the whole probe there (the rest stay
// unasked, Undetermined is set).
func (p *Prober) Probe(ctx context.Context, host string, opts Options) Caps {
	r := &probeRun{p: p, host: host}
	c := Caps{Host: host, Probes: map[string]string{}}
	step := func(name string, f func() string) string {
		if r.stopped {
			return ""
		}
		v := f()
		c.Probes[name] = v
		return v
	}
	meta := func() {
		step(ProbeOAuthMeta, func() string {
			v, pkce, _ := r.oauthMeta(ctx)
			c.OAuthMetadata, c.PKCE = v == Yes, pkce
			return v
		})
	}
	if step(ProbeMisskeyHTL, func() string { return r.misskeyHTL(ctx) }) == Yes {
		if step(ProbeMiAuth, func() string { return r.miauth(ctx) }) != Yes {
			meta()
		}
	} else if step(ProbeMastodonHTL, func() string { return r.mastodonHTL(ctx) }) == Yes {
		meta()
	}
	if opts.NodeInfo {
		step(ProbeNodeInfo, func() string {
			v, name, ver := r.nodeInfo(ctx)
			c.Software, c.Version = name, ver
			return v
		})
	}
	decide(&c)
	switch {
	case r.refused:
		c.NonPublic, c.Undetermined = true, false
	case r.stopped && c.Auth == "":
		c.Undetermined = true
	}
	return c
}

// Options select the optional parts of a probe.
type Options struct {
	// NodeInfo also reads the software name and version (two more requests).
	NodeInfo bool
}

// probeRun is one host's probe; stopped is set by the first answer that
// asks us to back off.
type probeRun struct {
	p       *Prober
	host    string
	stopped bool
	refused bool
}

func (r *probeRun) do(ctx context.Context, method, path, jsonBody string) (int, []byte, string) {
	st, body, out := r.p.do(ctx, method, r.host, path, jsonBody)
	switch {
	case out == Refused:
		r.stopped, r.refused = true, true
	case out == Unknown && (st == 0 || st == http.StatusTooManyRequests || st >= 500):
		r.stopped = true
	}
	return st, body, out
}

// decide picks the API and the sign-in method from the probe outcomes.
// A host speaking both APIs (a Misskey fork with a Mastodon compatibility
// layer) is read through its native Misskey API.
func decide(c *Caps) {
	pr := c.Probes
	switch {
	case pr[ProbeMisskeyHTL] == Yes:
		c.API = APIMisskey
		switch {
		case pr[ProbeMiAuth] == Yes:
			c.Auth = AuthMiAuth
		case c.OAuthMetadata && c.PKCE:
			c.Auth = AuthMisskeyOAuth2 // IndieAuth style: PKCE is mandatory there
		default:
			c.Undetermined = pr[ProbeMiAuth] == Unknown || pr[ProbeOAuthMeta] == Unknown
		}
	case pr[ProbeMastodonHTL] == Yes:
		c.API = APIMastodon
		c.Auth = AuthMastodonOAuth // registration at the first sign-in confirms it
	default:
		c.Undetermined = pr[ProbeMisskeyHTL] == Unknown || pr[ProbeMastodonHTL] == Unknown
	}
}

// ---- probes ----

func (r *probeRun) miauth(ctx context.Context) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40 // UUID v4
	b[8] = b[8]&0x3f | 0x80
	id := hex.EncodeToString(b)
	id = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
	st, body, out := r.do(ctx, http.MethodPost, "/api/miauth/"+id+"/check", "{}")
	if out != "" {
		return out
	}
	var v map[string]any
	if st == http.StatusOK && json.Unmarshal(body, &v) == nil {
		if _, ok := v["ok"].(bool); ok {
			return Yes
		}
	}
	return No
}

// misskeyHTL: an array of notes (some forks serve a timeline without a
// token) or a Misskey error object {"error":{"code":...}}.
func (r *probeRun) misskeyHTL(ctx context.Context) string {
	st, body, out := r.do(ctx, http.MethodPost, "/api/notes/timeline", `{"limit":1}`)
	if out != "" {
		return out
	}
	if st == http.StatusOK {
		var arr []json.RawMessage
		if json.Unmarshal(body, &arr) == nil {
			return Yes
		}
		return No
	}
	if misskeyError(body) {
		return Yes
	}
	return No
}

// mastodonHTL: 401 {"error":"..."} without a token (a string, where
// Misskey's error is an object).
func (r *probeRun) mastodonHTL(ctx context.Context) string {
	st, body, out := r.do(ctx, http.MethodGet, "/api/v1/timelines/home", "")
	if out != "" {
		return out
	}
	switch st {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusUnprocessableEntity:
		if mastodonError(body) {
			return Yes
		}
	case http.StatusOK:
		var arr []json.RawMessage
		if json.Unmarshal(body, &arr) == nil {
			return Yes
		}
	}
	return No
}

func (r *probeRun) oauthMeta(ctx context.Context) (string, bool, bool) {
	st, body, out := r.do(ctx, http.MethodGet, "/.well-known/oauth-authorization-server", "")
	if out != "" {
		return out, false, false
	}
	var m struct {
		Auth    string   `json:"authorization_endpoint"`
		Token   string   `json:"token_endpoint"`
		Methods []string `json:"code_challenge_methods_supported"`
		Apps    string   `json:"app_registration_endpoint"` // Mastodon's own field
	}
	if st != http.StatusOK || json.Unmarshal(body, &m) != nil || m.Auth == "" || m.Token == "" {
		return No, false, false
	}
	pkce := false
	for _, x := range m.Methods {
		if x == "S256" {
			pkce = true
		}
	}
	return Yes, pkce, m.Apps != ""
}

func (r *probeRun) nodeInfo(ctx context.Context) (string, string, string) {
	host := r.host
	st, body, out := r.do(ctx, http.MethodGet, "/.well-known/nodeinfo", "")
	if out != "" {
		return out, "", ""
	}
	var idx struct {
		Links []struct{ Rel, Href string } `json:"links"`
	}
	if st != http.StatusOK || json.Unmarshal(body, &idx) != nil {
		return No, "", ""
	}
	best, bestRel := "", ""
	for _, l := range idx.Links {
		if strings.HasPrefix(l.Rel, "http://nodeinfo.diaspora.software/ns/schema/2.") && l.Rel > bestRel {
			best, bestRel = l.Href, l.Rel
		}
	}
	u, err := url.Parse(best)
	if best == "" || err != nil || !strings.EqualFold(u.Host, host) {
		return No, "", "" // only the host itself is fetched
	}
	path := u.EscapedPath()
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	st, body, out = r.do(ctx, http.MethodGet, path, "")
	if out != "" {
		return out, "", ""
	}
	var ni struct {
		Software struct{ Name, Version string } `json:"software"`
	}
	if st != http.StatusOK || json.Unmarshal(body, &ni) != nil || ni.Software.Name == "" {
		return No, "", ""
	}
	return Yes, clip(ni.Software.Name, 100), clip(ni.Software.Version, 100)
}

// do sends one request. out is "" when a JSON body came back with a status
// worth reading; otherwise it is the outcome itself (No or Unknown).
func (p *Prober) do(ctx context.Context, method, host, path, jsonBody string) (int, []byte, string) {
	var rd io.Reader
	if jsonBody != "" {
		rd = strings.NewReader(jsonBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.Scheme+"://"+host+path, rd)
	if err != nil {
		return 0, nil, No
	}
	if jsonBody != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if p.UserAgent != "" {
		req.Header.Set("User-Agent", p.UserAgent)
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		if errors.Is(err, ErrBlockedAddress) {
			return 0, nil, Refused
		}
		return 0, nil, Unknown
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return 0, nil, Unknown
	}
	st := resp.StatusCode
	switch {
	case st == http.StatusNotFound || st == http.StatusMethodNotAllowed || st == http.StatusGone || st == http.StatusNotImplemented:
		return st, body, No
	case st == http.StatusTooManyRequests || st >= 500:
		return st, body, Unknown
	case st >= 300 && st < 400:
		return st, body, No // redirects are not followed (to the web UI, another host, ...)
	}
	if !isJSON(resp.Header.Get("Content-Type")) || !json.Valid(body) {
		if st == http.StatusForbidden || st == http.StatusUnauthorized {
			return st, body, Unknown // a WAF or challenge page in front
		}
		return st, body, No // SPA fallback: 200 HTML for any path
	}
	return st, body, ""
}

func isJSON(ct string) bool {
	// A bad parameter does not make the type unreadable: NodeInfo servers
	// (Akkoma, Mobilizon, Funkwhale) send an unquoted profile=http://...#.
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil && !errors.Is(err, mime.ErrInvalidMediaParameter) {
		return false
	}
	return mt == "application/json" || (strings.HasSuffix(mt, "+json") && strings.Contains(mt, "/"))
}

func misskeyError(body []byte) bool {
	var v struct {
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	return json.Unmarshal(body, &v) == nil && v.Error != nil && v.Error.Code != ""
}

func mastodonError(body []byte) bool {
	var v map[string]json.RawMessage
	if json.Unmarshal(body, &v) != nil {
		return false
	}
	var s string
	return json.Unmarshal(v["error"], &s) == nil && s != ""
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
