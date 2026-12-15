// Package fediprobe finds out which API and which sign-in method a Fediverse
// server offers by probing the endpoints themselves, not by its software
// name: minor forks and compatible implementations report names no list
// keeps up with. NodeInfo is still read, but only to be recorded
// (Server.Info); nothing here decides on it.
//
// Every probe is a request that creates nothing: an unknown MiAuth session
// check, a one-note timeline read without a token, well-known documents and
// the home page. Requests go one at a time and stop as soon as the answer is
// known; use a Resolver to keep the results and probe each host again only
// when due. spec/SPEC.md is the language-neutral definition.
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
	"slices"
	"strings"
	"syscall"
	"time"
)

// Probe outcomes.
const (
	Yes       = "yes"        // the endpoint answered as the feature does
	No        = "no"         // 404, HTML, or a body of another shape
	Unknown   = "unknown"    // network error, 5xx, 429, or a non-JSON 401/403 (WAF, challenge page)
	OtherHost = "other_host" // the NodeInfo document is on another host, which is not asked
)

// API families.
const (
	APIMisskey  = "misskey"
	APIMastodon = "mastodon"
)

// Sign-in methods (Server.SignIn).
const (
	AuthMiAuth        = "miauth"
	AuthMisskeyOAuth2 = "misskey-oauth2"
	AuthMastodonOAuth = "mastodon-oauth"
	AuthIndieAuth     = "indieauth"
)

// Status and Reason.
const (
	StatusOK           = "ok"
	StatusUndetermined = "undetermined"

	ReasonBlocked     = "blocked"      // a non-JSON 401/403: WAF or challenge page
	ReasonRateLimited = "rate_limited" // 429
	ReasonServerError = "server_error" // 5xx
	ReasonNetwork     = "network"      // connection error or timeout
)

// Mastodon stages (Server.MastodonStage), each a lower bound that includes
// the ones before it.
const (
	StageV1          = "v1"           // the home timeline answers; convention paths, scope read, no PKCE
	StageV2          = "v2"           // /api/v2/instance answers
	StageMetadata    = "metadata"     // RFC 8414 metadata
	StageAPIVersions = "api_versions" // metadata, and api_versions.mastodon in /api/v2/instance
)

// OAuth endpoint sources (OAuthServer.Source).
const (
	SourceMetadata   = "metadata"   // RFC 8414 / IndieAuth metadata
	SourceConvention = "convention" // the Mastodon paths, for a host without metadata
	SourceLink       = "link"       // IndieAuth rel=authorization_endpoint / token_endpoint
)

// Probe names (Server.Probes).
const (
	ProbeMisskeyHTL  = "misskey_htl"
	ProbeMiAuth      = "miauth"
	ProbeMastodonHTL = "mastodon_htl"
	ProbeOAuthMeta   = "oauth_metadata"
	ProbeV2Instance  = "v2_instance"
	ProbeIndieAuth   = "indieauth"
	ProbeNodeInfo    = "nodeinfo"
)

// Limits.
const (
	bodyLimit     = 256 << 10
	homeLimit     = 64 << 10
	metadataLimit = 16 << 10
	stringLimit   = 200
	arrayLimit    = 32
	scopesLimit   = 128 // scopes_supported (kmyblue lists 32 and more)
)

// Server is what is known about one host. Its JSON is the Store's record
// shape (spec/SPEC.md section 9) shared with the PHP implementation.
type Server struct {
	Host   string `json:"host"`
	Status string `json:"status"`           // StatusOK | StatusUndetermined
	Reason string `json:"reason,omitempty"` // with StatusUndetermined
	API    string `json:"api,omitempty"`    // APIMisskey | APIMastodon | ""
	// MastodonStage is set with APIMastodon.
	MastodonStage string `json:"mastodon_stage,omitempty"`
	// MastodonAPIVersion is api_versions.mastodon of /api/v2/instance, as is.
	MastodonAPIVersion int `json:"mastodon_api_version,omitempty"`
	// SignIn lists the sign-in methods found, preferred first. Empty: not
	// supported (StatusOK) or not known (StatusUndetermined).
	SignIn []string     `json:"sign_in,omitempty"`
	OAuth  *OAuthServer `json:"oauth,omitempty"`
	// Secondary is the other API the host also speaks (spec section 6):
	// the Mastodon side of a Misskey host when asked for (Options.
	// AlsoMastodon, Resolver.AlsoMastodon), or {API: misskey} when a
	// Misskey host without a usable sign-in is read through its Mastodon API.
	Secondary *Secondary `json:"secondary,omitempty"`
	// RedirectTo is a host a probe was redirected to (not followed). The
	// app may ask the user and Resolve that host instead.
	RedirectTo string    `json:"redirect_to,omitempty"`
	Info       *Info     `json:"info,omitempty"`
	Features   *Features `json:"features,omitempty"`
	// Probes is every probe's outcome by name (evidence; keys may grow).
	Probes    map[string]string `json:"probes"`
	CheckedAt time.Time         `json:"checked_at,omitzero"`
	// Cached: the stored record was returned without asking the server.
	Cached bool `json:"cached,omitempty"`
}

// Preferred is the first sign-in method, or "".
func (s Server) Preferred() string {
	if len(s.SignIn) == 0 {
		return ""
	}
	return s.SignIn[0]
}

// Secondary is the other API of a host that speaks both. With API
// APIMastodon it carries the Mastodon sign-in as a Server would; with
// APIMisskey only the API (the Misskey side had no usable sign-in).
type Secondary struct {
	API                string       `json:"api"`
	MastodonStage      string       `json:"mastodon_stage,omitempty"`
	MastodonAPIVersion int          `json:"mastodon_api_version,omitempty"`
	SignIn             []string     `json:"sign_in,omitempty"`
	OAuth              *OAuthServer `json:"oauth,omitempty"`
}

// OAuthServer is where an OAuth-style sign-in goes. Endpoints are https
// URLs; they may be on another host (an authorization server the host
// delegates to), and then External is set.
type OAuthServer struct {
	Source                string `json:"source"` // SourceMetadata | SourceConvention | SourceLink
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	// RevocationEndpoint is the token revocation endpoint the metadata
	// declared. It is empty when the metadata did not declare one, and
	// for the convention and link sources. No conventional path is
	// filled in here: an app that revokes tokens derives one itself
	// when this is empty.
	RevocationEndpoint   string   `json:"revocation_endpoint,omitempty"`
	RegistrationEndpoint string   `json:"registration_endpoint,omitempty"` // Mastodon app registration
	Scopes               []string `json:"scopes,omitempty"`                // scopes_supported
	PKCES256             bool     `json:"pkce_s256"`
	// External: an endpoint is on a host other than the probed one.
	External bool `json:"external,omitempty"`
}

// external reports whether an endpoint of o is on a host other than host.
func (o *OAuthServer) external(host string) bool {
	for _, e := range []string{o.AuthorizationEndpoint, o.TokenEndpoint, o.RevocationEndpoint, o.RegistrationEndpoint} {
		if h, ok := httpsHost(e); ok && h != host {
			return true
		}
	}
	return false
}

// httpsHost is the canonical host (spec section 1) of an absolute https
// URL; ok is false for anything else (http, relative, unreadable).
func httpsHost(s string) (string, bool) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", false
	}
	h, err := canonicalHost(u.Host)
	return h, err == nil
}

// Options select the optional parts of a probe.
type Options struct {
	// NodeInfo also reads NodeInfo (two more requests) into Server.Info.
	NodeInfo bool
	// AllowPrivate lets this probe connect to non-public addresses (a server
	// on the LAN, tests). Prober.AllowPrivate does the same for every probe.
	AllowPrivate bool
	// AlsoMastodon: once a Misskey host's sign-in is found, also probe its
	// Mastodon API and record it as Server.Secondary (spec section 5). Off,
	// a Misskey host with a sign-in is not sent Mastodon paths.
	AlsoMastodon bool
	// NoIndieAuth skips the IndieAuth home page check that a host
	// answering neither API would otherwise get (spec section 5). The
	// probes then have no indieauth entry, and such a host is simply
	// unsupported. Resolver.NoIndieAuth does the same for every Resolve.
	NoIndieAuth bool
}

// Prober runs the probes. Use New; the zero value is not usable.
type Prober struct {
	Client    *http.Client
	UserAgent string
	// Scheme is "https" except in tests.
	Scheme string
	// AllowPrivate connects to non-public addresses too (spec section 2 is
	// the default: refused). Set it before use.
	AllowPrivate bool
	// Now is the clock (nil: time.Now).
	Now func() time.Time
}

// ErrNonPublic is returned when the host resolves to non-public addresses
// only and private addresses are not allowed. Nothing is recorded.
var ErrNonPublic = errors.New("fediprobe: non-public address")

type allowKey struct{}

// New returns a Prober whose client refuses loopback, private, link-local
// and other non-public addresses (the host comes from user input) unless
// allowed, follows no redirects, uses no proxy, and gives each request
// timeout.
func New(timeout time.Duration, userAgent string) *Prober {
	p := &Prober{UserAgent: userAgent, Scheme: "https"}
	strict := &net.Dialer{Timeout: timeout, Control: publicOnly}
	open := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p.AllowPrivate || ctx.Value(allowKey{}) != nil {
				return open.DialContext(ctx, network, addr)
			}
			return strict.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConnsPerHost:   2,
		Proxy:                 nil,
	}
	p.Client = &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return p
}

func publicOnly(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !Public(ip) {
		return fmt.Errorf("%w: %s", ErrNonPublic, host)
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
	h, err := canonicalHost(u.Host)
	if err != nil {
		return "", fmt.Errorf("fediprobe: not a host: %q", in)
	}
	return h, nil
}

// Probe probes host (already normalized) and decides API and sign-in.
//
// It asks as little as it can, one request at a time, and stops as soon as
// the answer is known (spec/SPEC.md sections 3 to 6):
//
//	Misskey API + MiAuth      timeline, miauth
//	Misskey API, no MiAuth    timeline, miauth, OAuth metadata
//	  no sign-in found        ... then the Mastodon timeline [, /api/v2/instance]
//	Mastodon API              timeline (404), timeline, OAuth metadata [, /api/v2/instance]
//	IndieAuth / neither       timeline, timeline, home page [, IndieAuth metadata]
//
// The home page check is skipped when opts.NoIndieAuth is set. NodeInfo is
// read last when opts.NodeInfo is set. A 429, a 5xx or a network
// error stops the whole probe there (Status undetermined). A host that
// resolves to non-public addresses only is ErrNonPublic.
func (p *Prober) Probe(ctx context.Context, host string, opts Options) (Server, error) {
	if opts.AllowPrivate {
		ctx = context.WithValue(ctx, allowKey{}, true)
	}
	rec, err := p.probe(ctx, host, nil, opts.NodeInfo, opts.AlsoMastodon, opts.NoIndieAuth, DefaultPolicy)
	return rec.Server, err
}

func (p *Prober) now() time.Time {
	t := time.Now()
	if p.Now != nil {
		t = p.Now()
	}
	return t.UTC().Truncate(time.Second)
}

// probe runs the decision probes (and NodeInfo when withNI) and builds the
// next record from prev (nil: none). alsoMastodon probes the Mastodon side
// of a Misskey host with a sign-in (Server.Secondary). noIndieAuth skips
// the IndieAuth home page check of a host answering neither API.
func (p *Prober) probe(ctx context.Context, host string, prev *Record, withNI, alsoMastodon, noIndieAuth bool, pol Policy) (Record, error) {
	r := p.newRun(ctx, host)
	s := Server{Host: host, Probes: map[string]string{}, CheckedAt: r.now}
	var meta *oauthMeta
	var v2 *v2Instance
	var ia *OAuthServer
	if r.step(s.Probes, ProbeMisskeyHTL, r.misskeyHTL) == Yes {
		if r.step(s.Probes, ProbeMiAuth, r.miauth) != Yes {
			r.metaStep(s.Probes, &meta)
		}
		signIn, _, open := misskeySignIn(host, s.Probes, meta)
		switch {
		case r.stopped || open:
			// undetermined: the Mastodon side is not asked
		case len(signIn) == 0:
			// no usable sign-in: the Mastodon API may offer one (spec section 6)
			r.mastodonSide(s.Probes, &meta, &v2)
		case alsoMastodon:
			r.secondary = true
			r.mastodonSide(s.Probes, &meta, &v2)
		}
	} else if r.step(s.Probes, ProbeMastodonHTL, r.mastodonHTL) == Yes {
		r.mastodonRest(s.Probes, &meta, &v2)
	} else if !noIndieAuth {
		r.step(s.Probes, ProbeIndieAuth, func() string {
			v, o := r.indieAuth()
			ia = o
			return v
		})
	}
	// A back-off on the secondary side (r.secondary) leaves the decision as
	// it is: no Secondary is recorded, and its probes show why.
	secStopped := r.secondary && r.stopped
	undetermined := decide(&s, meta, v2, ia, secStopped)
	// A back-off during the decision probes leaves the answer open, even when
	// an API was found (a Mastodon stage is a guess then). NodeInfo is not
	// part of the decision, so a back-off there only delays NodeInfo.
	undetermined = undetermined || (r.stopped && !r.secondary)

	rec := Record{Server: s, FirstSeen: r.now}
	if prev != nil {
		if !prev.FirstSeen.IsZero() {
			rec.FirstSeen = prev.FirstSeen
		}
		rec.NodeInfo = prev.NodeInfo
		if prev.Info != nil {
			info := prev.Info.nodeInfoPart()
			rec.Info = &info
		}
		if v, ok := prev.Probes[ProbeNodeInfo]; ok && !withNI {
			rec.Probes[ProbeNodeInfo] = v
		}
	}
	if v2 != nil {
		rec.Info = v2.addTo(rec.Info)
	}
	if withNI && !r.stopped {
		r.nodeInfo(&rec, prev, pol)
	}
	if r.refused {
		return Record{}, ErrNonPublic
	}
	if r.redirectTo != "" {
		rec.RedirectTo = r.redirectTo
	}
	rec.Status = StatusOK
	if undetermined {
		rec.Status, rec.Reason = StatusUndetermined, r.reason
	}
	rec.Info = rec.Info.orNil()
	return rec, nil
}

// metaStep reads the OAuth metadata into *meta.
func (r *probeRun) metaStep(probes map[string]string, meta **oauthMeta) {
	r.step(probes, ProbeOAuthMeta, func() string {
		v, m := r.oauthMeta()
		*meta = m
		return v
	})
}

// mastodonSide asks the Mastodon timeline of a Misskey host, and when it
// answers, the rest of the Mastodon stages (mastodonRest).
func (r *probeRun) mastodonSide(probes map[string]string, meta **oauthMeta, v2 **v2Instance) {
	if r.step(probes, ProbeMastodonHTL, r.mastodonHTL) == Yes {
		r.mastodonRest(probes, meta, v2)
	}
}

// mastodonRest reads the stage of a host whose Mastodon timeline answered:
// the OAuth metadata unless already read (by the Misskey side), and
// /api/v2/instance when there is no metadata the Mastodon side can use
// (mastodonMeta).
func (r *probeRun) mastodonRest(probes map[string]string, meta **oauthMeta, v2 **v2Instance) {
	if _, ok := probes[ProbeOAuthMeta]; !ok {
		r.metaStep(probes, meta)
	}
	if !mastodonMeta(probes, *meta) {
		r.step(probes, ProbeV2Instance, func() string {
			v, i := r.v2Instance()
			*v2 = i
			return v
		})
	}
}

// decide picks the API and the sign-in method from the probe outcomes
// (spec section 6). A host speaking both APIs is read through its native
// Misskey API when that has a usable sign-in, and through its Mastodon API
// otherwise. secStopped: the Mastodon side asked as Secondary was cut off.
// It reports whether a missing answer may be a block.
func decide(s *Server, meta *oauthMeta, v2 *v2Instance, ia *OAuthServer, secStopped bool) bool {
	pr := s.Probes
	switch {
	case pr[ProbeMisskeyHTL] == Yes:
		signIn, oauth, open := misskeySignIn(s.Host, pr, meta)
		if len(signIn) == 0 && !open && pr[ProbeMastodonHTL] == Yes {
			s.API, s.SignIn = APIMastodon, []string{AuthMastodonOAuth}
			s.MastodonStage, s.OAuth, s.MastodonAPIVersion = mastodonStage(s.Host, pr, meta, v2)
			s.Secondary = &Secondary{API: APIMisskey}
			return false
		}
		s.API, s.SignIn, s.OAuth = APIMisskey, signIn, oauth
		if len(signIn) == 0 {
			return open || pr[ProbeMastodonHTL] == Unknown
		}
		if pr[ProbeMastodonHTL] == Yes && !secStopped {
			s.Secondary = mastodonSecondary(s.Host, pr, meta, v2)
		}
	case pr[ProbeMastodonHTL] == Yes:
		s.API = APIMastodon
		s.SignIn = []string{AuthMastodonOAuth} // registration at the first sign-in confirms it
		s.MastodonStage, s.OAuth, s.MastodonAPIVersion = mastodonStage(s.Host, pr, meta, v2)
	case pr[ProbeIndieAuth] == Yes:
		s.SignIn = []string{AuthIndieAuth}
		s.OAuth = ia
		s.OAuth.External = s.OAuth.external(s.Host)
	default:
		return pr[ProbeMisskeyHTL] == Unknown || pr[ProbeMastodonHTL] == Unknown || pr[ProbeIndieAuth] == Unknown
	}
	return false
}

// misskeySignIn is the Misskey side's sign-in; open: it may be a block
// (miauth or oauth_metadata unknown).
func misskeySignIn(host string, pr map[string]string, meta *oauthMeta) ([]string, *OAuthServer, bool) {
	switch {
	case pr[ProbeMiAuth] == Yes:
		return []string{AuthMiAuth}, nil, false
	case pr[ProbeOAuthMeta] == Yes && meta != nil && meta.pkce:
		o := meta.server(host, false) // IndieAuth style: PKCE is mandatory there
		o.External = o.external(host)
		return []string{AuthMisskeyOAuth2}, o, false
	}
	return nil, nil, pr[ProbeMiAuth] == Unknown || pr[ProbeOAuthMeta] == Unknown
}

// mastodonStage is the stage, the OAuth server and api_versions.mastodon of
// a host whose Mastodon timeline answered.
func mastodonStage(host string, pr map[string]string, meta *oauthMeta, v2 *v2Instance) (string, *OAuthServer, int) {
	stage, o := StageV1, convention(host)
	switch {
	case mastodonMeta(pr, meta):
		stage, o = StageMetadata, meta.server(host, true)
		o.External = o.external(host)
	case pr[ProbeV2Instance] == Yes:
		stage = StageV2
	}
	n := 0
	if v2 != nil && v2.apiVersion > 0 {
		n = v2.apiVersion
	}
	return stage, o, n
}

// mastodonMeta reports whether the OAuth metadata was read and is for the
// Mastodon API (spec section 4): its scopes_supported lists "read" or
// "write", or lists no scope at all (nothing to judge by, so it is taken as
// before). A Misskey fork's metadata lists only Misskey scopes (read:account,
// ...); the Mastodon side then goes on as a host without metadata. The
// oauth_metadata probe stays yes: the document is there.
func mastodonMeta(pr map[string]string, meta *oauthMeta) bool {
	return pr[ProbeOAuthMeta] == Yes && meta != nil && meta.mastodonScopes
}

func mastodonSecondary(host string, pr map[string]string, meta *oauthMeta, v2 *v2Instance) *Secondary {
	sec := &Secondary{API: APIMastodon, SignIn: []string{AuthMastodonOAuth}}
	sec.MastodonStage, sec.OAuth, sec.MastodonAPIVersion = mastodonStage(host, pr, meta, v2)
	return sec
}

// addSecondary probes the Mastodon side of a recorded Misskey host with a
// sign-in (Resolver.AlsoMastodon, spec section 8), without probing the
// Misskey side again. The OAuth metadata is read again when the Mastodon
// timeline answers, also for a misskey-oauth2 record: the record's oauth
// does not keep the metadata's app_registration_endpoint. A misskey-oauth2
// record keeps its oauth_metadata outcome when the metadata is not read
// (the Mastodon timeline did not answer); an earlier Mastodon side's own
// outcome (a MiAuth record) is dropped.
func (p *Prober) addSecondary(ctx context.Context, rec *Record) error {
	r := p.newRun(ctx, rec.Host)
	r.secondary = true
	pr := rec.Probes
	if pr == nil {
		pr = map[string]string{}
		rec.Probes = pr
	}
	prevMeta, hadMeta := pr[ProbeOAuthMeta]
	keepMeta := hadMeta && rec.Preferred() == AuthMisskeyOAuth2
	delete(pr, ProbeMastodonHTL)
	delete(pr, ProbeV2Instance)
	delete(pr, ProbeOAuthMeta)
	var meta *oauthMeta
	var v2 *v2Instance
	r.mastodonSide(pr, &meta, &v2)
	if r.refused {
		return ErrNonPublic
	}
	if _, read := pr[ProbeOAuthMeta]; !read && keepMeta {
		pr[ProbeOAuthMeta] = prevMeta
	}
	rec.Secondary = nil
	if pr[ProbeMastodonHTL] == Yes && !r.stopped {
		rec.Secondary = mastodonSecondary(rec.Host, pr, meta, v2)
	}
	if v2 != nil {
		rec.Info = v2.addTo(rec.Info)
	}
	rec.SecondaryCheckedAt = r.now
	return nil
}

// convention is the Mastodon OAuth paths, for a host without metadata.
func convention(host string) *OAuthServer {
	return &OAuthServer{
		Source:                SourceConvention,
		AuthorizationEndpoint: "https://" + host + "/oauth/authorize",
		TokenEndpoint:         "https://" + host + "/oauth/token",
		RegistrationEndpoint:  "https://" + host + "/api/v1/apps",
	}
}

// probeRun is one host's run of requests; stopped is set by the first
// answer that asks us to back off.
type probeRun struct {
	p          *Prober
	ctx        context.Context
	host       string
	now        time.Time
	stopped    bool
	refused    bool
	secondary  bool   // the Mastodon side of a Misskey host is being asked (Secondary)
	lastReason string // the reason of the latest unknown answer
	reason     string // the reason of the first unknown probe
	redirectTo string
}

func (p *Prober) newRun(ctx context.Context, host string) *probeRun {
	if p.AllowPrivate {
		ctx = context.WithValue(ctx, allowKey{}, true)
	}
	return &probeRun{p: p, ctx: ctx, host: host, now: p.now()}
}

// step runs one probe unless the run was stopped, and records its outcome.
func (r *probeRun) step(probes map[string]string, name string, f func() string) string {
	if r.stopped {
		return ""
	}
	v := f()
	if r.refused {
		return ""
	}
	probes[name] = v
	if v == Unknown && r.reason == "" {
		r.reason = r.lastReason
	}
	return v
}

type response struct {
	st      int
	body    []byte
	hdr     http.Header
	out     string // "" when the answer is to be read; otherwise the outcome
	refused bool   // reqOther: the other host has non-public addresses only
}

type reqOpts struct {
	body    string            // a JSON request body
	accept  string            // default application/json
	limit   int64             // default bodyLimit; -1 reads nothing
	raw     bool              // a non-JSON answer is the caller's to read
	headers map[string]string // e.g. conditional request headers
}

// req sends one request to the probed host and classifies the answer (spec
// section 3).
func (r *probeRun) req(method, path string, o reqOpts) response {
	return r.send(method, r.p.Scheme+"://"+r.host+path, o, false)
}

// reqOther sends one request to another host (an IndieAuth metadata
// document) under the same limits (spec section 2). A non-public address
// there does not refuse the probed host: refused is set on the response
// instead. Its redirects are not recorded as redirect_to.
func (r *probeRun) reqOther(method, rawURL string, o reqOpts) response {
	return r.send(method, rawURL, o, true)
}

func (r *probeRun) send(method, rawURL string, o reqOpts, other bool) response {
	var rd io.Reader
	if o.body != "" {
		rd = strings.NewReader(o.body)
	}
	req, err := http.NewRequestWithContext(r.ctx, method, rawURL, rd)
	if err != nil {
		return response{out: No}
	}
	if o.body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if o.accept == "" {
		o.accept = "application/json"
	}
	req.Header.Set("Accept", o.accept)
	if r.p.UserAgent != "" {
		req.Header.Set("User-Agent", r.p.UserAgent)
	}
	for k, v := range o.headers {
		req.Header.Set(k, v)
	}
	if r.p.AllowPrivate || r.ctx.Value(allowKey{}) != nil {
		req.Close = true // a connection to a non-public address is not pooled:
		// turning AllowPrivate off must not reuse one made while it was on
	}
	resp, err := r.p.Client.Do(req)
	if err != nil {
		if errors.Is(err, ErrNonPublic) {
			if other {
				return response{out: Unknown, refused: true}
			}
			r.stopped, r.refused = true, true
			return response{out: Unknown}
		}
		return r.stop(ReasonNetwork, response{})
	}
	defer resp.Body.Close()
	var body []byte
	if o.limit >= 0 {
		lim := o.limit
		if lim == 0 {
			lim = bodyLimit
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, lim))
		if err != nil {
			return r.stop(ReasonNetwork, response{})
		}
	}
	res := response{st: resp.StatusCode, body: body, hdr: resp.Header}
	st := res.st
	switch {
	case st == http.StatusNotFound || st == http.StatusMethodNotAllowed || st == http.StatusGone || st == http.StatusNotImplemented:
		res.out = No
	case st == http.StatusTooManyRequests:
		return r.stop(ReasonRateLimited, res)
	case st >= 500:
		return r.stop(ReasonServerError, res)
	case st >= 300 && st < 400:
		if !other {
			r.noteRedirect(resp.Header.Get("Location"))
		}
		res.out = No // redirects are not followed
	}
	if res.out != "" || o.raw {
		return res
	}
	if !isJSON(resp.Header.Get("Content-Type")) || (o.limit >= 0 && !json.Valid(body)) {
		if st == http.StatusForbidden || st == http.StatusUnauthorized {
			r.lastReason = ReasonBlocked
			res.out = Unknown // a WAF or challenge page in front
		} else {
			res.out = No // SPA fallback: 200 HTML for any path
		}
	}
	return res
}

func (r *probeRun) stop(reason string, res response) response {
	r.stopped, r.lastReason = true, reason
	res.out = Unknown
	return res
}

// noteRedirect records the first Location that points to another host.
func (r *probeRun) noteRedirect(loc string) {
	if r.redirectTo != "" || loc == "" {
		return
	}
	u, err := url.Parse(loc)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return
	}
	host := u.Host
	if u.Scheme == "http" && strings.HasSuffix(host, ":80") {
		host = host[:strings.LastIndex(host, ":")]
	}
	h, err := canonicalHost(host)
	if err != nil {
		return
	}
	if h != r.host {
		r.redirectTo = h
	}
}

// ---- probes ----

func (r *probeRun) miauth() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40 // UUID v4
	b[8] = b[8]&0x3f | 0x80
	id := hex.EncodeToString(b)
	id = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
	res := r.req(http.MethodPost, "/api/miauth/"+id+"/check", reqOpts{body: "{}"})
	if res.out != "" {
		return res.out
	}
	var v map[string]any
	if res.st == http.StatusOK && json.Unmarshal(res.body, &v) == nil {
		if _, ok := v["ok"].(bool); ok {
			return Yes
		}
	}
	return No
}

// misskeyHTL: an array of notes (some forks serve a timeline without a
// token) or a Misskey error object {"error":{"code":...}}.
func (r *probeRun) misskeyHTL() string {
	res := r.req(http.MethodPost, "/api/notes/timeline", reqOpts{body: `{"limit":1}`})
	if res.out != "" {
		return res.out
	}
	if res.st == http.StatusOK {
		var arr []json.RawMessage
		if json.Unmarshal(res.body, &arr) == nil {
			return Yes
		}
		return No
	}
	if misskeyError(res.body) {
		return Yes
	}
	return No
}

// mastodonHTL: 401 {"error":"..."} without a token (a string, where
// Misskey's error is an object). A 401 whose text/plain body is such JSON
// counts too (Mitra).
func (r *probeRun) mastodonHTL() string {
	res := r.req(http.MethodGet, "/api/v1/timelines/home", reqOpts{})
	if res.out == Unknown && res.st == http.StatusUnauthorized && mediaType(res.hdr.Get("Content-Type")) == "text/plain" &&
		json.Valid(res.body) && mastodonError(res.body) {
		return Yes
	}
	if res.out != "" {
		return res.out
	}
	switch res.st {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusUnprocessableEntity:
		if mastodonError(res.body) {
			return Yes
		}
	case http.StatusOK:
		var arr []json.RawMessage
		if json.Unmarshal(res.body, &arr) == nil {
			return Yes
		}
	}
	return No
}

type oauthMeta struct {
	auth, token, revoke, apps string
	scopes                    []string
	pkce                      bool
	// mastodonScopes: scopes_supported lists "read" or "write" (the whole
	// array, before scopesLimit), or no string at all.
	mastodonScopes bool
}

func (m *oauthMeta) server(host string, mastodon bool) *OAuthServer {
	o := &OAuthServer{Source: SourceMetadata, AuthorizationEndpoint: m.auth, TokenEndpoint: m.token, RevocationEndpoint: m.revoke, Scopes: m.scopes, PKCES256: m.pkce}
	if mastodon {
		o.RegistrationEndpoint = m.apps
		if o.RegistrationEndpoint == "" {
			o.RegistrationEndpoint = "https://" + host + "/api/v1/apps"
		}
	}
	return o
}

// oauthMeta reads RFC 8414 metadata. Endpoints must be https URLs, on any
// host; metadata whose endpoints are not is No.
func (r *probeRun) oauthMeta() (string, *oauthMeta) {
	res := r.req(http.MethodGet, "/.well-known/oauth-authorization-server", reqOpts{})
	if res.out != "" {
		return res.out, nil
	}
	var raw struct {
		Auth    any `json:"authorization_endpoint"`
		Token   any `json:"token_endpoint"`
		Revoke  any `json:"revocation_endpoint"`
		Methods any `json:"code_challenge_methods_supported"`
		Scopes  any `json:"scopes_supported"`
		Apps    any `json:"app_registration_endpoint"` // Mastodon's own field
	}
	if res.st != http.StatusOK || json.Unmarshal(res.body, &raw) != nil {
		return No, nil
	}
	m := &oauthMeta{auth: str(raw.Auth), token: str(raw.Token), revoke: str(raw.Revoke), apps: str(raw.Apps)}
	if m.auth == "" || m.token == "" {
		return No, nil
	}
	if !isHTTPS(m.auth) || !isHTTPS(m.token) {
		return No, nil
	}
	// The revocation endpoint is optional. One that is not an https URL
	// is dropped and the metadata is used without it, as with the app
	// registration endpoint below.
	if !isHTTPS(m.revoke) {
		m.revoke = ""
	}
	if !isHTTPS(m.apps) {
		m.apps = ""
	}
	for _, x := range strs(raw.Methods, 0) {
		if x == "S256" {
			m.pkce = true
		}
	}
	m.scopes = strs(raw.Scopes, scopesLimit)
	all := strs(raw.Scopes, 0)
	m.mastodonScopes = len(all) == 0 || slices.Contains(all, "read") || slices.Contains(all, "write")
	return Yes, m
}

// isHTTPS: an absolute https URL, on any host.
func isHTTPS(s string) bool {
	_, ok := httpsHost(s)
	return ok
}

// sameHost: an https URL on the probed host.
func (r *probeRun) sameHost(s string) bool {
	h, ok := httpsHost(s)
	return ok && h == r.host
}

type v2Instance struct {
	version    string
	apiVersion int
	apiVers    map[string]int
	search     string   // Yes | No | Unknown
	reaction   []string // emoji reaction declaration sources (features.go)
}

func (v *v2Instance) addTo(i *Info) *Info {
	if i == nil {
		i = &Info{}
	}
	i.MastodonVersion, i.APIVersions = v.version, v.apiVers
	return i
}

// v2Instance: GET /api/v2/instance answers a JSON object.
func (r *probeRun) v2Instance() (string, *v2Instance) {
	res := r.req(http.MethodGet, "/api/v2/instance", reqOpts{})
	if res.out != "" {
		return res.out, nil
	}
	var m map[string]any
	if res.st != http.StatusOK || json.Unmarshal(res.body, &m) != nil || m == nil {
		return No, nil
	}
	v := &v2Instance{version: clip(str(m["version"]), stringLimit), search: Unknown}
	if av, ok := m["api_versions"].(map[string]any); ok {
		v.apiVers = map[string]int{}
		for _, k := range sortedKeys(av) {
			if len(v.apiVers) >= arrayLimit {
				break
			}
			if n, ok := integer(av[k]); ok {
				v.apiVers[clip(k, stringLimit)] = int(n)
			}
		}
		if n, ok := integer(av["mastodon"]); ok && n > 0 {
			v.apiVersion = int(n)
		}
		if len(v.apiVers) == 0 {
			v.apiVers = nil
		}
	}
	if c, ok := m["configuration"].(map[string]any); ok {
		if s, ok := c["search"].(map[string]any); ok {
			if b, ok := s["enabled"].(bool); ok {
				v.search = map[bool]string{true: Yes, false: No}[b]
			}
		}
	}
	v.reaction = instanceReactionSources(m, "instance_v2")
	return Yes, v
}

func isJSON(ct string) bool {
	mt := mediaType(ct)
	return mt == "application/json" || (strings.HasSuffix(mt, "+json") && strings.Contains(mt, "/"))
}

// mediaType is the media type of a Content-Type, lower case. A bad
// parameter does not make the type unreadable: NodeInfo servers (Akkoma,
// Mobilizon, Funkwhale) send an unquoted profile=http://...#.
func mediaType(ct string) string {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil && !errors.Is(err, mime.ErrInvalidMediaParameter) {
		return ""
	}
	return mt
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

func str(v any) string {
	s, _ := v.(string)
	return s
}

// strs keeps the strings of a JSON array, each clipped, at most max (0: all).
func strs(v any, max int) []string {
	a, _ := v.([]any)
	var out []string
	for _, x := range a {
		if s, ok := x.(string); ok {
			if max > 0 && len(out) >= max {
				break
			}
			out = append(out, clip(s, stringLimit))
		}
	}
	return out
}

// integer reads a JSON number that is a whole number.
func integer(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int64(f)) {
		return 0, false
	}
	return int64(f), true
}
