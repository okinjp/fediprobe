package fediprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
)

// Errors of LookupAccountHost besides ErrNonPublic and an invalid input.
var (
	// ErrAccountHostUnknown: WebFinger did not name the server (404, not
	// JSON, no usable self link, a redirect that is not followed). The app
	// can Resolve the account's domain as it is.
	ErrAccountHostUnknown = errors.New("fediprobe: account host not known")
	// ErrAccountHostTemporary: a 429, a 5xx or a network error. Try later,
	// or Resolve the domain as it is for now.
	ErrAccountHostTemporary = errors.New("fediprobe: account host lookup failed for now")
)

const (
	webfingerAccept = "application/jrd+json, application/json"
	asProfile       = "https://www.w3.org/ns/activitystreams"
)

// LookupAccountHost asks WebFinger which server hosts the account
// user@domain (spec section 1, "アカウントのドメインとサーバーのホスト"): a
// domain may delegate to another host (Mastodon's LOCAL_DOMAIN and
// WEB_DOMAIN). It is a separate step from Resolve, for an acct input; the
// returned host (normalized) is what to Resolve. Requests go under the
// limits of spec section 2; a redirect to an https URL is followed once.
//
// Errors: an invalid user or domain, ErrNonPublic, ErrAccountHostUnknown,
// ErrAccountHostTemporary. Nothing is cached.
func (p *Prober) LookupAccountHost(ctx context.Context, user, domain string) (string, error) {
	dom, err := NormalizeHost(domain)
	if err != nil {
		return "", err
	}
	if user == "" || strings.ContainsAny(user, "@/?#") || strings.TrimSpace(user) != user || strings.ContainsAny(user, " \t\r\n") {
		return "", fmt.Errorf("fediprobe: not a user name: %q", user)
	}
	r := p.newRun(ctx, dom)
	o := reqOpts{accept: webfingerAccept}
	res := r.req(http.MethodGet, "/.well-known/webfinger?resource=acct:"+escapeUser(user)+"@"+dom, o)
	if r.refused {
		return "", ErrNonPublic
	}
	if res.st >= 300 && res.st < 400 && !r.stopped {
		loc := res.hdr.Get("Location")
		if !isHTTPS(loc) {
			return "", fmt.Errorf("%w: redirect to %q", ErrAccountHostUnknown, loc)
		}
		if i := strings.IndexByte(loc, '#'); i >= 0 {
			loc = loc[:i]
		}
		res = r.reqOther(http.MethodGet, loc, o)
		if res.refused {
			return "", ErrNonPublic
		}
		if res.st >= 300 && res.st < 400 && !r.stopped {
			return "", fmt.Errorf("%w: a second redirect", ErrAccountHostUnknown)
		}
	}
	if r.stopped {
		return "", fmt.Errorf("%w: %s", ErrAccountHostTemporary, r.lastReason)
	}
	if res.out != "" || res.st != http.StatusOK {
		return "", fmt.Errorf("%w: status %d", ErrAccountHostUnknown, res.st)
	}
	var jrd struct {
		Links []json.RawMessage `json:"links"`
	}
	if json.Unmarshal(res.body, &jrd) != nil {
		return "", fmt.Errorf("%w: not a JRD", ErrAccountHostUnknown)
	}
	for _, raw := range jrd.Links {
		var l struct {
			Rel, Type, Href any
		}
		if json.Unmarshal(raw, &l) != nil || str(l.Rel) != "self" || !activityType(str(l.Type)) {
			continue
		}
		if h, ok := httpsHost(str(l.Href)); ok {
			return h, nil
		}
	}
	return "", fmt.Errorf("%w: no https self link", ErrAccountHostUnknown)
}

// activityType: application/activity+json, or application/ld+json with the
// ActivityStreams profile.
func activityType(t string) bool {
	mt, params, err := mime.ParseMediaType(t)
	if err != nil {
		return false
	}
	return mt == "application/activity+json" || (mt == "application/ld+json" && params["profile"] == asProfile)
}

// escapeUser percent-encodes all but the unreserved characters (RFC 3986).
func escapeUser(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
