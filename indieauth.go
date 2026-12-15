package fediprobe

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// IndieAuth (spec section 4): the home page's head names the
// authorization server, either through an indieauth-metadata document or
// through rel=authorization_endpoint and rel=token_endpoint. HTTP Link
// headers come before the HTML.

var (
	linkTag    = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	htmlAttr   = regexp.MustCompile("(?s)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'=<>`]+))")
	linkHeader = regexp.MustCompile(`<([^>]*)>((?:\s*;\s*[^;,]*)*)`)
	linkRel    = regexp.MustCompile(`(?i)(?:^|;)\s*rel\s*=\s*(?:"([^"]*)"|([^\s;,]+))`)
)

const (
	relMetadata = "indieauth-metadata"
	relAuth     = "authorization_endpoint"
	relToken    = "token_endpoint"
)

func (r *probeRun) indieAuth() (string, *OAuthServer) {
	res := r.req(http.MethodGet, "/", reqOpts{accept: "text/html, application/xhtml+xml", limit: homeLimit, raw: true})
	if res.out != "" {
		return res.out, nil
	}
	if res.st == http.StatusUnauthorized || res.st == http.StatusForbidden {
		r.lastReason = ReasonBlocked
		return Unknown, nil
	}
	if res.st < 200 || res.st >= 300 {
		return No, nil
	}
	rels := map[string]string{}
	add := func(rel, href string) {
		for _, x := range strings.Fields(strings.ToLower(rel)) {
			if _, ok := rels[x]; !ok && href != "" {
				rels[x] = r.absolute(href)
			}
		}
	}
	for _, h := range res.hdr.Values("Link") {
		for _, m := range linkHeader.FindAllStringSubmatch(h, -1) {
			if p := linkRel.FindStringSubmatch(m[2]); p != nil {
				add(p[1]+p[2], strings.TrimSpace(m[1]))
			}
		}
	}
	if mt := mediaType(res.hdr.Get("Content-Type")); mt == "text/html" || mt == "application/xhtml+xml" {
		for _, tag := range linkTag.FindAllString(string(res.body), -1) {
			var rel, href string
			for _, a := range htmlAttr.FindAllStringSubmatch(tag[5:], -1) {
				v := html.UnescapeString(a[2] + a[3] + a[4])
				switch strings.ToLower(a[1]) {
				case "rel":
					rel = v
				case "href":
					href = strings.TrimSpace(v)
				}
			}
			add(rel, href)
		}
	}
	// The metadata document, when it is an https URL: on the host itself
	// through req, on another host fetched once under the same limits. An
	// http one is not fetched. Another host that has non-public addresses
	// only is like no metadata: the rels below are used.
	if m := rels[relMetadata]; isHTTPS(m) {
		if v, o, refused := r.indieAuthMeta(m); !refused {
			return v, o
		}
	}
	a, t := rels[relAuth], rels[relToken]
	if !isHTTPS(a) || !isHTTPS(t) {
		return No, nil // missing, or not https
	}
	return Yes, &OAuthServer{Source: SourceLink, AuthorizationEndpoint: a, TokenEndpoint: t}
}

// indieAuthMeta reads the IndieAuth metadata document at m (an https URL).
// refused: m is on another host that has non-public addresses only.
func (r *probeRun) indieAuthMeta(m string) (string, *OAuthServer, bool) {
	var res response
	if r.sameHost(m) {
		u, _ := url.Parse(m)
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		if u.RawQuery != "" {
			path += "?" + u.RawQuery
		}
		res = r.req(http.MethodGet, path, reqOpts{})
	} else {
		u, _ := url.Parse(m)
		u.Fragment, u.RawFragment = "", ""
		res = r.reqOther(http.MethodGet, u.String(), reqOpts{})
		if res.refused {
			return "", nil, true
		}
	}
	if res.out != "" {
		return res.out, nil, false
	}
	var raw struct {
		Auth    any `json:"authorization_endpoint"`
		Token   any `json:"token_endpoint"`
		Revoke  any `json:"revocation_endpoint"`
		Methods any `json:"code_challenge_methods_supported"`
		Scopes  any `json:"scopes_supported"`
	}
	if res.st != http.StatusOK || json.Unmarshal(res.body, &raw) != nil || !isHTTPS(str(raw.Auth)) || !isHTTPS(str(raw.Token)) {
		return No, nil, false // also endpoints that are missing or not https
	}
	o := &OAuthServer{Source: SourceMetadata, AuthorizationEndpoint: str(raw.Auth), TokenEndpoint: str(raw.Token), Scopes: strs(raw.Scopes, scopesLimit)}
	if isHTTPS(str(raw.Revoke)) {
		o.RevocationEndpoint = str(raw.Revoke)
	}
	for _, x := range strs(raw.Methods, 0) {
		if x == "S256" {
			o.PKCES256 = true
		}
	}
	return Yes, o, false
}

// absolute resolves href against https://host/.
func (r *probeRun) absolute(href string) string {
	base := &url.URL{Scheme: "https", Host: r.host, Path: "/"}
	u, err := base.Parse(href)
	if err != nil {
		return ""
	}
	return u.String()
}
