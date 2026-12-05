package fediprobe

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Info is reference information, never decided on (spec section 13): what
// NodeInfo and /api/v2/instance said, when they were read anyway.
type Info struct {
	Software          *Software       `json:"software,omitempty"`
	Protocols         []string        `json:"protocols,omitempty"`
	OpenRegistrations *bool           `json:"open_registrations,omitempty"`
	Usage             *Usage          `json:"usage,omitempty"` // self-reported
	Metadata          json.RawMessage `json:"metadata,omitempty"`
	MastodonVersion   string          `json:"mastodon_version,omitempty"`
	APIVersions       map[string]int  `json:"api_versions,omitempty"`
	NodeInfoCheckedAt time.Time       `json:"nodeinfo_checked_at,omitzero"`
}

// Software is NodeInfo's software object.
type Software struct {
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	Repository string `json:"repository,omitempty"`
	Homepage   string `json:"homepage,omitempty"`
}

// Usage is NodeInfo's usage object (names as in NodeInfo).
type Usage struct {
	Users      *UsageUsers `json:"users,omitempty"`
	LocalPosts *int64      `json:"localPosts,omitempty"`
}

// UsageUsers is NodeInfo's usage.users.
type UsageUsers struct {
	Total       *int64 `json:"total,omitempty"`
	ActiveMonth *int64 `json:"activeMonth,omitempty"`
}

// nodeInfoPart is a copy holding only what NodeInfo gave.
func (i *Info) nodeInfoPart() Info {
	if i == nil {
		return Info{}
	}
	return Info{Software: i.Software, Protocols: i.Protocols, OpenRegistrations: i.OpenRegistrations,
		Usage: i.Usage, Metadata: i.Metadata, NodeInfoCheckedAt: i.NodeInfoCheckedAt}
}

func (i *Info) orNil() *Info {
	if i == nil || (i.Software == nil && i.Protocols == nil && i.OpenRegistrations == nil && i.Usage == nil &&
		i.Metadata == nil && i.MastodonVersion == "" && i.APIVersions == nil && i.NodeInfoCheckedAt.IsZero()) {
		return nil
	}
	return i
}

func (i *Info) software() (string, string) {
	if i == nil || i.Software == nil {
		return "", ""
	}
	return i.Software.Name, i.Software.Version
}

// NodeInfoCache keeps what a conditional NodeInfo request needs.
type NodeInfoCache struct {
	WellKnown Validators `json:"well_known,omitzero"`
	Href      string     `json:"href,omitempty"` // path?query of the document on the host
	Document  Validators `json:"document,omitzero"`
}

// Validators are one document's cache validators and times.
type Validators struct {
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	CheckedAt    time.Time `json:"checked_at,omitzero"`
	ExpiresAt    time.Time `json:"expires_at,omitzero"`
}

func (v Validators) conditional() map[string]string {
	h := map[string]string{}
	if v.ETag != "" {
		h["If-None-Match"] = v.ETag
	}
	if v.LastModified != "" {
		h["If-Modified-Since"] = v.LastModified
	}
	return h
}

func validators(h http.Header, now time.Time, ttl time.Duration, keep bool) Validators {
	v := Validators{CheckedAt: now, ExpiresAt: now.Add(ttl)}
	if keep {
		v.ETag, v.LastModified = clip(h.Get("ETag"), stringLimit), clip(h.Get("Last-Modified"), stringLimit)
	}
	return v
}

// due reports whether NodeInfo is to be checked again.
func (c NodeInfoCache) due(now time.Time) bool {
	if c.Href != "" {
		return !now.Before(c.Document.ExpiresAt)
	}
	return !now.Before(c.WellKnown.ExpiresAt)
}

// nodeInfo checks NodeInfo (spec section 4 and 14) into rec, conditionally
// when prev holds validators. It reports whether the software name or
// version changed from prev.
func (r *probeRun) nodeInfo(rec *Record, prev *Record, pol Policy) bool {
	c := rec.NodeInfo
	set := func(v string) {
		rec.Probes[ProbeNodeInfo] = v
		if v == Unknown && r.reason == "" {
			r.reason = r.lastReason
		}
	}
	backoff := func() bool {
		c.WellKnown.ExpiresAt = r.now.Add(pol.Undetermined)
		c.Document.ExpiresAt = r.now.Add(pol.Undetermined)
		rec.NodeInfo = c
		set(Unknown)
		return false
	}
	clear := func(out string) bool {
		info := Info{NodeInfoCheckedAt: r.now}
		if rec.Info != nil {
			info.MastodonVersion, info.APIVersions = rec.Info.MastodonVersion, rec.Info.APIVersions
		}
		rec.Info, rec.NodeInfo = &info, c
		set(out)
		return changed(prev, rec)
	}

	if c.Href == "" || !r.now.Before(c.WellKnown.ExpiresAt) {
		res := r.req(http.MethodGet, "/.well-known/nodeinfo", reqOpts{headers: c.WellKnown.conditional()})
		switch {
		case r.refused:
			return false
		case res.st == http.StatusNotModified && c.Href != "" && len(c.WellKnown.conditional()) > 0:
			c.WellKnown.CheckedAt = r.now
			c.WellKnown.ExpiresAt = r.now.Add(pol.WellKnownTTL(res.hdr.Get("Cache-Control")))
		case res.out == Unknown:
			return backoff()
		default:
			href, out := r.nodeInfoHref(res)
			c.WellKnown = validators(res.hdr, r.now, pol.WellKnownTTL(res.hdr.Get("Cache-Control")), href != "")
			if href != c.Href {
				c.Document = Validators{}
			}
			c.Href = href
			if href == "" {
				return clear(out)
			}
		}
	}
	res := r.req(http.MethodGet, c.Href, reqOpts{headers: c.Document.conditional()})
	switch {
	case r.refused:
		return false
	case res.st == http.StatusNotModified && len(c.Document.conditional()) > 0 && rec.Info != nil && rec.Info.Software != nil:
		c.Document.CheckedAt = r.now
		c.Document.ExpiresAt = r.now.Add(pol.DocumentTTL(res.hdr.Get("Cache-Control")))
		rec.Info.NodeInfoCheckedAt = r.now
		rec.NodeInfo = c
		set(Yes)
		return false
	case res.out == Unknown:
		return backoff()
	}
	info, ok := Info{}, false
	if res.out == "" && res.st == http.StatusOK {
		info, ok = parseNodeInfo(res.body)
	}
	c.Document = validators(res.hdr, r.now, pol.DocumentTTL(res.hdr.Get("Cache-Control")), ok)
	if !ok {
		return clear(No)
	}
	info.NodeInfoCheckedAt = r.now
	if rec.Info != nil {
		info.MastodonVersion, info.APIVersions = rec.Info.MastodonVersion, rec.Info.APIVersions
	}
	rec.Info, rec.NodeInfo = &info, c
	set(Yes)
	return changed(prev, rec)
}

// changed: the software name or version differs from a NodeInfo read before.
func changed(prev, rec *Record) bool {
	if prev == nil || prev.Info == nil || prev.Info.NodeInfoCheckedAt.IsZero() {
		return false
	}
	n0, v0 := prev.Info.software()
	n1, v1 := rec.Info.software()
	return n0 != n1 || v0 != v1
}

// nodeInfoHref picks the newest 2.x document from the well-known index:
// its path on the host, or "" with the outcome.
func (r *probeRun) nodeInfoHref(res response) (string, string) {
	var idx struct {
		Links []struct {
			Rel  any `json:"rel"`
			Href any `json:"href"`
		} `json:"links"`
	}
	if res.out != "" || res.st != http.StatusOK || json.Unmarshal(res.body, &idx) != nil {
		return "", No
	}
	best, bestRel := "", ""
	for _, l := range idx.Links {
		rel := str(l.Rel)
		if strings.HasPrefix(rel, "http://nodeinfo.diaspora.software/ns/schema/2.") && rel > bestRel {
			best, bestRel = str(l.Href), rel
		}
	}
	u, err := url.Parse(best)
	switch {
	case best == "" || err != nil:
		return "", No
	case !strings.EqualFold(u.Host, r.host):
		return "", OtherHost // only the host itself is asked
	}
	path := u.EscapedPath()
	if path == "" || path[0] != '/' {
		return "", No
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return path, ""
}

// parseNodeInfo reads a NodeInfo 2.x document; ok when software.name is there.
func parseNodeInfo(body []byte) (Info, bool) {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return Info{}, false
	}
	sw, _ := m["software"].(map[string]any)
	name := str(sw["name"])
	if name == "" {
		return Info{}, false
	}
	i := Info{Software: &Software{
		Name:       clip(name, stringLimit),
		Version:    clip(str(sw["version"]), stringLimit),
		Repository: clip(str(sw["repository"]), stringLimit),
		Homepage:   clip(str(sw["homepage"]), stringLimit),
	}}
	i.Protocols = strs(m["protocols"], arrayLimit)
	if b, ok := m["openRegistrations"].(bool); ok {
		i.OpenRegistrations = &b
	}
	if u, ok := m["usage"].(map[string]any); ok {
		var us Usage
		if users, ok := u["users"].(map[string]any); ok {
			uu := UsageUsers{Total: count(users["total"]), ActiveMonth: count(users["activeMonth"])}
			if uu.Total != nil || uu.ActiveMonth != nil {
				us.Users = &uu
			}
		}
		us.LocalPosts = count(u["localPosts"])
		if us.Users != nil || us.LocalPosts != nil {
			i.Usage = &us
		}
	}
	var raw struct {
		Metadata json.RawMessage `json:"metadata"`
	}
	if json.Unmarshal(body, &raw) == nil && len(raw.Metadata) > 0 && string(raw.Metadata) != "null" {
		var b bytes.Buffer
		if json.Compact(&b, raw.Metadata) == nil && b.Len() <= metadataLimit {
			i.Metadata = b.Bytes()
		}
	}
	return i, true
}

func count(v any) *int64 {
	n, ok := integer(v)
	if !ok || n < 0 {
		return nil
	}
	return &n
}

// maxAge reads Cache-Control: no-store / no-cache are 0.
func maxAge(cc string) (time.Duration, bool) {
	var d time.Duration
	found := false
	for _, part := range strings.Split(cc, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		switch {
		case p == "no-store" || p == "no-cache":
			return 0, true
		case strings.HasPrefix(p, "max-age="):
			if n, err := strconv.ParseInt(strings.Trim(p[8:], `"`), 10, 64); err == nil && n >= 0 {
				d, found = time.Duration(min(n, 1<<31))*time.Second, true
			}
		}
	}
	return d, found
}

func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
