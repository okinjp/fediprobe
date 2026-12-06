package fediprobe

import (
	"fmt"
	"net/url"
	"strings"
)

// Input is a user-typed Fediverse identifier interpreted by ParseInput:
// a bare host, an acct (@user@host), a profile URL, or any other URL on
// a server. It is the optional front door to Resolve, whose own input
// stays host-only (spec/SPEC.md section 1); ParseInput only interprets
// the string, it never looks anything up.
type Input struct {
	Host     string // normalized host[:port] (lower-case)
	Username string // as typed, when the input names one; else ""
	Kind     string // "host" | "acct" | "profile-url" | "url"
	Scheme   string // "https" | "http" | "" when the input had none
}

// ParseInput interprets s as a host, an acct, or a URL (with or without
// a scheme) and extracts the server host and, when present, the username.
// A profile URL of a remote account (https://host/@user@remote) yields
// the remote host, where the account actually lives. http input is not
// rejected: Scheme reports it and the caller decides whether to accept
// it. Userinfo URLs, a bare @user, and non-http(s) schemes are errors.
func ParseInput(s string) (Input, error) {
	t := strings.TrimSpace(s)
	if t == "" || strings.ContainsAny(t, " \t\r\n\x00\x7f") {
		return Input{}, fmt.Errorf("fediprobe: not an input: %q", s)
	}
	switch {
	case strings.Contains(t, "://") || strings.Contains(t, "/"):
		return parseURLInput(t, s)
	case strings.Contains(t, "@"):
		return parseAcctInput(t, s)
	default:
		host, err := NormalizeHost(t)
		if err != nil {
			return Input{}, err
		}
		return Input{Host: host, Kind: "host"}, nil
	}
}

func parseAcctInput(t, orig string) (Input, error) {
	rest := strings.TrimPrefix(t, "@")
	i := strings.LastIndex(rest, "@")
	if i <= 0 {
		return Input{}, fmt.Errorf("fediprobe: not an acct: %q", orig)
	}
	user, hostPart := rest[:i], rest[i+1:]
	if !validUsername(user) {
		return Input{}, fmt.Errorf("fediprobe: not an acct: %q", orig)
	}
	host, err := NormalizeHost(hostPart)
	if err != nil {
		return Input{}, err
	}
	return Input{Host: host, Username: user, Kind: "acct"}, nil
}

func parseURLInput(t, orig string) (Input, error) {
	scheme := ""
	raw := t
	if i := strings.Index(t, "://"); i >= 0 {
		scheme = strings.ToLower(t[:i])
		if scheme != "https" && scheme != "http" {
			return Input{}, fmt.Errorf("fediprobe: not an input: %q", orig)
		}
	} else {
		raw = "https://" + t
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return Input{}, fmt.Errorf("fediprobe: not an input: %q", orig)
	}
	host, err := canonicalHost(u.Host)
	if err != nil {
		return Input{}, fmt.Errorf("fediprobe: not an input: %q", orig)
	}
	in := Input{Host: host, Kind: "url", Scheme: scheme}
	trimmed := strings.Trim(u.EscapedPath(), "/")
	if trimmed == "" {
		return in, nil
	}
	parts := strings.Split(trimmed, "/")
	segs := make([]string, len(parts))
	for i, p := range parts {
		seg, err := url.PathUnescape(p)
		if err != nil {
			return Input{}, fmt.Errorf("fediprobe: not an input: %q", orig)
		}
		segs[i] = seg
	}
	profile := func(user string, exact int) (Input, error) {
		if !validUsername(user) {
			return Input{}, fmt.Errorf("fediprobe: not an input: %q", orig)
		}
		in.Username = user
		if len(segs) == exact {
			in.Kind = "profile-url"
		}
		return in, nil
	}
	switch {
	case strings.HasPrefix(segs[0], "@"):
		rest := segs[0][1:]
		if i := strings.LastIndex(rest, "@"); i >= 0 {
			host, err := NormalizeHost(rest[i+1:])
			if err != nil {
				return Input{}, err
			}
			in.Host = host
			return profile(rest[:i], 1)
		}
		return profile(rest, 1)
	case (segs[0] == "users" || segs[0] == "profile" || segs[0] == "u") && len(segs) >= 2:
		return profile(segs[1], 2)
	default:
		return in, nil
	}
}

// validUsername is deliberately loose: no existence or per-implementation
// charset check, just a single non-empty name without @ or separators.
func validUsername(u string) bool {
	return u != "" && u != "." && u != ".." && !strings.ContainsAny(u, "@/\\: \t\r\n\x00\x7f")
}
