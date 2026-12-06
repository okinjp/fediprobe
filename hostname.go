package fediprobe

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// canonicalHost makes one cache key per server (spec/SPEC.md section 1):
// lower case, no trailing dot, no :443, and non-ASCII labels as Punycode
// (RFC 3492, "xn--"). No UTS 46 mapping or Unicode normalization: the same
// simple algorithm runs in every implementation so the keys agree.
// hostport is what url.URL.Host holds: host, host:port or [v6]:port.
func canonicalHost(hostport string) (string, error) {
	host, port := hostport, ""
	if strings.HasPrefix(hostport, "[") {
		i := strings.Index(hostport, "]")
		if i < 0 {
			return "", errors.New("bad host")
		}
		host, port = hostport[:i+1], strings.TrimPrefix(hostport[i+1:], ":")
		if port == "443" {
			port = ""
		}
		host = strings.ToLower(host)
	} else {
		if i := strings.LastIndex(hostport, ":"); i >= 0 {
			host, port = hostport[:i], hostport[i+1:]
		}
		if port == "443" {
			port = ""
		}
		host = strings.TrimSuffix(host, ".")
		if host == "" {
			return "", errors.New("bad host")
		}
		labels := strings.Split(host, ".")
		for i, l := range labels {
			l = strings.ToLower(l)
			if l == "" {
				return "", errors.New("empty label")
			}
			if !isASCII(l) {
				p, err := punycode(l)
				if err != nil {
					return "", err
				}
				l = "xn--" + p
			}
			if len(l) > 63 || strings.ContainsAny(l, " \t\r\n\x00\x7f/\\@:?#%[]") {
				return "", errors.New("bad label")
			}
			labels[i] = l
		}
		host = strings.Join(labels, ".")
	}
	if port != "" {
		return host + ":" + port, nil
	}
	return host, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// punycode encodes one label (RFC 3492 section 6.3).
func punycode(label string) (string, error) {
	const (
		base, tMin, tMax, skew, damp = 36, 1, 26, 38, 700
		initialBias, initialN        = 72, 128
	)
	var out []byte
	runes := []rune(label)
	for _, r := range runes {
		if r < 0x80 {
			out = append(out, byte(r))
		} else if !unicode.IsPrint(r) {
			return "", errors.New("bad rune")
		}
	}
	b := len(out)
	h := b
	if b > 0 {
		out = append(out, '-')
	}
	n, delta, bias := rune(initialN), 0, initialBias
	digit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + d - 26)
	}
	adapt := func(delta, numPoints int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > ((base-tMin)*tMax)/2 {
			delta /= base - tMin
			k += base
		}
		return k + (base-tMin+1)*delta/(delta+skew)
	}
	for h < len(runes) {
		m := rune(0x7fffffff)
		for _, r := range runes {
			if r >= n && r < m {
				m = r
			}
		}
		delta += int(m-n) * (h + 1)
		n = m
		for _, r := range runes {
			if r < n {
				delta++
			}
			if r == n {
				q := delta
				for k := base; ; k += base {
					t := k - bias
					if t < tMin {
						t = tMin
					} else if t > tMax {
						t = tMax
					}
					if q < t {
						break
					}
					out = append(out, digit(t+(q-t)%(base-t)))
					q = (q - t) / (base - t)
				}
				out = append(out, digit(q))
				bias = adapt(delta, h+1, h == b)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return string(out), nil
}
