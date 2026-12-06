package discover

import (
	"net"
	"strings"
)

// multiSuffixes are second-level public suffixes common among Fediverse
// hosts. A host under one keeps three labels as its registrable domain.
// This is an approximation of the Public Suffix List (no dependency); it
// only spreads the picked hosts over different operators.
var multiSuffixes = map[string]bool{}

func init() {
	for _, s := range strings.Fields(`
		co.jp ne.jp or.jp ac.jp ad.jp ed.jp go.jp gr.jp lg.jp
		co.uk org.uk me.uk ac.uk ltd.uk plc.uk net.uk
		com.au net.au org.au edu.au id.au
		co.nz net.nz org.nz
		com.br net.br org.br
		com.cn net.cn org.cn com.tw org.tw com.hk org.hk com.sg com.my
		co.kr or.kr co.in net.in org.in co.za org.za com.mx com.ar com.tr
		eu.org
		github.io gitlab.io netlify.app pages.dev vercel.app herokuapp.com fly.dev
		onrender.com glitch.me ddns.net duckdns.org nl.eu.org
	`) {
		multiSuffixes[s] = true
	}
}

// registrable is the host's registrable domain (approximate): the last two
// labels, or three under a known second-level suffix. IP addresses and
// single labels are themselves.
func registrable(host string) string {
	h := host
	if x, _, err := net.SplitHostPort(host); err == nil {
		h = x
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if net.ParseIP(h) != nil {
		return h
	}
	labels := strings.Split(h, ".")
	n := len(labels)
	if n <= 2 {
		return h
	}
	if multiSuffixes[labels[n-2]+"."+labels[n-1]] {
		return strings.Join(labels[n-3:], ".")
	}
	return strings.Join(labels[n-2:], ".")
}
