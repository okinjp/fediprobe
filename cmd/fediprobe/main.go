// Command fediprobe prints which API and sign-in method each Fediverse host
// offers, one JSON line per host (the Server shape of spec/SPEC.md).
//
//	fediprobe host...                         probe every host (NodeInfo included)
//	fediprobe -cache f.json host...           reuse fresh records, record new ones
//	fediprobe -cache f.json -invalidate why host  report the record wrong, then resolve
//	fediprobe -features host...               also ask for the features
//	fediprobe -also-mastodon host...          also probe the Mastodon side of Misskey hosts
//	fediprobe -no-indieauth host...           skip the IndieAuth home page check
//	fediprobe -allow-private host...          connect to non-public addresses too
//	fediprobe -cache f.json -stats            hosts per software name and API
//
// Hosts go one at a time.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/okinjp/fediprobe"
)

const userAgent = "fediprobe/0.2 (+https://github.com/okinjp/fediprobe)"

func main() {
	cache := flag.String("cache", "", "JSON file to keep the results in (store schema 1)")
	invalidate := flag.String("invalidate", "", "with -cache: report the records wrong for this reason before resolving")
	features := flag.Bool("features", false, "also ask for custom emoji, search and emoji reaction declarations")
	alsoMastodon := flag.Bool("also-mastodon", false, "also probe the Mastodon API of Misskey hosts with a sign-in (secondary)")
	noIndieAuth := flag.Bool("no-indieauth", false, "skip the IndieAuth home page check of hosts answering neither API")
	allowPrivate := flag.Bool("allow-private", false, "connect to loopback, private and other non-public addresses too")
	stats := flag.Bool("stats", false, "with -cache: print hosts per software name and API")
	timeout := flag.Duration("timeout", 10*time.Second, "per-request timeout")
	flag.Parse()
	ctx := context.Background()
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	p := fediprobe.New(*timeout, userAgent)
	p.AllowPrivate = *allowPrivate

	if *stats {
		if *cache == "" {
			fail(fmt.Errorf("-stats needs -cache"))
		}
		l, err := (&fediprobe.FileStore{Path: *cache}).List(ctx)
		if err != nil {
			fail(err)
		}
		type key struct{ Software, API string }
		n := map[key]int{}
		for _, r := range l {
			sw := ""
			if r.Info != nil && r.Info.Software != nil {
				sw = r.Info.Software.Name
			}
			n[key{sw, r.API}]++
		}
		keys := make([]key, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if n[keys[i]] != n[keys[j]] {
				return n[keys[i]] > n[keys[j]]
			}
			return keys[i].Software+keys[i].API < keys[j].Software+keys[j].API
		})
		for _, k := range keys {
			enc.Encode(map[string]any{"software": k.Software, "api": k.API, "hosts": n[k]})
		}
		return
	}
	if flag.NArg() == 0 || (*invalidate != "" && *cache == "") {
		fmt.Fprintln(os.Stderr, "usage: fediprobe [-cache file.json [-invalidate reason]] [-features] [-also-mastodon] [-no-indieauth] [-allow-private] host... | fediprobe -cache file.json -stats")
		os.Exit(2)
	}
	var r *fediprobe.Resolver
	if *cache != "" {
		r = fediprobe.NewResolver(p, &fediprobe.FileStore{Path: *cache})
		r.AlsoMastodon = *alsoMastodon
		r.NoIndieAuth = *noIndieAuth
	}
	status := 0
	for _, in := range flag.Args() {
		s, err := resolve(ctx, p, r, in, *invalidate, *features, *alsoMastodon, *noIndieAuth)
		switch {
		case errors.Is(err, fediprobe.ErrNonPublic):
			enc.Encode(map[string]string{"input": in, "error": "non_public"})
			status = 1
			continue
		case err != nil:
			fail(err)
		}
		if err := enc.Encode(s); err != nil {
			fail(err)
		}
	}
	os.Exit(status)
}

func resolve(ctx context.Context, p *fediprobe.Prober, r *fediprobe.Resolver, in, invalidate string, features, alsoMastodon, noIndieAuth bool) (fediprobe.Server, error) {
	if r != nil {
		if invalidate != "" {
			if err := r.Invalidate(ctx, in, invalidate); err != nil {
				return fediprobe.Server{}, err
			}
		}
		if features {
			return r.Features(ctx, in)
		}
		return r.Resolve(ctx, in)
	}
	host, err := fediprobe.NormalizeHost(in)
	if err != nil {
		return fediprobe.Server{}, err
	}
	s, err := p.Probe(ctx, host, fediprobe.Options{NodeInfo: true, AlsoMastodon: alsoMastodon, NoIndieAuth: noIndieAuth})
	if err == nil && features {
		s, err = p.Features(ctx, s)
	}
	return s, err
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "fediprobe:", err)
	os.Exit(1)
}
