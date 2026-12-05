// Command fediprobe prints which API and sign-in method each Fediverse host
// offers, one JSON line per host.
//
//	fediprobe host...                     probe every host (NodeInfo included)
//	fediprobe -cache f.json host...       reuse fresh records, record new ones
//	fediprobe -cache f.json -stats        hosts per software name and API
//
// Hosts go one at a time.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"gitlab.com/okin-jp-group/fediprobe"
)

const userAgent = "fediprobe/0.1 (+https://gitlab.com/okin-jp-group/fediprobe)"

func main() {
	cache := flag.String("cache", "", "JSON file to keep the results in")
	stale := flag.Bool("stale", false, "with -cache: treat found records as wrong and probe again")
	stats := flag.Bool("stats", false, "with -cache: print hosts per software name and API")
	timeout := flag.Duration("timeout", 10*time.Second, "per-request timeout")
	flag.Parse()
	ctx := context.Background()
	enc := json.NewEncoder(os.Stdout)
	p := fediprobe.New(*timeout, userAgent)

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
			n[key{r.Caps.Software, r.Caps.API}]++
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
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: fediprobe [-cache file.json [-stale]] host... | fediprobe -cache file.json -stats")
		os.Exit(2)
	}
	var r *fediprobe.Resolver
	if *cache != "" {
		r = fediprobe.NewResolver(p, &fediprobe.FileStore{Path: *cache})
	}
	for _, in := range flag.Args() {
		var out any
		if r != nil {
			res, err := r.Resolve(ctx, in, *stale)
			if err != nil {
				fail(err)
			}
			out = res
		} else {
			host, err := fediprobe.NormalizeHost(in)
			if err != nil {
				fail(err)
			}
			out = p.Probe(ctx, host, fediprobe.Options{NodeInfo: true})
		}
		if err := enc.Encode(out); err != nil {
			fail(err)
		}
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "fediprobe:", err)
	os.Exit(1)
}
