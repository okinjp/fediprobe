// Command fediprobe-discover looks for Fediverse software fediprobe has not
// been checked against: it collects software names from FediDB and a
// Misskey server's federation list, drops the names in discover/known.json,
// probes up to three hosts of each unknown name and writes report.json,
// report.md and draft test vectors (vectors-draft/) to -out.
//
// One request at a time, at most one a second over the whole run. It is a
// feedback loop outside the fediprobe core; drafts are adopted by hand.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"time"

	"gitlab.com/okin-jp-group/fediprobe/internal/discover"
)

func main() {
	out := flag.String("out", "discover-out", "directory for report.json, report.md and vectors-draft/")
	known := flag.String("known", "discover/known.json", "known software names")
	fedidb := flag.String("fedidb", "https://api.fedidb.org", "FediDB API base; empty to skip")
	misskey := flag.String("misskey", "https://mi.okin-jp.net", "Misskey server whose /api/federation/instances is read; empty to skip")
	misskeyPages := flag.Int("misskey-pages", 0, "pages of 100 instances to read at most (0: all)")
	maxHosts := flag.Int("max-hosts", 30, "hosts to probe in total at most")
	perName := flag.Int("per-name", 3, "hosts to probe per unknown name at most (different registrable domains)")
	recent := flag.Duration("recent", 30*24*time.Hour, "only hosts a source saw this recently (0: any)")
	interval := flag.Duration("interval", time.Second, "minimum time between two requests (whole run)")
	timeout := flag.Duration("timeout", 10*time.Second, "per-request timeout")
	bodyLimit := flag.Int("body-limit", 64<<10, "bytes of each response body kept in a draft")
	flag.Parse()
	if flag.NArg() != 0 || *interval < time.Second {
		fmt.Fprintln(os.Stderr, "usage: fediprobe-discover [-out dir] [-known file] [-fedidb url] [-misskey url] [-misskey-pages n] [-max-hosts n] [-per-name n] [-recent d] [-interval d>=1s] [-timeout d] [-body-limit n]")
		os.Exit(2)
	}
	names, err := discover.LoadKnown(*known)
	if err != nil {
		fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	start := time.Now()
	r := discover.Run(ctx, discover.Config{
		FediDB: *fedidb, Misskey: *misskey, MisskeyPages: *misskeyPages, Known: names,
		MaxHosts: *maxHosts, PerName: *perName, Recent: *recent, Interval: *interval,
		Timeout: *timeout, BodyLimit: *bodyLimit,
	})
	if err := discover.Write(*out, r); err != nil {
		fail(err)
	}
	fmt.Fprintf(os.Stderr, "fediprobe-discover: %d names, %d unknown, %d hosts probed, %d errors, %s → %s\n",
		r.Report.Names, len(r.Report.Unknown), r.Report.Probed, len(r.Report.Errors), time.Since(start).Round(time.Second), *out)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "fediprobe-discover:", err)
	os.Exit(1)
}
