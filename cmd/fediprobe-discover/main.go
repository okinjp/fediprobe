// Command fediprobe-discover looks for Fediverse software fediprobe has not
// been checked against: it collects software names from FediDB and a
// Misskey server's federation list, drops the names in discover/known.json
// (a "checked" name comes back after -recheck),
// probes up to three hosts of each unknown name and writes report.json,
// report.md, summary.md, state.json and draft test vectors
// (vectors-draft/) to -out.
//
// With -state it reads the previous run's queue state (metadata only:
// name keys, classes, times, verdict classes, counts) and defers names
// that were already probed but not registered in known.json yet, names
// without a candidate host, and undetermined names, each for its own
// period, so the queue advances even when adoption lags. The new state
// is written to -out/state.json (and -state-out when given) for the
// next run; in CI it is committed to a dedicated discover-state
// branch. A missing state file is a first run, and an unreadable one
// falls back to running without deferral, with the reason in the
// report.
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
	"strings"
	"syscall"
	"time"

	"github.com/okinjp/fediprobe/internal/discover"
)

func main() {
	out := flag.String("out", "discover-out", "directory for report.json, report.md, summary.md, state.json and vectors-draft/")
	known := flag.String("known", "discover/known.json", "known software names")
	recheck := flag.Duration("recheck", 180*24*time.Hour, "a checked (no vector) known name is a candidate again this long after its checked_at (0: never)")
	fedidb := flag.String("fedidb", "https://api.fedidb.org", "FediDB API base; empty to skip")
	misskey := flag.String("misskey", "", "Misskey server whose /api/federation/instances is read; empty to skip")
	misskeyPages := flag.Int("misskey-pages", 0, "pages of 100 instances to read at most (0: all)")
	maxHosts := flag.Int("max-hosts", 30, "hosts to probe in total at most")
	perName := flag.Int("per-name", 3, "hosts to probe per unknown name at most (different registrable domains)")
	recent := flag.Duration("recent", 30*24*time.Hour, "only hosts a source saw this recently (0: any)")
	interval := flag.Duration("interval", time.Second, "minimum time between two requests (whole run)")
	timeout := flag.Duration("timeout", 10*time.Second, "per-request timeout")
	bodyLimit := flag.Int("body-limit", 64<<10, "bytes of each response body kept in a draft")
	namesFlag := flag.String("names", "", "comma-separated software names: probe only these, known or not (empty: every unknown name)")
	alsoMastodon := flag.Bool("also-mastodon", false, "also probe the Mastodon API of a Misskey host whose sign-in is found (Server.Secondary)")
	statePath := flag.String("state", "", "previous run's queue state file (missing file: first run; empty: no state)")
	stateOut := flag.String("state-out", "", "also write the new queue state here (default: only <out>/state.json)")
	// Deferral defaults are the redesign's starting values, to be
	// adjusted from the first CI runs' data. A negative duration
	// disables deferral for that class.
	deferProbed := flag.Duration("defer-probed", discover.DefaultDeferProbed, "defer a probed but unregistered name this long (negative: never defer)")
	deferPartial := flag.Duration("defer-partial", discover.DefaultDeferPartial, "defer a partly probed name this long (negative: never defer)")
	deferUndetermined := flag.Duration("defer-undetermined", discover.DefaultDeferUndetermined, "retry an all-undetermined name after this long (negative: never defer)")
	deferNoCandidate := flag.Duration("defer-no-candidate", discover.DefaultDeferNoCandidate, "defer a name without a candidate host this long (negative: never defer)")
	flag.Parse()
	if flag.NArg() != 0 || *interval < time.Second {
		fmt.Fprintln(os.Stderr, "usage: fediprobe-discover [-out dir] [-known file] [-recheck d] [-fedidb url] [-misskey url] [-misskey-pages n] [-max-hosts n] [-per-name n] [-recent d] [-interval d>=1s] [-timeout d] [-body-limit n] [-names a,b,c] [-also-mastodon] [-state file] [-state-out file] [-defer-probed d] [-defer-partial d] [-defer-undetermined d] [-defer-no-candidate d]")
		os.Exit(2)
	}
	k, err := discover.LoadKnown(*known)
	if err != nil {
		fail(err)
	}
	names, due := k.Names(time.Now(), *recheck)
	only := splitNames(*namesFlag)
	if len(only) > 0 {
		due = nil // a named run probes the names given, nothing is rechecked
	}
	var state *discover.State
	stateError := ""
	if *statePath != "" {
		s, found, err := discover.LoadState(*statePath)
		switch {
		case err != nil:
			// A broken state must not block discovery: run without
			// deferral and say so in the report.
			stateError = err.Error()
			fmt.Fprintln(os.Stderr, "fediprobe-discover: state not read, running without deferral:", err)
		case !found:
			fmt.Fprintln(os.Stderr, "fediprobe-discover: no state file yet, first run:", *statePath)
		default:
			state = &s
		}
	}
	// SIGTERM as well as SIGINT: a CI timeout sends SIGTERM, and the
	// report of what was done so far is still worth writing.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	start := time.Now()
	r := discover.Run(ctx, discover.Config{
		FediDB: *fedidb, Misskey: *misskey, MisskeyPages: *misskeyPages, Known: names, Recheck: due,
		MaxHosts: *maxHosts, PerName: *perName, Recent: *recent, Interval: *interval,
		Timeout: *timeout, BodyLimit: *bodyLimit, Names: only, AlsoMastodon: *alsoMastodon,
		State: state, StateError: stateError,
		DeferProbed: *deferProbed, DeferPartial: *deferPartial,
		DeferUndetermined: *deferUndetermined, DeferNoCandidate: *deferNoCandidate,
	})
	if err := discover.Write(*out, r); err != nil {
		fail(err)
	}
	if *stateOut != "" {
		if err := os.WriteFile(*stateOut, r.State.Bytes(), 0o644); err != nil {
			fail(err)
		}
	}
	fmt.Fprintf(os.Stderr, "fediprobe-discover: %d names, %d unknown, %d scanned, %d hosts probed, %d errors, %s → %s\n",
		r.Report.Names, len(r.Report.Unknown), r.Report.Scanned, r.Report.Probed, len(r.Report.Errors), time.Since(start).Round(time.Second), *out)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "fediprobe-discover:", err)
	os.Exit(1)
}

// splitNames splits -names at commas, dropping blanks.
func splitNames(s string) []string {
	var out []string
	for _, n := range strings.Split(s, ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}
