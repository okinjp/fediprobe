package discover

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Known entry states.
const (
	// StatusVector: spec/vectors covers the software (its own vector, or
	// an existing one reproduces what it answered). Never probed again.
	StatusVector = "vector"
	// StatusChecked: probed and no vector added (no supported API, or
	// unsupported and explained by NodeInfo). A candidate again once
	// CheckedAt is older than the recheck period, since software adds a
	// Mastodon API or similar later.
	StatusChecked = "checked"
)

// KnownEntry is one software in discover/known.json.
type KnownEntry struct {
	Name      string   `json:"name"`
	Status    string   `json:"status"`               // vector | checked
	Verdict   string   `json:"verdict,omitempty"`    // what fediprobe said: "mastodon / mastodon-oauth", "none", "undetermined" …
	CheckedAt string   `json:"checked_at,omitempty"` // YYYY-MM-DD; required for checked
	Aliases   []string `json:"aliases,omitempty"`    // other names of the same software
	Vectors   []string `json:"vectors,omitempty"`    // spec/vectors that cover it
	Note      string   `json:"note,omitempty"`
}

// Known is discover/known.json.
type Known struct {
	Entries []KnownEntry
}

// UnmarshalJSON reads {"names": [...]} where each item is an entry object
// or, in the old format, a bare name (read as status vector).
func (k *Known) UnmarshalJSON(b []byte) error {
	var raw struct {
		Names []json.RawMessage `json:"names"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	k.Entries = nil
	for i, m := range raw.Names {
		var e KnownEntry
		var s string
		if err := json.Unmarshal(m, &s); err == nil {
			e = KnownEntry{Name: s, Status: StatusVector}
		} else if err := json.Unmarshal(m, &e); err != nil {
			return fmt.Errorf("names[%d]: %w", i, err)
		}
		k.Entries = append(k.Entries, e)
	}
	return k.validate()
}

func (k *Known) validate() error {
	seen := map[string]string{}
	add := func(name, owner string) error {
		key := Key(name)
		if key == "" {
			return fmt.Errorf("%q: empty name", owner)
		}
		if o, ok := seen[key]; ok {
			return fmt.Errorf("%q: %q is also a name of %q", owner, name, o)
		}
		seen[key] = owner
		return nil
	}
	for _, e := range k.Entries {
		if err := add(e.Name, e.Name); err != nil {
			return err
		}
		for _, a := range e.Aliases {
			if err := add(a, e.Name); err != nil {
				return err
			}
		}
		switch e.Status {
		case StatusVector:
			if e.CheckedAt != "" {
				if _, err := time.Parse(time.DateOnly, e.CheckedAt); err != nil {
					return fmt.Errorf("%q: checked_at: %w", e.Name, err)
				}
			}
		case StatusChecked:
			if _, err := time.Parse(time.DateOnly, e.CheckedAt); err != nil {
				return fmt.Errorf("%q: checked needs checked_at (YYYY-MM-DD): %w", e.Name, err)
			}
		default:
			return fmt.Errorf("%q: status %q (want vector or checked)", e.Name, e.Status)
		}
	}
	return nil
}

// LoadKnown reads discover/known.json.
func LoadKnown(path string) (Known, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Known{}, err
	}
	var k Known
	if err := json.Unmarshal(b, &k); err != nil {
		return Known{}, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// Due says whether a checked entry is a candidate again at now: its
// checked_at (a date, read as 00:00 UTC) is recheck or more ago. A vector
// entry is never due; recheck <= 0 turns rechecking off.
func (e KnownEntry) Due(now time.Time, recheck time.Duration) bool {
	if e.Status != StatusChecked || recheck <= 0 {
		return false
	}
	t, err := time.Parse(time.DateOnly, e.CheckedAt)
	return err == nil && !now.Before(t.Add(recheck))
}

// Names splits the entries at now: known holds every name and alias that
// is not probed, due the names and aliases of the entries whose recheck
// period has passed (candidates again).
func (k Known) Names(now time.Time, recheck time.Duration) (known, due []string) {
	for _, e := range k.Entries {
		if e.Due(now, recheck) {
			due = append(due, e.Name)
			due = append(due, e.Aliases...)
			continue
		}
		known = append(known, e.Name)
		known = append(known, e.Aliases...)
	}
	return known, due
}
