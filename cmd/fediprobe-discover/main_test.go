package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/okinjp/fediprobe/internal/discover"
)

// The rotation's targets come from the vector entries only, and the
// recorded version is read from the entry's own vector (empty when
// the vector is a shared one or the file is missing).
func TestVectorTargets(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "own.json"), []byte(
		`{"name":"own","expect":{"software":"own","version":"1.2.3","info":{"software":{"name":"own","version":"1.2.3"}}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shared.json"), []byte(
		`{"name":"shared","expect":{"software":"","version":""}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var k discover.Known
	if err := k.UnmarshalJSON([]byte(`{"names":[
		{"name":"own","status":"vector","verdict":"none","checked_at":"2026-11-01","vectors":["own"]},
		{"name":"borrowed","status":"vector","verdict":"misskey / miauth","checked_at":"2026-11-02","vectors":["shared"]},
		{"name":"gone","status":"vector","verdict":"none","checked_at":"2026-11-03","vectors":["missing"]},
		{"name":"plain","status":"checked","verdict":"none","checked_at":"2026-11-04"}
	]}`)); err != nil {
		t.Fatal(err)
	}
	got := vectorTargets(k, dir)
	if len(got) != 3 {
		t.Fatalf("targets %+v", got)
	}
	if got[0].Name != "own" || got[0].Version != "1.2.3" || got[0].Verdict != "none" {
		t.Errorf("own %+v", got[0])
	}
	if got[1].Version != "" || got[2].Version != "" {
		t.Errorf("shared/missing versions %+v", got)
	}
}

func TestSplitNames(t *testing.T) {
	for in, want := range map[string]string{
		"":                             "",
		"yojo-art":                     "yojo-art",
		" a, b ,,groundpolis-milkey ,": "a|b|groundpolis-milkey",
	} {
		if got := strings.Join(splitNames(in), "|"); got != want {
			t.Errorf("splitNames(%q) = %q, want %q", in, got, want)
		}
	}
}
