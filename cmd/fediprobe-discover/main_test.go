package main

import (
	"strings"
	"testing"
)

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
