package fediprobe

import "testing"

func TestParseInput(t *testing.T) {
	var spec struct {
		Cases map[string]*struct {
			Host     string `json:"host"`
			Username string `json:"username"`
			Kind     string `json:"kind"`
			Scheme   string `json:"scheme"`
		}
	}
	readSpec(t, "spec/inputs.json", &spec)
	for in, want := range spec.Cases {
		got, err := ParseInput(in)
		switch {
		case want == nil && err == nil:
			t.Errorf("%q: got %+v, want error", in, got)
		case want != nil && err != nil:
			t.Errorf("%q: error %v, want %+v", in, err, *want)
		case want != nil && (got.Host != want.Host || got.Username != want.Username ||
			got.Kind != want.Kind || got.Scheme != want.Scheme):
			t.Errorf("%q: got %+v, want %+v", in, got, *want)
		}
	}
}
