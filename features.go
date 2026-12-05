package fediprobe

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// Features says whether the host offers what a client needs beyond the
// sign-in (spec section 13). Each value is Yes, No or Unknown. The emoji
// list itself is not kept, only whether there is one and where.
type Features struct {
	CustomEmoji         string    `json:"custom_emoji"`
	CustomEmojiEndpoint string    `json:"custom_emoji_endpoint,omitempty"` // "METHOD path"
	Search              string    `json:"search"`                          // as seen without signing in
	CheckedAt           time.Time `json:"checked_at,omitzero"`
}

// Features asks s.Host for its features through s.API (two requests; none
// for a host without a known API) and returns s with Features set. For a
// Mastodon host it reads /api/v2/instance, which also fills
// Info.MastodonVersion / Info.APIVersions and can raise MastodonStage (v1
// to v2, metadata to api_versions).
func (p *Prober) Features(ctx context.Context, s Server) (Server, error) {
	r := p.newRun(ctx, s.Host)
	f := &Features{CustomEmoji: No, Search: No, CheckedAt: r.now}
	emoji := func(method, path string) {
		res := r.req(method, path, reqOpts{body: map[bool]string{true: "{}"}[method == http.MethodPost], limit: -1})
		switch {
		case res.out == Unknown:
			f.CustomEmoji = Unknown
		case res.out == "" && res.st == http.StatusOK:
			f.CustomEmoji, f.CustomEmojiEndpoint = Yes, method+" "+path
		}
	}
	switch s.API {
	case APIMisskey:
		f.Search = Unknown
		emoji(http.MethodPost, "/api/emojis")
		if !r.stopped {
			res := r.req(http.MethodPost, "/api/meta", reqOpts{body: "{}"})
			var m struct {
				Policies map[string]any `json:"policies"`
			}
			if res.out == "" && res.st == http.StatusOK && json.Unmarshal(res.body, &m) == nil {
				if b, ok := m.Policies["canSearchNotes"].(bool); ok {
					f.Search = map[bool]string{true: Yes, false: No}[b]
				}
			}
		}
	case APIMastodon:
		f.Search = Unknown
		emoji(http.MethodGet, "/api/v1/custom_emojis")
		if !r.stopped {
			if v, v2 := r.v2Instance(); v == Yes {
				f.Search = v2.search
				var info Info
				if s.Info != nil {
					info = *s.Info
				}
				s.Info = v2.addTo(&info).orNil()
				if v2.apiVersion > 0 {
					s.MastodonAPIVersion = v2.apiVersion
				}
				switch {
				case s.MastodonStage == StageV1:
					s.MastodonStage = StageV2
				case s.MastodonStage == StageMetadata && v2.apiVersion > 0:
					s.MastodonStage = StageAPIVersions
				}
			}
		}
	}
	if r.refused {
		return s, ErrNonPublic
	}
	s.Features = f
	return s, nil
}
