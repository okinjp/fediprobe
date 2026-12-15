package fediprobe

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// Features says whether the host offers what a client needs beyond the
// sign-in (spec section 7). Each value is Yes, No or Unknown. The emoji
// list itself is not kept, only whether there is one and where.
type Features struct {
	CustomEmoji         string `json:"custom_emoji"`
	CustomEmojiEndpoint string `json:"custom_emoji_endpoint,omitempty"` // "METHOD path"
	Search              string `json:"search"`                          // as seen without signing in
	// EmojiReaction is Yes when the host declares emoji reactions (or
	// speaks the Misskey API, where they are a plain feature), Unknown
	// when no declaration was found: no declaration does not mean no
	// support, so a known API never gets No here. No is only for a host
	// without a known API. EmojiReactionSources names where the
	// declaration was seen.
	EmojiReaction        string    `json:"emoji_reaction"`
	EmojiReactionSources []string  `json:"emoji_reaction_sources,omitempty"`
	CheckedAt            time.Time `json:"checked_at,omitzero"`
}

// Features asks s.Host for its features through s.API (two requests, plus
// /api/v1/instance for a Mastodon host that has declared emoji reactions
// nowhere yet; none for a host without a known API) and returns s with
// Features set. For a Mastodon host it reads /api/v2/instance, which also
// fills Info.MastodonVersion / Info.APIVersions and can raise
// MastodonStage (v1 to v2, metadata to api_versions). Emoji reaction
// declarations already in s.Info (NodeInfo metadata) are read without a
// request.
func (p *Prober) Features(ctx context.Context, s Server) (Server, error) {
	r := p.newRun(ctx, s.Host)
	f := &Features{CustomEmoji: No, Search: No, EmojiReaction: No, CheckedAt: r.now}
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
		f.EmojiReaction = Yes
		f.EmojiReactionSources = append([]string{"misskey_api"}, nodeInfoReactionSources(s.Info)...)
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
		f.EmojiReaction = Unknown
		f.EmojiReactionSources = nodeInfoReactionSources(s.Info)
		emoji(http.MethodGet, "/api/v1/custom_emojis")
		if !r.stopped {
			if v, v2 := r.v2Instance(); v == Yes {
				f.Search = v2.search
				f.EmojiReactionSources = append(f.EmojiReactionSources, v2.reaction...)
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
		// Some hosts declare emoji reactions only in /api/v1/instance
		// (their v2 instance is missing or silent). Ask it once, and only
		// while no declaration has been seen anywhere.
		if !r.stopped && len(f.EmojiReactionSources) == 0 {
			f.EmojiReactionSources = append(f.EmojiReactionSources, r.v1InstanceReaction()...)
		}
		if len(f.EmojiReactionSources) > 0 {
			f.EmojiReaction = Yes
		}
	}
	if r.refused {
		return s, ErrNonPublic
	}
	s.Features = f
	return s, nil
}

// Emoji reaction declarations a Mastodon-style instance document may carry,
// as source names under prefix ("instance_v1" / "instance_v2"). Shapes that
// do not match (a non-array, non-string elements, a non-object
// configuration value) are ignored, not read as declarations.
func instanceReactionSources(m map[string]any, prefix string) []string {
	var out []string
	if hasString(m["fedibird_capabilities"], "emoji_reaction") {
		out = append(out, prefix+":fedibird_capabilities")
	}
	if p, ok := m["pleroma"].(map[string]any); ok {
		feats := []any{}
		if md, ok := p["metadata"].(map[string]any); ok {
			feats = append(feats, listOf(md["features"])...)
		}
		feats = append(feats, listOf(p["features"])...)
		for _, want := range []string{"pleroma_emoji_reactions", "custom_emoji_reactions", "pleroma_custom_emoji_reactions"} {
			if hasString(feats, want) {
				out = append(out, prefix+":pleroma_features")
				break
			}
		}
	}
	if c, ok := m["configuration"].(map[string]any); ok {
		if _, ok := c["emoji_reactions"].(map[string]any); ok {
			out = append(out, prefix+":configuration_emoji_reactions")
		}
		// Glitch-style: configuration.reactions.max_reactions > 0.
		if r, ok := c["reactions"].(map[string]any); ok {
			if n, ok := r["max_reactions"].(float64); ok && n > 0 {
				out = append(out, prefix+":configuration_reactions")
			}
		}
	}
	return out
}

// nodeInfoReactionSources reads emoji reaction declarations from the
// NodeInfo metadata already in info (no request). The metadata is
// self-reported reference information; here it only ever adds a source,
// never a No.
func nodeInfoReactionSources(info *Info) []string {
	if info == nil || len(info.Metadata) == 0 {
		return nil
	}
	var md map[string]any
	if json.Unmarshal(info.Metadata, &md) != nil {
		return nil
	}
	var out []string
	for _, want := range []string{"emoji_reaction", "pleroma_emoji_reactions", "custom_emoji_reactions"} {
		if hasString(md["features"], want) {
			out = append(out, "nodeinfo_features:"+want)
		}
	}
	return out
}

// v1InstanceReaction: GET /api/v1/instance, read only for its emoji
// reaction declarations. Anything but a JSON object declares nothing.
func (r *probeRun) v1InstanceReaction() []string {
	res := r.req(http.MethodGet, "/api/v1/instance", reqOpts{})
	if res.out != "" || res.st != http.StatusOK {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(res.body, &m) != nil || m == nil {
		return nil
	}
	return instanceReactionSources(m, "instance_v1")
}

func listOf(v any) []any {
	l, _ := v.([]any)
	return l
}

func hasString(v any, want string) bool {
	for _, x := range listOf(v) {
		if s, ok := x.(string); ok && s == want {
			return true
		}
	}
	return false
}
