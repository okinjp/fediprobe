package discover

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// unprobedListed is how many unprobed unknown names report.md lists.
const unprobedListed = 100

// Write puts report.json, report.md and vectors-draft/ in dir.
func Write(dir string, r Result) error {
	if err := os.MkdirAll(filepath.Join(dir, "vectors-draft"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "report.json"), marshal(r.Report), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "report.md"), []byte(Markdown(r.Report)), 0o644); err != nil {
		return err
	}
	names := make([]string, 0, len(r.Drafts))
	for n := range r.Drafts {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, "vectors-draft", n), r.Drafts[n], 0o644); err != nil {
			return err
		}
	}
	return nil
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	if s == "" {
		return "—"
	}
	return s
}

// verdict is one line of the probe result.
func verdict(h Host) string {
	if h.Error != "" {
		return "エラー: " + h.Error
	}
	s := h.Server
	if s.Status == "undetermined" {
		return "未判定(" + s.Reason + ")"
	}
	v := s.API
	if v == "" {
		v = "なし"
	}
	if p := s.Preferred(); p != "" {
		v += " / " + p
	}
	if s.MastodonStage != "" {
		v += "(" + s.MastodonStage + ")"
	}
	if s.RedirectTo != "" {
		v += " → " + s.RedirectTo
	}
	if x := s.Secondary; x != nil {
		v += "、secondary " + x.API
		if len(x.SignIn) > 0 {
			v += " / " + strings.Join(x.SignIn, ",")
		}
		if x.MastodonStage != "" {
			v += "(" + x.MastodonStage + ")"
		}
	}
	return v
}

// nameCell is the names of u, marked when it is a recheck.
func nameCell(u UnknownName) string {
	s := strings.Join(u.Names, ", ")
	if u.Recheck {
		s += "(再確認)"
	}
	return s
}

// Markdown is report.md.
func Markdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# fediprobe-discover %s\n\n", r.GeneratedAt)
	fmt.Fprintf(&b, "- FediDB: %d 実装", r.Sources.FediDB.Software)
	if r.Sources.FediDB.URL == "" {
		b.WriteString("(使わない)")
	}
	if r.Sources.FediDB.Error != "" {
		fmt.Fprintf(&b, "、エラー: %s", r.Sources.FediDB.Error)
	}
	fmt.Fprintf(&b, "\n- Misskey(%s): %d インスタンス(%d ページ", cell(r.Sources.Misskey.URL), r.Sources.Misskey.Instances, r.Sources.Misskey.Pages)
	if r.Sources.Misskey.Partial {
		b.WriteString("、上限で打ち切り")
	}
	b.WriteString(")")
	if r.Sources.Misskey.Error != "" {
		fmt.Fprintf(&b, "、エラー: %s", r.Sources.Misskey.Error)
	}
	unprobed := 0
	for _, u := range r.Unknown {
		if len(u.Hosts) == 0 {
			unprobed++
		}
	}
	fmt.Fprintf(&b, "\n- 実装名 %d(既知の名前・別名 %d 件と照合)、未知 %d、probe したホスト %d\n", r.Names, r.KnownNames, len(r.Unknown), r.Probed)
	if names, _ := r.Options["names"].([]string); len(names) > 0 {
		fmt.Fprintf(&b, "- 名前を指定した実行: %s(既知かどうかに関わらず対象)\n", strings.Join(names, ", "))
	}
	if am, _ := r.Options["also_mastodon"].(bool); am {
		b.WriteString("- AlsoMastodon: Misskey でサインインが見つかったホストは Mastodon 側も probe し secondary に記録\n")
	}
	if len(r.Recheck) > 0 {
		fmt.Fprintf(&b, "- 確認から期間が過ぎて再確認の候補に戻した既知の名前: %s\n", strings.Join(r.Recheck, ", "))
	}
	b.WriteString("\n")
	if len(r.Errors) > 0 {
		b.WriteString("## エラー\n\n")
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "- %s\n", e)
		}
		b.WriteString("\n")
	}
	b.WriteString("## probe した未知の実装\n\n")
	b.WriteString("| 実装 | FediDB / mi | ホスト | 判定 | NodeInfo | 下書き |\n|---|---|---|---|---|---|\n")
	for _, u := range r.Unknown {
		for _, h := range u.Hosts {
			ni := ""
			if h.Server != nil && h.Server.Info != nil && h.Server.Info.Software != nil {
				ni = strings.TrimSpace(h.Server.Info.Software.Name + " " + h.Server.Info.Software.Version)
			}
			draft := ""
			if h.Draft != "" {
				draft = strings.TrimPrefix(h.Draft, "vectors-draft/")
				if h.Replay != "ok" {
					draft += "(再現せず)"
				}
			}
			fmt.Fprintf(&b, "| %s | %d / %d | %s | %s | %s | %s |\n", cell(nameCell(u)),
				u.FediDBInstances, u.MisskeyHosts, cell(h.Host), cell(verdict(h)), cell(ni), cell(draft))
		}
	}
	b.WriteString("\n下書きは probe 中に受けた応答をそのまま spec/vectors の形にしたもの。人が見て、名前・説明・本文を整えてから spec/vectors に移す(自動では足さない)。「再現せず」は下書きを手元で再生した判定が実際の判定と食い違ったもの(本文の切り詰めなど)。\n\n")
	if unprobed > 0 {
		fmt.Fprintf(&b, "## probe していない未知の実装(%d、ホストの多い順に %d まで)\n\n", unprobed, unprobedListed)
		b.WriteString("| 実装 | FediDB インスタンス | mi のホスト | 理由 |\n|---|---|---|---|\n")
		n := 0
		for _, u := range r.Unknown {
			if len(u.Hosts) > 0 {
				continue
			}
			if n == unprobedListed {
				break
			}
			n++
			why := u.Skipped
			if len(u.Excluded) > 0 {
				keys := make([]string, 0, len(u.Excluded))
				for k := range u.Excluded {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				var parts []string
				for _, k := range keys {
					parts = append(parts, fmt.Sprintf("%s %d", k, u.Excluded[k]))
				}
				why += "(" + strings.Join(parts, "、") + ")"
			}
			fmt.Fprintf(&b, "| %s | %d | %d | %s |\n", cell(nameCell(u)), u.FediDBInstances, u.MisskeyHosts, cell(why))
		}
		b.WriteString("\n")
	}
	return b.String()
}
