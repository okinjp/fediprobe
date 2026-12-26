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

// Write puts report.json, report.md, summary.md, state.json and
// vectors-draft/ in dir. state.json is the queue state for the next
// run (metadata only, see state.go); summary.md is the short form the
// CI step summary shows.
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
	if err := os.WriteFile(filepath.Join(dir, "summary.md"), []byte(SummaryMarkdown(r.Report)), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "state.json"), r.State.Bytes(), 0o644); err != nil {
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

// nameCell is the names of u, marked when it is a recheck or its
// probe stopped partway.
func nameCell(u UnknownName) string {
	s := strings.Join(u.Names, ", ")
	if u.Recheck {
		s += "(再確認)"
	}
	if u.Partial {
		s += "(一部のみ)"
	}
	return s
}

// countLine renders a count map as "reason n、reason n" in key order.
func countLine(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
	}
	return strings.Join(parts, "、")
}

// SummaryMarkdown is the short summary: the head of report.md and the
// CI step summary share it.
func SummaryMarkdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## fediprobe-discover %s\n\n", r.GeneratedAt)
	fmt.Fprintf(&b, "- 未知 %d 実装、走査 %d 実装、probe %d 実装 / %d ホスト", r.Summary.Unknown, r.Summary.Scanned, r.Summary.ProbedNames, r.Summary.ProbedHosts)
	if r.Summary.Partial > 0 {
		fmt.Fprintf(&b, "(うち一部のみ %d 実装)", r.Summary.Partial)
	}
	b.WriteString("\n")
	if len(r.Summary.Skipped) > 0 {
		fmt.Fprintf(&b, "- probe しなかった理由: %s\n", countLine(r.Summary.Skipped))
	}
	if len(r.Summary.Verdicts) > 0 {
		fmt.Fprintf(&b, "- 判定の内訳(ホスト単位): %s\n", countLine(r.Summary.Verdicts))
	}
	if r.Summary.Rechecked > 0 {
		counts := map[string]int{}
		for _, rc := range r.VectorRecheck {
			counts[rc.Result]++
		}
		fmt.Fprintf(&b, "- ベクタ再確認: %d 実装 / %d ホスト / %d リクエスト(%s)\n",
			r.Summary.Rechecked, r.Summary.RecheckHosts, r.Summary.RecheckRequests, countLine(counts))
		for _, rc := range r.VectorRecheck {
			if rc.Result != RecheckMismatch {
				continue
			}
			line := fmt.Sprintf("- 要確認(ベクタ再確認): %s — known.json の判定「%s」、今回の観測「%s」",
				rc.Name, rc.KnownVerdict, rc.ObservedVerdict)
			if rc.VersionChanged {
				line += fmt.Sprintf("(版 %s → %s)", rc.KnownVersion, rc.ObservedVersion)
			}
			b.WriteString(line + "。ベクタと known.json は自動では書き換えない\n")
		}
	}
	fmt.Fprintf(&b, "- FediDB: %d 実装、候補取得 %d リクエスト", r.Sources.FediDB.Software, r.Sources.FediDB.Requests)
	if r.Sources.FediDB.Error != "" {
		fmt.Fprintf(&b, "、エラー: %s", r.Sources.FediDB.Error)
	}
	fmt.Fprintf(&b, "\n- Misskey: %d インスタンス(%d ページ", r.Sources.Misskey.Instances, r.Sources.Misskey.Pages)
	if r.Sources.Misskey.Partial {
		b.WriteString("、上限で打ち切り")
	}
	b.WriteString(")")
	if r.Sources.Misskey.Error != "" {
		fmt.Fprintf(&b, "、エラー: %s", r.Sources.Misskey.Error)
	}
	b.WriteString("\n")
	if r.StateError != "" {
		fmt.Fprintf(&b, "- 前回の状態を読めなかったため、後回しなしで実行した: %s\n", r.StateError)
	}
	for _, u := range r.Unknown {
		if u.UndeterminedAttempts >= 2 {
			fmt.Fprintf(&b, "- 未判定が %d 回続いている: %s(自動では checked にしない。人の判断待ち)\n",
				u.UndeterminedAttempts, strings.Join(u.Names, ", "))
		}
	}
	return b.String()
}

// Markdown is report.md.
func Markdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# fediprobe-discover %s\n\n", r.GeneratedAt)
	b.WriteString(SummaryMarkdown(r))
	unprobed := 0
	for _, u := range r.Unknown {
		if len(u.Hosts) == 0 {
			unprobed++
		}
	}
	fmt.Fprintf(&b, "- 実装名 %d(既知の名前・別名 %d 件と照合)\n", r.Names, r.KnownNames)
	if r.Sources.FediDB.URL == "" {
		b.WriteString("- FediDB は使わない\n")
	}
	if r.Sources.Misskey.URL != "" {
		fmt.Fprintf(&b, "- Misskey ソース: %s\n", cell(r.Sources.Misskey.URL))
	}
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
	if len(r.VectorRecheck) > 0 {
		b.WriteString("## ベクタ再確認\n\n")
		b.WriteString("known.json で `vector` の実装のうち、確認の古いものから枠の分だけ 1 台ずつ probe し直したもの。一致は回転が進むだけで、known.json とベクタは自動では書き換えない。食い違いは「要確認」で、版の変化だけでは食い違いにしない(参考に併記する)。\n\n")
		b.WriteString("| 実装 | known の判定 | 観測した判定 | 結果 | 版(known → 観測) | ホスト | リクエスト |\n|---|---|---|---|---|---|---|\n")
		for _, rc := range r.VectorRecheck {
			result := rc.Result
			if rc.Result == RecheckMismatch {
				result = "要確認(mismatch)"
			}
			ver := "—"
			if rc.KnownVersion != "" || rc.ObservedVersion != "" {
				ver = rc.KnownVersion + " → " + rc.ObservedVersion
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %d |\n", cell(rc.Name),
				cell(rc.KnownVerdict), cell(rc.ObservedVerdict), cell(result), cell(ver), cell(rc.Host), rc.Requests)
		}
		b.WriteString("\n")
	}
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
			if u.DeferredUntil != "" {
				why += "(" + u.DeferredUntil + " まで後回し)"
			}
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
