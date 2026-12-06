# 入力パーサを fediprobe に置くか (検討メモ、2026-12-06)

**決定・実装済み** (2026-12-06 おき「fediprobeでParserを持とう」)。
`ParseInput` / `Fediprobe\Input::parse` として Go/PHP 両実装に足し、
`spec/inputs.json` のベクタで縛った。以下は当時の検討記録。

きっかけ: fedisum のログイン欄で `@user@host` を基本にし、プロフィール
URL など照会が効く形式も受け入れたい。ホスト抽出パーサを fedisum 側に
置くか、fediprobe の util として付けるか。

## 結論の見立て

**fediprobe に置いてもコンセプトとはブレない。ただし Resolve の
入力契約は広げず、別関数として足す。**

理由:

- fediprobe は既に入力正規化を仕様の一部にしている (SPEC 1節、
  `spec/hosts.json`、Go `NormalizeHost` / PHP `Host::normalize`)。
  「利用者が打ち込む Fediverse の識別子 → ホスト」は既にこの
  モジュールの領分で、プロフィール URL 対応はその延長。
- パーサは純粋な文字列処理で、Go/PHP で食い違いやすい類のもの。
  言語に依らない JSON ベクタで両実装を縛る fediprobe の強みが
  そのまま効く。アプリ側に置くと、使うアプリ・言語ごとに再実装と
  食い違いが生まれる。
- 一方、Resolve 自体がパス付き URL を受けるようになると SPEC 11節
  (IndieAuth のブログ URL はアプリ側) と衝突し、「この URL の
  ホストを probe してよいか」というアプリの判断まで取り込む。
  そこは広げない。

## 形の案

Resolve とは別の純粋関数。入力の種類とスキームも返し、受理ポリシー
(https のみ、許可ホスト、エラー文言) はアプリ側に残す。

```go
type Input struct {
    Host     string // 正規化済み host[:port]
    Username string // 分かれば。無ければ ""
    Kind     string // "host" | "acct" | "profile-url" | "url"
    Scheme   string // "https" | "http" | "" (スキームなし入力)
}
func ParseInput(in string) (Input, error)
```

PHP は `Fediprobe\Input::parse(string): Input` (同形の値オブジェクト)。

受理する形 (fedisum 設計案の表と同等):

| 入力 | Host | Username | Kind |
|---|---|---|---|
| `host` / `host:port` | host | | host |
| `@user@host` / `user@host` | host | user | acct |
| `https://host/` | host | | url |
| `https://host/@user` | host | user | profile-url |
| `https://host/@user@remote` | remote | user | profile-url |
| `https://host/users/user` 等のパス付き URL | host | (取れれば) | url |

拒否: userinfo 付き URL (`https://user@host/`)、`@user` のみ、
空、空白入り、http/https 以外のスキーム。

http はパーサでは拒否せず `Scheme="http"` で返し、捨てるかどうかは
アプリが決める (fedisum は捨てる。NormalizeHost が http を受けて
スキームを捨てる現行仕様とも整合する)。

## 境界 (やらないこと)

- ネットワーク照会 (WebFinger 等) はしない。文字列だけ。
- ユーザー名の存在確認や実装ごとの文字種検証はしない。取れたら返すだけ。
- Resolve の入力は今までどおりホスト正規化 (SPEC 1節) のまま。
  パーサは任意の前段で、使わない利用者は影響を受けない。
- 「util」という名前の置き場にはしない。入力解釈という領分で
  名前を付ける (`ParseInput` / `Input`)。

## 仕様への落とし込み

- `spec/inputs.json` を新設し、入力 → {host, username, kind, scheme}
  またはエラーのベクタを置く。Go/PHP 両テストが通す。
- SPEC 1節の隣に「入力の解釈 (任意の前段)」として追記し、
  Resolve の契約が変わらないことを明記する。

## 判断待ち

- この形で fediprobe に足すか、fedisum 側 (`internal/web` の
  private 関数) に置くか。
- パス付き URL のうち profile-url と判定する形の範囲
  (`/@user` 系だけか、`/users/user` もか)。
