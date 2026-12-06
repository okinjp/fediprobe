# fediprobe

Fediverse サーバーが話す API(Misskey / Mastodon)とログイン方式(MiAuth / Misskey OAuth2 / Mastodon OAuth、PKCE の有無)を、**実装名ではなく機能 probe で**判定する Go モジュール。マイナーフォークや互換実装(Elythia、Seiran など)も実装名の一覧に頼らず判定できる。NodeInfo の実装名・バージョンは読むが、判定には使わず記録するだけ。

## 仕様と実装

判定フローは [spec/SPEC.md](spec/SPEC.md) と、言語に依らないテストデータ(`spec/vectors/*.json`: サーバーの応答と期待する判定・リクエスト順、`spec/hosts.json`、`spec/inputs.json`、`spec/addresses.json`、`spec/policy.json`)で定義する。各実装は同じデータをテストで通す。

| 実装 | 場所 | テスト |
|---|---|---|
| Go | リポジトリ直下(`gitlab.com/okin-jp-group/fediprobe`) | `go test ./...` |
| PHP 8.2 以上(ext-curl) | `php/`(`Fediprobe\` 名前空間) | `php php/tests/run.php`(実 HTTP も php -S で確認) |

新しい実装(フォーク・互換実装)を見つけたら、実測した応答でベクタを足し、両実装で通す。

## 相手サーバーへの配慮

1 本ずつ順に投げ、分かった時点で止める。probe は何も作らない。

| 結果 | リクエスト |
|---|---|
| Misskey API + MiAuth | `POST /api/notes/timeline`(limit 1、トークンなし)、`POST /api/miauth/{uuid}/check` の 2 本 |
| Misskey API、MiAuth なし | 上 + `/.well-known/oauth-authorization-server` の 3 本 |
| Mastodon API | Misskey timeline(404)、`GET /api/v1/timelines/home`、OAuth メタデータ(PKCE の有無)の 3 本 |
| どちらでもない | timeline 2 本 |

- Mastodon のアプリ登録(`POST /api/v1/apps`)は probe しない。最初のログイン時の登録がその確認になる。Misskey と分かったサーバーには Mastodon のパスを投げない
- NodeInfo(2 本)は記録が無いか 30 日より古いときだけ、最後に読む
- 429・5xx・接続エラーでその場で打ち切る(`Undetermined`)
- `Resolver` が結果をホスト単位で再利用する(`DefaultPolicy`: 対応あり 7 日、未対応 1 日、打ち切り 1 時間)。記録どおりの方式でログインが失敗したら `stale=true` で即再 probe。同じホストへの同時の問い合わせは 1 回の probe にまとめる
- ループバック・プライベート・リンクローカル宛てには接続しない(`NonPublic`、記録もしない)。リダイレクトは追わない。SPA の 200 HTML や WAF の 403 HTML を誤認しないよう JSON の形まで確かめる

## 使い方

```go
p := fediprobe.New(10*time.Second, "myapp/1.0 (+https://example.org)")
r := fediprobe.NewResolver(p, &fediprobe.FileStore{Path: "servers.json"}) // Store は差し替え可
in, err := fediprobe.ParseInput("https://example.social/@user") // 任意の前段: ホスト抽出
res, err := r.Resolve(ctx, in.Host, false)
// res.API: "misskey" | "mastodon" | ""、res.Auth: "miauth" | "misskey-oauth2" | "mastodon-oauth" | ""、res.PKCE
```

PHP:

```php
$p = new Fediprobe\Prober(new Fediprobe\CurlTransport(10.0), 'myapp/1.0 (+https://example.org)');
$r = new Fediprobe\Resolver($p, new Fediprobe\FileStore(__DIR__ . '/servers.json'));
[$caps, $cached] = $r->resolve('@user@example.social');
// $caps->api, $caps->auth, $caps->pkce
```

PHP の `FileStore` は Go と同じ JSON 形式で、ファイルロックをかけて読み書きする。

`Store`(Get / Put)を実装すれば DB に置ける。共有キャッシュの外部サービスにする場合も、このモジュールに HTTP を被せて共有の `Store` を持たせるだけでよい。

```sh
fediprobe mi.okin-jp.net                     # 毎回 probe
fediprobe -cache servers.json mi.okin-jp.net # 新しい記録は再利用、無ければ probe して記録
fediprobe -cache servers.json -stats         # 実装名 × API ごとのホスト数
```

## 実測(2026-12-06)

| ホスト | 実装名(記録のみ) | API | ログイン | PKCE |
|---|---|---|---|---|
| mi.okin-jp.net | cheripia 1.14.0 | misskey | miauth | — |
| si.okin-jp.net | kmyblue 4.7.7 | mastodon | mastodon-oauth | あり |
| ien.okin-jp.net | friendica 2026.08-rc | mastodon | mastodon-oauth | なし(メタデータ 501) |
