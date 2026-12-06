# fediprobe

Fediverse サーバーが話す API(Misskey / Mastodon)とログイン方式(MiAuth / Misskey OAuth2 / Mastodon OAuth / IndieAuth、PKCE の有無)を、**実装名ではなく機能 probe で**判定する Go モジュールと PHP ライブラリ。マイナーフォークや互換実装(Elythia、Seiran、kmyblue など)も実装名の一覧に頼らず判定できる。Mastodon 互換は「どこまで使えるか」の段階(v1 / v2 / metadata / api_versions)も返す。NodeInfo の実装名・バージョンは読むが、判定には使わず記録するだけ。求められればカスタム絵文字と検索の有無も調べる。

## 仕様と実装

判定フローは [spec/SPEC.md](spec/SPEC.md) と、言語に依らないテストデータ(`spec/vectors/*.json`: サーバーの応答と期待する判定・リクエスト順、`spec/hosts.json`、`spec/inputs.json`、`spec/addresses.json`、`spec/policy.json`、`spec/store.json`)で定義する。各実装は同じデータをテストで通す。食い違ったときはデータが正。公開 API は [docs/API.md](docs/API.md)。

| 実装 | 場所 | テスト |
|---|---|---|
| Go 1.26 以上 | リポジトリ直下(`gitlab.com/okin-jp-group/fediprobe`)、CLI は `cmd/fediprobe` | `go test ./...` |
| PHP 8.2 以上(ext-curl) | `php/`(`Fediprobe\` 名前空間) | `php php/tests/run.php`(実 HTTP も php -S で確認) |

まとめて確かめるときは `./scripts/check.sh`(gofmt、vet、テスト、govulncheck、PHP があれば PHP のテストも)。

新しい実装(フォーク・互換実装)を見つけたら、実測した応答でベクタを足し、両実装で通す。

## 相手サーバーへの配慮

1 本ずつ順に投げ、分かった時点で止める。probe は何も作らず、資格情報も送らない。

| 結果 | リクエスト |
|---|---|
| Misskey API + MiAuth | `POST /api/notes/timeline`(limit 1、トークンなし)、`POST /api/miauth/{uuid}/check` の 2 本 |
| Misskey API、MiAuth なし | 上 + `/.well-known/oauth-authorization-server` の 3 本 |
| Mastodon API | Misskey timeline(404)、`GET /api/v1/timelines/home`、OAuth メタデータの 3 本。メタデータが無ければ + `GET /api/v2/instance` |
| IndieAuth / どちらでもない | timeline 2 本 + ホームページ `GET /`(先頭 64 KiB。IndieAuth メタデータがあれば + 1 本。別ホストのメタデータも同じ制限で 1 回だけ取る) |

- Mastodon のアプリ登録(`POST /api/v1/apps`)は probe しない。最初のログイン時の登録がその確認になる。Misskey と分かったサーバーには Mastodon のパスを投げない
- NodeInfo は求められたときだけ最後に読む。Resolver では文書を 1 日(`Cache-Control: max-age` が長ければ最長 7 日)、`/.well-known/nodeinfo` を max-age(既定・上限 7 日)のあいだ再利用し、ETag / Last-Modified があれば条件付きで取る。失敗したら 1 時間は取り直さない
- 機能(絵文字・検索)は求められたときだけ 2 本。結果は次の再 probe まで再利用する(`unknown` を含むときは 1 時間で問い合わせ直す)
- 認可・トークンのエンドポイントは https なら別ホストでも採用し(独自ドメインの Micro.blog、別ホストの認可基盤)、そのときは `oauth.external: true` を付ける
- 429・5xx・接続エラーでその場で打ち切る(`undetermined`)
- `Resolver` が結果をホスト単位で再利用する(`DefaultPolicy`: 方式が決まった 7 日、未対応 1 日、判定保留 1 時間)。記録どおりの方式でログインが失敗したら `Invalidate` で報告し、次の `Resolve` で probe し直す。同じホストへの同時の問い合わせは 1 回の probe にまとめる(Go)
- ループバック・プライベート・リンクローカル宛てには接続しない(`non_public`、記録もしない。LAN 内のサーバーは明示したときだけ許可)。リダイレクトは追わず、別ホストへの `Location` は `redirect_to` に記録する。SPA の 200 HTML や WAF の 403 HTML を誤認しないよう JSON の形まで確かめる

## 使い方

Go:

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	"gitlab.com/okin-jp-group/fediprobe"
)

func main() {
	ctx := context.Background()
	p := fediprobe.New(10*time.Second, "myapp/1.0 (+https://example.org)")
	r := fediprobe.NewResolver(p, &fediprobe.FileStore{Path: "servers.json"}) // Store は差し替え可

	in, err := fediprobe.ParseInput("https://example.social/@user") // 任意の前段: ホストを取り出す
	if err != nil {
		log.Fatal(err)
	}
	s, err := r.Resolve(ctx, in.Host) // ErrNonPublic なら非公開アドレス
	if err != nil {
		log.Fatal(err)
	}
	// s.API: "misskey" | "mastodon" | ""、s.Preferred(): "miauth" | "misskey-oauth2" | "mastodon-oauth" | "indieauth" | ""
	fmt.Println(s.Status, s.API, s.Preferred(), s.MastodonStage)
	if s.OAuth != nil {
		fmt.Println(s.OAuth.AuthorizationEndpoint, s.OAuth.TokenEndpoint, s.OAuth.RegistrationEndpoint, s.OAuth.PKCES256)
	}

	// ログインが記録と食い違ったら: r.Invalidate(ctx, in.Host, "token endpoint 404")
	// 機能も要るなら: s, err = r.Features(ctx, in.Host) → s.Features.CustomEmoji, s.Features.Search
}
```

PHP:

```php
<?php
require __DIR__ . '/vendor/autoload.php'; // Composer の PSR-4(Fediprobe\ → php/src/)

use Fediprobe\{CurlTransport, FileStore, Input, NonPublic, Prober, Resolver};

$p = new Prober(new CurlTransport(10.0), 'myapp/1.0 (+https://example.org)');
$r = new Resolver($p, new FileStore(__DIR__ . '/servers.json'));
try {
    $s = $r->resolve(Input::parse('@user@example.social')->host);
} catch (NonPublic $e) {
    exit("non-public address\n");
}
echo $s->status, ' ', $s->api, ' ', $s->preferred(), ' ', $s->mastodonStage, "\n";
if ($s->oauth !== null) {
    echo $s->oauth->authorizationEndpoint, ' ', $s->oauth->tokenEndpoint, ' ', $s->oauth->pkceS256 ? 'PKCE' : '', "\n";
}
// $r->invalidate($s->host, 'token endpoint 404'); $r->features($s->host)->features
```

PHP の `FileStore` は Go と同じ JSON 形式(schema 1)で、ファイルロックをかけて読み書きする。`Store`(Go: Get / Put、PHP: get / put / list)を実装すれば DB に置ける。共有キャッシュの外部サービスにする場合も、このモジュールに HTTP を被せて共有の `Store` を持たせるだけでよい。

CLI(`go run ./cmd/fediprobe` か `go install gitlab.com/okin-jp-group/fediprobe/cmd/fediprobe@latest`):

```sh
fediprobe mi.okin-jp.net                     # 毎回 probe(NodeInfo も読む)
fediprobe -cache servers.json mi.okin-jp.net # 新しい記録は再利用、無いか古ければ probe して記録
fediprobe -features si.okin-jp.net           # カスタム絵文字と検索の有無も
fediprobe -cache servers.json -stats         # 実装名 × API ごとのホスト数
```

フラグは他に `-invalidate 理由`(`-cache` と併用)、`-allow-private`、`-timeout`。詳しくは [docs/API.md](docs/API.md)。

## 実測(2026-12-06)

2026-12-06 11:42 UTC に `go run ./cmd/fediprobe <host>`(キャッシュなし、NodeInfo あり)を 1 ホスト 1 回ずつ実行した結果。

| ホスト | 実装名(記録のみ) | API | 段階 | ログイン | エンドポイント | PKCE |
|---|---|---|---|---|---|---|
| mi.okin-jp.net | cheripia 1.14.0 | misskey | — | miauth | — | — |
| si.okin-jp.net | kmyblue 4.7.7+kmyblue.25.8-lts | mastodon | metadata | mastodon-oauth | メタデータ(実測時は scope を 32 件で打ち切っていた。今は 128 件まで取る) | あり |
| ien.okin-jp.net | friendica 2026.08-rc-1610 | mastodon | v2(`/api/v2/instance` は `2.8.0 (compatible; Friendica 2026.08-rc)`) | mastodon-oauth | 慣例(メタデータは `no`) | なし |
