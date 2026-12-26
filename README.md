# fediprobe

Fediverse サーバーが話す API(Misskey / Mastodon)とログイン方式(MiAuth / Misskey OAuth2 / Mastodon OAuth / IndieAuth、PKCE の有無)を、**実装名ではなく機能 probe で**判定する Go モジュールと PHP ライブラリ。マイナーフォークや互換実装(Elythia、Seiran、kmyblue など)も実装名の一覧に頼らず判定できる。Mastodon 互換は「どこまで使えるか」の段階(v1 / v2 / metadata / api_versions)も返す。NodeInfo の実装名・バージョンは読むが、判定には使わず記録するだけ。求められればカスタム絵文字・検索・絵文字リアクションの宣言の有無も調べる。

## 仕様と実装

判定フローは [spec/SPEC.md](spec/SPEC.md) と、言語に依らないテストデータ(`spec/vectors/*.json`: サーバーの応答と期待する判定・リクエスト順、`spec/hosts.json`、`spec/inputs.json`、`spec/addresses.json`、`spec/policy.json`、`spec/store.json`、`spec/webfinger.json`)で定義する。各実装は同じデータをテストで通す。食い違ったときはデータが正。公開 API は [docs/API.md](docs/API.md)。

| 実装 | 場所 | テスト |
|---|---|---|
| Go 1.26 以上 | リポジトリ直下(`github.com/okinjp/fediprobe`)、CLI は `cmd/fediprobe` | `go test ./...` |
| PHP 8.2 以上(ext-curl) | `php/`(`Fediprobe\` 名前空間) | `php php/tests/run.php`(実 HTTP も php -S で確認) |

まとめて確かめるときは `./scripts/check.sh`(gofmt、vet、テスト、govulncheck、PHP があれば PHP のテストも)。

新しい実装(フォーク・互換実装)を見つけたら、実測した応答でベクタを足し、両実装で通す。

## 相手サーバーへの配慮

1 本ずつ順に投げ、分かった時点で止める。probe は何も作らず、資格情報も送らない。

| 結果 | リクエスト |
|---|---|
| Misskey API + MiAuth | `POST /api/notes/timeline`(limit 1、トークンなし)、`POST /api/miauth/{uuid}/check` の 2 本 |
| Misskey API、MiAuth なし | 上 + `/.well-known/oauth-authorization-server` の 3 本 |
| Misskey API、サインイン方式なし | 上 + `GET /api/v1/timelines/home` の 4 本。答えれば Mastodon で判定(メタデータが無ければ + `GET /api/v2/instance`) |
| Mastodon API | Misskey timeline(404)、`GET /api/v1/timelines/home`、OAuth メタデータの 3 本。メタデータが無ければ + `GET /api/v2/instance` |
| IndieAuth / どちらでもない | timeline 2 本 + ホームページ `GET /`(先頭 64 KiB。IndieAuth メタデータがあれば + 1 本。別ホストのメタデータも同じ制限で 1 回だけ取る)。`NoIndieAuth` を付けたときは timeline 2 本だけ |

- Mastodon のアプリ登録(`POST /api/v1/apps`)は probe しない。最初のログイン時の登録がその確認になる。Misskey でサインイン方式が分かったサーバーには、既定では Mastodon のパスを投げない(`AlsoMastodon` を付けたときだけ、Mastodon 側も調べて `secondary` に記録する。Seiran・Firefish など両 API を話す実装向け)
- NodeInfo は求められたときだけ最後に読む。Resolver では文書を 1 日(`Cache-Control: max-age` が長ければ最長 7 日)、`/.well-known/nodeinfo` を max-age(既定・上限 7 日)のあいだ再利用し、ETag / Last-Modified があれば条件付きで取る。失敗したら 1 時間は取り直さない
- 機能(絵文字・検索・絵文字リアクションの宣言)は求められたときだけ基本 2 本(宣言がまだ見つかっていない Mastodon 系だけ 1 本足す)。結果は次の再 probe まで再利用する(絵文字・検索が `unknown` のときは 1 時間で問い合わせ直す。宣言なしの `unknown` はそのまま保持する)
- 認可・トークンのエンドポイントは https なら別ホストでも採用し(独自ドメインの Micro.blog、別ホストの認可基盤)、そのときは `oauth.external: true` を付ける
- トークンの失効先は、メタデータが `revocation_endpoint` を宣言したときだけ `oauth.revocation_endpoint` に記録する。宣言が無いときに慣例のパスは補わない。失効を試したいアプリは、空のときに自分で組み立てる
- IndieAuth の結果を使わないアプリは `NoIndieAuth` を付ける。どちらの API も答えないホストへのホームページ確認を送らなくなる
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

	"github.com/okinjp/fediprobe"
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

	// acct 入力でアカウントのドメインとサーバーが違うかもしれないなら(任意):
	//   host, err := p.LookupAccountHost(ctx, in.Username, in.Host) // WebFinger。分からなければ in.Host のまま
	// Misskey 系でも Mastodon 側が要るなら: r.AlsoMastodon = true(使う前に)→ s.Secondary
	// IndieAuth を使わないなら: r.NoIndieAuth = true(使う前に)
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
// WebFinger(任意): $p->lookupAccountHost('user', 'example.social')。Mastodon 側も: new Resolver($p, $store, new Policy(), null, true)
```

PHP の `FileStore` は Go と同じ JSON 形式(schema 1)で、ファイルロックをかけて読み書きする。`Store`(Go: Get / Put、PHP: get / put / list)を実装すれば DB に置ける。共有キャッシュの外部サービスにする場合も、このモジュールに HTTP を被せて共有の `Store` を持たせるだけでよい。

CLI(`go run ./cmd/fediprobe` か `go install github.com/okinjp/fediprobe/cmd/fediprobe@latest`):

```sh
fediprobe mi.okin-jp.net                     # 毎回 probe(NodeInfo も読む)
fediprobe -cache servers.json mi.okin-jp.net # 新しい記録は再利用、無いか古ければ probe して記録
fediprobe -features si.okin-jp.net           # カスタム絵文字・検索・絵文字リアクションの宣言も
fediprobe -cache servers.json -stats         # 実装名 × API ごとのホスト数
```

フラグは他に `-invalidate 理由`(`-cache` と併用)、`-also-mastodon`、`-no-indieauth`、`-allow-private`、`-timeout`。詳しくは [docs/API.md](docs/API.md)。

## 探索コマンド(fediprobe-discover)

まだ確かめていない Fediverse 実装を見つけるためのフィードバックループ。コアの外にあり(`cmd/fediprobe-discover`、`internal/discover`)、ライブラリ `fediprobe` からは使わない。Go のみ。

1. 実装名を集める: FediDB(`api.fedidb.org/v1/software`)と、Misskey サーバーの `POST /api/federation/instances`(`-misskey` で指定、認証なし、100 件ずつ全ページ)
2. [discover/known.json](discover/known.json)(spec/vectors・SURVEY・探索コマンドで扱った実装)と照合する。名前と別名(`aliases`)のどちらも既知として扱う。比較は小文字・英数字だけ(`Iceshrimp.NET` = `iceshrimp-net`)。確認済みの名前の再確認は下記
3. 未知の実装ごとに、FediDB と Misskey の両方から代表ホストを最大 3 台選ぶ(別の登録可能ドメイン、応答停止・停止中・ブロックでない、30 日以内に通信があるもの、新しい順)。ホストの多い実装から順に、全体で 30 ホストまで、コアの `Prober` で NodeInfo 込みで probe する。前回のキュー状態(下記)で後回し中の実装は、候補ホストの取得も含めてその回は対象にしない
4. `-out`(既定 `discover-out/`)に書く:
   - `report.json`: 実行日時(UTC)、各ソースの件数とエラー、未知の実装一覧(FediDB のインスタンス数・Misskey のホスト数)、probe しなかった理由(`host limit` / `deferred` / `no recent, responding host` / `source error` / `canceled` / `not in sources`)、一部だけ probe した実装の `partial`、各ホストの判定(`Server` の形)、理由別・判定別の集計(`summary`)、ベクタ再確認の結果(`vector_recheck`。集計は `summary` に分けて数える)
   - `report.md`: 人が読む要約。冒頭に未知数・走査した実装数・理由別集計・判定の内訳
   - `summary.md`: CI の Step Summary に出す短い要約
   - `state.json`: 次回へ引き継ぐキュー状態(下記)。メタデータだけ
   - `vectors-draft/*.json`: probe 中に受けた応答(ステータス・Content-Type・本文 64 KiB まで・Location・Link 等)を spec/vectors と同じ形にした下書き。`expect` は実際の判定。手元で再生して同じ判定になるかも確かめ、`report.json` の `replay` に書く。**自動では spec/vectors に足さない**。人が見て、名前・説明・本文を整えて移し、known.json にも登録する

### known.json と再確認

各項目は `{"name": "forgejo", "status": "checked", "verdict": "none", "checked_at": "2026-12-06", "note": "…"}` の形。別名は `aliases`(例: `firefish` の `calckey`)、カバーするベクタは `vectors`。旧形式の文字列だけの項目は `status: vector` として読む。名前・別名が重複していたら、読み込みでエラーにする。

| status | 意味 | 再確認 |
|---|---|---|
| `vector` | spec/vectors で挙動をカバー済み(その実装のベクタ、または同じ挙動の既存ベクタ) | 下記の回転枠で少しずつ |
| `checked` | probe 済みでベクタを足さなかった(未対応・未判定を含む) | `checked_at` から `-recheck`(既定 180 日)過ぎたら、名前と別名を再び候補にする |

`checked` を期限付きにするのは、実装が後から Mastodon API などを足すことがあるため。再確認の候補はレポートで「(再確認)」と示す(`report.json` の `recheck`)。確かめ直したら `checked_at` を更新するか、ベクタを足して `vector` にする。新しい実装を調べたら、ベクタを足したものは `vector`、足さなかったものは `checked` で登録する。

### ベクタ再確認の回転枠

`vector` は以前は二度と probe されなかったため、実装が応答の形を変えても(後から API が生えるなど)ベクタのカバレッジの穴に気づく経路が無かった。本番の判定は実サーバーへの probe で行うので古いベクタが直接の誤判定にはならないが、変化の検出が人の注意力頼みになっていた。そこで、実行ごとに `-vector-recheck`(既定 2 実装)の枠で、verdict が記録されている `vector` の実装を、確認の古い順(`checked_at`、再確認済みは前回の再確認日。同日は名前順)に 1 台ずつ probe し直す。

- 予算は未知の `-max-hosts` とは別枠。再確認は 1 実装 1 台で上限が読める一方、未知側は採用の滞りで消費がぶれるため、混ぜると互いの進み具合が見えなくなる。レポートには再確認に使ったホスト数とリクエスト数を分けて数える
- 観測した判定が known.json の verdict と一致したら、回転が進むだけ。**known.json は自動では書き換えず、`checked_at`(採用日)もそのまま**。再確認の日時はキュー状態の `rechecks` にだけ残る。NodeInfo の版がベクタに記録された版と違っていても、それだけでは食い違いにしない(参考として併記する)
- 食い違ったらレポート(`report.md` の「ベクタ再確認」と Step Summary)に「要確認」として出す。実装が変わったのか、その台だけの設定かは人の判断で、ベクタの差し替えも自動ではしない
- 未判定だったら verdict は上書きせず、試行だけを数えて `-defer-undetermined`(既定 14 日)空けてから再試行する。候補ホストが無い・ソースエラー・ソースに無い場合も試行だけ記録して同じ間隔を空ける
- verdict が記録されていない `vector` 項目は、比べる基準が無いため対象にしない。`-names` の実行は明示の指定なので回転枠とは無関係に probe する

ソースが失敗しても取れた分で続け、レポートにエラーを書く。FediDB がエラーで止まった後に候補ホストを読めなかった実装は、候補が無いのと区別して `source error` と記録する。

### キュー状態(state.json)と後回し

採用作業(下書きの目視・ベクタ整形・known.json 登録)が滞ってもキューが進むよう、実行の状態を次回へ引き継ぐ。`-state` で前回の `state.json` を読み、今回の状態を `-out/state.json`(と `-state-out` で指定した場所)に書く。状態に入るのは実装名キー・分類・日時・判定分類・台数だけのメタデータで、応答本文・下書き・ホスト名は含めない。

| 分類 | 意味 | 後回し |
|---|---|---|
| `probed` | probe 済みで判定が付いたが、known.json 未登録 | `-defer-probed`(既定 28 日) |
| `partial` | ホスト上限などで一部だけ probe した | `-defer-partial`(既定 7 日) |
| `undetermined` | 全ホスト未判定。自動で checked にはしない | `-defer-undetermined`(既定 14 日)後に再 probe。連続回数を数え、2 回以上はレポートで人の判断待ちとして示す |
| `no_candidate` | 候補ホストが無かった | `-defer-no-candidate`(既定 14 日) |
| `seen` | ソースに出たが未走査(ホスト上限の後ろなど) | しない |

後回しの期間が過ぎれば再び候補に戻るので、登録を忘れても失われずに表面化する。known.json に登録された実装は状態から外れる。ソースに出なかった実装の状態はそのまま残す(ソース障害でキューを消さない)。`source error` で走査できなかった実装は分類を変えない(走査できていないことは、その実装についての証拠ではないため)。

後回しの日数は再設計時の出発点で、実測で決めた値ではない。初回 CI の分布を見て調整する。負の期間を指定するとその分類の後回しを止める。`-state` のファイルが無ければ初回として、読めなければ後回しなしで実行し、理由をレポートに書く(壊れた状態で探索自体を止めない)。`-names` を付けた実行は明示の指定なので後回しを無視する。

ベクタ再確認の回転も同じ状態ファイルに乗る。`rechecks` に、実装名キー・known と観測の判定・版・結果・日時だけを残す(ホスト名や応答本文は入れない)。状態の schema は 1 のままで、`rechecks` は任意の追加なので、古い状態ファイル(この節が無いもの)もそのまま読めるし、この節を知らない読み手は無視できる。

```sh
go run ./cmd/fediprobe-discover -out discover-out
go run ./cmd/fediprobe-discover -misskey-pages 10 -max-hosts 10   # 軽く試す
go run ./cmd/fediprobe-discover -fedidb '' -misskey https://example.social  # Misskey 系だけ
go run ./cmd/fediprobe-discover -names yojo-art,letter -also-mastodon  # 名前を指定して確かめる
```

`-names` を付けると、指定した名前だけを候補にする(比較は上と同じ。FediDB の表示名・slug、Misskey の softwareName のどれかに当たればよい)。**指定した名前は known.json に入っていても対象にする**(確認済みの実装を明示的に確かめ直すため。known.json による除外と `-recheck` はこの実行では使わない)。どのソースにも無い名前はレポートに「not in sources」と出す。ホスト選び・ホスト数の上限・間隔などは名前を指定しないときと同じ。

`-also-mastodon` は、Misskey でサインインが見つかったホストに Mastodon のパスも送り、`Server.Secondary` に記録する(コアの `Options.AlsoMastodon`)。下書きにも `options.also_mastodon` が入る。既定は無効(Misskey 系のホストに Mastodon のパスを送らない)。

| フラグ | 既定 | 意味 |
|---|---|---|
| `-out` | `discover-out` | 出力ディレクトリ |
| `-known` | `discover/known.json` | 既知の実装名 |
| `-recheck` | `4320h`(180 日) | `checked` の名前を再び候補にするまでの期間(0 で再確認しない) |
| `-fedidb` | `https://api.fedidb.org` | FediDB の API。空で使わない |
| `-misskey` | 空 | federation/instances を読む Misskey 系サーバー。空で使わない |
| `-misskey-pages` | `0`(全部) | 読むページ数の上限(1 ページ 100 件) |
| `-max-hosts` | `30` | probe するホストの総数 |
| `-per-name` | `3` | 1 実装あたりのホスト数 |
| `-recent` | `720h` | ソースが最後に通信を見た時刻がこれより古いホストは使わない(0 で制限なし) |
| `-interval` | `1s` | リクエストの間隔(1 秒未満は不可) |
| `-timeout` | `10s` | 1 リクエストのタイムアウト |
| `-body-limit` | `65536` | 下書きに残す本文のバイト数 |
| `-names` | 空(未知の名前すべて) | カンマ区切りの実装名。これだけを候補にする(known.json に入っていても対象) |
| `-also-mastodon` | 無効 | Misskey でサインインが見つかったホストの Mastodon 側も probe し、secondary に記録する |
| `-state` | 空 | 前回のキュー状態ファイル。無ければ初回、読めなければ後回しなしで続行 |
| `-state-out` | 空 | 新しいキュー状態をここにも書く(既定は `<out>/state.json` のみ) |
| `-defer-probed` | `672h`(28 日) | probe 済み未登録の実装を後回しする期間(負で無効) |
| `-defer-partial` | `168h`(7 日) | 一部だけ probe した実装を後回しする期間(負で無効) |
| `-defer-undetermined` | `336h`(14 日) | 全ホスト未判定の実装を再 probe するまでの期間(負で無効) |
| `-defer-no-candidate` | `336h`(14 日) | 候補ホストが無かった実装を後回しする期間(負で無効) |
| `-vector-recheck` | `2` | 1 回の実行で再確認する `vector` 実装の数(確認の古い順、1 実装 1 台、`-max-hosts` とは別枠。0 で無効) |
| `-vectors` | `spec/vectors` | 採用済みベクタの置き場所。再確認で「ベクタに記録された版」を読むために使う |

配慮はコアと同じ: リクエストは 1 本ずつ、ソースへの問い合わせも probe も合わせて 1 秒に 1 本まで、UA は `fediprobe-survey/0.1 (+https://github.com/okinjp/fediprobe)`、非公開アドレスは拒否、リダイレクトは追わない、probe は 429・5xx で打ち切る(コアの `Prober` のまま。Mastodon のアプリ登録先は probe しない)。FediDB がエラー(429・5xx・パラメータの拒否など)を返したら、その回はそれ以上 FediDB に問い合わせない。接続するのはソースが返したホストと URL だけ(FediDB の `details_url`・`links.next` は FediDB と同じホストのときだけ使う)。

### CI での定期実行

GitHub Actions の `.github/workflows/discover.yml` が週 1 回、月曜 03:23 UTC(12:23 JST)に走る(毎時 0 分は GitHub 側のスケジュールが混み合って遅延しやすいため、分をずらしてある)。手動実行(`workflow_dispatch`)もできる。同時実行は `concurrency` で直列化し、状態ブランチで競合しないようにしてある。

実行の流れ:

1. 専用ブランチ `discover-state` から前回のキュー状態(`state.json`)を取得する。ブランチが無ければ初回として続行する
2. `fediprobe-discover -misskey https://mi.okin-jp.net -out discover-out` を状態付きで実行する。打ち切り(SIGTERM を含む)でも、そこまでのレポートを書く
3. 要約を Step Summary に出し、`discover-out/` を artifact として保存する(30 日保存。失敗しても残る)。結果は Actions の実行ページの Summary と artifact の `report.md` で読む
4. 新しい状態を `discover-state` ブランチへコミットして push する(`scripts/discover-state.sh`)。このブランチは main と履歴を共有しない orphan で、`state.json` と説明の `README.md` だけを持つ。コミット対象はこの 2 ファイルだけに限定し、既存ブランチが想定と違う形なら上書きせずに失敗する。force push はしない

状態 push のためにジョブだけ `contents: write` を持つ。状態 push が失敗したらジョブを失敗として表面化させる(レポートと artifact はその前に保存済みなので失われない)。状態を黙って失うと毎週同じ実装を再 probe することになるため、失敗を見える形にする。状態を捨ててやり直すときは `discover-state` ブランチを削除すれば、次回 CI が作り直す。

下書きの採用と known.json への登録は人が行う。登録が滞っても、probe 済みの実装は後回し期間のあいだ対象から外れるのでキューは進み、期間が過ぎれば再び候補に戻る。ベクタ再確認の回転枠(既定 2 実装)もこの実行の中で一緒に回り、食い違いがあれば Step Summary に「要確認」として出る。

## 実測(2026-12-06)

2026-12-06 11:42 UTC に `go run ./cmd/fediprobe <host>`(キャッシュなし、NodeInfo あり)を 1 ホスト 1 回ずつ実行した結果。

| ホスト | 実装名(記録のみ) | API | 段階 | ログイン | エンドポイント | PKCE |
|---|---|---|---|---|---|---|
| mi.okin-jp.net | cheripia 1.14.0 | misskey | — | miauth | — | — |
| si.okin-jp.net | kmyblue 4.7.7+kmyblue.25.8-lts | mastodon | metadata | mastodon-oauth | メタデータ(実測時は scope を 32 件で打ち切っていた。今は 128 件まで取る) | あり |
| ien.okin-jp.net | friendica 2026.08-rc-1610 | mastodon | v2(`/api/v2/instance` は `2.8.0 (compatible; Friendica 2026.08-rc)`) | mastodon-oauth | 慣例(メタデータは `no`) | なし |

開発者向けの約束は [AGENTS.md](AGENTS.md) にあります。

## ライセンス

[MIT](LICENSE)

このレポジトリはえーあいを使っています。 ![AI Slop](https://img.shields.io/badge/AI%20Slop-100%25-yellow)
