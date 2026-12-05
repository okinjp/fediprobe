# fediprobe 判定フロー仕様

Fediverse サーバーが話す API とログイン方式を、実装名ではなく機能 probe で判定する手順。言語に依らない定義はこの文書と同じディレクトリの JSON で、各言語の実装(Go: リポジトリ直下、PHP: `php/`)は同じ JSON をテストで通す。食い違ったときは JSON が正。

- `vectors/*.json`: サーバーの応答と、期待する判定・送るリクエストの順番
- `hosts.json`: 入力の正規化
- `addresses.json`: 接続してよいアドレス

## 1. 入力の正規化

`Host`、`https://host/`、`@user@host`、`user@host` を小文字の `host[:port]` にする。前後の空白と先頭の `@` を除き、`/` を含まなければ最後の `@` より後をホストとみなす。スキームは http / https のみ。パス(`/` を除く)、クエリ、フラグメント、ユーザー情報、空のホストはエラー。

## 2. 接続先の制限

- `addresses.json` の `blocked` に入るアドレスには接続しない。接続できるアドレスが残らなければ結果は `refused`(`non_public=true`、記録しない)。IPv4 射影アドレスは IPv4 として判定する。検査したアドレスにそのまま接続する(名前を引き直さない。DNS rebinding 対策)
- リダイレクトは追わない。プロキシ環境変数は使わない
- トークン・Cookie などの資格情報は送らない
- 応答本文は 256 KiB まで読む

## 3. 一回のリクエストの読み方

上から順に当てはめる。

| 応答 | 結果 |
|---|---|
| 接続エラー・タイムアウト | `unknown`(打ち切り) |
| 404, 405, 410, 501 | `no` |
| 429, 5xx | `unknown`(打ち切り) |
| 3xx | `no` |
| Content-Type のメディアタイプ(`;` より前。パラメータが壊れていても型だけで判断する)が JSON(`application/json` か `+json`)でない、または本文が JSON でない | 401・403 なら `unknown`(WAF・チャレンジページ、打ち切らない)、それ以外は `no`(SPA の 200 HTML など) |
| それ以外 | 各 probe が本文を読む |

「打ち切り」になったら、残りの probe は送らない。

## 4. probe

リクエストヘッダは `Accept: application/json`、本文があるときは `Content-Type: application/json`、それと利用者が名乗る `User-Agent`。

| 名前 | リクエスト | `yes` の条件 |
|---|---|---|
| `misskey_htl` | `POST /api/notes/timeline` 本文 `{"limit":1}` | 200 で JSON 配列、または `{"error":{"code":"<空でない文字列>"}}` |
| `miauth` | `POST /api/miauth/{UUID v4}/check` 本文 `{}`。UUID は毎回新しく作る | 200 で `ok` が真偽値のオブジェクト |
| `mastodon_htl` | `GET /api/v1/timelines/home` | 401・403・422 で `error` が空でない文字列、または 200 で JSON 配列 |
| `oauth_metadata` | `GET /.well-known/oauth-authorization-server` | 200 で `authorization_endpoint` と `token_endpoint` が空でない。`code_challenge_methods_supported` に `S256` があれば `pkce_s256=true` |
| `nodeinfo` | `GET /.well-known/nodeinfo`、続けてその href | 下記 |

条件に合わない JSON は `no`。

`nodeinfo`: `links` のうち rel が `http://nodeinfo.diaspora.software/ns/schema/2.` で始まるものから rel の文字列が最大のものを選ぶ。href のホスト(ポート込み、大文字小文字無視)が対象ホストと同じときだけ、そのパスとクエリを取りに行く。`software.name` が空でなければ `yes` で、name と version を 100 文字までに切って記録する。**判定には使わない。**

## 5. 順番

1 本ずつ送り、分かった時点で止める。

1. `misskey_htl`
2. `yes` なら `miauth`。`yes` でなければ `oauth_metadata`。Mastodon のパスは送らない
3. `misskey_htl` が `yes` でなければ `mastodon_htl`。`yes` なら `oauth_metadata`
4. 呼び出し側が求めたときだけ最後に `nodeinfo`(記録が無いか古いとき)

Mastodon のアプリ登録(`POST /api/v1/apps`)は probe しない。最初のログイン時の登録がその確認になる。

## 6. 判定

| 条件 | api | auth |
|---|---|---|
| `misskey_htl=yes` かつ `miauth=yes` | `misskey` | `miauth` |
| `misskey_htl=yes` かつ メタデータあり かつ `pkce_s256` | `misskey` | `misskey-oauth2` |
| `misskey_htl=yes` でそれ以外 | `misskey` | なし(`miauth` か `oauth_metadata` が `unknown` なら `undetermined`) |
| `mastodon_htl=yes` | `mastodon` | `mastodon-oauth` |
| どちらでもない | なし | なし(どちらかの HTL が `unknown` なら `undetermined`) |

両 API を話す実装は Misskey ネイティブで読む。打ち切りで auth が決まらなかったときも `undetermined`。`refused` のときは `undetermined` ではなく `non_public`。

## 7. 結果の再利用(推奨値)

結果はホスト単位で保存して使い回す。次に probe してよいのは:

| 記録 | 間隔 |
|---|---|
| auth が決まった | 7 日 |
| 決まらなかった(未対応) | 1 日 |
| `undetermined` | 1 時間 |
| NodeInfo の再取得 | 30 日 |

記録どおりの方式でログインに失敗したら、間隔を待たずに probe し直してよい(stale)。`non_public` は記録しない。同じホストへの同時の問い合わせは 1 回の probe にまとめる。

## 8. テストベクタの形

```json
{
  "name": "…", "description": "…",
  "options": {"nodeinfo": true},
  "responses": {"POST /api/notes/timeline": {"status": 401, "content_type": "application/json", "body": "…"}},
  "default": {"status": 404, "content_type": "text/html", "body": "…"},
  "expect": {"api": "", "auth": "", "oauth_metadata": false, "pkce_s256": false, "undetermined": false,
             "software": "", "version": "", "probes": {"misskey_htl": "no"}, "requests": ["POST /api/notes/timeline"]}
}
```

- キーは `METHOD path`。MiAuth のパスは `/api/miauth/{uuid}/check` と書き、実装側は UUID v4 であることも確かめる
- `responses` に無いリクエストには `default` を返す。`network_error: true` は接続を切る。`location` はリダイレクト先
- 本文の `{host}` は試験サーバーのホストに置き換える
- `expect.requests` は送られたリクエストの順番そのもの(余計な 1 本も失敗)

新しい実装を見つけたら、実測した応答でベクタを足し、全実装で通す。
