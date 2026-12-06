# fediprobe 判定フロー仕様

Fediverse サーバーが話す API とログイン方式を、実装名ではなく機能 probe で判定する手順。言語に依らない定義はこの文書と同じディレクトリの JSON で、各言語の実装(Go: リポジトリ直下、PHP: `php/`)は同じ JSON をテストで通す。食い違ったときは JSON が正。

- `vectors/*.json`: サーバーの応答と、期待する判定・送るリクエストの順番
- `hosts.json`: 入力の正規化
- `inputs.json`: 入力の解釈 (任意の前段)
- `addresses.json`: 接続してよいアドレス

## 1. 入力の正規化

`Host`、`https://host/`、`@user@host`、`user@host` を `host[:port]` にする。同じサーバーが一つのキャッシュキーになるよう、小文字にし、末尾のドットと `:443` を落とし、ASCII 以外を含むラベルは小文字にしてから Punycode(RFC 3492、`xn--` 付き)にする。UTS 46 の写像や Unicode 正規化はしない(全実装で同じ単純な手順にするため)。前後の空白と先頭の `@` を除き、`/` を含まなければ最後の `@` より後をホストとみなす。スキームは http / https のみ。パス(`/` を除く)、クエリ、フラグメント、ユーザー情報、空のホストはエラー。

### 入力の解釈 (任意の前段)

`ParseInput` (PHP: `Input::parse`) は、利用者が打ち込む識別子を
ホスト・ユーザー名・種類 (`host` / `acct` / `profile-url` / `url`)・
スキームに解釈する純粋な文字列処理。照会はしない。Resolve の入力は
上記のホスト正規化のままで、パス付き URL を Resolve が受けるわけでは
ない。パーサはログイン欄などの前段で使う任意の部品。

- `@user@host` / `user@host` は acct。`https://host/@user`、
  `/users/user`、`/profile/user`、`/u/user` は profile-url。
  `https://host/@user@remote` は remote がホスト (アカウントの所在)。
  スキームなしの `host/@user` も受ける。その他のパス付き URL は
  種類 `url` でホストだけ取る。クエリとフラグメントは無視する。
- http はエラーにせずスキームとして返し、捨てるかはアプリが決める。
- userinfo 付き URL、`@user` のみ、http/https 以外のスキームはエラー。
- ユーザー名は存在確認も実装ごとの文字種検証もしない。取れたら返すだけ。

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

---

# 次版(schema 1)— 調査を反映した仕様案

ここから下は 2026-12 の調査(`docs/SURVEY-2026-12.md`、FediDB 上位 50 と互換実装、約 70 ホスト)を反映した次版の仕様。2026-12-06 06:01 に全項目が合意された(未確定だった項目は推奨案で確定)。ベクタを足して Go・PHP に実装する。実装した項目は上の 1〜8 節へ移し、ここから消す。

## 9. 調査から決まった原則 

1. **実装名で分岐しない**。fork や互換実装(Elythia、Seiran、Firefish、kmyblue、vutuv など)は名乗りが当てにならず、また増え続ける。判定は機能 probe だけで行い、NodeInfo の名前は記録と説明に使う
2. **自己申告の版は判定に使わない**。互換実装は Mastodon の古い版を名乗る(Pleroma は `2.7.2 (compatible; …)`、Pixelfed は `3.5.3`、fedibird は `4.2.13`)
3. **メタデータの有無は実装ごとに違う**。RFC 8414 を出すのは Mastodon 本家と一部の互換実装だけ。無いときの慣例パスは仕様として固定で持つ
4. **未対応は NodeInfo で説明できる**。Lemmy、PeerTube、NodeBB などを識別するための probe は足さない
5. **リダイレクトするホストは代表にしない**。移転・終了の途中のことがある。調査では同じ実装の別サーバーを選ぶ

## 10. Mastodon 系の段階 

`api=mastodon` の結果に `mastodon_stage` を付ける。段階は「少なくともここまで」を表す下限で、上の段階は下を含む。

| 段階 | 条件 | 使えるもの |
|---|---|---|
| `v1` | `mastodon_htl=yes` のみ | 慣例パス、scope `read`、PKCE なし |
| `v2` | `GET /api/v2/instance` が 200 で JSON オブジェクト | 同上。`configuration` を Info・機能に使う |
| `metadata` | `oauth_metadata=yes` | メタデータのエンドポイント・scope 一覧・PKCE |
| `api_versions` | v2 instance の `api_versions.mastodon` が数値 | その数値をそのまま返す(解釈しない) |

- 順番: `mastodon_htl=yes` → `oauth_metadata` →(メタデータが無いときだけ)`GET /api/v2/instance`。メタデータがあれば v2 は読まない(機能の問い合わせで必要になったときに読む。13 節)
- 実測: v1 は Pleroma・Akkoma・takahe・wafrn、metadata 無し v2 は Pixelfed・fedibird・GoToSocial、metadata は Mastodon・kmyblue・hollo・vutuv など、api_versions は bridgy-fed・kmyblue

## 11. IndieAuth 

Misskey も Mastodon も `yes` でないときだけ試す第 3 の系統。

- `GET /`(HTML)の先頭 64 KiB だけ読み、`<link rel="indieauth-metadata">`、無ければ `rel="authorization_endpoint"` と `rel="token_endpoint"` を探す。HTTP の `Link` ヘッダも見る
- `indieauth-metadata` があればそれを読む(同じホストのときだけ)
- 結果は `api=""`、`auth=indieauth`。API の系統は分からない(Micro.blog は独自、WordPress はプラグイン次第)ので、方式だけを返す
- client_id はアプリの URL。アカウントはホストではなくブログの URL
- 入力は今までどおりホストだけ(1 節)。IndieAuth はそのホストのホームページを見る。ブログ URL を扱うのはアプリ側

## 12. 応答の読み方の追加 

- Content-Type はメディアタイプ部分だけで判断する(NodeInfo の引用符なし `profile=` 対策)
- 401 の本文が JSON として正しく、Mastodon の `{"error": "..."}` 形なら、Content-Type が `text/plain` でも `yes` にする(Mitra)。`text/html` で本文が空の 401(snac)は区別できないので `unknown` のまま
- 3xx で `Location` が別ホスト・サブドメインなら、追わずに `redirect_to` として記録する(apex → www、GoToSocial、Akkoma)。判定は `no` のまま。アプリが利用者に確認して改めて `Resolve` する

## 13. 参考情報 `info` と機能 `features`

### `info` 

判定に使わない参考情報。追加のリクエストはせず、読んだものだけを入れる。

| キー | 中身 |
|---|---|
| `software` | NodeInfo の name、version、repository、homepage |
| `protocols` | NodeInfo の protocols |
| `open_registrations` | 真偽値 |
| `usage` | users.total、activeMonth、localPosts(自己申告。順位付けに使わない) |
| `metadata` | NodeInfo の metadata をそのまま。上限 16 KiB、超えたら入れない |
| `mastodon_version` | v2 instance の `version`(読んだときだけ) |
| `api_versions` | v2 instance の `api_versions`(あれば) |
| `nodeinfo_checked_at` | NodeInfo を確かめた時刻 |

別ホストを指す NodeInfo は読まず、`nodeinfo: other_host` と記録する。文字列は 1 項目 200 文字、配列は 32 個まで。

### `features`

クライアントが要る機能の有無。判定とは別に、アプリが求めたときだけ API 系統ごとに 1 回問い合わせる。

| 機能 | Misskey 系 | Mastodon 系 |
|---|---|---|
| カスタム絵文字 | `POST /api/emojis` が 200 | `GET /api/v1/custom_emojis` が 200 |
| 検索 | `POST /api/meta` の `policies.canSearchNotes` など(非ログイン時の値) | v2 instance の `configuration.search.enabled` |

絵文字一覧そのものは持たない(数百 KiB になる)。有無と取得先だけ。

## 14. 再取得の間隔 

| 記録 | 間隔 |
|---|---|
| auth が決まった | 7 日 |
| 未対応 | 1 日 |
| `undetermined` | 1 時間 |
| NodeInfo の文書 | 1 日。`Cache-Control: max-age` が長ければそれに従い、上限 7 日 |
| `/.well-known/nodeinfo` | max-age に従い、上限 7 日。文書の場所しか書いていないため |

- ETag か Last-Modified があれば条件付きで取る(実測で 304 を返したのは 20 台中 6 台。Mastodon 系、PeerTube、wafrn)。304 なら確認時刻だけ更新
- NodeInfo の name か version が前回と違えば、判定の記録を間隔を待たずに失効させる。名前で分岐するのではなく「変化」を合図にするだけ
- ログイン失敗などでアプリが食い違いを報告したら失効させる(`Invalidate`、docs/API.md)

## 15. 非公開アドレスの許可

標準では 2 節どおり拒否する。呼び出し側がオプション(Go: `Options.AllowPrivate`、PHP: コンストラクタ引数)で明示したときだけ、`addresses.json` の `blocked` に入るアドレスへも接続する(自前の LAN 内サーバーやテスト用)。許可しても記録は通常どおり行い、`non_public` は立てない。既定値は拒否で、CLI もフラグ(`-allow-private`)を付けたときだけ許可する。

## 16. 保存形式 schema 1 

Store の JSON に `"schema": 1` を入れ、Go と PHP で同じ形にする。ホストごとに判定・段階・OAuth エンドポイント(`source: metadata | convention`)・`info`・probe ごとの結果・時刻を持つ。時刻は RFC 3339 の UTC、値が無いときはキーごと省く。

## 17. 足すベクタ

pixelfed、bridgy-fed、lemmy、peertube、pleroma(v1)、fedibird(v2、メタデータなし)、iceshrimp-net(メタデータあり、PKCE なし)、meisskey(サインイン方式なし)、firefish、mitra(text/plain の JSON 401)、snac(未判定)、redirect-to-www、redirect-to-subdomain、indieauth、nodeinfo-conditional-304、nodeinfo-version-changed、allow-private(許可時に接続する)
