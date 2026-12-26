# fediprobe 判定フロー仕様

Fediverse サーバーが話す API とログイン方式を、実装名ではなく機能 probe で判定する手順。言語に依らない定義はこの文書と同じディレクトリの JSON で、各言語の実装(Go: リポジトリ直下、PHP: `php/`)は同じ JSON をテストで通す。食い違ったときは JSON が正。

- `vectors/*.json`: サーバーの応答と、期待する判定・送るリクエストの順番(10 節)
- `hosts.json`: 入力の正規化(1 節)
- `inputs.json`: 入力の解釈 (任意の前段、1 節)
- `addresses.json`: 接続してよいアドレス(2 節)
- `policy.json`: 再取得の間隔と Cache-Control の読み方(8 節)
- `store.json`: 保存形式 schema 1 の見本。Go と PHP が読み書きして同じ JSON に戻ること(9 節)
- `webfinger.json`: アカウントのドメインからサーバーのホストを引く任意の部品(1 節)

## 原則

2026-12 の調査(`docs/SURVEY-2026-12.md`、FediDB 上位 50 と互換実装、約 70 ホスト)から決めたこと。

1. **実装名で分岐しない**。fork や互換実装(Elythia、Seiran、Firefish、kmyblue、vutuv など)は名乗りが当てにならず、また増え続ける。判定は機能 probe だけで行い、NodeInfo の名前は記録と説明に使う
2. **自己申告の版は判定に使わない**。互換実装は Mastodon の古い版を名乗る(Pleroma は `2.7.2 (compatible; …)`、Pixelfed は `3.5.3`、fedibird は `4.2.13`)
3. **メタデータの有無は実装ごとに違う**。RFC 8414 を出すのは Mastodon 本家と一部の互換実装だけ。無いときの慣例パスは仕様として固定で持つ
4. **未対応は NodeInfo で説明できる**。Lemmy、PeerTube、NodeBB などを識別するための probe は足さない
5. **リダイレクトするホストは代表にしない**。移転・終了の途中のことがある。調査では同じ実装の別サーバーを選ぶ

## 1. 入力

### ホストの正規化

`Host`、`https://host/`、`@user@host`、`user@host` を `host[:port]` にする。同じサーバーが一つのキャッシュキーになるよう、小文字にし、末尾のドットと `:443` を落とし、ASCII 以外を含むラベルは小文字にしてから Punycode(RFC 3492、`xn--` 付き)にする。UTS 46 の写像や Unicode 正規化はしない(全実装で同じ単純な手順にするため)。前後の空白と先頭の `@` を除き、`/` を含まなければ最後の `@` より後をホストとみなす。スキームは http / https のみ。パス(`/` を除く)、クエリ、フラグメント、ユーザー情報、空のホストはエラー。

Resolve の入力はこの正規化を通る(Go: `NormalizeHost`、PHP: `Host::normalize`)。IndieAuth もホストのホームページを見るだけで、ブログの URL を扱うのはアプリ側。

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

### アカウントのドメインとサーバーのホスト (任意の部品)

アカウントのドメインとサーバーのホストが違うことがある(WebFinger の委任、Mastodon の `LOCAL_DOMAIN` ≠ `WEB_DOMAIN`)。Resolve とパーサは照会しないので、acct 入力(`@user@domain`)のときにアプリが任意で呼ぶ別の部品として `LookupAccountHost(user, domain)`(PHP: `lookupAccountHost`)を持つ。返したホストを Resolve する。

- `GET https://{domain}/.well-known/webfinger?resource=acct:{user}@{domain}`、`Accept: application/jrd+json, application/json`。`domain` は上の正規化を通す。`user` は空、`@` `/` `?` `#` 空白を含むときは入力の誤り(照会しない)。`user` の RFC 3986 非予約文字(英数字と `-._~`)以外は UTF-8 のバイトごとに `%XX`(大文字)にする
- 2 節の制限(非公開アドレスの拒否と許可、資格情報を送らない、本文 256 KiB、User-Agent)を適用する。応答の読み方は 3 節(JSON でない・404 など)
- 200 の JRD の `links` から、`rel` が `self` で、`type` のメディアタイプが `application/activity+json`、または `application/ld+json` で `profile` パラメータが `https://www.w3.org/ns/activitystreams` のもののうち、`href` が https の絶対 URL である最初のものを選び、その正規化したホスト(1 節、`host[:port]`)を返す。http の self は飛ばす。self のホストには接続しない
- 3xx で `Location` が https の絶対 URL なら 1 回だけ追う(Mastodon は LOCAL_DOMAIN 側で WEB_DOMAIN へリダイレクトさせる構成がある)。フラグメントは落とす。追った先にも同じ制限(非公開アドレスだけなら `non_public`)。2 回目のリダイレクトと、https の絶対 URL でない `Location` は追わない
- 結果とエラー(`webfinger.json` の `expect.error`):
  - `unknown`(Go: `ErrAccountHostUnknown`、PHP: `AccountHostUnknown`): self が無い、404 などの 200 以外、JSON でない、追わないリダイレクト。アプリは domain をそのまま Resolve すればよい
  - `temporary`(Go: `ErrAccountHostTemporary`、PHP: `AccountHostTemporary`。理由 `rate_limited` / `server_error` / `network` をメッセージに持つ): 429・5xx・接続エラー(追った先も同じ)
  - `non_public`(`ErrNonPublic` / `NonPublic`)、入力の誤り(`invalid`)
- 結果は保存しない(キャッシュはアプリの任意)

### 対象外の入力

- サブパスに置いたサーバー(例 `https://example.com/blog` の WordPress)は、Resolve の入力がホストのみなので対象外。probe はホストの `/` 直下のパスだけを見る

## 2. 接続先の制限と非公開アドレスの許可

- `addresses.json` の `blocked` に入るアドレスには接続しない。接続できるアドレスが残らなければ結果は `refused`(エラー `non_public`。Go: `ErrNonPublic`、PHP: `NonPublic` 例外。記録しない)。IPv4 射影アドレスは IPv4 として判定する。検査したアドレスにそのまま接続する(名前を引き直さない。DNS rebinding 対策)
- リダイレクトは追わない(3 節)。プロキシ環境変数は使わない
- トークン・Cookie などの資格情報は送らない
- 応答本文は 256 KiB まで読む(ホームページは 64 KiB、4 節)
- 対象ホスト以外に送るのは、別ホストを指す IndieAuth メタデータ文書の 1 本だけ(4 節。ほかに任意の部品 `LookupAccountHost` が追うリダイレクト先の 1 本、1 節)。上の制限(非公開アドレスの拒否と許可、リダイレクトを追わない、資格情報を送らない、本文の上限)は対象ホストと同じに適用する。ただし、その別ホストが非公開アドレスだけでも `refused` にはせず(対象ホストの記録は通常どおり)、メタデータを読めなかったものとして扱う。そのリダイレクトは `redirect_to` に記録しない

標準では上のとおり拒否する。呼び出し側が明示したときだけ、`blocked` に入るアドレスへも接続する(自前の LAN 内サーバーやテスト用)。Go は `Prober.AllowPrivate`(すべての probe)か `Options.AllowPrivate`(その `Probe` 1 回だけ)。非公開アドレスへの接続はどちらでも使い回さない(許可を切った後に、許可中に作った接続が再利用されないため)、PHP は `CurlTransport` のコンストラクタ第 3 引数 `allowPrivate`。許可しても記録は通常どおり行い、`non_public` は立てない。CLI はフラグ `-allow-private` を付けたときだけ許可する。

## 3. 応答の読み方

一回のリクエストの応答を、上から順に当てはめる。

| 応答 | 結果 |
|---|---|
| 接続エラー・タイムアウト | `unknown`(打ち切り、理由 `network`) |
| 404, 405, 410, 501 | `no` |
| 429 | `unknown`(打ち切り、理由 `rate_limited`) |
| 5xx | `unknown`(打ち切り、理由 `server_error`) |
| 3xx | `no`(追わない。下記の `redirect_to`) |
| Content-Type のメディアタイプが JSON(`application/json` か `+json`)でない、または本文が JSON でない | 401・403 なら `unknown`(理由 `blocked`。WAF・チャレンジページ。打ち切らない)、それ以外は `no`(SPA の 200 HTML など) |
| それ以外 | 各 probe が本文を読む |

「打ち切り」になったら、残りの probe は送らない。判定保留(`undetermined`)の理由 `reason` は、最初に `unknown` になった probe の理由。

- **Content-Type** はメディアタイプ部分(`;` より前)だけで判断する。パラメータが壊れていても型が読めればよい(NodeInfo の引用符なし `profile=http://…#`。Akkoma・Mobilizon・Funkwhale)
- **Mitra の text/plain 401**: `mastodon_htl` に限り、401 で Content-Type が `text/plain`、本文が JSON として正しく Mastodon の `{"error": "<空でない文字列>"}` 形なら `yes` にする。他の型(`text/html` など)や他の状態コードでは認めない。`text/html` で本文が空の 401(snac)は区別できないので `unknown`(blocked)のまま
- **3xx の `redirect_to`**: `Location` が http か https の絶対 URL で、そのホスト(1 節の正規形。スキームの既定ポート `:443` / `:80` は落とす)が対象ホストと違えば、追わずに `redirect_to` として記録する。記録するのは一回の probe で最初に見たものだけ。同じホスト内のリダイレクト(`/` → `/about`)と相対 URL は記録しない。判定は `no` のまま。アプリが利用者に確認して、改めてそのホストを `Resolve` する(apex → www、API だけサブドメインへ送る GoToSocial・Akkoma)

## 4. probe

リクエストヘッダは `Accept: application/json`(ホームページだけ `text/html, application/xhtml+xml`)、本文があるときは `Content-Type: application/json`、それと利用者が名乗る `User-Agent`。

| 名前 | リクエスト | `yes` の条件 |
|---|---|---|
| `misskey_htl` | `POST /api/notes/timeline` 本文 `{"limit":1}` | 200 で JSON 配列、または `{"error":{"code":"<空でない文字列>"}}` |
| `miauth` | `POST /api/miauth/{UUID v4}/check` 本文 `{}`。UUID は毎回新しく作る | 200 で `ok` が真偽値のオブジェクト |
| `mastodon_htl` | `GET /api/v1/timelines/home` | 401・403・422 で `error` が空でない文字列、または 200 で JSON 配列。text/plain の 401 は 3 節 |
| `oauth_metadata` | `GET /.well-known/oauth-authorization-server` | 200 で `authorization_endpoint` と `token_endpoint` がどちらも https の絶対 URL(別ホストでもよい) |
| `v2_instance` | `GET /api/v2/instance` | 200 で JSON オブジェクト |
| `indieauth` | `GET /`、必要なら続けて IndieAuth メタデータ | 下記 |
| `nodeinfo` | `GET /.well-known/nodeinfo`、続けてその href | 下記。**判定には使わない** |

条件に合わない JSON は `no`。

### OAuth メタデータ

- 認可・トークンのエンドポイントは、**https の絶対 URL なら別ホストでも採用する**(認可基盤を別ホストに置く構成)。どちらかが https でない(http、空、相対など)なら `oauth_metadata=no` と記録し、メタデータは無いものとして扱う
- `code_challenge_methods_supported` に `S256` があれば `pkce_s256=true`
- `scopes_supported` は文字列だけを取り、128 件で打ち切る(各 200 文字まで)。kmyblue は 32 件を超える。他の配列(`protocols`、`api_versions` など)は 32 個まで
- Mastodon の `app_registration_endpoint` が https の絶対 URL なら(別ホストでも)アプリ登録先に使う。無いか https でなければ慣例の `https://{host}/api/v1/apps` にする。Misskey の OAuth2 には登録先を付けない
- `revocation_endpoint` が https の絶対 URL なら、別ホストでも `oauth.revocation_endpoint` に記録する。無いか https でなければ付けない。メタデータ自体の採用は変えない。Misskey の OAuth2 でも Mastodon でも同じに読む。IndieAuth のメタデータでも同じに読む
- 失効先は宣言された値だけを記録する。宣言が無いときに慣例のパスを補うことはしない。アプリ登録先と違って、失効はログインの成立に要らない。慣例の段階の実装がすべて同じパスで失効を受けるとも限らない。宣言の有無そのものが、失効を受け付けるかどうかを知る手がかりになる。慣例のパスで試したいアプリは、空のときに自分で組み立てる
- 別ホストのエンドポイントは記録するだけで、問い合わせない
- **Mastodon 側で使えるメタデータ**: Mastodon 側(主判定が `mastodon` の通常の経路、`also_mastodon` の `secondary`、Misskey にサインイン方式が無く Mastodon で判定する経路、保存済みの記録に後から Mastodon 側を足す経路のすべて)では、`oauth_metadata=yes` に加えて、`scopes_supported` に `read` か `write`(完全一致の文字列)があるときだけメタデータを使う。128 件の打ち切りの前の配列全体で調べる
  - 理由: Misskey のフォーク(pawkey・shorkey など、Sharkey 系)は Misskey の OAuth2 用のメタデータ(`read:account` などの Misskey の scope だけ、`app_registration_endpoint` なし)を同じ場所に出す。これを Mastodon 側に使うと、Mastodon クライアントの scope(`read`・`write`)が通らない見込みが高い
  - `scopes_supported` が無い・空の配列・文字列を 1 つも含まない(配列でないなど)ときは、判断材料が無いので**従来どおり使う**(段階を下げない)。既存のベクタでは、Mastodon 系の実測ベクタ(kmyblue・Iceshrimp.NET・bridgy-fed・littlefedi など)はどれも `read`・`write` を含み、scope の無いメタデータは作例(`mastodon-pkce`、`allow-private`、`nodeinfo-other-host`)だけで、これらの判定を変えないためでもある
  - 使えないメタデータのとき、Mastodon 側はメタデータが無いホストと同じに進む: `v2_instance` を読み、段階 `v2` / `v1`、慣例のエンドポイント(`/oauth/authorize`、`/oauth/token`、`/api/v1/apps`)。PKCE・scope 一覧は付けない
  - `probes.oauth_metadata` は `yes` のまま(文書そのものは 200 で読めた。probe の値は文書の有無の証拠で、どちらの側が使ったかは表さない)。Mastodon 側で使わなかったことは、`oauth_metadata=yes` と `v2_instance` が並んで記録されることで分かる
  - Misskey 側(`misskey-oauth2`、6 節)の採用条件は変えない(scope は見ない)。そのため同じホストで、主の `oauth`(Misskey 側、メタデータから)と `secondary.oauth`(Mastodon 側、慣例パス)が別物になることがある

### `external`

採用した `oauth` のエンドポイント(`authorization_endpoint`、`token_endpoint`、`revocation_endpoint`、`registration_endpoint`)のどれかが対象ホストと違うホストなら、`oauth.external: true` を付ける(全部同じホストなら付けない)。ホストの比較は 1 節の正規化(小文字、末尾のドットと `:443` を落とす、非 ASCII ラベルは Punycode)をした後の `host[:port]` で行う。アプリはこれを見て、クライアント情報やコードを別ホストへ送ることを利用者に示せる。

### `/api/v2/instance`

`version` を `info.mastodon_version` に、`api_versions` の整数値(キー順に 32 個まで)を `info.api_versions` に入れる。`api_versions.mastodon` が正の整数なら `mastodon_api_version` に記録する(解釈しない)。`configuration.search.enabled` の真偽値は features の検索に使う(7 節)。

### IndieAuth

Misskey も Mastodon も `yes` でないときだけ試す第 3 の系統。Mastodon API と IndieAuth の両方を持つもの(WordPress + ActivityPub + Enable Mastodon Apps)は Mastodon で判定し、IndieAuth は調べない。

- `GET /` の先頭 64 KiB だけ読む。401・403 は Content-Type に関わらず `unknown`(blocked)、2xx 以外は `no`
- HTTP の `Link` ヘッダを先に、次に本文(Content-Type が `text/html` か `application/xhtml+xml` のとき)の `<link>` を見る。rel は空白区切りの各値を小文字で比べ、同じ rel は最初に見つけたものを使う。href はホームページ `https://{host}/` を基準に絶対 URL にし、HTML の文字参照(`&amp;` など)は戻す
- `rel="indieauth-metadata"` が https の絶対 URL なら、そのメタデータを JSON で 1 回だけ取る。同じホストならパスとクエリを、別ホストなら(フラグメントを除いた)その URL を、2 節の制限のもとで取りに行く。`authorization_endpoint`・`token_endpoint`(どちらも https の絶対 URL。別ホストでもよい)、`revocation_endpoint`(https の絶対 URL なら記録し、そうでなければ付けない)、`scopes_supported`(128 件まで)、`S256` の有無を読む。結果の `source` は `metadata`
  - メタデータの取得結果はそのまま `indieauth` の値になる: 404 など・JSON でない・エンドポイントが無いか https でない → `no`(下の rel には戻らない)。401・403 の非 JSON → `unknown`(blocked)。429・5xx・接続エラー → 打ち切り(`unknown`、理由付き)
  - 別ホストが非公開アドレスだけで接続を拒否したとき(2 節)は、メタデータを読めなかったものとして下の rel に戻る(rel も無ければ `no`)。対象ホストは `refused` にしない
  - `rel="indieauth-metadata"` が https でない(http など)ときは取りに行かず、下の rel に戻る
- メタデータを使わないときは `rel="authorization_endpoint"` と `rel="token_endpoint"` を使う。どちらも https の絶対 URL なら(別ホストでも。Micro.blog の独自ドメイン、indieauth.com への委任)採用し、結果の `source` は `link`、scope・PKCE は不明(空・false)。片方しか無い、どちらも無い、https でないときは `no`
- 別ホストのエンドポイントを採用したら `oauth.external: true`(上の `external`)
- 結果は `api=""`、`auth=indieauth`。API の系統は分からない(Micro.blog は独自、WordPress はプラグイン次第)ので、方式だけを返す。client_id はアプリの URL、アカウントはホストではなくブログの URL(アプリ側の責任)

### NodeInfo

`links` のうち rel が `http://nodeinfo.diaspora.software/ns/schema/2.` で始まるものから rel の文字列が最大のものを選ぶ。href のホスト(ポート込み、大文字小文字無視)が対象ホストと同じときだけ、そのパスとクエリを取りに行く。別ホストなら取りに行かず `nodeinfo: other_host` と記録する。`software.name` が空でなければ `yes` で、内容を `info` に入れる(7 節)。再取得と条件付き取得は 8 節。

## 5. 順番

1 本ずつ送り、分かった時点で止める。

1. `misskey_htl`
2. `yes` なら `miauth`。`yes` でなければ `oauth_metadata`。サインイン方式が決まれば(`miauth`、または S256 付きのメタデータ)、既定では Mastodon のパスは送らない
   - Misskey 側でサインイン方式なしに確定したとき(6 節。`miauth`・`oauth_metadata` に `unknown` が無く、打ち切りもない)は、続けて Mastodon 側(下の「Mastodon 側」)へ進む
   - 呼び出し側が `also_mastodon`(Go: `Options.AlsoMastodon` / `Resolver.AlsoMastodon`、PHP: `probe()` の第 3 引数 / `Resolver` の第 5 引数)を求めたときは、サインイン方式が決まった後(打ち切りでないとき)にも Mastodon 側へ進み、結果を副(`secondary`、6 節)として記録する
3. `misskey_htl` が `yes` でなければ `mastodon_htl`。`yes` なら `oauth_metadata`、それが Mastodon 側で使えるメタデータ(4 節)でなければ(`no`・`unknown` のうち打ち切りでないもの、または `yes` でも scope が Misskey 形式だけ)`v2_instance`
4. どちらの HTL も `yes` でなければ `indieauth`(`GET /`、メタデータがあればもう 1 本。別ホストのこともある)
   - 呼び出し側が `no_indieauth`(Go: `Options.NoIndieAuth` / `Resolver.NoIndieAuth`、PHP: `probe()` の第 4 引数 / `Resolver` の第 6 引数)を求めたときは、この確認を送らない。`probes` に `indieauth` は出ない。どちらの API も答えないホストは未対応として返る。IndieAuth の結果を使わないアプリが、ホームページへの 1 本と、別ホストのメタデータへの 1 本を省くための設定である。ホームページが 401・403 を返すホストが判定保留になることも避けられる
5. 呼び出し側が求めたときだけ(Resolver では 8 節の期限が来たとき)、最後に `nodeinfo`。それまでに打ち切っていたら送らない(副の側の打ち切りも含む)

**Mastodon 側**(2 から進むとき): `mastodon_htl`。`yes` なら、同じ probe の中で Misskey 側が `oauth_metadata` を取っていればその結果を使い回し(送り直さない)、取っていなければ取る。それが Mastodon 側で使えるメタデータ(4 節。Misskey 側が取ったものにも同じ規則)でなければ `v2_instance`。保存済みの記録に後から Mastodon 側だけを足すとき(8 節)は、Misskey 側が以前に取ったメタデータは使い回さず、`mastodon_htl=yes` なら取り直す。

| 結果 | リクエスト |
|---|---|
| Misskey API + MiAuth | timeline、miauth の 2 本 |
| Misskey API、MiAuth なし、S256 付きのメタデータ | 上 + OAuth メタデータの 3 本 |
| Misskey API、サインイン方式なし | 上 + Mastodon timeline の 4 本(未対応か、Mastodon timeline が `yes` なら Mastodon で判定。メタデータが無ければ + `/api/v2/instance` の 5 本) |
| `also_mastodon`、Misskey API + MiAuth | timeline、miauth、Mastodon timeline の 3 本。`yes` なら + OAuth メタデータの 4 本、メタデータが無ければ + `/api/v2/instance` の 5 本 |
| `also_mastodon`、Misskey API + OAuth2 | timeline、miauth、メタデータ、Mastodon timeline の 4 本(同じ probe で取ったメタデータは使い回す)。メタデータが Mastodon 側で使えなければ(scope が Misskey 形式だけ)+ `/api/v2/instance` の 5 本 |
| 保存済みの Misskey の記録に Mastodon 側だけ足す(8 節) | Mastodon timeline の 1 本。`yes` なら + OAuth メタデータ(misskey-oauth2 の記録でも取り直す)の 2 本、メタデータが無ければ + `/api/v2/instance` の 3 本 |
| Mastodon API、メタデータあり | Misskey timeline(404)、Mastodon timeline、OAuth メタデータの 3 本 |
| Mastodon API、メタデータなし(または Mastodon 側で使えないメタデータ、4 節) | 上 + `/api/v2/instance` の 4 本 |
| IndieAuth / どちらでもない | timeline 2 本、ホームページ(+ IndieAuth メタデータ。別ホストのこともある)。`no_indieauth` のときは timeline 2 本だけ |

表の「メタデータあり」「メタデータが無ければ」は、Mastodon 側については 4 節の「Mastodon 側で使えるメタデータ」かどうかを指す。

NodeInfo を読むときは各 +2 本(条件付き取得では 1 本のこともある、8 節)。

Mastodon のアプリ登録(`POST /api/v1/apps`)は probe しない。最初のログイン時の登録がその確認になる。

## 6. 判定と `mastodon_stage`

| 条件 | api | sign_in | oauth |
|---|---|---|---|
| `misskey_htl=yes` かつ `miauth=yes` | `misskey` | `miauth` | なし |
| `misskey_htl=yes` かつ `oauth_metadata=yes` かつ `pkce_s256` | `misskey` | `misskey-oauth2` | メタデータ(PKCE 必須なので S256 が無ければ採用しない。別ホストなら `external`) |
| `misskey_htl=yes` でそれ以外、かつ `mastodon_htl=yes` | `mastodon` | `mastodon-oauth` | 下の段階による(メタデータは S256 が無くても採用。ただし scope が Misskey 形式だけなら使わない、4 節)。`secondary: {"api": "misskey"}` |
| `misskey_htl=yes` でそれ以外 | `misskey` | なし(`miauth`・`oauth_metadata`・`mastodon_htl` のどれかが `unknown` なら `undetermined`) | なし |
| `mastodon_htl=yes` | `mastodon` | `mastodon-oauth` | 下の段階による |
| `indieauth=yes` | なし | `indieauth` | ホームページから(4 節) |
| どれでもない | なし | なし(`misskey_htl`・`mastodon_htl`・`indieauth` のどれかが `unknown` なら `undetermined`) | なし |

- IndieAuth の `unknown`(ホームページ・メタデータの 401・403、打ち切り)も `undetermined` に数える
- `no_indieauth` のときは表の最後の行になる。`undetermined` になるかどうかは、2 本の timeline の結果だけで決まる
- 両 API を話す実装(Seiran、Firefish、Catodon、旧 Iceshrimp など)は、Misskey 側に使えるサインイン方式があれば Misskey ネイティブで読む。無ければ Mastodon 側で読む(上の表の 4 行目)
- AT Protocol(Bluesky PDS)を兼ねるもの(Seiran、Bridgy Fed)の AT 側は範囲外。probe しない

### 副 `secondary`

ホストがもう一方の API も話すことが分かったとき、主の判定とは別に `secondary` に記録する。形は Server の一部と同じキー(`api`、`mastodon_stage`、`mastodon_api_version`、`sign_in`、`oauth`)。

- Misskey で判定し `also_mastodon` で Mastodon 側を調べ、`mastodon_htl=yes` だったとき: `{"api": "mastodon", "mastodon_stage": …, "sign_in": ["mastodon-oauth"], "oauth": {…}}`。段階と `oauth` は下の Mastodon 系の段階と同じ規則(Misskey 側が読んだメタデータも、Mastodon 側で使えるもの(4 節)なら使う。Misskey 側が `misskey-oauth2` に採用したメタデータでも、scope が Misskey 形式だけなら `secondary` は `v2` / `v1` の慣例パスになる)。`mastodon_api_version` は読んだときだけ。`/api/v2/instance` を読めば `info` にも入る
- Misskey 側にサインイン方式が無く Mastodon で判定したとき: `{"api": "misskey"}`(Misskey API もあることだけ)
- `also_mastodon` で `mastodon_htl` が `yes` でなければ `secondary` は付けない。確認したことは `probes.mastodon_htl` が残ることで分かる
- 副の側(`also_mastodon` で進んだ Mastodon 側)の打ち切り(429・5xx・接続エラー)は主の判定を変えない(`undetermined` にしない、`reason` も付けない)。`secondary` は付けず、`probes` に `unknown` が残る。NodeInfo はその回は読まない。後で問い合わせ直す規則は 8 節
- `status` は `ok` か `undetermined`。上の表で `undetermined` になるか、判定の probe(`nodeinfo` 以外)で打ち切りが起きたときに `undetermined` になり、`reason` を付ける(3 節)。API とサインイン方式が分かっていても、打ち切りで段階などが決まらなければ `undetermined` とし、分かった値はそのまま返す(Mastodon のメタデータや `/api/v2/instance` が 429・5xx のとき、段階 `v1` を 7 日保持しないため)。`nodeinfo` の打ち切りは判定を変えない(8 節の back-off だけ)
- `refused` のときは結果を返さずエラー `non_public`(2 節)

### Mastodon 系の段階

`api=mastodon` の結果に `mastodon_stage` を付ける。段階は「少なくともここまで」を表す下限で、上の段階は下を含む。

| 段階 | 条件 | `oauth` |
|---|---|---|
| `v1` | `mastodon_htl=yes` のみ | 慣例(`source: convention`): `/oauth/authorize`、`/oauth/token`、`/api/v1/apps`。scope 一覧なし、PKCE なし |
| `v2` | `v2_instance=yes` | 同上。`configuration` を features に使う |
| `metadata` | `oauth_metadata=yes` で、Mastodon 側で使えるメタデータ(4 節: `scopes_supported` に `read` か `write`、または scope 不明) | メタデータ(`source: metadata`)のエンドポイント・scope 一覧・PKCE。エンドポイントが別ホストでも同じ(`external: true`) |
| `api_versions` | `metadata` で、かつ v2 instance の `api_versions.mastodon` が正の整数 | 同上。その数値を `mastodon_api_version` にそのまま返す |

- メタデータがあれば判定では v2 instance を読まない。`api_versions` 段階には features の問い合わせ(7 節)で v2 instance を読んだときにだけ到達する。メタデータなしで判定中に v2 instance を読んだときは、`api_versions.mastodon` があっても段階は `v2` のまま(`mastodon_api_version` は記録する)
- features の問い合わせで v2 instance が読めれば、`v1` は `v2` に上がる
- メタデータのエンドポイントが https でない(`oauth_metadata=no`)ときは無いものとして扱い、v2 instance を読み、慣例のエンドポイントを返す
- メタデータの `scopes_supported` が Misskey 形式だけ(`read`・`write` が無い)のときも同じく無いものとして扱う。`oauth_metadata` は `yes` のまま(4 節)。実測では pawkey・shorkey(Sharkey のフォーク)がこの形
- 実測: v1 は Pleroma 2.7.0 より前(2.5.0)・Akkoma(3.20.0)・takahe・wafrn・Mitra、metadata 無し v2 は Pleroma 2.7.0 以降(2.10.2・2.12.0、2026-12-08)・Pixelfed・fedibird・GoToSocial・Friendica、metadata は Mastodon・kmyblue・hollo・vutuv・Iceshrimp.NET(PKCE なし)など、api_versions は bridgy-fed・kmyblue

## 7. 参考情報 `info` と機能 `features`

### `info`

判定に使わない参考情報。info のためだけのリクエストはせず、読んだもの(NodeInfo と v2 instance)だけを入れる。

| キー | 中身 |
|---|---|
| `software` | NodeInfo の `name`、`version`、`repository`、`homepage` |
| `protocols` | NodeInfo の `protocols` |
| `open_registrations` | NodeInfo の `openRegistrations`(真偽値のときだけ) |
| `usage` | `users.total`、`users.activeMonth`、`localPosts`(0 以上の整数のときだけ。自己申告。順位付けに使わない) |
| `metadata` | NodeInfo の `metadata` を空白を詰めた JSON のまま。16 KiB を超えたら入れない |
| `mastodon_version` | v2 instance の `version`(読んだときだけ) |
| `api_versions` | v2 instance の `api_versions`(整数値のもの、32 個まで) |
| `nodeinfo_checked_at` | NodeInfo を確かめた時刻 |

文字列は 1 項目 200 文字、配列は 32 個までに切る(`oauth.scopes` だけは 128 件まで、4 節)。NodeInfo が読めなかった(`no`・`other_host`)ときは NodeInfo 由来の項目を消し、`nodeinfo_checked_at` だけを残す。

### `features`

クライアントが要る機能の有無。判定とは別に、アプリが求めたとき(Go: `Prober.Features` / `Resolver.Features`、PHP: `features`)だけ API 系統ごとに問い合わせる(基本 2 本。絵文字リアクションの宣言がまだ見つかっていない Mastodon 系だけ、条件で 1 本足す)。値は `yes` / `no` / `unknown`。

| 機能 | Misskey 系 | Mastodon 系 |
|---|---|---|
| カスタム絵文字 `custom_emoji` | `POST /api/emojis`(本文 `{}`)が 200 で Content-Type が JSON | `GET /api/v1/custom_emojis` が 200 で Content-Type が JSON |
| 検索 `search`(非ログイン時の値) | `POST /api/meta`(本文 `{}`)の `policies.canSearchNotes` が真偽値ならその値、無ければ `unknown` | v2 instance の `configuration.search.enabled` が真偽値ならその値、無ければ `unknown` |
| 絵文字リアクション `emoji_reaction` | `yes`(リアクションは Misskey API の素の機能。追加のリクエストなし) | 宣言が 1 つでも見つかれば `yes`、見つからなければ `unknown` |

- 絵文字一覧そのものは持たない(数百 KiB になる)。本文は読まず、有無と取得先(`custom_emoji_endpoint`: `"METHOD path"`)だけ
- 絵文字の問い合わせで打ち切り(3 節)になったら検索は問い合わせず `unknown`
- API の系統が分からないホスト(IndieAuth、未対応、判定保留)には何も送らず、`custom_emoji: no`、`search: no`、`emoji_reaction: no` を返す
- `emoji_reaction` は宣言の有無だけを見る。宣言が無いことは対応なしを意味しない(宣言なしでリアクションできる実例がある)ので、API の系統が分かっているホストでは `no` にせず `unknown` にする。打ち切りで宣言を確かめられなかったときも `unknown`(手元にある宣言で `yes` が決まっていればそのまま)
- 宣言として認めるものと、出所を表す `emoji_reaction_sources`(文字列の配列、無ければ省く)の値:
  - NodeInfo の `metadata.features` 配列の `emoji_reaction` / `pleroma_emoji_reactions` / `custom_emoji_reactions` → `nodeinfo_features:<値>`。記録済みの `info.metadata` から読み、追加のリクエストはしない。自己申告だが、ここでは `yes` の根拠にだけ使い、`no` の根拠にはしない
  - instance 文書(v2 / v1)の `fedibird_capabilities` 配列の `emoji_reaction` → `instance_v2:fedibird_capabilities` / `instance_v1:fedibird_capabilities`
  - instance 文書の `pleroma.metadata.features` または `pleroma.features` 配列の `pleroma_emoji_reactions` / `custom_emoji_reactions` / `pleroma_custom_emoji_reactions` → `instance_v2:pleroma_features` / `instance_v1:pleroma_features`
  - instance 文書の `configuration.emoji_reactions` オブジェクト → `instance_v2:configuration_emoji_reactions` / `instance_v1:configuration_emoji_reactions`
  - instance 文書の `configuration.reactions.max_reactions` が正の数(glitch 系の形) → `instance_v2:configuration_reactions` / `instance_v1:configuration_reactions`。0 以下・数でないものは宣言として数えない
  - Misskey 系 → `misskey_api`(NodeInfo の宣言があればそれも足す)
- Mastodon 系では、検索で読む v2 instance の宣言を見る。どこにも宣言が見つかっていないときだけ `GET /api/v1/instance` を 1 本足して読む(v2 instance が無い、または宣言が v1 にだけあるホストがあるため)。宣言が見つかっていれば v1 は問い合わせない。形が合わないもの(配列でない、要素が文字列でない、`configuration.emoji_reactions` がオブジェクトでない)は宣言として数えない。v1 instance は宣言だけを読み、`info` や段階には使わない
- Resolver は features を記録に入れ、次の再 probe まで保持する(その間は問い合わせない。NodeInfo だけの再取得では消えない)。ただし `custom_emoji` か `search` が `unknown` なら、features の `checked_at` から 1 時間(8 節の `undetermined` と同じ間隔、`policy.json` の `undetermined`)で期限切れとし、次の Features の呼び出しで問い合わせ直す(Go: `Policy.FeaturesDue`、PHP: `Policy::featuresDue`)。`emoji_reaction` の `unknown` は期限切れにしない(宣言なしは安定した答えで、期限切れにすると宣言の無いホストへ 1 時間ごとに問い合わせ続けることになる)。`emoji_reaction` が空の記録(この項目より前の記録)は 1 回だけ期限切れとして問い合わせ直し、項目を埋める。期限は保存せず、features の値と `checked_at` から決める(schema 1 にキーは足さない)。判定の記録の期限(Resolve)には影響しない

## 8. 再取得の間隔と条件付き取得・失効・Invalidate

結果はホスト単位で保存して使い回す(Resolver)。同じホストへの同時の問い合わせは 1 回の probe にまとめる(Go のみ。PHP はプロセス単位なので Store のロックに任せる)。`non_public` は記録しない。間隔の既定値は `policy.json`。

| 記録 | 間隔 |
|---|---|
| サインイン方式が決まった | 7 日 |
| 未対応(`ok` でサインイン方式なし) | 1 日 |
| `undetermined` | 1 時間 |
| features の `custom_emoji` か `search` が `unknown` | 1 時間(features だけ。7 節。`emoji_reaction` の `unknown` は含まない) |
| NodeInfo の文書 | 1 日。`Cache-Control: max-age` が長ければそれに従い、上限 7 日 |
| `/.well-known/nodeinfo` | max-age に従い、上限 7 日。max-age が無ければ 7 日 |

- 時刻は秒単位に切り捨てて扱い、保存する。期限は「経過 ≥ 間隔」で来る
- `Cache-Control` の `no-store` / `no-cache` は max-age=0 とみなす(文書は下限の 1 日、well-known は 0)
- 判定の期限が来ていなくても NodeInfo の期限が来ていれば、NodeInfo だけを確かめる(文書の場所が分かっていれば文書の期限、分かっていなければ well-known の期限で見る)。well-known が期限内なら well-known は読まず、記録した href の文書だけを取る
- ETag か Last-Modified があれば記録し、次は `If-None-Match` / `If-Modified-Since` で条件付きに取る(実測で 304 を返したのは 20 台中 6 台。Mastodon 系、PeerTube、wafrn)。304 なら確認時刻と期限だけ更新する
- NodeInfo の取得が `unknown`(接続エラー・429・5xx・401/403 の非 JSON)なら、well-known・文書とも 1 時間後まで再取得しない(back-off)。404 などの `no` は通常の期限(上の表)に従う
- NodeInfo だけの確認で name か version が前回と違えば、判定の記録を間隔を待たずに失効させ、すぐ probe し直す(NodeInfo はいま読んだものを使う)。名前で分岐するのではなく「変化」を合図にするだけ
- `also_mastodon` の Resolver では、判定の期限が来ていなくても、次の記録には Mastodon 側だけを probe して `secondary` を足す(Misskey 側はやり直さず、`checked_at` も変えない。足した時刻を `secondary_checked_at` に記録する。Go: `Policy.SecondaryDue`、PHP: `Policy::secondaryDue`)
  - `api=misskey`、`ok` で `sign_in` があり、`probes` に `mastodon_htl` が無い記録
  - Mastodon 側が打ち切りかブロックだった記録(`mastodon_htl` が `unknown`、または `yes` で `secondary` が無い)。`secondary_checked_at`(無ければ `checked_at`)から 1 時間(`undetermined` と同じ間隔)たってから
  - 足すときは前回の Mastodon 側の probe(`mastodon_htl`、`v2_instance`、`oauth_metadata`)を消してから送る(5 節の「Mastodon 側」)。`mastodon_htl=yes` ならメタデータを 1 回取り直し、Mastodon 側の段階と `oauth`(`app_registration_endpoint` の登録先を含む)を作る。misskey-oauth2 の記録でも記録の `oauth` からは組み立てない(Misskey 側の `oauth` は登録先を持たないため)。主の `oauth` と判定は変えない
  - 取り直しが 429・5xx・接続エラーなら、ほかの副側の打ち切りと同じ(`secondary` を付けず、`probes.oauth_metadata` は `unknown`、上の 1 時間後に問い合わせ直す)。404 など(メタデータ無し)なら Mastodon 側の通常の規則(`v2_instance`、段階 `v2` / `v1`、慣例パス)で、`probes.oauth_metadata` はその結果(`no`)になる。取り直したメタデータが Mastodon 側で使えない(scope が Misskey 形式だけ、4 節)ときも同じ通常の規則で、`probes.oauth_metadata` は `yes`
  - Mastodon timeline が `yes` でなくメタデータを取らなかったとき、misskey-oauth2 の記録は `probes.oauth_metadata` を元のまま残す(MiAuth の記録では前回の Mastodon 側のものなので消えたまま)
  - NodeInfo の期限も来ていれば NodeInfo を先に確かめ、変化があれば全体を probe し直す(その probe で Mastodon 側も調べる)
  - `also_mastodon` なしの Resolve は、`secondary` の有無に関わらず記録をそのまま返す
- `no_indieauth` の Resolver は、記録をそのまま返す。確認ありで probe した記録には IndieAuth の方式が残ることがある。確認なしで probe した記録は、IndieAuth のホストを未対応として持つことがある。設定を変えても記録は失効させない。期限が来るか `Invalidate` の報告があるまで、そのまま使う
- ログイン失敗などでアプリが食い違いを報告したら(`Invalidate`、理由は 200 文字まで、空なら `invalidated`)、報告の時刻が最後の probe 以後なら、サインイン方式が決まった記録は次の Resolve ですぐ probe し直す。`undetermined` の記録には効かない(報告を記録しない。ブロック中の相手を早く叩き直さないため)。未対応の記録は報告を残すが間隔は変えない。新しい記録に報告は残さない


## 9. 保存形式 schema 1

Store の JSON は Go と PHP で同じ形で、`store.json` がその見本(両実装が読み、書き戻して同じ JSON になる)。

```json
{"schema": 1, "hosts": {"<host>": { …Record… }}}
```

- 省略できるキーを足すときは schema を上げない(`oauth.external` は省略時 `false`、`oauth.revocation_endpoint` と `secondary` と `secondary_checked_at` は省略時なし)
- `schema` が無いファイル(schema 1 より前の形)は空として読む(キャッシュなので probe し直す)。1 以外の schema はエラー
- 時刻は RFC 3339 の UTC(秒単位、`2026-12-06T00:00:00Z`)。値が無い・空のキーは省く(`probes` と、`oauth` の `source`・`authorization_endpoint`・`token_endpoint`・`pkce_s256`、`features` の `custom_emoji`・`search`・`emoji_reaction` は常に出す(`emoji_reaction_sources` は空なら省く))
- Record は Server(10 節の判定結果)に、再取得のための項目を足したもの。`cached` は保存しない

| キー | 中身 |
|---|---|
| `host` | 正規化したホスト |
| `status`、`reason` | `ok` / `undetermined`、理由 `blocked` / `rate_limited` / `server_error` / `network` |
| `api`、`mastodon_stage`、`mastodon_api_version` | 6 節 |
| `sign_in` | 確認できた方式。先頭が推奨 |
| `oauth` | `source`(`metadata` / `convention` / `link`)、`authorization_endpoint`、`token_endpoint`、`revocation_endpoint`(メタデータが宣言したときだけ)、`registration_endpoint`、`scopes`、`pkce_s256`、`external`(別ホストのエンドポイントがあるときだけ `true`。無ければ省く。省略は `false`) |
| `secondary` | 6 節。`api`、`mastodon_stage`、`mastodon_api_version`、`sign_in`、`oauth`(値の無いキーは省く) |
| `redirect_to` | 3 節 |
| `info`、`features` | 7 節(`features` は `custom_emoji`、`custom_emoji_endpoint`、`search`、`emoji_reaction`、`emoji_reaction_sources`、`checked_at`) |
| `probes` | probe 名 → `yes` / `no` / `unknown` / `other_host`(`other_host` は今は `nodeinfo` だけ。根拠。キーは増えることがある) |
| `checked_at`、`first_seen` | 最後に probe した時刻、最初に記録した時刻 |
| `secondary_checked_at` | Mastodon 側だけを後から確かめた時刻(8 節)。probe と一緒に調べたときは書かない(`checked_at` と同じ) |
| `invalidated`、`invalidated_at` | アプリの報告(8 節) |
| `nodeinfo_cache` | `well_known` と `document`(各 `etag`、`last_modified`、`checked_at`、`expires_at`)、`href`(文書のパスとクエリ) |

API の返り値(Server)は Record から再取得の項目(`first_seen`、`secondary_checked_at`、`invalidated`、`invalidated_at`、`nodeinfo_cache`)を除き、記録を相手に問い合わせずに返したとき `cached: true` を付けたもの。

## 10. テストベクタの形

```json
{
  "name": "…", "description": "…",
  "options": {"nodeinfo": true, "features": true, "allow_private": true, "also_mastodon": true, "no_indieauth": true},
  "private_address": true,
  "private_hosts": ["auth.example.com"],
  "now": "2026-12-06T00:00:00Z",
  "previous": { …Record… },
  "responses": {"POST /api/notes/timeline": {"status": 401, "content_type": "application/json", "body": "…",
                "location": "…", "headers": {"ETag": "…"}, "network_error": false}},
  "default": {"status": 404, "content_type": "text/html", "body": "…"},
  "expect": {"api": "", "auth": "", "oauth_metadata": false, "pkce_s256": false, "undetermined": false, "reason": "",
             "mastodon_stage": "", "mastodon_api_version": 0, "redirect_to": "", "software": "", "version": "",
             "oauth": {…}, "secondary": {…}, "info": {…}, "features": {…}, "record": {…}, "cached": false, "error": "",
             "probes": {"misskey_htl": "no"}, "requests": ["POST /api/notes/timeline"],
             "request_headers": {"GET /nodeinfo/2.1": {"If-None-Match": "…"}}}
}
```

- キーは `METHOD path`(クエリがあれば `?` 以降も)。MiAuth のパスは `/api/miauth/{uuid}/check` と書き、実装側は UUID v4 であることも確かめる
- 対象ホスト以外へのリクエスト(別ホストの IndieAuth メタデータ)は、キーを完全 URL `METHOD https://other.example/path` で書く(`expect.requests`・`request_headers` も同じ)。試験の側は、どのホスト宛ても試験サーバーに届け、そのホスト名でキーを作る(Go: ダイアラで試験サーバーへつなぐ。証明書が `example.com` と `*.example.com` を含むので、取りに行く別ホストは `*.example.com` にする。PHP: 試験用トランスポートが送り先を差し替える)。既存のベクタはそのまま通る
- `responses` に無いリクエストには `default` を返す。`network_error: true` は接続を切る。`location` はリダイレクト先、`headers` はその他の応答ヘッダ
- 本文・ヘッダ・期待値の `{host}` は対象ホスト(試験サーバー)に置き換える。別ホスト宛ての応答の中でも対象ホストを指す
- `options.nodeinfo` は NodeInfo も読む。`options.features` は判定の後に features を問い合わせる。`options.allow_private` は非公開アドレスへの接続を許す。`options.also_mastodon` は Mastodon 側も調べる(5 節。Prober では Probe のオプション、`previous` があれば Resolver の設定)。`options.no_indieauth` は IndieAuth の確認を送らない(5 節。付け方は `also_mastodon` と同じ)。`private_address: true` は試験サーバーを非公開アドレス(ループバック)として扱い、本来の接続制限を通す。`private_hosts` に挙げた別ホストは非公開アドレスだけのホストとして扱い、`allow_private` が無ければ接続を拒否する(リクエストは届かない)
- `previous` があれば、それを Store に入れた Resolver で `now` の時刻に Resolve(`options.features` なら Features)する。無ければ Prober で直接 probe する。`now` の既定は `2026-12-06T00:00:00Z`
- `expect.auth` は推奨の方式(`sign_in` の先頭)。`oauth_metadata` は `probes.oauth_metadata` が `yes` か、`pkce_s256` は `oauth.pkce_s256`。`probes` は常に全体を比べる。`secondary` は常に全体を比べる(書かなければ無いこと)。`oauth`・`info`・`features` は書いたときだけ全体を比べ(`features` は `options.features` のときだけ書く)、`record` は Store に残った記録のうち書いたキーだけを比べる。`error: "non_public"` はエラーを期待する
- `expect.requests` は送られたリクエストの順番そのもの(余計な 1 本も失敗)。`request_headers` は書いたヘッダの値を確かめる

`webfinger.json`(1 節の `LookupAccountHost`)は `{"cases": [{"name", "description", "user", "domain", "private_address", "private_hosts", "responses", "default", "expect": {"host" か "error", "requests"}}]}`。ケース全体の `{host}` を試験サーバーのホスト(アカウントのドメイン)に置き換えてから読む。`responses`・`default`・`private_address`・`private_hosts` はベクタと同じ。`expect.error` は `unknown` / `temporary` / `non_public` / `invalid`。

新しい実装を見つけたら、実測した応答でベクタを足し、全実装で通す。未知の実装の探索とベクタの下書きは `fediprobe-discover`(README)が行うが、仕様の外で、採用は人が行う。

### 現在のベクタ(104 件)と共通データ

`webfinger.json` は 19 ケース。

| 分類 | ベクタ |
|---|---|
| Misskey 系 | `misskey-miauth`、`misskey-miauth-anonymous-timeline`(mi.okin-jp.net で実測)、`misskey-oauth2-only`、`misskey-oauth2-without-pkce`、`misskey-oauth2-other-host`(別ホストの認可基盤)、`misskey-no-signin`(Mastodon timeline も 404)、`misskey-and-mastodon`、`firefish`、`calckey`(Firefish の旧名、実測)、`meisskey`、Misskey フォークの実測(2026-12-07、いずれも `also_mastodon` で Mastodon 側が無い): `yojo-art`・`engawa`(Mastodon パスが Misskey 形式の 404)、`yoiyami`・`groundpolis-milkey`(text/plain の 404、NodeInfo 2.0)、`cluckey`(Mastodon パスが Misskey 形式の 401 で Mastodon とは数えない)、`dolphin`(MiAuth もメタデータも 404 text/plain でサインイン方式なし、実測) |
| 両 API | `seiran`(既定では Mastodon のパスを送らない)、`seiran-also-mastodon`(`also_mastodon` で `secondary`)、`also-mastodon-not-mastodon`(Mastodon timeline が 404)、`also-mastodon-rate-limited`(副の側の 429 は主判定を変えない)、`misskey-no-signin-mastodon`(サインインなしの Misskey を Mastodon で判定、v2)、`misskey-oauth2-without-pkce-mastodon`(S256 なしのメタデータを Mastodon で使う)、`misskey-no-signin-mastodon-rate-limited`(Mastodon 側の 429 は `undetermined`)、`pawkey`・`shorkey`(Sharkey のフォーク、実測。MiAuth で判定。メタデータは Misskey の scope だけなので Mastodon 側では使わず、`secondary` は v1 の慣例パス。`pawkey` は S256 あり、`shorkey` はなし)、`misskey-oauth2-misskey-scopes-also-mastodon`(Misskey の scope のメタデータで misskey-oauth2、`secondary` の Mastodon は v2 の慣例パス)、`misskey-no-signin-mastodon-misskey-scopes`(S256 なしで Misskey の scope だけのメタデータは Mastodon 側でも使わず v1) |
| Mastodon 系 | `mastodon-pkce`(kmyblue、si.okin-jp.net で実測)、`mastodon-many-scopes`(scope 128 件まで)、`mastodon-metadata-other-host`(別ホストのエンドポイント)、`mastodon-metadata-http`(http のエンドポイントは採用しない)、`mastodon-public-home`、`misskey-error-on-mastodon-path`、`friendica`(ien.okin-jp.net で実測)、`pleroma`(Pleroma 2.12.0、v2、実測)、`pleroma-2-5`(Pleroma 2.5.0、v2 instance が 404 で v1、実測)、`pleroma-old`(v1 の作例)、`akkoma`(Akkoma 3.20.0、v2 instance が 404 で v1、実測)、`mitra`(text/plain の 401、v1)、`pixelfed`・`fedibird`(v2、メタデータなし)、`iceshrimp-net`(メタデータあり、PKCE なし)、`bridgy-fed`(api_versions)、`littlefedi`(metadata、実測)、`snapsmack`(v2、実測)、`letter`(v2、api_versions、実測)、`incestoma`(Akkoma 系、メタデータの場所が SPA の 200 HTML、v1、実測)、`mastodon-misskey-scopes`(メタデータの scope が Misskey 形式だけなら使わず v2)、`mastodon-metadata-empty-scopes`(`scopes_supported` が空なら従来どおり metadata)、`mastodon-metadata-revocation`(宣言された `revocation_endpoint` を記録する)、`mastodon-metadata-revocation-http`(http の失効先は捨て、メタデータは採用する)、`starling`(v2、api_versions.mastodon 9、実測)、`fitpub`(v2 instance が 401 で v1、エラー応答は timestamp/status/error/path の形、実測) |
| IndieAuth | `indieauth`、`indieauth-link-header`、`indieauth-other-host`(別ホストへの委任)、`indieauth-micro-blog`、`indieauth-metadata-other-host`(別ホストのメタデータを取得)、`indieauth-metadata-http`、`indieauth-metadata-other-host-private`、`indieauth-metadata-other-host-rate-limited`、`microblogpub`(ホームページの indieauth-metadata、実測。`revocation_endpoint` の宣言も含む)、`indieauth-metadata-revocation`(別ホストの失効先で `external`) |
| 未対応 | `lemmy`、`peertube`、`my`(Mastodon の HTL が 401 でも本文が problem+json の独自形式なら API とは数えない、実測)、`spa-fallback`、`no-indieauth`(確認を送らず未対応として返す) |
| 判定保留・打ち切り | `rate-limited`、`server-error-on-mastodon`、`mastodon-metadata-rate-limited`、`mastodon-v2-instance-server-error`、`nodeinfo-error-unsupported`、`misskey-miauth-network-error`、`waf-403-html`、`snac` |
| リダイレクト | `redirect-not-followed`、`redirect-to-www`、`redirect-to-subdomain` |
| NodeInfo | `nodeinfo-recorded`、`nodeinfo-other-host`、`nodeinfo-profile-parameter`、`nodeinfo-conditional-304`、`nodeinfo-version-changed` |
| 記録と失効 | `invalidated`、`features-unknown-expired`、`features-unknown-kept`、`features-known-kept`、`also-mastodon-added`(保存済みの記録に Mastodon 側だけ足す)、`also-mastodon-added-refetches-metadata`(misskey-oauth2 の記録に足すときはメタデータを取り直し、別の登録先を保つ)、`also-mastodon-added-metadata-rate-limited`(その取り直しが 429)、`also-mastodon-added-metadata-gone`(取り直しが 404 なら v2)、`also-mastodon-added-misskey-scopes`(取り直したメタデータが Misskey の scope だけなら v2 の慣例パス)、`also-mastodon-off-cached`、`also-mastodon-retry`、`also-mastodon-retry-wait` |
| 機能 `features` | `features-reaction-misskey-nodeinfo`(Misskey 系は宣言なしでも `yes`、NodeInfo の宣言を source に足す)、`features-reaction-fedibird-v2`(v2 の宣言で決まり v1 を送らない)、`features-reaction-pleroma-v1`(v2 が 404 で宣言は v1 のみ)、`features-reaction-nodeinfo-only`(宣言は NodeInfo のみ、v1 を送らない)、`features-reaction-unknown`、`features-reaction-glitch`(glitch 系の `configuration.reactions.max_reactions > 0`)(宣言なし・形違いは `unknown`) |
| 接続先 | `private-refused`、`allow-private` |
