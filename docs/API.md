# ライブラリ API 設計(草案)

状態: 草案。判定フローの次版は spec/SPEC.md の 9 節以降。fedisum に組み込む前に固める。決まるまでは v0 として互換を気にせず変える。

## 1. 責務の線引き

fediprobe が答えるのは「このホストに、どの API で、どの方式でログインできそうか。それはどこで、どれくらい確かか」まで。

| fediprobe がする | アプリがする |
|---|---|
| 入力の正規化、非公開アドレスの拒否 | 許可ホスト(fedisum の allowed_hosts)の判定。**probe より前に**行う |
| 機能 probe と判定、根拠と確度 | 認可画面へのリダイレクト、state・PKCE verifier の保持 |
| ログインに使うエンドポイントの提示 | アプリ登録(`/api/v1/apps` など)とその保存、トークン交換 |
| 結果の保存と再利用、再 probe の判断 | ログイン後の API 呼び出し、権限・機能差の扱い |
| アプリからの「記録が違った」報告の受け付け | 失敗を見つけたら報告する |

## 2. 提供できる情報 / できない情報

トークンなしで、何も作らないリクエストだけで分かる範囲に限る。

**提供する**
- API の系統: `misskey` / `mastodon` / なし
- ログイン方式: 確認できたものを推奨順に。`miauth`、`misskey-oauth2`(PKCE 必須)、`mastodon-oauth`
- OAuth のエンドポイント: 認可・トークン・アプリ登録、scope 一覧、PKCE(S256)対応。RFC 8414 メタデータから読む。メタデータが無い Mastodon 系(Friendica、古い Mastodon)は慣例のパス(`/oauth/authorize`、`/oauth/token`、`/api/v1/apps`)を「慣例」と明示して返す
- 確度: 判定済み / 保留(理由: WAF などのブロック、レート制限、サーバーエラー、接続エラー)
- 根拠: probe ごとの結果(デバッグ、テストベクタ作成用)
- 参考情報: NodeInfo の実装名・バージョン(判定には使わない)
- いつ調べたか、保存済みの結果か

**提供しない / できない**(トークンが要る、または何かを作ってしまう)
- アプリ登録が受け付けられるか(登録すると相手にアプリが作られる。初回ログイン時にアプリ側で確認)
- 求める scope・権限が実際に通るか、ログインが成功するか
- ミュート・フィルタ・ワードミュートなどログイン後の API の有無や版
- レート制限の値、ストリーミングの有無

早期終了のため、ログイン方式の一覧は網羅ではない(MiAuth が見つかれば Misskey の OAuth2 は調べない)。

## 3. Go の型(案)

```go
// Server は一つのホストについて分かったこと。JSON 形はそのまま Store と PHP 実装との共通形式。
type Server struct {
    Host      string
    API       API          // "misskey" | "mastodon" | ""
    SignIn    []Method     // 確認できた方式。先頭が推奨。空なら未対応か保留
    OAuth     *OAuthServer // OAuth を使う方式があるとき
    Software  Software     // 参考。判定に使わない
    Status    Status       // "ok" | "undetermined"
    Reason    Reason       // Status が undetermined のとき: "blocked" | "rate_limited" | "server_error" | "network"
    Evidence  map[string]Outcome // probe 名 → yes/no/unknown
    CheckedAt time.Time
    Cached    bool         // 相手に問い合わせず保存済みの結果を返した
}

type OAuthServer struct {
    Source                string   // "metadata"(RFC 8414)| "convention"(慣例のパス)
    AuthorizationEndpoint string
    TokenEndpoint         string
    RegistrationEndpoint  string   // Mastodon の app_registration_endpoint、慣例なら /api/v1/apps
    Scopes                []string // メタデータの scopes_supported。慣例なら空
    PKCES256              bool
}

func (s Server) Preferred() Method // SignIn の先頭、無ければ ""
```

エンドポイントは **https で対象ホストと同じホストのものだけ採用**する(別ホストを指すメタデータは無視し、根拠に残す)。アプリがクライアント情報やコードを別ホストへ送らないようにするため。

## 4. Resolver(案)

```go
r := fediprobe.NewResolver(prober, store)

srv, err := r.Resolve(ctx, "@user@example.social")
// err: ErrInvalidHost(入力がホストでない)、ErrNonPublic(非公開アドレス、記録しない)、Store のエラー

// ログインや API 呼び出しが記録と食い違ったら報告する。次の Resolve で再 probe する
// (保留の記録には効かない。ブロック中の相手を叩き直さないため)。
r.Invalidate(ctx, host, "token endpoint 404")
```

- 現在の `Resolve(ctx, input, stale bool)` の `stale` 引数は `Invalidate` に置き換える
- 非公開アドレスはエラーで返す(使える情報が無いため)
- 同じホストへの同時の問い合わせは 1 回の probe にまとめる(Go のみ。PHP は Store 側のロック)
- 将来: ログイン後にアプリが知った事実(登録できた、HTL の scope が通った)を `Observe` で受け取り記録する。探索ループやテストベクタ作りに使う

## 5. 安定性

- 型の名前と JSON のキーは Go・PHP・spec で揃える。Store の JSON に `"schema": 1` を入れ、形を変えるときは上げる
- `Evidence` のキーと値は増えることがある。アプリは `API`・`SignIn`・`OAuth`・`Status` だけを見て分岐する
- fedisum に組み込んで動いたら v0.1.0 のタグを打つ。GitHub 公開はその後

## 6. fedisum での使い方(想定)

1. ログイン画面でホストを受け取る → allowed_hosts を確認 → `Resolve`
2. `Preferred()` で分岐: `miauth` は今の流れ、`mastodon-oauth` は登録(`RegistrationEndpoint`)→ x/oauth2 で認可(PKCE があれば付ける)、`misskey-oauth2` は x/oauth2 + PKCE
3. `Status == undetermined` なら「今は判定できない、時間をおいて」と表示。SignIn が空で ok なら「未対応のサーバー」
4. 認可・トークン交換・HTL 取得が記録と食い違ったら `Invalidate`
