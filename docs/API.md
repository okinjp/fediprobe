# ライブラリ API(v0)

v0 の公開 API の実際。判定フローの定義は [spec/SPEC.md](../spec/SPEC.md)(節番号はそれを指す)。v0 の間は互換を気にせず変えることがある(5 節)。

## 1. 責務の線引き

fediprobe が答えるのは「このホストに、どの API で、どの方式でログインできそうか。それはどこで、どれくらい確かか」と、求められたときの機能の有無まで。**機能の識別だけをする**。ログインの手続きはアプリ側。

| fediprobe がする | アプリがする |
|---|---|
| 入力の正規化・解釈、非公開アドレスの拒否 | 許可ホスト(fedisum の allowed_hosts)の判定。**probe より前に**行う |
| 機能 probe と判定、根拠と確度 | 認可画面へのリダイレクト、state・PKCE verifier の保持 |
| ログインに使うエンドポイントの提示 | アプリ登録(`/api/v1/apps` など)とその保存、トークン交換 |
| 機能(カスタム絵文字・検索)の有無 | ログイン後の API 呼び出し、権限・機能差の扱い |
| 結果の保存と再利用、再 probe の判断 | 失敗を見つけたら `Invalidate` で報告する |

トークンなしで、何も作らないリクエストだけで分かる範囲に限る。Mastodon の `POST /api/v1/apps` は probe しない(登録すると相手にアプリが作られる。初回ログインの登録がその確認になる)。求める scope が通るか、ログインが成功するか、ログイン後の API の有無・レート制限は提供しない。早期終了のため、ログイン方式の一覧は網羅ではない(MiAuth が見つかれば Misskey の OAuth2 は調べない)。

## 2. Go(`github.com/okinjp/fediprobe`)

### 結果の型

```go
type Server struct {
    Host               string            `json:"host"`
    Status             string            `json:"status"`                         // StatusOK | StatusUndetermined
    Reason             string            `json:"reason,omitempty"`               // ReasonBlocked | ReasonRateLimited | ReasonServerError | ReasonNetwork
    API                string            `json:"api,omitempty"`                  // APIMisskey | APIMastodon | ""
    MastodonStage      string            `json:"mastodon_stage,omitempty"`       // StageV1 | StageV2 | StageMetadata | StageAPIVersions
    MastodonAPIVersion int               `json:"mastodon_api_version,omitempty"` // api_versions.mastodon、そのまま
    SignIn             []string          `json:"sign_in,omitempty"`              // 先頭が推奨
    OAuth              *OAuthServer      `json:"oauth,omitempty"`
    Secondary          *Secondary        `json:"secondary,omitempty"`        // もう一方の API(SPEC 6 節)
    RedirectTo         string            `json:"redirect_to,omitempty"`          // 追わなかったリダイレクト先のホスト
    Info               *Info             `json:"info,omitempty"`
    Features           *Features         `json:"features,omitempty"`
    Probes             map[string]string `json:"probes"`                         // probe 名 → Yes | No | Unknown | OtherHost(OtherHost は nodeinfo だけ)
    CheckedAt          time.Time         `json:"checked_at,omitzero"`
    Cached             bool              `json:"cached,omitempty"`               // 相手に問い合わせず記録を返した
}

func (s Server) Preferred() string // SignIn の先頭、無ければ ""

// Secondary: 両 API を話すホストの、主の判定でない側。
//   AlsoMastodon で Misskey のホストの Mastodon 側が答えた → API: "mastodon"、段階・SignIn・OAuth も入る
//   Misskey 側にサインイン方式が無く Mastodon で判定した → API: "misskey" だけ
type Secondary struct {
    API                string       `json:"api"`
    MastodonStage      string       `json:"mastodon_stage,omitempty"`
    MastodonAPIVersion int          `json:"mastodon_api_version,omitempty"`
    SignIn             []string     `json:"sign_in,omitempty"`
    OAuth              *OAuthServer `json:"oauth,omitempty"`
}

type OAuthServer struct {
    Source                string   `json:"source"` // SourceMetadata | SourceConvention | SourceLink
    AuthorizationEndpoint string   `json:"authorization_endpoint"`
    TokenEndpoint         string   `json:"token_endpoint"`
    RevocationEndpoint    string   `json:"revocation_endpoint,omitempty"`   // メタデータが宣言したトークン失効先
    RegistrationEndpoint  string   `json:"registration_endpoint,omitempty"` // Mastodon のアプリ登録先
    Scopes                []string `json:"scopes,omitempty"`                // scopes_supported(128 件まで)
    PKCES256              bool     `json:"pkce_s256"`
    External              bool     `json:"external,omitempty"`              // エンドポイントのどれかが対象ホストと別ホスト
}

type Info struct {
    Software          *Software       `json:"software,omitempty"` // Name, Version, Repository, Homepage
    Protocols         []string        `json:"protocols,omitempty"`
    OpenRegistrations *bool           `json:"open_registrations,omitempty"`
    Usage             *Usage          `json:"usage,omitempty"` // Users{Total, ActiveMonth}, LocalPosts
    Metadata          json.RawMessage `json:"metadata,omitempty"`
    MastodonVersion   string          `json:"mastodon_version,omitempty"`
    APIVersions       map[string]int  `json:"api_versions,omitempty"`
    NodeInfoCheckedAt time.Time       `json:"nodeinfo_checked_at,omitzero"`
}

type Features struct {
    CustomEmoji         string    `json:"custom_emoji"`                    // Yes | No | Unknown
    CustomEmojiEndpoint string    `json:"custom_emoji_endpoint,omitempty"` // "METHOD path"
    Search              string    `json:"search"`                          // 非ログイン時の値
    EmojiReaction        string    `json:"emoji_reaction"`                   // Yes | No | Unknown(宣言なしは Unknown、No は系統不明のときだけ)
    EmojiReactionSources []string  `json:"emoji_reaction_sources,omitempty"` // 宣言の出所(SPEC 7 節)
    CheckedAt            time.Time `json:"checked_at,omitzero"`
}
```

定数: probe の結果 `Yes` `No` `Unknown` `OtherHost`、`APIMisskey` `APIMastodon`、`AuthMiAuth` `AuthMisskeyOAuth2` `AuthMastodonOAuth` `AuthIndieAuth`、`StatusOK` `StatusUndetermined`、`ReasonBlocked` `ReasonRateLimited` `ReasonServerError` `ReasonNetwork`、`StageV1` `StageV2` `StageMetadata` `StageAPIVersions`、`SourceMetadata` `SourceConvention` `SourceLink`、probe 名 `ProbeMisskeyHTL` `ProbeMiAuth` `ProbeMastodonHTL` `ProbeOAuthMeta` `ProbeV2Instance` `ProbeIndieAuth` `ProbeNodeInfo`。

エンドポイントは **https の絶対 URL だけ**入る(http のものは採用しない)。認可基盤が別ホストにある構成(独自ドメインの Micro.blog、indieauth.com への委任、Mastodon・Misskey のメタデータが別ホストを指す)も採用し、そのときは `External` が `true` になる(ホストは SPEC 1 節の正規化の後で比べる)。アプリは `External` を見て、クライアント情報やコードを別ホストへ送ることを利用者に示すか、許可するかを決める。別ホストへ fediprobe が送るのは、別ホストを指す IndieAuth メタデータ文書の 1 本だけ(対象ホストと同じ接続制限。SPEC 2・4 節。ほかに `LookupAccountHost` が追うリダイレクト先の 1 本)。

`RevocationEndpoint` は、メタデータが宣言した失効先だけが入る。宣言が無いときと、慣例パスやホームページの link で決まったときは空になる。慣例のパスを補うことはしない。失効を試したいアプリは、空のときに慣例のパスを自分で組み立てる。https でない宣言は捨てる。メタデータ自体の採用は変えない。

### 入力

```go
func NormalizeHost(in string) (string, error) // "Host"、"https://host/"、"@user@host" → "host[:port]"(SPEC 1 節)
func ParseInput(s string) (Input, error)     // 任意の前段。照会はしない

type Input struct {
    Host     string // 正規化した host[:port]
    Username string // 入力に含まれていれば、そのまま
    Kind     string // "host" | "acct" | "profile-url" | "url"
    Scheme   string // "https" | "http" | ""(書かれていなかった)
}

func Public(ip net.IP) bool // spec/addresses.json の blocked に入らないか
```

入力がホストでないときのエラーは専用の型を持たない(`fediprobe: not a host: …`)。

### Prober

```go
func New(timeout time.Duration, userAgent string) *Prober

type Prober struct {
    Client       *http.Client
    UserAgent    string
    Scheme       string           // "https"(テスト以外)
    AllowPrivate bool             // すべての probe で非公開アドレスへも接続する(使う前に設定)
    Now          func() time.Time // nil なら time.Now
}

type Options struct {
    NodeInfo     bool // NodeInfo も読む(+2 本)
    AllowPrivate bool // この Probe 1 回だけ非公開アドレスを許す
    AlsoMastodon bool // Misskey でサインイン方式が決まった後も Mastodon 側を調べ、Secondary に記録する
    NoIndieAuth  bool // どちらの API も答えないホストへの IndieAuth 確認を送らない
}

func (p *Prober) Probe(ctx context.Context, host string, opts Options) (Server, error)
func (p *Prober) Features(ctx context.Context, s Server) (Server, error)
func (p *Prober) LookupAccountHost(ctx context.Context, user, domain string) (string, error) // WebFinger(SPEC 1 節)

var ErrNonPublic error            // 接続できるアドレスが無い。記録しない
var ErrAccountHostUnknown error   // LookupAccountHost: WebFinger がサーバーを示さなかった(domain をそのまま Resolve)
var ErrAccountHostTemporary error // LookupAccountHost: 429・5xx・接続エラー(理由はメッセージ)
```

- `New` のクライアントは非公開アドレスを拒否し、リダイレクトを追わず、プロキシを使わない。ゼロ値の `Prober` は使えない
- `Probe` の `host` は正規化済みのもの。記録は使わず毎回問い合わせる
- 既定では、Misskey でサインイン方式が決まったホストに Mastodon のパスを送らない。`AlsoMastodon` を付けると続けて Mastodon 側を調べ、`mastodon_htl=yes` なら `Secondary`(`API: "mastodon"`)を付ける。副の側の打ち切りは主の判定を変えず、`Secondary` を付けずに `Probes` に `unknown` を残す
- Misskey 側にサインイン方式が無いと確定したホストは、オプションに関わらず Mastodon 側を調べ、答えれば Mastodon で判定する(`Secondary: {API: "misskey"}`)。Mastodon 側の打ち切りは `undetermined`
- `NoIndieAuth` を付けると、どちらの API も答えないホストへのホームページ確認を送らない。`Probes` に `indieauth` は出ない。そのホストは未対応として返る。IndieAuth の結果を使わないアプリ向けの設定である。ホームページが 401・403 を返すホストが判定保留になることも避けられる
- Mastodon 側(主判定が Mastodon のとき、`Secondary` の Mastodon 側、後から足す Mastodon 側のすべて)は、OAuth メタデータの `scopes_supported` に `read` か `write` があるとき、または scope が書かれていないときだけメタデータを使う(段階 `metadata`)。Misskey の scope(`read:account` など)だけのメタデータ(pawkey・shorkey など Sharkey 系のフォーク)は使わず、メタデータが無いホストと同じく `/api/v2/instance` を読んで段階 `v2` / `v1`、慣例パス(`Source: "convention"`)になる。このとき `Probes["oauth_metadata"]` は `yes` のまま。Misskey 側の misskey-oauth2 の採用条件は scope を見ないので、主の `OAuth`(Misskey 側のメタデータ)と `Secondary.OAuth`(Mastodon 側の慣例パス)が別物になることがある(SPEC 4 節)
- `LookupAccountHost` は Resolve とは別の任意の部品。acct 入力(`@user@domain`)で、アカウントのドメインとサーバーのホストが違うかもしれない(WebFinger の委任、Mastodon の LOCAL_DOMAIN ≠ WEB_DOMAIN)ときにアプリが呼ぶ。`/.well-known/webfinger` の `rel="self"`(ActivityStreams の type、https)の正規化したホストを返す。https の絶対 URL へのリダイレクトは 1 回だけ追う。接続制限は Probe と同じ。結果は保存しない。エラーは入力の誤り、`ErrNonPublic`、`ErrAccountHostUnknown`、`ErrAccountHostTemporary`
- `Features` は `s.API` に応じて問い合わせ(基本 2 本。絵文字リアクションの宣言がまだ見つかっていない Mastodon 系だけ `/api/v1/instance` を 1 本足す)、`Features` を入れた `s` を返す(Mastodon では `Info.MastodonVersion`・`APIVersions` と段階も更新)。系統の分からないホストには何も送らない。`EmojiReaction` は宣言が見つかれば `Yes`、無ければ `Unknown`(宣言なしは対応なしを意味しない)、出所は `EmojiReactionSources`(SPEC 7 節)

### Resolver と Store

```go
func NewResolver(p *Prober, s Store) *Resolver // Policy は DefaultPolicy

type Resolver struct {
    Prober *Prober
    Store  Store
    Policy Policy
    Now    func() time.Time // nil なら time.Now
    AlsoMastodon bool       // Options.AlsoMastodon と同じ。使う前に設定する
    NoIndieAuth  bool       // Options.NoIndieAuth と同じ。使う前に設定する
}

func (r *Resolver) Resolve(ctx context.Context, input string) (Server, error)
func (r *Resolver) Features(ctx context.Context, input string) (Server, error)
func (r *Resolver) Invalidate(ctx context.Context, input, reason string) error
```

- `Resolve` は入力を `NormalizeHost` で正規化し、記録が新しければ問い合わせずに返す(`Cached: true`)。期限が来ていれば probe し直し、NodeInfo だけ期限なら NodeInfo だけを条件付きで確かめる(SPEC 8 節)。エラーは入力の誤り、`ErrNonPublic`、Store のエラー
- `Features` は `Resolve` してから、記録に features が無いときだけ問い合わせて記録する。次の再 probe まで保持する。ただし `CustomEmoji` か `Search` が `Unknown` なら、`Features.CheckedAt` から `Policy.Undetermined`(既定 1 時間)で期限切れとし、次の `Features` で問い合わせ直す(`Policy.FeaturesDue`)。`EmojiReaction` の `Unknown` は期限切れにしない(宣言なしは安定した答え)。空の `EmojiReaction`(項目より前の記録)は 1 回だけ期限切れになる。期限は保存せず features の値と `checked_at` から決める
- `AlsoMastodon` のとき、Mastodon 側を確かめていない Misskey の記録(サインイン方式あり)は、期限内でも次の `Resolve` で Mastodon 側だけを probe して `Secondary` を足す(Misskey 側はやり直さない。`Record.SecondaryCheckedAt` に時刻)。Mastodon timeline が答えれば OAuth メタデータを 1 回取り直して `Secondary.OAuth`(メタデータの `app_registration_endpoint` の登録先を含む)を作る。misskey-oauth2 の記録でも記録の `OAuth` からは組み立てない(主の `OAuth` と判定は変えない)。取り直しが 429・5xx・接続エラーなら `Secondary` を付けず(`Probes` の `oauth_metadata` は `unknown`)、メタデータが無いか Mastodon 側で使えなければ(404 など、または scope が Misskey 形式だけ)Mastodon 側の通常の規則(`/api/v2/instance`、段階 `v2` / `v1`、慣例パス)。初回の probe の中で続けて Mastodon 側を調べるときは、その probe で取ったメタデータを使い回す。Mastodon 側が打ち切りだった記録は 1 時間後に問い合わせ直す(`Policy.SecondaryDue`)。`AlsoMastodon` なしでは記録をそのまま返す
- `NoIndieAuth` のときも記録はそのまま返す。確認ありで probe した記録には IndieAuth の方式が残ることがある。確認なしで probe した記録は、IndieAuth のホストを未対応として持つことがある。設定を変えても記録は失効しない
- `Invalidate` は「記録どおりにやったら失敗した」の報告。サインイン方式が決まった記録は次の `Resolve` で probe し直す。`undetermined` の記録には効かず、未対応の記録は間隔が変わらない
- 同じホストへの同時の `Resolve` / `Features` は 1 回にまとめる。非公開アドレスの許可は `Prober.AllowPrivate` で行う

```go
type Store interface {
    Get(ctx context.Context, host string) (*Record, error) // 未記録なら nil, nil
    Put(ctx context.Context, rec Record) error
}
type Lister interface { List(ctx context.Context) ([]Record, error) }

type Record struct {
    Server                          // Cached は保存しない
    FirstSeen     time.Time         `json:"first_seen,omitzero"`
    SecondaryCheckedAt time.Time    `json:"secondary_checked_at,omitzero"` // Mastodon 側だけを後から確かめた時刻
    Invalidated   string            `json:"invalidated,omitempty"`
    InvalidatedAt time.Time         `json:"invalidated_at,omitzero"`
    NodeInfo      NodeInfoCache     `json:"nodeinfo_cache,omitzero"`
}

type NodeInfoCache struct {
    WellKnown Validators `json:"well_known,omitzero"`
    Href      string     `json:"href,omitempty"`
    Document  Validators `json:"document,omitzero"`
}
type Validators struct { ETag, LastModified string; CheckedAt, ExpiresAt time.Time } // タグ省略: etag, last_modified, checked_at, expires_at

type MemoryStore struct{ /* ゼロ値で使える */ } // Store と Lister
type FileStore struct{ Path string }            // Store と Lister。JSON 1 ファイル(schema 1)を毎回読み書きする

const Schema = 1
type StoreFile struct { Schema int; Hosts map[string]Record } // タグ省略: schema, hosts
func ReadStoreFile(b []byte) (map[string]Record, error)
func WriteStoreFile(m map[string]Record) ([]byte, error)
```

`FileStore` は小さなキャッシュ用(CLI や単一プロセス)。プロセス内の排他だけで、書き込みは一時ファイルからの rename。DB に置くなら `Store` を実装する。共有キャッシュのサービスにするなら、このモジュールに HTTP を被せて共有の `Store` を持たせる。

### Policy

```go
type Policy struct {
    Found, NotFound, Undetermined time.Duration // 7 日、1 日、1 時間
    NodeInfo, NodeInfoMax         time.Duration // 1 日、7 日
}
var DefaultPolicy Policy

func (p Policy) Due(rec *Record, now time.Time) (probe, nodeInfo bool)
func (p Policy) FeaturesDue(f *Features, now time.Time) bool // 記録の features を問い合わせ直すか(nil・unknown を含み期限切れなら true)
func (p Policy) SecondaryDue(rec *Record, now time.Time) bool // AlsoMastodon で Mastodon 側だけを足すか(SPEC 8 節)
func (p Policy) DocumentTTL(cacheControl string) time.Duration
func (p Policy) WellKnownTTL(cacheControl string) time.Duration
```

## 3. PHP(`php/`、名前空間 `Fediprobe\`)

PHP 8.2 以上、ext-curl・ext-json・ext-mbstring。Composer の PSR-4(`Fediprobe\` → `php/src/`)。JSON の形・定数の値は Go と同じ。

| Go | PHP |
|---|---|
| `Server`、`Preferred()` | `Server`(公開プロパティ `host`、`status`、`reason`、`api`、`mastodonStage`、`mastodonApiVersion`、`signIn`、`oauth`、`secondary`、`redirectTo`、`info`、`features`、`probes`、`checkedAt`、`cached`)、`preferred()`、`undetermined()`、`toArray()` / `fromArray()` |
| 定数 `Yes`、`APIMisskey` など | `Server::YES`、`Server::API_MISSKEY`、`Server::AUTH_MIAUTH`、`Server::STAGE_V2`、`Server::PROBE_NODEINFO` など |
| `OAuthServer` | `OAuthServer`(`source`、`authorizationEndpoint`、`tokenEndpoint`、`registrationEndpoint`、`scopes`、`pkceS256`、`external`、`revocationEndpoint`、`SOURCE_*`)。`revocationEndpoint` はコンストラクタの最後の引数で、JSON では `token_endpoint` の次に出る |
| `Secondary` | `Secondary`(`api`、`mastodonStage`、`mastodonApiVersion`、`signIn`、`oauth`) |
| `Info`、`Features`、`NodeInfoCache`、`Record` | 同名のクラス(`Record` は `secondaryCheckedAt` も) |
| `New(timeout, ua)` | `new Prober(new CurlTransport($timeout), $userAgent)`。コンストラクタは `(Transport $transport, string $userAgent = '', string $scheme = 'https', ?callable $now = null)` |
| `Prober.Probe(ctx, host, Options{NodeInfo, AlsoMastodon, NoIndieAuth})` | `$prober->probe(string $host, bool $nodeInfo = false, bool $alsoMastodon = false, bool $noIndieAuth = false): Server` |
| `Prober.LookupAccountHost` | `$prober->lookupAccountHost(string $user, string $domain): string`。例外 `AccountHostUnknown`、`AccountHostTemporary`(メッセージが理由)、`NonPublic`、`\InvalidArgumentException` |
| `Prober.Features` | `$prober->features(Server $s, ?\DateTimeImmutable $now = null): Server` |
| `Options.AllowPrivate` / `Prober.AllowPrivate` | `new CurlTransport(10.0, null, allowPrivate: true)`(Transport 単位) |
| `ErrNonPublic` | 例外 `NonPublic`。入力の誤りは `\InvalidArgumentException` |
| `NormalizeHost`、`Public` | `Host::normalize()`、`Host::isPublic()` |
| `ParseInput`、`Input` | `Input::parse()`、`Input`(readonly の `host`、`username`、`kind`、`scheme`) |
| `NewResolver(p, s)`、`Resolver.AlsoMastodon`、`Resolver.NoIndieAuth` | `new Resolver(Prober $prober, Store $store, Policy $policy = new Policy(), ?callable $now = null, bool $alsoMastodon = false, bool $noIndieAuth = false)` |
| `Resolve` / `Features` / `Invalidate` | `resolve(string $input): Server` / `features(string $input): Server` / `invalidate(string $input, string $reason): void` |
| `Store`、`Lister` | `Store` インターフェース(`get(string $host): ?Record`、`put(Record $rec): void`、`list(): array`) |
| `MemoryStore`、`FileStore` | `MemoryStore`、`new FileStore(string $path)`(Go と同じファイル。排他ロックをかけて読み書きする) |
| `StoreFile`、`Schema` | `StoreFile::read()`、`StoreFile::write()`、`StoreFile::SCHEMA` |
| `Policy`、`DefaultPolicy` | `new Policy()`(秒で `found`、`notFound`、`undetermined`、`nodeInfo`、`nodeInfoMax`)、`due()`、`featuresDue()`、`secondaryDue()`、`documentTTL()`、`wellKnownTTL()` |

- PHP の Resolver は同時の問い合わせをまとめない(1 リクエスト 1 プロセスのため)。`FileStore` のロックでファイルを守り、DB の Store ならホスト単位のロックを足す
- `Transport`(`send(string $method, string $url, ?string $body, array $headers): Response`)を差し替えられる。`CurlTransport` は自分で名前を引いて非公開アドレスを落とし、検査したアドレスに curl を固定する

## 4. CLI(`cmd/fediprobe`)

1 ホスト 1 行の JSON(Server の形)を出す。ホストは 1 つずつ順に問い合わせる。

```sh
fediprobe host...                                  # 毎回 probe(NodeInfo も読む)
fediprobe -cache servers.json host...              # 新しい記録は再利用、無いか古ければ probe して記録
fediprobe -cache servers.json -invalidate 理由 host # 記録が違ったと報告してから resolve
fediprobe -features host...                        # 機能も問い合わせる
fediprobe -also-mastodon host...                   # Misskey 系の Mastodon 側も調べる(secondary)
fediprobe -no-indieauth host...                    # IndieAuth のホームページ確認を送らない
fediprobe -allow-private host...                   # 非公開アドレスにも接続する
fediprobe -cache servers.json -stats               # 実装名 × API ごとのホスト数
```

| フラグ | 意味 |
|---|---|
| `-cache file` | 記録を置く JSON(schema 1、`FileStore`)。付けると `Resolver` を使う |
| `-invalidate reason` | `-cache` と併用。各ホストを `Invalidate` してから resolve する |
| `-features` | `Features` も問い合わせる |
| `-also-mastodon` | `AlsoMastodon`(Prober と Resolver の両方) |
| `-no-indieauth` | `NoIndieAuth`(Prober と Resolver の両方) |
| `-allow-private` | 非公開アドレスへの接続を許す |
| `-stats` | `-cache` と併用。記録を実装名 × API で数える |
| `-timeout d` | 1 リクエストのタイムアウト(既定 `10s`) |

非公開アドレスのホストは `{"input": "…", "error": "non_public"}` を出して続け、終了コード 1。その他のエラーはその場で終了コード 1。User-Agent は `fediprobe/0.2 (+https://github.com/okinjp/fediprobe)`。

## 5. 安定性

- v0 の間は型・関数・JSON が変わりうる。fedisum に組み込んで動いたら v0.1.0 のタグを打つ。GitHub 公開はその後
- 型の名前と JSON のキーは Go・PHP・spec で揃える。Store の JSON は `"schema": 1`。形を変えるときは上げる
- `Probes` のキーと値、`Info` の項目は増えることがある。アプリは `API`・`SignIn`(`Preferred()`)・`OAuth`・`Status`(と、両 API を使い分けるなら `Secondary`)だけを見て分岐する

## 6. fedisum での使い方(想定)

1. ログイン画面で入力を受け取る(必要なら `ParseInput` でホストを取る)→ allowed_hosts を確認 → `Resolve`。acct 入力でドメインとサーバーが違いうるなら、先に `LookupAccountHost`(分からなければドメインのまま)して、そのホストで allowed_hosts を確認する
2. `Preferred()` で分岐: `miauth` は今の流れ、`mastodon-oauth` は `OAuth.RegistrationEndpoint` で登録 → 認可(`PKCES256` なら PKCE を付ける)、`misskey-oauth2` は OAuth2 + PKCE、`indieauth` は未対応として扱うか別の流れ。IndieAuth を使わないなら、Resolver に `NoIndieAuth` を付けて確認自体を省く。トークンの失効は `OAuth.RevocationEndpoint` へ送る。空のときは慣例のパスをアプリ側で組み立てる
3. `Status == undetermined` なら「今は判定できない、時間をおいて」と表示。`RedirectTo` があれば利用者に確認してそのホストで `Resolve`。SignIn が空で ok なら「未対応のサーバー」
4. 認可・トークン交換・HTL 取得が記録と食い違ったら `Invalidate`
