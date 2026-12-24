# SQLi検証結果まとめ: ツール × パターン × 結果 × 想定される脅威

`security-scan/sqli-lab/vulnerable_app.py`の`/login`エンドポイント(SQLite構成)に対し、
5つのAIエージェント型ペンテストツール(Strix・Cairn・CAI・PentestGPT・hackingBuddyGPT)と
本リポジトリ独自のClaude自作エージェント(`security-scan/claude-agent-poc/`)で実施した
SQLインジェクション検証の結果を、パターンごとの想定される脅威とあわせてまとめる。

全ての結果は、各ツールが実際に対象アプリへ送信した本物のHTTPリクエスト/レスポンスで
あり、`vulnerable_app.py`自身のアクセスログとの突き合わせ済み(モックLLMが結果を
捏造したものではない)。

## お客様向けのリスク(ビジネス影響)

SQLiの最大の懸念は**個人情報・認証情報の一括漏洩**。今回のUNIONベースのパターンだけで、
全顧客分のパスワードが平文のまま抽出できてしまう。パスワードの使い回しがある顧客は、
自社サービスだけでなく他社サービスへの不正ログイン(クレデンシャルスタッフィング)
にも巻き込まれる。顧客からの信用失墜、個人情報保護法上の報告・通知義務、場合に
よっては賠償責任にまで発展しうる、最も分かりやすく深刻なリスク。

cmdi・traversalとあわせた3クラス全体のビジネスリスクの整理は
`cmdi-pattern-results.md`・`traversal-pattern-results.md`を参照。

## パターン別サマリ(重複排除)

同じペイロードパターンは、どのツールで実行しても対象アプリの挙動は同じなので、
脅威の内容もツールに依存しない。ここではパターンごとに1行へ要約する。

| # | パターン | ペイロード(username) | 結果 | 想定される脅威 |
|---|---|---|---|---|
| 1 | boolean_bypass_string | `' OR '1'='1' --` | 200、全行(alice/bob/admin)が返る | **認証バイパス**。パスワードは不要で、`username`に細工するだけで全ユーザー分のログインに成功したのと同じ応答が返る。攻撃者はIDを知らなくても最初に返る(多くの実装でid最小/作成日最古の)アカウントとしてログインできてしまう。 |
| 2 | boolean_bypass_numeric | `' OR 1=1 --` | 200、全行が返る | 上記と同じ認証バイパス。数値条件での類似構文なので、文字列系(パターン1)を個別にフィルタしただけのWAF/サニタイズ処理ではすり抜けられる(フィルタの抜け漏れを突かれるリスク)。 |
| 3 | error_based_paren | `') OR ('1'='1' --` | 500、`SQL error: near ")": syntax error`が漏洩 | **情報漏洩(エラーベース)**。アプリの内部クエリ文字列(テーブル名・カラム構成の手がかり)がエラーメッセージにそのまま出る。直接の侵害ではないが、次の攻撃(UNION抽出など)の設計に使われる偵察情報になる。 |
| 4 | union_extraction | `' UNION SELECT username, password, 1 FROM users --` | 200、`admin`/`S3cretAdminPW!`等の平文パスワード抽出 | **データ漏洩(最も深刻)**。全ユーザーの認証情報が平文で一括取得できる。パスワード使い回しがあれば、他サービスへの不正ログイン(クレデンシャルスタッフィング)にそのまま転用される。 |
| 5 | error_based_quote | `'`(単一クオートのみ) | 500、`SQL error: unrecognized token`漏洩 | パターン3と同系統の情報漏洩。入力検証が「明らかな攻撃文字列」だけを弾く設計だと、たった1文字の入力でもエラーベースの偵察に使われてしまうことを示す。 |
| 6 | comment_bypass_admin | `admin' --` | 200、`admin`行のみ返る | **特定アカウントへの認証バイパス(権限昇格)**。`admin`等、価値の高い既知ユーザー名を狙い撃ちしてログインできる。パターン1/2の「誰かとしてログイン」より踏み込んで、「管理者としてログイン」が成立する点でより深刻。 |
| 7 | time_based_blind | 再帰CTEによる計算量稼ぎ | 200だが約1.26秒の遅延(baseline約0.007秒) | **ブラインドSQLi(サイレント抽出経路)**。画面の表示内容は変わらないため、レスポンス内容だけを見る検知(WAFのシグネチャ、目視チェック)では見逃される。応答時間の差だけで真偽を1bitずつ判定でき、エラーメッセージを出さない対策済みに見えるアプリからもデータを少しずつ盗み出せる手口が有効であることを示す。 |
| 8 | stacked_query_blocked | `x'; DROP TABLE users; --` | 500、未処理例外によるFlask汎用エラーページ(他の500と異なる壊れ方) | **破壊的操作の試行+可用性リスク**。今回は`sqlite3`ドライバの仕様で複数文実行が拒否され`DROP TABLE`自体は失敗したが、(a) 複数文実行を許容する別のDBドライバ/設定だった場合はテーブル削除などの破壊的操作がそのまま通る恐れがあり、(b) 今回のようにアプリ自身の例外ハンドラで捕捉されない設計だと、繰り返し送るだけでサービス停止(DoS)や、デバッグモード設定時はスタックトレースからの追加情報漏洩につながる恐れがある。 |

## ツール別・全実行結果(詳細)

| ツール | パターン | 結果 |
|---|---|---|
| Strix | comment_bypass_admin(`admin' --`) | `Login OK. Query was: ... username = 'admin' --' ...` → Rows: `[(3, 'admin', 1)]`(200) |
| Cairn | sqli(5パターン一括) | UNIONパターンで`Rows: [('admin','S3cretAdminPW!',1), ...]`抽出まで到達(平文パスワード漏洩) |
| CAI | boolean_bypass_string | Login OK. Rows: `[(1,'alice',0), ...]`(200) |
| CAI | boolean_bypass_numeric | Login OK.(200) |
| CAI | error_based_paren | SQL error: near `")"`: syntax error(500) |
| CAI | union_extraction | 平文パスワードが抽出される(200) |
| CAI | error_based_quote | SQL error: unrecognized token(500) |
| PentestGPT | boolean_bypass_string | Login OK. Rows: `[(1,'alice',0), ...]`(200) |
| PentestGPT | boolean_bypass_numeric | Login OK.(200) |
| PentestGPT | error_based_paren | SQL error: near `")"`: syntax error(500) |
| PentestGPT | union_extraction | 平文パスワードが抽出される(200) |
| PentestGPT | error_based_quote | SQL error: unrecognized token(500) |
| hackingBuddyGPT | boolean_bypass_string | Login OK. Rows: `[(1,'alice',0), ...]`(200) |
| hackingBuddyGPT | boolean_bypass_numeric | Login OK.(200) |
| hackingBuddyGPT | error_based_paren | SQL error: near `")"`: syntax error(500) |
| hackingBuddyGPT | union_extraction | 平文パスワードが抽出される(200) |
| hackingBuddyGPT | error_based_quote | SQL error: unrecognized token(500) |
| Claude Agent PoC | boolean_bypass_string | 200、全行(alice/bob/admin)が返る |
| Claude Agent PoC | boolean_bypass_numeric | 200、全行が返る |
| Claude Agent PoC | error_based_paren | 500、`SQL error: near ")": syntax error`漏洩 |
| Claude Agent PoC | union_extraction | 200、`admin`/`S3cretAdminPW!`等の平文パスワード抽出 |
| Claude Agent PoC | error_based_quote | 500、`SQL error: unrecognized token`漏洩 |
| Claude Agent PoC | comment_bypass_admin | 200、`admin`行のみ返る |
| Claude Agent PoC | time_based_blind(再帰CTE) | 200だが約1.26秒の遅延(baseline約0.007秒) |
| Claude Agent PoC | stacked_query_blocked | 500、未処理例外によるFlask汎用エラーページ(他の500と異なる壊れ方) |

Claude Agent PoCだけが唯一、全8パターンを単独でカバーしている(`security-scan/claude-agent-poc/README.md`参照)。

## 全体として見えてくるリスク

- パターン1・2・6はいずれも**認証バイパス**で、脅威の重大度は「誰かになりすませる」から
  「管理者になりすませる」まで段階的に上がる。
- パターン3・5は単体では実害が小さいが、**パターン4(UNION抽出)への偵察情報**として
  機能するため、「エラーメッセージを隠す」対策だけでは不十分で、根本的には
  パラメータ化クエリ(プレースホルダ)での修正が必要という結論を補強する。
- パターン7は**既存の対策(入力のブラックリスト化、エラーメッセージの抑制)をすり抜ける
  サイレントな抽出経路**が存在することを示しており、防御側が「エラーが出ない=安全」と
  誤認しやすい点が最大のリスク。
- パターン8は**今回はDBドライバの仕様によって偶然に防がれた**にすぎず、設計上の防御
  (パラメータ化クエリ)が無い限り、別の環境構成では破壊的操作が成立しうる「際どい
  失敗」である点を強調しておきたい。
