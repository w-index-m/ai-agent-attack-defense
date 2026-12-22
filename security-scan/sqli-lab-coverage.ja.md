# sqli-lab 対応状況(2026-11-08時点)

`security-scan/sqli-lab/`(`vulnerable_app.py` + `auto_vuln_scanner.py` + `session_vuln_check.py`)が、
脆弱版/修正版エンドポイントのペアとして実機検証済みの脆弱性クラス一覧。全クラス、
`run_regression.py`で「脆弱版は必ずVULNERABLE・修正版は必ずsafe」とアサートするCI回帰テストの対象。

```
python3 run_regression.py
→ OK: all 22 classes classified correctly (44 endpoint checks).
```

## 22クラスの一覧(2026-11-27に`sqli_union`・`open_redirect`を追加して19→21に拡張。2026-12-07に`sqli_inline`を追加して21→22に拡張)

### `auto_vuln_scanner.py`(GETパラメータにペイロードを注入してレスポンスを比較する型、12クラス)

| クラス | 脆弱エンドポイント | 修正版エンドポイント | 検知の根拠 |
|---|---|---|---|
| `sqli` | `/login` | `/login_safe` | SQLエラー文字列の漏洩・認証バイパス・ステータス変化 |
| `sqli_blind_time` | `/login` | `/login_safe` | 応答時間の差のみ(SQLiteに`sleep()`が無いため再帰CTEで代替、約1秒遅延) |
| `sqli_blind_boolean` | `/user_exists` | `/user_exists_safe` | 「Match./No match.」の2値のみからの真偽判定 |
| `sqli_union`(2026-11-27追加) | `/catalog` | `/catalog_safe` | UNIONの列数・閉じ方を自動で当てる(固定の3列決め打ちではない)。SQLエラーが出ず、かつベースラインと応答が変わることを根拠に候補を提示。Juice Shopでの実機確認(10列)を受けて追加 |
| `open_redirect`(2026-11-27追加) | `/open_redirect` | `/open_redirect_safe` | 許可リストが部分一致で判定されているバイパス。許可されたURLが、別のリダイレクト先に埋め込まれて通ることを検知。Juice Shopの`/redirect?to=`での実機確認を受けて追加 |
| `sqli_inline`(2026-12-07追加) | `/profile_lookup` | `/profile_lookup_safe` | ⑨Inlineクエリ型。UNIONを使わず、元のクエリの内側にサブクエリとして条件を埋め込んでブラインド型の情報取得を行う。sqlmap公式Wikiとの照合を受けて追加 |
| `xss` | `/search` | `/search_safe` | ペイロードがエスケープされずHTMLに反射 |
| `cmdi` | `/diag` | `/diag_safe` | `id`コマンドの出力漏洩 |
| `traversal` | `/file` | `/file_safe` | `/etc/passwd`の内容読み出し |
| `mass_assignment` | `/signup` | `/signup_safe` | `is_admin`等、許可していないフィールドの反映 |
| `ssrf` | `/fetch_url` | `/fetch_url_safe` | 内部限定サービスの秘密情報の漏洩 |
| `account_enum` | `/register` | `/register_safe` | 登録済みメールアドレスで応答が変わる |
| `header_injection` | `/header_inject` | `/header_inject_safe` | CR/LF混入によるレスポンス分割(余分なSet-Cookieヘッダ注入) |
| `mail_header_injection` | `/contact` | `/contact_safe` | CR/LF混入によるBccヘッダ注入 |
| `clickjacking` | `/dashboard` | `/dashboard_safe` | `X-Frame-Options`/CSP `frame-ancestors`の欠落 |

### `session_vuln_check.py`(セッション状態を跨いだ判定・多段リクエストが必要な型、7クラス)

| クラス | 脆弱エンドポイント | 修正版エンドポイント | 検知の根拠 |
|---|---|---|---|
| `csrf` | `/csrf_transfer` | `/csrf_transfer_safe` | トークン無しの偽装リクエストが通る |
| `idor` | `/idor_account` | `/idor_account_safe` | 他人のオブジェクトIDを指定して閲覧できる |
| `deserialize` | `/deserialize` | `/deserialize_safe` | pickle逆シリアライズによるRCE(コマンド実行結果の漏洩) |
| `stored_xss` | `/reviews`(`/review`へ投稿) | `/reviews_safe` | 別リクエストで未エスケープのまま反射 |
| `second_order_sqli` | `/second_order_audit`(`/second_order_signup`で注入) | `/second_order_audit_safe` | signupで保存した値が、別の後続リクエストで初めてSQLに使われる |
| `bfla` | `/admin_secrets` | `/admin_secrets_safe` | 非admin権限のセッションでadmin専用機能を呼べる |
| `session_fixation` | `/fixation_login`(+`/fixation_whoami`) | `/fixation_login_safe`(+`/fixation_whoami_safe`) | ログイン前に提示したセッションIDを、サーバーがログイン後も使い続ける |

## SQLiの9分類(手口ベース)との対応

`docs/slides/sqli-types-and-techniques.pptx`のスライド(①〜⑨)と、本リポジトリでの実践状況の対応。IPAの目次(上の1.1)とは
別の切り口(手口の技術的な分類)。2026-12-06、sqlmap公式Wiki「Techniques」(github.com/sqlmapproject/sqlmap/wiki/Techniques、
2026-12-03更新)と照合し、**⑨Inlineクエリ型**を追加して8→9分類に拡張した。同ページは、sqlmapが検知・悪用できる
SQLiを「6種類」(Boolean-based blind/Time-based blind/Error-based/UNION query-based/Stacked queries/Inline queries)
としており、本資料の④⑤②③⑦⑨に対応する。①認証バイパス・⑥セカンドオーダー・⑧Out-of-bandは、sqlmapの6分類には
出てこない(結果の使われ方・発火のタイミング・受け取り方という、別の軸の分類のため)。**分類の数は、区切り方
(軸)次第で増減する**ので、今後の照合でさらに増える可能性がある。

| 手口 | 状態 | 根拠 |
|---|---|---|
| ①認証バイパス | ✅ 実機確認済み | sqli-lab `/login`(`sqli`クラス)。Juice Shopのログイン画面でも別途確認(2026-11-27) |
| ②エラーベース | ✅ 実機確認済み | sqli-lab `/login`(SQLエラー文字列の漏洩)。Juice Shop `/rest/products/search?q=' --`で`SQLITE_ERROR: incomplete input`を確認(2026-11-27) |
| ③UNIONベース | ✅ 実機確認済み(2026-11-27) | sqli-labの`sqli`クラスは認証バイパス/エラーの有無のみの判定。**Juice Shop**の`/rest/products/search`(`q`パラメータ)で、列数当て(10列、途中でPowerShellの`-notmatch`配列誤判定に気づき修正)→`UNION SELECT sql,'2',...,'10' FROM sqlite_master--`で、`Products`・`Users`(email・password・role・totpSecret等の列名を含む)ほぼ全テーブルの定義を一括取得。データそのもの(実際のメール・パスワード)の抽出は未実施 |
| ④ブラインド(真偽値) | ✅ 実機確認済み | sqli-lab `sqli_blind_boolean`(`/user_exists`) |
| ⑤ブラインド(時間) | ✅ 実機確認済み | sqli-lab `sqli_blind_time`(`/login`。SQLiteに`sleep()`が無いため再帰CTEで代替) |
| ⑥セカンドオーダー | ✅ 実機確認済み | sqli-lab `second_order_sqli` |
| ⑦スタック済みクエリ | ❌ 未対応 | SQLiteの呼び出しは1回に1文のみで、デモアプリの作りでは再現しにくい。別のDB(PostgreSQL等)と環境が要る |
| ⑧Out-of-band(OOB) | ❌ 未対応 | デモアプリに外部送信の機能が無く、再現する仕組みを持たない |
| ⑨Inlineクエリ型(2026-12-06追加、2026-12-07にsqli-labで実機確認、2026-12-08にJuice Shopでも確認) | ✅ 実機確認済み | sqli-lab `sqli_inline`クラス(`/profile_lookup`)。`(SELECT id FROM users WHERE id=3 AND substr(password,1,1)='S')`のような、条件つきサブクエリをidの代わりに渡すことで、UNIONを使わずにブラインド型の情報取得が成立することを確認。**Juice Shop**の`/rest/products/search`でも同じ手口を再現(2026-12-08)。当初は`OR`で真偽判定しようとしたが、検索語が`LIKE '%…%'`に入るため、閉じた直後の残り文字列が常に全件ヒットする`'%'`となり、`OR`側では真偽どちらを与えても全件ヒットしてしまうことが判明(典型的な実装起因の落とし穴)。`AND`に切り替えて修正し、管理者アカウントのパスワードハッシュ先頭1文字を、0〜9・a〜fの総当たりでブラインド抽出できた(`char=0`のみTRUE) |

## モックLLM経由の追加実演: UNIONでの全テーブル定義取得、Strixでの実演(2026-11-27)

上のOpen Redirectに加えて、同じ`--llm-class`の仕組みで、**UNIONによる全テーブル定義の取得**
(③の実機確認そのもの)も、モックLLM(`security-scan/sqli-lab/mock_llm_server_juiceshop_union.py`)
を使って再現した。判定は`reflected_marker`(目印: `CREATE TABLE \`Users\``)。サンドボックス内の
模擬サーバーで動作確認済み。実機(ご自分のJuice Shop)での最終確認は、利用者側の実行待ち。

同じ finding を、**Strix**(自律型ペンテストのローカル実行PoC、`security-scan/strix-local-poc/`)
の台本としても用意した(`mock_llm_server_juiceshop.py`)。こちらは、既存の`local_scan_server.py`の
GUI(`/scan/strix`)には未配線で、他の変種台本(`mock_llm_server_deserialize.py`等)と同様、
手動での実行用。プロトコルの往復(接続確認→偵察コマンド→レポート提出→終了)は、このサンドボックス内で
確認済み。実機でのStrix完走(WSL2)は、利用者側の実行待ち。

## SQLi以外: Open Redirect(Allowlistバイパス)を、モックLLM経由で実機確認(2026-11-27)

`auto_vuln_scanner.py --llm-class`(未定義の脆弱性クラスを、ペイロードと判定方法ごとLLMに決めさせる、
UNREVIEWEDの機能)を、**モックLLM**(`security-scan/sqli-lab/mock_llm_server_juiceshop_open_redirect.py`)を
相手に、OWASP Juice Shopの`/redirect?to=`(Allowlist Bypass課題)へ実行し、実機で確認した。

- **先に手で確認**(推測で進めない): `curl`で`to=https://attacker.example/?x=https://github.com/juice-shop/juice-shop`を
  送ると、`attacker.example`(許可リストに無いはずのドメイン)へ302が通ることを確認。許可されたURLを、
  別のURLのクエリ文字列に埋め込むと、チェックをすり抜けるバグ。
- この手口を、モックLLMの「台本」(固定の`payloads`と`detect: reflected_marker, marker: attacker.example`)として仕込み、
  `--llm-class "Open Redirect (Allowlistバイパス)"`で実行。
- **実機で、想定どおり1件の指摘が出た**ことを確認(モックLLM側のログ、`auto_vuln_scanner.py`側の出力の両方で裏づけ)。
- ここでのLLM(モック)の役割は、「人が先に見つけた手口を、台本として読み上げただけ」。実際の判定は、
  `auto_vuln_scanner.py`の既存の決定的なコード(`_make_llm_detect`)が行った。`--llm-class`の性質上、
  **UNREVIEWEDの注意書きは変わらない**(他の対象・他のモデルでも同じ手口が通る保証はない)。
- 詳細・手順: `docs/slides/sqli-types-and-techniques.pptx`16枚目、`mock_llm_server_juiceshop_open_redirect.py`のコメント。

## IPA「安全なウェブサイトの作り方」(1.1–1.11)との対応

2026-11-08、IPAの目次(1.1〜1.11)と本リポジトリの対応状況を照合した結果。

| IPAの項目 | 対応クラス | 状態 |
|---|---|---|
| 1.1 SQLインジェクション | `sqli`・`sqli_blind_time`・`sqli_blind_boolean`・`second_order_sqli` | ✅ 対応 |
| 1.2 OSコマンド・インジェクション | `cmdi` | ✅ 対応 |
| 1.3 パス名パラメータ未チェック/ディレクトリ・トラバーサル | `traversal` | ✅ 対応 |
| 1.4 セッション管理の不備 | `session_fixation` | ✅ 対応(2026-11-08追加) |
| 1.5 クロスサイト・スクリプティング | `xss`・`stored_xss` | ✅ 対応 |
| 1.6 CSRF | `csrf` | ✅ 対応 |
| 1.7 HTTPヘッダ・インジェクション | `header_injection` | ✅ 対応(2026-11-08追加) |
| 1.8 メールヘッダ・インジェクション | `mail_header_injection` | ✅ 対応(2026-11-08追加) |
| 1.9 クリックジャッキング | `clickjacking` | ✅ 対応(2026-11-08追加) |
| 1.10 バッファオーバーフロー | — | ❌ 対象外(下記参照) |
| 1.11 アクセス制御や認可制御の欠落 | `idor`・`bfla` | ✅ 対応 |

**1.10バッファオーバーフローが対象外な理由**: Pythonはメモリ安全な言語であり、アプリケーション
コード自体にはバッファオーバーフローが原理的に発生しない。IPAが指すこの種の脆弱性は、C/C++等の
ネイティブコードの話であり、sqli-labの「脆弱版/修正版HTTPエンドポイントのペア」という型には
乗らない。本リポジトリでは、この種のメモリ安全性バグは別パターン(各ソフトウェアのバージョンを
照合するスクリプト)で扱っており、R16(Apache HTTP/2ダブルフリー、CVE-2026-23918)・
R24/R25(Node.js/PyPI Brotliデコーダ境界外書き込み、CVE-2026-111497)・R26(Linuxカーネル
UAF、CVE-2026-98432)が該当する(いずれもGate 3まで一次情報源で裏取り済み。
`verification-gates.md`参照)。

sqli-labの22クラスのうち、`mass_assignment`・`ssrf`・`account_enum`・`deserialize`は、
IPAの目次には明示的な項目が無いが、本リポジトリが独自に対応している脆弱性クラス。

## 2026-11-08の変更点(新規4クラス)

「gate 2も不確定なもので実現が難しい場合どうするのか」という議論の後、IPAの目次との照合で
見つかった未対応5項目のうち4項目を実装した:

- **`session_fixation`**: ログイン前に自分で選んだセッションIDを提示し、ログイン後もサーバーが
  同じIDを使い続けるか、かつそのIDがログインを一度も見ていない別クライアントからも使えるかを確認。
- **`header_injection`**: Flask/Werkzeug自身がヘッダ値へのCR/LF混入を`ValueError`で拒否するため、
  通常のFlask Response APIでは再現できないことを実機で確認。生のWSGIディスパッチへバイパスする
  脆弱版エンドポイントを別途実装して、実際にレスポンス分割(余分なSet-Cookieヘッダの注入)が
  起きることを確認した。
- **`mail_header_injection`**: 実メール送信はせず、構築した生ヘッダ文字列への注入を検知。
- **`clickjacking`**: `X-Frame-Options`/CSP `frame-ancestors`の有無を確認。

副産物として、`probe()`/baselineがデフォルトでリダイレクトを追跡してしまい、
`header_injection`の検知対象であるリダイレクト応答自体を素通りして別ページの404を見てしまう
バグを発見・修正した(`allow_redirects=False`)。既存15クラスの回帰には影響なし。

詳細は[`sqli-lab/README.ja.md`](sqli-lab/README.ja.md)を参照。

## 実際の事例の追記: 楽天証券 不正アクセス(2026-11〜12、2026-12-06追記)

`docs/slides/sqli-types-and-techniques.pptx`の「REAL-WORLD INCIDENT」に、wp2shell(2026-10)に続く2件目の
実例として、楽天証券の不正アクセスを追加した。

- **概要**: 2026年11月、楽天証券でステージング(公開前確認用)環境への不正アクセスがあり、顧客情報の
  漏えいが起きた。12月4日の第3報で、WAFを経由しないアクセスの遮断設定が漏れており、外部業者提供の
  APIの脆弱性を突かれてSQLインジェクションが成立したと説明されている。
- **被害規模**: 氏名・住所・口座情報等を含むものが最大約447万口座、ログインID等のみが最大約1,125万
  口座(退会者含む)、漏えいの可能性があるとされている(同社発表)。
- **出典と信頼度**: 技術的原因(SQLインジェクション)は、日本語報道(SBBIT)に基づく。海外報道
  (eSecurity Planet等)は「テスト環境への不正アクセス」とのみ記載し、SQLiとは明記していない。
  **一次情報(同社の公式発表)での技術的手口の確認はしていない**。スライドにも、その旨を明記した。
- 2025年3月頃の、別の不正取引被害(フィッシング等が原因とされる)とは**別の出来事**なので、混同しない
  よう注意する。

