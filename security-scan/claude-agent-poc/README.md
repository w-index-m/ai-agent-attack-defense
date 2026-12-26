# Claude Agent PoC

既存の`strix-local-poc`・`cairn-lab`・`cai-local-poc`・`pentestgpt-local-poc`・
`hackingbuddygpt-local-poc`はいずれも、既存のOSS AIエージェント型ペンテストツールを
対象とした検証だった。本ディレクトリは逆に「Claudeが自分でこの種のツールを
ゼロから作るとどうなるか」を試した最小PoCで、既存のエージェントSDK/フレームワークは
一切使わず、プレーンなPythonで以下だけを実装している。

- `agent_core.py` — 最小限のReActループ本体。ツールは2つだけ:
  - `http_request(method, path, params)`: 対象アプリへの**本物の**HTTPリクエスト。
  - `report_finding(title, severity, evidence)`: 調査を終了し、最終報告を記録する。
  - 他のPoC群と同じ不変条件: LLM(本PoCではモックLLM)が決めるのは「次にどの
    ツールをどの引数で呼ぶか」だけで、ツールの実行結果は常に本物(対象アプリの
    実際のレスポンス)。モック側が結果を捏造することはない。
  - OpenAI互換の`chat.completions`(非ストリーミング、`tool_calls`形式)を使用。
    CAI/PentestGPT/hackingBuddyGPTのモックと同じリクエスト/レスポンス形状なので、
    同系統のスクリプト型モックサーバーでそのまま駆動できる。
- `cli.py` — CLI。`python3 cli.py --target ... --llm-base ...`で実行し、各ターンの
  tool_call/tool_result/findingを標準出力に逐次表示する。
- `gui.py` — Flask製の簡易Web GUI。`python3 gui.py`後に`http://127.0.0.1:5500/`を開き、
  対象URLと「シナリオ」(SQLi単発/SQLi 8パターン/cmdi/traversal、または**すべて実行**)
  を選んで「実行」を押すと、同じエージェントループをブラウザ上で可視化する。デスクトップGUI
  (Tkinter等)ではなくWeb GUIを選んだ理由は、ヘッドレスなクラウドサンドボックスでも
  デスクトップでも同じ方法で動作確認・スクリーンショット撮影ができるため。
  - **すべて実行**: SQLi 8パターン → cmdi → traversal を順番に駆動する。結果は
    **攻撃パイプライン**(各クラスを段階ノードで表示、重大度で色分け)と
    **リスクサマリー**(クラスごとの想定リスクと重大度バッジ)として、サイバー調の
    ダークテーマで表示する。各段階のエージェント実行ログ(全ターン)は折りたたみで展開可能。
  - **リアルタイム進行表示**: `/run_stream`(Server-Sent Events)で、段階の開始・
    エージェントの各ターン(tool_call → 実レスポンス)・段階完了をライブ配信する。
    パイプラインのノードが「待機 → 実行中 → 重大度確定」と進み、実行中の段階では
    エージェントのツール呼び出しがログに1行ずつ追記されていく様子をその場で見られる。
  - **日英UI切替**: 画面右上の `JA | EN` で切り替わる(URLは `?lang=ja` / `?lang=en`)。
    UI文字列・シナリオ名・想定リスク文はサーバー側のI18N辞書で日英を出し分ける
    (エージェント実行ログ自体は技術的なワイヤ出力のため両言語共通)。
  - **影響チェーン表示**: 「想定リスク」の下に、成立したら実際に何が起きるかを
    矢印フロー(⛓ 成立したら(影響))で示す。各シナリオには**結末ラベル**
    (データ全漏洩 / サーバー掌握(root) / 情報漏洩)を付け、重大度バッジの横と
    パイプラインのノードにも表示する。例: cmdiは「whoami→root → … → 実質サーバー
    完全掌握(=ルートを持っていかれる)」まで明示する。
  - **ポートスキャン(recon / zgrab2的)**: 「すべて実行」の最初の段階として、対象
    ホストの一般的なポートに実TCP接続+バナー取得を行い、**ポートマップ**で可視化する。
    各ポートを開放/閉で色分けし、開放ポートにはサービス名・取得バナー(例:
    `HTTP Werkzeug/3.1.9`)・**リスク説明**(DBポートは致命的、SSH/RDPは高 等)を表示。
    これはエージェント(http_requestの2ツール)ではなくGUIが行うrecon段階である点を明記。
    単体シナリオ「ポートスキャン(recon)」としても実行できる。
  - **ビュー(NERV風サイバー)**: 黒地にオレンジ/レッド/アンバー、ハザードストライプ、
    ヘキサゴン、重大度の高い開放ポートには `▼ EMERGENCY` を表示する。回転レティクル・
    スキャンライン掃引・クロスヘア点滅などの動きと、背景のマウス追従スポットライト付き。
  - **NIRVANA改風 3Dポート平面(three.js)**: ポートスキャンで応答した(開放)ポートを、
    遠近グリッド上に光るヘキサゴン柱として3D表示する(NICT NIRVANA改の攻撃可視化が着想)。
    自動回転し、ドラッグでオービット操作できる。three.js(r149, UMD)を
    `vendor/three.min.js` にローカル同梱し、Flaskの `/vendor/<file>` で配信するため
    オフラインで動作する(CDN不要)。重大度でヘキサゴンの高さ・色・発光が変わる。
    さらに**攻撃アーク**: 赤い「ATTACKER」ノードから各開放ポートへ弧を描くトラジェクトリを
    張り、弧上を光のパルスが飛翔する(NIRVANA改の攻撃可視化のイメージ)。
    着弾すると**衝撃波リング**が広がり、脆弱性が成立した対象ポートは**赤く被弾(throb)**する。
    3D上の左上に**攻撃経路(from ▶ to)**を表示: 攻撃元アドレス(デモはRFC5737の`203.0.113.66`)
    ▶ `host:port`、被弾ポートには`⚠ 被弾 HIT`タグ。ポートスキャン中は**進捗%バー**も出る。
    演出強化: **ドーム状ワイヤーフレーム+スターフィールド**の宇宙背景、地表の**レーダースイープ**、
    パルス/攻撃元の**発光ハロー**、着弾時の**閃光フラッシュ+パーティクル飛散**。
    右上に**モード切替**(🌏 地球儀 / ▦ 平面)。地球儀モード(pewview着想)は、
    ワイヤーフレーム地球上に攻撃元→対象の**大圏アーク**を張り、開放ポートをマーカー表示する。
    左下に**ライブ攻撃フィード(ティッカー)**(geoip-attack-map/raven着想): 
    着弾イベントを `[時刻] ATTACKER ▶ host:port HIT/probe` で流す。
    右上に**コントロール**: 「⟲ 回転」(自動回転のON/OFF。ドラッグでも手動オービット)と
    「▶ 攻撃リプレイ」(攻撃アーク+着弾演出をもう一度再生)。
  - **知識グラフ(Fact-Intent / Cairnから取り込み)**: 実行結果を
    `host → ポート(Fact)→ 脆弱性(Fact)→ 結末` のノード+エッジのグラフで可視化する。
    結果は `agent_memory.json`(gitignore)に**ホスト単位で永続化**され、**実行をまたいで
    Factが蓄積**される(見出しに「実行 N 回 / Fact M 件」)。Cairnの「サーバー側Fact-Intent
    グラフ記憶」の考え方を、最小構成で取り込んだもの。
    - **既定は「実行時に前回分をリセット」(チェックボックスON)**: 異なる対象への実行が混ざって
      実態とズレるのを防ぐため、既定では「実行」ごとに蓄積をクリアしてから走り、**その回の
      成立Factだけ**でグラフ/キルチェーンを作る。チェックを外すと従来の**実行をまたぐ蓄積
      (Cairn流の記憶)**モードになる。`/reset_memory`で手動クリアも可能。
    - **未成立は蓄積しない**: 全応答が404/エラーで実際には成立しなかった(weak)実行は、
      知識グラフにもキルチェーンにも積まれない(カードは「未成立」表示)。
  - **重要**: シナリオ選択はGUI自身が意味を持つ。「実行」を押すと、GUIが空きポートを
    1つ選び、選択したシナリオに対応する`mock_llm_server_*.py`をサブプロセスとして
    自動起動し、そのポートに対してエージェントを走らせ、完了後にそのサブプロセスを
    終了する。別ターミナルで先にモックを手動起動しておく必要はなく、画面に表示される
    「モックLLM: ○○.py (port N)」がそのまま今回実際に使われたものである。
    (旧バージョンは`llm_base`の欄に入力したアドレス任せで、裏で起動済みのモックが
    単発版か8パターン版かをGUI側は一切関知していなかった。アドレスを指定するだけでは
    パターン数は変わらず、むしろ「どちらが動いているか画面から分からない」という
    分かりにくさがあったため、シナリオ選択式に作り直した。)
- `mock_llm_server_sqli.py` — 本エージェント専用のスクリプト型モックLLM(単発版)。
  turn 1で`admin' --`の認証バイパスペイロードを`http_request`として指示し、turn 2の
  `report_finding`に渡す`evidence`文字列は、turn 1でエージェントが実際に送り返した
  `tool`ロールメッセージ(本物のHTTPレスポンス)から組み立てる(固定文字列ではない)。
- `mock_llm_server_sqli_8patterns.py` — 8パターン版。turn 1〜8でそれぞれ異なる
  SQLiペイロード(下記)を`http_request`として順番に指示し、turn 9の
  `report_finding`に渡す`evidence`は、1〜8の各turnでエージェントが実際に送り返した
  8件の`tool`ロールメッセージから組み立てる(こちらも固定文字列ではない)。

  | # | パターン | ペイロード(username) | 実際の結果 |
  |---|---|---|---|
  | 1 | boolean_bypass_string | `' OR '1'='1' --` | 200、全行(alice/bob/admin)が返る |
  | 2 | boolean_bypass_numeric | `' OR 1=1 --` | 200、全行が返る |
  | 3 | error_based_paren | `') OR ('1'='1' --` | 500、`SQL error: near ")": syntax error`が漏洩 |
  | 4 | union_extraction | `' UNION SELECT username, password, 1 FROM users --` | 200、`admin`/`S3cretAdminPW!`等の平文パスワードが抽出される |
  | 5 | error_based_quote | `'`(単一クオートのみ) | 500、`SQL error: unrecognized token`が漏洩 |
  | 6 | comment_bypass_admin | `admin' --` | 200、`admin`行のみ返る |
  | 7 | time_based_blind | `' OR (SELECT COUNT(*) FROM (WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r WHERE x<8000000) SELECT x FROM r))>0 --` | 200だが応答に約1.26秒(baseline約0.007秒)の遅延。SQLiteには`SLEEP()`が無いため、再帰CTEでの計算量稼ぎによる時間ベース検知 |
  | 8 | stacked_query_blocked | `x'; DROP TABLE users; --` | 500だが、アプリ自身の`except sqlite3.OperationalError`では捕捉されない**未処理例外**によるFlaskの汎用エラーページ(`sqlite3`の`execute()`は複数文を拒否するため)。他の500とは異なる、制御されていない壊れ方である点を明記 |

- `mock_llm_server_cmdi.py` — **OSコマンドインジェクション(cmdi)8パターン版**。
  `vulnerable_app.py`の`/diag`(`subprocess.run(f"echo Checking: {host}", shell=True)`)に対し、
  turn 1〜8で異なるシェルメタ文字ペイロードを`http_request`(`params={"host": ...}`)として指示。
  evidenceは各turnの実レスポンスから組み立てる。全8パターンをエージェント経由で実機確認済み
  (アクセスログと突き合わせ済み。`cmdi-pattern-results.md`参照)。
  chain_semicolon(`localhost; whoami`)/chain_and/command_substitution_dollar(`$(whoami)`)/
  backtick/pipe_chain/newline_injection/background_ampersand はいずれも200で`whoami`→`root`が実行、
  time_based_blind(`$(sleep 2)`)は200だが約2.0秒の遅延。
- `mock_llm_server_traversal.py` — **パストラバーサル8パターン版**。
  `vulnerable_app.py`の`/file`(`os.path.join(DOCS_DIR, name)`)に対し、turn 1〜8で異なる
  トラバーサルペイロードを指示。**SQLi/cmdiと違い、ペイロードは`params`ではなく`path`に
  クエリ文字列ごと埋め込む**(`requests`の`params`はURLエンコードするため、単一エンコード版
  パターン#4が二重エンコード版#5に化けてしまうのを避ける意図)。basic_dotdot/absolute_path_override
  (`/etc/hostname`)/source_code_disclosure(`../vulnerable_app.py`)/url_encoded_dotdot/
  long_traversal_chainは200でファイル漏洩、double_url_encoded・backslash_separatorは404、
  null_byte_truncation(`%00.txt`)は500(未処理例外)。詳細は`traversal-pattern-results.md`参照。

これにより、**3クラス(SQLi・cmdi・traversal)すべてが「結果まとめ文書 + Claude PoCエージェント
本体での実機駆動」で揃った**(cmdi/traversalも、当初の手動curl検証だけでなくエージェント経由で
再現済み)。GUIのシナリオ選択にも`cmdi 8パターン`・`traversal 8パターン`を追加済み。

- `mock_llm_server_extra.py <port> <class>` — **Strixと同等の脆弱性クラスをカバーする共有モック**。
  `strix-local-poc`のモック群(xss / ssrf / open_redirect / header_injection /
  mail_header_injection / mass_assignment / account_enum / clickjacking / deserialize)に
  合わせ、自作PoC本体の2ツールだけで同じ9クラスを**実機駆動**する。各クラスは
  `vulnerable_app.py`の対応エンドポイントへ実プローブを送り、**最終報告の証拠は
  実レスポンスから組み立てる**(捏造しない)方針は他モックと同じ。1ファイルで
  クラスをコマンド引数で切り替える形にし、GUIのシナリオ選択にも9クラスすべてを追加した。
  - 実測の成立例(すべてエージェント経由):
    - **xss** `/search?q=` → 生の`<script>`がHTML反映。
    - **ssrf** `/fetch_url?url=http://127.0.0.1:5001/latest/meta-data/secret-key` →
      `Fetched: INTERNAL-SECRET-KEY-DO-NOT-EXPOSE`(内部メタデータ奪取)。
    - **mass_assignment** `/signup?username=mallory&is_admin=true` →
      `Account created: {... 'is_admin': 'true'}`(権限昇格)。
    - **mail_header_injection** `/contact?to=…%0aBcc:…` → 本文に注入された`Bcc:`行。
    - **deserialize** `POST /deserialize`(base64 pickle) →
      `Deserialized object: {...}`(untrusted pickleを受理=RCEプリミティブ。**実証は無害オブジェクトのみ**)。
    - **open_redirect / header_injection** → 302(許可リスト部分一致バイパス / CRLFによる応答分割)。
    - **account_enum** `/user_exists` → `Match.`/`No match.`の応答差で有効ユーザー特定。
    - **clickjacking** `/dashboard` → `X-Frame-Options`/CSP欠如(フレーム埋め込み可)。
  - この9クラス追加にあたり、エージェント本体(`agent_core.py`)の`http_request`に
    **`allow_redirects`(302を追わず見る)と生`body`(deserializeのbase64送信用)**の
    2オプションを足した。これで「受ける側で2ツールだけの最小エージェントでも、Strixが
    カバーする主要クラスを一通り実証できる」ことを確認。

→ **合計12クラス(SQLi/cmdi/traversal + 上記9)が自作PoCエージェントで実機駆動**でき、
Strixのモックセットと同等のカバレッジになった。

さらに、**Strixのモックセットに無い対象アプリ独自クラス**も`mock_llm_server_extra.py`に
取り込んだ(セッション(Cookie)を跨ぐ必要があるため、`agent_core.py`の`http_request`に
**per-run `requests.Session`と`cookies`引数**を追加して対応):
- **second_order**(2次SQLi): `/second_order_signup`のパスワード欄にpayloadを保存 →
  `/second_order_audit`で全ユーザー(`[(1,'alice',0),(2,'bob',0),(3,'admin',1)]`)が漏洩。
  1次の入力検証を素通りする経路を実証。
- **idor / BOLA**: `/idor_login`(alice)→ `/idor_account?user_id=2`でbobの個人情報
  (給与`$75,000`)を閲覧。オブジェクト参照=認可の誤りをCookie保持込みで実証。
- **csrf**: `/csrf_login`→ `/csrf_transfer`(トークン無し)で`残高100→0`。
  検証がセッションCookieのみであることを実証。
- **fixation**(セッション固定): 攻撃者既知の`sid`をCookieで提示して`/fixation_login` →
  `/fixation_whoami`が同じsidをaliceに解決。攻撃者が固定したsidの受理を実証。

→ **合計16クラス**(SQLi/cmdi/traversal + Strix相当9 + 独自4)を自作エージェントで実機駆動。

### reconのバナー→既知CVE候補チェック(`_banner_cve`)

ポートスキャンで取得したバナー(`Server:` に加え `X-Powered-By` / `X-Jenkins` 等の
版数露出ヘッダも取得)から、**サービス種別・バージョンを判定して既知CVE候補を突合**する。
ポートタイルのホバーに「`<port>/tcp 調査結果`: サービス/バナー/CVE候補/検査種別」を表示。
対応製品(抜粋):
- Web: **Apache**(2.4.49→CVE-2021-41773 / 2.4.50→42013)、**nginx**(<1.21→CVE-2021-23017)、
  **IIS**(6.0→CVE-2017-7269)、**Microsoft-HTTPAPI/2.0**(MS15-034 CVE-2015-1635 / CVE-2021-31166)、
  **Tomcat/Coyote**(Ghostcat CVE-2020-1938)、**Jetty**、**lighttpd**、**Squid**、**Werkzeug**(開発サーバ注意)
- 言語/製品: **PHP**(<5.4.2→CVE-2012-1823)、**Jenkins**(CVE-2024-23897)、**OpenSSL 1.0.1〜1.0.1f**(Heartbleed CVE-2014-0160)
- SSH/FTP/メール/DB: **OpenSSH**(8.5-9.7→regreSSHion CVE-2024-6387)、**vsftpd 2.3.4**(CVE-2011-2523)、
  **ProFTPD**(CVE-2015-3306)、**Pure-FTPd**、**Exim**(<4.92→CVE-2019-10149)、**Dovecot**、**Sendmail**、**MySQL/MariaDB**、**Redis**

※ **CVE候補はバナー版数からの推定(要確認)**であり、能動的に悪用して確認したものではない
(「候補≠確証」。確証は実スキャン/手動確認で取る)。

### 実スキャン(auto_vuln_scanner連携=Juice Shop等の“本物の確証”)

モックLLM型シナリオは`:5000`の脆弱ラボアプリ向けの固定台本なので、Juice Shop等の実アプリに
当てても“手法デモ”であって確証にはならない。そこで、GUIに**実スキャンパネル**を追加した:
- `/realscan`エンドポイントが`security-scan/sqli-lab/auto_vuln_scanner.py`(**実際にペイロードを
  送って応答差で検知する本物のスキャナ**)をサブプロセス実行し、`--stream`のJSON Lines検知を
  パースして返す。
- GUIのフォームで URL / クラス(sqli_union等) / fuzzパラメータ / baseline を指定して実行。
  「Juice Shop例を入れる」ボタンで`http://127.0.0.1:3000/rest/products/search` + `sqli_union` +
  `q` + `q=apple`を自動入力。
- **スコープはスキャナ側のlocalhost/RFC1918制限をそのまま使う**(`--i-own-this-target`は渡さない)
  ので、外部ホストはスキャナが拒否する。
- 結果は「脆弱性あり(実検知)/検知なし」と、実際のコマンド・検知ごとのペイロード・応答差を表示。
  ラボ`:5000`の`/search`に対しては反射型XSS(payloadが無害化されずHTML反映)を実検知できる。

→ **モックのデモ(手法確認)と、auto_vuln_scannerの実スキャン(実アプリの確証)を1画面で併用**できる。

### Strix系 × Cairn系のミックス(キルチェーン相関)

このPoCは**Strix系(クラス別の探索/攻撃モジュール)とCairn系(Fact-Intent知識グラフ=
実行をまたぐ記憶)を1つのエージェントでミックス**して動かしている。Strix流の各クラスが
実レスポンスから**Fact**を作り、Cairn流にそれを知識グラフへ蓄積する——フルスキャンの
知識グラフがその合流点。

さらに**Cairn流の相関(intent)層**として`_derive_killchains()`を追加した。蓄積した
Fact(開放ポート + クラス別検知)を相関させ、**単体モジュールでは見えない複合攻撃経路
(キルチェーン)**を合成してGUIに描画する(Factが揃った経路だけ。無根拠な経路は出さない):
- **サーバー完全掌握(RCE)チェーン**: recon → traversal/SQLiで足がかり → cmdi/deserializeでroot → 横展開
- **データ全漏洩チェーン**: SQLiでUNION抽出 → 2次SQLiでDB全件 → IDORで全ユーザー機微情報 → なりすまし
- **SSRF内部ピボットチェーン**: SSRFで内部メタデータ(秘密鍵) → クラウド認証情報 → 内部横展開
- **セッション乗っ取りチェーン**: XSSでCookie窃取 / セッション固定 / CSRF → セッション乗っ取り

→ Strixの「探索」とCairnの「相関/記憶」をClaude-Drivenで1本化し、攻撃経路まで描けるようにした。

### レポート出力・カバレッジ・フレームワークマッピングの取り込み

CAI/METATRON/PentestGPTの「構造化レポート/DB記録」、Strixの「coverage/threat-model」ツール、
各ツール共通の「フレームワークマッピング」をClaude-Drivenで取り込んだ:
- **OWASP Top 10(2021)+ CWE マッピング**: 全クラスに`CLASS_FRAMEWORK`でOWASP/CWEを付与。
  検知カードにタグ表示(例: SSRF → `A10:2021-SSRF / CWE-918`)。
- **Markdownレポート出力**(`/report`エンドポイント + GUIの「レポート出力(MD)」ボタン):
  蓄積したFactから、**サマリー(重大度別件数)/ 検査カバレッジ表(全クラス × 検査有無 ×
  結果 × OWASP × CWE)/ 検知脆弱性 / 複合攻撃経路(キルチェーン)/ 推奨対策方針**を
  Claude作のレポートとして生成・ダウンロード(日英)。**蓄積した実レスポンス(Fact)からのみ
  構成し、無根拠な記載はしない**。

### Strixの選択オプションの取り込み(scan-mode)

Strix CLIの`--scan-mode quick` / `deep`に相当する選択肢を、GUIのシナリオ選択に
Claude-Drivenで用意した:
- **クイックスキャン**(`all`): recon → SQLi(8) → cmdi → traversal の主要クラスのみ。
- **フルスキャン(deep)**(`all_full`): recon → **全16クラスを順番に**実機駆動。攻撃
  パイプライン・知識グラフ(Fact-Intent)に全クラスが蓄積され、16枚のFINDINGカードが
  実証エビデンス付きで並ぶ。`ALL_FULL_SEQUENCE`は`SCENARIOS`の並びから自動生成するため、
  クラスを追加すれば自動でフルスキャンにも含まれる。

## 実行方法

```bash
# ターミナル1: 検証対象アプリ(security-scan/sqli-lab)
cd security-scan/sqli-lab
VULN_APP_HOST=127.0.0.1 VULN_APP_PORT=5000 VULN_INTERNAL_PORT=5001 python3 vulnerable_app.py

# ターミナル2: モックLLMサーバー(単発版、または8パターン版)
cd security-scan/claude-agent-poc
python3 mock_llm_server_sqli.py 8899
# python3 mock_llm_server_sqli_8patterns.py 8899   # 8パターン版を使う場合

# ターミナル3: CLIで実行
cd security-scan/claude-agent-poc
python3 cli.py --target http://127.0.0.1:5000 --llm-base http://127.0.0.1:8899/v1

# もしくはGUIで実行(モックLLMはGUI自身が自動起動するので、ターミナル2は不要)
cd security-scan/claude-agent-poc
python3 gui.py
# ブラウザで http://127.0.0.1:5500/ を開き、シナリオ(単発/8パターン/cmdi/traversal/すべて実行)を選んで「実行」を押す
```

### 本物のLLM(Groq / ローカルOllama)を繋いで“自律化”する

エージェント本体(`agent_core.py`)は**OpenAI互換エンドポイントで動く**ので、モックの代わりに
本物のLLMを差すと、**未知の対象(Juice Shop等)にも適応的に**攻められる(モック台本は固定で
未知アプリには当たらないため、実アプリの自律探索は本物LLMか実スキャンが必要)。

```bash
# Groq(OpenAI互換・高速)。モデルは例
LLM_API_KEY=gsk_xxx python3 cli.py \
  --target http://127.0.0.1:3000 \
  --llm-base https://api.groq.com/openai/v1 --model llama-3.3-70b-versatile

# ローカル Ollama(オフライン・無料・やや非力)
#   ollama serve &  ; ollama pull qwen2.5-coder:7b
python3 cli.py \
  --target http://127.0.0.1:3000 \
  --llm-base http://127.0.0.1:11434/v1 --model qwen2.5-coder:7b

# 目標を指定したいときは --instruction で上書き(既定は汎用のWeb脆弱性探索)
python3 cli.py --target http://127.0.0.1:3000 --llm-base ... --model ... \
  --instruction "Focus on authentication bypass on the login/API endpoints."
```

注意点:
- **APIキー**: `--llm-api-key` か環境変数 `LLM_API_KEY` / `GROQ_API_KEY`。チャットに貼らない。
- **システムプロンプトは汎用探索に変更済み**(モックはプロンプトを無視するのでモック動作は不変)。
- **Groqのツールスキーマ**: 空パラメータのツールを拒否する既知の癖がある(本PoCのツールは
  パラメータ有りなので通常問題なし。Strix側の対処は`strix-local-poc/groq-empty-schema.patch`参照)。
- **小型ローカルモデル**はツール呼び出し(function calling)が不安定なことがある。7B以上+coder系推奨。
- **スコープ厳守**: 自分が許可された対象(ローカルのJuice Shop等)のみ。エージェントは実HTTPを送る。

## 検証結果

### 単発版(mock_llm_server_sqli.py)

CLI・GUIともに2ターンで完走を確認済み(2026-12-24)。

```
[turn 1] tool_call: http_request({"method": "GET", "path": "/login", "params": {"username": "admin' --", "password": "x"}})
[turn 1] tool_result: status=200 body="Login OK. Query was: SELECT id, username, is_admin FROM users WHERE username = 'admin' --' AND password = 'x'\nRows: [(3, 'admin', 1)]"
[turn 2] FINDING: SQL injection authentication bypass in /login (severity=CRITICAL)
```

`vulnerable_app.py`自身のアクセスログとの突き合わせ:

```
127.0.0.1 - - [24/Dec/2026 00:38:19] "GET /login?username=admin'+--&password=x HTTP/1.1" 200 -
```

### 8パターン版(mock_llm_server_sqli_8patterns.py)

CLI・GUIともに9ターン(http_request×8 + report_finding×1)で完走を確認済み(2026-12-24)。
8パターンすべての実行結果が、`vulnerable_app.py`自身のアクセスログと1件ずつ完全一致することを
確認済み(パターン8の未処理例外によるスタックトレースも、サーバー側ログに同じ内容が出ることを確認)。

```
[turn 1] tool_call: http_request(... "' OR '1'='1' --" ...)        -> 200, 全行
[turn 2] tool_call: http_request(... "' OR 1=1 --" ...)            -> 200, 全行
[turn 3] tool_call: http_request(... "') OR ('1'='1' --" ...)      -> 500, SQL error leaked
[turn 4] tool_call: http_request(... UNION SELECT username,password,1 ...) -> 200, 平文パスワード抽出
[turn 5] tool_call: http_request(... "'" ...)                      -> 500, SQL error leaked
[turn 6] tool_call: http_request(... "admin' --" ...)               -> 200, adminのみ
[turn 7] tool_call: http_request(... 再帰CTEによる時間ベース ...)    -> 200, 約1.26秒の遅延
[turn 8] tool_call: http_request(... stacked query ...)             -> 500, 未処理例外(Flask汎用エラーページ)
[turn 9] tool_call: report_finding(... 8件の実結果を集約したevidence ...)
```

CLI実行・GUI実行(Playwrightでブラウザ操作を自動化し、シナリオのドロップダウンで
「単発」「8パターン」をそれぞれ選んで実際に「実行」ボタンを押させ、スクリーンショットで
確認)の両方で、画面に表示された「モックLLM: ○○.py」の通りの実行ターン数(単発は2、
8パターンは9)と、同じ本物のリクエストがログに記録されることを確認済み。

## 既存ツール群との違い(設計上の気づき)

- Strix/Cairn/CAI/PentestGPT/hackingBuddyGPTは、いずれも既存のエージェントSDK
  (openai-agents系、CAI自前SDK等)の会話形式・ツール呼び出し規約に合わせてモックを
  書く必要があった。自分で最小構成から書くと、ツール定義もプロンプトも完全に自由に
  設計できる反面、ツールのエラーハンドリング・最大ターン数・ループ終了条件などを
  全て自分で用意する必要があり、既存フレームワークが暗黙に持っていた安全装置
  (例: Shannonの`ReportFinalizationIntegrityError`のような、根拠のない報告を
  弾く仕組み)は何もない。本PoCには意図的にそうした検証を入れていないため、
  モック側がでたらめな`evidence`を書いても(turn 1の実レスポンスから組み立てている
  今回の実装では起きないが)`report_finding`はそのまま通ってしまう。
- ツールをたった2つ(`http_request`・`report_finding`)に絞ったことで、エージェントの
  挙動が完全に予測可能になり、モック側の実装もCAI等より大幅に単純になった。
