# scripts/ — スクリプトの説明(日本語)

English: [`README.md`](README.md)

このフォルダには、**自分の環境を確認するための小さなツール**が 37 本入っています。
どれも「確認専用」で、攻撃や悪用の手順は含みません。**自分が管理している、または書面で許可を得た対象にだけ**使ってください。

- 依存は Python の標準ライブラリだけです(Python 3.8 以上)。例外は `multi_proto_lite.py` の証明書の期限の読み取り(`cryptography` があれば使う)と、`patch_suggest.py` が呼ぶ自前の LLM です。
- 多くのスクリプトは `--out` で SARIF を書き出せます。SARIF はリポジトリ直下の [`vuln_triage.html`](../vuln_triage.html) にそのまま読み込めます。
- 検知ルール R1–R35 の定義(Sigma)は [`security-scan/detections/sigma/`](../security-scan/detections/sigma/) にあります。各スクリプトの詳しい解説は、表の「詳しい説明」の列のノートを見てください。
- この説明は、各スクリプトのコード(冒頭の説明文・引数・終了コードを返す箇所)を読み、全スクリプトの `--help` を実際に動かして書きました。各スクリプトの検知の正しさそのものは、ここでは確かめ直していません。「未検証」と書いたものは、スクリプト自身やノートがそう書いているものです。

## 一覧

「通信」の列: **なし** = ファイルを読むだけ / **自ホスト** = このホストのコマンドを実行するだけ / **公開API** = 公開のデータベースに問い合わせる / **能動** = 指定した対象へ実際に接続する

| 用途 | スクリプト | 何をするか(ひとこと) | ルール | 通信 |
|---|---|---|---|---|
| A. ログ検知 | `proxy_egress_check.py` | プロキシのログから、LLM API・メッセージングAPI・メタデータ等への外向き通信を探す | R1 R4 R9 R10 R31 R33 | なし |
| | `web_recon_burst_check.py` | Webアクセスログから、管理画面の総当たりと既知の攻撃URLを探す | R3 R18 R19 | なし |
| | `dns_water_torture_check.py` | DNSクエリログから、ランダムなサブドメインの大量問い合わせを探す | R12 | なし |
| | `container_privilege_check.py` | コンテナの起動ログから、特権・NET_RAW・hostネットワークでの起動を探す | R2 | なし |
| | `file_event_check.py` | ファイル書き込みログから、永続化・Webシェル設置・SSH鍵作成などを探す | R5 R8 R20 R28 R34 | なし |
| | `process_tool_check.py` | プロセス実行ログから、攻撃ツールの連続実行やWebサーバーからのシェル起動を探す | R6 R7 R8 | なし |
| | `jndi_rce_check.py` | 接続ログから、JavaプロセスのLDAP/RMIへの外向き接続を探す | R29 | なし |
| | `auth_proxy_rotation_check.py` | 認証ログから、1アカウントが短時間に多数のIPから認証する動きを探す | R30 | なし |
| | `github_workflow_leak_check.py` | GitHubのイベントログから、非公開リポジトリを読んだ直後の公開書き込みを探す | R27 | なし |
| | `memory_poisoning_check.py` | エージェントのメモリファイルの汚染と、別セッションでの外向き通信を結びつける | R32 | なし |
| | `port_scan_burst_check.py` | 接続ログから、1つのIPが多数のポートへ接続するポートスキャンを探す | R35 | なし |
| | `webserver_egress_check.py` | 接続ログから、php-fpm・Apache等のPHP系プロセスが外部の珍しいポートへ接続し返す動きを探す | R37 | なし |
| | `shell_socket_check.py` | プロセスとソケットの対応から、ネットワークにつながった対話シェル(直結型・パイプ中継型)を探す | R38 | なし(`--live` 時は自ホストの /proc を読むだけ) |
| | `webroot_php_content_check.py` | Webルートの .php の中身に、外向きソケット+プロセス起動+シェルが揃ったものを探す | R39 | なし |
| | `privesc_enum_burst_check.py` | プロセス実行ログから、1つのセッションが数分で何種類もの権限昇格の下調べをする動き(linpeas等)を探す | R40 | なし |
| | `gtfobins_shell_escape_check.py` | プロセス実行ログから、find・vim・less・awk・gdb などの普通のツールが空のシェルを開く動き(GTFOBins型)を探す。sudo経由やSUID/capabilities付きなら確度を上げる | R41 | なし |
| | `cms_attack_check.py` | Webアクセスログ(WAF/プロキシも)から、WordPress の xmlrpc.php の総当たり・pingback の悪用・ユーザー列挙と、WordPress のプラグイン・Drupal・Joomla・Magento・Movable Type の既知の悪用の形のリクエストを探す | R42–R50 | なし |
| | `web_fuzz_burst_check.py` | Webアクセスログ(WAFも)から、1つの送信元が1分ほどの間に、たくさんのパラメータへインジェクションを試す値(SQLi・XSS・パストラバーサル・コマンド)を撒く形(Web 脆弱性スキャナのファジング)を探す | R51 | なし |
| | `meterpreter_c2_check.py` | ファイアウォール/フローのログ(Zeek conn.log も)から、サーバが外の同じ相手と「小さな通信→大きな受信」の2段の取得をする形、大きく受信した接続が居座る形、一定間隔で呼び戻す形(Meterpreter 型の C2・ステージング)を探す | R52 | なし |
| | `web_agent_trace_check.py` | Web・WAF・API ゲートウェイのログから、AI ペンテストエージェント(ARTEX 型)が残す5つの痕跡を探す: 1つの送信元の使い捨てアカウントの量産、User-Agent の使い分け、署名なしの JWT(alg:none)、Host ヘッダのメタデータ・OAST 宛て(SSRF の試み)、注入のあとの 5xx の急増とログの偽装 | R53–R57 | なし |
| | `cloud_audit_check.py` | クラウド/GitHubの監査ログから、乗っ取りや痕跡消しの兆候を探す(**下書き・未検証**) | —(独自ID) | なし |
| B. 版・CVEの確認 | `bind_version_check.py` | BIND 9 の版が 2026-10-21 の4件のCVEの対象か | R22 | 自ホスト(`--query` 時のみ能動) |
| | `f5_bigip_apm_check.py` | BIG-IP APM の CVE-2026-94127 の対象か・侵害の兆候があるか(実機の bash で実行) | R23 | 自ホスト |
| | `java_cacerts_emudhra_check.py` | Java の信頼ストアに eMudhra 関連のルートCAがあるか | R14 | 自ホスト |
| | `linux_kernel_cve202698432_check.py` | カーネルの CVE-2026-98432(TCP SYN の UAF)の状況を表示 | R26 | 自ホスト |
| | `linux_kernel_infinitycore_check.py` | カーネルが「Infinity Core」の6件の権限昇格の対象になりうるか | R21 | 自ホスト |
| | `node_version_check.py` | Node.js の版が CVE-2026-111497(Brotli)の対象か | R25 | 自ホスト |
| | `php_version_check.py` | PHP の版が「PHP2Shell」の対象か | R15 | 自ホスト |
| | `python_brotli_check.py` | Python の `brotli` / `brotlicffi` の版が CVE-2026-111497 の対象か | R24 | 自ホスト |
| | `os_patch_check_linux.py` | RHEL系で、未適用のセキュリティ更新を一覧にする | — | 自ホスト |
| | `os_patch_check_windows.py` | Windows で、適用済み(と未適用)の更新を一覧にする | — | 自ホスト |
| C. 依存関係・アドバイザリ | `dep_cve_check.py` | 依存パッケージの版を OSV.dev に照合する | — | 公開API |
| | `ghsa_lookup.py` | GitHub のアドバイザリ(GHSA)を、要約せずにそのまま整形する | — | 公開API |
| | `crosscheck_osv_ghsa.py` | OSV と GHSA の「修正版」が一致するかを突き合わせる | — | 公開API |
| D. 手元の設定・コードの点検 | `ai_tool_config_secret_check.py` | AI開発ツールの設定ファイルに平文の秘密情報が無いか | — | なし |
| | `llm_instruction_in_code_check.py` | コードや文書に埋め込まれた「LLM宛の指示」を探す | — | なし |
| | `cloud_posture_check.py` | エクスポート済みクラウド棚卸し(JSONL)から設定ミス(公開ストレージ・IAM過剰付与・0.0.0.0/0開放SG)を洗い出す | —(own ID) | なし |
| | `network_device_config_check.py` | 機器のrunning-configから設定不備(telnet・既定SNMP・vtyのACL欠如・弱いenable)を洗い出す | —(own ID) | なし |
| E. 能動スキャンの補助 | `zgrab2_guard.py` | zgrab2 に渡す対象を、許可した範囲だけに絞る | — | なし(名前解決のみ) |
| | `http_lite_banner.py` | HTTP/HTTPS のステータスと応答ヘッダを取る(zgrab2 の軽量な代替) | — | 能動 |
| | `multi_proto_lite.py` | SSH・SMTP・Redis・TLS など21種のバナー取得/接続確認 | — | 能動 |
| F. エージェントの統制 | `agent_tool_guard.py` | AIエージェントのツール呼び出しを、実行前に検査して許可/拒否する | (R10 を予防側で) | なし(名前解決のみ) |
| | `audit_log.py` | 改ざんを検知できる監査ログ(ハッシュ連鎖)の検証 | — | なし |
| G. CI・補助 | `summarize.py` | CI の診断結果を集計し、Markdown / Elastic / Datadog 形式で出す | — | なし |
| | `run_detection_regression.py` | A・B のスクリプトが壊れていないかを合成ログで確かめる回帰テスト | — | なし |
| | `run_checks.py` | ホスト側のバージョン/パッチ/設定チェック(B・D群)を1回でまとめて実行し、各SARIFとサマリを出す | — | 既定はなし(`--include-network`でOSV照合を追加) |
| | `aggregate_host_checks.py` | 複数ホストの `run_checks.py --json` 出力を、ホスト×チェックのマトリクスとhighロールアップに集約 | — | なし |
| | `scanlog_to_replay.py` | Webアクセスログ(auto_vuln_scanner/PoCの実行)を attack-replay.html 用のイベントJSONLに変換 | — | なし |
| | `ids_signature_check.py` | 通信ログをIDS型シグネチャに照合し、相手への影響も出す | R3 R8 R10 R18 R29 R33 | なし |
| | `threat_intel_lookup.py` | 検知IPをAbuseIPDB(公開の評判DB)に照会し、フィールドをそのまま転記 | — | 公開API |
| | `patch_suggest.py` | 診断結果から修正案(diff)を作る。適用は1件ずつ人が確認 | — | 自前のLLMへ送信 |
| | `local_scan_server.py` | `vuln_triage.html` / `fleet-dashboard.html` から各ツールを呼び出すためのローカル専用サーバー | — | 127.0.0.1 で待ち受け |
| | `local_scan_selfcheck.py` | 上のサーバーがこの端末で動くかをまとめて確かめる | — | 127.0.0.1 のみ |

## 終了コードの決まり

用途ごとに、終了コードの意味がそろえてあります。

| 用途 | 0 | 1 | 2 |
|---|---|---|---|
| A. ログ検知 | 見つからなかった | 見つかった | ログが読めない等のエラー |
| B. 版・CVEの確認 | 確認が終わった(**何を見つけても 0**。CIを止めない設計。結果は画面と SARIF で見る) | — | 実行できなかった(コマンドが無い、対象外のOS、`--query` の拒否など。`node`/`php`/`python_brotli`/`f5` は常に 0) |
| C・D | 見つからなかった/すべて一致 | 見つかった/一致しないものがある | 確認できなかった(`dep_cve_check`・D の2本) |
| E. 能動スキャンの補助 | 実行した | — | 拒否した(`--i-own-these` が無い、許可範囲の外、解釈できない対象) |

F・G は個別に書きます。

## A. ログ検知(ログファイルを読むだけ)

どれも **JSON Lines**(1行1イベント)を基本に読み、キーの名前は何種類かの別名を受け付けます。ネットワークへの通信、ログの書き換えはしません。SIEM を持たない環境で、Sigma ルールと同じ条件をそのまま当てるための独立したスクリプトです。12本すべてが `run_detection_regression.py` の回帰テストの対象で、`cloud_audit_check.py` 以外の11本は `local_scan_server.py` の「ログ確認」からも呼べます。

### `proxy_egress_check.py`
- **何をするか**: フォワードプロキシのアクセスログから、サーバーから次の宛先への通信を探します。LLM API(R1)、メッセージングAPI=C2的な通信路(R4)、エージェント系 User-Agent から許可リスト外のドメイン(R9)、クラウドのメタデータの資格情報パス(R10)、暗号資産取引所のAPI(R31)、webhook・OAST系サービス(R33)。
- **入力**: Squid の native 形式、または JSON Lines(`--format auto|squid|jsonl`)。R9 は User-Agent が必要なので、Squid 形式では判定できません。
- **例**: `python3 scripts/proxy_egress_check.py --log-path access.log --server-cidr 10.0.10.0/24 --exclude-cidr 10.0.50.0/24`
- **詳しい説明**: [proxy-egress-check-notes.md](../security-scan/proxy-egress-check-notes.md)

### `web_recon_burst_check.py`
- **何をするか**: 管理画面系のパス(`/admin`、`/wp-admin/`、`/phpmyadmin/` など)への 401/403/404 が、1つのIPから1分に30件を超える列挙(R3)を探します。PHPUnit の `eval-stdin.php`(R18、CVE-2017-9841)と ThinkPHP の `invokefunction`(R19、CVE-2018-20062)は1件でも報告します。
- **入力**: Apache/Nginx の combined 形式、または JSON Lines。
- **例**: `python3 scripts/web_recon_burst_check.py --log-path access.log --window-seconds 60 --threshold 30`
- **詳しい説明**: [web-recon-burst-check-notes.md](../security-scan/web-recon-burst-check-notes.md)

### `dns_water_torture_check.py`
- **何をするか**: 登録ドメインごとに、時間窓(既定60秒)の中の「異なるサブドメインの数」と「NXDOMAIN の割合」を数え、両方が閾値(既定 200件・80%)を超えたら報告します(R12、DNS水攻め)。登録ドメインは「最後の2ラベル」の簡易判定です。
- **入力**: DNS クエリログ(JSON Lines)。
- **例**: `python3 scripts/dns_water_torture_check.py --log-path dns.jsonl --allowlist-suffix cdn.example.com`
- **詳しい説明**: [dns-water-torture-check-notes.md](../security-scan/dns-water-torture-check-notes.md)

### `container_privilege_check.py`
- **何をするか**: NET_RAW/NET_ADMIN の付与、`privileged`、host ネットワークでのコンテナ起動を報告します(R2)。Docker にもコンテナにも触りません。
- **入力**: コンテナ起動イベント(JSON Lines。例: `docker events --format '{{json .}}'`)。
- **例**: `python3 scripts/container_privilege_check.py --log-path container_events.jsonl`
- **詳しい説明**: [container-privilege-check-notes.md](../security-scan/container-privilege-check-notes.md)

### `file_event_check.py`
- **何をするか**: 1本で5種類を見ます。cron/systemd への永続化(R5)、Webルートへの実行可能ファイルの書き込み(R8、DBサーバーが書いた場合は「R8-DB」)、1プロセスによる .md ファイルの散発書き込み(R20)、エディタ拡張による SSH 鍵の作成(R28)、エディタ以外による AI・IDE 設定ファイルの書き込み(R34)。R20 と R28 は、ルール自体が「推測に基づく探索的な条件」と明記しています。
- **入力**: ファイル書き込みイベント(JSON Lines。auditd 等)。
- **例**: `python3 scripts/file_event_check.py --log-path file_events.jsonl`
- **詳しい説明**: [file-event-check-notes.md](../security-scan/file-event-check-notes.md)

### `process_tool_check.py`
- **何をするか**: `nmap` のあと5分以内に別の攻撃ツールが同じ親から動く(R6)、1つの親が5分以内に5種類以上のセキュリティツールを動かす(R7)、Webサーバーがシェルを起動する(R8 の起動側)、の3つを見ます。
- **入力**: プロセス実行イベント(JSON Lines)。
- **例**: `python3 scripts/process_tool_check.py --log-path process_events.jsonl`
- **詳しい説明**: [process-tool-check-notes.md](../security-scan/process-tool-check-notes.md)

### `jndi_rce_check.py`
- **何をするか**: Java/Tomcat のプロセスが LDAP(389/636)・RMI(1099)へ外向きに接続したものを報告します(R29、Log4Shell 型)。報道ベースの探索的な条件です。
- **入力**: ネットワーク接続イベント(JSON Lines)。
- **例**: `python3 scripts/jndi_rce_check.py --log-path connections.jsonl --allowlist-suffix ldap.internal.example`
- **詳しい説明**: [jndi-rce-check-notes.md](../security-scan/jndi-rce-check-notes.md)

### `auth_proxy_rotation_check.py`
- **何をするか**: 同じアカウント/セッションが、時間窓(既定600秒)に閾値(既定10)を超える数の異なるIPから認証したものを報告します(R30、プロキシを次々に替える基盤の兆候)。報道ベースの探索的な条件です。
- **入力**: 認証イベント(JSON Lines)。
- **例**: `python3 scripts/auth_proxy_rotation_check.py --log-path auth.jsonl --threshold 5 --window-seconds 300`
- **詳しい説明**: [auth-proxy-rotation-check-notes.md](../security-scan/auth-proxy-rotation-check-notes.md)

### `github_workflow_leak_check.py`
- **何をするか**: 同じ実行(`run_id`)の中で、非公開リポジトリの読み取りと、公開の場所(Issue/PRコメント、Pages など)への書き込みの両方があったものを報告します(R27、「GitLost」型)。GitHub の API は呼びません。
- **入力**: GitHub のイベントログ(JSON Lines)。
- **例**: `python3 scripts/github_workflow_leak_check.py --log-path github_events.jsonl`
- **詳しい説明**: [github-workflow-leak-check-notes.md](../security-scan/github-workflow-leak-check-notes.md)

### `memory_poisoning_check.py`
- **何をするか**: エディタ以外のプロセスが `CLAUDE.md`・`AGENTS.md`・`.claude/` などエージェントのメモリ/設定ファイルを書き、その後に同じホストで始まった**別のセッション**が、最初の外向き通信(既定600秒以内)で許可リスト外へ出たものを報告します(R32、時間差で発動する指示の埋め込み)。
- **入力**: `memory_write` / `session_start` / `egress` が混ざった JSON Lines。
- **例**: `python3 scripts/memory_poisoning_check.py --log-path mixed.jsonl --allowlist-suffix api.openai.com`
- **詳しい説明**: [memory-poisoning-check-notes.md](../security-scan/memory-poisoning-check-notes.md)

### `port_scan_burst_check.py`
- **何をするか**: 1つの送信元IPが、時間窓(既定60秒)に閾値(既定50)を超える数の異なる宛先ポートへ接続したものを報告します(R35)。
- **入力**: ファイアウォール/接続イベント(JSON Lines)。
- **例**: `python3 scripts/port_scan_burst_check.py --log-path fw.jsonl --threshold 50`
- **詳しい説明**: [port-scan-burst-check-notes.md](../security-scan/port-scan-burst-check-notes.md)

### `webserver_egress_check.py`
- **何をするか**: php-fpm・php・php-cgi・Apache(httpd/apache2)・lighttpd のプロセスが、プライベートでない宛先の、通常のアプリ用ポート(53/80/443/25/465/587/3306/5432/6379/11211)以外へ接続したものを報告します(R37)。`--all-ports` で443等も対象にできます。
- **入力**: ネットワーク接続イベント(JSON Lines)。
- **例**: `python3 scripts/webserver_egress_check.py --log-path connections.jsonl --allowlist-suffix api.payment.example`
- **詳しい説明**: [php-reverse-shell-detection-notes.md](../security-scan/php-reverse-shell-detection-notes.md)

### `shell_socket_check.py`
- **何をするか**: シェルの標準入出力がそのまま外部へのTCPソケットのもの(直結型)と、`-i` 付きシェルの標準入出力がパイプで、そのパイプの反対側を持つプロセスが外部へのTCPソケットを持つもの(パイプ中継型。PHPリバースシェルはこちら)を報告します(R38)。
- **入力**: プロセス/fd/ソケットのスナップショット(JSON Lines)、または `--live` でこのホストの /proc。
- **例**: `python3 scripts/shell_socket_check.py --live`
- **詳しい説明**: [php-reverse-shell-detection-notes.md](../security-scan/php-reverse-shell-detection-notes.md)

### `webroot_php_content_check.py`
- **何をするか**: Webルート配下の .php 系ファイルの中身に、外向きソケットの関数・プロセス起動の関数・シェルのパスの3つが揃ったものを報告します(R39)。2つだけのものは参考表示のみです。
- **入力**: 中身の先頭部分を含むファイルイベント(JSON Lines)、または `--root` でWebルートのディレクトリ。
- **例**: `python3 scripts/webroot_php_content_check.py --root /var/www/html`
- **詳しい説明**: [php-reverse-shell-detection-notes.md](../security-scan/php-reverse-shell-detection-notes.md)
### `privesc_enum_burst_check.py`
- **何をするか**: 1つのログインセッション(またはプロセスグループ)が、時間窓(既定5分)の中で、ローカル権限昇格向けの列挙10種類(SUID/SGID探索・書き込み可能パス探索・`sudo -l`・`getcap`・`/etc/shadow`等の読み取り・cron一覧・認証情報ファイル探し・環境変数の吸い出し・クラウドメタデータ・コンテナ脱出の下調べ)のうち、閾値(既定4種類)以上を実行したものを報告します(R40、R3のホスト版)。
- **入力**: プロセス実行(execve)イベント(JSON Lines)。auditd や Sysmon for Linux などから。
- **例**: `python3 scripts/privesc_enum_burst_check.py --log-path exec.jsonl --min-categories 4 --window-seconds 300 --allow-parent lynis`
- **詳しい説明**: [privesc-enum-burst-check-notes.md](../security-scan/privesc-enum-burst-check-notes.md)

### `gtfobins_shell_escape_check.py`
- **何をするか**: GTFOBins で Shell/Reverse shell の機能があると載っている正規のバイナリ(find・vim・less・awk・gdb・nmap・tar 等)が、コマンドを渡されていない「空の対話シェル」(`/bin/sh`・`bash -p`・`sh -c /bin/sh`)を起動したものを報告します。そのままなら medium、sudo 経由・SUID/SGID・危険な capabilities 付き・実効UIDだけ0、のどれかなら high です(R41。R40 の列挙の次の「実際にシェルを取る」段階)。
- **入力**: プロセス実行(execve)イベント(JSON Lines)。auditd や Sysmon for Linux などから。祖先は `ancestors`・`grandparent_image` から、無ければ同じログの `pid`・`parent_process_id` をたどって補います。
- **例**: `python3 scripts/gtfobins_shell_escape_check.py --log-path exec.jsonl --min-level high --allow-user opsadmin`
- **詳しい説明**: [gtfobins-shell-escape-check-notes.md](../security-scan/gtfobins-shell-escape-check-notes.md)

### `cms_attack_check.py`
- **何をするか**: WordPress を中心とした CMS の定番の攻撃を報告します。R42=`xmlrpc.php` へのログイン総当たり(POST の多さ、本文があれば `system.multicall` の増幅型)、R43=pingback の悪用(被害側: 多数の WordPress サイトからの検証要求、踏み台側: 自分のサーバーが出す検証要求の多さ)、R44=ユーザー列挙(`/?author=N`・`/wp-json/wp/v2/users`)、R45–R48=CMS ごとの既知の悪用(一覧は `security-scan/cms-known-exploit-endpoints.json`。R45 WordPress のプラグイン=File Manager・Duplicator・Bricks、R46 Drupal=Drupalgeddon2/3・CVE-2019-6340・インストーラ、R47 Joomla=CVE-2023-23752・CVE-2015-8562、R48 Magento=CosmicSting とその後の CMS ブロック書き換え、R49 Movable Type の XML-RPC API=CVE-2021-20837・CVE-2022-38078、R50 Movable Type のインストールウィザード=CVE-2026-125615)。R49-scan は、同じ送信元が `mt-xmlrpc.cgi` を既定10分に3種類以上のディレクトリで探す形。本文や User-Agent にしか印が出ないものは、WAF が本文を記録している時だけ見えます。正規でも起きるもの(pingback 1〜数件・`/wp/v2/users` 1件)は `low` の参考表示で、既定(`--min-level medium`)では数えません。
- **入力**: Apache/Nginx の combined ログ(User-Agent・クエリ込み)、または JSON Lines(`src_ip`・`method`・`path`・`query`・`status`・`user_agent`・`ts`、任意で `request_body`・`x_forwarded_for`・`direction: outbound`・`dest_host`)。
- **例**: `python3 scripts/cms_attack_check.py --log-path access.log --allow-src 192.0.2.10 --min-level medium`
- **詳しい説明**: [cms-attack-check-notes.md](../security-scan/cms-attack-check-notes.md)、Movable Type(R49・R50)は [movabletype-attack-check-notes.md](../security-scan/movabletype-attack-check-notes.md)

### `web_fuzz_burst_check.py`
- **何をするか**: 1つの送信元が、既定60秒の間に、パラメータの値にペイロードの印があるリクエストを20件以上送り、それが異なるパス+パラメータ5か所以上に散らばるか、印の種類が3種類以上そろう形を報告します(R51)。印は SQLi の UNION 型・真偽値型・時間差型(それぞれ別に数える)、XSS、パストラバーサル、OS コマンド・インジェクションで、一覧は `security-scan/web-fuzz-payload-markers.json`。値はパラメータごとに最大2回 URL デコードしてから見ます。スキャナ既定の User-Agent(sqlmap/・Nikto など)は判定を high に上げるだけで、それだけなら `[R51-ua-only] info` の参考表示にして数えません。自社のスキャナは `--allow-src` で除外します。
- **入力**: Apache/Nginx の combined ログ、または JSON Lines(`src_ip`・`method`・`path`・`query`・`status`・`user_agent`・`ts`、WAF が POST の本文を記録していれば `request_body`)。
- **例**: `python3 scripts/web_fuzz_burst_check.py --log-path access.log --allow-src 192.0.2.10`
- **詳しい説明**: [web-fuzz-burst-check-notes.md](../security-scan/web-fuzz-burst-check-notes.md)

### `meterpreter_c2_check.py`
- **何をするか**: サーバ系ゾーンから外部の同じ相手への通信に、2段のステージング(小さな最初の通信のあと既定300秒以内に受信200KiB以上・受信が送信の3倍以上)、1本で居座るステージ(同じ大きさの受信で300秒以上つながり続ける)、ビーコン(小さな通信が8回以上・10分以上、間隔の変動係数0.25以下)、PHP・Python 版の小さめのステージ(24KiB 以上で居座る、または問い合わせと重なる)、間隔が一定の幅ずつ伸びていく問い合わせ(HTTP(S) 版、秒未満の時刻が必要)があるかを報告します(R52)。1つで medium、ステージングとビーコンがそろうと high。80/443 ではステージングだけでは出しません(更新の形のため)。Metasploit 既定の待受ポート4444と、同じ宛先を含むステージャ取得型のコマンド(プロセス実行の行)は high に上げるだけで、それだけなら `[R52-booster-only] info` の参考表示にして数えません。既定値の一覧は `security-scan/meterpreter-c2-indicators.json`。監視エージェント・更新サーバなどは `--allow-dest`・`--allow-dest-host` で宛先ごとに除外します。
- **入力**: JSON Lines(`ts`・`src_ip`・`dst_ip`・`dst_port`・`dst_host`・`bytes_in`・`bytes_out`・`duration`・`src_network_zone`。Zeek の JSON の欄名も可。プロセス実行の行は `command_line`・`host_ip`)、または Zeek の conn.log(タブ区切り)。
- **例**: `python3 scripts/meterpreter_c2_check.py --log-path conn.log --allow-dest-host monitoring.example`
- **詳しい説明**: [meterpreter-c2-check-notes.md](../security-scan/meterpreter-c2-check-notes.md)

### `web_agent_trace_check.py`
- **何をするか**: AI エージェント型の攻撃(ARTEX のような自律型ペンテスト AI)が Web ログに残す5つの痕跡を、送信元ごとに報告します。R53 は既定24時間に合成したような名前のアカウント(artex…・redteam+時刻・ssrf525・coupon523@test.lab など)が3つ以上、R54 は既定5分に User-Agent が20種類以上でそのうち10種類以上が1〜2回しか出ない形、R55 は署名なし(alg:none)の JWT(受け入れられたら high)、R56 は Host ヘッダ・パラメータのメタデータ・OAST 宛て(high)とループバック(medium)、珍しい Host を既定10分に5種類以上試す vhost の総当たり(R56-vhost)、R57 は注入の印のある要求への 5xx の急増(R57-errspike)と、改行を入れて偽のログ行を作る形(R57-logforge)。既定値と印の一覧は `security-scan/web-agent-trace-indicators.json`(R57-errspike の注入の印は R51 の `web-fuzz-payload-markers.json` を借ります)。`--rules R53,R55` のように選べます。自社の試験は `--allow-src`、自サイトの Host は `--own-host`、社内で本当に使う内部ドメインは `--own-domain` で除外します。
- **入力**: Apache/Nginx の combined ログ(行の末尾の `vhost="…"`・`auth="…"`・`jwt_user="…"`・`jwt_alg="…"`・`req_body="…"` も読む)、または JSON Lines(`src_ip`・`ts`・`method`・`host`・`path`・`query`・`status`・`user_agent`・`referer`・`jwt_user`/`user`・`jwt_alg`・`authorization`・`cookie`・`request_body`)。
- **例**: `python3 scripts/web_agent_trace_check.py --log-path access.log --allow-src 192.0.2.10 --own-host www.example.co.jp`
- **詳しい説明**: [web-agent-trace-check-notes.md](../security-scan/web-agent-trace-check-notes.md)

### `cloud_audit_check.py` (**下書き・未検証**)
- **何をするか**: 新しいアクセスキー・キーペアの作成、全員公開(allUsers)、owner/editor の付与、AI 系 API の有効化、クオータの引き上げ、ワークフロー実行の削除、同じIDの短時間の大量操作やドライランの連発を探します。表示の ID は `CLOUD-AWS-1` などの独自のもので、R 番号はまだありません。
- **入力**: AWS CloudTrail・Google Cloud の監査ログ・GitHub の監査ログ(JSON 配列、JSON Lines、`{"Records": [...]}` を自動判別)。
- **例**: `python3 scripts/cloud_audit_check.py --log-path cloudtrail.json --allow-principal terraform --burst-events 40`
- **注意**: イベント名・フィールド名は公開資料の知識で書かれ、**本物のログでは確かめていません**(合成ログのみ)。
- **詳しい説明**: [cloud-audit-check-notes.md](../security-scan/cloud-audit-check-notes.md)

## B. 版・CVEの確認(自分のホストで実行)

このホストのコマンド(`named -v`、`php -v` など)を実行して版を読み、影響範囲と照合します。更新の適用や設定の変更はしません。多くは任意で `--log-path` / `--journalctl-unit`(カーネル系は `--dmesg` / `--journalctl-kernel`)を付けると、クラッシュなど「関連しそうな痕跡」もログから探します。これは**参考情報で、確証ではありません**。`--out` で SARIF を書き出せます(省略すると画面に要約だけ)。

### `bind_version_check.py`
- **何をするか**: ISC BIND 9 が 2026-10-21 に修正した4件の CVE(最も重いのは CVE-2026-94300)の影響範囲に入るかを、`named -v` の版で照合します(R22)。ログから assertion failure も探せます。
- **通信**: 既定ではしません。`--query HOST --i-own-these` を付けたときだけ、指定したリゾルバへ CHAOS TXT(`version.bind`)を1回問い合わせます。対象は netcheck と同じ許可範囲(既定は社内のプライベートIP)に限られます。
- **例**: `python3 scripts/bind_version_check.py --journalctl-unit named --out bind.sarif`
- **詳しい説明**: [bind-version-check-notes.md](../security-scan/bind-version-check-notes.md)

### `f5_bigip_apm_check.py`
- **何をするか**: **BIG-IP 実機の bash で動かす**前提です。CVE-2026-94127(APM の OAuth UserInfo の事前認証RCE)について、JPCERT/F5 が示す確認方法をそのまま自動化します: `tmsh show sys version` の版の照合、`/var/log/apm` のログID `01990004` の件数と送信元の偏り、`/var/core/` の TMM コアファイルの有無、`tmm.finish` の SHA256 の表示(R23)。
- **例**: `python3 f5_bigip_apm_check.py --out f5.sarif`(実機の外で試すときは `--version` / `--apm-log` などで値やパスを渡す)
- **注意**: APM ログの行の正確な形は実機で確かめておらず、IP の抜き出しは「行の中の IPv4 らしい文字列」を拾う方式です。
- **詳しい説明**: [f5-bigip-apm-check-notes.md](../security-scan/f5-bigip-apm-check-notes.md)

### `java_cacerts_emudhra_check.py`
- **何をするか**: Java の `cacerts` に、鍵が漏れた eMudhra の中間CAにつながるルートCA(Owner に "emSign" または "AAA Certificate Services" を含む)があるかを `keytool -list -v` で調べ、`java -version` も表示します(R14、CVE-2026-91403)。
- **注意**: ルートCAがあること自体は「脆弱」の確証ではありません(Oracle の修正は中間CAを個別に不信任にする方式)。最終判断は Oracle の公式情報と正確な版で行います。
- **例**: `python3 scripts/java_cacerts_emudhra_check.py --out java_cacerts.sarif`
- **詳しい説明**: [java-cacerts-emudhra-check-notes.md](../security-scan/java-cacerts-emudhra-check-notes.md)

### `linux_kernel_cve202698432_check.py`
- **何をするか**: `uname -r`・`/etc/os-release`・`sysctl net.ipv4.tcp_migrate_req` を表示し、任意でカーネルログからクラッシュの痕跡を探します(R26)。2026-10-28 時点で修正版が出ていないため、**版での「脆弱/安全」の判定はしません**。
- **例**: `python3 scripts/linux_kernel_cve202698432_check.py --journalctl-kernel --out kernel98432.sarif`
- **詳しい説明**: [linux-kernel-cve-2026-98432-check-notes.md](../security-scan/linux-kernel-cve-2026-98432-check-notes.md)

### `linux_kernel_infinitycore_check.py`
- **何をするか**: 実行中のカーネルが「Infinity Core」(2026-10-16 公開の6件のローカル権限昇格)の対象になりうるかを見ます(R21)。版の確定判定は、修正済みビルドが一次情報で分かっている CloudLinux CL9 だけで、それ以外は版とディストリビューションを表示して公式アドバイザリの確認を促します。ログの痕跡探しは「最も弱い参考情報」とスクリプト自身が書いています。
- **例**: `python3 scripts/linux_kernel_infinitycore_check.py --dmesg --out infinitycore.sarif`
- **詳しい説明**: [linux-kernel-infinitycore-check-notes.md](../security-scan/linux-kernel-infinitycore-check-notes.md)

### `node_version_check.py`
- **何をするか**: `node --version` をメジャー版ごとの修正版(22.23.4 / 24.22.1 / 26.12.1)と照合します(R25、CVE-2026-111497)。20系以下は公式の修正がありません。
- **例**: `python3 scripts/node_version_check.py --node-path /usr/local/bin/node --out node.sarif`
- **詳しい説明**: [node-version-check-notes.md](../security-scan/node-version-check-notes.md)

### `php_version_check.py`
- **何をするか**: `php -v` を「PHP2Shell」(CVE-2026-109618 / 109619)の修正版(8.2.35 / 8.3.36 / 8.4.27 / 8.5.12)と照合し、任意で php-fpm の worker クラッシュの行を探します(R15)。クラッシュは他の原因でも同じ形になります。
- **例**: `python3 scripts/php_version_check.py --journalctl-unit php-fpm --out php.sarif`
- **詳しい説明**: [php-version-check-notes.md](../security-scan/php-version-check-notes.md)

### `python_brotli_check.py`
- **何をするか**: Python 環境に入っている `Brotli` / `brotlicffi` の版を `importlib.metadata` で読み、修正版(1.2.1 / 1.2.1.0)と照合します(R24)。`requests` などが自動で読み込むため、直接 import していなくても影響しうること、pip-audit 等で検出されない可能性があることが作った理由です。
- **例**: `python3 scripts/python_brotli_check.py --python /path/to/venv/bin/python --out brotli.sarif`
- **詳しい説明**: [python-brotli-check-notes.md](../security-scan/python-brotli-check-notes.md)

### `os_patch_check_linux.py`
- **何をするか**: RHEL / Rocky / AlmaLinux で `dnf updateinfo list security --available` を実行し、未適用のセキュリティ更新(RHSA)を SARIF にします。
- **例**: `python3 scripts/os_patch_check_linux.py --out os_patch.sarif`(既定の出力先は `os_patch_linux.sarif`)
- **注意**: このリポジトリの開発環境(Ubuntu)では動かせず、**未検証**です。
- **詳しい説明**: [os-patch-check-notes.md](../security-scan/os-patch-check-notes.md)

### `os_patch_check_windows.py`
- **何をするか**: Windows で `Get-HotFix`(適用済みの更新)を読み、`--windows-pending` を付けると Windows Update API で未適用の更新も調べます。
- **例**: `python scripts\os_patch_check_windows.py --windows-pending --out os_patch_windows.sarif`
- **注意**: 実機での確認は、リポジトリのメイン README で「検証中」となっています。
- **詳しい説明**: [os-patch-check-notes.md](../security-scan/os-patch-check-notes.md)

## C. 依存関係・アドバイザリ(公開APIに問い合わせる)

### `dep_cve_check.py`
- **何をするか**: 依存ファイルの正確な版を、公開の脆弱性データベース OSV.dev に照合して SARIF にします。対応: `requirements.txt`(`==` 固定の行のみ)・npm `package-lock.json`・NuGet `packages.lock.json` / `.csproj`・`poetry.lock`・`uv.lock`・`go.sum`・Maven `pom.xml`。各オプションは繰り返し指定できます。
- **通信**: `api.osv.dev` にパッケージ名と版だけを送ります。
- **終了コード**: 0 = 脆弱性なし・全件確認済み / 1 = 既知の脆弱性あり / 2 = 確認できなかった(「脆弱性なし」とは扱わない)。
- **例**: `python3 scripts/dep_cve_check.py --requirements requirements.txt --npm-lock package-lock.json --out dep_cve.sarif`
- **注意**: 分かるのは既知の脆弱性との照合だけです。CI(`security-scan.yml`)でも動きます。リポジトリの持ち主の Windows PC で実際の通信を確認済みです。
- **詳しい説明**: [dep-cve-check-notes.md](../security-scan/dep-cve-check-notes.md)

### `ghsa_lookup.py`
- **何をするか**: GHSA ID か CVE 番号を渡すと、GitHub の公開 Advisories API から影響版・修正版・CWE・重大度を取り、**要約せずにそのまま** Markdown にします(LLM の要約で2つの CVE を取り違えた実例があったため)。`--cve-from-sarif` で `dep_cve_check.py` の SARIF の CVE をまとめて調べられます。
- **通信**: `api.github.com`。`GITHUB_TOKEN` / `GH_TOKEN` があれば認証つきで呼び、トークンは出力に出しません。
- **終了コード**: 0 = 取得できた / 1 = 取得できなかったものがある。
- **例**: `python3 scripts/ghsa_lookup.py --cve CVE-2026-26030 --out ghsa_report.md`
- **詳しい説明**: [ghsa-lookup-notes.md](../security-scan/ghsa-lookup-notes.md)

### `crosscheck_osv_ghsa.py`
- **何をするか**: `dep_cve_check.py` の SARIF を読み、OSV の「修正版」と GHSA の `first_patched_version` が一致するかを1件ずつ突き合わせます。一致しないものは「要目視」として差を出します(誤りとは限らない)。取得処理は `ghsa_lookup.py` のものを使います。
- **通信**: `api.github.com`。
- **終了コード**: 0 = すべて一致 / 1 = 一致しない、または突き合わせられないものがある。
- **例**: `python3 scripts/crosscheck_osv_ghsa.py dep.sarif --out crosscheck.md`
- **詳しい説明**: [dep-cve-check-notes.md](../security-scan/dep-cve-check-notes.md)

## D. 手元の設定・コードの点検(読み取りのみ)

### `ai_tool_config_secret_check.py`
- **何をするか**: AIコーディング支援や IDE 拡張(Cline・Continue など)の設定ファイルに、平文の API キー・トークン・秘密鍵がないかを調べます。**見つけた値は画面にも SARIF にも一文字も出さず**、場所・行・種類・長さ・ファイルの権限だけを出します。`${ANTHROPIC_API_KEY}` のような環境変数の参照やひな形の値は指摘しません。POSIX では他のユーザーが読める権限も警告します。
- **終了コード**: 0 = 見つからなかった / 1 = 見つかった / 2 = 指定した場所が無い等のエラー。
- **例**: `python3 scripts/ai_tool_config_secret_check.py --path ~/.config/myagent --out secrets.sarif`
- **注意**: 調べる既知の場所の一覧は版や OS で違いうるので、「確認した場所」の表示で実際に調べられたかを確かめてください。実際の利用者のマシンでは未確認(合成ファイルのみ)。
- **詳しい説明**: [ai-tool-config-secret-check-notes.md](../security-scan/ai-tool-config-secret-check-notes.md)

### `llm_instruction_in_code_check.py`
- **何をするか**: コード・設定・文書の中に仕込まれた「LLM宛の指示」を、正規表現とコメントの構造で探します。指示の上書き、LLM への長い指示文、レビューするAI宛の「報告するな」、不可視文字(タグ文字・双方向制御・ゼロ幅)、依存パッケージ内の `CLAUDE.md` / `AGENTS.md` など。主な対象は第三者のコード(依存パッケージ、取り込んだリポジトリ)です。
- **終了コード**: 0 = 見つからなかった / 1 = 見つかった / 2 = 読み取りエラー。
- **例**: `python3 scripts/llm_instruction_in_code_check.py --path node_modules --min-severity medium --out llm_instr.sarif`
- **注意**: 言い換えや別の言語の指示は見逃します。セキュリティの解説文書を読ませると例文を拾うので、`--exclude-glob 'docs/*'` で外せます。
- **詳しい説明**: [llm-instruction-in-code-check-notes.md](../security-scan/llm-instruction-in-code-check-notes.md)

## E. 能動スキャンの補助(実行のたびに `--i-own-these` が必要)

3本とも、対象の許可範囲は `netcheck/netcheck.py` と同じ判定を使います(既定は 127.0.0.0/8・10.0.0.0/8・172.16.0.0/12・192.168.0.0/16。追加は `netcheck/config.json` の `allowed_ranges`)。範囲外や解釈できない対象が1つでも混ざると、全体を拒否して終了コード 2 で終わります。対象は標準入力か `--file` で渡します。

### `zgrab2_guard.py`
- **何をするか**: [zgrab2](https://github.com/zmap/zgrab2) 自体には許可範囲を絞る機能が無いので、その手前に置く門番です。許可範囲内の対象だけを zgrab2 の入力形式で出力します。このスクリプト自体は名前解決以外どこにも接続しません。
- **例**: `printf '192.168.1.10\n' | python3 scripts/zgrab2_guard.py --i-own-these | zgrab2 http --port 80 > zgrab2.jsonl`
- **詳しい説明**: [zgrab2-notes.md](../security-scan/zgrab2-notes.md)

### `http_lite_banner.py`
- **何をするか**: zgrab2 が使えない環境向けに、各対象のポート 80(HTTP)と 443(HTTPS、証明書の検証なし)へ GET を送り、ステータスと応答ヘッダを記録します。出力は zgrab2 の http モジュールと同じ形なので、`vuln_triage.html` にそのまま読み込めます。
- **例**: `printf '192.168.1.10\n' | python3 scripts/http_lite_banner.py --i-own-these > httplite.jsonl`
- **詳しい説明**: [zgrab2-notes.md](../security-scan/zgrab2-notes.md)

### `multi_proto_lite.py`
- **何をするか**: HTTP 以外の21種(SSH・FTP・Telnet・SMTP・Redis・Memcached・MySQL・PostgreSQL・TLS・MongoDB・MSSQL・Oracle・SMB・RDP・SNMP・MQTT・AMQP・IPP・SOCKS5・PPTP・Modbus)のバナー取得や接続確認をします。送るのは最小限の読み取り用のコマンドだけで、認証や書き込みはしません。制御系は Modbus の読み取り(function code 0x03、1レジスタ)だけです。
- **例**: `printf '192.168.1.10\n' | python3 scripts/multi_proto_lite.py --module ssh --i-own-these > ssh.jsonl`
- **注意**: MSSQL・Oracle・PPTP は実機が無く、自作の模擬応答での自己テストだけです。
- **詳しい説明**: [zgrab2-notes.md](../security-scan/zgrab2-notes.md)

## F. エージェントの統制

### `agent_tool_guard.py`
- **何をするか**: AIエージェントのツール呼び出しを、**実行する前に** LLM の外側で機械的に検査します(予防層)。許可リストに無いツール、定義と合わない引数、作業フォルダの外を指すパス、秘密情報らしいファイル、http/https 以外の URL、メタデータサービス(検知側は R10)・ループバック・プライベートアドレス、シェル経由のコマンド、通常のレジストリ以外からのパッケージ導入を拒否します。書き込みとコマンド実行は必ず人の承認が必要です。判断は `audit_log.py` の監査ログに残ります。
- **通信**: URL の検査のための名前解決だけ。
- **終了コード**: `check` は 0 = 許可 / 1 = 拒否 / 2 = 入力が JSON として読めない。`--demo` は 0。
- **例**: `python3 scripts/agent_tool_guard.py --demo`(攻撃シナリオの実演)、`python3 scripts/agent_tool_guard.py check '{"name":"read_file","arguments":"{\"path\":\"README.md\"}"}'`
- **注意**: URL の判定は検査した時点の名前解決に基づくので、DNS リバインディングを防ぐには、実際の接続先を検査済みのアドレスに固定する必要があります。

### `audit_log.py`
- **何をするか**: 各行が前の行のハッシュを含む「ハッシュ連鎖」の JSON Lines を検証します。途中の書き換え・削除・挿入を検知できます。`head` で最新の番号とハッシュを表示し、それを別の場所に控えておけば、後で `--expect-seq` / `--expect-hash` で末尾の切り詰めも確かめられます。
- **終了コード**: `verify` は 0 = 正しくつながっている / 1 = 問題あり / 2 = 引数の指定ミス。
- **例**: `python3 scripts/audit_log.py verify results/local-scan/audit.jsonl --expect-seq 12 --expect-hash <hash>`
- **注意**: 「改ざんできない」ではなく「改ざんを検知できる」です。書き込める人は連鎖全体を作り直せます。

## G. CI・補助

### `summarize.py`
- **何をするか**: CI(`.github/workflows/security-scan.yml`)が出す Semgrep・Trivy・gitleaks・ZAP・依存関係(SARIF)の JSON を集計します。出力は Markdown(ジョブサマリ用、既定)・Elastic/ECS の NDJSON・Datadog Logs の JSON。
- **終了コード**: `--fail-on`(none / critical / high / medium / low / secret)に当たるものがあれば 1、無ければ 0。
- **例**: `python3 scripts/summarize.py results --fail-on high`、`python3 scripts/summarize.py results --format elastic --out scan.ndjson`

### `run_detection_regression.py`
- **何をするか**: `security-scan/detection-fixtures/<スクリプト名>/` の合成ログ(positive / negative)で、A の12本は終了コード(positive で 1、negative で 0)、B の8本(`f5_bigip_apm_check.py` を含む)は SARIF の中身を確かめます。CI で動きます。E・G の能動系、OS パッチ確認、`patch_suggest.py` は対象外です。
- **終了コード**: 0 = すべて期待どおり / 1 = 壊れているものがある。
- **例**: `python3 scripts/run_detection_regression.py --out regression.json`

### `run_checks.py`
- **何をするか**: ホスト側の「確認専用・読み取りのみ」チェック(B 群のバージョン/パッチ確認、D 群の設定監査)を、1 コマンドでまとめて実行します。各チェックの SARIF を `results/` に書き出し、一覧サマリ(`host_checks_summary.md`、`--json-summary` で JSON も)を作ります。対象外の環境(`dnf` が無い・Windows でない・`php` 未インストール等)は各スクリプトが自分で判断し、ランナーは「非該当(skip)」として扱って先へ進みます。1 本が失敗しても全体は止めません。
- **安全方針**: 既定ではネットワークに出るチェック(`dep_cve_check.py` の OSV 照合)は実行しません(`--include-network` で追加)。`bind` の `--query` のような所有権ゲート付きのネットワークモードはここからは一切呼ばず、`named -v` のローカル読み取りだけを使います。ログ解析系(A 群)は入力ログが前提なので対象外で、`run_detection_regression.py` や各スクリプトを直接使ってください。
- **機械可読な出力**: `--json` を付けると、構造化結果(`{"checks": [...], "summary": {...}}`)を標準出力にJSONで出し、人向けの進捗は標準エラーへ回します。スクリプトやエージェントから1回の実行で結果をパースしたいとき向け。`--json-summary ファイル` は同じ内容をファイルにも書きます。
- **終了コード**: high(SARIF の `level: error`)が 1 件でもあれば 1、無ければ 0。
- **例**: `python3 scripts/run_checks.py`、`python3 scripts/run_checks.py --list`、`python3 scripts/run_checks.py --only php,node`、`python3 scripts/run_checks.py --json`、`python3 scripts/run_checks.py --include-network`
- **詳しい説明(会社サーバー運用向けの手順を含む)**: [run-checks-notes.md](../security-scan/run-checks-notes.md)

### `aggregate_host_checks.py`
- **何をするか**: 複数ホストから集めた `run_checks.py --json` 出力を1つにまとめます。ホスト別サマリ、チェック×ホストのマトリクス(`H<n>`=high / `M<n>`=medium / `ok` / `skip` / `-`=非該当チェック)、どのホストのどのチェックに high があるかの「high ロールアップ」を出します。ファイル・ディレクトリ・glob を受け付け、ホスト名は各ファイル名から取ります。壊れた/形の違う入力は節にまとめて報告し、全体は止めません。
- **終了コード**: どれか1ホストでも high があれば 1、無ければ 0。
- **例**: `python3 scripts/aggregate_host_checks.py collected/`、`python3 scripts/aggregate_host_checks.py 'collected/*.json' --out fleet.md --json-out fleet.json`

### `patch_suggest.py`
- **何をするか**: 診断結果のフォルダから修正案の diff を作ります。Semgrep/SARIF の指摘は自前の LLM(OpenAI 互換、既定 `http://localhost:11434/v1`)に最小限の diff を作らせ、Trivy の脆弱性は LLM を使わずに版の表記だけを書き換えます。gitleaks と netcheck/zgrab2 は対象外です。**自動では適用しません**。`--apply` で1件ずつ人が y/N で確認します。LLM が作った diff は、変更範囲・行数・不可視文字・新しい通信やコード実行の追加などを規則で検査し、通らなければ捨てます。
- **通信**: `--llm-url` で指定したエンドポイントだけ。秘密情報は送りません。
- **終了コード**: 0 = 正常 / 1 = 適用する diff が無い / 2 = 診断結果のフォルダが無い。
- **例**: `python3 scripts/patch_suggest.py results --repo . --out patches`、確認後に `python3 scripts/patch_suggest.py results --apply`
- **注意**: 部分的に検証済み(実際の Semgrep の指摘の読み込みは確認、diff の生成は LLM が必要なためこのサンドボックスでは未確認)。
- **詳しい説明**: [patch-suggest-notes.md](../security-scan/patch-suggest-notes.md)

### `local_scan_server.py`
- **何をするか**: `vuln_triage.html` から、このリポジトリ自身を対象に Semgrep・Trivy・gitleaks・依存関係の照合・B の各確認・回帰テスト・A のログ確認・netcheck・zgrab2・HTTP/多プロトコルのバナー取得・Strix・Cairn を呼び出すための補助サーバーです。**127.0.0.1 だけで待ち受け**、対象のパスはリクエストで変えられません。zgrab2 などの能動系は同意フラグが無いと動きません。呼び出しは `audit_log.py` 形式の監査ログに残ります。
- **例**: `python3 scripts/local_scan_server.py --port 8766`
- **注意**: ローカル開発用です。localhost の外に公開しないでください。
- **詳しい説明**: [local-scan-server-notes.md](../security-scan/local-scan-server-notes.md)

### `local_scan_selfcheck.py`
- **何をするか**: 上のサーバーがこの端末で動く状態かをまとめて確かめます(主に Windows 11 + Docker Desktop + PowerShell)。Python・docker・uv・git、使うポートの空き(Windows では「使用中」と「ブロック」を区別)、起動中のサーバーへの疎通。`--full` で Semgrep/Trivy/gitleaks も実行します(数分)。結果は `results/local-scan/selfcheck.txt` にも保存されます。
- **通信**: 127.0.0.1(この端末自身)だけ。
- **終了コード**: 0 = 問題なし / 1 = NG の項目がある。
- **例**: `python scripts\local_scan_selfcheck.py --full`
- **詳しい説明**: [local-scan-server-notes.md](../security-scan/local-scan-server-notes.md)
