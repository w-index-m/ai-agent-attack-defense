# 検知ルール R1–R57 の一覧

English: [`detection-rules-overview.en.md`](detection-rules-overview.en.md)

このリポジトリの検知ルール 57 本を、**どの段階の、どのログを見るか**で分けた一覧です。図・パワポと同じデータ(`docs/detection-rules/rules.json`)から作っています。
正式な定義(名前の全文・出典)は [`shared/taxonomy.json`](../shared/taxonomy.json)、ルール本体(Sigma / Falco / Datadog / Elastic)と検証の詳細は [`security-scan/detections/README.md`](../security-scan/detections/README.md) にあります。

![検知ルール R1–R57 の全体図](figures/detection-rules-overview.ja.png)

## 読み方

- **攻撃の流れ**: 偵察 → 既知の脆弱性の悪用 → 侵入後の足場・権限 → 攻撃基盤・外への通信。
- **流れとは別に守る対象**: AI エージェント自体(指示・記憶・設定)と、DNS・証明書などの基盤。
- **R6** は単独のルールではなく、ほかのルールが同じ送信元・時間帯で重なったときに 1 件の事件へ束ねる。
- **確かさ**: 「一次情報で裏取り」= 元の報告や公式アドバイザリで手口を確認(Gate 3)。「合成ログで確認」= このリポジトリで作ったログで陽性・陰性を判定できることを確認(Gate 2)。どちらも、本物の環境のログでの裏取りはまだ無いものが多い。詳しくは [`security-scan/verification-gates.md`](../security-scan/verification-gates.md)。
- **未確証**: 手口を真似た探索的なルール。誤検知・見逃しの度合いはまだ測っていない。
- **調べるスクリプト**: SIEM が無くても、ログや版数をこのスクリプトで確認できる([`scripts/README.ja.md`](../scripts/README.ja.md))。空欄は Sigma 等のルール本体だけ。

## 偵察

攻撃の前の下調べ。

| ルール | 何を見るか | 見るログ | 確かさ | 調べるスクリプト |
|---|---|---|---|---|
| **R3** | 管理画面の総当たり(列挙) | Webアクセスログ | 一次情報で裏取り | `web_recon_burst_check.py` |
| **R35** | ポートスキャン | ファイアウォールのログ | 合成ログで確認 | `port_scan_burst_check.py` |
| **R44** | WordPressのユーザー列挙 | Webアクセスログ | 合成ログで確認 | `cms_attack_check.py` |
| **R51** | Webスキャナのファジング | Webアクセスログ | 合成ログで確認 | `web_fuzz_burst_check.py` |
| **R53** | 使い捨てアカウントの量産 | Webアクセスログ | 合成ログで確認 | `web_agent_trace_check.py` |
| **R54** | UAの使い分け | Webアクセスログ | 合成ログで確認 | `web_agent_trace_check.py` |

## 既知の脆弱性の悪用

公開済みCVEを突く入口。

| ルール | 何を見るか | 見るログ | 確かさ | 調べるスクリプト |
|---|---|---|---|---|
| **R13** | WordPress wp2shell | Webアクセスログ | 一次情報で裏取り | `auto_vuln_scanner.py` (sqli-lab) |
| **R15** | PHP2Shell | クラッシュログ・版数 | 一次情報で裏取り(版数の判定のみ) | `php_version_check.py` |
| **R16** | Apache mod_http2 二重解放 | クラッシュログ・版数 | 一次情報で裏取り(版数の判定のみ) |  |
| **R17** | NGINX Rift | クラッシュログ・版数 | 一次情報で裏取り(版数の判定のみ) |  |
| **R18** | PHPUnit eval-stdin.php | Webアクセスログ | 一次情報で裏取り | `web_recon_burst_check.py` |
| **R19** | ThinkPHP invokefunction | Webアクセスログ | 一次情報で裏取り | `web_recon_burst_check.py` |
| **R23** | F5 BIG-IP APM OAuth | 機器のログ・版数 | 一次情報で裏取り | `f5_bigip_apm_check.py` |
| **R24** | brotliのクラッシュ(Node2Shell) | クラッシュログ・版数 | 一次情報で裏取り・未確証 | `python_brotli_check.py` |
| **R25** | 修正前のNode.js(brotli) | クラッシュログ・版数 | 一次情報で裏取り・未確証 | `node_version_check.py` |
| **R26** | カーネルTCP SYNのUAF | カーネルログ・版数 | 一次情報で裏取り・未確証 | `linux_kernel_cve202698432_check.py` |
| **R29** | JNDI/LDAP型のRCE | ネットワーク接続ログ | 一次情報で裏取り | `jndi_rce_check.py` |
| **R36** | IISがシェルを起動(NemesIIS) | Windowsのプロセス実行ログ | 合成ログで確認 | `nemesiis_iis_check.py` |
| **R42** | xmlrpc.phpの総当たり | Webアクセスログ | 合成ログで確認 | `cms_attack_check.py` |
| **R45** | WPプラグインの既知の悪用 | Webアクセスログ | 一次情報で裏取り | `cms_attack_check.py` |
| **R46** | Drupalの既知のRCE | Webアクセスログ | 一次情報で裏取り | `cms_attack_check.py` |
| **R47** | Joomlaの既知の悪用 | Webアクセスログ | 一次情報で裏取り | `cms_attack_check.py` |
| **R48** | Magento CosmicSting | Webアクセスログ | 一次情報で裏取り | `cms_attack_check.py` |
| **R49** | Movable Type XML-RPC | Webアクセスログ | 一次情報で裏取り | `cms_attack_check.py` |
| **R50** | Movable Type ウィザード | Webアクセスログ | 一次情報で裏取り | `cms_attack_check.py` |
| **R55** | JWTのalg:none偽造 | Webアクセスログ | 合成ログで確認 | `web_agent_trace_check.py` |
| **R56** | Hostヘッダ等のSSRF | Webアクセスログ | 合成ログで確認 | `web_agent_trace_check.py` |
| **R57** | 注入後の5xx急増・ログ偽装 | Webアクセスログ | 合成ログで確認 | `web_agent_trace_check.py` |

## 侵入後の足場・権限

入ったあとに居座る・広げる。

| ルール | 何を見るか | 見るログ | 確かさ | 調べるスクリプト |
|---|---|---|---|---|
| **R2** | 特権・hostネットのコンテナ起動 | コンテナの起動ログ | 一次情報で裏取り | `container_privilege_check.py` |
| **R5** | cron・systemdの新規作成(居座り) | ファイル書き込みログ | 一次情報で裏取り | `file_event_check.py` |
| **R7** | 1つの親が攻撃ツールを次々起動 | プロセス実行ログ | 一次情報で裏取り | `process_tool_check.py` |
| **R8** | Webシェルの設置・起動 | プロセス実行ログ | 合成ログで確認 | `file_event_check.py` / `process_tool_check.py` |
| **R21** | カーネルの権限昇格(Infinity Core) | カーネルログ・版数 | 一次情報で裏取り・未確証 | `linux_kernel_infinitycore_check.py` |
| **R28** | IDE拡張がSSH鍵を作る | ファイル書き込みログ | 一次情報で裏取り・未確証 | `file_event_check.py` |
| **R38** | ソケットにつながった対話シェル | プロセス実行ログ | 合成ログで確認 | `shell_socket_check.py` |
| **R39** | Webルートの不審な.php(中身) | ファイル書き込みログ | 合成ログで確認 | `webroot_php_content_check.py` |
| **R40** | 権限昇格の下調べ(linpeas型) | プロセス実行ログ | 合成ログで確認 | `privesc_enum_burst_check.py` |
| **R41** | GTFOBins型のシェル脱出 | プロセス実行ログ | 合成ログで確認 | `gtfobins_shell_escape_check.py` |

## 攻撃基盤・外への通信

AIへの問い合わせ・指令・持ち出し。

| ルール | 何を見るか | 見るログ | 確かさ | 調べるスクリプト |
|---|---|---|---|---|
| **R1** | サーバからLLM APIへの通信 | プロキシ・通信ログ | 一次情報で裏取り | `proxy_egress_check.py` |
| **R4** | サーバからチャットAPIへ(C2的) | プロキシ・通信ログ | 一次情報で裏取り | `proxy_egress_check.py` |
| **R30** | 1アカウントに多数の送信元IP | 認証ログ | 一次情報で裏取り・未確証 | `auth_proxy_rotation_check.py` |
| **R31** | サーバから暗号資産取引所へ | プロキシ・通信ログ | 一次情報で裏取り | `proxy_egress_check.py` |
| **R33** | webhook・OAST宛の通信 | プロキシ・通信ログ | 合成ログで確認 | `proxy_egress_check.py` |
| **R37** | Web/PHPの外向きコールバック | ネットワーク接続ログ | 合成ログで確認 | `webserver_egress_check.py` |
| **R43** | pingbackの反射(WP) | Webアクセスログ | 一次情報で裏取り | `cms_attack_check.py` |
| **R52** | Meterpreter型のC2通信 | ファイアウォールのログ | 合成ログで確認 | `meterpreter_c2_check.py` |

## AIエージェント自体が狙われる

AIの指示・記憶・設定を乗っ取る。

| ルール | 何を見るか | 見るログ | 確かさ | 調べるスクリプト |
|---|---|---|---|---|
| **R9** | 読んだ内容に誘導された外部送信 | プロキシ・通信ログ | 一次情報で裏取り | `proxy_egress_check.py` |
| **R10** | クラウドの資格情報を取りに行く | プロキシ・通信ログ | 一次情報で裏取り | `proxy_egress_check.py` |
| **R11** | 頼んでいないツール呼び出し | アプリのツール呼び出しログ | 汎用の検知条件なし |  |
| **R20** | エージェント間のメモ散布 | ファイル書き込みログ | 一次情報で裏取り・未確証 | `file_event_check.py` |
| **R27** | GitLost(非公開→公開へ書き出し) | CIワークフローのログ | 一次情報で裏取り・未確証 | `github_workflow_leak_check.py` |
| **R32** | 記憶ファイル汚染→後で外部送信 | ファイル書き込みログ | 合成ログで確認 | `memory_poisoning_check.py` |
| **R34** | AI・IDE設定の書き換え | ファイル書き込みログ | 合成ログで確認 | `file_event_check.py` |

## 基盤の信頼性(DNS・証明書)

名前解決や証明書の信頼を崩す。

| ルール | 何を見るか | 見るログ | 確かさ | 調べるスクリプト |
|---|---|---|---|---|
| **R12** | DNS水攻め | DNS問い合わせログ | 合成ログで確認 | `dns_water_torture_check.py` |
| **R14** | 侵害された中間CA(eMudhra) | TLS接続・証明書ストア | 一次情報で裏取り | `java_cacerts_emudhra_check.py` |
| **R22** | BIND 9 GSS-TSIG | 機器のログ・版数 | 一次情報で裏取り | `bind_version_check.py` |

## 相関

ほかのルールを1件の事件に束ねる。

| ルール | 何を見るか | 見るログ | 確かさ | 調べるスクリプト |
|---|---|---|---|---|
| **R6** | 複数ルールの同時発火を束ねる | SIEM(複数ログの横断) | 一次情報で裏取り | `process_tool_check.py` |

## 再生成

```bash
pip install cairosvg
python3 docs/detection-rules/build_rules_overview.py
```

ルールを足したら、`shared/taxonomy.json` と `docs/detection-rules/rules.json` の両方に足してから再生成する(片方だけだとスクリプトが止まって知らせる)。パワポは `node docs/slides/build_detection_rules_overview_deck.js` で作る。
