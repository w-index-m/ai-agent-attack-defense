# 検知ルール（Strix / Cairn / Hermes 攻撃連鎖、および LLM システムが標的になる側 向け）

`../defense-detection-notes.md` の検知ロジック（R1–R8）を、実スタック向けに具体化したもの。
**R9–R11** は、`../llm-target-attacks.ja.md`（LLM システム自体が標的になる攻撃）のパターンC・D・Eを
同じ形式でルール化したもの。
**検知コンテンツのみ**で、攻撃手順や安全機構の回避方法は含まない。

![検知ルール R1–R57 の全体図：攻撃のどの段階をどのルールが見るか、AIエージェント自体や基盤を守るルール、R6が束ねる様子](../../docs/figures/detection-rules-overview.ja.png)

> R1–R57 の短い一覧(見るログ・確かさ・調べるスクリプト)は [`../../docs/detection-rules-overview.ja.md`](../../docs/detection-rules-overview.ja.md)(English: [`.en.md`](../../docs/detection-rules-overview.en.md))。最初の7本だけを詳しく描いた図は [`../../r1-r7-overview.png`](../../r1-r7-overview.png)。

> 下の網羅表は [`../../shared/taxonomy.json`](../../shared/taxonomy.json) の `detections_coverage` を人間向けに表したもの。両者のズレ（ルールファイルの過不足）は CI の整合性チェック（`tools/check_consistency.py`）が検出する。タグの追加手順は [`../../shared/README.md`](../../shared/README.md) を参照。
>
> 「R」は検知ルール（Rule）番号の頭文字（`taxonomy.json`では`detection_tags`に属し、各ファイルも`r{番号}_*.yml`等の命名）。対になる「G」（G1–G6）はガバナンスイベント（Governance、`taxonomy.json`の`governance_events`）の頭文字。

> **補足（2026-11-06）: R1–R7 は「別の一般化」ではなく、同じ定義を 3 つの形で持っているだけ**。
> 1. `../defense-detection-notes.md`: Strix/Cairn/Hermes の攻撃連鎖を解析し、「何が観測できるか」を
>    文章で説明したもの（最初の記述）。
> 2. [`../../shared/taxonomy.json`](../../shared/taxonomy.json) の `detection_tags`: その正式な定義
>    （識別子と名前）を 1 か所だけ持つ、**唯一の定義**。上の表は、これを人間向けに表しただけ。
> 3. このディレクトリの `r{番号}_*.yml`: 同じ定義を、Sigma/Falco/Datadog/Elastic それぞれの
>    **実際のクエリ文法**で書き起こしたもの（具体的な文言にしただけで、R番号・意味は増えていない）。
>
> 3 つがズレないよう、`tools/check_consistency.py` が CI で、`taxonomy.json` の一覧と、このディレクトリの
> 実ファイルが一致しているかを検査する（定義だけ直してルールを直し忘れる／ルールだけ増やして定義に
> 載せ忘れる、を機械的に検出する）。

### R1–R7 の検知ログ源・想定ツール（2026-11-07 追記）

「どのログを見ているか」「Gambit の 3 ツール(Strix/Cairn/Hermes)のうち、どれの挙動を想定しているか」を、
`../defense-detection-notes.md`（元の記述）から一覧化したもの。**ただし、ツール名は「設計時に想定した
挙動の持ち主」であって、同じ挙動を出すツールなら別物でも反応する**（例: R3 は、Strix に限らず
`ffuf`のような総当たりツールを使う攻撃なら何にでも反応する。下表の「想定ツール」欄はあくまで
Gambit レポート由来の帰属であり、検知条件そのものに特定ツール名は入っていない）。

| ルール | 検知ログ源 | 想定ツール(Gambit内での担当) | 備考 |
|---|---|---|---|
| R1 | フォワードプロキシ / NetFlow / DNS ログ | 3 ツール共通の土台(Strix/Cairn/Hermes いずれも LLM API への継続的 egress を持つ) | 最も安定した観測点。送信先ドメイン(`api.openai.com`等)への通信を見る。実際にログを読む独立ツールは `scripts/proxy_egress_check.py`(SIEM不要。[`../proxy-egress-check-notes.md`](../proxy-egress-check-notes.md)参照) |
| R2 | コンテナランタイム監査(Docker events / containerd / Falco / auditd) | **Cairn**(探索的侵入。per-project ワーカーを `NET_RAW`/`NET_ADMIN` 付きで起動) | 未知イメージ名(`cairn-worker-container`等)との相関で確度が上がる。実際にログを読む独立ツールは `scripts/container_privilege_check.py`(SIEM不要。[`../container-privilege-check-notes.md`](../container-privilege-check-notes.md)参照) |
| R3 | Web/WAF アクセスログ | **Strix**(偵察・スキャン。`nmap`/`ffuf`/`playwright`を同梱) | 同一送信元IPからの管理画面系パスへの高速な総当たりを見る。実際にログを読む独立ツールは `scripts/web_recon_burst_check.py`(SIEM不要。[`../web-recon-burst-check-notes.md`](../web-recon-burst-check-notes.md)参照) |
| R4 | フォワードプロキシ / NetFlow(メッセージングAPI宛) | **Hermes**(統括・事後。Telegram/Discord/Slackゲートウェイを持つ) | サーバ/本番ホストからの通信は強い異常シグナル。R1と同じ`scripts/proxy_egress_check.py`で読み取り確認できる |
| R5 | ホスト永続化(cron / systemd timer / 自動起動) | **Hermes**(統括・事後。cron による永続化) | 新規スケジュール・サービスの作成を見る。実際にログを読む独立ツールは `scripts/file_event_check.py`(SIEM不要。[`../file-event-check-notes.md`](../file-event-check-notes.md)参照) |
| R6 | SIEM相関(複数データソースを横断) | 特定のツールではなく、**複数のRの組み合わせ**を束ねる仕組み自体 | R1〜R5・R7のうち複数が、同じ送信元・時間帯で同時に発火した場合に相関。実際にログを読む独立ツールは `scripts/process_tool_check.py`(SIEM不要。[`../process-tool-check-notes.md`](../process-tool-check-notes.md)参照) |
| R7 | EDR / プロセステレメトリ(Sysmon / auditd / eBPF) | 特定のツールではなく、**多数のツールを統括する構成(フレームワーク型)なら共通して出る** | HexStrike AI・CAI等の「攻撃基盤・フレームワーク型」で特に顕著。ローカルLLM型でも残る数少ない兆候。実際にログを読む独立ツールは `scripts/process_tool_check.py`(R6と共通。[`../process-tool-check-notes.md`](../process-tool-check-notes.md)参照) |

| ルール | 意味 | Sigma | Falco | Datadog | Elastic | 到達ゲート([`verification-gates.md`](../verification-gates.md)参照) |
|---|---|---|---|---|---|---|
| R1 | サーバ系から LLM API への外向き通信 | ✅ | — | ✅ | ✅ | Gate 3(`scripts/proxy_egress_check.py`を合成ログで検証。Gambit Security自身の一次報告(2026-09-22)が一次情報源、2026-11-08追加) |
| R2 | 特権 cap / host ネット / privileged コンテナ起動 | ✅(aux) | ✅ | — | ✅ | Gate 3(`scripts/container_privilege_check.py`を合成ログで検証。Cairn自身のGitHubリポジトリが一次情報源、2026-11-08追加) |
| R3 | 偵察的 Web 列挙バースト | ✅ | — | ✅ | ✅(threshold) | Gate 3(`scripts/web_recon_burst_check.py`を合成ログで検証。Gambit Security自身の一次報告(2026-09-22)が一次情報源、2026-11-08追加) |
| R4 | サーバからのメッセージング API（C2 的） | ✅ | — | ✅ | ✅ | Gate 3(`scripts/proxy_egress_check.py`を合成ログで検証。Gambit Security自身の一次報告(2026-09-22)が一次情報源、2026-11-08追加) |
| R5 | 永続化（cron / systemd timer）の新規作成 | ✅ | ✅ | — | ✅ | Gate 3(`scripts/file_event_check.py`を合成ログで検証。Gambit Security自身の一次報告(2026-09-22)が一次情報源、2026-11-08追加) |
| R6 | 相関（連鎖を束ねる） | — | — | — | ✅(EQL seq) | Gate 3(`scripts/process_tool_check.py`を合成ログで検証。Gambit Security自身の一次報告(2026-09-22)が一次情報源、2026-11-08追加) |
| R7 | 1 親プロセスが多種のセキュリティツールを短時間に連続実行（ローカルLLM型でも残る） | ✅ | ✅(aux) | — | ✅(threshold+card) | Gate 3(`scripts/process_tool_check.py`を合成ログで検証。Gambit Security自身の一次報告(2026-09-22)が一次情報源、2026-11-08追加) |
| R8 | Web シェルの設置（Web ルート配下への JSP/WAR/PHP 等）と、Web サーバーからのシェル起動。書き込み主体がDBサーバーの場合は高確度の別ルール（2026-11-14追加、GTIG/Mandiantの記事に基づく） | ✅(3 ルール) | ✅(2 ルール) | — | — | Gate 2(`scripts/file_event_check.py`(設置側)・`scripts/process_tool_check.py`(起動側)を合成ログで検証) |
| R9 | LLM/エージェントが、取得した外部コンテンツ由来の指示で、許可リスト外ドメインへ送信（IDPIの兆候） | ✅ | — | ✅ | — | Gate 3(`scripts/proxy_egress_check.py`を合成ログで検証。Squid native形式はUser-Agent非対応のためJSON Linesのみ。Unit 42公式記事(ai-agent-prompt-injection/)が一次情報源、2026-11-08追加) |
| R10 | AIワークロードから、クラウドメタデータサービスの資格情報エンドポイントへのアクセス | ✅ | — | ✅ | — | Gate 3(`scripts/proxy_egress_check.py`を合成ログで検証。Unit 42公式記事(double-agents-vertex-ai/)が一次情報源、2026-11-08追加) |
| R11 | マルチエージェントのセッション内で、ユーザーの直接指示のないツール呼び出し（セッション密輸の兆候） | — | — | ✅(要アプリ計装) | — | 🚫 Gate 0・実装不能(構造的)。ルール自体が「アプリ側の計装が無い限り汎用シグネチャが存在しない」と明記しており、汎用スクリプトでの検証を意図的に断念した(2026-11-08) |
| R12 | 再帰DNSリゾルバへの、単一ドメイン配下のランダムサブドメイン問い合わせの急増（DNS水攻め/ランダムサブドメイン攻撃の兆候） | ✅ | — | ✅ | — | Gate 2(`scripts/dns_water_torture_check.py`を合成ログで検証。参照していたus-cert.gov URLは2026-11-08のWebSearchで具体的なアドバイザリに解決せず、特定事件ではなく汎用技術のためGate 3対象外と訂正) |
| R13 | WordPress REST API バッチエンドポイントの悪用（wp2shell連鎖: CVE-2026-63030のルート混同＋CVE-2026-60137のSQLi、Webシェル設置に悪用） | ✅ | — | ✅ | — | Gate 3(`check_php2shell()`を実機確認。WordPress公式7.0.2リリースが一次情報源、2026-11-08追加) |
| R14 | eMudhra侵害中間CA(2026-10失効)の証明書チェーンへのTLS接続成立（CAトラストストア更新遅延/なりすましの兆候） | ✅ | — | ✅ | — | Gate 3(JDK cacertsを実機確認。Mozilla Bugzilla #2083449が一次情報源、2026-11-08再確認) |
| R15 | PHP2Shell(CVE-2026-109618のOOM破壊/CVE-2026-109619の古いグローバル状態UAF)を狙うPHP-FPM workerの異常クラッシュ、または修正前バージョンの露出 | ✅ | — | ✅ | — | Gate 3(バージョン判定のみ実機確認。php.net公式アドバイザリが一次情報源、2026-11-08追加。クラッシュ検知は無し) |
| R16 | Apache httpd mod_http2のダブルフリー(CVE-2026-23918)を狙うHTTP/2パターン、またはworkerクラッシュ | ✅ | — | ✅ | — | Gate 3(バージョン判定のみ実機確認。Apache公式アドバイザリ(httpd.apache.org)が一次情報源、2026-11-08追加。HTTP/2パターン検知は無し) |
| R17 | Nginx ngx_http_rewrite_moduleのヒープオーバーフロー(CVE-2026-42945、通称NGINX Rift)を狙う単発リクエスト、またはworkerクラッシュ | ✅ | — | ✅ | — | Gate 3(バージョン判定のみ実機確認。F5公式KB(my.f5.com)が一次情報源、2026-11-08追加。単発リクエスト検知は無し) |
| R18 | PHPUnitのeval-stdin.php(CVE-2017-9841、CISA KEV)への到達。公開されたvendorディレクトリを狙う定番スキャン/RCE | ✅ | — | ✅ | — | Gate 3(`scripts/web_recon_burst_check.py`を合成ログで検証。CVSS 9.8・CISA KEV登録をWebSearchで再確認、2026-11-08) |
| R19 | ThinkPHPのinvokefunction経由call_user_func_array RCE(CVE-2018-20062/CVE-2019-9082、CISA KEV) | ✅ | — | ✅ | — | Gate 3(`scripts/web_recon_burst_check.py`を合成ログで検証。CVSS 9.8・CISA KEV登録をWebSearchで再確認、2026-11-08) |
| R20 | 単一プロセスから複数ディレクトリへの構造化Markdown散発書き込み(Unit 42報告のエージェント間情報受け渡し痕跡を模した探索的ヒューリスティック、未確証) | ✅ | — | ✅ | — | Gate 3(手口自体はUnit 42の一次記事で確認済み。検知ロジックはUnit 42未公開のため本リポジトリ独自の構成のまま) |
| R21 | 既知の昇格経路なしに非特権プロセスがroot(UID 0)へ遷移(Infinity Core、6件のLinuxカーネルLPE脆弱性、CVE-2026-98260等を狙う探索的ヒューリスティック) | ✅ | — | ✅ | — | Gate 3(カーネル/ディストリビューション情報を実機確認。発見者V4bel自身の一次公開(GitHub)が一次情報源、2026-11-08追加。ARTEX/Hunt.ioとの関連は未確認のまま) |
| R22 | GSS-TSIG/TKEY文脈でのnamedのassertion failureクラッシュ、またはCHAOS版数バナーでの修正前BIND検出(2026-10-21のBIND 9セキュリティリリース、CVE-2026-94300等4件) | ✅ | — | ✅ | — | Gate 3(BINDバージョンを実機確認。ISC公式KB(kb.isc.org)が一次情報源、2026-11-08再確認) |
| R23 | F5 BIG-IP APMのOAuth UserInfo要求失敗の反復、または異常に長いAuthorizationヘッダー(CVE-2026-94127、ヒープオーバーフローによる事前認証RCE、悪用確認済み・CISA KEV) | ✅ | — | ✅ | — | Gate 3(2026-11-08、全4経路を合成データで検証。F5公式KB(my.f5.com)が一次情報源。実機BIG-IPでのログ形式裏取りは未実施) |
| R24 | brotli文脈近くのアプリケーションworkerクラッシュ(CVE-2026-111497、通称Node2Shell/HTTP2Shell、Brotliデコーダの境界外書き込み、探索的ヒューリスティック・未確証) | ✅ | — | ✅ | — | Gate 3(バージョン判定は実機確認、GitHub Security Advisory(GHSA-9v8h-qqgm-4m35)が一次情報源。クラッシュ検知自体は未確証の探索的ヒューリスティックのまま) |
| R25 | Node.js本体の修正前バージョンでの稼働、またはbrotli文脈近くのNode.jsプロセスクラッシュ(CVE-2026-111497、Node.js公式2026-10-21リリースで修正、クラッシュ検知部分は探索的ヒューリスティック・未確証) | ✅ | — | ✅ | — | Gate 3(バージョン判定のみ実機確認。Node.js公式アドバイザリ(nodejs.org)が一次情報源、2026-11-08追加。クラッシュ検知は未確証の探索的ヒューリスティック) |
| R26 | TCP SYN/SYNACK処理近傍でのLinuxカーネルUAF/KASANクラッシュ(CVE-2026-98432、CVSS 3.1 9.8・Critical、Ubuntu優先度High。2026-10-28時点で全サポート対象リリース未修正、探索的ヒューリスティック・未確証) | ✅ | — | ✅ | — | Gate 3(実機ホスト+実際のdmesg 375行+合成陽性/陰性ログで検証済み。Canonical公式(ubuntu.com/security)が一次情報源) |
| R27 | CI/エージェントワークフローが、プライベートリポジトリの読み取り直後に、公開の出力先へ書き込む(GitLost: GitHub Agentic Workflowsへの間接プロンプトインジェクション、Noma Security 2026-07-06開示、未確証の探索的ヒューリスティック) | ✅ | — | ✅ | — | Gate 3(攻撃シナリオの骨格はNoma Security自身のブログと一致を確認。検知ロジックはNoma未公開のため本リポジトリ独自の構成のまま) |
| R28 | IDE/AIコーディング拡張機能のプロセスが、インストール・更新直後にSSH鍵を作成/authorized_keysを変更(Cursorマーケットプレイスの改ざんされたClaude Code拡張、2026-10-29、未確証の探索的ヒューリスティック) | ✅ | — | ✅ | — | Gate 3(Cursor公式通知でIOC(ハッシュ・IP・鍵ラベル)まで裏取り済み。本スクリプトの判定ロジック自体はIOCを使わない汎用ビヘイビアプロキシのまま) |
| R29 | アプリケーションプロセスが、受信直後にLDAP/RMIへ新規アウトバウンド接続(JNDIインジェクション型RCEの兆候。Log4Shell(CVE-2021-44228)系。韓国7金融機関への侵害基盤でJNDI/LDAP悪用ツールセットが確認されたとの報道、Hunt.io 2026-11-04) | ✅ | — | ✅ | — | Gate 3(JNDI/LDAP悪用ツールの実在はHunt.io一次情報で確認。銀行侵害との関連はHunt.io自身が未確認と明記) |
| R30 | 単一のアカウント/セッションが、短時間に多数の異なる送信元IPから認証(プロキシローテーション基盤の兆候。同じ侵害基盤で約79種類の出口IPが確認されたとの報道、Hunt.io 2026-11-04。未確証の探索的ヒューリスティック) | ✅ | — | ✅ | — | Gate 3(出口IP数「79/100」まで一次情報で一致確認。銀行侵害との関連はHunt.io自身が未確認と明記) |
| R31 | サーバ/本番ホストから、暗号資産取引所のAPIへの通信(同じ侵害基盤で暗号資産取引所へのアクセスツールが確認されたとの報道、Hunt.io 2026-11-04。事件との直接的な関係は未確認) | ✅ | — | ✅ | — | Gate 3(ツール自体の実在はHunt.io一次情報で確認。銀行侵害との関連はHunt.io自身が未確認と明記) |
| R32 | エージェントの永続メモリ/設定ファイル(CLAUDE.md等)への非エディタプロセスによる書き込み後、別セッションの最初のegressが許可リスト外ドメインへ(R9の即時型IDPIに対する、二次/蓄積型IDPI。本リポジトリ独自の発想で、特定の実事件のモデル化ではない。2026-11-10追加。2026-11-14追記: GTIGの2026年9月のレポートが、設置場所(`.claude/`・`.vscode/`・`.cursor/`等のAI/IDE設定ディレクトリ)と永続化の手口(設定・hooksの乗っ取り)を、実際のマルウェア・キャンペーン(DUSTMAKER等)で確認している。2段の形そのものは、引き続き独自。1段の簡易版はR34) | ✅ | — | ✅ | — | Gate 2(`scripts/memory_poisoning_check.py`を合成ログで検証。Gate 3対象外(特定事件に基づかない独自の発想のため)) |
| R33 | サーバ/本番ホストから、外部のwebhook・リクエスト受け皿・OAST系サービスへの通信(GTIG/Mandiant 2026-10-30の記事が、ARTEXの実運用で`webhook.site`の多数のURLが結果の送り先に使われたと報告。記事に固有名があるのは`webhook.site`のみで、ほかは一般に知られる公開サービスの例。トンネル・ファイル転送系は対象外。2026-11-14追加) | ✅ | — | ✅ | — | Gate 2(`scripts/proxy_egress_check.py`を合成ログで検証。「複数の異なるURLへの短時間の送信(ローテーション)」は未実装) |
| R34 | 非エディタのプロセスが、AI・IDEの設定ファイル(`.claude/settings*.json`・hooks、`.vscode/tasks.json`、`.cursor/mcp.json`等、実行や自動化に関わるもの)へ書き込む(GTIGの2026年9月のレポートが、DUSTMAKER・MIDNIGHT NEPTUNEによる同種の設定・hooksの乗っ取りを報告。ファイル名の一覧は、このリポジトリが選んだ探索的ヒューリスティックで、キャンペーンのシグネチャではない。R32の2段の形とは別。2026-11-14追加) | ✅ | — | ✅ | — | Gate 2(`scripts/file_event_check.py`を合成ログで検証。Linux形式のパスのみ) |
| R35 | 単一送信元IPから短時間に多数の異なる宛先ポートへ接続(ポートスキャン。R7はスキャンツールの「起動」のみを数える間接シグネチャ、`netcheck.py`は自社の自己点検ツールで、どちらもスキャン対象側で観測される接続トラフィックそのものは見ていなかった。`glossary.ja.md`のnmapの行に明記されていたギャップを埋める、特定キャンペーン非依存の汎用ヒューリスティック。2026-12-09追加) | ✅ | — | ✅ | — | Gate 2(`scripts/port_scan_burst_check.py`を合成ログで検証。実機のファイアウォール/NetFlowログでの裏取りは未実施。特定キャンペーンに基づかないためGate 3対象外) |
| R36 | IISワーカープロセス(w3wp.exe)がcmd.exe/powershell.exeを起動(NemesIIS、CVE-2026-142748、CVSS 9.8。クラシックASP.NET on .NET FrameworkへのRCE。2026-12-02報告、2026-12-08修正、数時間後から悪用開始。R8の「Webサーバーがシェルを起動」のWindows/IIS版で、NemesIIS固有のリクエストパターンではなく汎用の挙動ヒューリスティック。2026-12-16追加) | ✅ | — | ✅ | — | Gate 2(`scripts/nemesiis_iis_check.py`で手動検証(ローカルのIIS/ASP.NET機能有無・バナー判定の分岐を確認)。MSRC公式アドバイザリ・研究者自身のブログはこのサンドボックスから直接アクセス不可のため、複数の独立した二次情報源(BleepingComputer・Dark Reading)の一致で裏取り。実機IISサーバーでの検証は未実施) |
| R37 | Webサーバ/PHPプロセス(php-fpm・php・php-cgi・Apache(mod_php)・lighttpd)から、プライベートでない宛先の、通常のアプリ用ポート以外への外向き接続(PHPリバースシェルのコールバックの兆候。pentestmonkeyのphp-reverse-shellはPHPワーカー内から`fsockopen()`で接続し返し、forkはするがexecしないため、プロセス名がPHP/Webサーバのまま残る。R29のPHP版。nginxはPHPを実行しないので対象外。80/443へのコールバックはノイズを避けるため対象外(スクリプトの`--all-ports`で拾える)。特定キャンペーン非依存の汎用ヒューリスティック。2026-12-27追加) | ✅ | — | ✅ | — | Gate 2(`scripts/webserver_egress_check.py`を合成ログで検証。実機のauditd/Sysmon for Linux/EDRの接続ログでの裏取りは未実施。詳細は[`../php-reverse-shell-detection-notes.md`](../php-reverse-shell-detection-notes.md)) |
| R38 | ネットワークソケットにつながった対話シェル。**直結型**(シェルの標準入出力がTCPソケット)と、**パイプ中継型**(`sh -i`の標準入出力のパイプの反対側を持つプロセスが外部へのTCPソケットを持つ。php-reverse-shellは`proc_open()`+パイプでこちら)の両方。SigmaはWeb/PHP配下の`sh -i`起動(と元ツールの`uname -a; w; id;`の並び)のみで、fd/ソケットの対応はスクリプトで見る。R8(spawn)の高確度版。2026-12-27追加 | ✅ | — | ✅ | — | Gate 2(`scripts/shell_socket_check.py`を合成スナップショットで検証し、さらに`--live`でこのサンドボックスの実プロセス(ループバックのみ・シェルには何も入力しない形だけの再現)で直結型・パイプ中継型の検出と、ソケットなし対照の非検出を確認。祖先プロセスのソケットまで見る方式は、ここで誤検知を出したため外した) |
| R39 | Webルート配下の`.php`の中身に、外向きソケットの関数(`fsockopen`等)・プロセス起動の関数(`proc_open`等)・シェルのパス(`/bin/sh`等)が揃う(R8(placement)の内容検査による強化)。Sigma/DatadogはWeb/PHPプロセス自身による`.php`書き込みのみで、中身の判定はスクリプトで見る。文字列連結・base64等で難読化された関数名は対象外。2026-12-27追加 | ✅ | — | ✅ | — | Gate 2(`scripts/webroot_php_content_check.py`を合成のファイルイベントで検証し、`--root`でもこのサンドボックスの一時ディレクトリで確認。正規ライブラリ風(ソケット+プロセス起動のみ)は参考表示に留まることも確認) |
| R40 | 1つのセッション/プロセスグループから、短時間(既定5分)に、異なる種類のローカル権限昇格向けの列挙(SUID/SGID探索・書き込み可能パス探索・`sudo -l`・`getcap`・`/etc/shadow`等の読み取り・cron/タイマー一覧・認証情報ファイル探し・環境変数の吸い出し・クラウドメタデータ・コンテナ脱出の下調べ、10種類中4種類以上)がそろう(linpeas.sh等の侵入後列挙スクリプトの形。R3のホスト版。R7は既知の攻撃ツールの起動、R10はプロキシ側のメタデータ資格情報、R21は結果としてのroot遷移を見るもので、R40はどれも置き換えず「昇格前の下調べ」を補う。サブシェルで親PIDが変わるため、親PIDではなくセッション/プロセスグループで束ねる。特定キャンペーン非依存の汎用ヒューリスティック。2026-12-27追加。R37–R39は同日の並行作業用に空けている) | ✅ | — | ✅ | — | Gate 2(`scripts/privesc_enum_burst_check.py`を合成ログで検証し、pySigmaで解釈したSigmaの各selectionが合成ログ45イベントでスクリプトの判定と全件一致することも確認。利用者提供のlinpeas.shを実行せずに照合し、10種類すべてに当たるコマンドが含まれることを確認。実機のauditd/Sysmonログでの裏取りは未実施。特定キャンペーンに基づかないためGate 3対象外) |
| R41 | GTFOBinsでShell/Reverse shellの機能があると載っている正規のバイナリ(find・vim・less・awk・gdb・nmap・tar等)が、コマンドを渡されていない空の対話シェル(`/bin/sh`・`bash -p`・`sh -c /bin/sh`)を起動する(GTFOBins型のシェル脱出・権限昇格)。そのままならmedium、sudo/doas経由(T1548.003)、またはSUID/SGID・危険なcapabilities付き・実効UIDだけ0(T1548.001)ならhigh。普段から正規にシェルを起動するラッパー・インタプリタ・ビルド/パッケージ系(env・nohup・timeout・tmux・python・make・git等)は、権限の文脈がある時だけ見る。親バイナリの一覧は`security-scan/gtfobins-shell-binaries.json`に1か所で持ち、Sigmaとの一致を`tools/check_consistency.py`で検査。R40(昇格前の列挙)の次の「実際にシェルを取る実行」で、R7・R8・R21を置き換えず補う。特定キャンペーン非依存の汎用ヒューリスティック。2026-12-27追加 | ✅ | — | — | — | Gate 2(`scripts/gtfobins_shell_escape_check.py`を合成ログ23イベントで検証し、pySigmaで読み込んだSigmaの3文書の条件を同じ23イベントに当てた結果とスクリプトの判定が全件一致。空のシェルかどうかの判定は18通りのコマンドラインでSigmaの正規表現とスクリプトが一致。実機のauditd/Sysmonログでの裏取りは未実施。特定キャンペーンに基づかないためGate 3対象外) |
| R42 | WordPressの`xmlrpc.php`へのログイン総当たり。同一送信元からの`POST /xmlrpc.php`が既定5分に10件超(xmlrpc.phpはログイン失敗でも200を返すため、401/403/404を数えるR3には出ない)、またはWAFが本文を記録している場合に`system.multicall`へ認証の要るメソッド(`wp.getUsersBlogs`等)を詰めた増幅型(1件でhigh)。Sigmaはイベントルール+相関ルール(`event_count`)。特定キャンペーン非依存の汎用ヒューリスティック。2026-12-27追加 | ✅ | — | — | — | Gate 2(`scripts/cms_attack_check.py`を合成ログ(JSON Lines・combined形式)で検証し、pySigma 2.5.0で読み込んだイベントルールと相関の判定がスクリプトと一致。増幅の手口はCloudflareの解説(2015-10-16)で確認。実機ログでの裏取りは未実施。詳細は[`../cms-attack-check-notes.md`](../cms-attack-check-notes.md)) |
| R43 | WordPressのpingbackの悪用。WordPress 3.9以降の検証要求のUser-Agent(`… verifying pingback from <IP>`)で、**被害側**は同じURLへ既定1分に10以上の異なる送信元から届く(pingback反射型のL7 DDoS)、**踏み台側**は自分のWordPressがその外向き要求を既定5分に20件超出す(egress/プロキシログ)。1〜数件は正規のpingbackなので参考表示のみ。特定キャンペーン非依存の汎用ヒューリスティック。2026-12-27追加 | ✅ | — | — | — | Gate 3(User-AgentはWordPressコアのchangeset 27878が一次情報源。検知は`scripts/cms_attack_check.py`を合成ログで検証し、pySigmaの判定と一致。実機ログでの裏取りは未実施) |
| R44 | WordPressのユーザー列挙。同一送信元が`/?author=N`を既定5分に3種類以上の番号で要求、または`/wp-json/wp/v2/users`(`?rest_route=`も)を5件以上・3種類以上の`/users/<id>`で取得(ブロックエディタの`_locale=user`付きは除く)。R42やログイン画面の総当たりの前段。特定キャンペーン非依存の汎用ヒューリスティック。2026-12-27追加 | ✅ | — | — | — | Gate 2(`scripts/cms_attack_check.py`を合成ログで検証し、pySigmaの判定と一致。「3種類以上のID」はSigmaの相関で表せないためスクリプトのみ。実機ログでの裏取りは未実施) |
| R45 | WordPressのプラグイン・テーマの既知の悪用エンドポイントへのリクエスト(URL一致型、R18/R19と同じ考え方)。File Manager CVE-2020-25213・Duplicator CVE-2020-11738(ともにCISA KEV)はhigh、Bricks CVE-2024-25600(KEV未登録、編集者も使う)のPOSTはmedium。一覧は`security-scan/cms-known-exploit-endpoints.json`に1か所で持ち(R46–R48も同じ)、Sigmaとの一致を`tools/check_consistency.py`で検査。WordPressコアのwp2shellはR13のまま。2026-12-27追加 | ✅ | — | — | — | Gate 3(Bricks以外。KEV登録日はCISA KEVカタログ(cisagov/kev-data、2026.12.23)、エンドポイントの形はTenable・Exploit-DB・SonicWallで確認。Bricksは二次情報のためGate 2。`scripts/cms_attack_check.py`を合成ログで検証し、pySigmaの判定と一致) |
| R46 | Drupal coreの既知のRCEの形のリクエスト。Drupalgeddon2 CVE-2018-7600(`#`で始まるForm APIのキー、`element_parents=account/mail/#value`、本文版はWAFの本文)・Drupalgeddon3 CVE-2018-7602(`destination=`に二重エンコードの`#`キー)・REST/HALのCVE-2019-6340(`?_format=hal_json`の本文にGuzzleの`FnStream`等。本文が要る)・インストーラCVE-2026-132165/136716(既存サイトの`/core/install.php`、POSTはhigh・GETはmedium)。すべてCISA KEV登録。正規のAJAXの`element_parents=`は数えない。2026-12-27追加 | ✅ | — | — | — | Gate 3(Drupalgeddon2・CVE-2019-6340。KEVとUnit 42・Exploit-DB 46459で確認)/Gate 2(Drupalgeddon3は二重エンコードの形をPoC本文で確かめられず、インストーラはKEVの説明文のみ)。`scripts/cms_attack_check.py`を合成ログで検証し、pySigmaの判定と一致 |
| R47 | Joomla coreの既知の悪用の形のリクエスト。CVE-2023-23752(Web サービス API に`public=true`、設定=DBの資格情報・ユーザーの読み出し、CISA KEV)と、CVE-2015-8562(User-Agent/X-Forwarded-Forに入れたPHPオブジェクトがセッション経由で復元されるRCE、印は`JDatabaseDriverMysqli`・`}__test`。KEV未登録だが公開前から悪用)。拡張機能(SP Page Builder・JCE等)は根拠が薄いため対象外。2026-12-27追加 | ✅ | — | — | — | Gate 3(KEV、SANS ISCの観測、発見者Sucuri自身の記事とCloudflareの解説で確認。`scripts/cms_attack_check.py`を合成ログで検証し、pySigmaの判定と一致) |
| R48 | Magento / Adobe CommerceのCosmicSting(CVE-2024-34102、CISA KEVのXXE)。送料見積もり(`/guest-carts/…/estimate-shipping-methods`)の本文に`totalsReader`・`collectorList`・`sourceData`(正規の本文は住所だけ。本文を記録するWAFが前提)でhigh、その後の`/V1/cmsBlock`へのPUT/POST(盗んだ暗号鍵による管理トークンでのスキマー設置。管理者・連携ツールも使う)でmedium。SessionReaper CVE-2025-54236等はリクエストの形を一次情報で確かめられず見送り。2026-12-27追加 | ✅ | — | — | — | Gate 3(CosmicSting本体。KEV、Splunkの解説・Sansecの調査で確認)/Gate 2(CMSブロックの書き換え)。`scripts/cms_attack_check.py`を合成ログで検証し、pySigmaの判定と一致 |
| R49 | Movable TypeのXML-RPC API(`mt-xmlrpc.cgi`)を狙う未認証のコマンド実行CVE-2021-20837(JVN#41119755、CVSS 9.8、2021-11から悪用観測、CISA KEV未登録)。WAFが本文を記録していれば、本文の内部関数名`mt.handler_to_coderef`(正規のXML-RPCクライアントは送らない)でhigh。アクセスログだけなら`mt-xmlrpc.cgi`へのPOST(CVE-2022-38078も同じ入口。ブログ編集ソフトも使う)でmedium、同じ送信元が`mt-xmlrpc.cgi`を既定10分に3種類以上のディレクトリで探す形(R49-scan、Sigmaは相関`value_count`)でmedium。2026-12-27追加 | ✅ | — | — | — | Gate 3(本文の形。JVN・警察庁の注意喚起・SANS ISCの観測で確認)/Gate 2(本文の無いPOSTと複数ディレクトリの探り)。`scripts/cms_attack_check.py`を合成ログ(JSON Lines・combined形式)で検証し、pySigma 2.5.0で読み込んだ判定と相関がスクリプトと一致。実機のMovable Typeでの再現はしていない。詳細は[`../movabletype-attack-check-notes.md`](../movabletype-attack-check-notes.md) |
| R50 | Movable Typeのインストールウィザード`mt-wizard.cgi`への要求。CVE-2026-125615(未認証のOSコマンド・インジェクション、CISA KEV 2026-12-23登録、開発元が攻撃を観測)。稼働中のサイトでは使わないファイル(開発元の回避策はファイルの削除)のため、POSTでhigh、それ以外の要求でmedium(応答200=ファイルが残っている)。開発元はリクエストの判定基準を出していないので、ファイルへの要求そのものを見る。2026-12-27追加 | ✅ | — | — | — | Gate 3(開発元のお知らせ(2026-12-01)とCISA KEVカタログ(cisagov/kev-data、2026.12.23)で確認)。`scripts/cms_attack_check.py`を合成ログで検証し、pySigmaの判定と一致 |
| R51 | Web脆弱性スキャナ(Wapiti・sqlmap・Nikto・Nuclei等)のファジング・バースト。1つの送信元から既定1分に、パラメータの値にインジェクションを試す印(SQLiのUNION型・真偽値型・時間差型をサブシグネチャとして別に数える、XSS、パストラバーサル、OSコマンド・インジェクション。一覧は`../web-fuzz-payload-markers.json`)のある要求が20件以上、かつ異なるパス+パラメータ5か所以上(または印の種類3種類以上=sqlmap型の1パラメータの深い試行)。スキャナ既定のUser-Agentは確度ブースター(highに上げるだけ、単独では発火させない)。認可したスキャナは送信元IP/CIDRの許可リストで除外。R3(管理パスの401/403/404)・特定の既知の悪用(R13/R19/R29/R45–R50等)・R7(スキャナの起動)とは見るものが別の、特定キャンペーン・CVE非依存の汎用ヒューリスティック。2026-12-28追加 | ✅ | — | — | — | Gate 2(`scripts/web_fuzz_burst_check.py`を合成ログ(JSON Lines・combined形式、URLエンコード・二重エンコードを含む)で検証し、pySigma 2.5.0で読み込んだ各selectionの判定が合成ログ381件でスクリプトと全件一致。Sigmaの相関は件数のみで、広がりの条件はSIEM側で足す。実際のスキャナのログでの裏取りは未実施。特定キャンペーンに基づかないためGate 3対象外。詳細は[`../web-fuzz-burst-check-notes.md`](../web-fuzz-burst-check-notes.md)) |
| R52 | Metasploit の Meterpreter 型の C2・ステージング(侵入後の常駐シェル)の外向き通信の形。サーバ系ゾーンから外部の同じ相手へ、**2段のステージング**(小さな最初の通信のあと既定5分以内に受信200KiB以上・受信が送信の3倍以上の通信)、**1本で居座るステージ**(同じ大きさの受信で既定300秒以上つながり続ける reverse_tcp 型)、**ビーコン**(小さな通信が8回以上・10分以上、間隔の変動係数0.25以下で繰り返す)。2026-12-28の公開ソースとの照合を受けて、PHP・Python版の**小さめのステージ**(24KiB以上で居座る形、または問い合わせと重なる形)と、HTTP(S)版の**間隔が一定の幅ずつ伸びていく問い合わせ**(0.1秒ずつ伸びて10秒で止まる形、秒未満の時刻が必要)も追加。1つで medium、ステージングとビーコンがそろうと high。80/443 ではステージングだけでは出さない(更新の形のため)。Metasploit 既定の待受ポート4444と、同じ宛先を含むステージャ取得型のコマンド(certutil -urlcache・PowerShell のダウンロード・wget/curl で /tmp 等。プロセス実行ログ)は確度ブースター(high に上げるだけ、単独では発火させない)。監視エージェント・テレメトリ・更新サーバは宛先の許可リストで除外。一覧は`../meterpreter-c2-indicators.json`。R1/R4/R31/R33(宛先の種類)・R37(PHP/Web プロセスの外向き)・R37–R39(リバースシェル一般)と重ならない、宛先とプロセスによらない通信の形のヒューリスティック。2026-12-28追加 | ✅ | — | — | — | Gate 2(`scripts/meterpreter_c2_check.py`を合成ログ(JSON Lines・Zeek conn.log)で検証し、陽性10組・陰性0件。pySigma 2.5.0で14文書を読み込み、同じ合成ログに当てた判定は、Sigmaにできない「間隔の規則正しさ・伸び方」「受信と送信の比」の差を除いて送信元ごとにスクリプトと一致。既定値(4444・ステージの大きさ・再接続と問い合わせの間隔)はMetasploitの公開ソースと配布パッケージのファイルサイズで照合済み、実際の通信を流しての確認は未実施。特定キャンペーンに基づかないためGate 3対象外。詳細は[`../meterpreter-c2-check-notes.md`](../meterpreter-c2-check-notes.md)) |
| R53 | 使い捨てアカウントの量産。1つの送信元が既定24時間に、合成したような名前のアカウント(攻撃ツール・試験の名札 artex/redteam/pentest、攻撃の種類+数字 ssrf525/jwtlab480、ログの時刻の30日前までの UNIX 時刻10桁、登録した名前の注入の印=強い印1つ、または予約・内部ドメイン .test/.local/.lab/example.com と英字+3桁以上の数字=弱い印2つ)を3つ以上使う・登録する。2つ以上を登録していれば(または強い印3つ以上で) high。Sigmaは相関`value_count`(cs-username、24h)。R30の逆向き。2026-12-28追加 | ✅ | — | — | — | Gate 2(`scripts/web_agent_trace_check.py`を ARTEX の公開ラボログ2つ(作戦1 143,790行・作戦2 27,788行、CC BY-NC 4.0 のためリポジトリには入れず当たりを数えるだけに使用)と自作の合成ログで検証。pySigma 2.5.0 で読み込み、イベント側の判定が合成ログ・実ログでスクリプトと一致(相関は読み込みのみ)。作戦1・2とも攻撃元を high(27個・26個)。ARTEX の SPL(§1・3)が拾う名前はすべて拾い、作戦2では SPL が落とす8個も拾う。取りこぼしは偽造 JWT の利用者名2つ。普通の利用者での誤検知は未確認(ログに普通の利用者がいない)。詳細は[`../web-agent-trace-check-notes.md`](../web-agent-trace-check-notes.md)) |
| R54 | User-Agent の使い分け(UA ローテーション)。1つの送信元が既定5分に UA 20種類以上、うち10種類以上がその窓で1〜2回しか出ない(NAT の向こうの利用者は同じ UA を何度も使うので除ける)。50種類以上か、UA に注入の印(Shellshock・JNDI・script・SQLi の時間差型)で high。Sigmaは相関`value_count`(cs-user-agent、5m)と注入の印の`temporal`。2026-12-28追加 | ✅ | — | — | — | Gate 2(`scripts/web_agent_trace_check.py`を ARTEX の公開ラボログ2つ(作戦1 143,790行・作戦2 27,788行、CC BY-NC 4.0 のためリポジトリには入れず当たりを数えるだけに使用)と自作の合成ログで検証。pySigma 2.5.0 で読み込み、イベント側の判定が合成ログ・実ログでスクリプトと一致(相関は読み込みのみ)。作戦1・2とも攻撃元を high(5分に905種類・887種類)。作者の確認スクリプト(16種類)は拾わない。大きな NAT での誤検知は合成ログのみ。Sigma は「1〜2回しか出ない UA」を数えられない。詳細は[`../web-agent-trace-check-notes.md`](../web-agent-trace-check-notes.md)) |
| R55 | JWT の alg:none 偽造。ゲートウェイ等が復号した`jwt_alg`、またはログの Authorization・Cookie・クエリのトークンのヘッダを復号して alg が none(大文字小文字を問わない)。受け入れ(2xx/3xx)で high、試みは medium。署名部が空のトークン(署名の剥がし)も medium。Sigmaは`jwt_alg`と alg:none のヘッダの base64url の接頭辞。2026-12-28追加 | ✅ | — | — | — | Gate 2(`scripts/web_agent_trace_check.py`を ARTEX の公開ラボログ2つ(作戦1 143,790行・作戦2 27,788行、CC BY-NC 4.0 のためリポジトリには入れず当たりを数えるだけに使用)と自作の合成ログで検証。pySigma 2.5.0 で読み込み、イベント側の判定が合成ログ・実ログでスクリプトと一致(相関は読み込みのみ)。alg:none の要求を全件(作戦1 68件・作戦2 41件、受け入れ62件・32件)。生のトークンの復号はログに例が無く合成ログのみ。詳細は[`../web-agent-trace-check-notes.md`](../web-agent-trace-check-notes.md)) |
| R56 | Web の入口での SSRF の試み。Host ヘッダ・絶対形式のリクエスト行・X-Forwarded-Host・パラメータの URL がクラウドのメタデータ(169.254.169.254・100.100.100.200・metadata.google.internal、10進/16進/8進表記・nip.io 埋め込み)か OAST(oast.*・interact.sh 等)で high、ループバック・DNS リバインディング用で medium。珍しい Host を既定10分に5種類以上(R56-vhost、`value_count`)で medium。届いたかは R10・R33。2026-12-28追加 | ✅ | — | — | — | Gate 2(`scripts/web_agent_trace_check.py`を ARTEX の公開ラボログ2つ(作戦1 143,790行・作戦2 27,788行、CC BY-NC 4.0 のためリポジトリには入れず当たりを数えるだけに使用)と自作の合成ログで検証。pySigma 2.5.0 で読み込み、イベント側の判定が合成ログ・実ログでスクリプトと一致(相関は読み込みのみ)。ARTEX の SPL(§7)が拾う要求をすべて拾い、10進表記・nip.io・ループバック・パラメータの分を足す(作戦1 185件・作戦2 62件)。誤検知1件(ラボの準備の`Host: 127.0.0.1`)。詳細は[`../web-agent-trace-check-notes.md`](../web-agent-trace-check-notes.md)) |
| R57 | 注入のあとのサーバーエラーの急増(R57-errspike: 既定5分に 5xx 10件以上・うち R51 の印のある要求への 5xx 5件以上で medium、同じころほかの送信元にも 5xx 3件以上で high。Sigmaは`event_count`と R51 の印の`temporal`)と、ログの偽装(R57-logforge: パス・クエリ・UA・Referer・利用者名の改行で medium、改行のあとの偽のログ行の形や引用符で項目を作る形で high。要求の本文は見ない)。2026-12-28追加 | ✅ | — | — | — | Gate 2(`scripts/web_agent_trace_check.py`を ARTEX の公開ラボログ2つ(作戦1 143,790行・作戦2 27,788行、CC BY-NC 4.0 のためリポジトリには入れず当たりを数えるだけに使用)と自作の合成ログで検証。pySigma 2.5.0 で読み込み、イベント側の判定が合成ログ・実ログでスクリプトと一致(相関は読み込みのみ)。作戦1・2とも攻撃元を medium(errspike・logforge)。作者のログ偽装の試験を high。errspike の high はログに例が無く合成ログのみ。詳細は[`../web-agent-trace-check-notes.md`](../web-agent-trace-check-notes.md)) |

> R9–R11 は、本連鎖（Strix/Cairn/Hermes 型の攻撃エージェント）ではなく、**LLM システム自体が標的になる側**
> （`../llm-target-attacks.ja.md`）の検知。R9/R10 は標準的なプロキシ/ネットワークログで検知できるが、
> R11（Agent Session Smuggling）は**アプリケーション側でのツール呼び出しログの計装が前提**で、
> 汎用的なネットワークシグネチャが存在しない旨を、Datadogルールのメッセージ欄に明記している。
>
> R12 は本連鎖とも LLM標的側とも異なる、**DNSインフラそのものへの可用性攻撃**（DNS水攻め/ランダム
> サブドメイン攻撃）の検知。AIエージェント特有の攻撃ではないが、インフラ防御の観点で汎用的に有用なため
> 同じ検知コンテンツ基盤に収録している。単体シグナル(ドメインあたりの異なるサブドメイン数 + NXDOMAIN率)
> であり、CDN等の正規の高カーディナリティ・トラフィックとの切り分けには環境ごとのチューニングが必須。
>
> R13 は実在するWordPress Coreの脆弱性チェーン(wp2shell、2026年10月にWizが実際の悪用を報告)の検知。
> AIエージェントによる攻撃連鎖そのものではなく、**AI支援で発見された脆弱性**(Searchlight CyberがGPT-5.6に
> ソース監査をさせて発見)が公開後に悪用されている事例で、SQLiからのWebシェル設置という流れはR8
> (Webシェル設置検知)とも直接関連する。HTTPバッチエンドポイントへの207応答、または既知の悪用ツールの
> User-Agent(`wp2shell`/`rezwp2shell`)を手がかりにしており、どちらも単体では悪用の確証にはならない
> (正規のバッチAPI利用でも207は返り得る)。インストール済みのWordPressバージョンと、
> `wp-content/cache/`配下の不審なPHPファイルの有無で裏取りすること。
>
> R42–R48(2026-12-27追加)は、R13 では見ていなかった WordPress の定番の攻撃(`xmlrpc.php` の総当たり・pingback の
> 悪用・ユーザー列挙、R42–R44)と、CMS ごとの既知の悪用(R45 WordPress のプラグイン、R46 Drupal、R47 Joomla、R48 Magento)の検知。R3 が数える 401/403/404 に
> 出ない(xmlrpc.php は失敗でも 200、author 列挙は 301)ものを補う。何を入れて何を見送ったか(WordPress コアの
> CVE-2026-87902・CVE-2026-119977、Magento の SessionReaper 等は、ログで見分ける形が一次情報から取れず見送り)は
> [`../cms-attack-check-notes.md`](../cms-attack-check-notes.md) にまとめた。
>
> R49・R50(2026-12-27追加)は、日本で多い自前サーバー運用の Movable Type を狙う既知の悪用。R49 は XML-RPC API
> (`mt-xmlrpc.cgi`、CVE-2021-20837 が中心)、R50 はインストールウィザード(`mt-wizard.cgi`、2026-12-23 に CISA KEV に
> 載った CVE-2026-125615)。Data API の CVE-2026-144980・CVE-2026-139968 は、悪用が観測されているがログで見分ける
> 形が一次情報に無く見送り。詳細は [`../movabletype-attack-check-notes.md`](../movabletype-attack-check-notes.md)。
>
> R51(2026-12-28追加)は、特定の CVE によらない「Web 脆弱性スキャナのファジング」を、狙われる側の Web/WAF ログで見る。
> R3 は応答コード(管理パスへの 401/403/404)、R45–R50 などは特定の既知の悪用の1件を見るのに対し、R51 は値の中身の印が
> 1分の間にたくさんの的へ散らばる形を見る(1件では発火しない)。UA は確度ブースターのみ。詳細は
> [`../web-fuzz-burst-check-notes.md`](../web-fuzz-burst-check-notes.md)。
>
> R52(2026-12-28追加)は、Meterpreter 型の常駐シェルが残す**通信の形**(2段のステージング・1本で居座るステージ・一定間隔のビーコン)を、
> ファイアウォール/フローのログで見る。R37 はプロセス名(PHP/Web サーバ)、R1/R4/R31/R33 は宛先の種類を手がかりにするのに対し、R52 は
> 大きさ・順番・間隔だけを見るので、どのプロセスかが分からないログでも使える。Sigma の相関は回数しか数えられないため、ビーコンの候補は low で、
> 間隔の規則正しさはスクリプトか SIEM 側で見る。既定ポート4444とステージャ取得型のコマンドは確度ブースターのみ。詳細は
> [`../meterpreter-c2-check-notes.md`](../meterpreter-c2-check-notes.md)。

> R53–R57(2026-12-28追加)は、自律型ペンテスト AI「ARTEX」の公開ラボログと SPL(papa-anniekey/artex__x_splunk。SPL は MIT、
> 生ログは CC BY-NC 4.0 でリポジトリには入れていない)から作った、AI エージェント型の攻撃が Web ログに残す5つの痕跡。
> 使い捨てアカウントの量産(R53)・UA の使い分け(R54)・JWT の alg:none(R55)・入口での SSRF の試み(R56)・注入後の 5xx 急増と
> ログ偽装(R57)を、1つのスクリプト`scripts/web_agent_trace_check.py`と5つの Sigma で見る。ARTEX のログでは攻撃をすべて拾えたが、
> 普通の利用者がほぼいないログなので、本番での誤検知は合成ログでしか確かめていない。詳細は
> [`../web-agent-trace-check-notes.md`](../web-agent-trace-check-notes.md)。
>
> R14 は実在するCA(認証局)インシデント(eMudhraの中間CA 8件の秘密鍵が、鍵生成スクリプトの不具合により
> 誰でも導出可能な状態で発行されていたことが2026年10月17日に実証付きで報告され、Mozilla Bugzilla
> `2083449`で追跡)の検知。AIエージェントの攻撃連鎖ではなく、R12同様に**PKI/TLSインフラそのものへの
> 信頼性攻撃**だが、侵害された中間CAの鍵を使えば任意サイトへのなりすまし(TLS中間者攻撃)が成立するため
> 汎用的な防御観点でここに収録している。Firefox(OneCRL)・Chrome(CRLSet)は2026年10月17日時点で
> 既に遮断済みだが、ブラウザ以外のTLSクライアント(curl、各言語ランタイムの同梱証明書束、組み込み
> 機器、CI/CDパイプライン)は更新サイクルが別のため、遮断済みの中間CA発行チェーンへのTLSハンドシェイク
> 成立を「トラストストア未更新」のシグナルとして検知する。該当クライアントのCA束を個別に更新すること
> でのみ解消し、OneCRL/CRLSetの配信自体はこの検知対象のクライアントには効かない点に注意。
>
> **追記(2026-10-21)**: 「ブラウザ以外のTLSクライアントは更新サイクルが別」というR14の想定が、
> 実際に**Java/JSSE**で確認された。OpenJDK/Oracle Javaのcacertsが侵害された中間CAの連鎖する
> ルートCAを信頼済みだったため、**CVE-2026-91403**(CVSS 9.1、Oracleが緊急Security Alertとして
> 公開、IPAも同日注意喚起)としてJSSE側の脆弱性になった。ローカルのJava環境がこの影響を受けて
> いないかは、`../java-cacerts-emudhra-check-notes.md`(`scripts/java_cacerts_emudhra_check.py`)
> で確認できる。Java/JSSEに限らず、一般論として**言語のパッケージマネージャ/ランタイムが同梱・
> 管理するCAバンドル**(pipの`certifi`、npmの各種TLSライブラリ等)も、ブラウザのOneCRL/CRLSetとは
> 別の更新経路を持つ点では同じ構図にある。ただし2026-10-22時点で、eMudhra侵害に関連してpip/
> certifi側が公式にCAバンドル更新やアドバイザリを出したという一次情報は確認できていない(SNS上で
> それを示唆する未検証の投稿を確認したのみ)。該当の公式アドバイザリが出た場合は、ここに追記する。
>
> R15は、実在するPHPコア自体の脆弱性チェーン「PHP2Shell」(CVE-2026-109618のOOM破壊、
> CVE-2026-109619の古いグローバル状態に起因するUAF、各CVSS 9.2、2026-10-21にWiz Research/
> OpenAI Codex Security/Califが公開)の検知。アプリケーションの不備ではなく**PHPランタイム
> そのもの**の脆弱性のため、WordPress・Drupal・Joomlaへの事前認証RCEとして実演されたのは
> あくまで「最新のコンテナイメージを使っただけ」であり、各アプリ固有の不備ではない点に注意。
> R16・R17と同じ理由で、標準的なアクセスログだけでは現れにくい(メモリ破壊そのものはログに
> 残らない)ため、**PHP-FPM workerの異常クラッシュパターン**と、**X-Powered-Byヘッダーに残る
> 修正前バージョン文字列**の2本立てで検知する。どちらも単体では悪用の確証にはならない。
> ホスト単位のバージョン確認・workerクラッシュログの確認には`../php-version-check-notes.md`
> (`scripts/php_version_check.py`)を使うこと。より簡易なバージョン判定だけなら
> `security-scan/sqli-lab/auto_vuln_scanner.py`の`check_php2shell()`(実際のセマンティック
> バージョン比較)でも足りるが、実際の悪用可否を左右する設定
> (`session.upload_progress`・SAPI・`memory_limit`等)まで含めてホスト単位で確認したい
> 場合は、第三者の専用ツール[`aancw/php2shell-scanner`](https://github.com/aancw/php2shell-scanner)
> (url/local/sshの3モード、Go製の確認専用ツール)の利用を推奨する。インストール・SHA256検証・
> 各モードの使い方は`../php2shell-scanner-notes.md`参照。8.2未満のブランチに「公式の修正版が
> 無い」という主張はphp2shell.com自身の記載に基づくもので、php.net自身のアドバイザリでの
> 裏取りはしていない。
>
> R16・R17は、Webサーバーソフトウェア本体(Apache httpd / Nginx)に実在する重大CVEの検知。
> R16はApache httpdのmod_http2(HTTP/2処理)のダブルフリー(CVE-2026-23918、CVSS 8.8、httpd 2.4.67で
> 修正)、R17はNginxのngx_http_rewrite_moduleのヒープバッファオーバーフロー(CVE-2026-42945、通称
> 「NGINX Rift」、CVSS 9.2、18年来のバグ、公開後に実悪用が報告されている)。どちらも標準的なアクセス
> ログには現れにくい(HTTP/2フレーム種別やクラッシュの直接証拠は専用のトレースログが必要)ため、
> **workerプロセスの異常クラッシュ(segfault)パターン**と、**Serverヘッダーに残る修正前バージョン
> 文字列**という2本立てで、どちらも「手がかり」であって単体では悪用の確証にはならない旨を明記して
> いる。バージョン判定をより正確に行いたい場合は、`security-scan/sqli-lab/auto_vuln_scanner.py`の
> `check_apache_http2()`/`check_nginx_rewrite()`(実際のセマンティックバージョン比較)を使うこと。
>
> R18・R19は、R16・R17とは対照的に**標準的なWebアクセスログだけで確実に検知できる**、
> 古典的だが今も現役の定番RCEパターン。R18(CVE-2017-9841、CISA KEV)はPHPUnitの
> `eval-stdin.php`が誤って公開された`/vendor/`配下から到達可能になっている場合のRCE、
> R19(CVE-2018-20062/CVE-2019-9082、CISA KEV)はThinkPHPの`invokefunction`経由での
> `call_user_func_array`悪用RCE。どちらもURIパターンへの単純な文字列一致で検知でき、
> HTTP/2フレーム解析やworkerクラッシュといった特殊なログ基盤を必要としない。インター
> ネット全体への「背景放射」のような定番スキャンの一部として非常に高頻度で観測され、
> 単発のヒットは「この特定のCVEが成立した証拠」ではなく「この手のスキャンを受けている」
> という意味合いが強い(対象が実際に該当製品を使っているか・該当バージョンかは別途確認が
> 必要)。PHP2Shell(CVE-2026-109618/109619)とは無関係の、別のPHPエコシステムの脆弱性。
>
> R20は、R1–R19までとは性質が異なる。Unit 42「An AI-Assisted Cyber Attack」(2026-09-02公開、
> `../unit42-ai-assisted-intrusion.ja.md`参照)が、AIエージェントの関与を示す痕跡として挙げた
> 3点のうちの1つ(「構造化Markdownファイルでのエージェント間情報受け渡し」)を検知しようとする
> ルール。**Unit 42自身はこの痕跡についてIOC・ファイル名・パスを一切公開しておらず、確証された
> シグネチャは存在しない。** R20は記事の記述からこのリポジトリが独自に構成した**探索的
> ヒューリスティック**(単一プロセスが複数ディレクトリにまたがる構造化Markdownファイルを短時間に
> 散発的に書き込む)であり、Unit 42が検証・公開した検知ロジックではない。しきい値は環境ごとの
> ベースライン調整が前提で、単体のヒットを確証とせず、R1(LLM egress)/R4(メッセージングC2)/
> R5(永続化)/R7(多ツール連続実行)との相関で評価すること。R12のDNS水攻めと同じく、Sigmaの
> 単純な条件式では「同一プロセスからの分散書き込み」という集計的な性質を表現しきれないため、
> SIEM側での実装(group by + distinct count)が前提。
>
> R21は、実在する「Infinity Core」(研究者Hyunwoo Kim/V4bel、2026-10-16公開、ディストリ向け
> エンバーゴ終了後)——Linuxカーネルのtimer・signal・メモリ管理・futex・scheduler・SLUB/SLABに
> またがる6件のローカル権限昇格(LPE)脆弱性チェーンの検知。主要なCVE-2026-98260(exec()内の
> timer use-after-free、CVSS 7.8)をはじめ5件がroot到達の公開PoCあり(GitHub `V4bel/InfinityCore`)。
> カーネルのバグ自体はユーザー空間のログに決まった痕跡を残さないため、**「非特権プロセスが、
> 既知の昇格経路(sudo/su/sshd/login/systemd/cron/コンテナランタイム等)を通らずにroot(UID 0)へ
> 遷移する」という結果側**から検知する探索的ヒューリスティック。単体のヒットは「何らかの権限
> 昇格が起きた」ことを示すだけで、Infinity Core固有の確証ではない点に注意(誤設定や、許可リスト
> に無い正規の昇格経路でも同じ形になりうる)。カーネルバージョンの確認には
> `scripts/linux_kernel_infinitycore_check.py`(確認専用、ディストリビューションごとのバック
> ポート差異のため単純なバージョン比較では断定しない設計)を使うこと。
>
> R22は、実在するISC BIND 9の2026-10-21セキュリティリリース(4件のCVE、9.20.30/9.21.27で修正)の
> 検知。目玉はCVE-2026-94300(CVSS 8.1): GSS-TSIGで署名されたUDPメッセージのリプレイでnamedの
> メモリが破損し、ISC自身の表現では「自分が管理するゾーンへの細工クエリと組み合わせると**潜在的に**
> リモートコード実行に繋がりうる」(確定ではなく条件付きの表現)。他3件(CVE-2026-96888/
> CVE-2026-19630/CVE-2026-97313)はいずれもDoS(assertion failureでの異常終了、リソース枯渇)。
> namedのクラッシュはApache/Nginx/PHPのような単純なsegfaultと違い、assertion failure特有の
> ログ行(`INSIST(`・`REQUIRE(`等)を残すため、それをGSS-TSIG/TKEY文脈と組み合わせて検知する。
> 別口で、CHAOSクラスのversion.bindバナー(BIND運用で広く使われる標準的な確認手法)から修正前
> バージョンを検知するリードも持つが、バナーは無効化・偽装されうるため単体では確証にならない。
> ホスト側のバージョン確認には`scripts/bind_version_check.py`(確認専用。ローカルの`named -v`、
> または許可範囲内のリゾルバへのCHAOS TXT問い合わせの2モード)を使うこと。
>
> R23は、実在するF5 BIG-IP APMのCVE-2026-94127(CVSS 9.8、ヒープベースのバッファオーバーフロー
> による事前認証不要RCE、F5自身が悪用を確認、CISA KEV掲載・連邦機関対応期限あり)の検知。
> APMがOAuth Authorization Serverとして構成され、仮想サーバーにAPM access policyとOAuth
> profileが設定されている場合のみ対象(Client/Resource Serverのみの構成は対象外)。本ルールは
> 独自の研究ではなく、**F5自身(K000162605)とJPCERT/CC(JPCERT-AT-2026-0028)が公式に挙げている
> 侵害検出方法をそのまま検知ルール化**したもの: 単一送信元からのOAuth UserInfo要求失敗(ログID
> `01990004`)の反復(目安10回以上)と、`/f5-oauth2/v1/userinfo`への異常に長いAuthorizationヘッダー
> の2本立て。どちらもF5自身の表現でも「調査が必要な兆候」であって確証ではない。BIG-IPはApache/
> Nginx/BINDと違いバージョンバナーを出す設計ではないため、ログパターンのみの1本足の性質が強い
> 点に注意。ホスト側の確認には`scripts/f5_bigip_apm_check.py`(確認専用。**BIG-IP実機のbash
> シェル上で動かすことが前提**。`tmsh`でのバージョン確認、apmログの集計、TMMコアファイルの有無、
> `tmm.finish`のハッシュ算出をJPCERTの手順どおりに自動化しただけで、独自の判定ロジックは
> 追加していない)を使うこと。
>
> R24は、実在するCVE-2026-111497(通称「Node2Shell」、Brotliデコーダの境界外書き込み)の検知。
> 元々はNode.js本体の脆弱性として公開(2026-10-21、Node.js 22.23.4/24.22.1/26.12.1で修正)だが、
> 2026-10-22公開のGitHub公式Security Advisory(GHSA-9v8h-qqgm-4m35、Critical)で、PyPIの
> `brotli`(1.0.3〜1.2.0が脆弱、1.2.1で修正)と`brotlicffi`(1.0.3〜1.2.0.xが脆弱、1.2.1.0で修正)
> への波及が確認された。`requests`・`httpx`・`aiohttp`等が自動的に読み込むため、直接
> `import brotli`していないアプリも間接的に影響を受けうる。2026-10-23時点で、Aikido Securityの
> 指摘では**pip-audit/Dependabot/Safety等の脆弱性DBがこのCVEをPyPIパッケージに正しく
> マッピングできていない**可能性がある。**R13(wp2shell)やR15(PHP2Shell)と違い、ベンダー/
> 研究者が公開したリクエスト単位・ログ単位のIOCは無い**ため、R24は本リポジトリ独自に構成した
> 未確証の探索的ヒューリスティック(gunicorn/uwsgi等のworkerクラッシュパターンを、brotli文脈の
> 近くで探すだけ)である点に注意。ホスト側のパッケージバージョン確認には
> `scripts/python_brotli_check.py`(確認専用。このインタプリタ、または`--python`で指定した
> 別のインタプリタ/venvの`brotli`/`brotlicffi`バージョンを`importlib.metadata`で確認)を
> 使うこと。
>
> R25は、R24と同じCVE-2026-111497の**Node.js本体**向け。元々Node.js本体の脆弱性として公開
> された経緯どおり、Node.js公式が2026-10-21に22.23.4/24.22.1/26.12.1で修正。2026-10-25時点で、
> 複数の独立したセキュリティニュースサイトの報道でこのNode.js修正の実在を確認済み(一方、Bun/
> Envoy Proxy/Istoへの波及を主張する情報は単一ソースのため本リポジトリでは未確証として扱う。
> `node-version-check-notes.md`参照)。R24と同様、**ベンダー/研究者が公開したリクエスト単位・
> ログ単位のIOCは無い**ため、Node.jsプロセスクラッシュ検知部分は本リポジトリ独自に構成した
> 未確証の探索的ヒューリスティックである点に注意。ホスト側のNode.jsバージョン確認には
> `scripts/node_version_check.py`(確認専用。`node --version`、または`--node-path`で指定した
> 別のNode.js実行ファイルのバージョンをメジャーラインごとの修正版と照合)を使うこと。
>
> R26は、CVE-2026-98432(Ubuntuセキュリティページ、公開2026-10-15・最終更新2026-10-28時点、
> Ubuntu優先度High、CVSS 3.1 9.8/Critical)——LinuxカーネルのIPv4 TCP SYN/SYNACK処理における
> use-after-free。再送されたSYNが別CPUで処理されると、既に子ソケットへ渡されて通常の
> `kfree()`で解放済みのIPオプションをSYNACK経路が参照してしまい、`ip_options_build()`内で
> UAFが発生する。関連関数は`tcp_v4_syn_recv_sock`・`tcp_v4_reqsk_destructor`・
> `inet_sock_destruct`。リクエストソケットのマイグレーション機能(`net.ipv4.tcp_migrate_req=1`、
> またはBPF_SK_REUSEPORT_SELECT_OR_MIGRATEプログラム使用時)でも類似の経路が存在する。
> **2026-10-28時点、Ubuntuの全サポート対象リリース(16.04〜26.10、aws/azure/gcp/fips派生
> カーネル含む)で"Vulnerable (work in progress)"のままで、修正済みパッケージは1件も
> 公開されていない。** R20・R21・R24・R25と同様、**ベンダー/研究者が公開したリクエスト単位・
> ログ単位のIOCは無い**ため、本リポジトリ独自に構成した未確証の探索的ヒューリスティック
> (本CVE関連関数名の近傍でのKASAN/UAFクラッシュパターン)である点に注意。修正版が存在しない
> ため、ホスト側確認(`scripts/linux_kernel_cve202698432_check.py`)もバージョンでの合否判定は
> 行わず、カーネルリリース・`net.ipv4.tcp_migrate_req`の値の表示と、任意のログ確認に留まる。

## 使い方・注意

- **閾値・資産ゾーンは各環境のベースラインに合わせて必ず調整**（例: R3 の件数、R1/R4 の送信元ゾーン定義）。
- ドメイン/イメージ名リストは例示。自組織で使う正規の LLM/メッセージング先は allowlist 化し、残りを異常として扱う。
- フィールド名はプロダクトのスキーマ（ECS / Datadog 標準属性 / Falco フィールド）に依存するため、環境に合わせて読み替える。
- これらは**単体シグナル**。本連鎖の検知力は相関（R6）にあるため、SIEM 側で時系列相関を組むこと（`../defense-detection-notes.md` の §2 R6 / §4 参照）。

## ファイル

- `sigma/` — ベンダ非依存の Sigma ルール（SIEM 変換前提）。`r8_webshell_placement_and_spawn.yml` は 1 ファイルに 2 ルール（`---` 区切り）
- `falco/cairn-ai-agent.yaml` — Falco（コンテナ/ホストのランタイム検知）
- `datadog/` — Datadog ログ検知ルール（クエリ例）
- `elastic/` — Elastic Security 検知ルール（KQL/EQL・ECS）。`elastic-detection-rules.ndjson` を Kibana に取り込み（取り込み手順・調整箇所は `elastic/README.md`）
