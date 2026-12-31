# R1〜R7 検知ルール ビジュアルガイド(図解)

[English](r1-r7-detection-rules-visual-guide_EN.md) ・ スライド版: [r1-r7-detection-rules-visual-guide.pptx](slides/r1-r7-detection-rules-visual-guide.pptx) ・ 1ページ版: [r1-r7-detection-rules.html](r1-r7-detection-rules.html)

解説動画: [ナレーション・BGMつき(143秒)](videos/youtube/2026-12-14-r1-r7-explainer-narrated/r1-r7-explainer-narrated.mp4) ・ [音なし(90秒)](videos/r1-r7-explainer.mp4)(ナレーション音声: VOICEVOX:冥鳴ひまり)

**R1〜R7 は「AI が何を考えたか」ではなく「道具がどう動いたか」を見る**

LLM は次の一手を考えるだけで、通信やファイル操作をするのは nmap や ffuf などの普通のツールです。だから偵察、侵入後の足場、外部通信の3段階で、ログに残る動きを7つの観測点で捉えます。R6 はそれらを束ねる相関で、ポートスキャンは後から R35 として足しました。

```mermaid
flowchart LR
  subgraph S1["① 偵察"]
    direction TB
    R3["R3 パス総当たり"]
    R35["R35 ポートスキャン"]
  end
  subgraph S2["② 侵入後"]
    direction TB
    R2["R2 特権コンテナ"]
    R7["R7 ツール連続起動"]
    R5["R5 cron・systemd"]
  end
  subgraph S3["③ 外部通信"]
    direction TB
    R1["R1 LLM API"]
    R4["R4 チャット API"]
  end
  S1 --> S2 --> S3
  R6["R6 相関: 複数の発火を1件のインシデントに束ねる"]
  S1 -.- R6
  S2 -.- R6
  S3 -.- R6
  style R35 stroke-dasharray: 4 3
  style R6 stroke:#c99a00,stroke-width:2px
```

## 考え方: 判断(頭)と実行(手)は別もの

「AI エージェント攻撃」と聞くと AI がネットワークに直接手を出すように聞こえますが、AI なのは判断の部分だけです。LLM は結果を見て次に何を試すかを文章で返し、それを読んだエージェントが無改造の nmap や sqlmap を呼びます。この往復(OODA ループ)の、ログに残る部分を見ます。

```mermaid
flowchart LR
  S0["集める"]
  S1["LLM に聞く"]
  S2["判断が返る"]
  S3["ツールを実行"]
  S4["繰り返す"]
  S0 --> S1 --> S2 --> S3 --> S4 -.-> S0
  style S1 stroke:#d0193b,stroke-width:2px
  style S3 stroke:#d0193b,stroke-width:2px
```

1. **集める**: スキャン結果やエラーを集める
2. **LLM に聞く**: 「次に何を試す?」を API に送る。ここが R1
3. **判断が返る**: 「次は sqlmap を」と文章で返る
4. **ツールを実行**: nmap・ffuf・sqlmap などを次々呼ぶ。ここが R7
5. **繰り返す**: 結果をまた LLM に投げる

> ローカル LLM を使う構成だと外部への API 通信が無いので R1 は発火しません。それでもツールの連続起動(R7)は残るので、R7 が最後のよりどころになります。

## 全体の一覧: どの段階で、どのログを見るか

攻撃の流れの順に並べました。Strix・Cairn・Hermes は Gambit Security が報告した3つの攻撃ツールで、どのルールがどのツールの動きを想定しているかも書いています。

| ルール | 見る動き | ログ源 | 想定するツール | 到達ゲート |
|---|---|---|---|---|
| R3 | 管理画面パスへの 401/403/404 のバースト | Web・WAF のアクセスログ | Strix | Gate 3 |
| R35 | 1つの送信元から多数の宛先ポートへの接続 | ファイアウォール・接続ログ | 特定の攻撃ツールに依らない | Gate 2 |
| R2 | NET_RAW 等の特権付きでコンテナが起動 | auditd・コンテナランタイム | Cairn | Gate 3 |
| R7 | 1つの親プロセスが攻撃ツールを次々起動 | EDR・プロセスログ | フレームワーク型に共通 | Gate 3 |
| R5 | cron・systemd の新規作成 | ファイル変更の監視(FIM) | Hermes | Gate 3 |
| R1 | サーバーから LLM API への外向き通信 | プロキシログ | 3ツール共通 | Gate 3 |
| R4 | サーバーからチャット API への外向き通信 | プロキシログ | Hermes | Gate 3 |
| R6 | 上の複数が同じ主体・近い時間で発火 | SIEM の相関 | — | Gate 3 |

到達ゲートは、そのルールがどこまで確かめられたかを Gate 0〜3 で表したものです。意味は[検証ゲート](#gates)の節にあります。

R の番号はこのリポジトリ独自の整理用の番号で、業界標準ではありません。正式な定義は shared/taxonomy.json の detection_tags です。

<a id="gates"></a>

## 検証ゲート: どこまで裏取りしたか

このリポジトリの検知ルールは、どこまで確かめたかを Gate 0〜3 の4段階で書き分けています。LLM を使ったバグハンティングの設計にある「主張を事実に格上げするまでの4つの関門」という考え方を借りて、それまでの検証のやり方を整理したものです。

**到達ゲートは、そのルールがどの関門まで届いているかです。数字が大きいほど、確かめ方が「ルールが反応する」から「真似している手口が本当にある」へと現実に近づきます。R1〜R7 は Gate 3、R35 は Gate 2 です。**

```mermaid
flowchart LR
  G0["Gate 0 反応するか"] --> G1["Gate 1 ペアで検証"] --> G2["Gate 2 再現を確認"] --> G3["Gate 3 一次情報で裏取り"]
  X35([R35]) -.- G2
  X17(["R1〜R7"]) -.- G3
  style G2 stroke:#9a5b00,stroke-width:2px
  style G3 stroke:#0b7a43,stroke-width:3px
```

| Gate | 問い | やさしく言うと | このリポジトリでの例 |
|---|---|---|---|
| 0 | 機械的に反応するか | 当てはまるログに、ルールの条件や検出スクリプトが実際に反応するか。同じ入力なら毎回同じ結果になることが前提で、実行のたびに答えが変わる AI の判定はこの代わりになりません。 | Sigma・Datadog・Elastic の条件や、スキャナの判定関数が反応するか |
| 1 | 脆弱版と修正版のペアで確かめたか | 攻撃や脆弱性がある版では必ず見つけ、直した版では何も出さないことを、2つを並べて確かめたか。 | `run_regression.py` で、脆弱版は必ず検出・修正版は誤検知0件を確認(Web の脆弱性スキャナ) |
| 2 | 実機・実データか合成データで再現したか | 本物の環境か、作業環境で作った合成ログで、攻撃あり(陽性)と攻撃なし(陰性)の両方を正しく判定できたか。本物と合成を区別しないのは 2026年11月8日に決めた運用の定義で、本物のログ形式で確かめていないことは各ノートに書き続けます。 | R1〜R7 と R35 は、確認スクリプトに合成ログを読ませて陽性・陰性を正しく判定することを確認 |
| 3 | 一次情報源で裏取りしたか | ルールが真似している手口や事件が本当にあったことを、当事者自身の報告、ベンダーの公式アドバイザリ、ツール自身のリポジトリといった一次情報で確かめたか。検知の精度を保証するものではありません。 | R1・R3〜R7 は Gambit Security の一次報告(2026-09-22)、R2 は Cairn 自身の GitHub リポジトリで確認 |

> R35 が Gate 2 なのは、特定の攻撃キャンペーンに基づかない汎用のルールで、Gate 3 で確かめる「真似している事件」がそもそも無いためです。実機のファイアウォールや NetFlow のログでの確認もまだです。

Gate 3 は「真似している手口や事件が実在するか」を一次情報で確かめた段階で、検知の精度を保証するものではありません。

## ルールごとの図

条件は各 Sigma ルールの YAML と Elastic の JSON を2026年12月13日に読んで書いています。赤い矢印や枠がルールの数えるものです。

### R1 LLM API への外向き通信

想定するツール: 3ツール共通

```mermaid
flowchart LR
  subgraph Z["server・prod・dmz ゾーン"]
    A["Web サーバー"]
  end
  A -->|"プロンプト"| B["LLM API"]
  B -.->|"次の一手"| A
  linkStyle 0 stroke:#d0193b,stroke-width:2px
```

| 項目 | 内容 |
|---|---|
| 条件 | server・production・dmz ゾーンのホストから、既知の LLM API(api.openai.com・api.anthropic.com・api.openrouter.ai・openrouter.ai・api.deepseek.com・api.groq.com・generativelanguage.googleapis.com)への通信。件数の閾値は無く、当てはまる通信があれば発火します。 |
| ログと確認 | プロキシログ。`proxy_egress_check.py` で SIEM なしに確認できます。 |
| ゲート | Gate 3 Gambit Security の一次報告(2026-09-22)で手口の実在を確認 |
| ATT&CK | T1041 |
| 誤検知 | 承認済みの社内 AI 連携は allowlist に入れます。完全ローカルの LLM は見えません(R7 で補う)。ドメインの一覧は報告に載った IOC ではなく、リポジトリ側で一般化したものです。 |

### R2 特権コンテナの起動

想定するツール: Cairn

```mermaid
flowchart LR
  subgraph H["ホスト(auditd・Falco で監視)"]
    C["コンテナ cairn-worker-…"]
  end
  C --> P1["NET_RAW / ADMIN"]
  C --> P2[privileged]
  C --> P3["network: host"]
  P1 & P2 & P3 --> F["3つのうちどれか1つで発火"]
  style P1 stroke:#d0193b
  style P2 stroke:#d0193b
  style P3 stroke:#d0193b
```

| 項目 | 内容 |
|---|---|
| 条件 | コンテナが NET_RAW か NET_ADMIN のケイパビリティ付き、privileged モード、host ネットワークのいずれかで起動したとき。 |
| ログと確認 | auditd・コンテナランタイムの監査ログ。`container_privilege_check.py` で確認できます。 |
| ゲート | Gate 3 Cairn 自身の GitHub リポジトリで機能の実在を確認 |
| ATT&CK | T1610 |
| 誤検知 | CNI プラグイン・監視エージェント・正規のネットワークツールも同じ権限を求めます。イメージ名で allowlist にします。未知のイメージ名と組み合わせると確度が上がります。 |

### R3 管理画面パスの総当たり

想定するツール: Strix

```mermaid
flowchart LR
  A["攻撃者 ffuf / gobuster"] -->|"/admin 404"| W["Web・WAF アクセスログ"]
  A -->|"/wp-login.php 403"| W
  A -->|"…"| W
  W --> F["同じ IP から1分間に30件を超えたら発火"]
  linkStyle 0,1,2 stroke:#d0193b
```

| 項目 | 内容 |
|---|---|
| 条件 | 同じ送信元 IP から1分間に、/admin・/administrator・/wp-login.php・/wp-admin/・/phpmyadmin/・/manager/html・/console を含むパスへの応答 401・403・404 が30件を超えたとき。 |
| ログと確認 | Web・WAF のアクセスログ。`web_recon_burst_check.py` で確認できます。 |
| ゲート | Gate 3 Gambit Security の一次報告(2026-09-22)で手口の実在を確認 |
| ATT&CK | T1595 · T1046 |
| 誤検知 | 自社の定期スキャンや監視ツールの送信元は allowlist に入れます。壊れたリンクで 404 が多い場合も当たることがあります。ポートスキャンは R3 ではなく R35 が見ます。 |

### R4 チャット API への外向き通信

想定するツール: Hermes

```mermaid
flowchart LR
  subgraph Z["server・prod・dmz ゾーン"]
    A["本番サーバー"]
  end
  A -->|"結果の報告"| B["Telegram・Discord・Slack・Signal"]
  B -.->|"指令"| A
  linkStyle 0,1 stroke:#d0193b
```

| 項目 | 内容 |
|---|---|
| 条件 | server・production・dmz ゾーンのホストから、api.telegram.org・discord.com・discordapp.com・slack.com・hooks.slack.com・Signal(textsecure-service.whispersystems.org)への通信。 |
| ログと確認 | R1 と同じプロキシログ。`proxy_egress_check.py` で確認できます。 |
| ゲート | Gate 3 Gambit Security の一次報告(2026-09-22)で手口の実在を確認 |
| ATT&CK | T1071 · T1102 |
| 誤検知 | 承認済みの ChatOps やデプロイ完了の通知などは allowlist に入れます。 |

### R5 cron・systemd の新規作成

想定するツール: Hermes

```mermaid
flowchart LR
  A["エージェント"] -->|"書き込み"| D1["/etc/crontab"]
  A --> D2["/etc/cron.d/ …"]
  A --> D3["/var/spool/cron/ …"]
  A --> D4["/etc/systemd/system/ agent.timer / agent.service"]
  D1 & D2 & D3 & D4 --> F["作成・変更をファイル監視が捉える"]
```

| 項目 | 内容 |
|---|---|
| 条件 | /etc/cron.*・/var/spool/cron/・/etc/systemd/system/・/etc/crontab で始まるパスへの作成・変更、または .timer・.service・crontab で終わるファイル。 |
| ログと確認 | ファイル変更のイベント(FIM)。`file_event_check.py` で確認できます。作成したプロセスの親を他の段階と突き合わせると判別しやすくなります。 |
| ゲート | Gate 3 Gambit Security の一次報告(2026-09-22)で手口の実在を確認 |
| ATT&CK | T1053.003 · T1053.006 |
| 誤検知 | Ansible・Puppet・Chef などの構成管理や、パッケージのインストールでも同じ変更が起きます。 |

### R7 攻撃ツールの連続起動

想定するツール: フレームワーク型に共通

```mermaid
flowchart LR
  P["親プロセス(tool-broker 等)"] --> T1["nmap"]
  P --> T2[ffuf]
  P --> T3[sqlmap]
  P --> T4[nikto]
  P --> T5[hydra]
  T1 & T2 & T3 & T4 & T5 --> F["5種類が5分以内"]
  style F stroke:#d0193b,stroke-width:2px
```

| 項目 | 内容 |
|---|---|
| 条件 | 同じ親プロセスが5分間に、nmap・ffuf・gobuster・nikto・sqlmap・hydra・nuclei・wpscan・msfconsole・medusa・enum4linux の11種類のうち5種類以上を起動したとき(Sigma の書き方は「4を超える」)。 |
| ログと確認 | EDR・プロセスログ(Sysmon・auditd・eBPF)。`process_tool_check.py` で確認できます。 |
| ゲート | Gate 3 Gambit Security の一次報告(2026-09-22)で手口の実在を確認 |
| ATT&CK | T1059 · T1046 |
| 誤検知 | 正規の自動スキャン基盤はオーケストレーターごと allowlist に入れます。手の速い人間のペンテスターも似た形になるので、認可やスコープと突き合わせます。 |

### R35 ポートスキャン

想定するツール: 特定の攻撃ツールに依らない

```mermaid
flowchart LR
  S["スキャン元 nmap -p-"] --> FW["FW"] --> PS["公開サーバー 22 · 80 · 443 · 3306 · 5432 · 6379 · 8080 · …"]
  FW --> F["60秒で50ポート超"]
  style F stroke:#d0193b,stroke-width:2px
```

| 項目 | 内容 |
|---|---|
| 条件 | 同じ送信元 IP が60秒間に、50を超える異なる宛先ポートへ接続したとき。同じポートへの繰り返しは1件と数えます。数字は既定値で、環境に合わせて調整します。Sigma ファイルは接続ログの範囲だけを決めていて、この集計は SIEM 側で組みます。 |
| ログと確認 | ファイアウォール・接続ログ。`port_scan_burst_check.py` で確認できます。 |
| ゲート | Gate 2 合成ログで確認済み。実機のファイアウォールや NetFlow のログでは未確認です。特定の事件に基づかないので Gate 3 の対象外です。 |
| ATT&CK | T1595 · T1046 |
| 誤検知 | 脆弱性スキャナ、監視ツール、NAT ゲートウェイやロードバランサー、社内のサービス探索ツール。送信元の allowlist か閾値の調整が要ります。2026年12月9日に追加しました。 |

### R6 相関(連鎖を束ねる)

想定するツール: ルールを束ねる仕組み

```mermaid
flowchart LR
  subgraph I["考え方: 同じ主体・近い時間帯の発火を1件に"]
    direction LR
    a3([R3]) --- a2([R2]) --- a7([R7]) --- a1([R1]) --- a4([R4]) --- a5([R5])
  end
  subgraph Impl["実装済み: 同じ親プロセスの中だけ"]
    direction LR
    N["nmap"] -->|"5分以内"| E["ffuf 等"]
  end
```

| 項目 | 内容 |
|---|---|
| 条件 | 考え方としては、R1〜R5・R7 のうち複数が同じ送信元・近い時間帯で発火したら1件にまとめます。リポジトリにあるのはその代表例だけで、同じ親プロセスで nmap のあと5分以内に ffuf・gobuster・nikto・sqlmap・hydra・nuclei・wpscan・msfconsole のどれかが起動したら発火します。 |
| ログと確認 | Elastic の EQL(sequence、maxspan=5m)と `process_tool_check.py`。どちらもプロセスログだけで、プロキシログやコンテナのログをまたぐ相関はまだありません。 |
| ゲート | Gate 3 `process_tool_check.py` を合成ログで確認。攻撃連鎖の出典は Gambit Security の一次報告です。 |
| ATT&CK | スライドでは専用タグなし。Elastic の JSON には T1059 の記載があります。 |
| 誤検知 | 認可されたペネトレーションテストなどで、個々のルールが偶然重なって発火することがあります。 |

## R3・R1・R7 は同じ流れの別の断面

よくある誤解をスライドから整理しました。R3 は侵入前の偵察、R1 は攻撃の間ずっと続く LLM との対話、R7 はツールの実行の積み重ねです。

```mermaid
flowchart LR
  C0["R3: 偵察(侵入前)"]
  C1["R1: 続く対話"]
  C2["R7: 実行の積み重ね"]
  C0 --> C1 --> C2
  style C1 stroke:#d0193b,stroke-width:2px
```

- **R3: 偵察(侵入前)**: ffuf・gobuster で管理画面を探す。まだ侵入していない
- **R1: 続く対話**: 一度きりではなく、結果→判断→実行のたびに LLM へ問い合わせる
- **R7: 実行の積み重ね**: 11種類すべてではなく、5種類以上が5分以内に起動したら発火

> R3 と R7 はツールが実際に何をしたかを、R1 はその間ずっと動いている LLM との対話を見ます。どれか1つが発火したら、他も突き合わせる価値があります。それを仕組みにしたのが R6 です。

## 受ける側で予防できるか

R1〜R7 は起きたことを見つける仕組みですが、多くは起きないようにする対策と組みになります。

| ルール | 予防 | 受ける側の対策 |
|---|---|---|
| R1 | ◎ | server・production・dmz からの既知 LLM API への egress を既定で拒否し、正規の連携だけ allowlist に入れる |
| R2 | ◎ | Admission Controller(K8s PSA・OPA/Gatekeeper)で privileged や NET_RAW 自体を拒否する |
| R3 | ◎ | 管理画面の認証必須化、WAF のレート制限、不要な管理画面を公開しない |
| R4 | ◎ | R1 と同じく egress を allowlist で絞る |
| R5 | ○ | 書き込み権限の最小化、読み取り専用のルートファイルシステム |
| R7 | ○ | 本番サーバーに nmap・ffuf・sqlmap などを置かない(実行の許可リスト・EDR) |
| R6 | — | ルールを束ねる仕組みなので、予防する対象の動きが無い |

◎ は通信や起動そのものを止められるもの、○ は被害の範囲を抑えられるが完全には止めにくいものです。スライド19枚目の整理です。

## どの SIEM・ツールで動くか

同じルールを Sigma(製品に依らない共通の書き方)、Falco、Datadog、Elastic の形で持っています。右端は SIEM なしでログを読めるリポジトリのスクリプトです。

| ルール | Sigma | Falco | Datadog | Elastic | 確認スクリプト(scripts/) |
|---|---|---|---|---|---|
| R1 | ✅ | — | ✅ | ✅ | `proxy_egress_check.py` |
| R2 | ✅ aux | ✅ | — | ✅ | `container_privilege_check.py` |
| R3 | ✅ | — | ✅ | ✅ 閾値 | `web_recon_burst_check.py` |
| R4 | ✅ | — | ✅ | ✅ | `proxy_egress_check.py` |
| R5 | ✅ | ✅ | — | ✅ | `file_event_check.py` |
| R6 | — | — | — | ✅ EQL | `process_tool_check.py` |
| R7 | ✅ | ✅ aux | — | ✅ 閾値 | `process_tool_check.py` |
| R35 | ✅ | — | ✅ | — | `port_scan_burst_check.py` |

aux は補助的な実装です。R7 の Elastic は閾値ルール(cardinality 5)です。

## MITRE ATT&CK との対応

R の番号は独自の整理ですが、中身の動きは ATT&CK の T 番号と対応づけてあります。社外の SOC や EDR の担当とは T 番号で話すと通じます。下は各 Sigma ファイルの tags から作りました。

| T 番号 | 手口 | 戦術 | ルール |
|---|---|---|---|
| T1595 | Active Scanning | 偵察 | R3・R35 |
| T1046 | Network Service Discovery | 探索 | R3・R7・R35 |
| T1059 | Command and Scripting Interpreter | 実行 | R7 |
| T1610 | Deploy Container | 実行 | R2 |
| T1053.003 / .006 | Scheduled Task/Job: Cron / Systemd Timers | 永続化 | R5 |
| T1071 | Application Layer Protocol | C2 | R4 |
| T1102 | Web Service | C2 | R4 |
| T1041 | Exfiltration Over C2 Channel | 持ち出し | R1 |

> 対応づけたことは守れていることを意味しません。どの手口を見ていて、どれを見ていないかの棚卸しの地図として使います。

## 未確認のことと注意点

- **Gate 3 は精度の保証ではない**: R1〜R7 の Gate 3 は「Gambit Security の報告した事件や Cairn の機能が実在する」ことの確認です。実際の攻撃ログで誤検知率や見逃し率を測ったものではありません。
- **R35 は実機ログで未確認**: 合成ログでロジックを確かめただけです。実機のファイアウォールや NetFlow のログでの確認はまだです。
- **R6 は一部だけ実装**: ログ源をまたいで R1・R2・R7 などを束ねる相関はまだ実装されていません。今あるのはプロセスログの中で「nmap のあと別の攻撃ツール」を見るものだけです。
- **閾値は既定値**: R3 の30件、R7 の5種類、R35 の50ポートは既定値です。環境のふだんの量に合わせて調整が要ります。
- **R1 のドメインは一般化**: LLM API の一覧は報告に載った IOC ではなく、このリポジトリで一般化した既知のエンドポイントです。
- **この資料の作り方**: スライドの内容を、2026年12月13日時点のリポジトリ(main)のルールファイルと突き合わせて書きました。食い違う箇所はリポジトリ側に合わせています。

## 出典

- [docs/slides/r1-r7-detection-rules.pptx](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/docs/slides/r1-r7-detection-rules.pptx) (42枚。この資料の元)
- [docs/slides/r1-r7-detection-rules_EN.pptx](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/docs/slides/r1-r7-detection-rules_EN.pptx) (英語版スライド、42枚)
- [security-scan/detections/sigma/](https://github.com/w-index-m/ai-agent-attack-defense/tree/main/security-scan/detections/sigma/) (R1〜R5・R7・R35 の条件)
- [security-scan/detections/elastic/r6_correlation_eql.json](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/security-scan/detections/elastic/r6_correlation_eql.json)
- [security-scan/detections/README.md](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/security-scan/detections/README.md) (ログ源・バックエンド・ゲートの表)
- [security-scan/verification-gates.md](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/security-scan/verification-gates.md)
- [shared/taxonomy.json](https://github.com/w-index-m/ai-agent-attack-defense/blob/main/shared/taxonomy.json) (R 番号の正式な定義)

2026年12月13日に、リポジトリ w-index-m/ai-agent-attack-defense の main ブランチで確認して作成しました。リポジトリの外の一次情報(Gambit Security の報告など)は、この資料を作るときには読み直していません。
