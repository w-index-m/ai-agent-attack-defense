# R52: Meterpreter 型の C2・ステージング(`meterpreter_c2_check.py`)

English: [meterpreter-c2-check-notes.en.md](meterpreter-c2-check-notes.en.md)

**検知のみ**のノートです。Metasploit の使い方、ペイロードやステージャの作り方は書きません。
自分が所有している、または許可を得たネットワークのログにだけ使ってください。

## 何を見るか

侵入された Web/アプリサーバの中で Meterpreter のような常駐シェルが動くと、サーバから外の待受(ハンドラ)へ
つなぎ返し、本体(ステージ)を受け取り、その後も同じ相手と通信を続けます。ペイロードの中身は暗号化されることが
多いので、R52 は**通信の形**(大きさ・順番・間隔)だけを見ます。どのプロセスから出た通信かが分からない
ファイアウォールやフローのログでも使えます。

| サブシグネチャ | 形 | 既定値 |
|---|---|---|
| `stage_two_step` | 同じ外部の相手に、小さな通信(最初の接続・ステージャの取得)のあと、大きな受信が続く | 小さな=受信 64KiB 以下、大きな=受信 200KiB 以上かつ送信の3倍以上、間隔300秒以内 |
| `stage_inline` | 1本の接続で大きく受信し、そのままつながり続ける(本体を受け取った接続がセッションになる reverse_tcp 型) | 受信 200KiB 以上かつ送信の3倍以上、300秒以上 |
| `beacon` | 同じ相手への小さな通信が、ほぼ一定の間隔で繰り返される(HTTP 系の問い合わせや、再接続の試み) | 8回以上、10分以上、間隔の中央値1秒〜1時間、間隔の8割以上が中央値の1/3〜3倍、そのばらつき(変動係数)0.25以下 |
| `stage_inline_small` | `stage_inline` と同じ形で、受信が小さめ(PHP・Python 版のスクリプトのステージ) | 受信 24KiB 以上かつ送信の3倍以上、300秒以上 |
| `beacon_backoff` | 同じ相手への小さな通信の間隔が、ほぼ一定の幅ずつ伸びていく(HTTP(S) 版の問い合わせの立ち上がりと、操作のたびの戻り) | 15回以上続けて、伸びる幅 0.02〜1秒(許容は幅の半分か0.03秒の大きい方)、合計1秒以上伸びる |
| `stage_small` | 同じ相手に `beacon` か `beacon_backoff` があるときだけ、受信 24KiB 以上(送信の3倍以上)の通信をステージングとして数える | 単独では出さない |

判定の強さ:

- サブシグネチャ1つ → **medium**
- ステージング(`stage_*`)とビーコン(`beacon` か `beacon_backoff`)が同じ送信元→宛先でそろう → **high**
- medium に確度ブースター(下)が重なる → **high**

**80/443 などよく使うポートでは、ステージングだけでは出しません。** OS の更新やパッケージの取得が「小さな取得
(一覧)→大きな取得(本体)」の形になるためです。同じ相手にビーコンもあれば、ポートによらず high にします
(HTTPS 型のセッションはここで拾います)。ステージを持たない「ステージレス」のペイロードには2段の取得が無いので、
ビーコンか、R37・R38(プロセス側)で見ます。

既定値はすべて [`meterpreter-c2-indicators.json`](meterpreter-c2-indicators.json) の1か所にあり、スクリプトも Sigma も
これに合わせます(`tools/check_consistency.py` がズレを検出)。

## Metasploit の公開ソースとの照合(2026-12-28)

最初の版では既定値を実物と突き合わせていなかったので、Metasploit の公開ソース(rapid7/metasploit-framework と
rapid7/metasploit-payloads の master)と、配布パッケージ(metasploit-payloads 2.0.262、metasploit_payloads-mettle 1.0.50)の
ファイルサイズ一覧で照合しました。パッケージは中身を展開・実行せず、一覧だけを見ました。

| 項目 | 公開ソースでの値 | R52 での扱い |
|---|---|---|
| 既定の待受ポート | reverse 系 4444(`lib/msf/core/handler/reverse.rb`)、reverse_http 8080、reverse_https 8443 | 4444 だけをブースターに(8080・8443 はよく使われすぎる) |
| Windows 版のステージ(metsrv) | x86 212,502 バイト、x64 269,334 バイト | 200KiB の基準を超える(x86 は余裕が少ない) |
| Linux 版(mettle) | 約1.1MB | 超える |
| Python 版のステージ | meterpreter.py(96,368 バイト)を zlib 圧縮+base64 で送る(手元の計算で約29.6KB)。続いて stdapi(圧縮で約28KB)を自動で読み込む | **200KiB に届かない** → `stage_inline_small`・`stage_small` を追加 |
| PHP 版のステージ | meterpreter.php 87,572 バイト | **届かない** → 同上 |
| 切れたあとの再接続 | 10秒おき(`SessionRetryWait`)、最大1時間(`SessionRetryTotal`) | `beacon` で拾う(模擬ログで high、4444 のとき) |
| ステージャの再試行 | 5秒おき×10回(`StagerRetryWait`・`StagerRetryCount`) | 50秒で終わるので数えない(短すぎる) |
| HTTP(S) 版の問い合わせ | 空振りのたびに待ちを 100ミリ秒ずつ伸ばし、10秒で止める。コマンドが来ると最初に戻る(Python 版 `meterpreter.py`、Windows 版 `server_transport_winhttp.c`) | **最初の15分と操作中は一定間隔にならず `beacon` で拾えなかった** → `beacon_backoff` を追加 |

`beacon_backoff` を足した後、模擬ログでは、放置15分・5分ごとに操作・30秒ごとに操作のどれも拾えました。指数的な再試行(0.1, 0.2, 0.4 … 秒)、
±0.02秒のゆらぎのある一定間隔、ばらばらに伸びる間隔は `beacon_backoff` に数えません。`beacon_backoff` には**秒未満の時刻**が必要です
(Zeek・ミリ秒つきのプロキシログ)。1秒単位のログでは 0.1 秒の伸びが見えません。

## 確度ブースター(それだけでは発火させない)

- **既定の待受ポート 4444**: Metasploit の reverse_tcp 系でよく知られた既定値です。簡単に変えられ、正規に
  4444 を使うソフトもあるので、ブースターだけです。8080・8443 はよく使われすぎるので入れていません。
- **ステージャの取得に典型的なコマンド**(プロセス実行ログ): `certutil -urlcache`、`bitsadmin /transfer`、
  PowerShell のダウンロード(WebClient・Invoke-WebRequest など)、`mshta`/`regsvr32` に URL、`wget`/`curl` で
  `/tmp`・`/dev/shm`・`/var/tmp` に保存、またはシェルへ渡す。スクリプトでは、**コマンドに同じ宛先(IP かホスト名)が
  入っていて**、既定1時間以内のときだけ数えます。

ブースターだけが見えたときは `[R52-booster-only] info` と参考表示し、ヒットに数えません(終了コード0)。
4444 が無いこと、コマンドが無いことは安心材料になりません。

## 誤検知対策(許可リスト)

ビーコンの形は、正規の定期通信でも出ます。**宛先**で除外してください(送信元だけの除外は、そのサーバが乗っ取られた
ときに見えなくなるので勧めません)。

- 監視・EDR エージェント、テレメトリ、ライセンス確認、ヘルスチェック
- OS・パッケージ・コンテナイメージの更新サーバ、バックアップ・同期の宛先

```bash
python3 scripts/meterpreter_c2_check.py --log-path flows.jsonl \
  --allow-dest-host monitoring.example --allow-dest 192.0.2.0/24 --allow-process /opt/datadog-agent/bin/agent
```

ほかに、宛先がプライベート/ループバック/リンクローカルのもの(`--include-private` で含める)と、`src_network_zone` が
server/production/dmz/backend 以外の行(`--any-zone` で含める)は対象外です。ゾーンの欄が無いログ(Zeek など)では全部を
対象にします。

Sigma 側は各イベントルールの `filter_allowlisted_dest` にあるプレースホルダー(`192.0.2.0/24`・`.monitoring.example`)を
自分の宛先に置き換えます。

## ほかのルールとの関係(重ならないように)

- **R1・R4・R31・R33**: 宛先の**種類**(LLM API・チャット・取引所・webhook/OAST)を見る。R52 は宛先の種類によらず、
  **通信の形**を見ます。
- **R37**: PHP/Web サーバのプロセスが外へつなぐこと自体を見る(プロセス名が手がかり)。**R38**: ソケットにつながった
  対話シェル。**R39**: Web ルートの不審な .php。R37–R39 はリバースシェル一般の形で、R52 は**多段のステージングと
  定期的な呼び戻し**に絞っています。同じ事件で両方が当たることはあり、R6 で束ねます。
- **R7**(1つの親から多数のツール)、**R8**(Web ルートの実行ファイル)、**R40/R41**(権限昇格)は見るログが別です。

## 対応するログ

- JSON Lines(1行1フロー): `ts`、`src_ip`、`dst_ip`、`dst_port`、`dst_host`(任意)、`bytes_in`(送信元が受け取った量)、
  `bytes_out`、`duration`(秒)、`src_network_zone`(任意)、`image`(任意)。Zeek の JSON の欄名(`id.orig_h`・`id.resp_h`・
  `id.resp_p`・`orig_bytes`・`resp_bytes`)もそのまま読みます。
- 同じファイルにプロセス実行の行(`command_line` と `host_ip`)を混ぜると、ブースターに使います。
- Zeek の `conn.log`(タブ区切り、`#fields` 行つき)。`resp_bytes` を受信量として読みます。

フローは接続の**終わり**に記録されるもの(Zeek、ファイアウォールのセッション終了ログ)を前提にしています。
開始時だけ記録するログでは、大きさと長さが分からず、ステージングは拾えません(ビーコンは拾えます)。

## Sigma とスクリプトの違い

[`detections/sigma/r52_meterpreter_c2_staging.yml`](detections/sigma/r52_meterpreter_c2_staging.yml) は14の文書です。

| 文書 | 種類 | 強さ |
|---|---|---|
| `r52_small_egress_flow`・`r52_large_inbound_flow`・`r52_large_inbound_flow_uncommon_port` | 1フローのラベル付け | informational |
| `r52_two_step_staging` | 相関 `temporal_ordered`(小さな→大きな、5分、送信元+宛先IP) | medium |
| `r52_inline_stage_session` | 1フロー | medium |
| `r52_inline_small_stage_session` | 1フロー(24KiB 以上、PHP・Python 版) | medium |
| `r52_beacon_candidate` | 相関 `event_count`(1時間に8回以上) | **low** |
| `r52_beacon_after_staging` | 相関 `temporal`(大きな受信+ビーコン候補、1時間、ポートによらず) | high |
| `r52_default_handler_port` | 1フロー(4444) | informational(ブースター) |
| 2段のステージング+4444 / 1本で居座る+4444 | 相関 `temporal` / 1フロー | high |
| `r52_stager_cradle_process` | プロセス実行(process_creation) | informational(ブースター) |
| ステージャ型のコマンド+ステージング(2本) | 相関 `temporal`(`aliases` で `host_ip` と `src_ip` を結ぶ、1時間) | high |

Sigma にできないことが3つあり、スクリプトだけが持っています。

1. **間隔の規則正しさ**: Sigma の相関は回数を数えるだけです。だから `r52_beacon_candidate` は low にしてあります。
   SIEM で足せるなら、送信元+宛先ごとに前の通信との差を取り(Splunk の `streamstats current=f last(_time)`、Elastic の
   ES|QL や transform)、平均と標準偏差から変動係数 0.25 以下を加えてください。Zeek のログなら RITA のような専用の
   ビーコン分析も使えます。
2. **受信と送信の比**(受信が送信の3倍以上): Sigma は2つの欄を比べられません。
3. **間隔が伸びていく形**(`beacon_backoff`)と、それに重なる小さめのステージ(`stage_small`): Sigma では回数(`r52_beacon_candidate`、low)としてしか見えません。

合成ログでは、この違いがそのまま出ます: 不規則な API 呼び出し(陰性)を Sigma の回数だけの相関は low で拾い、
スクリプトは落とします。受信と送信が同じくらいの長い接続(陰性)を Sigma は medium で拾い、スクリプトは落とします。
HTTPS のビーコンだけの送信元(陽性)は、スクリプトは medium、Sigma は low です。間隔が伸びていく問い合わせ(陽性2組)は、スクリプトは high と medium、Sigma は low です。外部の SSH 先への長い接続(陰性)は、受信と送信の比を見られない Sigma だけが medium で拾います。

プロセス実行ログとの相関は、EDR がホストの IP を入れる欄の名前に合わせて `aliases` を書き換えてください(ECS なら `host.ip`)。

## 検証ゲート

| ゲート | 結果 |
|---|---|
| Gate 0(機械的に反応するか) | Sigma 14文書を pySigma 2.5.0 で読み込めることを確認(`temporal_ordered`、`bytes_in|gte`/`lte`、相関を参照する相関、`aliases` も解釈できた)。 |
| Gate 1(脆弱版/修正版のペア) | 対象外(アプリの脆弱性ではなく、ログの検知ルールのため)。 |
| Gate 2(合成データで陽性/陰性) | 合成ログ3本(陽性 JSON Lines 439行・Zeek conn.log 27フロー、陰性 245行)で、スクリプトが陽性10組(medium 4・high 6)を拾い、陰性(443 の OS 更新・許可した監視エージェントの心拍・不規則な API 呼び出し・利用者ゾーン・5回だけの通信・4444 だけ/コマンドだけ(参考表示)・短時間の大きな取得・社内宛て・許可した宛先・受信と送信が同じくらいの長い接続・2時間ごとのジョブ・指数的な再試行・約50KBの短い取得・外部の SSH 先への長い接続)で該当なしになることを確認。`run_detection_regression.py` に終了コードの検査と出力の検査2件。Sigma 14文書を同じ合成ログに当てた結果(この作業の中で書いた小さな評価器による)は、上の「違い」を除いて送信元ごとにスクリプトと一致し、14文書すべてが少なくとも1回は当たった。既定値は公開ソースと照合した(上の表)。 |
| Gate 3(一次情報で裏取り) | 対象外(特定のキャンペーンや CVE に基づかない、通信の形のヒューリスティック)。 |

限界(Gate 2 を名乗っても隠さないこと):

- **実際の Meterpreter の通信を流しての確認はしていません。** 既定値は公開ソースと配布パッケージのファイルサイズで照合しましたが
  (上の表)、実際に送られる量は版・設定・拡張の読み込みで変わります。閾値は自分の環境で調整してください(`--min-stage-bytes`、
  `--window-seconds`、`--min-beacons`、`--max-cv`、小さめのステージと伸びる幅は JSON の `stage_small_min_bytes_in`・`backoff_*`)。
- 小さめのステージ(24KiB)は、つながり続ける接続か、問い合わせと重なるときだけ数えます。HTTP(S) 版の1回のステージ取得は、
  単独では普通の取得と区別できません。
- 攻撃者は間隔のゆらぎ(ジッター)を大きくしたり、通信を正規のサービス(CDN・クラウド)経由にしたりできます。変動係数
  0.25 を超えるジッターや、1時間より長い間隔は拾いません。正規のサービスを許可リストに入れていると、その経由の通信も
  見えなくなります。
- ステージレスのペイロードは2段の取得がありません(ビーコンと R37/R38 で見る)。
- プロキシが1本の TLS 接続に複数の要求をまとめる(keep-alive)と、ビーコンの回数が少なく見えます。
- Sigma の評価はこの作業の中で書いた小さな評価器によるもので、実際の SIEM のバックエンドへの変換・実行はしていません。
