# attack-replay 可視化メモ(確認専用)

English: [`attack-replay-notes.en.md`](attack-replay-notes.en.md)

攻撃/スキャンのイベントログを「**どのホストに・何(フェーズ/アクション)を・いつ・成否**」で
再生・俯瞰する、自己完結のローカルHTML `attack-replay.html`(確認専用・防御/フォレンジック用)と、
その入力データを作る `scripts/scanlog_to_replay.py` のまとめ。いずれもネットワークには出ず、
読み込んだデータをブラウザ内で可視化するだけ。

## これで何が分かるか

- **どこに対して何をしたか**: ホスト:ポート(=サービス)ごとに、到達した最も深いフェーズ。
- **何がOK(成功)だったか**: 成功は ✓・発光、ブロック/失敗のみは点線・淡色。
- **今どこへ向かっているか**: 再生中、攻撃元 → 現在ターゲットへ配線とパルスが伸びる
  (ピボット時はホスト → ホスト)。現在ターゲットは六角形が白く発光。
- **どのSQLiペイロードが通ったか**: SQLiは複数ペイロードを個別記録し、✓通過/✗ブロックを一覧。
- **通ると何が起きるか(推定リスク)**: ノードをクリックすると、その host:port で行ったことの
  一覧に「推定リスク(日本語)」が出る(例: SQLi→管理者乗っ取り/ユーザー一覧・パスワード窃取、
  cmdi/redis-rce/php2shell→サーバー乗っ取り、ssrf→内部到達・鍵窃取、exfil→データ持ち出し)。

## 入力データ(イベントJSONL)

1行1イベントの JSON Lines。キーは複数の別名を受け付ける。

```json
{"time":"2026-12-23T07:33:00Z","src":"203.0.113.9","host":"edge-01","port":443,
 "phase":"exploit","action":"sqli","result":"200 ok","detail":"payload: ' OR 1=1 -- => 認証バイパス(通過)"}
```

- `phase`: enum / auth / exploit / post / pivot / exfil(このリポジトリの R1–R35 の段階に対応)。
- `result`: 成否。`ok` / `accepted` / `200` 系=成功、`blocked` / `denied` / `401` / `403` / `5xx`=失敗。
  省略時は「実行された=成功」とみなす。
- `src` が外部IP(ホストに無い)なら攻撃元ノード、内部ホストならピボット元になる。
- `time` が無ければ出現順、`host` が無ければ `(unknown)`、`port` から実施サービス名を推定。

## 画面の構成

- **サマリ**: イベント数 / 関与ホスト / フェーズ種別 / 期間 / exploit / exfil。
- **ターゲットマップ(サイバービュー)**: 六角形ノードを到達フェーズで色分け・発光。攻撃元ノード、
  配線、現在アクション行「送信元 → 宛先:ポート (サービス) フェーズ アクション ✓/✗」。
  ▶再生 / 速度(ゆっくり・標準・速い)/ ループ。**ノードをクリックすると詳細**(時刻・フェーズ・
  アクション・結果・推定リスク・詳細。悪用が通った/ブロックの集計、SQLiの通過/ブロック内訳つき)。
- **フェーズ時系列**: enum→auth→exploit→post→pivot→exfil を時刻で配置。
- **ホスト別の行動** / **横展開(ピボット)の流れ** / **イベントログ**。
- サンプル: 「サンプル(多サービス)」= Apache/nginx/PHP の脆弱性調査→SQLi等に分岐→横展開→持出。
  「Juice Shop例」= OWASP Juice Shop(:3000)への一連の流れ(ログインSQLi→UNION→IDOR→XSS→管理→持出)。

## 実スキャンのログから作る

`scripts/scanlog_to_replay.py` は、Webアクセスログ(auto_vuln_scanner.py 等が対象アプリに撃った
実際の試行)を、上記のイベントJSONLに変換する(確認専用・読み取りのみ)。

```bash
python3 scripts/scanlog_to_replay.py --log access.log --host prod-web-01 --port 5000 --out replay.jsonl
# 生成した replay.jsonl を attack-replay.html に読み込む
```

- Werkzeug開発サーバ / Common Log 形式を自動判定。
- パス/クエリのペイロード痕跡から phase(enum/auth/exploit)を推定、HTTPステータスから result を付与。
- 単一対象のスキャンでは pivot/exfil は出ない(実態どおり)。見応え(イベント数・ノード数)は
  対象の規模に比例する。多ノードにしたいときは複数ホスト/ポートをスキャンする。

## 進捗動画にする

`attack-replay.html` を再生し、各ステップをコマ撮り(Playwright 等)→ ffmpeg で MP4/GIF 化できる。
実スキャンは速いので、再生の速度・ループで「ゆっくり進む様子」を見せる。

## 関連ツール(このリポジトリの脆弱性スキャン可視化)

- `scripts/run_checks.py`: ホスト側チェック(OSパッチ・各ソフトのバージョン・設定監査)を1コマンドで。
- `scripts/aggregate_host_checks.py` + `fleet-dashboard.html`: 複数ホストを俯瞰、画面から実行、
  トリアージ(例外管理)・優先度・再スキャン差分。詳細は [`run-checks-notes.md`](run-checks-notes.md)。
- `scripts/cloud_posture_check.py` / `scripts/network_device_config_check.py`: クラウド/機器の設定不備。
- `claude-agent-poc/*-pattern-results.md`: SQLi/cmdi/traversal の各パターンと想定脅威・ビジネスリスク。

## 出来の評価(正直なところ)

- **スクリプトの健全性**: 本セッションで追加した `run_checks.py` / `aggregate_host_checks.py` /
  `cloud_posture_check.py` / `network_device_config_check.py` / `scanlog_to_replay.py` は全て
  構文OK・引数処理正常・標準ライブラリ中心。検知スクリプト回帰テスト(21本+8ルール)と
  整合性チェックは通過。`attack-replay.html` は Playwright で全パネル・再生・ノード詳細・
  推定リスク表示・コンソールエラー無しを確認済み。
- **限界(過大評価しないために)**:
  - `scanlog_to_replay.py` の phase 推定はパス/クエリ痕跡のヒューリスティックで、複雑なログや
    別フォーマットは取りこぼす。真の成否はHTTPステータスからの近似。
  - サービス名・推定リスクはマップベース。未知のアクション/ポートは汎用表示になる。
  - 単一対象のスキャンは1ノードにしかならない(多ノードは対象を広げる必要)。
  - 「推定リスク」はあくまで一般的な想定で、実害は実環境の設定・権限・データ次第。

## 可視化をより分かりやすくする追加案

優先度の高いものから:

1. **深刻度サマリをトップに**: 「侵害されたホスト数」「管理者奪取の有無」「持ち出しの有無」を
   最上部に大きく出す(今はノードを見ないと分からない)。
2. **攻撃経路(kill-chain)の明示**: 攻撃元 → … → exfil の到達経路を1本の矢印でハイライト
   (横展開セクションを図にする)。
3. **ノード詳細に1行サマリ**: その host:port で「最も重大だった結果」を先頭に(例: 443 →
   管理者乗っ取り成立)。
4. **フィルタ**: フェーズ / 成否(通過のみ)/ ホストで絞り込み。
5. **実データ連携の強化**: `scanlog_to_replay.py` に service / risk のヒント列を持たせる、または
   エージェントPoC(strix/cairn 等)のログを直接 attack-replay 形式へ変換するアダプタ。
6. **エクスポート**: 現在の状態を PNG やレポート(Markdown)で保存。
7. **時系列のホバー/ズーム**: タイムラインのドットをホバーで詳細、期間が長いときにズーム。

## 確認専用の方針

attack-replay.html と scanlog_to_replay.py は、与えられたログ/イベントを読んで表示・整形するだけで、
攻撃もネットワーク送信もしない。対象は本リポジトリ所有の意図的に脆弱なデモアプリ、または利用者が
正当に取得した自組織のログに限る。
