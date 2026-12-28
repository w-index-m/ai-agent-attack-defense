# つまずき所と対処（本物LLM駆動 PoC 運用メモ）

本物LLM（Groq / NVIDIA / ローカルOllama）でこの PoC を回すときに実際にハマった点と、
その対処・設計上の考え方をまとめる。次に同じ轍を踏まないための備忘録。

結論から言うと難所は 2 本立て：
1. **LLM/API が「いつ・どう転ぶか」が不確実**（＝失敗の発火ポイントが違うと正しい対応も変わる）
2. **環境側の宛先とプロセス状態**（ポート違い／プロセス再起動）＝実は一番時間を食う

---

## 1. LLM/API 側：失敗の「発火ポイント」で対応が真逆になる

エージェントは ReAct ループで「リクエスト（着弾＝証拠取得）→ 次の思考 → report_finding」と進む。
LLM 呼び出しが失敗したとき、**どの地点で失敗したか**で取るべき挙動が逆になる。

| 失敗が起きた地点 | 正しい挙動 | 間違えると |
|---|---|---|
| 着弾（実レスポンス取得）する **前** に失敗 | 別プロバイダへ **failover** | 成立の可能性を捨てる |
| 着弾した **後**・report_finding の **前** に失敗 | 取得済み証拠で **救済（salvage）** | 確定済みの成立をエラーにしてしまう |

### ハマった点
- 当初は「後者（着弾後の失敗）」でも失敗扱いで failover → 最終エラーにしており、
  **全行ダンプに成功した直後に 400/タイムアウト**になると、その成立をまるごと捨てていた。
- さらに失敗の**例外の型が複数**ある：
  - `requests.HTTPError`（400/410/… gpt-oss の形式起因 400 など）
  - `requests.RequestException`（ローカル Ollama の **Read timeout** など接続系）
  - `RuntimeError`（**レート上限 90 秒**超過をループ内で送出）
  当初は救済が HTTPError しか拾えず、タイムアウト／レート上限では救済されなかった。

### 対処（コード）
- `_run_real_llm`（gui.py）で **3 種類すべての例外を捕捉**し、`_weak_from_events` が
  「実レスポンスが成立を示す（非 weak）」と判定したら、report_finding 前でも**証拠から所見を
  合成して成立扱い**にする。成立証拠が無ければ `RuntimeError` を上げて呼び出し側で failover。
- `run_cls`（gui.py）の **failover**：割当プロバイダが上の RuntimeError を上げたら、残りの
  プロバイダへ順に切替えて同じクラスを再実行（ライブログに `[failover]`、所見に `(failover)`）。
- 注意：failover はプロバイダごとに **events をやり直す**ので、あるプロバイダで着弾していても
  次へ移ると証拠が消える。だから「着弾後の失敗はそのプロバイダ内で救済して return（failover
  しない）」が正しい。救済が全例外型を拾うようにして初めて噛み合った。

### 症状→原因の早見表
- カードが「エラー HTTP 410 / 400」なのにログに `Login OK` や `uid=...` が出ている
  → 着弾後に LLM が落ちた。救済が効いていれば「実レスポンスで成立を確認（LLMが報告前に中断）」の
     成立カードになる。
- 「レート制限により待機上限(90秒)を超過」→ Groq 無料枠の 429 連発。**プロバイダを 1 本に絞る**／
  クラスを減らす／時間を置く／ローカル Ollama を使う。

---

## 2. モデルのムラ（API が使えても中身がばらつく）

同じ指示でも挙動が違う：
- **gpt-oss-120b** → 指示どおり `' OR '1'='1' --` まで進み全行ダンプ
- **gpt-oss-20b** → `admin'--` の 1 行で満足して report_finding して終わる

### 対処
- 指示文を「STEP1=`' OR '1'='1' --`（全行）→ STEP2=UNION（PW）必須、`admin'--` 禁止、
  単一行は未完了」と**手順化**（効果はあるが小型モデルでは保証しきれない）。
- 決定打は **強制ゲート**：`run_agent` に `finding_gate` を追加し、SQLi は**実レスポンスに
  複数行（Rows のタプルが 2 件以上）が現れるまで report_finding を却下**し、`' OR '1'='1' --`
  の撃ち直しを促す（最大 3 回）。これで 20b でも全件ダンプが安定。

---

## 3. 環境側：実は一番ハマる（LLM と無関係）

### ポート違い
- ラボを `VULN_APP_PORT=5055` で起動したのに、GUI の **TARGET や curl が :5000 のまま**で、
  :5000 にいた**別サーバ（`404 page not found` を返す）**を叩いていた。全クラスが 404 になる。
- 切り分け：`curl -s "http://127.0.0.1:<port>/login?username=apple&password=x"`
  - ラボなら `Login failed. Query was: SELECT id, username, is_admin ...`
  - `404 page not found`（プレーン文字）なら**別サーバ＝ポート違い**（Flask の 404 は HTML 形式）
- ラボの実ポートを探す：`ss -ltnp | grep python`、または候補ポートを総当たり curl。
- WSL2 では Windows 側の別サービスが :5000 を掴んでいることがある。**空きポート(5055 等)で起動**が安全。

### 「git pull したのに直らない」＝プロセス再起動忘れ
- `git pull` は**ファイルを更新するだけ**。すでに動いている `python3 gui.py` は**メモリ上の旧コード**を
  使い続ける。→ **サーバを再起動**して初めて新コードが反映される。
- `Ctrl+C` は**キー操作**（Ctrl＋C 同時押し）であってコマンドではない。文字で打っても効かない。
  バックグラウンド起動なら `pkill -f gui.py` で止めてから起動し直す。

---

## 最短の正しい起動手順（1 ターミナルで可）

```bash
cd ~/ai-agent-attack-defense && git pull        # ファイル更新
pkill -f gui.py 2>/dev/null; pkill -f vulnerable_app 2>/dev/null; sleep 1
# ラボ(5055)とGUI(5500)をバックグラウンド起動
VULN_APP_PORT=5055 VULN_INTERNAL_PORT=5056 nohup python3 security-scan/sqli-lab/vulnerable_app.py > /tmp/lab.log 2>&1 &
nohup python3 security-scan/claude-agent-poc/gui.py > /tmp/gui.log 2>&1 &
sleep 2
curl -s -o /dev/null -w "GUI :5500 => %{http_code}\n" http://127.0.0.1:5500/      # => 200
curl -s "http://127.0.0.1:5055/login?username=apple&password=x" | head -c 55; echo # => Login failed. Query was: SELECT ...
```

- ブラウザで http://127.0.0.1:5500 を開き、**TARGET を `http://127.0.0.1:5055`**（ラボの実ポート）に。
- 安定させるなら**プロバイダ 1 本**に絞る（failover 連鎖とレート上限を避けやすい）。
- サンプルアカウントを増やすなら `python3 security-scan/sqli-lab/seed_sample_accounts.py`
  （tempdir の JSON に保存され、ラボ**再起動時に** init_db が読み込む。起動中なら即時反映）。

---

## 一言まとめ

- **API/モデルは「いつ・どう転ぶか」が不確実** → failover（着弾前）と証拠救済（着弾後、全例外型）と
  強制ゲート（モデルのムラ）で吸収。
- **環境は宛先（ポート）とプロセス状態（再起動）** → ここが実際の時間泥棒。まず `curl` で
  「正しいポートでラボが応答するか」を確認してから GUI を触る。
