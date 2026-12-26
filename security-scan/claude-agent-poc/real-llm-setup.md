# 本物のLLM(Groq / ローカルOllama)を繋いで自律化する — セットアップ手順

このPoCのエージェント本体(`agent_core.py`)は **OpenAI互換のチャット補完API** で動く。
モックLLMの代わりに本物のLLMを差すと、**未知の実アプリ(Juice Shop等)にも適応的に**攻められる
(モック台本は`:5000`ラボの固定パス向けなので未知アプリには当たらない)。

共通の指定:
- `--llm-base` … OpenAI互換のベースURL
- `--model` … モデル名
- `--llm-api-key` … ベアラトークン(環境変数 `LLM_API_KEY` / `GROQ_API_KEY` でも可。**チャットに貼らない**)
- `--instruction` … 目標の上書き(省略時は汎用のWeb脆弱性探索)

> 本物LLMは **CLI(`cli.py`)でも GUI(`gui.py`)でも** 使える。GUIは「🧠 本物のLLMで実行
> (Groq / ローカルOllama)」パネルに Base URL・モデル・APIキーを入力して実行する(APIキーは
> URLに出さずPOSTでサーバに渡り、ログにも残らない)。対象は**自分が許可したローカル対象のみ**
> (エージェントは実HTTPを送る)。

### GUIで使う(ブラウザでAPIキー入力)
```bash
python3 security-scan/claude-agent-poc/gui.py   # http://127.0.0.1:5500/
```
ページの「🧠 本物のLLMで実行(Groq / ローカルOllama)」を開き、**Base URL / モデル / APIキー**を入れて
「本物LLMで実行」。`Groq例` / `Ollama例` ボタンで値を自動入力できる。結果はモックと同じサイバービュー
(カード・知識グラフ・未成立判定)で表示される。キーはPOSTで渡り、URL・ログには出ない。

まず対象(例: OWASP Juice Shop)を起動しておく:
```bash
docker run -d -p 3000:3000 bkimminich/juice-shop   # :3000 で待受
```

---

## A. Groq(クラウド・高速・OpenAI互換)

### 1) APIキーを取得
1. https://console.groq.com にアクセスしてサインアップ(無料枠あり)。
2. 左メニュー **API Keys** → **Create API Key** → `gsk_...` をコピー。

### 2) モデルを選ぶ(2026時点の例・名称は変わるので console の Models を確認)
- `llama-3.3-70b-versatile` … **推奨**。ツール呼び出しが安定。
- `llama-3.1-8b-instant` … 速いが小型でtool-callingがやや不安定。

### 3) 実行
```bash
cd ~/ai-agent-attack-defense
export LLM_API_KEY=gsk_xxxxxxxx           # キーは環境変数で(履歴に残したくなければ set +o history 後に)
python3 security-scan/claude-agent-poc/cli.py \
  --target http://127.0.0.1:3000 \
  --llm-base https://api.groq.com/openai/v1 \
  --model llama-3.3-70b-versatile \
  --instruction "Authorized test of this local target. Find auth bypass / SQLi / XSS on its REST API and login."
```

### 4) 注意点
- **無料枠/レート制限**: 429が出たら少し待つ。ターン数が多いと制限に当たりやすい。
- **空スキーマの癖**: Groqは「パラメータ定義が空のツール」を拒否することがある。本PoCのツールは
  パラメータ有りなので通常問題なし(Strix側の対処例は `strix-local-poc/groq-empty-schema.patch`)。
- **キー管理**: `--llm-api-key` 直書きより環境変数推奨。公開リポジトリにコミットしない。

---

## B. ローカル Ollama(オフライン・無料・OpenAI互換)

### 1) インストール(Linux / WSL2)
```bash
curl -fsSL https://ollama.com/install.sh | sh
```

### 2) サーバ起動 + モデル取得
```bash
ollama serve &                      # 既に起動済みなら不要(:11434)
ollama pull qwen2.5-coder:7b        # function calling対応・coder系。約4-5GB
# 代替: ollama pull llama3.1:8b
```

### 3) 実行
```bash
cd ~/ai-agent-attack-defense
python3 security-scan/claude-agent-poc/cli.py \
  --target http://127.0.0.1:3000 \
  --llm-base http://127.0.0.1:11434/v1 \
  --model qwen2.5-coder:7b \
  --instruction "Authorized test of this local target. Probe its login/API for auth bypass and injection."
```
(Ollamaのv1はキー不要。`--llm-api-key`は省略可。)

### 4) 注意点
- **ハードウェア目安**: 7Bで RAM/VRAM 8GB前後。重いなら `llama3.1:8b` や量子化版(`:q4_K_M`)を。
- **tool-calling(function calling)**: 小型モデルは不安定で、`http_request`/`report_finding`を
  正しく呼べないことがある。**7B以上＋coder系/新しめのInstruct**を推奨。呼べないと無限にテキストを
  返して `MAX_TURNS` で終わる。
- **完全オフライン**で動くのが利点(APIキー・課金・外部通信なし)。

---

## 期待する動き・確認
- エージェントが**応答を見て次の一手を変える**(モックの固定台本と違い適応的)。
- 例として Juice Shop なら、ログイン(`/rest/user/login`)への `' OR 1=1--` 系や、検索・API
  パラメータへの注入を**自分で試し**、`report_finding`で証拠付きにまとめる(モデルの実力次第)。
- うまく当たらない場合は `--instruction` で対象のエンドポイント(例: `/rest/user/login` はJSON POST)を
  ヒントとして与えると精度が上がる。

## 使い分け(まとめ)
| | Groq | ローカルOllama |
|---|---|---|
| 速度 | ◎ 非常に速い | △ GPU次第 |
| コスト/キー | 要APIキー(無料枠) | 不要・完全無料 |
| オフライン | × | ◎ |
| ツール呼び出し精度 | ◎(70B級) | 7B以上+coder系推奨 |

**まず手軽さ・精度なら Groq(llama-3.3-70b)**、**オフライン/無料なら Ollama(qwen2.5-coder:7b以上)**。
どちらも `--llm-base` / `--model` / キー を変えるだけで**同じエージェント**が動く。

---

## 実機で分かったこと(モデル選び・落とし穴)

このエージェントが「成立」まで行くかは、**ツール呼び出し(function calling)が正しく出るか**で決まる。
モデルの大きさだけでなく、**実行基盤が `tool_call` をちゃんとパースできるか**が効く。実機検証の結論:

- **Ollama はツール呼び出しのパースが安定**。小さめでも `tool_call: http_request(...)` を実際に出せる
  (例: hermes3:8b は tool_call を出した)。**ローカルで確実に回すなら Ollama 推奨**。
- ただし **小型モデル(1.5B〜8B)は戦略が弱い**:「1回だけ叩いて即 report_finding」など、実際に
  ペイロードを撃つ前に報告してしまい**未成立**になりがち。
  - 対策: 本PoCは **nudge**(ツールを呼ぶまで数回促す)＋ **プロンプト強化**(実ペイロードを撃って
    脆弱性が見える応答を得るまで報告しない)を実装済み。さらに **指示(任意)欄で具体的なヒント**
    (例: `POST /login の username に admin'-- を入れ、'Login OK' が出たら report_finding`)を与えると成立しやすい。
  - **推奨は `qwen2.5:7b` 以上**(ツール呼び出し＋戦略が実用レベル)。
- **Groq** は `openai/gpt-oss-20b` などツール呼び出しが安定した生成モデルを選ぶ(whisper/guard/tts等は不可)。
  **429(レート制限)** に注意(無料枠・大型モデルで出やすい。軽い生成モデル＋少し待つ)。
- (参考) `llama-cpp-python` の `chatml-function-calling` は Qwen の tool_call を**テキスト化**してしまい
  構造化されないことがある。`functionary` ハンドラは新しい `transformers` と非互換な場合がある。
  → **ローカルは Ollama が無難**。

### まとめ: 成立させるための要点
1. **TARGET を正しく**(対象アプリが起動しているポートに。例: ラボは `http://127.0.0.1:5055`)。
2. **ツール呼び出しが効くモデル**(Ollama の `qwen2.5:7b`+ / Groq の `gpt-oss-20b` 等)。
3. **指示欄に具体的なヒント**。
4. 成立/未成立は**対象の実レスポンス**で判定される(誠実性ガード)。未成立でも「どこで止まったか」が分かる。
