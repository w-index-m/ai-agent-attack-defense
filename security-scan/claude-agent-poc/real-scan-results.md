# 実スキャン結果まとめ（auto_vuln_scanner 連携）

GUIの「実スキャン(auto_vuln_scanner / 本物の差分検知)」で、**対象へ実際にペイロードを送り
応答差で検知した**結果の記録。モックLLM型シナリオ（`:5000`ラボ向けの固定台本＝手法デモ）と
違い、こちらは**実アプリに対する本物の確証**になる。

- 検知器: `security-scan/sqli-lab/auto_vuln_scanner.py`（`--stream`でJSON Lines出力）
- スコープ: localhost/RFC1918 のみ（スキャナ側で制限。`--i-own-this-target`は渡さない）
- 結果カードには「想定される影響（成立したら）/ リスク / 結末 / OWASP・CWE」も表示。

---

## ① OWASP Juice Shop 商品検索 — UNION候補は「偽陽性」（手動確認で確定）

**教訓: スキャナの“候補”は手で確認するまで信じない、を地で行った例。**

- **対象**: `http://127.0.0.1:3000/rest/products/search`（Docker: `bkimminich/juice-shop`、現行版）
- **クラス**: `sqli_union` / fuzz `q` / baseline `q=apple`
- **スキャナの出力**: 「脆弱性あり（実検知）」として `' UNION SELECT NULL--` / `NULL,NULL--` …を列数を増やしながら送り、
  F-01〜で `union-columns candidate: ... confirm by hand before trusting` を提示（＝UNIONを足したら応答がbaselineと
  違った、という**候補**。スキャナ自身が「要手動確認」と明記）。
- **手動確認（結論: 偽陽性）**: `q='`（シングルクオート1文字）を送ると、**SQLエラーにならず
  `{"status":"success","data":[]}`（正常・0件）** が返る。生SQLに文字列連結していれば `'` で構文が壊れて500に
  なるはずなので、**この版の商品検索はクオートを安全に扱っている＝従来型UNION SQLiは効かない**。スキャナの“差分”は、
  単に検索語が変わって0件になっただけの偽陽性だった（列数自体は id/name/description/price/deluxePrice/image/
  createdAt/updatedAt/deletedAt の **9列**で合っていた）。
- **意味**: 「候補（candidate）≠ 確証」。実スキャナの正直な注記が正しく、**手動確認で真偽を判定するのが
  セキュリティ検証の肝**、という実演になった。

## ①-b OWASP Juice Shop ログイン — SQLi認証バイパス（**実確証**）

- **対象**: `POST http://127.0.0.1:3000/rest/user/login`
- **ペイロード**: email = `admin@juice-sh.op'--`（password は任意）。内部クエリの `WHERE email = '...'` を閉じ、
  `-- ` で後続の `AND password = ...` を**コメントアウト**。別解 `' OR 1=1--` でも先頭ユーザー（admin）で成立。
- **コマンド**:
  ```bash
  curl -s http://localhost:3000/rest/user/login -H "Content-Type: application/json" \
    -d "{\"email\":\"admin@juice-sh.op'--\",\"password\":\"x\"}" | python3 -m json.tool
  ```
- **結果（確証）**: `authentication.token`（有効なJWT）+ `umail: admin@juice-sh.op` が返る＝
  **パスワード無しで管理者としてログイン成立**（認証バイパス）。両ペイロードとも成功を確認。
- **実データ抽出**: 返ったJWTのペイロード（`token` の2番目のセグメントをbase64デコード）に、
  **管理者レコード（email・パスワードMD5ハッシュ・role=admin 等）**が入っている＝実データが現れた。
  ```bash
  echo "<token>" | cut -d. -f2 | base64 -d | python3 -m json.tool
  ```

### 想定される影響（＝PoCの「データ全漏洩／乗っ取り」が実アプリで現実化）
- **管理者セッションの奪取**: 有効なadmin JWTで、管理機能・全ユーザーの操作が可能に。
- **認証情報の露出**: JWT内に管理者のMD5ハッシュ → クラックで平文化 → 恒久的な乗っ取り・使い回し連鎖。
- **事業インパクト**: 全顧客データへの到達、なりすまし、信用失墜・規制対応（GDPR等）。
- **分類**: A03:2021-Injection / CWE-89。**想定結末: データ全漏洩・管理者乗っ取り**。

### 対策（受ける側）
- **パラメータ化クエリ（プレースホルダ）** でSQLとデータを分離（根本対策）。ログインは特に厳守。
- 入力の型・許可値検証、ORM/クエリビルダの安全な使用、最小権限DBアカウント、エラー非返却、WAFで多層化。
- パスワードは強いハッシュ（bcrypt/argon2）＋ソルト（MD5は不可）。

---

## ② ラボアプリ `:5000` — 反射型XSS（実検知・参考）

- **対象**: `http://127.0.0.1:5000/search` / クラス `xss` / fuzz `q` / baseline `q=apple`
- **結果**: **脆弱性あり（実検知）**。`<script>alert(1)</script>` 等の各ペイロードが
  **無害化されずHTMLに反映**（`reflected: payload echoed back unescaped in HTML body`、F-01〜）。
- **想定結末**: セッション乗っ取り（A03 / CWE-79）。被害者ブラウザで任意JS実行 → Cookie/セッション窃取。

---

## モック vs 実スキャンの使い分け
- **モック型シナリオ（16クラス）**: `:5000`ラボ向けの固定台本。**手法・影響・キルチェーンの説明用デモ**。
- **実スキャン（auto_vuln_scanner）**: 任意の実アプリに実際のペイロードを送って応答差で検知。**実アプリの確証**。
- 両者を1画面で併用でき、「デモで手法を理解 → 実スキャンで本物を確認」という流れが取れる。

## 再現手順
```bash
# Juice Shop を起動（:3000）
docker run -d -p 3000:3000 bkimminich/juice-shop
# GUI を起動（:5500）
python3 security-scan/claude-agent-poc/gui.py
# ブラウザ http://127.0.0.1:5500/ → 「実スキャン」を開く →「Juice Shop例を入れる」→「実スキャン」
```
