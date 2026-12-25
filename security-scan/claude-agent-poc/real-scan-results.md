# 実スキャン結果まとめ（auto_vuln_scanner 連携）

GUIの「実スキャン(auto_vuln_scanner / 本物の差分検知)」で、**対象へ実際にペイロードを送り
応答差で検知した**結果の記録。モックLLM型シナリオ（`:5000`ラボ向けの固定台本＝手法デモ）と
違い、こちらは**実アプリに対する本物の確証**になる。

- 検知器: `security-scan/sqli-lab/auto_vuln_scanner.py`（`--stream`でJSON Lines出力）
- スコープ: localhost/RFC1918 のみ（スキャナ側で制限。`--i-own-this-target`は渡さない）
- 結果カードには「想定される影響（成立したら）/ リスク / 結末 / OWASP・CWE」も表示。

---

## ① OWASP Juice Shop — UNIONベースSQLi（実検知）

- **対象**: `http://127.0.0.1:3000/rest/products/search`（Docker: `bkimminich/juice-shop`）
- **クラス**: `sqli_union` / fuzz `q` / baseline `q=apple`
- **コマンド**: `auto_vuln_scanner.py --url http://127.0.0.1:3000/rest/products/search --class sqli_union --stream --fuzz q --baseline q=apple`
- **結果**: **脆弱性あり（実検知）**。`' UNION SELECT NULL--` / `NULL,NULL--` / … と**列数を増やしながら**送信し、
  いずれも **HTTP 200（baselineと同じ）・SQLエラー無し・応答がbaselineと相違** を検知（F-01〜）。
  = `/rest/products/search` が **UNIONベースSQLiを受け付けている**ことの実測シグナル。
- **スキャナの正直な注記**: 各行は `union-columns candidate: ... confirm by hand before trusting`。
  過検知を避けるため「候補」として提示（UNIONの閉じ方・列数は通っている＝**抽出の足場が成立**）。
  NULLの1つを `sql FROM sqlite_master` や実在列に置換すれば**確定**（実データが返る）。

### 想定される影響（＝PoCの「データ全漏洩チェーン」の起点が実アプリで成立）
1. **スキーマ露出**: `UNION SELECT ... FROM sqlite_master` で全テーブル定義を取得。
2. **認証情報の全漏洩**: `Users`テーブルの email + パスワードハッシュ（Juice Shopは弱いMD5）を抽出 → クラック → ログイン。
3. **管理者乗っ取り → 全体掌握**: 管理者資格情報が含まれれば admin で乗っ取り。
4. **顧客データ流出**: 注文・住所等、テーブルにあるものは原理的に全読み取り。
5. **事業インパクト**: 個人情報・認証情報の大量漏洩、なりすまし・連鎖侵害、信用失墜・規制対応。
   DBの権限次第ではデータ改ざん・ファイル読み書き等へ悪化（SQLiteは限定的だが「全読み取り」だけで致命的）。
- **分類**: A03:2021-Injection / CWE-89。**想定結末: データ全漏洩**。

### 対策（受ける側）
- **パラメータ化クエリ（プレースホルダ）** でSQLとデータを分離（根本対策）。
- 入力の型・許可値検証、ORM/クエリビルダの安全な使用、最小権限DBアカウント、エラー非返却、WAFで多層化。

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
