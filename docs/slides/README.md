# docs/slides

このリポジトリのスライド(.pptx)と、その生成スクリプトをここにまとめている(2026-12-19 に `deck/` と `docs/` から移動)。
All slide decks (.pptx) of this repository and their generator scripts live here (moved from `deck/` and `docs/` on 2026-12-19).

## 見た目の基準 / Visual standard (2026-12-20)

すべてのスライド(19本、2026-12-25 に main で増えた6本と分割後の sqli-types-and-techniques も含む)の見た目を、syslog-analyzer の使い方スライド(`w-index-m/syslog-analyzer` の
`docs/slides/usage-guide.ja.pptx`・`build_usage_guide_deck.js`)にそろえた。内容(文字・数字・表・画像・ノート・枚数)は変えていない。

- `deck_style.py`: 基準の色・書体・見出し帯・フッター・カード・番号丸・矢印(python-pptx 用の共通部品)。
- `restyle_deck.py`: 既存のパワポを基準の見た目にそろえる。`python3 docs/slides/restyle_deck.py 資料.pptx` で上書き。
  何度かけても同じ結果になる。色は役割(塗り・線・文字)ごとに基準のいちばん近い色に、書体はメイリオ(英語版は欧文 Calibri)、
  題名は左上 28pt、上端に琥珀色の帯、下端に資料名とページ番号。題名まわりの飾り・見出し上の小さなラベル(フッターへ移す)・
  右上の資料名・元のフッターは外す。10x5.625 in の資料は 13.333x7.5 in に拡大する。1枚目は表紙として濃い青緑の背景。
- 生成スクリプトのある資料(`build_deck*.js`・`build_ai_era_attack_defense*.js`)は、そのスクリプトで作ったあとに
  `restyle_deck.py` をかける。
- 出力の確認(`restyle_deck.py` が毎回行う): 図形の大きさにマイナスが無いこと、zip は `[Content_Types].xml` が先頭・
  フォルダの項目なし・deflate。
- アイコンや図の画像(PNG)は元の色のまま。グラフ(2本)は色だけ置き換えている。

English: all decks now follow the look of syslog-analyzer's usage-guide deck. `restyle_deck.py` re-applies that look to
any existing deck (idempotent; content unchanged), using the shared parts in `deck_style.py`. For decks with a
generator script, run the generator first, then `restyle_deck.py`.

## `detection-rules-overview.pptx` / `detection-rules-overview_EN.pptx` 「検知ルール R1–R36 の全体像」 (2026-12-27)

検知ルール36本を、攻撃の段階とログ源で7つに分けた一覧スライド(各12枚、日英)。このリポジトリは何か・
AI攻撃エージェントの「2つの型」(自作PoC / HexStrike)・全体図・グループごとの表・確かさの見方・どこから読むか。
`build_detection_rules_overview_deck.js`(pptxgenjs)で、図・一覧(`docs/detection-rules-overview.{ja,en}.md`)と同じ
`docs/detection-rules/rules.json` から作る。見た目は基準デッキに合わせて生成時に作っているので、`restyle_deck.py` は不要。

```bash
npm i pptxgenjs
node docs/slides/build_detection_rules_overview_deck.js ja docs/slides/detection-rules-overview.pptx
node docs/slides/build_detection_rules_overview_deck.js en docs/slides/detection-rules-overview_EN.pptx
```

English: a 12-slide JP/EN overview of all 36 detection rules, built from the same data as the figure and the Markdown list.

`build_deck.js` (Japanese) and `build_deck_en.js` (English) generate the 37-slide decks with pptxgenjs (`npm i pptxgenjs`).
They load a theme helper from `/mnt/skills/public/pptx/scripts/apply_theme.js`, which exists only in the original authoring environment; to run elsewhere, remove the `applyTheme` import/calls or supply your own. The generated decks are included: `AI_agent_attack_tools_analysis.pptx` (JP) and `AI_agent_attack_tools_analysis_EN.pptx` (EN).

## `sqli-types-and-techniques.pptx`

SQLインジェクションの9分類(認証バイパス・エラーベース・UNIONベース・ブラインド真偽値・ブラインド時間・
セカンドオーダー・スタック済みクエリ・Out-of-band・Inlineクエリ型)と、各手口の入力例・検出の目印、
OWASP Juice Shopでの実機検証までをまとめたスライド(全28枚、目次付き)。
`build_deck.js`では生成していない、別系統の手作りデッキ。

> **2026-12-23 再編**: AIエージェント(Strix/Cairn/METATRON/PentAGI/CyberStrikeAI/AntiFox/VulnClaw/
> ARTEX 他16種)による本SQLiの実機再現・検証スライドは、独立した
> `ai-agents-sqli-testing.pptx`に分離した。本デッキはSQLiの種類・手口とJuice Shop実機検証に専念する。

## `ai-agents-sqli-testing.pptx` 「AIエージェントによるSQLインジェクション実機検証」

OSSのペンテストAIエージェント16種(Strix・Cairn・CAI・hackingBuddyGPT・PentestGPT・METATRON・
HalberdStrike・Shannon・PentAGI・CyberStrikeAI・CyberStrike・AntiFox・VulnClaw・Pentest-Swarm-AI・
T3MP3ST・ARTEX)を、**モックLLM+本物のJuice Shop**でサンドボックス内で実際に動かし、SQLiを再現・
検証した記録(全27枚、目次付き)。各ツールの構成・突破した壁・到達度(◎完走/○部分/△起動不能)を
1ツール=1スライドで整理し、末尾に「検証環境の作り方」「結果の表示と確認方法」を収録。
詳細な検証記録は`security-scan/oss-pentest-agent-*-investigation/verification.ja.md`、手法と検討事項の
集約は`security-scan/oss-pentest-agent-methodology-and-notes.ja.md`を参照。

- 13枚目「JUICE SHOPでの実践」・14枚目(スクリーンショット): OWASP Juice Shop(練習用の公開デモアプリ、
  `docker run -d -p 3000:3000 bkimminich/juice-shop`で自分のPC上に起動)に対し、①認証バイパス・②エラーベースを
  実際に確認した記録(2026-11-27)。③UNIONベースは列数当てに着手した段階で、実機確認は未完了。
- `auto_vuln_scanner.py --class sqli`は、sqli-labの`/login`専用の判定文言(`login ok`等)を前提にしているため、
  Juice Shopではヒットしても「status code changed (200→500)」という汎用判定のみになる(個別の手口の判別は未対応)。
  実際にSQLエラーが漏れていることの確認は、`curl`でレスポンス本文を直接見て行った(`SQLITE_ERROR: incomplete input`)。
- 詳細: `security-scan/sqli-lab-coverage.ja.md`の「8分類との対応」の節。
- 15枚目「モックLLM・実LLMが有効になる場面」: `auto_vuln_scanner.py`の`--llm-payloads`(既存クラスの固定
  ペイロードに、LLMが考えた追加の文字列を足す。判定は既存の決定的なロジックのまま)と`--llm-class`(未定義の
  脆弱性クラスを、ペイロード・判定方法ともLLMに決めさせる。UNREVIEWED)の説明。どちらも既定では無効で、
  `--llm-url`(既定: ローカルのOllama)を指すときだけ有効になる。「モックLLM」は`security-scan/*-local-poc/
  mock_llm_server.py`(固定の台本で応答するOpenAI互換サーバー)を指す場合を指し、本物のLLMに差し替えても
  呼び出し方は同じ。今回のJuice Shopでの実行(13・14枚目)は、どちらのオプションも使っていない。

## `sqli-lab-windows-verification.pptx`

`security-scan/sqli-lab/verification-log.ja.md`の、Windows実機(PowerShell)での
8脆弱性クラス検証結果をまとめたスライド(11枚)。表紙・検証結果サマリー・
脆弱性クラスごとに1枚(脆弱性の内容・どんな場面で使われる機能か・試す価値/学べること・
実機での結果、スクリーンショット付き)・まとめ、の構成。

- 対象クラス: `sqli`・`xss`・`traversal`・`cmdi`・`ssrf`・`mass_assignment`・
  `account_enum`・`header_injection`の8つ。うち5クラスはサンドボックス検証と
  完全一致、残り3クラス(`traversal`・`cmdi`・`ssrf`)は`auto_vuln_scanner.py`の
  ペイロード/判定ロジックがLinux前提・環境変数前提だったことによる一時的な誤判定を、
  手動確認(`whoami`・相対パスでのソース読み取り・環境変数の再設定)で裏取りしている。
- スクリーンショットは`security-scan/sqli-lab/verification-screenshots/`のもので、
  実機のWindowsユーザー名・パスはOCRベースの自動処理で黒塗り済み。
- 生成: `npm i pptxgenjs` のあと `node docs/slides/build_sqli_lab_windows_verification.js`。
  テーマの色は、環境変数`PPTX_APPLY_THEME`にpptxスキルの`apply_theme.js`のパスを渡した
  ときだけ反映される(無ければOffice既定の配色)。

## `ai-pentest-poc-commands.pptx`

Strix・Cairn・CAI・PentestGPT・hackingBuddyGPTの5ツールについて、`security-scan/*-local-poc/`
配下のモックLLM PoCをユーザー自身の手元環境で再現するための、セットアップ・実行コマンドと、
実際に得られた結果(本物のレスポンス)をまとめたスライド(32枚)。表紙の次に目次を置き、
試験報告書の形式に沿って「試験前提(対象・同意・モックLLM・環境の前提)」「試験概要
(ツールとカバレッジ一覧)」「試験手法(共通準備・モックLLMの仕組み・ツールごとの
セットアップ/実行コマンド)」「試験結果(ツールごとのクラス/パターン別の実際の出力)」
の4部構成にまとめている。

- コマンドは各ツールの`*-local-backend-notes.md`の「再現コマンド」節と同一内容。結果の表は、
  このセッション内で実際に各ツールを動かして得た出力、またはStrix/Cairnの既存ノート
  (`strix-local-backend-notes.md`・`cairn-authorized-lab-runbook.md`)に記録済みの実証拠を
  そのまま転記したもので、代表例の捏造ではない。
- Strixは9クラス・Cairnは8クラス×5パターンを1枚の表に収めきれないため、7行を超える結果表は
  自動で「(1/2)」「(2/2)」の2枚に分割している(`resultTableSlide`関数)。
- 生成: `node docs/slides/build_ai_pentest_poc_commands.js`(`pptxgenjs`が必要)。

## `ai-era-attack-defense.pptx`

「AI 時代の攻撃に、企業はどう備えるか」の発表用スライド(22枚、日本語、発表者ノート付き。2026-12-13、2026-12-29 に IPA・OWASP・CISSP との対応と出典一覧を追加)。
防御プレイブックの「民間企業がまず注意すること」7項目(`security-scan/defense-playbook.ja.md`)と、
ポートスキャン検知 R35(`security-scan/detections/sigma/r35_port_scan_burst.yml`)を軸にしている。

- 構成: 背景(何が変わったか・攻撃者が最初に見るもの・防御側から見えるもの・検知ルールの早見表 R1〜R7)7枚 / 7項目 5枚 / R35 3枚 / IPA・OWASP・CISSP との対応 4枚(IPA 10大脅威 2026 と中小企業ガイドライン 第4.0版 / 2位サプライチェーンと SCS評価制度(★3・★4) / OWASP Top 10:2025 と Top 10 for LLM 2025 / 参考: CISSP の8分野) / 最初の1週間(IPA の中小企業実態調査の数字と SECURITY ACTION つき)・まとめ・出典一覧 3枚。
- Markdown 版: `ai-era-attack-defense.md`(日本語)・`ai-era-attack-defense_EN.md`(英語)。スライドと同じ内容・同じ出典。
- 対応づけ(どの項目に当たるか)はこの資料の判断で、IPA・OWASP・ISC2 の公式の対応表ではない。IPA の資料は要約・意訳(各資料を基に作成)。
- 根拠: `security-scan/` の defense-playbook.ja.md、ai-assessment-rules.ja.md、detections/README.md、
  port-scan-burst-check-notes.md、unit42-ai-assisted-intrusion.ja.md、artex-gtig-crosscheck.ja.md、
  gtig-ai-threat-tracker-2026-11-crosscheck.ja.md。レポートの数字はリポジトリでの転記で、独立には確かめていない。
- 14枚目の実行例は、`scripts/port_scan_burst_check.py` を合成ログ(文書用の例示アドレス 203.0.113.50 から59ポート)で
  動かした結果。R35 は実機のファイアウォール/NetFlow のログでは未確認(Gate 2)。
- 生成: `npm i pptxgenjs react react-dom react-icons sharp` のあと `node docs/slides/build_ai_era_attack_defense.js`、
  続けて `python3 docs/slides/fix_font_meiryo.py docs/slides/ai-era-attack-defense.pptx`、`python3 docs/slides/restyle_deck.py docs/slides/ai-era-attack-defense.pptx`。テーマの色は、環境変数
  `PPTX_APPLY_THEME` に pptx スキルの `apply_theme.js` のパスを渡したときだけ反映される(無ければ Office 既定の配色)。
- 英語版: `ai-era-attack-defense_EN.pptx`(同じ22枚、英語の発表者ノート付き。フォントは Calibri)。
  `node docs/slides/build_ai_era_attack_defense_en.js` で生成(Meiryo への置き換えは不要)。13枚目の実行例は、
  ツールの日本語出力を英訳して表示し、そのことをスライド上に注記している。

English: `ai-era-attack-defense_EN.pptx` is the English edition of the same 21-slide talk ("Preparing a company for
attacks in the AI era"), with English speaker notes, generated by `node docs/slides/build_ai_era_attack_defense_en.js` (then `restyle_deck.py`). Slides 15–18 map the seven items to
IPA's 10 Major Threats 2026 (with Japan's SCS supply-chain scheme), OWASP Top 10:2025 / Top 10 for LLM 2025 and the CISSP domains; slide 21 lists all sources.
Markdown editions: `ai-era-attack-defense.md` / `ai-era-attack-defense_EN.md`.
The terminal output on slide 13 is translated from the tool's Japanese output, as noted on the slide.

## `r1-r7-detection-rules_EN.pptx`

`r1-r7-detection-rules.pptx`(R1〜R7+R35 の検知ルール、42枚)の英語版(2026-12-13)。

- 元の日本語版のスライドを、レイアウトはそのままで本文だけ英訳した(生成スクリプトは無し)。フォントは Meiryo を Calibri に置き換え。
- 22枚目の優先度一覧の画像(`ppt/media/image1.png`)は、文字の部分だけ英語に描き直した。
- 英文が長くて枠からはみ出す箇所は、意味を変えない範囲で短くした(題名や一部のカードの文)。
- 28枚目の ATT&CK の説明文にあった `ATT&amp;CK` の表記崩れは、英語版では `ATT&CK` に直している(日本語版はそのまま)。

English: `r1-r7-detection-rules_EN.pptx` is the English edition of the 42-slide R1–R7 (+R35) detection-rules deck.
It keeps the original layout with the text translated, Calibri in place of Meiryo, and an English redraw of the
priority-list image on slide 22. A few titles and card texts were shortened to fit.

## 図解ページ(`docs/r1-r7-detection-rules.html` / `docs/r1-r7-detection-rules_EN.html`)

R1〜R7+R35 の検知ルールを1枚のページにまとめた図解版(2026-12-13)。ルールごとに、何を見て・どの条件で・何を出すかを図で示し、
Sigma などのルール本体へのリンクを付けている。日本語版は `docs/r1-r7-detection-rules.html`、英語版は `docs/r1-r7-detection-rules_EN.html`。
1ファイルで完結する HTML(フォントだけ Google Fonts から読み込む)なので、ダウンロードしてブラウザで開けば見られる。

English: `docs/r1-r7-detection-rules_EN.html` (and the Japanese `docs/r1-r7-detection-rules.html`) is a single-page,
illustrated explainer of the R1–R7 (+R35) rules, with one diagram per rule and links to the rule files. It is a
self-contained HTML file (only the fonts load from Google Fonts); download it and open it in a browser.
図解ページには「到達ゲート」と Gate 0〜3 がそれぞれ何を確かめるかの説明も入っている(`security-scan/verification-gates.md` に基づく)。

## ビジュアルガイド(図解)(`docs/slides/r1-r7-detection-rules-visual-guide*.pptx` / `.md`)

図解ページの内容をスライドと Markdown にしたもの(2026-12-13)。

- `docs/slides/r1-r7-detection-rules-visual-guide.pptx` / `docs/slides/r1-r7-detection-rules-visual-guide_EN.pptx`:20枚。考え方 → 到達ゲート(Gate 0〜3)→ ルールごとの図(R1〜R7・R35)→ 連鎖・予防・バックエンド・ATT&CK・限界・出典の順。
- `docs/r1-r7-detection-rules-visual-guide.md` / `docs/r1-r7-detection-rules-visual-guide_EN.md`:図は Mermaid で書いているので、GitHub 上でそのまま図として表示される。

English: `docs/slides/r1-r7-detection-rules-visual-guide_EN.pptx` (20 slides) and `docs/r1-r7-detection-rules-visual-guide_EN.md`
are the visual guide versions of the illustrated page: the idea, the reach gates (Gate 0–3), one diagram per rule
(R1–R7, R35), then the chain, prevention, backends, ATT&CK, limits and sources. The Markdown draws its diagrams in
Mermaid, so GitHub shows them as diagrams. Japanese editions have the same names without `_EN`.
