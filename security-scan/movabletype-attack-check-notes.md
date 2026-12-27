# Movable Type を狙う既知の悪用(R49・R50)

English: [`movabletype-attack-check-notes.en.md`](movabletype-attack-check-notes.en.md)

確認ツールは WordPress などと同じ [`scripts/cms_attack_check.py`](../scripts/cms_attack_check.py)(R42–R50)。
対象の一覧は [`cms-known-exploit-endpoints.json`](cms-known-exploit-endpoints.json)(`rule` が R49・R50 の項目)。
WordPress・Drupal・Joomla・Magento(R42–R48)は [`cms-attack-check-notes.md`](cms-attack-check-notes.md)。

## 経緯

Movable Type(シックス・アパート)は、日本では自前のサーバーで運用しているサイトが多い Perl 製の CMS。
R42–R48 は海外で多い CMS だけだったので、Movable Type の既知の悪用を足した。番号は、未マージの
PR #370 が R42–R48 を使っているため R49 から。

| ルール | 狙われる場所 | CVE | 悪用 | CISA KEV |
|---|---|---|---|---|
| **R49** | XML-RPC API(`mt-xmlrpc.cgi`) | CVE-2021-20837(中心)、CVE-2022-38078 | 2021-11 から観測(JVN・警察庁・SANS ISC) | 未登録 |
| **R50** | インストールウィザード(`mt-wizard.cgi`) | CVE-2026-125615 | 開発元が観測(2026-12-01 の修正版公開時) | 2026-12-23 登録 |

どちらも**未認証で OS コマンドが動く**。攻撃手順やペイロードは書いていない(合成ログの本文は `REDACTED`)。

## 考え方(図)

```
 攻撃者 / スキャナ
   │
   ├─(1) 探す:  /mt/  /cgi-bin/mt/  /blog/mt/ … の mt-xmlrpc.cgi を次々に要求 ──▶ R49-scan(多くは 404、200 が本物の場所)
   │
   ├─(2) 突く:  POST …/mt-xmlrpc.cgi
   │             ├ 本文に内部関数名 mt.handler_to_coderef(WAF が本文を記録している時だけ見える)──▶ R49 high
   │             └ 本文が見えない(アクセスログだけ)──────────────────────────────▶ R49 medium
   │
   └─(3) 新しい穴: …/mt-wizard.cgi(稼働中のサイトでは使わないファイル)
                 ├ POST ─────────────────────────────────────────────────────▶ R50 high
                 └ GET など(下見。200 ならファイルが残っている)────────────────▶ R50 medium
```

## 各ルール

### R49 XML-RPC API(CVE-2021-20837・CVE-2022-38078)

- **CVE-2021-20837**(JVN#41119755、CVSS 9.8): XML-RPC API の OS コマンド・インジェクション。
  影響は Movable Type 7 r.5004 / 6.8.4 / Premium 1.48 以前(4.0 以降の EOL 版も)。修正版は 7 r.5005 / 6.8.5 / Premium 1.49
  (2021-12-16 に、最初の修正が不十分だったとして対象が広がった)。
  JVN は悪用の観測を記載、警察庁は 2021-11-18 以降、公開ディレクトリに不審なファイルを置く攻撃を観測(同じ注意喚起で
  PowerCMS の XML-RPC API の CVE-2021-20850 も扱っている)。
- SANS ISC が観測した要求は、`mt-xmlrpc.cgi` を5つのディレクトリ(`/mt/`・`/cgi_bin/mt/`・`/cgi/mt/`・`/jp/mt/`・`/blog/mt/`)で
  探し、XML-RPC の methodName に **`mt.handler_to_coderef`** を入れ、base64 の値でコマンドを渡して PHP の裏口を書き出すもの。
- `mt.handler_to_coderef` は Movable Type の**内部関数名**で、公開ソースでは `MT::Component`・`MT::Callback` などの中で使われる
  (GitHub のコード検索で確認)。ブログ編集ソフトが送る公開メソッド(`metaWeblog.*`・`blogger.*`・`mt.getCategoryList` など)ではない。
- **CVE-2022-38078**(JVN#57728859): 同じ XML-RPC API への細工した POST で Perl スクリプトが動く。7 r.5202 / 6.8.6 /
  Premium 1.52 以前、修正版 7 r.5301 / 6.8.7 / Premium 1.53。JVN に悪用の記載は無い。リクエストの印は公開されていないので、
  入口(POST)だけを見る形にまとめた。

| 形 | 見るもの | 確度 |
|---|---|---|
| 本文の印 | `…/mt-xmlrpc.cgi` で、本文(`request_body`)に `mt.handler_to_coderef` | high |
| 入口 | `…/mt-xmlrpc.cgi` への POST(本文なし) | medium |
| 探り(R49-scan) | 同じ送信元が `mt-xmlrpc.cgi` を既定 **10分に3種類以上のディレクトリ** で要求 | medium |

誤検知: XML-RPC で投稿するブログ編集ソフト・連携サービス(`--allow-src` で除外)。何も使っていなければ、JVN の回避策どおり
`mt-xmlrpc.cgi` を削除するか実行権限を外すのが一番効く(PSGI なら `RestrictedPSGIApp xmlrpc`)。

### R50 インストールウィザード(CVE-2026-125615)

- 開発元のお知らせ(2026-12-01): インストールウィザード `mt-wizard.cgi` で、細工した要求により任意のコマンドが動く。
  **攻撃をすでに観測**。CISA KEV には 2026-12-23 に「未認証のリモートの攻撃者が OS コマンドを実行できる」として登録された。
- 影響: 9.3.1 / 9.0.11 / 8.8.7 以前、Premium 9.3.1 / 9.0.11 / 2.19 以前、3.3 以降の EOL 版すべて。
  修正版: 9.3.2 / 9.0.12 / 8.8.8、Premium 9.3.2 / 9.0.12 / 2.20。
- 回避策は `mt-wizard.cgi` の**削除**(12-03 の追記で、実行権限を外すだけでは足りない場合があるとして、削除を勧めている)。
- 開発元は「アクセスログで `mt-wizard.cgi` への不審な要求を調べる」よう案内しているが、**判定の基準(リクエストの印)は出していない**。
  そこで R50 は「稼働中のサイトで、このファイルへの要求があること自体」を見る。ウィザードは最初のインストールの時だけ使い、
  アップグレードは `mt-upgrade.cgi` なので、普段は呼ばれない。

| 形 | 確度 | 応答の読み方 |
|---|---|---|
| `…/mt-wizard.cgi` への POST | high | 200 なら届いている。要調査 |
| それ以外の要求(GET など) | medium | 200 ならファイルが残っている(削除か更新を)、404 なら消えている |

誤検知: 新規インストールの作業中だけ、作業者の送信元(`--allow-src` で除外)。

## 入れなかったもの(見送り)

- **Data API の CVE-2026-144980(KEV 2026-12-23)・CVE-2026-139968**: 開発元は攻撃を観測し、`mt-data-api.cgi` への不審な要求を
  調べるよう案内しているが、どのエンドポイントにどんな要求が来るかを公開していない。Data API は正規のサイトでも普通に呼ばれる
  ので、URL だけでは数えられない。印が公開されたら足す。
- **CVE-2026-154040(SQL)・CVE-2026-150519(パスワード再設定メールへの文字列埋め込み)**: 悪用の記載が無く、リクエストの印も無い。
- **PowerCMS の CVE-2021-20850**: 警察庁が R49 と同じ注意喚起で扱っているが、エンドポイントと印を一次情報で確かめていない。
  PowerCMS が `mt-xmlrpc.cgi` を使っていれば R49 にそのまま出る(未確認)。

## 検証(どこまで確かめたか)

| 項目 | 結果 |
|---|---|
| 一次情報 | R49: JVN#41119755・JVN#57728859、警察庁の注意喚起(2021-12-17)、SANS ISC の観測。R50: 開発元のお知らせ(2026-12-01)、CISA KEV カタログ(cisagov/kev-data の 2026.12.23 版を取得して確認)。CVE-2021-20837・CVE-2022-38078 が KEV に無いことも同じ版で確認 |
| 合成ログ | `security-scan/detection-fixtures/cms_attack_check/positive_movabletype.jsonl`(本文の印・本文の無い POST・5ディレクトリの探り・ウィザードの POST/GET/404)、`positive_movabletype_combined.log`(combined 形式)、`negative.jsonl` に足した13件(管理画面 `mt.cgi`・検索・コメント・Data API・`mt-upgrade.cgi`・ファイル名を含む記事の URL・1件だけの GET・2ディレクトリだけの探り・10分の窓の外に散った探り)。`scripts/run_detection_regression.py` で陽性/陰性とも期待どおり |
| Sigma | pySigma 2.5.0 で r49/r50 の全文書をエラー無く読み込み、Lucene に変換。読み込んだ条件を合成ログの80件に当て、スクリプトの判定(確度)と相関(R49-scan の送信元)が一致(不一致0) |
| 整合 | `tools/check_consistency.py` で、一覧 JSON の文字列と CVE 番号が r49/r50 にすべてあることを確認 |
| ゲート | R49 本文の形・R50 は **Gate 3**(一次情報+合成ログ)。R49 の本文の無い POST と探りは **Gate 2**(悪用の入口として一次情報にあるが、正規の利用と区別できないため) |

**確かめていないこと**: 実機の Movable Type での再現(脆弱な版を立てて攻撃を流すことはしていない)、実際の WAF の本文の記録形式、
PSGI 運用で `XMLRPCScript` を別名にしたサイト。

## 限界

- **本文が見えないと、R49 の high は出ない**。Apache/Nginx のアクセスログは POST の本文を記録しない。本文を見るには、
  本文を記録する WAF(ModSecurity の監査ログなど)かリバースプロキシが要る。その時のフィールド名は `request_body` に合わせる。
- R49 の medium(POST)は正規の XML-RPC 利用と区別できない。XML-RPC を使っていないサイトでは、検知より先にファイルを消す。
- R50 は「ファイルへの要求」を見るだけなので、ファイルを消したサイトでは 404 の下見しか出ない(それで正常)。
- `mt-xmlrpc.cgi`・`mt-wizard.cgi` の名前を変えていると見えない。

## 使い方

```bash
# アクセスログ(combined 形式、自動判定)
python3 scripts/cms_attack_check.py --log-path /var/log/httpd/access_log

# WAF の JSON Lines。XML-RPC で投稿する編集ソフトの送信元を除外
python3 scripts/cms_attack_check.py --log-path waf.jsonl --allow-src 192.0.2.10

# 探りの閾値を変える(既定: 10分に3ディレクトリ)
python3 scripts/cms_attack_check.py --log-path access.log --mt-scan-prefixes 2 --mt-scan-window 1800
```

## 出典

- JVN#41119755(CVE-2021-20837): https://jvn.jp/en/jp/JVN41119755/
- JVN#57728859(CVE-2022-38078): https://jvn.jp/en/jp/JVN57728859/
- 警察庁「Movable Type及びPowerCMSのXMLRPC APIにおける脆弱性を標的とした攻撃の観測について」(2021-12-17): https://www.npa.go.jp/bureau/cyber/koho/detect/20211217.html
- SANS ISC「Scans for Movable Type Vulnerability (CVE-2021-20837)」: https://isc.sans.edu/diary/Scans+for+Movable+Type+Vulnerability+%28CVE-2021-20837%29/28454
- NVD CVE-2021-20837: https://nvd.nist.gov/vuln/detail/CVE-2021-20837
- シックス・アパート(CVE-2026-125615、2026-12-01): https://www.sixapart.jp/movabletype/news/2026/12/01-1100.html
- シックス・アパート(Data API ほか、2026-12-22): https://www.sixapart.jp/movabletype/news/2026/12/22-1100.html
- CISA KEV カタログ(cisagov/kev-data、2026.12.23): https://github.com/cisagov/kev-data
