# cms_attack_check: WordPress・Drupal・Joomla・Magento の定番の攻撃と既知の悪用(R42–R48)を確認するツール

English: [`cms-attack-check-notes.en.md`](cms-attack-check-notes.en.md)

Movable Type(R49・R50)は同じスクリプトで見るが、説明は [`movabletype-attack-check-notes.md`](movabletype-attack-check-notes.md) に分けた。

## 経緯

このリポジトリの WordPress 向けの検知は、R13(コアの REST バッチ API を突く wp2shell)と、
R3(`/wp-login.php`・`/wp-admin/` への 401/403/404 の多さ)だけだった。どちらにも出ない定番の攻撃が残っていた:

| 抜けていたもの | なぜ既存のルールに出ないか | 追加したルール |
|---|---|---|
| `xmlrpc.php` へのログイン総当たり | xmlrpc.php はログイン失敗でも **200** を返す。R3 は 401/403/404 しか数えない。さらに `system.multicall` を使うと1回の要求に数百の試行を詰められ、要求の数そのものが少ない | **R42** |
| pingback の悪用(反射型の DDoS) | 攻撃の通信は、無関係な多数の WordPress サイトから来る。どのルールも User-Agent を見ていなかった | **R43** |
| ユーザー名の列挙(`/?author=N`・REST の `/wp/v2/users`) | 応答は 301/200 で、管理画面のパスでもない | **R44** |
| 有名なプラグインの既知の脆弱性 | R13/R18/R19 は個別の1件ずつ。プラグインは無かった | **R45** |
| Drupal・Joomla・Magento の既知の RCE(Drupalgeddon 等) | CMS ごとの専用ルールが無かった(R15 は PHP 本体、R13 は WordPress コア) | **R46**(Drupal)・**R47**(Joomla)・**R48**(Magento) |

番号は、R37–R41 が同じ日に埋まったため R42 から。Drupal・Joomla・Magento は、あとから依頼を受けて CMS ごとに分けた(R46–R48)。すべて特定キャンペーンに基づかない汎用の検知か、
公開済みの CVE のリクエストの形で、**攻撃手順やペイロードは書いていない**(合成ログのペイロード部分は
`REDACTED` などの置き換え)。

## 考え方(図)

```
 攻撃者 / AIペンテストエージェント
   │
   ├─(1) 下調べ:  /?author=1,2,3…  /wp-json/wp/v2/users ───────────────▶ R44 ユーザー列挙
   │                     ↓ ログイン名が分かる
   ├─(2) 総当たり: POST /xmlrpc.php(system.multicall に試行を詰める)────▶ R42(200 なので R3 に出ない)
   │
   ├─(3) 既知の穴: WP のプラグイン ─▶ R45 / Drupal ─▶ R46 / Joomla ─▶ R47 / Magento ─▶ R48
   │               (4つとも1つの一覧 JSON。WordPress コアのバッチ API は R13)
   │
   └─(4) 踏み台:  POST /xmlrpc.php  pingback.ping(source=被害者のURL)
                      │
         あなたの WordPress ──「verifying pingback from <呼んだ人>」──▶ 被害者のサイト
          R43 踏み台側(egress ログ)                                    R43 被害側(アクセスログ)
```

## 各ルール

### R42 xmlrpc.php のログイン総当たり

- **形1(アクセスログで見える)**: 同じ送信元から `POST /xmlrpc.php` が既定 **5分に10件を超える**。medium。
  Sigma は「1件ごとのイベントルール」+「相関ルール(`event_count`、`src_ip` ごと)」の2段で書いた。
- **形2(WAF が本文を記録している時だけ)**: 1回の POST の本文が `system.multicall` で、認証の要るメソッド
  (`wp.getUsersBlogs` 等)を含む。1件で high(この手口は要求の数を減らすのが目的なので、数えても見えない)。
- 誤検知: Jetpack・リモート投稿ツールなど正規の XML-RPC クライアント(`--allow-src` で除外)。
  何も使っていなければ、Web サーバーで `/xmlrpc.php` を止めるのが一番効く(R43 の踏み台役も同時に消える)。

### R43 pingback の悪用

WordPress 3.9 以降、pingback の検証要求は次の User-Agent を持つ(WordPress コアの
[changeset 27878](https://core.trac.wordpress.org/changeset/27878)、`class-wp-xmlrpc-server.php`):

```
WordPress/<版>; <サイトのURL>; verifying pingback from <pingback.ping を呼んだIP>
```

- **被害側(`R43-victim`)**: 同じ URL へ、この User-Agent の要求が既定 **1分に10以上の異なる送信元** から
  届く → high(反射型の L7 DDoS)。1〜数件は、他のブログが記事にリンクした時の正規の動きなので、
  `low`(参考表示)に留める。止める時は WordPress サイト側(=踏み台)ではなく、User-Agent で絞る。
- **踏み台側(`R43-reflector`)**: 自分の WordPress がこの User-Agent の外向き要求を既定 **5分に20件を超えて**
  出す(フォワードプロキシ/egress ログ。JSON Lines では `"direction": "outbound"`)→ high。
- 本文を記録する WAF では、`pingback.ping` の受信も `low` で表示する(正規の pingback でも出るため)。

### R44 ユーザー列挙

- **`/?author=N`**: 同じ送信元が既定 **5分に3種類以上の番号** を要求 → medium。WordPress は
  `/author/<ユーザーのスラッグ>/` にリダイレクトするので、ログイン名の手がかりになる。1件だけは古いリンクのこともある。
- **REST `/wp-json/wp/v2/users`(`?rest_route=/wp/v2/users` も)**: 既定 **5分に5件以上**、または
  **3種類以上の `/users/<id>`** → medium。投稿のあるユーザーは未認証でも一覧に出るのが WordPress の既定の動き
  ([REST API リファレンス](https://developer.wordpress.org/rest-api/reference/users/))。
  ブロックエディタ(ログイン済み)が出す要求には必ず `_locale=user` が付くので、数えない。
  1件だけの取得は `low`(参考表示)。
- Sigma の相関では「3種類以上の ID」の方は表せない(ID を取り出すフィールドが要る)。スクリプトだけが見る。

### R45–R48 CMS ごとの既知の悪用

一覧は [`cms-known-exploit-endpoints.json`](cms-known-exploit-endpoints.json) に1か所で持ち、各項目に `rule`(R45〜R48)を付けて
スクリプトはこれを読む。各項目の文字列と CVE 番号が、対応する Sigma(`r45_wordpress_plugin_known_exploit.yml`・
`r46_drupal_known_exploit.yml`・`r47_joomla_known_exploit.yml`・`r48_magento_known_exploit.yml`)に全部あるかを
`tools/check_consistency.py` が CI で検査する。照合はリクエスト先(パス+クエリ)・本文・User-Agent に、URL デコード前と後の両方で、
大文字小文字を区別せずに当てる。**本文に印が出るものは、WAF やリバースプロキシが本文を記録していないと見えない**(表の「見る所」)。

| ルール | 対象 | CVE | CISA KEV | 見る所 | 見る形 | 確度 | Gate |
|---|---|---|---|---|---|---|---|
| R45 | WordPress File Manager プラグイン | CVE-2020-25213 | 2021-11-03 | URL | `…/wp-file-manager/lib/php/connector.minimal.php` への直接の要求(修正版ではファイル自体が無い) | high | 3 |
| R45 | WordPress Duplicator プラグイン | CVE-2020-11738 | 2021-11-03 | URL | `action=duplicator_download` で `file=` に `../`。正規のダウンロードは数えない | high | 3 |
| R45 | WordPress Bricks Builder テーマ | CVE-2024-25600 | **未登録** | URL | `render_element` の REST ルートへの POST。編集者も使う | medium | 2 |
| R46 | Drupal core(Drupalgeddon2) | CVE-2018-7600 | 2021-11-03(ランサムウェアでの利用あり) | URL・本文 | `#` で始まる Form API のキー(`%23post_render` 等)、`element_parents=account/mail/#value`。正規の AJAX の `element_parents=` は数えない | high | 3 |
| R46 | Drupal core(Drupalgeddon3) | CVE-2018-7602 | 2022-04-13(同上) | URL | `destination=` に二重エンコードの `#` キー(`%2523post_render` 等)。ノード削除の権限が要る | high | 2 |
| R46 | Drupal core(REST/HAL、Drupal 8) | CVE-2019-6340 | 2022-03-25 | 本文 | `?_format=hal_json` で、本文に Guzzle の `FnStream`、または shortcut 型へのリンク。URL だけは正規の REST | high | 3 |
| R46 | Drupal core(インストーラ) | CVE-2026-132165 / CVE-2026-136716 | 2026-11-24 / 11-27 | URL | 既存サイトの `/core/install.php`。GET は下見(medium)、POST は乗っ取りの試み(high) | medium/high | 2 |
| R47 | Joomla core(Web サービス API) | CVE-2023-23752 | 2024-01-08 | URL | `/api/index.php/v1/config/application`・`/v1/users` に `public=true`。200 なら DB のパスワードが漏れた前提で替える | high | 3 |
| R47 | Joomla core(セッション) | CVE-2015-8562 | **未登録**(公開前から悪用) | User-Agent / X-Forwarded-For | PHP のクラス名 `JDatabaseDriverMysqli`、`}__test` | high | 3 |
| R48 | Magento / Adobe Commerce(CosmicSting) | CVE-2024-34102 | 2024-07-17 | 本文 | 送料見積もり(`/guest-carts/…/estimate-shipping-methods`)の本文に `totalsReader`・`collectorList`・`sourceData`。正規の本文は住所だけ | high | 3 |
| R48 | Magento / Adobe Commerce(CosmicSting の後) | CVE-2024-34102 | (同上) | URL | `/V1/cmsBlock` への PUT/POST(盗んだ暗号鍵で作った管理トークンで、CMS ブロックにスキマーを入れる)。管理者・連携ツールも使う | medium | 2 |

- 応答が 2xx なら「コードまで届いた」として要調査、403/404 なら下見か防御済み、とスクリプトが添える(CosmicSting は 404 でも
  env.php が読まれていることがある、と Sansec は書いているので、R48 の high は応答に関わらず調べる)。
- WordPress コアの wp2shell(REST バッチ API)は R13、PHP 本体の PHP2Shell は R15 のままで、ここには入れていない。
- Drupalgeddon2 の印は二重エンコードを1回デコードすると現れるため、スクリプトは Drupalgeddon3 の項目を先に当てて二重に数えない。

## 入れなかったもの(見送り)

| 候補 | 見送った理由 |
|---|---|
| WordPress コア CVE-2026-87902(ページテンプレート解決の RFI、KEV 2026-09-25) | KEV の説明と GitHub のアドバイザリ番号はあるが、アクセスログで見分けられるリクエストの形が一次情報から取れなかった。推測でパターンを作ると誤検知か見逃しになる |
| WordPress コア CVE-2026-119977(更新中のステージングパスの TOCTOU、KEV 2026-11-03) | 「予測できる Web から届くパス」とあるが具体的なパスが一次情報から取れなかった。R8/R39(Web ルートへの .php 書き込み・中身)の方が当たる |
| Drupal core CVE-2026-154269(JSON:API の認可漏れ、KEV 2026-12-17)・CVE-2026-9082(SQLi、KEV 2026-05-22) | 正規の要求と見分ける印が一次情報から取れない |
| Magento CVE-2025-54236(SessionReaper、KEV 2025-10-24) | 悪用は大規模に確認されているが、読めた資料(Sansec・Akamai)にリクエストのパスが無かった。推測のパスで作らない。Web シェルの設置は R8/R39 で見る |
| Magento CVE-2022-24086(テンプレート注入、KEV 2022-02-15)・CVE-2026-75650/71362/48356(2026年の KEV) | 本文のどこにどう出るかを一次情報で確かめられなかった |
| Magento 1 の Shoplift(CVE-2015-1397) | KEV 未登録で、Magento 1 は2020年にサポート終了。管理画面のパスは店ごとに違い、誤検知の割に得るものが少ない |
| Joomla の拡張機能(SP Page Builder・JCE・Balbooa Forms 等、2026年の KEV) | 拡張機能ごとの形が必要で、根拠が薄いまま広げない方針(依頼どおり「無理に広げない」)。Joomla 本体の2件(R47)に絞った |
| Social Warfare(CVE-2019-9978、KEV) | XSS→RCE の古い件で、今の悪用の中心ではない。必要になれば一覧 JSON に1項目足すだけで済む |

## 検証(どこまで確かめたか)

- **Gate 2(合成ログ)**: `security-scan/detection-fixtures/cms_attack_check/` の合成ログで確認。
  - `positive.jsonl`(66行): R42 の形1・形2、R43 の被害側・踏み台側、R44 の2つ、R45–R48 の一覧11項目すべてが期待どおりの確度で出る。
  - `negative.jsonl`(57行): 正規の XML-RPC クライアント3件、正規の pingback 検証2件(`low` のみ)、WordPress 本体の更新確認の
    外向き通信25件、ブロックエディタの `/wp/v2/users`(`_locale=user`)6件、`/?author=1` 1件、Drupal の正規の AJAX・削除後の
    `destination=`・`hal_json` の読み取り、トラバーサルの無い Duplicator、Bricks への GET、トークン付きの Joomla API、Magento の
    正規の送料見積もり(本文は住所だけ)・CMS ブロックの検索(GET)などで、既定(medium 以上)では該当なし。
  - `positive_combined.log`: Apache/Nginx の combined 形式(タイムゾーン付きの時刻・User-Agent)でも R42・R44・R45・R46 が出る。
  - `positive_body.jsonl`: WAF が本文を記録している時の Drupalgeddon2 の印(本文のみ)を拾う。
  - `scripts/run_detection_regression.py` に終了コードの検査1件と、出力の検査3件を追加(全体で 28本・出力検査15件が通過)。
- **Sigma とスクリプトの一致**: pySigma 2.5.0 で7ファイル(イベントルール13・相関ルール5)を読み込み、イベントルールの条件を
  同じ合成ログのイベントに当て、相関(`event_count`/`value_count`、`group-by`、時間幅)を同じ考え方で数えた結果が、
  スクリプトの判定と一致した。違いは1つだけで、R44 の「3種類以上の `/users/<id>`」はスクリプトだけが見る(上に記載)。
  この照合用の小さなスクリプトはリポジトリに入れていない(pySigma が標準ライブラリ外のため)。
- **Gate 3(一次情報)**:
  - R43 の User-Agent は WordPress コアの変更履歴(changeset 27878)で確認。
  - R45 の KEV 登録日は、CISA の KEV カタログ(`cisagov/kev-data`、catalogVersion 2026.12.23)で確認。cisa.gov そのものは
    このサンドボックスから開けないため、CISA 自身が GitHub で配っている同じカタログを読んだ。
  - 各エンドポイントの形は、CVE-2019-6340 は Exploit-DB 46459 の PoC(`?_format=hal_json`・`_links` の shortcut 型・`GuzzleHttp\Psr7\FnStream`)、
    CVE-2015-8562 は発見した Sucuri 自身の記事(User-Agent に `JDatabaseDriverMysqli` を探すよう勧める)と Cloudflare の解説、
    CosmicSting は Splunk の解説(本文の `totalsReader`・`collectorList`・`sourceData` の入れ子)と Sansec の調査(CMS ブロックの書き換え)、
    Duplicator は Tenable の分析と Exploit-DB の Metasploit モジュール(`action=duplicator_download`・
    `file=` のトラバーサル)、File Manager は SonicWall の分析(`lib/php/connector.minimal.php`)、Joomla は SANS ISC の観測
    (`/api/index.php/v1/config/application?public=true`)、Drupalgeddon2 は Unit 42 の分析(`#post_render`・`#lazy_builder` 等)で
    確認。NVD のページはこのサンドボックスから本文を読めなかった。
  - Drupalgeddon3(CVE-2018-7602)は、F5 の解説が「destination に # で始まる配列キー」と書くところまでで、二重エンコードの具体的な
    形は PoC の本文を読ませてもらえず確かめていないため Gate 2。CosmicSting の後の CMS ブロック書き換えは、正規の運用と重なる
    ため Gate 2・medium。
  - Bricks(CVE-2024-25600)は KEV 未登録で、悪用の警告はシンガポール CSA、エンドポイントは Splunk の検知ルール等の二次情報
    のため Gate 2。Drupal インストーラ(CVE-2026-132165/136716)は KEV の説明文だけが根拠で、drupal.org の SA 本文は
    読めていないため Gate 2。
  - R42 の増幅の手口は Cloudflare の解説(2015-10-16)で確認。ログでの見え方(xmlrpc.php が失敗でも 200)は WordPress の
    XML-RPC の動きとしての記述で、実機のログでの裏取りはしていない。
- **限界**: 実機の WordPress / Drupal / Joomla / Magento のログでの裏取りはしていない。本文に印が出るもの(CVE-2019-6340・CosmicSting・
  Drupalgeddon2 の本文版)は、本文を記録する WAF が無い環境では見えない。しきい値は既定値で、サイトの普段の量に合わせて
  調整が要る。

## 使い方

```bash
# Apache/Nginx の combined ログ(形式は自動判定)
python3 scripts/cms_attack_check.py --log-path /var/log/nginx/access.log

# WAF の JSON Lines。正規の XML-RPC クライアントを除外し、high だけ見る
python3 scripts/cms_attack_check.py --log-path waf.jsonl --allow-src 192.0.2.10 --min-level high

# 参考表示(正規でも出るもの)も含めて全部見る
python3 scripts/cms_attack_check.py --log-path access.log --min-level low
```

終了コードは 0=該当なし、1=`--min-level` 以上の該当あり、2=読み取り失敗。ログを読むだけで、ネットワーク通信はしない。

## 出典

- WordPress core changeset 27878(pingback 検証の User-Agent): https://core.trac.wordpress.org/changeset/27878
- Sucuri「WordPress Sites Leveraged in Layer 7 DDoS Campaigns」(2016-02): https://blog.sucuri.net/2016/02/wordpress-sites-leveraged-in-ddos-campaigns.html
- Cloudflare「A look at the new WordPress brute force amplification attack」(2015-10-16): https://blog.cloudflare.com/a-look-at-the-new-wordpress-brute-force-amplification-attack
- WordPress REST API リファレンス(Users): https://developer.wordpress.org/rest-api/reference/users/
- CISA KEV カタログ(GitHub 配布): https://github.com/cisagov/kev-data
- SonicWall(CVE-2020-25213): https://www.sonicwall.com/blog/cve-2020-25213-wordpress-plugin-wp-file-manager-actively-being-exploited-in-the-wild
- Tenable(CVE-2020-11738): https://www.tenable.com/blog/duplicator-wordpress-plugin-vulnerability-exploited-in-the-wild
- Exploit-DB 49288(Duplicator、Metasploit モジュール): https://www.exploit-db.com/exploits/49288
- Unit 42(Drupalgeddon2): https://unit42.paloaltonetworks.com/unit42-exploit-wild-drupalgeddon2-analysis-cve-2018-7600/
- SANS ISC(CVE-2023-23752): https://isc.sans.edu/diary/29614
- Sucuri(CVE-2015-8562): https://blog.sucuri.net/2015/12/remote-command-execution-vulnerability-in-joomla.html
- Cloudflare(CVE-2015-8562): https://blog.cloudflare.com/the-joomla-unserialize-vulnerability
- Exploit-DB 46459(CVE-2019-6340): https://www.exploit-db.com/exploits/46459
- F5(CVE-2018-7602): https://community.f5.com/t/drupal-core-remote-code-execution-cve-2018-7602/66824
- Splunk(CosmicSting): https://www.splunk.com/en_us/blog/security/cosmicsting-a-critical-xxe-vulnerability-in-adobe-commerce-and-magento.html
- Sansec(CosmicSting): https://sansec.io/research/cosmicsting
- Singapore CSA(CVE-2024-25600): https://www.csa.gov.sg/alerts-advisories/alerts/2024/al-2024-021
- Splunk Research(Bricks の検知): https://research.splunk.com/web/56a8771a-3fda-4959-b81d-2f266e2f679f
