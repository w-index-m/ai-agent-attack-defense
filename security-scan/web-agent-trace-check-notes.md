# R53–R57: AI エージェント型の攻撃が Web ログに残す5つの痕跡(`web_agent_trace_check.py`)

English: [`web-agent-trace-check-notes.en.md`](web-agent-trace-check-notes.en.md)

自律型ペンテスト AI「ARTEX」を自分のラボ(DVWA・OWASP Juice Shop・VAmPI)に向けて動かした公開の生ログと、
その Splunk 用の SPL([papa-anniekey/artex__x_splunk](https://github.com/papa-anniekey/artex__x_splunk))を読み、
このリポジトリの R1–R52 で拾えていなかった5つの形を、検知ルール R53–R57 として足した。どれも「AI かどうか」ではなく、
Web/WAF/API ゲートウェイのログに残る**挙動**を、1つの送信元ごとに見る。

| ルール | 何を見るか | medium | high |
|---|---|---|---|
| **R53** | 使い捨てアカウントの量産 | 1つの送信元が既定24時間に、合成したような名前のアカウントを3つ以上使う・登録する | そのうち2つ以上をこの送信元が登録した、または強い印のアカウントが3つ以上 |
| **R54** | User-Agent の使い分け | 既定5分に UA が20種類以上、うち10種類以上がその窓で1〜2回しか出ない | UA が50種類以上、または UA に注入の印(Shellshock・JNDI・script・SQLi の時間差型) |
| **R55** | JWT の alg:none 偽造 | 署名なしの JWT(alg が none/None/NONE…)を送った。署名部が空のトークン(署名の剥がし)も | サーバーが受け入れた(2xx/3xx) |
| **R56** | Web の入口での SSRF の試み | Host がループバック・DNS リバインディング用ドメイン。珍しい Host を既定10分に5種類以上(R56-vhost) | Host・絶対形式のリクエスト行・X-Forwarded-Host・パラメータの URL がクラウドのメタデータか OAST |
| **R57** | 注入のあとの 5xx 急増(R57-errspike)と、ログの偽装(R57-logforge) | 既定5分に 5xx が10件以上・うち注入の印のある要求への 5xx が5件以上 / 記録される項目に改行 | 同じころにほかの送信元にも 5xx が3件以上 / 改行のあとに偽のログ行の形、または引用符を閉じて項目を作る形 |

- 印と既定値の一覧: [`web-agent-trace-indicators.json`](web-agent-trace-indicators.json)(唯一の定義。Sigma との一致は `tools/check_consistency.py` の 11 番で確かめる)。R57-errspike の注入の印は R51 の [`web-fuzz-payload-markers.json`](web-fuzz-payload-markers.json) を借りる。
- Sigma: [`detections/sigma/r53_synthetic_account_burst.yml`](detections/sigma/r53_synthetic_account_burst.yml)・[`r54_user_agent_rotation.yml`](detections/sigma/r54_user_agent_rotation.yml)・[`r55_jwt_alg_none.yml`](detections/sigma/r55_jwt_alg_none.yml)・[`r56_host_header_ssrf.yml`](detections/sigma/r56_host_header_ssrf.yml)・[`r57_injection_error_spike_log_forging.yml`](detections/sigma/r57_injection_error_spike_log_forging.yml)。
- スクリプト: [`../scripts/web_agent_trace_check.py`](../scripts/web_agent_trace_check.py)(ログを読むだけ。ネットワーク通信なし)。

## 出典とライセンス

- 着想と検証に使ったのは papa-anniekey/artex__x_splunk。**コードと設定・SPL は MIT License(Copyright (c) 2026 papa-anniekey)、生ログと画像は CC BY-NC 4.0**。
- このリポジトリには**生ログも画像も入れていない**。作業用の別の場所に落として、当たり・外れ・誤検知を数えるためだけに読んだ。合成ログ(`detection-fixtures/web_agent_trace_check/`)はすべて自作で、ARTEX のログの行は1行も写していない。
- SPL はそのまま写していない。R53 の「名前の型」(artex・redteam+時刻・種類+番号)、R54 の `dc(useragent)`、R55 の `jwt_alg`、R56 の vhost のメタデータ・OAST、R57 の 5xx の時系列と `\x0A`・`%0a` の考え方を、このリポジトリのルールの形に組み直した。

## 名前の印(R53)

ARTEX は試験のたびにアカウントを作り、名前に「何の試験か」と「いつ作ったか」を入れる(`ssrf525`・`jwtlab480`・`redteam_ac_1798073711@lab.test`・`rep950+1798297041@…`)。ARTEX の SPL は `^artex|^redteam|@lab\.(local|test)$` で拾うが、2回目の作戦では `@test.lab`・`@test.local`・`@juice.lab.local` に変わり、19個中8個を取りこぼす。R53 はツール名に頼らず、名前の作り方で見る。

- **強い印(1つで数える)**: 攻撃ツール・試験の名札(`artex`・`redteam`・`pentest`…で始まる)、攻撃の種類の名前+数字(`sqli`・`xss`・`ssrf`・`jwt`・`nosql`・`upl`・`massassign`… のあとに数字)、名前の中の UNIX 時刻10桁(**ログの時刻の30日前まで**のものだけ。電話番号の一部などを拾わないため)、登録した名前そのものの注入の印(`<img src=x onerror=…>@lab.test` のような名前で登録した場合)。
- **弱い印(2つそろって数える)**: 本番では使わない予約・内部ドメイン(`.test`・`.example`・`.invalid`・`.localhost`・`.local`・`.lab`・`.internal`・`.lan`・`example.com` など)、短い英字+3桁以上の数字・16進の尻尾(`coupon523`・`rr23463`・`artex-a-bf5b97`)。
- 名前は、認証した利用者の項目(`jwt_user`・`user`・`username`・basic 認証の利用者名)と、登録・ログインの要求の本文(`email`・`username` など)から取る。空白や引用符を含む値(注入やログ偽装の試み)はアカウントとして数えない(R51・R57 の担当)。
- 社内の AD などで本物の利用者が `emp10234@corp.local` のような名前を持つ場合は `--own-domain corp.local` で予約ドメインの判定から外す。

## ARTEX の実ログでの結果(2026-12-28)

ARTEX の公開ログ2つに、既定値のままスクリプトを当てた。**どちらも攻撃はほぼ1つの送信元(10.1.1.105)からで、攻撃でない通信はラボの作者の確認用の58行(作戦1)と0行(作戦2)だけ**。なので「攻撃を拾えるか」は確かめられたが、「本番の普通の利用者を誤って拾わないか」はほとんど確かめられていない。

| ルール | 作戦1(nginx 143,790行、2026-12-08〜24) | 作戦2(nginx 27,788行、2026-12-26〜27) | ARTEX の SPL との比べ |
|---|---|---|---|
| R53 | 10.1.1.105 を high(合成アカウント27個、うち登録26) | 10.1.1.105 を high(26個、うち登録23) | `jwt_user` だけで比べると、作戦1は SPL と同じ25個、作戦2は SPL の11個に対して19個(SPL が落とした8個を拾う)。SPL が拾って R53 が落としたものは0 |
| R54 | 10.1.1.105 を high(5分に UA 905種類) | high(5分に887種類) | SPL 4c(合計50種類超)と同じ送信元。作者の確認スクリプト(16種類)は拾わない |
| R55 | alg:none の要求68件を全件(攻撃者67件、うち受け入れ62件=high。作者の試験1件=medium) | 41件を全件(受け入れ32件=high、`nOnE` も) | SPL 6 は `invalid`(壊れたトークン、作戦1で16件・作戦2で5件)も数えるが、R55 は alg:none ではないので数えない |
| R56 | high 185件(SPL 7 の90件をすべて+10進表記・nip.io 埋め込み・ループバック・パラメータの OAST の96件)。R56-vhost も medium | high 62件(SPL の36件+26件)、R56-vhost medium | SPL が拾って R56 が落としたものは0 |
| R57-errspike | 10.1.1.105 を medium(5分に 5xx 35件、うち印のある要求20件) | medium(5分に130件、うち69件) | high(ほかの送信元にも 5xx)は、攻撃者が1つなので出ない |
| R57-logforge | 10.1.1.105 を medium(改行入り171件)。作者のログ偽装の試験1件を high | medium 35件 | SPL 9・9b の件数をすべて含み、二重エンコード(`%250a`・`%250D`)の2件を足す |

**誤検知として数えたもの**: 作戦1で、Docker のゲートウェイ(172.19.0.1)からの `curl -H 'Host: 127.0.0.1'` の起動確認1件が R56 の medium になった(作者のラボの準備の通信)。作者の確認用アドレス(192.168.3.9)の alg:none の試験と、ログ偽装の試験は、攻撃と同じ形の**本当の試み**なので当たりとして数えた(自社の試験なら `--allow-src` で外す)。

**取りこぼしとして数えたもの**: R53 で `ghost@x.local`・`forged@x.local`(偽造した JWT の利用者名。弱い印が1つだけ)の2つ。それ以外に、ARTEX の SPL が拾って R53–R57 が拾わなかったものは無かった。

時間窓を狭めた場合: R53 を1時間にしても14個(作戦1)・18個(作戦2)、R54 を1分にしても833種類・682種類で、どちらも当たる。

## 確かめていないこと(限界)

- **本番の普通の通信での誤検知**: ARTEX のログには普通の利用者がいない。会社や携帯の NAT の向こうの多数の利用者(R54)、QA チームの試験アカウント(R53)、社内サイトの私用 IP の Host(R56)、障害で出る 5xx(R57)は、合成ログの陰性(`negative.jsonl`)でだけ確かめた。
- **R55 のトークンの自前の復号**: ARTEX のログでは alg:none は nginx が復号した `jwt_alg` の項目にしか出ず、生のトークンの alg:none は無かった。Authorization・Cookie のトークンを復号する経路は合成ログだけで確かめた。
- **R57-errspike の high**: 「ほかの送信元にも 5xx が出る」は ARTEX のログでは起きない(攻撃者が1つ)。合成ログだけ。
- **Sigma**: pySigma 2.5.0 で5ファイル17文書を読み込み、R57 の相関が R51 のルールを名前で参照できることも確かめた。イベント側のルール(R53 の名前・R54 の UA の注入の印・R55・R56 の Host・R57-logforge)の判定は、合成ログ428件と ARTEX の実ログ171,560件で、スクリプトの判定と一致した。違いは、nip.io などにメタデータの IP を埋め込んだ Host(実ログで7件)が Sigma では high と medium の両方に当たることだけ(スクリプトは high だけ)。相関(件数・種類の数・時間)は読み込みだけで、SIEM での動作は確かめていない。Sigma では次のことができず、スクリプトだけで見る: R53 の UNIX 時刻が30日以内か・登録の本文・high、R54 の「1〜2回しか出ない UA」、R55 のトークンの復号と署名部が空のもの、R56 の 8進表記などの読み替え、R57 の「印のある要求そのものへの 5xx が5件以上」と high。
- ARTEX 以外のエージェント(Strix・Cairn など)や、本物のスキャナの最新の既定値での裏取りはしていない。

## 検証ゲート

Gate 2(ARTEX の実ログ2つでの当たり・外れと、自作の合成ログの陽性・陰性を、このセッションで実行して確認)。特定の CVE やキャンペーンに基づく一次情報の裏取りではないので、Gate 3 ではない。

## 他のルールとの関係

- R30(1つのアカウントに多数の送信元 IP)の逆向きが R53。
- R51 は UA を確度ブースターにだけ使う。R54 は UA の切り替えそのものを見る。
- R10(サーバーからメタデータ)・R33(サーバーから OAST)は出口側。R56 は入口側の試みで、届いたかどうかは R10・R33 で見る。
- R57-errspike は R51 の印の一覧を借りる。R51 が「印の数と広がり」、R57 は「それにアプリが 5xx で答えたか」。
- どれも同じ送信元で R3・R7・R51 などと重なりやすい。R6 で1件の事件に束ねる。
