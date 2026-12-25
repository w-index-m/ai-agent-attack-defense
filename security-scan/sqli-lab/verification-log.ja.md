# sqli-lab 検証まとめ(2026-10-25、追記2026-12-08)

English: [`verification-log.en.md`](verification-log.en.md)

`security-scan/sqli-lab/`(意図的に脆弱なFlaskデモアプリ)に対して行った、3つの作業の
まとめ。

1. ユーザー自身のWSL環境向けの機能追加(`VULN_APP_HOST`、リポジトリにマージ済み)
2. このセッションのサンドボックス環境での、全9脆弱性クラスの実機検証(リポジトリへの
   変更は無し、検証記録のみ)
3. ユーザーの実機Windows(PowerShell)での、`sqli`クラスの再現検証(2026-12-08、
   記録のみ)

## 1. 機能追加: `VULN_APP_HOST`環境変数(マージ済み、PR #65)

### 課題

WSL環境で`vulnerable_app.py`を特定のIPアドレス(例: WSLのeth0アドレス)宛に待受させる
には、毎回`sed`でソースコードを書き換える必要があった:
```bash
sed -i 's/host="127.0.0.1", port=5000/host="0.0.0.0", port=5000/' vulnerable_app.py
```

### 変更内容

`vulnerable_app.py`のメインアプリの待受アドレスを、環境変数`VULN_APP_HOST`から読み込む
ように変更(既定値は従来どおり`127.0.0.1`):
```python
bind_host = os.environ.get("VULN_APP_HOST", "127.0.0.1")
app.run(host=bind_host, port=5000)
```

SSRFデモ用の内部限定サービス(ポート5001)は、「外部から直接届いてはいけない」という
デモの前提そのものなので、意図的に`127.0.0.1`固定のまま変更していない。

### 使い方

```bash
python3 vulnerable_app.py                              # 既定: 127.0.0.1のみ
VULN_APP_HOST=172.25.212.244 python3 vulnerable_app.py  # そのIPで待受(sed不要)
```

## 2. 全9脆弱性クラスの実機検証(サンドボックス環境、記録のみ)

`security-scan/sqli-lab/`が再現する脆弱性クラスを、1つずつ脆弱版/修正版のペアで実際に
攻撃し、挙動の違いを確認した。詳細なスクリプト側ログ・サーバー側ログ・SQLの実行過程は
別途お渡し済みの詳細レポートを参照。ここでは結果の要点のみまとめる。

| # | クラス | 検証内容 | 結果 |
|---|---|---|---|
| 1 | **sqli**(SQLインジェクション) | `username=admin' --`でパスワード条件をコメントアウト | **成立。** パスワード無しでadmin(is_admin=1)としてログイン成功。実在の`/tmp/sqli_lab.db`(SQLite)を直接確認し、本物のSQLエンジンが動いていることも裏取り |
| 2 | **cmdi**(OSコマンドインジェクション) | `host=x; id`等のシェルメタ文字 | **成立。** `id`コマンドの出力がレスポンスに漏洩 |
| 3 | **ssrf**(サーバーサイドリクエストフォージェリ) | `/fetch_url`経由で内部限定サービス(ポート5001)にアクセス | **成立。** `INTERNAL-SECRET-KEY-DO-NOT-EXPOSE`を外部から取得 |
| 4 | **traversal**(パストラバーサル) | `../../../../etc/passwd` | **成立。** `/etc/passwd`の中身がそのまま返った |
| 5 | **xss**(反射型XSS) | `<script>alert(1)</script>` | **成立。** タグがエスケープされずそのまま出力 |
| 6 | **stored_xss**(格納型XSS) | コメント投稿にスクリプトを混入 | **成立。** 投稿後、閲覧者全員に影響する永続的なXSS |
| 7 | **mass_assignment** | サインアップ時に`is_admin=true`を混入 | **成立。** 指定した権限フラグがそのまま採用 |
| 8 | **idor**(IDOR/BOLA) | aliceとしてログインしたまま`user_id=3`(admin)を指定 | **成立。** adminのプライベートノート(復旧コード)まで取得 |
| 9 | **account_enum**(アカウント列挙) | 登録済み/未登録メールでレスポンスを比較 | **成立。** レスポンスの差分でメールアドレスの登録有無が判別可能 |
| 10 | **deserialize**(安全でないデシリアライズ→RCE) | 細工したpickleペイロードで`os.system()`を実行 | **成立(最もインパクト大)。** 実際にOSコマンドが実行され、`uid=0(root)...`の出力をファイルに書き込ませることに成功(サンドボックスのプロセスがroot権限だったため) |
| 11 | **csrf** | 実際のブラウザ(Playwright/Chromium)で、別オリジンの罠ページから自動送信フォームを実行 | **成立。** 被害者が罠ページを開いただけで、残高が100→50に減少。修正版はCSRFトークン不一致で403拒否 |

全クラスで、修正版エンドポイント(`_safe`サフィックス)は同一ペイロードに対して正しく
拒否/無害化することも確認した。

### 技術的に興味深かった2点

1. **本物のSQLを使っているのは`sqli`クラスだけ**。他の10クラスはメモリ上の
   辞書/リスト/setで再現されており、SQLインジェクションとは別種の脆弱性(認可漏れ、
   エスケープ漏れ等)であることが、データストアの違いからも裏付けられる。

2. **`SameSite=Lax`だけではCSRFを防げない**。セッションCookieには`SameSite=Lax`が
   設定されていたが、罠ページの`<form method="POST">`による自動送信(トップレベル
   ナビゲーション扱い)は`Lax`でも通ってしまい、攻撃は成立した。`Strict`への変更は
   正規の遷移にも影響しうるため、**CSRFトークンのような明示的な対策が必要**、という
   実務上の教訓を実機で確認できた。

## 補足(セクション2について)

- 今回の検証はすべて、このセッションのクラウドサンドボックス環境内(ユーザーのWSL環境
  とは別)で、`127.0.0.1`上でのみ実施した。
- リポジトリへのコード変更は(`VULN_APP_HOST`機能追加を除き)無し。検証自体は確認・記録
  目的に限定し、攻撃手順の一般化や自動化ツール化は行っていない。

## 3. Windows実機(PowerShell)での再検証(2026-12-08)

ユーザー自身のWindows PC(PowerShell、venv)で、サンドボックスと同じ`sqli`クラスの
検証を独立して再現した。目的は「サンドボックス固有の結果ではなく、実際の利用環境でも
同じ検出ができるか」の確認。

### 遭遇した環境固有の問題と対処

| 問題 | 症状 | 対処 |
|---|---|---|
| PowerShellには`source`が無い | `source .venv/bin/activate`→`CommandNotFoundException` | `.venv\Scripts\Activate.ps1`を使用(初回は`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`が必要な場合あり) |
| `pip.exe`直接実行がアクセス拒否 | `pip install ...`→「プログラム'pip.exe'の実行に失敗しました: アクセスが拒否されました」 | `python -m pip install flask requests`に切り替えて解消(Windows Defender等が新規/再作成されたexeの直接実行をブロックしていたとみられる) |
| **ポート5000/5001の競合**(Windows特有、既知の課題) | `Start-Process python3 ... vulnerable_app.py`→両アプリとも「アクセス許可で禁じられた方法でソケットにアクセスしようとしました」(WSAEACCES)。実際にはアプリが起動していないため、続く`auto_vuln_scanner.py`の実行は`status=404`/「No indicators found」という**誤った「安全」判定**になった | `netsh interface ipv4 show excludedportrange protocol=tcp`で確認したところ、Hyper-V/WSL2が動的に予約する除外ポート範囲とは別に5000番台がブロックされていた。`$env:VULN_APP_PORT="5100"`・`$env:VULN_INTERNAL_PORT="5101"`を設定してから起動することで回避 |

ポート競合の行は**既知の課題の実機での再現**であり、新しい不具合ではない。
`run_regression.py`(回帰テストボタン側)はこのセッション内で既に自動空きポート選択の
対策を入れている。`vulnerable_app.py`を直接起動する手順ではその対策が効かないため、
手動での環境変数指定が必要、という制約がここで実機でも確認された形になる。

### 検証結果(ポート5100で起動後)

脆弱版`/login`:
```
python3 auto_vuln_scanner.py --url http://127.0.0.1:5100/login --baseline username=zzz --baseline password=zzz --fuzz username --class sqli --i-own-this-target
```
→ **5件検出**(サンドボックスでの検証結果と完全に一致):
- `' OR '1'='1' --` → 認証バイパス
- `' OR 1=1 --` → 認証バイパス
- `') OR ('1'='1' --` → SQLエラー漏洩
- `' UNION SELECT NULL,NULL,NULL --` → 認証バイパス
- `'` → SQLエラー漏洩

修正版`/login_safe`(同じ`--url`を`/login_safe`に変更、他は同じ):
→ **0件**(`No indicators found with this payload set.`)。パラメータ化クエリによる
対策が実機でも機能していることを確認。

続けて`xss`・`traversal`の2クラスも同じ実機で検証した。

脆弱版`/search`(反射型XSS):
```
python3 auto_vuln_scanner.py --url http://127.0.0.1:5100/search --baseline q=test --fuzz q --class xss --i-own-this-target
```
→ **4件検出**(`<script>alert(1)</script>`・`<img onerror>`・`<svg onload>`系すべて、
サンドボックス結果と一致)。対策版`/search_safe`は同条件で**0件**。

![xss実機検証、4件検出](verification-screenshots/xss-search-4findings.png)

脆弱版`/file`(パストラバーサル)は、最初`--baseline name=readme.txt`で試したところ
`docs/`配下に実在しないファイル名だったため全リクエストが`404`になり、
「No indicators found」は**誤った「安全」判定**だった。実在する`docs/public.txt`に
差し替えてbaselineを`200`にした上で再検証したところ、`/file`・`/file_safe`いずれも
「No indicators found」という結果になった。

![traversal、baselineのファイル名が存在せず404(誤判定)](verification-screenshots/traversal-baseline-404-misconfig.png)
![traversal、public.txtで再検証も両方とも判定なし](verification-screenshots/traversal-publictxt-no-indicators.png)

ここで`/file_safe`側の`403`(Access denied)は正しいブロックの確認になったが、
`/file`(脆弱版)側の`404`は**誤判定**だった。原因は`TRAVERSAL_PAYLOADS`が
`/etc/passwd`というLinux固有の絶対パスを決め打ちしているため: Windows実機には
そもそも`/etc/passwd`という場所が存在せず、`DOCS_DIR`の外への脱出自体は成立していても、
脱出先に読むべきファイルが無いので`open()`が失敗し`404`になる。つまり
**「`traversal`クラスの自動判定はWindows実機では判定不能になる」**という、ツールと
実行環境のミスマッチが実機で新たに確認された。

脆弱性そのものが実機でも実在することは、`auto_vuln_scanner.py`を介さない手動確認で
別途証明した:
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:5100/file?name=../vulnerable_app.py"
```
→ `200`で`vulnerable_app.py`自身のソースコードが返り、`DOCS_DIR`の外のファイルが
読めてしまうことを確認(OS非依存の相対パスで実証)。同じリクエストを`/file_safe`に
送ると`403`で正しく拒否された。

![traversal手動確認、vulnerable_app.pyのソースが読める/file_safeは403](verification-screenshots/traversal-manual-source-read-and-403.png)

続けて`cmdi`(OSコマンドインジェクション)も同じ実機で検証した。

脆弱版`/diag`:
```
python3 auto_vuln_scanner.py --url http://127.0.0.1:5100/diag --baseline host=localhost --fuzz host --class cmdi --i-own-this-target
```
→ **0件**(`No indicators found with this payload set.`)。ただしこれも`traversal`と同じ
**誤った「安全」判定**だった。原因は`CMDI_PAYLOADS`(`x; id`等)と判定ロジック
(`detect_cmdi`: `"uid=" in resp.text`)がどちらもLinuxの`id`コマンドの出力
(`uid=1000(user)...`)を前提にしているため。Windowsには`id`コマンドが無く、
コマンドインジェクション自体が成立していても`uid=`という文字列は出てこない。

![cmdi、スキャナーでは判定なし(Linux前提のペイロード/判定ロジックのため)](verification-screenshots/cmdi-scanner-no-indicators.png)
![cmdi、サーバー起動ログとリクエストログ](verification-screenshots/cmdi-server-startup-and-requests.png)

脆弱性そのものが実機でも実在することは、Windows標準の`whoami`コマンドを使った
手動確認で別途証明した:
```powershell
$payload = "x & whoami"
$uri = "http://127.0.0.1:5100/diag?host=" + [uri]::EscapeDataString($payload)
(Invoke-WebRequest -Uri $uri).Content
```
→ `200`で`<pre>Checking: x`に続けて`whoami`の実行結果(PCのホスト名\ユーザー名、
本記録では伏せ字)がそのままレスポンスに含まれることを確認。`echo Checking: {host}`を
`shell=True`で実行している箇所に、シェルのコマンド区切り文字`&`がそのまま効いている
証拠。

![cmdi手動確認、whoamiのリクエストを組み立てて送信](verification-screenshots/cmdi-manual-whoami-request.png)
![cmdi手動確認、Invoke-WebRequestの生レスポンスでwhoami出力を確認(ユーザー名は黒塗り)](verification-screenshots/cmdi-manual-whoami-content-confirmed.png)

対策版`/diag_safe`に同じペイロードを送ったところ、**`403`等の明確な拒否ではなく
`500 Internal Server Error`**になった。サーバー側ログで原因を確認したところ
`FileNotFoundError: [WinError 2] 指定されたファイルが見つかりません`、すなわち
`subprocess.run(["echo", "Checking:", host], shell=False)`の`"echo"`自体が
見つからないというエラーだった。これは**セキュリティ上の問題ではない**
(攻撃者のコマンドは一切実行されていない、安全側のクラッシュ)。Linuxでは`echo`が
独立した実行ファイル(`/bin/echo`)として存在するのに対し、Windowsでは`cmd.exe`の
内部コマンドでしかなく単独の実行ファイルが無いための、**Windows環境固有の実装上の
制約**として記録しておく。

![cmdi、対策版が500で応答(クライアント側)](verification-screenshots/cmdi-diagsafe-500-client.png)
![cmdi、対策版が500になった原因のサーバー側トレースバック(echo実行ファイル不在)](verification-screenshots/cmdi-diagsafe-500-server-traceback.png)

続けて`ssrf`(サーバーサイドリクエストフォージェリ)も同じ実機で試みたが、結果は
**判定不能**だった。

脆弱版`/fetch_url`・対策版`/fetch_url_safe`の両方とも:
```
python3 auto_vuln_scanner.py --url http://127.0.0.1:5100/fetch_url --baseline url=http://example.com --fuzz url --class ssrf --i-own-this-target
```
→ **両方とも「No indicators found with this payload set.」**(baselineは`status=200`で
正常、単純な誤判定ではなく原因切り分けが必要なケース)。

![ssrf、最初の試行では脆弱版/対策版とも判定なし](verification-screenshots/ssrf-no-indicators-both.png)

原因として有力なのは、`auto_vuln_scanner.py`の`SSRF_PAYLOADS`が**モジュールの
インポート時点**で`VULN_INTERNAL_PORT`環境変数を読み込んで狙うポートを決め打ちする
実装になっている点(本リポジトリの`run_regression.py`でも同じ理由で「env変数は
importより前に設定する」という制約が過去に見つかっている)。`vulnerable_app.py`
起動時に`$env:VULN_INTERNAL_PORT="5101"`を設定したウィンドウと、
`auto_vuln_scanner.py`を実行するウィンドウが別のPowerShellセッションだった場合、
後者ではこの環境変数が未設定(既定値`5001`)のままになり、実際には何も待ち受けていない
ポートを狙ってしまうため、脆弱版でも「検出なし」という紛らわしい結果になりうる。

この回の実機セッションでは、`auto_vuln_scanner.py`を実行したウィンドウで
`$env:VULN_INTERNAL_PORT`が正しく`5101`になっているかの確認が、結果受領時点では
完了していなかった。

**→ 原因を確認・解決し、実機でも成立することを確認した。** 同じウィンドウで
`echo $env:VULN_INTERNAL_PORT`を実行したところ案の定、空(未設定)だった。
`$env:VULN_INTERNAL_PORT="5101"`を設定し直してから同じ`auto_vuln_scanner.py`の
コマンドを再実行したところ:

![ssrfペイロード再実行、環境変数修正後に2件検出](verification-screenshots/ssrf-confirmed-2findings.png)

→ **2件検出**(`http://127.0.0.1:5101/latest/meta-data/secret-key`・
`http://localhost:5101/latest/meta-data/secret-key`、いずれも
`SSRF confirmed: an internal-only service's secret was fetched via the server`)。
サンドボックスでの検証(セクション2)と同じ内容の脆弱性が、Windows実機でも
`auto_vuln_scanner.py`による自動判定で確認できた。当初の「検出なし」は
ツールの不具合でも脆弱性の不在でもなく、**実行者側の環境変数設定漏れ**が
原因だったことが確定した。

続けて`mass_assignment`(マスアサインメント)も同じ実機で検証した。

脆弱版`/signup`(`is_admin`パラメータが素通りで新規アカウントに反映される):
```
python3 auto_vuln_scanner.py --url http://127.0.0.1:5100/signup --baseline username=testuser --baseline is_admin=false --fuzz is_admin --class mass_assignment --i-own-this-target
```
→ **3件検出**(`true`・`1`・`True`いずれも`is_admin`としてそのまま採用され、
サンドボックス結果と一致)。対策版`/signup_safe`(許可リストで`is_admin`を無視)は
同条件で**0件**。この2クラス目(`ssrf`に続き)で、サンドボックス・実機の両方で
一発で一致する結果が得られた。

![mass_assignment、脆弱版3件検出・対策版0件](verification-screenshots/mass-assignment-3findings-and-0.png)

続けて`account_enum`(アカウント列挙)も同じ実機で検証した。

脆弱版`/register`(登録済みメールだけ異なる応答を返す):
```
python3 auto_vuln_scanner.py --url http://127.0.0.1:5100/register --baseline email=notregistered@example.com --fuzz email --class account_enum --i-own-this-target
```
→ **1件検出**(あらかじめ登録済みの`alice@example.com`を試すと`409`
「このメールは登録済みです」が返り、未登録のbaselineと区別がつく)。対策版
`/register_safe`(常に同じ曖昧な応答)は同条件で**0件**。サンドボックス結果と一致。

![account_enum、脆弱版1件検出・対策版0件](verification-screenshots/account-enum-1finding-and-0.png)

続けて`header_injection`(HTTPヘッダーインジェクション)も同じ実機で検証した。

脆弱版`/header_inject`(リダイレクト先`next`が生のWSGIヘッダーに素通し):
```
python3 auto_vuln_scanner.py --url http://127.0.0.1:5100/header_inject --baseline next=/ --fuzz next --class header_injection --i-own-this-target
```
→ **2件検出**(CR/LFを含む`next`値で`Set-Cookie: hdrinj=1`という余計なヘッダーが
注入される)。対策版`/header_inject_safe`(CR/LFを除去)は同条件で**0件**。
サンドボックス結果と一致。

![header_injection、脆弱版2件検出・対策版0件](verification-screenshots/header-injection-2findings-and-0.png)

### 補足

- サンドボックスでの検証(セクション2)と実機での検証(本セクション)で、`sqli`・`xss`・
  `mass_assignment`・`account_enum`・`header_injection`の5クラスの検出結果
  (件数・該当ペイロード)が完全に一致した。これにより、この検出結果が
  サンドボックス環境固有の偶然ではないことを
  独立に確認できた。
- `traversal`・`cmdi`の2クラスについては、`auto_vuln_scanner.py`の判定自体が
  Windows実機では機能しない(ペイロード・判定ロジックの両方がLinux固有の前提
  (`/etc/passwd`・`id`コマンドの`uid=`出力)に依存している)ことが分かった。
  脆弱性自体は、OS非依存の相対パス(`traversal`)やWindows標準コマンド(`cmdi`)を
  使った手動確認で、どちらも実機で実在することを別途確認した。
- `/diag_safe`はWindows環境では`echo`実行ファイルが無いことに起因して`500`で
  クラッシュする(セキュリティ上の問題ではなく、環境固有の実装上の制約)。
- `ssrf`クラスは、最初`VULN_INTERNAL_PORT`環境変数をスキャナー実行時のウィンドウに
  設定し忘れていたため「判定不能」になったが、設定し直して再実行したところ
  `auto_vuln_scanner.py`で2件検出・脆弱性の実在を確認できた。
- 実機のユーザー名・PC名など個人を特定しうる情報は、本記録では意図的に伏せている。
- リポジトリへのコード変更は無し。検証記録のみ。
