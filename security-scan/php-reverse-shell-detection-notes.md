# PHPリバースシェルの痕跡を捉える R37・R38・R39

## 経緯(2026-12-27)

[pentestmonkey/php-reverse-shell](https://github.com/pentestmonkey/php-reverse-shell) を題材に、
「このツールが動いたときに防御側に何が残るか」を検知ルールにしたもの。**検知だけ**で、
リバースシェルそのものや、その使い方は含めない。

元のスクリプトは 2026-12-27 にGitHub上のソースを読んで(WebFetch)、観測点を整理した。
コードは写していない。

| 元ツールの動き(ソースから読み取ったもの) | 防御側に残るもの | 見るルール |
|---|---|---|
| PHPワーカーの中から `fsockopen()` で外へ接続し返す(サンプルの既定ポートは1234、IPはプレースホルダで使う人が書き換える) | Webサーバ/PHPプロセスからの外向きTCP接続 | **R37** |
| `pcntl_fork()` + `posix_setsid()` で裏に回る(使える場合だけ)。**forkするがexecしない** | 接続元・シェルの親のプロセス名が php-fpm/apache2 等のまま残る | R37・R38・R8(spawn) |
| `proc_open()` で `uname -a; w; id; /bin/sh -i` を**パイプ付きで**起動し、PHPがパイプとソケットの間でバイトを中継する | `sh -i` の標準入出力は**ソケットではなくパイプ**。そのパイプの反対側を持つPHPプロセスがソケットを持つ | **R38(パイプ中継型)** |
| `chdir("/")`・`umask(0)`・`set_time_limit(0)` | (プロセスの作業ディレクトリが `/`。今回はルール化していない) | — |
| ファイル自体はWebルートに置かれ、URLで呼ばれる | `.php` の中に、外向きソケット・プロセス起動・シェルのパスが同居する | **R39**(+R8 placement) |

> 重要な発見: よく書かれる「シェルの標準入力がソケットにつながっている」という検知(直結型)だけでは、
> **このツールは見逃す**。`proc_open()` がパイプを使うため。R38 は直結型とパイプ中継型の両方を見る。

## 3本のルール

| ルール | 中身 | Sigma | Datadog | 調べるスクリプト |
|---|---|---|---|---|
| R37 | php-fpm・php・php-cgi・Apache(httpd/apache2)・lighttpd から、プライベートでない宛先の、通常のアプリ用ポート(53/80/443/25/465/587/3306/5432/6379/11211)以外への外向き接続。R29(Java/Tomcatの外向きLDAP/RMI)のPHP版 | `r37_webserver_php_outbound_callback.yml` | ✅ | `scripts/webserver_egress_check.py` |
| R38 | ソケットにつながった対話シェル。直結型(シェルの fd 0/1 が外部へのTCPソケット)と、パイプ中継型(`-i` 付きシェルの fd 0/1 のパイプの、反対側を持つプロセスが外部へのTCPソケットを持つ) | `r38_interactive_shell_stdio_on_socket.yml`(Web/PHP配下の `sh -i` 起動と、元ツールの `uname -a; w; id;` の並びだけ) | ✅ | `scripts/shell_socket_check.py`(JSON Lines のスナップショット、または `--live` で /proc) |
| R39 | Webルート配下の `.php` 系ファイルの中身に、外向きソケットの関数(fsockopen / pfsockopen / stream_socket_client / socket_connect)・プロセス起動の関数(proc_open / popen / exec / shell_exec / system / passthru / pcntl_exec)・シェルのパスか対話フラグ(/bin/sh・/bin/bash・sh -i 等)の3つが揃う。R8(placement)の内容検査による強化 | `r39_webroot_php_socket_exec_content.yml`(Web/PHPプロセス自身による `.php` 書き込みだけ。中身はSigmaで読めない) | ✅ | `scripts/webroot_php_content_check.py`(中身付きのファイルイベント、または `--root` でWebルートを走査) |

### 既存ルールとの関係(重複の確認)

- **R8(spawn)**: 「Webサーバのプロセスがシェルを起動」。このツールでも `php-fpm → sh -c` で発火するはず。
  R38 は「対話シェル」かつ「ソケットにつながっている」に絞った高確度版で、R8(spawn)を置き換えない。
- **R8(placement)**: 「Webルートに実行可能なファイルが書かれた」。CMSの更新でも出る。R39 は中身で絞る。
  Sigma側の R39 は R8-DB と同じ考え方で「書き込み主体がWeb/PHPプロセス自身」に絞った版。
- **R29**: Java/Tomcat の外向き LDAP/RMI。R37 は同じ発想を PHP の Web 層に当てたもの(ポートの考え方は逆で、
  R29 は特定ポート、R37 は通常ポート以外)。
- **R1・R33**: プロキシ経由の外向き通信(LLM API・webhook)。R37 が対象外にしている 80/443 のコールバックは、
  プロキシログがあればこちらで見る範囲に近い。

### R37 のスクリプトと Sigma の違い

- Sigma は `Initiated: 'true'` を条件にしている。スクリプトは `initiated` が**明示的に false の行だけ**除外する
  (このフィールドを持たないログ形式も多いため)。
- プライベート範囲は Sigma の `filter_private` と同じ一覧をスクリプトにも持たせた。Python の `is_private` は
  文書用アドレス(203.0.113.0/24 等)まで含むので使っていない。

## 確認したこと(Gate、2026-12-27、このサンドボックス内)

| ルール | 到達ゲート | 何で確かめたか |
|---|---|---|
| Sigma 3本 | Gate 0 | pySigma で読み込み、エラー0件。Elasticsearch(Lucene)バックエンドへの変換も通ることを確認 |
| R37 | Gate 2(合成のみ) | `detection-fixtures/webserver_egress_check/`。陽性: php-fpm → 外部:1234。陰性: 443のAPI、内部DB/Redis、nginxのproxy_pass、java、受信側(initiated=false)。すべて期待どおり |
| R38 | Gate 2(合成+実プロセス) | 合成: `detection-fixtures/shell_socket_check/`(陽性=元ツールの形のパイプ中継型、直結型。陰性=内部DBへの接続を持つphp-fpmの非対話 `sh -c`、ptyのSSHログイン、パイプのSSH、ソケットなしのtmux、シェルでないpython、HTTPS接続を持つ常駐エージェント配下の `sh -i`)。実プロセス: `php-revshell-trace-lab/live_selftest.py` で、ループバックのソケットとパイプの形だけを作り、`--live` で直結型・パイプ中継型の検出、ソケットを持たない親の `sh -i` の非検出、既定設定(ループバック除外)での非検出を確認 |
| R39 | Gate 2(合成+実ファイル) | 合成: `detection-fixtures/webroot_php_content_check/`。陽性=3つ揃い。陰性=メール送信ライブラリ風(ソケット+プロセス起動のみ→参考表示に留まる)、画像変換の exec だけ、PDOの `->exec`、Webルート外、`.txt`、中身なし。実ファイル: `live_selftest.py` で一時ディレクトリに無害な `.php`(説明文のコメントだけ)を置き `--root` で確認 |

回帰テスト: `python3 -I scripts/run_detection_regression.py` に3本を追加(陽性/陰性の終了コードと、
R38 の `[R38-relay]`・`[R38-direct]` の表示)。

### 途中で見つけて直したこと(記録として残す)

- R38 の最初の版は、パイプ中継型の「中継役」として**祖先プロセス**のソケットも見ていた。
  `live_selftest.py` を実行したところ、このサンドボックスで動いている常駐のエージェント(HTTPSで外とつながった
  プロセス)の配下で起動した `sh -i` を R38 と誤検知した。IDE の AI エージェントや CI ランナーでも同じことが起きる。
  中継役は「同じパイプのもう一方の端を持つプロセス」に限るよう直した(元ツールの形はこれで拾える)。
- 合成の陰性ログで、SSH ログインのシェル(sshd が祖先でソケットを持つ)を誤検知した。端末(pty)につながった
  シェルは対象外にし、sshd・dropbear・mosh-server は中継役に数えないようにした。

## 確認していないこと(限界)

- **本物の PHP リバースシェルは動かしていない**。実プロセスでの確認は、Python が持つループバックのソケットと
  パイプで「形」だけを作ったもの。PHP の `fsockopen()`/`proc_open()` での再現はしていない。
- 実際の auditd・Sysmon for Linux・EDR・osquery が出すログ形式での裏取りは無い(すべて合成)。
  R38 の JSON Lines の形は、/proc と osquery の `process_open_sockets`・`process_open_files` を想定した、
  このリポジトリ独自の形。
- R37 は 80/443 へのコールバックを拾わない(`--all-ports` で拾えるが、正規のAPI呼び出しも出る)。
- R38 の `--live` は、権限の無いプロセスの fd を読めない(root で実行しないと見えないものがある)。
  別のネットワーク名前空間(コンテナ)のソケットは、そのプロセスの `/proc/<pid>/net/tcp` から読むが、
  コンテナの外から見たときの完全さは確かめていない。UDP・UNIX ソケットは見ていない。
- R39 は素の関数名しか見ない。文字列の連結・`base64_decode`・`gzinflate`・可変関数などで難読化されたものは拾わない。
  コメントの中の語も数える(逆に、セキュリティの解説を `.php` で置くと誤検知し得る)。
- 元ツールに固有の文字列(`uname -a; w; id;`)は使う人が簡単に変えられる。R38 の Sigma ではおまけ扱い。
- Gate 3(一次情報で裏取り)の対象ではない。特定の事件ではなく、公開ツールの挙動に基づく汎用の検知のため。

## 使い方

```bash
python3 scripts/webserver_egress_check.py --log-path connections.jsonl --allowlist-suffix api.payment.example
python3 scripts/shell_socket_check.py --live            # このホストの /proc を読むだけ
python3 scripts/webroot_php_content_check.py --root /var/www/html
python3 -I security-scan/php-revshell-trace-lab/live_selftest.py   # 自己確認(手動)
```

終了コードはどれも 0(ヒット無し) / 1(ヒット有り) / 2(読み取り失敗)。
