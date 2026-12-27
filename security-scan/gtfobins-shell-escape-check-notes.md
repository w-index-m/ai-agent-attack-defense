# gtfobins_shell_escape_check: プロセス実行ログからR41を確認するツール

## 経緯

[GTFOBins](https://gtfobins.org/) は、Unix に最初から入っている正規のバイナリ(find・vim・less・awk・
gdb・nmap・tar など)を使って、制限シェルを抜けたり、権限を上げたり、シェルを開いたりする
「living off the land」の手口を、バイナリごと・機能ごと(Shell・Reverse shell・File read/write・
SUID・Sudo・Capabilities など)にまとめた一覧。攻撃者や AI ペンテストエージェントは、R40 の列挙
(`sudo -l`・SUID の探索・`getcap`)で「使えそうなバイナリ」を見つけたあと、この一覧の手口でシェルを取る。

既存のルールには、この「実際にシェルを取る実行」を正面から見るものが無かった:

| ルール | 見ているもの | R41 との関係 |
|---|---|---|
| R7 | 既知の攻撃ツール(nmap・sqlmap 等)の起動の多さ | GTFOBins の手口は普通のコマンドを1回使うだけなので、R7 には出ない |
| R8(起動側) | Web サーバ(nginx・php-fpm・java 等)がシェルを起動 | 親が Web サーバに限られる。R41 は親が「普段シェルを開かない正規ツール」 |
| R21 | 説明のつかない root(UID 0)への遷移=**結果** | R41 は、その遷移を起こす**手口の1つ**を、どのバイナリで起きたかまで含めて見る |
| R40 | 昇格の**前**の下調べ(列挙のバースト) | R41 はその**次**の段階。同じホストで R40 → R41 と続けば強いシグナル |

同じ日に並行して、PHP リバースシェル系の検知(R37–R39 の予定。「ソケットにつながった対話シェル」を
含む)が作られている。あちらは**ネットワーク**(シェルの入出力がソケット)を、R41 は**親子関係**
(どのバイナリがシェルを開いたか)を見るので、重ならない。

そこで R41(`security-scan/detections/sigma/r41_gtfobins_shell_escape.yml`)を追加し、
`scripts/gtfobins_shell_escape_check.py` は同じ判定をそのまま実行する版。特定キャンペーンに
基づかない汎用ヒューリスティック(R35・R40 と同じ位置づけ)。

> 番号について: R37–R39 は PHP リバースシェル系の並行作業用に空いており、R40 は既にマージ済み
> (権限昇格の列挙)のため、R41 とした。

## 考え方(図)

```
 ふつうの使い方                          GTFOBins 型(R41 が見る形)
 ──────────────                          ─────────────────────────
 vim ──> sh -c "make"      (コマンド)    vim ──> sh -c /bin/sh   (空のシェル)
 find ─> sh ./rotate.sh    (スクリプト)  find ─> /bin/sh         (空のシェル)
 gdb ──> sh -c "exec ./a"  (起動用)      awk ──> sh -c "exec sh -i 0<&2 1>&2"

                         確度を上げる文脈
 sudo ──> vim ──> sh            … sudo 経由(T1548.003)                 → high
 [SUID] env ──> sh -p           … 実効UIDだけ0、または親に SUID/SGID  → high
 [cap_setuid] python ──> bash   … 親に危険な capabilities(T1548.001)   → high
 rbash ──> less ──> sh          … 制限シェルからの脱出(文脈として表示)   → medium
```

1回のイベントで判定する(R40 のような集計は要らない)。条件は3つ:

1. **親**が、GTFOBins で Shell または Reverse shell の機能があると載っているバイナリ
2. **子**が、シェル(sh・bash・dash・zsh・ksh・mksh・ash・csh・tcsh・fish)。親がシェル自身のものは対象外
3. その子シェルが**空**(コマンドもスクリプトも渡されていない)。正規のツールがシェルを使うときは、
   ほぼ必ず `sh -c "<コマンド>"` の形でコマンドを渡す。空のシェルは「人がそこで操作する」ためのもの

### 「空のシェル」の判定

| 判定 | コマンドラインの例 |
|---|---|
| 空(数える) | `/bin/sh`・`bash -p`・`sh -i`・`sh -`・`-bash`・`bash --login`・`sh -c /bin/sh`・`sh -c "exec bash -i 0<&1"` |
| 空でない(数えない) | `sh -c make`・`bash ./job.sh`・`sh -c "exec ./prog"`(gdb がプログラムを起動する形)・`sh -c "sh;id"`・`sh -e` |

`-c` の中身は、`exec`・`;`・リダイレクト(`0<&2`・`1>&2` 等)・`-i`/`-p` を取り除いて、シェルの名前が
1つだけ残る場合に「空」とみなす。Sigma 側は同じ判定を `CommandLine|re` の正規表現で書いており、
上の18通りでスクリプトと Sigma の正規表現の結果が一致することを確かめた。

## 対象のバイナリ(全部は入れない)

一覧は `security-scan/gtfobins-shell-binaries.json` に1か所で持ち、スクリプトはこれを読む。Sigma の
一覧はこのファイルから作っており、`tools/check_consistency.py` がずれを CI で検出する。

| 区分 | 数 | 例 | 報告する条件 |
|---|---|---|---|
| core | 59 | find・vim/vi/nvim/rvim・ex・ed・less・more・man・awk/gawk/mawk/nawk・gdb・nmap・tar・zip・sed・socat・strace・ltrace・ssh/scp/sftp/ftp・sqlite3/mysql/psql・nano・journalctl 等 | 権限の文脈が無くても報告(medium) |
| context_only | 74 | env・nohup・timeout・nice・taskset・xargs・watch・tmux・screen・script・expect・python/perl/ruby/php/node/lua・make/gcc/cmake・git・npm/pip/cargo・apt/dpkg/rpm・docker/podman/kubectl・emacs 等 | sudo/SUID/capabilities の文脈がある時だけ(high) |

context_only に回したのは、**普段から正規に空のシェルを開く**もの: ラッパー(`nohup bash`・
`timeout 10 bash`)、端末多重化(tmux・screen は新しい窓ごとに空のシェルを開く)、インタプリタ
(`poetry shell` 等は python から空のシェルを開く)、ビルド/パッケージ/構成管理。これらは権限の
文脈が付いた時(例: `sudo env /bin/sh`・SUID 付きの python)にだけ意味を持つ。

出典と確認の範囲: GTFOBins の一覧ページ(Shell・Reverse shell の列)と、s 以降の各バイナリのページ
(sed・socat・sqlite3・ssh・strace・tar・taskset・timeout・tmux・unshare・vi・vim・watch・xargs・
zip・stdbuf・sftp・time)で、Shell 機能と文脈(Unprivileged/Sudo/SUID)の記載を 2026-12-27 に確認した。
`api.json` は全体が長く、このサンドボックスの取得では途中(pdb 付近)までしか読めなかったため、
一覧ページと個別ページで補った。`python3` は GTFOBins の `python` の項に当たる実際のコマンド名として
足している。

## 文脈(確度を上げる条件)

| 文脈 | 判定 | MITRE |
|---|---|---|
| sudo 経由 | シェルの祖父母、またはそれより上の祖先が sudo・doas・pkexec・run0 | T1548.003 |
| SUID/SGID 経由 | 親バイナリに SUID/SGID が付いている(`parent_setuid`/`parent_setgid`)、親の実効UIDと実UIDが違う、またはシェルの実効UIDが0で実UIDが0でない(`sh -p` で SUID の権限を持ち越した形) | T1548.001 |
| capabilities 経由 | 親バイナリに cap_setuid・cap_setgid・cap_dac_override・cap_dac_read_search・cap_sys_admin・cap_sys_ptrace・cap_fowner・cap_chown のどれか | T1548.001 |
| 制限シェルからの脱出 | 祖先に rbash・rksh・rzsh・lshell、または `bash -r` | (確度は medium のまま、文脈として表示) |

シェルの起動そのものは T1059.004(Unix Shell)。

祖先は、ログに `ancestors`(近い順の配列)や `grandparent_image` があればそれを使い、無ければ同じ
ログの中の `pid`/`parent_process_id` をたどって補う。Sigma は祖父母(`GrandparentImage`)だけを見る
ので、sudo がもっと上にいる場合はスクリプトだけが拾う。

## 閾値と許可リスト

| 指定 | 意味 |
|---|---|
| `--min-level high` | sudo/SUID/capabilities の文脈があるものだけ報告(開発者の多い環境向け) |
| `--allow-parent vim` | 親バイナリ名で除外(繰り返し可。`vim.basic` のような版や種類つきの名前も元の名前で扱う) |
| `--allow-user alice` | ユーザー名で除外(繰り返し可) |
| `--allowlist-file F` | 1行1件で `parent:vim` / `user:alice`(`#` 以降はコメント) |
| `--binaries F` | 親バイナリ一覧の JSON を、自分の環境向けに差し替える |

終了コード: 0=該当なし、1=該当あり、2=読み取り失敗。

## 誤検知になりやすいもの

- **開発者が自分の vim から `:sh`、less から `!` で、わざと空のシェルを開く**。権限の文脈が無いので
  medium にとどまる。`--allow-user` で除外するか、`--min-level high` で文脈付きだけにする。
  合成ログの陰性側にはこの操作(user=devuser)を入れてあり、除外しないとヒットすることも確認している。
- **管理者が `sudo vim` から習慣で `:sh` を使う**。シェルは本物なので high で出る。その管理者が
  もともと root のシェルを許されているなら、ユーザー単位で除外する。むしろ、特定のツールだけを
  許したつもりの sudoers(`sudo vim` を許す等)は、そのツール経由で root のシェルを開けてしまうので、
  `sudoedit` や `NOEXEC` に置き換えるのが本来の直し方。
- gdb でシェル自体をデバッグする(`gdb bash`)。
- ベンダーの SUID ヘルパーが正規に空のシェルを開く(まれ。なぜ SUID が付いているのかを先に確かめる)。

## フィールドの対応

| スクリプトのキー | Sigma のフィールド | 取り方の例 |
|---|---|---|
| `image` / `command_line` | `Image` / `CommandLine` | auditd EXECVE、Sysmon for Linux の ProcessCreate |
| `parent_image` | `ParentImage` | 同上 |
| `grandparent_image` / `ancestors` | `GrandparentImage` | auditd は ppid で突き合わせ、Elastic は `process.parent.parent`、Falco は `proc.aname[2]` |
| `uid` / `euid` | `RealUserId` / `EffectiveUserId` | auditd の uid / euid |
| `parent_setuid` / `parent_setgid` / `parent_caps` | `ParentFileSetuid` / `ParentFileSetgid` / `ParentFileCapabilities` | 収集時の stat と getcap、または自ホストで `find -perm -4000`・`getcap -r` を実行して作った一覧で付け足す |

Sigma の `GrandparentImage` と `ParentFile*` は、どの製品にも標準で入っているフィールドではない。
使う前に、自分のログの名前に合わせること。

## 確認したこと(2026-12-27、このサンドボックス内)

到達ゲートは **Gate 2**(合成ログでの検証のみ。実機の auditd/Sysmon ログでの裏取りは未実施)。
特定のキャンペーンに基づかない汎用ヒューリスティックのため、R35・R40 と同じく Gate 3 の対象にはしていない。

- **Gate 0(条件が機械的に反応するか)**: Sigma ルール(3文書: base・sudo・SUID/capabilities)を pySigma で
  読み込めることを確認(構文エラーなし、`id` は UUID 形式)。さらに、pySigma が解釈した3文書の条件を
  合成ログの全23イベントに当て、スクリプトの判定(`classify()` の確度)と**全件一致(不一致0件)**する
  ことを確かめた。「空のシェル」の正規表現は、上の表の18通りのコマンドラインでスクリプトと一致。
  `tools/check_consistency.py` に、Sigma の一覧と JSON の一覧のずれを検出する項目(7)を足し、
  わざと1つ消すと失敗することも確かめた。
- **Gate 1(陽性/陰性の対で確かめたか)**: `security-scan/detection-fixtures/gtfobins_shell_escape_check/` に
  - `positive.jsonl`: sudo → find → `/bin/sh`(pid をたどって sudo を見つける)、SUID の env → `sh -p`、
    cap_setuid 付きの python3.11 → bash、rbash → less → `sh -c /bin/sh`、awk → `sh -c "exec sh -i ..."`、
    sudo → vim.basic → `bash -i`(祖父母のフィールド)→ 検知(high 4件・medium 2件)
  - `negative.jsonl`: vim → `sh -c make`、find → スクリプト、sudo → apt-get → フック、timeout → スクリプト、
    nohup → bash、tmux → zsh、python3 → bash(権限の文脈なし)、sshd → bash、sudo → bash(管理者の
    root シェル)、bash → sh、gdb → `sh -c "exec ./a.out"`、git → `sh -c "git diff | less"`、
    開発者の vim → `sh -c /bin/sh`(`--allow-user devuser` で除外)→ 検知なし
  を置き、`scripts/run_detection_regression.py` に組み込んだ(陽性で終了コード1、陰性で0、
  陽性の出力に4つの文脈と high/medium が表示されること)。
- **Gate 2(このサンドボックスでの合成データ再現)**: 上の回帰テストを実行し、全件パス。

### 未実施

- 実機の auditd/Sysmon for Linux のログでの裏取り(実際の手口を自分のラボで起こし、ログを取って当てる)。
- Datadog・Elastic・Falco 版(Falco は `proc.aname` と `user.loginuid` で同じ条件を自然に書けるので、次の候補)。
- README の R1–R36 全体図・一覧(`docs/detection-rules/`)への追記。R37–R40 と合わせて、まとめて更新する想定。
