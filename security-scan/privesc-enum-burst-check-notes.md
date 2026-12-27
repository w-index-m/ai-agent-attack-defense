# privesc_enum_burst_check: プロセス実行ログからR40を確認するツール

## 経緯

侵入後、攻撃者(やAIペンテストエージェント)はシェルを得たホストで、まず「何で権限を上げられるか」を
一気に調べる。PEASS-ng の `linpeas.sh`(LinEnum・linux-smart-enumeration なども同じ形)がその代表で、
SUID/SGIDの探索、`sudo -l`、`getcap`、`/etc/shadow` の読み取り、cron・タイマーの一覧、認証情報
ファイルの探索、環境変数の吸い出し、クラウドメタデータ、コンテナ脱出の下調べ、を数分で済ませる。

既存のルールでは、この「昇格の前段の下調べ」を正面から見るものが無かった:

| ルール | 見ているもの | 列挙スクリプトとの関係 |
|---|---|---|
| R3 | Web の列挙バースト(同じIPから管理画面系パスの総当たり) | R40 はこの考え方のホスト版 |
| R7 | 既知の攻撃ツール(nmap・sqlmap 等)の起動の多さ | 列挙スクリプトは `find`・`sudo`・`cat` など普通のコマンドを使うので、R7 には出ない |
| R10 | プロキシログでの、メタデータの資格情報エンドポイントへのアクセス(エージェントの実行環境に限定) | R40 ではメタデータは10種類のうちの1つにすぎない。R10 はそのまま残す(置き換えない) |
| R21 | 説明のつかない root(UID 0)への遷移=**結果** | R40 は**その前**の下調べ。同じホストで R40 → R21 と続けば強いシグナル |

そこで R40(`security-scan/detections/sigma/r40_local_privesc_enumeration_burst.yml`、Datadog版は
`security-scan/detections/datadog/r40_local_privesc_enumeration_burst.json`)を追加し、
`scripts/privesc_enum_burst_check.py` はその集計をそのまま実行する版。特定キャンペーンに基づかない
汎用ヒューリスティック(R35と同じ位置づけ)。

> 番号について: 同じ日に並行して PHP リバースシェル系の検知を追加する作業があり、R37–R39 を
> そちらに空けて R40 とした。

## 考え方: 「何回」ではなく「何種類」

`sudo -l` も `crontab -l` も `find / -perm -4000` も、1回ずつなら管理者の普通の作業。回数で
数えると、同じコマンドを繰り返すバックアップや監視でも閾値を超えてしまう。そこで、コマンドを
10種類の**カテゴリ**に振り分け、**1つのセッションが短時間に何種類そろえたか**で判定する。

| カテゴリ | 例(コマンドライン) |
|---|---|
| suid_sgid_search | `find / -perm -4000`・`-perm -2000`・`-perm -u=s` |
| writable_search | `find / -writable`・`-perm -o=w`・`-perm -2` |
| sudo_enum | `sudo -l`・`sudo -n -l`・`sudo -V` |
| capability_enum | `getcap -r /`・`capsh --print` |
| sensitive_file_read | `/etc/shadow`・`/etc/gshadow`・`/etc/sudoers`・`/etc/security/opasswd` を引数に含む |
| scheduled_task_enum | `crontab -l`・`/etc/crontab`・`/etc/cron.*`・`systemctl list-timers` |
| credential_hunt | `id_rsa`・`.aws/credentials`・`.kube/config`・`.git-credentials` などを find/grep/cat |
| env_dump | 引数なしの `env`/`printenv`、`/proc/<pid>/environ` |
| cloud_metadata | `curl`/`wget` で `169.254.169.254`・`metadata.google.internal` など |
| container_escape_enum | `docker.sock`・`/proc/1/cgroup`・`/.dockerenv`・Kubernetes のサービスアカウントのパス |

既定値: **5分の時間窓で、10種類のうち4種類以上**。実際の linpeas の1回の実行は全10種類に届く。
管理者が自分の権限を確かめるだけなら1〜2種類にとどまる。

## 束ね方の注意(大事)

列挙スクリプトは、各チェックを `$(...)` のサブシェルの中で動かすことが多い。すると、子プロセスの
**親PIDがチェックのたびに変わる**。R7 のように親PIDだけで束ねると、1回の実行が細切れになり、
どのグループも閾値に届かない(合成ログで確認済み: `positive.jsonl` を `--group-by parent` で
読むとヒットしない)。

そのため、既定(`--group-by auto`)では、ログにあるものを次の順で使う:

1. ログインセッション(auditd の `ses`、Sysmon for Linux の `LogonId`)
2. プロセスグループ(`pgid`)
3. 親PID(上の2つが無いときの最後の手段)

SIEM 側でも同じく、セッションかプロセスグループで束ねること。

## 見えないもの(限界)

- **プロセスを起こさない読み取りは見えない**。シェルスクリプトは `[ -r /etc/shadow ]` やリダイレクト
  (`< /etc/sudoers`)で、新しいプロセスを起こさずにファイルを読める。これは execve のログには
  出ない。auditd のファイル監視(`/etc/shadow`・`/etc/sudoers` の読み取り監視)を併用すると補える
  (このリポジトリでは `scripts/file_event_check.py` の系統。R40 の範囲外)。
- **コマンドラインが取れないログ**では、カテゴリの多くが判定できない。auditd なら `EXECVE` の
  引数、Sysmon for Linux なら `CommandLine` を取り込むこと。
- 1種類のコマンドを別名のバイナリにコピーして使われると(`cp /usr/bin/find /tmp/x`)、
  `find` の判定は外れる。他のカテゴリがそろえば拾える、という作りにしてある。

## やること(確認専用、読み取りのみ)

- プロセス実行(execve)イベントのログ(JSON Lines)を読む。
- 各イベントを10種類のカテゴリに振り分け、(ホスト, セッション等)ごとに時刻順に並べ、
  スライディング時間窓の中で異なるカテゴリ数が閾値以上になったグループを報告する。
- ログファイルの改変・コマンドの実行・ネットワーク通信は一切しない。

## 使い方

```bash
python3 scripts/privesc_enum_burst_check.py --log-path exec.jsonl
# 誰も列挙をしないはずのホスト(Webワーカー・コンテナ)では閾値を下げる
python3 scripts/privesc_enum_burst_check.py --log-path exec.jsonl --min-categories 3
# 踏み台など、管理者が調べ物をよくするホストでは閾値を上げ、窓を広げる
python3 scripts/privesc_enum_burst_check.py --log-path exec.jsonl --min-categories 6 --window-seconds 600
# 正規の監査ツールを除外(親プロセス名、複数回指定可)
python3 scripts/privesc_enum_burst_check.py --log-path exec.jsonl --allow-parent lynis --allow-parent oscap
```

終了コード: 0(ヒット無し) / 1(ヒット有り) / 2(ログ読み取り失敗・引数の誤り)。

認識するフィールド: `process_name`/`image`/`Image`、`command_line`/`cmdline`/`CommandLine`、
`session_id`/`ses`/`LogonId`、`process_group_id`/`pgid`、`parent_process_id`/`ppid`/`ParentProcessId`、
`parent_process_name`/`ParentImage`、`host`/`hostname`、`ts`/`timestamp`(UNIX秒)。

## 誤検知になりやすいもの

- 正規の監査・ハードニング(lynis、OpenSCAP、CIS ベンチマークのスクリプト、脆弱性管理エージェント)。
  → 親プロセスを `--allow-parent`(Sigma では `filter_authorized_audit`)で除外する。合成ログの
  陰性側には lynis の同種の列挙を入れてあり、除外しないとヒットすることも確認している。
- 構成管理(Ansible の facts 収集、Puppet/Chef)が sudoers・cron・capability をまとめて見る場合。
- 踏み台ホストでの、管理者の権限まわりの調査。

## 確認したこと(2026-12-27、このサンドボックス内)

到達ゲートは **Gate 2**(合成ログでの検証のみ。実機の auditd/Sysmon ログでの裏取りは未実施)。
特定のキャンペーンに基づかない汎用ヒューリスティックのため、R35 と同じく Gate 3 の対象にはしていない。

- **Gate 0(条件が機械的に反応するか)**: Sigma ルールを pySigma で読み込めることを確認(構文エラーなし。
  Sigma の `id` は UUID 形式にした)。さらに、pySigma が解釈した各 `selection_*` を合成ログの全45イベントに
  当て、スクリプトのカテゴリ判定(`classify()`)と**全件一致(不一致0件)**することを確かめた。
  Datadog 版は JSON として正しいことのみ確認(Datadog 上での実行は未確認。カテゴリ付けの取り込み
  処理が別途必要なことはルールのメッセージに明記)。
- **Gate 1(陽性/陰性の対で確かめたか)**: `security-scan/detection-fixtures/privesc_enum_burst_check/` に
  - `positive.jsonl`: 1つのセッションで、サブシェルのため親PIDが毎回変わる linpeas 風の列挙
    (66秒で10種類すべて)→ 検知
  - `positive_pgid.jsonl`: セッションIDが無く、プロセスグループだけがそろうログ(4種類)→ 検知
  - `negative.jsonl`: 管理者の `sudo -l`+`crontab -l`(2種類)、バックアップの `/etc/shadow` 読み取りの
    繰り返し(1種類)、4種類だが40分に散らばったもの(窓の外)、lynis による同種の列挙(除外)、
    普通の `find`/`grep`/`env FOO=1 make`/`curl` → 検知なし
  を置き、`scripts/run_detection_regression.py` に組み込んだ(陽性で終了コード1、陰性で0、
  `positive_pgid.jsonl` の出力に `[R40]` とプロセスグループでの束ねが出ること)。
- **Gate 2(このサンドボックスでの合成データ再現)**: 上の回帰テストを実行し、全件パス。
- **元のスクリプトとの照合(静的)**: 利用者から渡された `linpeas.sh` を**実行せず**に文字列検索し、
  10種類すべてのカテゴリに当たるコマンドが実際に含まれていることを確かめた(例: `find $ROOT_FOLDER -perm -4000`、
  `sudo -n -l`、`getcap`、`cat /etc/shadow`、`crontab -l`、`systemctl list-timers`、
  `curl ... 169.254.169.254`、`-perm -o=w`、`env | grep`、`docker.sock`)。スクリプトの実行や、
  実際の execve ログの採取はしていない。
