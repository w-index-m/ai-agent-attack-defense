# php-revshell-trace-lab — R38・R39 の自己確認(痕跡の形だけ)

`live_selftest.py` は、R38(`scripts/shell_socket_check.py --live`)と R39
(`scripts/webroot_php_content_check.py --root`)を、このホスト上に**痕跡の形だけ**を作って確かめる。
リバースシェルは作らない。

- R39: 一時ディレクトリを Webルートに見立て、説明文のコメントだけの無害な `.php` を置く。
- R38: 127.0.0.1 の一時的な待ち受けに自分で接続し(外へは出ない)、
  `sh -c "sleep 4; true"` の標準入出力をそのソケットにした形(直結型)と、ソケットを持ったまま
  `sh -i` をパイプ付きで起動した形(パイプ中継型)を作る。ソケットには1バイトも流さず、シェルにも何も
  入力しない。数秒で片付ける。

```bash
python3 -I security-scan/php-revshell-trace-lab/live_selftest.py
```

CI では走らせない(実プロセスを作るため)。合成ログでの回帰テストは `scripts/run_detection_regression.py`。
R37 は接続ログを読むだけのスクリプトなので、ここでの実プロセス再現は無い(合成ログのみ)。

詳細: [`../php-reverse-shell-detection-notes.md`](../php-reverse-shell-detection-notes.md)
