# NemesIIS(CVE-2026-142748)確認(確認専用)

> **CVE-2026-142748の公表日: 2026-12-08**(Microsoftが修正公開)。Searchlight CyberのAdam Kues
> が2026-12-02に報告。このノート自体は2026-12-16にこのリポジトリへ追加した(ユーザーから共有
> されたX/Twitterの投稿スクリーンショットがきっかけ)。

`scripts/nemesiis_iis_check.py`: Microsoft IIS上のクラシックASP.NET(.NET Framework)に対する
未認証リモートコード実行(CVE-2026-142748、通称NemesIIS、CVSS 9.8。[`detections/`](detections/)
のR36参照)の対象になりうるかを確認する。

> ⚠️ 方針: **確認だけ**。設定変更・コード実行・エクスプロイトの実行は一切しない。

## 背景

Searchlight CyberのAdam Kuesが2026-12-02にMicrosoftへ報告、Microsoftが2026-12-08に.NET
Framework累積更新として修正を公開。パッチ公開の数時間後から実際の悪用が始まっており、英国
NCSCも悪用を確認(確認できた情報源: BleepingComputer・Dark Reading等、複数の独立した二次情報源
が一致)。MSRC公式アドバイザリ・報告者自身(Searchlight Cyber)やHuntress/VulnCheckのブログは、
このサンドボックスから直接アクセスがブロックされており未確認のまま。

影響範囲はクラシックASP.NET on .NET Frameworkのみ。ASP.NET Core・.NET Core・.NET 5以降は対象外。
関連する別のCVE(CVE-2026-105519「NotNemesIIS」・CVE-2026-145705「IIS2bleed」)は本ツールの対象外。

パッチはWindows Updateの.NET Framework累積更新として配布されるが、Windowsのバージョンごとに
別個のKB番号が割り当てられる(確認できたのはWindows 11 26H1向けのKB5137297のみ)。そのため
本ツールは単一のKB番号をハードコードせず、日付による代理確認に留めている。

## できること(2つのモード)

- **ローカルモード(既定、Windows専用)**: `Get-WindowsFeature`でIIS(Web-Server)とクラシック
  ASP.NET(Web-Asp-Net/Web-Asp-Net45)が両方有効かを確認し、`Get-HotFix`で直近の更新日が
  2026-12-08以降かを確認する(個別KBの確認ではなく日付による代理確認。より確実な確認は
  `os_patch_check_windows.py --windows-pending`を参照)。
- **リモート/バナーモード(`--server-header`等)**: 対象から得られたHTTPレスポンスヘッダ
  (`Server`・`X-Powered-By`・`X-AspNet-Version`)を手で貼り付けると、IIS+クラシックASP.NETが
  露出しているかどうかの判定のみ行う。

## できないこと・正直な限界

- **バナー情報だけではパッチ適用の有無を判別できない。** コードインジェクションの修正は
  リクエスト処理ロジック自体にあり、観測可能なバナー文字列が変わるという確証は、今回調べた
  範囲の情報源(WebSearchのみ、MSRC公式アドバイザリは直接アクセス不可)では得られなかった。
  そのためバナーモードは「要確認対象かどうか」の一次フィルタに留まる。
- **ローカルモードの日付確認も代理確認に過ぎない。** Windows Updateの.NET Framework累積更新は
  OSバージョンごとに別個のKBで配布されるため、「直近の更新日が2026-12-08以降」であっても、
  それが本当にこのCVEを修正したKBかどうかまでは確認していない。確実な確認には
  `os_patch_check_windows.py --windows-pending`で個別のKBを照合すること。
- 他の多くの`scripts/*.py`と違い、**外部からの能動スキャンは行わない**(利用者が貼り付けた
  ヘッダ文字列を解析するだけ)。

## 使い方

```bash
# IISサーバー上(Windows)で、ローカルモード
python3 scripts/nemesiis_iis_check.py
python3 scripts/nemesiis_iis_check.py --out nemesiis_check.sarif

# 他のツール(zgrab2・curl等)で取得したヘッダを手で貼り付ける、バナーモード
python3 scripts/nemesiis_iis_check.py --server-header "Microsoft-IIS/10.0" --x-aspnet-version "4.0.30319"
```

## 検証

- このサンドボックス環境(Linux、IISではない)でローカルモードを実行し、「Windowsではない」旨の
  `info`メッセージが正しく出ることを確認した。
- バナーモード: `Microsoft-IIS/10.0` + `X-AspNet-Version`ありで`high`(露出あり)、
  `Microsoft-IIS/10.0`のみ(ASP.NET Coreを示す`X-Powered-By`等)で`info`(クラシックASP.NET
  の兆候なし)、IISでないServerヘッダ(`nginx/1.24.0`)で`info`(IISでない)になることを確認した。
  `security-scan/detection-fixtures/`には対応する合成ケースは置いていない(ログファイルではなく
  CLI引数で完結するバナーモードのため)が、`scripts/run_detection_regression.py`の
  `check_nemesiis_iis_case()`がこの3分岐を直接実行して検証している。
- **実際のIIS/ASP.NET Framework実機、実際のKB適用状況に対しては未検証**(このサンドボックスに
  Windows/IIS実機が無いため)。上記「できないこと・正直な限界」を参照。

> 確認・検知の設計に限定。攻撃の実行手順やエクスプロイトコードは含めない。

## CI回帰に組み込み済み

`scripts/run_detection_regression.py`の`check_nemesiis_iis_case()`が、`.github/workflows/
security-scan.yml`の`scan`ジョブから毎回(PR・push・毎日の定期実行)バナーモードの陽性/陰性
ケースを実行し、正しいruleIdが出ることを確認する。
