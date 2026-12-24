# シグネチャ型の通信検知: 振る舞いと相手への影響

`scripts/ids_signature_check.py`(確認専用)が使うシグネチャの一覧。定義は
[`detections/signatures/egress-signatures.json`](detections/signatures/egress-signatures.json)。

```bash
python3 scripts/ids_signature_check.py --log-path proxy.jsonl
```

| 重大度 | 振る舞い(シグネチャ) | 見るフィールド | 相手(標的)への影響 | タグ |
|---|---|---|---|---|
| 高 | OAST/コールバック受け皿への通信 | `domain` | 外部の受け皿へデータが送出されている。情報持ち出し(exfil)やC2(遠隔操作)の兆候で、機密データ流出の恐れ。 | R33 |
| 高 | Log4Shell/JNDI インジェクションのURI | `uri` | JNDI経由のリモートコード実行(RCE)試行。成功すればサーバー乗っ取り(任意コード実行)。 | R29 |
| 高 | 既知のWebシェル名へのアクセス | `uri` | 設置済みWebシェルへのアクセス。サーバーが既に乗っ取られ、遠隔操作されている可能性が高い。 | R8 |
| 高 | クラウドメタデータサービスへの通信 | `domain` | クラウドのメタデータからIAM一時認証情報(鍵)を窃取しようとしている。成功すればクラウド権限の奪取・横展開。 | R10 |
| 中 | スキャナのUser-Agent: sqlmap | `user_agent` | SQLインジェクションの自動探索を受けている。成功すればDBのデータ漏洩・認証バイパス・改ざんにつながる。 | R3 |
| 中 | パストラバーサルのURI | `uri` | パストラバーサル試行。成功すれば設定ファイル・秘密情報など任意ファイルを読み取られる。 | R18 |
| 中 | 既知の悪性JA3(例示) | `ja3` | 既知の悪性ツール/マルウェアのTLS指紋に一致。C2通信やマルウェア活動の疑い。 | — |
| 低 | スキャナのUser-Agent: Nuclei | `user_agent` | 既知脆弱性の自動スキャンを受けている。露出した脆弱性が特定され、次の攻撃の的になる。 | R3 |
| 低 | スキャナのUser-Agent: Nikto | `user_agent` | Webサーバの設定不備・既知脆弱性の列挙。偵察情報(構成・バージョン)を取られる。 | R3 |
| 低 | スキャナのUser-Agent: zgrab | `user_agent` | ポート/バナーの大量収集。公開資産・サービスが棚卸しされ、攻撃対象面を把握される。 | R3 |

## 限界

- 代表例の10件だけで、Suricata/Snortの公開ルールはまだ取り込んでいない(変換は今後の作業)。
- ログに出る文字列との照合なので、暗号化された中身、難読化、名前を変えた攻撃は見逃す。
- 一致は「その振る舞いが見えた」ことを示すだけで、侵害の成功は意味しない。影響は成功した場合の想定。
- JA3の1件は形式を示すための例で、脅威情報として使う前に差し替える。

## 脅威情報での裏付け(AbuseIPDB、要APIキー)

`scripts/threat_intel_lookup.py` は、`ids_signature_check.py` のSARIFから検知元IPを拾い、
公開の評判データベース(AbuseIPDB)に照会して、フィールドをそのまま転記する(要約・解釈はしない)。

```bash
export ABUSEIPDB_API_KEY=...
python3 scripts/threat_intel_lookup.py --from-sarif results/ids_signature.sarif --out report.md
```

**重要な方針**: 検知されたIPそのものには一切接続しない。問い合わせる先は常に第三者が運営する
公開の評判データベース(`api.abuseipdb.com`)で、攻撃者のインフラへの能動的な接続
(「反撃」「ハックバック」)は行わない。

**検証状況(正直に)**: モックHTTPサーバーで、JSONパース・Markdown整形・接続失敗時の処理は
確認済み。実際の AbuseIPDB API への接続は、このセッションでは API キーの登録が見送られたため
**未検証**。使う前に、自分のAPIキーで一度動作を確認すること。
