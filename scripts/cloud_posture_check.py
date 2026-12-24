#!/usr/bin/env python3
"""cloud_posture_check: エクスポート済みのクラウド資源インベントリ(JSON Lines)を読み、
代表的な設定ミス(CSPM 観点)を洗い出す(確認専用・読み取りのみ)。

位置づけ: `cloud_audit_check.py` は「監査ログ」から乗っ取り・痕跡消しの"兆候"を探すログ検知。
本スクリプトは、資源の"現在の設定"そのもの(棚卸し結果)から、公開ストレージ・IAM 過剰付与・
全開放のセキュリティグループといった構成上の弱点を洗い出す姿勢(posture)チェック。ライブの
クラウドには接続せず、各自が `aws ... list/describe` 等でエクスポートした JSON を読むだけ。

入力(--log-path): 1行1資源の JSON Lines。最小スキーマ(キーは複数の別名を受け付ける):
  - ストレージ:   {"type":"s3_bucket","name":"...","public":true,"encrypted":false}
  - IAM ポリシー: {"type":"iam_policy","name":"...","actions":["*"],"resources":["*"]}
                 (または {"statements":[{"effect":"Allow","action":"*","resource":"*"}]})
  - セキュリティグループ/FW:
                 {"type":"security_group","name":"...","ingress":[{"cidr":"0.0.0.0/0","port":22}]}
  - DB/スナップショット:
                 {"type":"rds","name":"...","public":true}
  type を省略しても、キーの形から推測して判定する。判定できない行は無視する。

確認専用:
  - 設定の変更・クラウドへの接続・ログの書き換えは一切しない。渡された JSON を読むだけ。

使い方:
    python3 scripts/cloud_posture_check.py --log-path inventory.jsonl
    python3 scripts/cloud_posture_check.py --log-path inventory.jsonl --out cspm.sarif

終了コード: 何か見つかれば 1、無ければ 0、入力エラー等は 2。
"""
import argparse
import json
import sys
from datetime import datetime, timezone

SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/Schemata/sarif-schema-2.1.0.json"
DRIVER = "cloud-posture-check"

# 外部公開してはいけない代表的なポート(セキュリティグループ 0.0.0.0/0 開放の判定に使う)
SENSITIVE_PORTS = {22, 23, 3389, 3306, 5432, 1433, 6379, 27017, 9200, 5601, 2375, 2379, 9000}
PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}


def _get(d, *keys, default=None):
    for k in keys:
        if k in d and d[k] is not None:
            return d[k]
    return default


def _is_public_flag(d):
    v = _get(d, "public", "is_public", "publicly_accessible", "PubliclyAccessible")
    if isinstance(v, bool):
        return v
    acl = str(_get(d, "acl", "ACL", default="")).lower()
    return acl in ("public-read", "public-read-write", "public", "authenticated-read")


def _encrypted(d):
    v = _get(d, "encrypted", "encryption", "Encrypted", "sse")
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.lower() not in ("", "none", "disabled", "false", "off")
    return v is not None


def _guess_type(d):
    t = str(_get(d, "type", "Type", "resource_type", default="")).lower()
    if t:
        return t
    if "ingress" in d or "security_group" in d or "sg_rules" in d:
        return "security_group"
    if "actions" in d or "statements" in d or "policy" in d:
        return "iam_policy"
    if "bucket" in d or "acl" in d or "ACL" in d:
        return "s3_bucket"
    return ""


def _iam_wildcard_findings(d, name):
    """IAM で Action="*" かつ Resource="*"(実質管理者権限)を検出。"""
    def has_wild(actions, resources):
        a = ["*" in str(x) for x in (actions or [])]
        r = ["*" in str(x) for x in (resources or [])]
        return any(a) and any(r)

    out = []
    actions = _get(d, "actions", "Action")
    resources = _get(d, "resources", "Resource")
    if actions is not None:
        actions = actions if isinstance(actions, list) else [actions]
    if resources is not None:
        resources = resources if isinstance(resources, list) else [resources]
    if actions and resources and has_wild(actions, resources):
        out.append(("CSPM-IAM-WILDCARD",
                    "IAM ポリシー %r が Action=* かつ Resource=* を許可(実質管理者権限)" % name))
    for st in (_get(d, "statements", "Statement", default=[]) or []):
        if str(_get(st, "effect", "Effect", default="Allow")).lower() != "allow":
            continue
        a = _get(st, "action", "Action"); r = _get(st, "resource", "Resource")
        a = a if isinstance(a, list) else [a] if a is not None else []
        r = r if isinstance(r, list) else [r] if r is not None else []
        if has_wild(a, r):
            out.append(("CSPM-IAM-WILDCARD",
                        "IAM ポリシー %r の Allow 文が Action=* かつ Resource=*" % name))
    return out


def assess_resource(d):
    """1資源分の dict から (tag, message) のリストを返す。"""
    name = _get(d, "name", "Name", "id", "arn", default="(no-name)")
    t = _guess_type(d)
    findings = []

    if t in ("s3_bucket", "storage_bucket", "gcs_bucket", "blob_container", "bucket", "storage"):
        if _is_public_flag(d):
            findings.append(("CSPM-STORAGE-PUBLIC",
                             "ストレージ %r が公開設定(インターネットから読み取り可能)" % name))
        if _encrypted(d) is False:
            findings.append(("CSPM-STORAGE-UNENCRYPTED",
                             "ストレージ %r が暗号化無効" % name))

    if t in ("iam_policy", "iam", "policy", "role"):
        findings.extend(_iam_wildcard_findings(d, name))

    if t in ("security_group", "firewall", "nsg", "sg"):
        for rule in (_get(d, "ingress", "inbound", "rules", "sg_rules", default=[]) or []):
            cidr = str(_get(rule, "cidr", "CidrIp", "source", "cidr_ip", default=""))
            if cidr not in PUBLIC_CIDRS:
                continue
            port = _get(rule, "port", "FromPort", "from_port", "dest_port")
            ports = set()
            if port is not None:
                try:
                    ports.add(int(port))
                except (TypeError, ValueError):
                    pass
            fp = _get(rule, "FromPort", "from_port"); tp = _get(rule, "ToPort", "to_port")
            try:
                if fp is not None and tp is not None:
                    lo, hi = int(fp), int(tp)
                    if hi - lo <= 1024:
                        ports.update(range(lo, hi + 1))
            except (TypeError, ValueError):
                pass
            hit = sorted(ports & SENSITIVE_PORTS)
            if hit or (not ports):  # ポート不明の全開放も警告
                where = ("ポート %s" % ",".join(map(str, hit))) if hit else "全ポート(範囲不明)"
                findings.append(("CSPM-SG-OPEN",
                                 "セキュリティグループ %r が %s を 0.0.0.0/0 に開放" % (name, where)))

    if t in ("rds", "db", "database", "db_snapshot", "snapshot", "redshift"):
        if _is_public_flag(d):
            findings.append(("CSPM-DB-PUBLIC",
                             "データベース/スナップショット %r が公開(インターネット接続可能)" % name))

    return findings


def scan(lines):
    all_findings = []
    for i, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if not isinstance(d, dict):
            continue
        for tag, msg in assess_resource(d):
            all_findings.append((i, tag, msg))
    return all_findings


def to_sarif(findings):
    results = []
    for lineno, tag, msg in findings:
        results.append({
            "ruleId": tag,
            "level": "error",
            "message": {"text": "[%s] %s" % (tag, msg)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "cloud:inventory"},
                "region": {"startLine": lineno}}}],
            "properties": {"severityLabel": "high", "title": "[%s] %s" % (tag, msg[:70])},
        })
    return {
        "version": "2.1.0", "$schema": SARIF_SCHEMA,
        "runs": [{
            "tool": {"driver": {"name": DRIVER,
                                "informationUri": "https://github.com/w-index-m/ai-agent-attack-defense"}},
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": datetime.now(timezone.utc).isoformat(timespec="seconds")}],
            "results": results,
        }],
    }


def main():
    ap = argparse.ArgumentParser(description="クラウド資源インベントリの設定ミスを洗い出す(確認専用)")
    ap.add_argument("--log-path", "--inventory", dest="log_path", required=True,
                    help="1行1資源の JSON Lines(aws list/describe 等のエクスポート)")
    ap.add_argument("--out", default="", help="SARIF の出力先(省略時は標準出力に要約)")
    args = ap.parse_args()

    try:
        with open(args.log_path, encoding="utf-8") as f:
            lines = f.readlines()
    except OSError as e:
        print("入力を読めません: %s" % e, file=sys.stderr)
        return 2

    findings = scan(lines)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(to_sarif(findings), f, ensure_ascii=False, indent=2)
    else:
        if findings:
            for lineno, tag, msg in findings:
                print("[%s] (行%d) %s" % (tag, lineno, msg))
        else:
            print("設定ミスは見つかりませんでした(入力した棚卸しの範囲内)。")

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
