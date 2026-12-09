#!/usr/bin/env python3
"""domain_discover: 証明書透明性(CT)ログから、自社ドメインのサブドメインを棚卸しする(読み取りだけ)

やること(読み取りだけ):
  - crt.sh(証明書透明性ログの検索サービス)に、対象ドメインの発行済み証明書を問い合わせる
  - 見つかったホスト名を正規化・重複排除し、DNS解決だけ行う(ポートスキャンはしない)
  - 前回の実行結果と比較し、「前回は無かった新規のホスト名」だけを目立たせる(継続的な棚卸し)
  - 解決できた IP が、netcheck の config.json の allowed_ranges に入っているかを示す
    (入っていれば、そのまま netcheck.py でポート確認ができる対象)
やらないこと:
  - ポートスキャン、バナー取得、HTTP アクセス(それは netcheck.py の役目)
  - 見つけたホストへの一切のアクセス(DNS解決以外)

netcheck.py との違い(安全モデルが異なる理由):
  netcheck.py は「許可した IP 範囲」だけを対象にする(IP ベースの同意)。
  このツールは「自社が保有すると確認したドメイン」を起点に、**外部の crt.sh へ問い合わせる**
  (インターネットへの通信を伴う)。対象は config.json の "allowed_domains" に書いたドメイン、
  またはそのサブドメインだけ。書いていないドメインは実行を拒否する。

標準ライブラリだけで動く(Python 3.8 以上)。
"""
import argparse, ipaddress, json, os, re, socket, sys, urllib.error, urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(HERE, "netcheck.log")
HISTORY_DIR = os.path.join(HERE, "history")
UA = "netcheck-domain-discover/1.0 (own-domain asset inventory; read-only; CT-log lookup)"
CRTSH_URL = "https://crt.sh/?q=%s&output=json"
DEFAULT_ALLOWED = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


def now():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def log(line):
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write("%s %s\n" % (now(), line))
    except OSError:
        pass


def load_config():
    cfg = {"allowed_ranges": [], "allowed_domains": []}
    p = os.path.join(HERE, "config.json")
    if os.path.exists(p):
        try:
            cfg.update(json.load(open(p, encoding="utf-8")))
        except (OSError, ValueError) as e:
            print("config.json を読めませんでした:", e, file=sys.stderr)
    return cfg


def allowed_networks(cfg):
    return [ipaddress.ip_network(x, strict=False) for x in DEFAULT_ALLOWED + list(cfg.get("allowed_ranges", []))]


def domain_allowed(domain, cfg):
    domain = domain.strip(".").lower()
    for allowed in cfg.get("allowed_domains", []):
        allowed = allowed.strip(".").lower()
        if domain == allowed or domain.endswith("." + allowed):
            return True
    return False


def fetch_crtsh(domain, timeout=20.0):
    """crt.sh に、対象ドメインの発行済み証明書を問い合わせる(GET だけ、読み取り専用)。
    戻り値: (エントリのリスト, エラー文字列 or None)。接続できない場合も、黙って空にはしない。"""
    url = CRTSH_URL % urllib.request.quote("%25." + domain)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read()
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        return [], "crt.sh に接続できませんでした: %s" % e
    try:
        entries = json.loads(data)
    except ValueError as e:
        return [], "crt.sh の応答を解釈できませんでした: %s" % e
    return entries, None


def extract_hostnames(entries, domain):
    """crt.sh の応答(name_value・common_name)から、対象ドメイン配下のホスト名だけを取り出す。
    ワイルドカード(*.)は外し、小文字化・重複排除する。"""
    domain = domain.strip(".").lower()
    out = set()
    for e in entries:
        raw = "%s\n%s" % (e.get("name_value", ""), e.get("common_name", ""))
        for line in raw.splitlines():
            h = line.strip().lower()
            if h.startswith("*."):
                h = h[2:]
            if not h or not re.match(r"^[a-z0-9][a-z0-9_.-]*$", h):
                continue
            if h == domain or h.endswith("." + domain):
                out.add(h)
    return sorted(out)


def resolve(hostname, timeout=3.0):
    """DNS 解決だけを行う(接続はしない)。失敗した場合は空リスト。"""
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return sorted({ai[4][0] for ai in infos})
    except (socket.gaierror, socket.timeout, OSError):
        return []
    finally:
        socket.setdefaulttimeout(None)


def _history_path(domain):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", domain)
    return os.path.join(HISTORY_DIR, "domain_" + safe + ".json")


def load_prev(domain):
    p = _history_path(domain)
    if not os.path.exists(p):
        return None
    try:
        return json.load(open(p, encoding="utf-8"))
    except (OSError, ValueError):
        return None


def save_snapshot(domain, hosts):
    try:
        os.makedirs(HISTORY_DIR, exist_ok=True)
        json.dump({"at": now(), "hosts": hosts}, open(_history_path(domain), "w", encoding="utf-8"),
                   ensure_ascii=False, indent=2)
    except OSError:
        pass


def run(domain, cfg, out_json=None):
    if not domain_allowed(domain, cfg):
        print("拒否: %s は config.json の allowed_domains に無く、自社保有の確認ができません。" % domain, file=sys.stderr)
        print('例: config.json に {"allowed_domains": ["%s"]} を書いてください(自社が保有すると確認できるドメインだけ)。' % domain, file=sys.stderr)
        log("domain_discover 拒否 domain=%s(allowed_domainsに無い)" % domain)
        return 1
    entries, err = fetch_crtsh(domain)
    if err:
        print("エラー:", err, file=sys.stderr)
        log("domain_discover エラー domain=%s err=%s" % (domain, err))
        return 1
    hostnames = extract_hostnames(entries, domain)
    nets = allowed_networks(cfg)
    hosts = []
    for h in hostnames:
        ips = resolve(h)
        in_scope = any(any(ipaddress.ip_address(ip) in n for n in nets if n.version == ipaddress.ip_address(ip).version)
                       for ip in ips) if ips else False
        hosts.append({"host": h, "ips": ips, "netcheck_in_scope": in_scope})
    prev = load_prev(domain)
    now_names = set(h["host"] for h in hosts)
    if prev is None:
        new_names, gone_names = [], []
    else:
        prev_names = set(h["host"] for h in prev["hosts"])
        new_names = sorted(now_names - prev_names)
        gone_names = sorted(prev_names - now_names)

    print("crt.sh で見つかったホスト名: %d 件(対象ドメイン: %s)" % (len(hosts), domain))
    if prev is None:
        print("(今回が初回の実行のため、前回との比較はありません。次回以降、新規ホスト名を表示します。)")
    else:
        print("前回実行(%s)からの新規ホスト名: %d 件" % (prev.get("at", "?"), len(new_names)))
    print()
    for h in hosts:
        mark = " [新規]" if h["host"] in new_names else ""
        scope = "netcheckのallowed_ranges内" if h["netcheck_in_scope"] else "allowed_ranges外(別途確認)"
        ips = ", ".join(h["ips"]) if h["ips"] else "解決できず"
        print("  %-40s %-28s %s%s" % (h["host"], ips, scope, mark))
    if gone_names:
        print("\n前回は見つかったが、今回は見つからなかったホスト名(証明書の失効等。要確認ではない): %s" % ", ".join(gone_names))
    if out_json:
        json.dump({"domain": domain, "at": now(), "hosts": hosts, "new": new_names, "gone": gone_names},
                   open(out_json, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        print("\n結果を保存しました:", out_json)
    save_snapshot(domain, hosts)
    log("domain_discover 完了 domain=%s hosts=%d new=%d" % (domain, len(hosts), len(new_names)))
    return 0


def main():
    ap = argparse.ArgumentParser(description="domain_discover: CTログからの自社ドメイン・サブドメイン棚卸し(読み取りだけ)")
    ap.add_argument("--domain", required=True, help="自社が保有すると確認できるドメイン(config.jsonのallowed_domainsに登録が必要)")
    ap.add_argument("--out", help="結果をJSONで保存するパス(任意)")
    a = ap.parse_args()
    cfg = load_config()
    sys.exit(run(a.domain, cfg, a.out))


if __name__ == "__main__":
    main()
