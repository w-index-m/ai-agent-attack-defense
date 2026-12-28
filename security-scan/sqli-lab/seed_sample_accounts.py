#!/usr/bin/env python3
"""sqli-lab の users テーブルにサンプルアカウントを仕込むデモ用スクリプト。

目的: SQLi(UNIONなど)で「ユーザー名・パスワードが抜ける」様子を、既定の
alice/bob/admin だけでなく、もう少し数のあるリアルなアカウント一覧で見せる。

やること:
  1) 追加アカウントを tempdir の JSON (sqli_lab_extra_users.json) に書き出す
     -> vulnerable_app.py の init_db() が起動時にこれを読み込むので、
        ラボを再起動しても追加アカウントが残る。
  2) 今まさに起動中のラボDBにも即時INSERT(重複は消してから入れ直すので冪等)。
     -> 再起動せずにすぐ SQLi で見えるようになる。

使い方:
  # 既定のサンプル6件を仕込む
  python3 seed_sample_accounts.py
  # 任意のアカウントを追加(user:pass[:admin])。複数可
  python3 seed_sample_accounts.py --add carol:Summer2024! --add svc:bk#1:admin
  # 既定6件は入れず、指定分だけにする
  python3 seed_sample_accounts.py --only --add neo:Matrix99:admin
  # 追加分を全消し(既定の alice/bob/admin だけに戻す)
  python3 seed_sample_accounts.py --clear

※ 承認済みのローカル演習環境専用。実在の資格情報は入れないでください。
"""
import argparse
import json
import os
import sqlite3
import sys
import tempfile

DB_PATH = os.path.join(tempfile.gettempdir(), "sqli_lab.db")
EXTRA_PATH = os.path.join(tempfile.gettempdir(), "sqli_lab_extra_users.json")

# 明らかにダミーと分かる、デモ映えするサンプル(実在の資格情報ではない)
DEFAULT_SAMPLES = [
    {"username": "carol",       "password": "Summer2024!",   "is_admin": 0},
    {"username": "dave",        "password": "qwerty123",     "is_admin": 0},
    {"username": "erin.lee",    "password": "Erin#Secure9",  "is_admin": 0},
    {"username": "svc_backup",  "password": "bk-7h2!tmpKey", "is_admin": 1},
    {"username": "db_root",     "password": "Pa55w0rd-DB-01", "is_admin": 1},
    {"username": "test",        "password": "test",          "is_admin": 0},
]


def parse_add(items):
    out = []
    for raw in items or []:
        parts = raw.split(":")
        if len(parts) < 2:
            print(f"!! --add は user:pass[:admin] 形式です: {raw!r}", file=sys.stderr)
            sys.exit(2)
        username, password = parts[0], parts[1]
        is_admin = 1 if (len(parts) >= 3 and parts[2].lower() in ("1", "admin", "true")) else 0
        out.append({"username": username, "password": password, "is_admin": is_admin})
    return out


def main():
    ap = argparse.ArgumentParser(description="sqli-lab にサンプルアカウントを仕込む")
    ap.add_argument("--add", action="append", metavar="user:pass[:admin]",
                    help="追加アカウント(複数可)")
    ap.add_argument("--only", action="store_true", help="既定サンプルを入れず --add のみ")
    ap.add_argument("--clear", action="store_true", help="追加分を全消し(既定3件に戻す)")
    args = ap.parse_args()

    if args.clear:
        extra = []
    else:
        extra = ([] if args.only else list(DEFAULT_SAMPLES)) + parse_add(args.add)
        # 同名は後勝ちで一意化
        seen = {}
        for u in extra:
            seen[u["username"]] = u
        extra = list(seen.values())

    # 1) 永続化(再起動後も init_db が読み込む)
    with open(EXTRA_PATH, "w", encoding="utf-8") as f:
        json.dump(extra, f, ensure_ascii=False, indent=2)

    # 2) 起動中DBへ即時反映(あれば)。冪等: 同名を消してから入れ直す。
    live_msg = "(ラボDB未作成 — 次回起動時に反映されます)"
    if os.path.exists(DB_PATH):
        conn = sqlite3.connect(DB_PATH)
        try:
            names = [u["username"] for u in extra]
            # 追加分の旧エントリ掃除(既定の alice/bob/admin は触らない)
            managed = set(u["username"] for u in DEFAULT_SAMPLES) | set(names)
            conn.executemany("DELETE FROM users WHERE username = ?",
                             [(n,) for n in managed])
            if extra:
                conn.executemany(
                    "INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)",
                    [(u["username"], u["password"], int(u["is_admin"])) for u in extra])
            conn.commit()
            total = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            live_msg = f"(起動中ラボDBに即時反映済み — users 合計 {total} 件)"
        finally:
            conn.close()

    print(f"追加サンプル: {len(extra)} 件 -> {EXTRA_PATH}")
    for u in extra:
        tag = "admin" if u["is_admin"] else "user "
        print(f"  [{tag}] {u['username']} / {u['password']}")
    print(live_msg)
    print()
    print("SQLiで確認する例(ラボが :5000 で起動中の想定):")
    print("  # 認証バイパス+ユーザー一覧(id,username,is_admin)")
    print("""  curl -s "http://127.0.0.1:5000/login?username=%27%20OR%20%271%27%3D%271%27%20--%20&password=x" """)
    print("  # UNIONで username/password を抽出")
    print("""  curl -sG "http://127.0.0.1:5000/login" \\\n"""
          """    --data-urlencode "username=' UNION SELECT username, password, is_admin FROM users -- " \\\n"""
          """    --data-urlencode "password=x" """)


if __name__ == "__main__":
    main()
