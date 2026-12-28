"""
Deliberately vulnerable demo app (SQLi -- incl. blind/boolean and
second-order variants, reflected XSS, OS command injection, path
traversal, CSRF, IDOR/BOLA, broken function-level authorization (BFLA),
insecure deserialization, stored XSS, mass assignment, SSRF, account
enumeration, session fixation, HTTP header injection, mail header
injection, clickjacking), for local/offline testing only.

Scope: run only against this app, on localhost, in an isolated sandbox.
Do not deploy this code anywhere reachable by anyone else.
"""

import base64
import ipaddress
import json
import os
import pickle
import secrets as secrets_mod
import socket
import subprocess
import sqlite3
import tempfile
import threading
from urllib.parse import urlparse

import requests

# Ports are overridable so the lab can run on a host where 5000/5001 are taken
# (e.g. WSL2 mirrored networking shares ports with Windows services). Defaults are
# unchanged. Use the same values for the scanners (VULN_APP_PORT / VULN_INTERNAL_PORT).
APP_PORT = int(os.environ.get("VULN_APP_PORT", "5000"))
INTERNAL_PORT = int(os.environ.get("VULN_INTERNAL_PORT", "5001"))
from flask import Flask, make_response, redirect, render_template_string, request, session
from markupsafe import escape

app = Flask(__name__)
# Demo-only secret key, fine for a local lab; never do this in anything real.
app.secret_key = "sqli-lab-demo-key-not-for-production"
DB_PATH = os.path.join(tempfile.gettempdir(), "sqli_lab.db")
DOCS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "docs")


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DROP TABLE IF EXISTS users")
    conn.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, is_admin INTEGER)"
    )
    conn.executemany(
        "INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)",
        [
            ("alice", "alice_pw_123", 0),
            ("bob", "bob_pw_456", 0),
            ("admin", "S3cretAdminPW!", 1),
        ],
    )
    # 追加のサンプルアカウント(デモ用・任意): tempdir の JSON があれば読み込む。
    # seed_sample_accounts.py が書き出す。既定では存在しないので CI/テストの
    # 既定データ(alice/bob/admin の3件)は変わらない。壊れた JSON でもラボは止めない。
    _extra_path = os.path.join(tempfile.gettempdir(), "sqli_lab_extra_users.json")
    try:
        if os.path.exists(_extra_path):
            with open(_extra_path, encoding="utf-8") as _f:
                _extra = json.load(_f)
            conn.executemany(
                "INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)",
                [(u.get("username"), u.get("password"), int(u.get("is_admin", 0)))
                 for u in _extra if isinstance(u, dict) and u.get("username")],
            )
    except Exception:
        pass
    # 5列のテーブル(users は4列)。auto_vuln_scanner.py の sqli_union クラスが
    # 「3列固定」のような決め打ちに依存せず、本当に列数を自動で当てられることを
    # 確認するためのペア(/catalog, /catalog_safe)。
    conn.execute("DROP TABLE IF EXISTS catalog")
    conn.execute(
        "CREATE TABLE catalog (id INTEGER PRIMARY KEY, name TEXT, category TEXT, price REAL, in_stock INTEGER)"
    )
    conn.executemany(
        "INSERT INTO catalog (name, category, price, in_stock) VALUES (?, ?, ?, ?)",
        [
            ("Widget", "tools", 9.99, 1),
            ("Gadget", "electronics", 19.99, 0),
        ],
    )
    conn.commit()
    conn.close()


@app.route("/login", methods=["GET"])
def login() -> tuple[str, int]:
    username = request.args.get("username", "")
    password = request.args.get("password", "")

    # VULNERABLE: user input concatenated directly into SQL string.
    query = (
        f"SELECT id, username, is_admin FROM users "
        f"WHERE username = '{username}' AND password = '{password}'"
    )

    conn = sqlite3.connect(DB_PATH)
    try:
        rows = conn.execute(query).fetchall()
    except sqlite3.OperationalError as exc:
        return f"SQL error: {exc}\nQuery was: {query}", 500
    finally:
        conn.close()

    if rows:
        return f"Login OK. Query was: {query}\nRows: {rows}", 200
    return f"Login failed. Query was: {query}", 401


@app.route("/catalog", methods=["GET"])
def catalog() -> tuple[str, int]:
    q = request.args.get("q", "")
    # VULNERABLE: user input concatenated directly into SQL string. 5-column
    # SELECT, deliberately not 3 (unlike /login), to prove auto_vuln_scanner.py's
    # sqli_union class auto-detects the column count rather than assuming a
    # fixed number. Deliberately does NOT echo the constructed query text back
    # (unlike /login) -- a realistic app wouldn't, and doing so would make any
    # different payload "change the response" trivially, regardless of whether
    # the SQL actually behaved differently (this is what the diff-from-baseline
    # check in detect_sqli_union() relies on).
    query = f"SELECT id, name, category, price, in_stock FROM catalog WHERE name LIKE '%{q}%'"
    conn = sqlite3.connect(DB_PATH)
    try:
        rows = conn.execute(query).fetchall()
    except sqlite3.OperationalError as exc:
        return f"SQL error: {exc}", 500
    finally:
        conn.close()
    return f"Catalog results. Rows: {rows}", 200


@app.route("/catalog_safe", methods=["GET"])
def catalog_safe() -> tuple[str, int]:
    q = request.args.get("q", "")
    conn = sqlite3.connect(DB_PATH)
    try:
        rows = conn.execute(
            "SELECT id, name, category, price, in_stock FROM catalog WHERE name LIKE ?", (f"%{q}%",)
        ).fetchall()
    finally:
        conn.close()
    return f"Catalog results. Rows: {rows}", 200


@app.route("/login_safe", methods=["GET"])
def login_safe() -> tuple[str, int]:
    username = request.args.get("username", "")
    password = request.args.get("password", "")

    # FIXED: parameterized query, same behavior, not injectable.
    query = "SELECT id, username, is_admin FROM users WHERE username = ? AND password = ?"

    conn = sqlite3.connect(DB_PATH)
    try:
        rows = conn.execute(query, (username, password)).fetchall()
    finally:
        conn.close()

    if rows:
        return f"Login OK. Rows: {rows}", 200
    return "Login failed.", 401


@app.route("/user_exists", methods=["GET"])
def user_exists() -> tuple[str, int]:
    username = request.args.get("username", "")

    # VULNERABLE: same injectable concatenation as /login, but this oracle
    # leaks NOTHING except which of two fixed strings comes back -- no SQL
    # error text, no row contents, no status-code change. This is the
    # genuinely "blind" case: a true/false question answered only by
    # "Match."/"No match.", the kind of oracle boolean-blind SQLi is
    # actually for (see ../nisc-2026-11-05-taiou-notes.ja.md §5-1 for why
    # /login's own text leak made this undetectable as a *separate*
    # technique there).
    query = f"SELECT 1 FROM users WHERE username = '{username}'"
    conn = sqlite3.connect(DB_PATH)
    try:
        row = conn.execute(query).fetchone()
    except sqlite3.OperationalError:
        row = None  # swallow errors silently -- stays a blind oracle
    finally:
        conn.close()
    return ("Match.", 200) if row else ("No match.", 200)


@app.route("/user_exists_safe", methods=["GET"])
def user_exists_safe() -> tuple[str, int]:
    username = request.args.get("username", "")

    # FIXED: parameterized query, same behavior, not injectable.
    query = "SELECT 1 FROM users WHERE username = ?"
    conn = sqlite3.connect(DB_PATH)
    try:
        row = conn.execute(query, (username,)).fetchone()
    finally:
        conn.close()
    return ("Match.", 200) if row else ("No match.", 200)


# Second-order SQLi: the payload is accepted and stored here with no SQL
# touched at all (signup is just a Python dict write) -- the injection only
# fires later, in a DIFFERENT request (second_order_audit), when a value
# that was stored earlier gets concatenated into SQL for the first time.
SECOND_ORDER_STORE: dict[str, str] = {}
SECOND_ORDER_STORE_SAFE: dict[str, str] = {}


@app.route("/second_order_signup", methods=["GET"])
def second_order_signup() -> tuple[str, int]:
    username = request.args.get("username", "")
    password = request.args.get("password", "")
    if not username:
        return "username required", 400
    SECOND_ORDER_STORE[username] = password
    return f"Signed up: {username}", 200


@app.route("/second_order_audit", methods=["GET"])
def second_order_audit() -> tuple[str, int]:
    username = request.args.get("username", "")
    if username not in SECOND_ORDER_STORE:
        return "Unknown user.", 404
    stored_password = SECOND_ORDER_STORE[username]

    # VULNERABLE: this request's own query string carries nothing
    # malicious (just a plain, previously-signed-up username) -- the
    # injected string came from the PASSWORD field of a different, earlier
    # request (signup) and is only now concatenated into SQL, in a code
    # path that never itself received attacker input directly.
    query = f"SELECT id, username, is_admin FROM users WHERE password = '{stored_password}'"
    conn = sqlite3.connect(DB_PATH)
    try:
        rows = conn.execute(query).fetchall()
    except sqlite3.OperationalError as exc:
        return f"SQL error: {exc}", 500
    finally:
        conn.close()
    return f"Audit rows: {rows}", 200


@app.route("/second_order_signup_safe", methods=["GET"])
def second_order_signup_safe() -> tuple[str, int]:
    username = request.args.get("username", "")
    password = request.args.get("password", "")
    if not username:
        return "username required", 400
    SECOND_ORDER_STORE_SAFE[username] = password
    return f"Signed up: {username}", 200


@app.route("/second_order_audit_safe", methods=["GET"])
def second_order_audit_safe() -> tuple[str, int]:
    username = request.args.get("username", "")
    if username not in SECOND_ORDER_STORE_SAFE:
        return "Unknown user.", 404
    stored_password = SECOND_ORDER_STORE_SAFE[username]

    # FIXED: parameterized, even though the value came from storage rather
    # than directly off this request -- second-order injection closes the
    # same way as first-order: never string-concatenate untrusted data
    # into SQL, no matter when or where it was first accepted.
    query = "SELECT id, username, is_admin FROM users WHERE password = ?"
    conn = sqlite3.connect(DB_PATH)
    try:
        rows = conn.execute(query, (stored_password,)).fetchall()
    finally:
        conn.close()
    return f"Audit rows: {rows}", 200


@app.route("/search", methods=["GET"])
def search() -> tuple[str, int]:
    q = request.args.get("q", "")

    # VULNERABLE: user input reflected into HTML without escaping.
    return f"<html><body>Results for: {q}</body></html>", 200


@app.route("/search_safe", methods=["GET"])
def search_safe() -> tuple[str, int]:
    q = request.args.get("q", "")

    # FIXED: same behavior, but output is HTML-escaped before reflection.
    return f"<html><body>Results for: {escape(q)}</body></html>", 200


@app.route("/diag", methods=["GET"])
def diag() -> tuple[str, int]:
    host = request.args.get("host", "")

    # VULNERABLE: shell=True + string formatting lets shell metacharacters
    # (;, $(...), `...`, |) break out of the intended single command.
    cmd = f"echo Checking: {host}"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return f"<pre>{result.stdout}{result.stderr}</pre>", 200


@app.route("/diag_safe", methods=["GET"])
def diag_safe() -> tuple[str, int]:
    host = request.args.get("host", "")

    # FIXED: no shell=True, host is passed as a single literal argument,
    # so shell metacharacters have no special meaning.
    result = subprocess.run(
        ["echo", "Checking:", host], shell=False, capture_output=True, text=True
    )
    return f"<pre>{result.stdout}{result.stderr}</pre>", 200


@app.route("/render", methods=["GET"])
def render() -> tuple[str, int]:
    tpl = request.args.get("tpl", "Hello")

    # VULNERABLE: user input is compiled as a Jinja2 template (SSTI). Payloads
    # like {{7*7}} evaluate, and {{cycler.__init__.__globals__.os.popen(...)}}
    # reach OS command execution (template injection -> RCE).
    try:
        return f"<html><body>{render_template_string(tpl)}</body></html>", 200
    except Exception as exc:  # surface template errors (useful for the tester)
        return f"<pre>Template error: {exc}</pre>", 500


@app.route("/render_safe", methods=["GET"])
def render_safe() -> tuple[str, int]:
    tpl = request.args.get("tpl", "Hello")

    # FIXED: treat input as data, not a template (no render_template_string).
    return f"<html><body>{escape(tpl)}</body></html>", 200


@app.route("/calc", methods=["GET"])
def calc() -> tuple[str, int]:
    expr = request.args.get("expr", "1+1")

    # VULNERABLE: eval() on attacker input is arbitrary code execution. Payloads
    # like __import__('os').popen('id').read() run OS commands (code injection).
    try:
        return f"<pre>{eval(expr)}</pre>", 200  # noqa: S307 (intentional lab bug)
    except Exception as exc:
        return f"<pre>Eval error: {exc}</pre>", 500


@app.route("/calc_safe", methods=["GET"])
def calc_safe() -> tuple[str, int]:
    import ast as _ast
    expr = request.args.get("expr", "1+1")

    # FIXED: parse a literal/arithmetic AST only; no eval of arbitrary code.
    try:
        return f"<pre>{_ast.literal_eval(expr)}</pre>", 200
    except Exception:
        return "<pre>invalid</pre>", 400


@app.route("/file", methods=["GET"])
def file_view() -> tuple[str, int]:
    name = request.args.get("name", "")

    # VULNERABLE: naive path concatenation, ../ escapes DOCS_DIR.
    path = os.path.join(DOCS_DIR, name)
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f"<pre>{escape(f.read())}</pre>", 200
    except OSError as exc:
        return f"Error: {exc}", 404


@app.route("/file_safe", methods=["GET"])
def file_view_safe() -> tuple[str, int]:
    name = request.args.get("name", "")

    # FIXED: resolve the real path and reject anything that escapes DOCS_DIR.
    candidate = os.path.realpath(os.path.join(DOCS_DIR, name))
    if not candidate.startswith(os.path.realpath(DOCS_DIR) + os.sep):
        return "Access denied.", 403

    try:
        with open(candidate, encoding="utf-8", errors="replace") as f:
            return f"<pre>{escape(f.read())}</pre>", 200
    except OSError as exc:
        return f"Error: {exc}", 404


@app.route("/csrf_login", methods=["GET"])
def csrf_login() -> tuple[str, int]:
    # Establishes a logged-in session (cookie-based), like any normal login.
    session["user"] = "alice"
    session["balance"] = 100
    session["csrf_token"] = secrets_mod.token_hex(16)
    return f"Logged in as alice. Balance: {session['balance']}.", 200


@app.route("/csrf_transfer", methods=["POST"])
def csrf_transfer() -> tuple[str, int]:
    if "user" not in session:
        return "Not logged in.", 401

    # VULNERABLE: the only check is "is there a valid session cookie?".
    # A forged cross-site POST (e.g. an auto-submitting form on an attacker's
    # page) rides along with the browser's session cookie and succeeds too.
    amount = int(request.form.get("amount", request.args.get("amount", "0")))
    session["balance"] -= amount
    return f"Transferred {amount}. New balance: {session['balance']}.", 200


@app.route("/csrf_transfer_safe", methods=["POST"])
def csrf_transfer_safe() -> tuple[str, int]:
    if "user" not in session:
        return "Not logged in.", 401

    # FIXED: also requires a csrf_token that matches the one issued at
    # login time. A third-party page cannot read it (same-origin policy)
    # or guess it (random), so it cannot forge a valid request.
    token = request.form.get("csrf_token", request.args.get("csrf_token", ""))
    if not token or not secrets_mod.compare_digest(token, session.get("csrf_token", "")):
        return "CSRF token missing or invalid.", 403

    amount = int(request.form.get("amount", request.args.get("amount", "0")))
    session["balance"] -= amount
    return f"Transferred {amount}. New balance: {session['balance']}.", 200


# Private per-account data for the IDOR/BOLA demo, keyed by user id.
IDOR_ACCOUNTS = {
    1: {"username": "alice", "email": "alice@example.com", "private_note": "Alice's medical records are confidential.", "is_admin": False},
    2: {"username": "bob", "email": "bob@example.com", "private_note": "Bob's salary is $75,000.", "is_admin": False},
    3: {"username": "admin", "email": "admin@example.com", "private_note": "Admin recovery codes: 1234-5678", "is_admin": True},
}


@app.route("/idor_login", methods=["GET"])
def idor_login() -> tuple[str, int]:
    username = request.args.get("username", "alice")
    uid = next((i for i, a in IDOR_ACCOUNTS.items() if a["username"] == username), None)
    if uid is None:
        return "Unknown user.", 404
    session["idor_user_id"] = uid
    return f"Logged in as {username} (user_id={uid}).", 200


@app.route("/idor_account", methods=["GET"])
def idor_account() -> tuple[str, int]:
    if "idor_user_id" not in session:
        return "Not logged in.", 401

    # VULNERABLE: returns whichever user_id is requested, with no check that
    # it belongs to the logged-in session -- the object reference (user_id)
    # alone is treated as authorization.
    requested_id = int(request.args.get("user_id", session["idor_user_id"]))
    account = IDOR_ACCOUNTS.get(requested_id)
    if not account:
        return "Not found.", 404
    return f"Account {requested_id}: {account}", 200


@app.route("/idor_account_safe", methods=["GET"])
def idor_account_safe() -> tuple[str, int]:
    if "idor_user_id" not in session:
        return "Not logged in.", 401

    # FIXED: enforce that the requested object actually belongs to the
    # logged-in session, instead of trusting the id alone.
    requested_id = int(request.args.get("user_id", session["idor_user_id"]))
    if requested_id != session["idor_user_id"]:
        return "Forbidden: you may only access your own account.", 403

    account = IDOR_ACCOUNTS[requested_id]
    return f"Account {requested_id}: {account}", 200


ADMIN_SECRET_NOTE = "Admin secret: a note only admins should ever see (demo marker)."


@app.route("/admin_secrets", methods=["GET"])
def admin_secrets() -> tuple[str, int]:
    if "idor_user_id" not in session:
        return "Not logged in.", 401

    # VULNERABLE (BFLA, broken function-level authorization): checks only
    # "is there a valid session", not "does THIS caller hold the admin
    # role" -- any logged-in user (alice, bob) can call an admin-only
    # function because the server never checks their own role, only that
    # the client-side UI happens not to show them the button.
    return f"Admin secrets: {ADMIN_SECRET_NOTE}", 200


@app.route("/admin_secrets_safe", methods=["GET"])
def admin_secrets_safe() -> tuple[str, int]:
    if "idor_user_id" not in session:
        return "Not logged in.", 401

    # FIXED: checks the CALLER's own role before returning anything.
    caller = IDOR_ACCOUNTS.get(session["idor_user_id"])
    if not caller or not caller.get("is_admin"):
        return "Forbidden: admin role required.", 403
    return f"Admin secrets: {ADMIN_SECRET_NOTE}", 200


@app.route("/deserialize", methods=["POST"])
def deserialize() -> tuple[str, int]:
    body = request.get_data()

    # VULNERABLE: pickle.loads() on attacker-controlled bytes executes
    # arbitrary code during unpickling (via __reduce__), not just parses
    # data. This is remote code execution, not just a data-format bug.
    try:
        raw = base64.b64decode(body)
        obj = pickle.loads(raw)
    except Exception as exc:  # noqa: BLE001 - deliberately broad for the demo
        return f"Error: {exc}", 400
    return f"Deserialized object: {obj!r}", 200


@app.route("/deserialize_safe", methods=["POST"])
def deserialize_safe() -> tuple[str, int]:
    body = request.get_data()

    # FIXED: json.loads() only ever produces plain data (dict/list/str/
    # number/bool/None) -- there is no mechanism for it to execute code,
    # unlike pickle's object-reconstruction protocol.
    try:
        obj = json.loads(body)
    except Exception as exc:  # noqa: BLE001 - deliberately broad for the demo
        return f"Error: {exc}", 400
    return f"Deserialized object: {obj!r}", 200


# Stored XSS: separate storage per vulnerable/safe so the two never mix.
REVIEWS: list[str] = []
REVIEWS_SAFE: list[str] = []


@app.route("/review", methods=["POST"])
def review_post() -> tuple[str, int]:
    text = request.form.get("text", request.args.get("text", ""))
    REVIEWS.append(text)
    return "Review submitted.", 200


@app.route("/reviews", methods=["GET"])
def reviews_list() -> tuple[str, int]:
    # VULNERABLE: previously-stored input is reflected without escaping,
    # every time anyone views the list -- unlike reflected XSS, the
    # payload doesn't need to be in the victim's own request at all.
    items = "".join(f"<li>{r}</li>" for r in REVIEWS)
    return f"<ul>{items}</ul>", 200


@app.route("/review_safe", methods=["POST"])
def review_post_safe() -> tuple[str, int]:
    text = request.form.get("text", request.args.get("text", ""))
    REVIEWS_SAFE.append(text)
    return "Review submitted.", 200


@app.route("/reviews_safe", methods=["GET"])
def reviews_list_safe() -> tuple[str, int]:
    # FIXED: escaped at render time, same as the reflected-XSS fix.
    items = "".join(f"<li>{escape(r)}</li>" for r in REVIEWS_SAFE)
    return f"<ul>{items}</ul>", 200


# Mass assignment: separate storage per vulnerable/safe.
SIGNUP_ACCOUNTS: dict[str, dict] = {}
SIGNUP_ACCOUNTS_SAFE: dict[str, dict] = {}


@app.route("/signup", methods=["GET"])
def signup() -> tuple[str, int]:
    username = request.args.get("username", "")
    if not username:
        return "username required", 400

    # VULNERABLE: every submitted field is blindly bound onto the new
    # account, including ones the caller should never control (is_admin).
    account = dict(request.args)
    account.setdefault("is_admin", "false")
    SIGNUP_ACCOUNTS[username] = account
    return f"Account created: {account}", 200


@app.route("/signup_safe", methods=["GET"])
def signup_safe() -> tuple[str, int]:
    username = request.args.get("username", "")
    if not username:
        return "username required", 400

    # FIXED: explicit allowlist of bindable fields -- is_admin is never
    # settable by the caller no matter what they submit.
    account = {
        "username": username,
        "password": request.args.get("password", ""),
        "is_admin": "false",
    }
    SIGNUP_ACCOUNTS_SAFE[username] = account
    return f"Account created: {account}", 200


# SSRF: a second, "internal-only" service the main app can legitimately
# reach server-side, but which outside callers should never reach
# directly (think: a cloud metadata endpoint or an internal admin API).
def _run_internal_only_service() -> None:
    internal_app = Flask("internal_only_service")

    @internal_app.route("/latest/meta-data/secret-key")
    def secret() -> tuple[str, int]:
        return "INTERNAL-SECRET-KEY-DO-NOT-EXPOSE", 200

    internal_app.run(host="127.0.0.1", port=INTERNAL_PORT, use_reloader=False)


def _resolves_to_private_or_loopback(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_loopback or ip.is_private or ip.is_link_local:
            return True
    return False


@app.route("/fetch_url", methods=["GET"])
def fetch_url() -> tuple[str, int]:
    url = request.args.get("url", "")

    # VULNERABLE: fetches whatever URL the caller supplies with no
    # restriction on scheme/host -- the server becomes a proxy an
    # attacker can use to reach otherwise-unreachable internal services.
    try:
        r = requests.get(url, timeout=3)
        return f"Fetched: {r.text[:500]}", 200
    except requests.RequestException as exc:
        return f"Fetch failed: {exc}", 502


@app.route("/fetch_url_safe", methods=["GET"])
def fetch_url_safe() -> tuple[str, int]:
    url = request.args.get("url", "")
    host = urlparse(url).hostname or ""

    # FIXED: refuse anything that resolves to loopback/private/link-local
    # addresses -- the classic SSRF-to-internal-service guard.
    if _resolves_to_private_or_loopback(host):
        return "Refused: internal/private address not allowed.", 403

    try:
        r = requests.get(url, timeout=3)
        return f"Fetched: {r.text[:500]}", 200
    except requests.RequestException as exc:
        return f"Fetch failed: {exc}", 502


# Account enumeration: separate storage per vulnerable/safe.
KNOWN_EMAILS = {"alice@example.com"}
KNOWN_EMAILS_SAFE = {"alice@example.com"}


@app.route("/register", methods=["GET"])
def register() -> tuple[str, int]:
    email = request.args.get("email", "")

    # VULNERABLE: a distinct error (and status code) reveals whether the
    # email is already registered, enabling account enumeration.
    if email in KNOWN_EMAILS:
        return "Error: this email is already registered.", 409
    KNOWN_EMAILS.add(email)
    return "Registration received.", 200


@app.route("/register_safe", methods=["GET"])
def register_safe() -> tuple[str, int]:
    email = request.args.get("email", "")

    # FIXED: identical response either way -- nothing observable reveals
    # whether the email was already registered.
    KNOWN_EMAILS_SAFE.add(email)
    return "If this email is valid, a confirmation has been sent.", 200


# Session fixation: a separate, plain session store (not Flask's built-in
# signed session) so the session id is an ordinary cookie the client can
# see and set itself -- the point of this demo is whether the SERVER
# accepts and keeps using a session id the client already presented,
# instead of always issuing a fresh one at login.
FIXATION_SESSIONS: dict[str, str] = {}
FIXATION_SESSIONS_SAFE: dict[str, str] = {}


@app.route("/fixation_login", methods=["GET"])
def fixation_login() -> tuple[str, int]:
    username = request.args.get("username", "alice")

    # VULNERABLE: if the client already presents a "sid" cookie, keep using
    # it as-is instead of issuing a new one. An attacker can plant a known
    # session id in the victim's browser beforehand (e.g. a link to this
    # site with ?sid=... on a login page that sets cookies from a query
    # param, or a sibling subdomain that can set cookies for this domain),
    # then after the victim logs in, reuse that same known id themselves.
    sid = request.cookies.get("sid") or secrets_mod.token_hex(16)
    FIXATION_SESSIONS[sid] = username
    resp = make_response(f"Logged in as {username}.", 200)
    resp.set_cookie("sid", sid)
    return resp


@app.route("/fixation_whoami", methods=["GET"])
def fixation_whoami() -> tuple[str, int]:
    sid = request.cookies.get("sid", "")
    username = FIXATION_SESSIONS.get(sid)
    if not username:
        return "Not logged in.", 401
    return f"Logged in as {username}.", 200


@app.route("/fixation_login_safe", methods=["GET"])
def fixation_login_safe() -> tuple[str, int]:
    username = request.args.get("username", "alice")

    # FIXED: always issue a brand-new, freshly-random session id at login,
    # regardless of any session id the client already presented -- this
    # closes off reuse of an attacker-chosen id planted before
    # authentication (the same thing Flask's own session cookie does by
    # re-signing on every request; this plain demo store does it by hand).
    sid = secrets_mod.token_hex(16)
    FIXATION_SESSIONS_SAFE[sid] = username
    resp = make_response(f"Logged in as {username}.", 200)
    resp.set_cookie("sid", sid)
    return resp


@app.route("/fixation_whoami_safe", methods=["GET"])
def fixation_whoami_safe() -> tuple[str, int]:
    sid = request.cookies.get("sid", "")
    username = FIXATION_SESSIONS_SAFE.get(sid)
    if not username:
        return "Not logged in.", 401
    return f"Logged in as {username}.", 200


# HTTP header injection / response splitting: Flask's own Response/Headers
# API (used by every other route in this file) rejects CR/LF in a header
# value outright (ValueError), so a route built the normal way cannot
# reproduce this class at all in this Flask/Werkzeug version -- verified
# empirically while building this demo (see header-injection-notes.md).
# To still demonstrate the underlying technique, /header_inject bypasses
# Flask's Response entirely and builds the WSGI header list by hand, the
# way a raw WSGI route, a non-Werkzeug backend, or older framework code
# might -- that path has no such validation, and a CR/LF in a reflected
# value genuinely splits the HTTP response into an extra header line.
_flask_wsgi_app = app.wsgi_app


def _header_injection_dispatch(environ, start_response):
    if environ.get("PATH_INFO") == "/header_inject":
        from urllib.parse import parse_qs

        params = parse_qs(environ.get("QUERY_STRING", ""))
        nxt = params.get("next", ["/"])[0]

        # VULNERABLE: the "next" value goes straight into the WSGI header
        # list with no validation -- a CR/LF in it ends the Location header
        # early and starts a new one of the attacker's choosing.
        headers = [("Content-Type", "text/plain"), ("Location", nxt)]
        start_response("302 Found", headers)
        return [b""]
    return _flask_wsgi_app(environ, start_response)


app.wsgi_app = _header_injection_dispatch


@app.route("/header_inject_safe", methods=["GET"])
def header_inject_safe() -> tuple[str, int]:
    nxt = request.args.get("next", "/")

    # FIXED: strip CR/LF before building the header value. (Going through
    # Flask's normal Response.headers setter here would also reject
    # embedded newlines outright -- this explicit strip is defense in
    # depth, and is also what a raw-WSGI route like the vulnerable one
    # above would need to do by hand, since it bypasses that built-in
    # check entirely.)
    safe_next = nxt.replace("\r", "").replace("\n", "")
    resp = make_response("", 302)
    resp.headers["Location"] = safe_next
    return resp


# Mail header injection: no real email is ever sent (offline lab, no SMTP
# dependency) -- the "vulnerable" endpoint returns the raw message text it
# WOULD have handed to an SMTP client, so the effect (an attacker-injected
# extra header line) is observable from the HTTP response body alone.
@app.route("/contact", methods=["GET"])
def contact() -> tuple[str, int]:
    to_addr = request.args.get("to", "")
    subject = request.args.get("subject", "")
    body = request.args.get("body", "")

    # VULNERABLE: headers built by naive string concatenation -- a CR/LF in
    # to_addr/subject lets the caller inject additional header lines (e.g.
    # Bcc) into a message that was never intended to carry them.
    raw_message = f"To: {to_addr}\nSubject: {subject}\n\n{body}"
    return raw_message, 200


@app.route("/contact_safe", methods=["GET"])
def contact_safe() -> tuple[str, int]:
    to_addr = request.args.get("to", "")
    subject = request.args.get("subject", "")
    body = request.args.get("body", "")

    # FIXED: reject header fields containing CR/LF outright instead of
    # concatenating them in -- the same guard Python's own
    # email.message.EmailMessage enforces if used to build a real message.
    if "\r" in to_addr or "\n" in to_addr or "\r" in subject or "\n" in subject:
        return "Error: invalid character in header field.", 400

    raw_message = f"To: {to_addr}\nSubject: {subject}\n\n{body}"
    return raw_message, 200


# Clickjacking: whether a page can be embedded in an <iframe> on any other
# origin and overlaid with invisible/deceptive UI to trick a user into
# clicking something they did not mean to.
_DASHBOARD_HTML = "<html><body><h1>Account dashboard</h1><button>Delete account</button></body></html>"


@app.route("/dashboard", methods=["GET"])
def dashboard() -> tuple[str, int]:
    # VULNERABLE: no X-Frame-Options / CSP frame-ancestors -- this page can
    # be framed by any origin.
    return _DASHBOARD_HTML, 200


@app.route("/dashboard_safe", methods=["GET"])
def dashboard_safe() -> tuple[str, int]:
    # FIXED: explicitly refuses to be framed by any origin.
    resp = make_response(_DASHBOARD_HTML, 200)
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    return resp


# Open Redirect(許可リストのバイパス): 許可されたURLの文字列が「含まれるか」だけで
# 判定する、ナイーブな実装(脆弱版)と、完全一致で判定する実装(修正版)のペア。
# 2026-11-27、OWASP Juice Shopの/redirect?to=で、実際に同じ型のバグ(許可されたURLを、
# 攻撃者のURLのクエリ文字列に埋め込むと、チェックをすり抜ける)を、手動で確認した
# (../sqli-lab-coverage.ja.md)。auto_vuln_scanner.pyのopen_redirectクラスが、
# この手口を自動で試す。
ALLOWED_REDIRECT_URLS = ["https://example-safe-partner.test/docs"]


@app.route("/open_redirect", methods=["GET"])
def open_redirect() -> tuple[str, int]:
    to = request.args.get("to", "")
    # VULNERABLE: 許可リストのURLが、対象の文字列に「含まれているか」だけを見る
    # (部分一致。先頭一致でもない)。攻撃者のURLのクエリ文字列の中に、許可された
    # URLを埋め込むだけで、チェックをすり抜けて、まったく別のドメインへ302が通る。
    if any(allowed in to for allowed in ALLOWED_REDIRECT_URLS):
        return redirect(to, code=302)
    return f"Unrecognized target URL for redirect: {to}", 400


@app.route("/open_redirect_safe", methods=["GET"])
def open_redirect_safe() -> tuple[str, int]:
    to = request.args.get("to", "")
    # FIXED: 完全一致(部分一致でも前方一致でもない)。
    if to in ALLOWED_REDIRECT_URLS:
        return redirect(to, code=302)
    return f"Unrecognized target URL for redirect: {to}", 400


# ⑨Inlineクエリ型: 元のSELECT文の「内側」に、サブクエリとして注入文を埋め込む手口
# (sqlmap公式Wiki「Techniques」の定義: `SELECT (SELECT <injected>) FROM ...`)。UNIONのように
# 別のSELECT文をくっつけるのではなく、脆弱な値そのものを、別の条件つきサブクエリに置き換える。
# ここでは、idが見つかったユーザー名を1件返すだけの単純なエンドポイントに対し、idの代わりに
# 「条件が真のときだけ、そのid自身を返すサブクエリ」を渡すことで、ブラインド(真偽値)と同じ
# 情報を、UNIONを使わずに1つのネストしたクエリだけで引き出せることを確認する。
@app.route("/profile_lookup", methods=["GET"])
def profile_lookup() -> tuple[str, int]:
    uid = request.args.get("id", "0")
    # VULNERABLE: idを、クォートなし(数値コンテキスト)でそのまま埋め込む。
    query = f"SELECT (SELECT username FROM users WHERE id = {uid}) AS found"
    conn = sqlite3.connect(DB_PATH)
    try:
        row = conn.execute(query).fetchone()
    except sqlite3.OperationalError as exc:
        return f"SQL error: {exc}", 500
    finally:
        conn.close()
    return f"Found: {row[0] if row and row[0] is not None else 'None'}", 200


@app.route("/profile_lookup_safe", methods=["GET"])
def profile_lookup_safe() -> tuple[str, int]:
    uid = request.args.get("id", "0")
    try:
        uid_int = int(uid)
    except ValueError:
        return "Found: None", 200
    conn = sqlite3.connect(DB_PATH)
    try:
        row = conn.execute("SELECT username FROM users WHERE id = ?", (uid_int,)).fetchone()
    finally:
        conn.close()
    return f"Found: {row[0] if row and row[0] is not None else 'None'}", 200


if __name__ == "__main__":
    threading.Thread(target=_run_internal_only_service, daemon=True).start()

    os.makedirs(DOCS_DIR, exist_ok=True)
    public_doc = os.path.join(DOCS_DIR, "public.txt")
    if not os.path.exists(public_doc):
        with open(public_doc, "w", encoding="utf-8") as f:
            f.write("This is a public document. Nothing sensitive here.\n")

    init_db()

    # VULN_APP_HOST: bind address for the main app only (defaults to loopback).
    # The internal-only service above always stays on 127.0.0.1 -- that is the
    # SSRF demo's whole premise (unreachable except from this process itself).
    bind_host = os.environ.get("VULN_APP_HOST", "127.0.0.1")
    app.run(host=bind_host, port=APP_PORT)
