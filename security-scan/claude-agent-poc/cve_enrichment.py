"""CVE candidate enrichment / prioritisation layer for the Claude self-made
pentest-agent PoC.

The recon stage (gui._banner_cve) turns a service banner into a list of
*candidate* CVE strings, e.g. "CVE-2021-41773（パストラバーサル→RCE）". Those are
guesses from a version string, NOT confirmed exploitation. This module takes
such candidates and, when run online, annotates each real CVE id with:

  - EPSS  : exploitation-probability score (FIRST, https://api.first.org, keyless)
  - KEV   : whether CISA lists it as Known-Exploited-in-the-wild (keyless feed)
  - PoC   : best-effort "public exploit/PoC exists" signal (OSV advisory refs,
            keyless) -- tri-state True / False / None(unknown)

so the report / kill-chain stage can order candidates "most-actionable first".

DESIGN INVARIANTS (match the rest of this repo's PoCs):
  * Offline-first. The PoC's whole selling point is running on a mock LLM with
    NO external keys. Enrichment is therefore OPTIONAL and OFF by default:
    prioritize(online=False) never touches the network and never raises.
  * Graceful degradation. If online but a source is unreachable/times out, that
    source's fields are left None and `degraded` is set; recon and the report
    still work exactly as before -- prioritisation is simply skipped/limited.
  * Results are cached in a local SQLite file (per-source TTL) so repeated runs
    don't re-hit the APIs and so a cache warmed while online is still usable
    later offline.
  * Candidate != confirmation. EPSS/KEV prioritise candidates; they are not
    evidence that the version is actually exploitable here. The renderer makes
    this explicit.

Attribution: the idea of pulling EPSS/KEV/PoC for CVE triage follows
github.com/mukul975/cve-mcp-server (Apache-2.0). No code is copied from it; this
is an independent, lightweight client that talks only to the public intel APIs
named above.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from typing import Iterable, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CACHE = os.path.join(HERE, "cve_enrichment_cache.db")

# Public, keyless intel endpoints. Overridable via env for air-gapped mirrors.
EPSS_URL = os.environ.get("POC_EPSS_URL", "https://api.first.org/data/v1/epss")
KEV_URL = os.environ.get(
    "POC_KEV_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
OSV_VULN_URL = os.environ.get("POC_OSV_VULN_URL", "https://api.osv.dev/v1/vulns/")

# Per-source cache freshness.
EPSS_TTL = 24 * 3600          # EPSS is recomputed daily
KEV_TTL = 24 * 3600           # KEV catalogue changes slowly
POC_TTL = 7 * 24 * 3600       # advisory references change rarely

_HTTP_TIMEOUT = 8.0           # per request; kept short so online mode fails fast

# A full CVE id, plus a slash-chained shorthand tail like
# "CVE-2021-28164/28165/34429" (common in the recon candidate strings).
_CVE_RE = re.compile(r"CVE-(\d{4})-(\d{4,})((?:/\d{3,})*)", re.I)

# Hosts whose presence in an advisory reference strongly implies a public PoC.
_POC_HOST_HINTS = (
    "exploit-db.com", "packetstormsecurity", "github.com", "gitlab.com",
    "metasploit", "0day.today", "seclists.org/fulldisclosure", "vulhub",
)


def extract_cve_ids(candidates: Iterable[str]) -> list[str]:
    """Pull unique, canonical CVE ids (in first-seen order) out of the recon
    candidate strings. Expands the "CVE-2021-28164/28165/34429" shorthand into
    the three full ids. Entries with no real id (e.g. "要確認（…）", "設定注意")
    yield nothing."""
    out: list[str] = []
    seen: set[str] = set()
    for s in candidates or []:
        for m in _CVE_RE.finditer(s or ""):
            year, num, tail = m.group(1), m.group(2), m.group(3) or ""
            ids = [f"CVE-{year}-{num}"]
            for extra in re.findall(r"/(\d{3,})", tail):
                ids.append(f"CVE-{year}-{extra}")
            for cid in ids:
                cid = cid.upper()
                if cid not in seen:
                    seen.add(cid)
                    out.append(cid)
    return out


# --------------------------------------------------------------------------- #
# SQLite cache
# --------------------------------------------------------------------------- #
def _connect(cache_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(cache_path, timeout=5.0)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS epss("
        "cve TEXT PRIMARY KEY, epss REAL, percentile REAL, fetched_at INTEGER)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS kev("
        "cve TEXT PRIMARY KEY, date_added TEXT, fetched_at INTEGER)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS poc("
        "cve TEXT PRIMARY KEY, has_poc INTEGER, source TEXT, fetched_at INTEGER)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT, fetched_at INTEGER)"
    )
    conn.commit()
    return conn


# --------------------------------------------------------------------------- #
# Online fetchers -- each returns (data, ok). ok=False means the source was
# unreachable/failed; the caller degrades instead of raising.
# --------------------------------------------------------------------------- #
def _get_requests():
    try:
        import requests  # imported lazily so offline mode needs no dependency
        return requests
    except Exception:
        return None


def _fetch_epss(cve_ids: list[str], http) -> tuple[dict, bool]:
    """Return ({cve: {"epss": float, "percentile": float}}, ok)."""
    if not cve_ids:
        return {}, True
    out: dict = {}
    # The API takes a comma-separated cve= list; chunk to keep URLs sane.
    for i in range(0, len(cve_ids), 80):
        chunk = cve_ids[i:i + 80]
        try:
            resp = http.get(EPSS_URL, params={"cve": ",".join(chunk)},
                            timeout=_HTTP_TIMEOUT)
            resp.raise_for_status()
            rows = (resp.json() or {}).get("data", []) or []
        except Exception:
            return out, False
        for row in rows:
            cid = (row.get("cve") or "").upper()
            if not cid:
                continue
            try:
                out[cid] = {
                    "epss": float(row.get("epss")),
                    "percentile": float(row.get("percentile")),
                }
            except (TypeError, ValueError):
                continue
    return out, True


def _fetch_kev(http) -> tuple[dict, bool]:
    """Return ({cve: date_added}, ok) for the whole CISA KEV catalogue."""
    try:
        resp = http.get(KEV_URL, timeout=_HTTP_TIMEOUT)
        resp.raise_for_status()
        data = resp.json() or {}
    except Exception:
        return {}, False
    out: dict = {}
    for v in data.get("vulnerabilities", []) or []:
        cid = (v.get("cveID") or "").upper()
        if cid:
            out[cid] = v.get("dateAdded", "")
    return out, True


def _fetch_poc(cve_id: str, http) -> tuple[Optional[bool], str, bool]:
    """Best-effort public-PoC signal from OSV advisory references.
    Return (has_poc|None, source, ok)."""
    try:
        resp = http.get(OSV_VULN_URL + cve_id, timeout=_HTTP_TIMEOUT)
        if resp.status_code == 404:
            return None, "osv:none", True   # OSV simply has no record
        resp.raise_for_status()
        data = resp.json() or {}
    except Exception:
        return None, "", False
    for ref in data.get("references", []) or []:
        url = (ref.get("url") or "").lower()
        rtype = (ref.get("type") or "").upper()
        if rtype == "EVIDENCE" or any(h in url for h in _POC_HOST_HINTS):
            return True, "osv:ref", True
    return False, "osv:ref", True


# --------------------------------------------------------------------------- #
# Cache-aware lookups
# --------------------------------------------------------------------------- #
def _epss_lookup(conn, cve_ids, online, http, now) -> tuple[dict, bool]:
    fresh, stale = {}, []
    for cid in cve_ids:
        row = conn.execute(
            "SELECT epss, percentile, fetched_at FROM epss WHERE cve=?", (cid,)
        ).fetchone()
        if row and (now - row[2]) < EPSS_TTL:
            fresh[cid] = {"epss": row[0], "percentile": row[1]}
        else:
            stale.append(cid)
    ok = True
    if stale and online and http is not None:
        fetched, ok = _fetch_epss(stale, http)
        for cid, d in fetched.items():
            conn.execute(
                "INSERT OR REPLACE INTO epss VALUES (?,?,?,?)",
                (cid, d["epss"], d["percentile"], now),
            )
            fresh[cid] = d
        conn.commit()
    elif stale:
        ok = False  # stale data we couldn't refresh (offline) -> degraded
    return fresh, ok


def _kev_lookup(conn, cve_ids, online, http, now) -> tuple[dict, bool]:
    meta = conn.execute("SELECT fetched_at FROM meta WHERE k='kev'").fetchone()
    cache_fresh = meta and (now - meta[0]) < KEV_TTL
    ok = True
    if not cache_fresh and online and http is not None:
        catalogue, ok = _fetch_kev(http)
        if ok:
            conn.execute("DELETE FROM kev")
            conn.executemany(
                "INSERT OR REPLACE INTO kev VALUES (?,?,?)",
                [(c, d, now) for c, d in catalogue.items()],
            )
            conn.execute("INSERT OR REPLACE INTO meta VALUES ('kev','1',?)", (now,))
            conn.commit()
    elif not cache_fresh:
        ok = False
    out = {}
    for cid in cve_ids:
        row = conn.execute("SELECT date_added FROM kev WHERE cve=?", (cid,)).fetchone()
        if row:
            out[cid] = row[0] or ""
    # A warm KEV cache (even if we couldn't refresh it now) is still usable.
    if not cache_fresh and conn.execute("SELECT 1 FROM kev LIMIT 1").fetchone():
        ok = ok and online
    return out, ok


def _poc_lookup(conn, cve_ids, online, http, now) -> tuple[dict, bool]:
    out, ok = {}, True
    for cid in cve_ids:
        row = conn.execute(
            "SELECT has_poc, source, fetched_at FROM poc WHERE cve=?", (cid,)
        ).fetchone()
        if row and (now - row[2]) < POC_TTL:
            out[cid] = (None if row[0] is None else bool(row[0]), row[1])
            continue
        if online and http is not None:
            has, source, got = _fetch_poc(cid, http)
            if got:
                conn.execute(
                    "INSERT OR REPLACE INTO poc VALUES (?,?,?,?)",
                    (cid, None if has is None else int(has), source, now),
                )
                out[cid] = (has, source)
            else:
                ok = False
        else:
            ok = False
    conn.commit()
    return out, ok


# --------------------------------------------------------------------------- #
# Scoring + public API
# --------------------------------------------------------------------------- #
def _score(epss: Optional[float], kev: bool, poc: Optional[bool]) -> float:
    """Actionability score in ~[0,1.6]. KEV (real-world exploitation) dominates,
    then EPSS probability, with a small nudge for a known public PoC. When EPSS
    is missing we fall back to coarse signals so ordering still works."""
    base = epss if epss is not None else (0.5 if kev else (0.15 if poc else 0.0))
    return round(base + (0.6 if kev else 0.0) + (0.1 if poc is True else 0.0), 4)


def prioritize(
    candidate_strings: Iterable[str],
    *,
    online: bool = False,
    cache_path: Optional[str] = None,
    http=None,
    now: Optional[float] = None,
) -> dict:
    """Prioritise the CVE candidates from recon.

    Returns:
      {
        "items": [ {cve, epss, percentile, kev, kev_date, poc, poc_source,
                    score, rank}, ... ]  # sorted most-actionable first
        "degraded": bool,     # any source unavailable, or offline
        "online": bool,
        "sources": {"epss": ok, "kev": ok, "poc": ok},
        "count": int,
      }
    Never raises for network reasons; never touches the network when online is
    False. Safe to call on every report build."""
    if now is None:
        now = time.time()
    cache_path = cache_path or DEFAULT_CACHE
    cve_ids = extract_cve_ids(candidate_strings)
    result = {
        "items": [], "degraded": False, "online": bool(online),
        "sources": {"epss": True, "kev": True, "poc": True},
        "count": len(cve_ids),
    }
    if not cve_ids:
        return result

    if online and http is None:
        http = _get_requests()
        if http is None:
            online = False  # requests missing -> stay fully offline
            result["online"] = False

    try:
        conn = _connect(cache_path)
    except sqlite3.Error:
        # Cache unusable (read-only fs etc.): still return unscored ids so the
        # report can at least list them.
        result["degraded"] = True
        result["items"] = [
            {"cve": c, "epss": None, "percentile": None, "kev": False,
             "kev_date": "", "poc": None, "poc_source": "", "score": 0.0,
             "rank": i + 1}
            for i, c in enumerate(cve_ids)
        ]
        return result

    try:
        epss, e_ok = _epss_lookup(conn, cve_ids, online, http, now)
        kev, k_ok = _kev_lookup(conn, cve_ids, online, http, now)
        poc, p_ok = _poc_lookup(conn, cve_ids, online, http, now)
    finally:
        conn.close()

    result["sources"] = {"epss": e_ok, "kev": k_ok, "poc": p_ok}
    result["degraded"] = (not online) or (not (e_ok and k_ok and p_ok))

    items = []
    for cid in cve_ids:
        e = epss.get(cid)
        epss_val = e["epss"] if e else None
        pct = e["percentile"] if e else None
        is_kev = cid in kev
        poc_val, poc_src = poc.get(cid, (None, ""))
        items.append({
            "cve": cid,
            "epss": epss_val,
            "percentile": pct,
            "kev": is_kev,
            "kev_date": kev.get(cid, ""),
            "poc": poc_val,
            "poc_source": poc_src,
            "score": _score(epss_val, is_kev, poc_val),
        })
    # Most-actionable first: KEV, then score, then EPSS, then id for stability.
    items.sort(key=lambda d: (d["kev"], d["score"], d["epss"] or 0.0, d["cve"]),
               reverse=True)
    for i, it in enumerate(items):
        it["rank"] = i + 1
    result["items"] = items
    return result


def _fmt_pct(x: Optional[float]) -> str:
    return "—" if x is None else f"{x * 100:.1f}%"


def render_markdown(result: dict, lang: str = "ja") -> list[str]:
    """Render a prioritisation result as Markdown lines for the pentest report.
    Returns [] when there were no CVE candidates at all."""
    if not result or not result.get("items"):
        return []
    ja = lang != "en"
    L: list[str] = []
    if ja:
        L.append("## CVE候補の優先度付け(EPSS / KEV / PoC)\n")
        L.append("> **候補≠成立**。以下はバナー版数から推定した「既知CVE候補」を、"
                 "悪用可能性の外部指標で並べ替えたものです。EPSS(悪用確率)・CISA KEV"
                 "(実際に悪用が観測)・公開PoCの有無は**優先度付けのための指標**であり、"
                 "この対象で実際に刺さる証拠ではありません。能動検証で確認してください。\n")
        if result.get("degraded"):
            L.append("> ⚠ 取得縮退: " + _degraded_note(result, ja) + "\n")
        L.append("| 優先 | CVE | EPSS | 悪用中(KEV) | 公開PoC | 判定材料 |")
        L.append("|---|---|---|---|---|---|")
        for it in result["items"]:
            L.append(
                f"| {it['rank']} | {it['cve']} | {_fmt_pct(it['epss'])} "
                f"| {_kev_cell(it, ja)} | {_poc_cell(it['poc'], ja)} "
                f"| score {it['score']} |"
            )
        L.append("\n*並び順の根拠: KEV(実際に悪用) > EPSS(悪用確率) > 公開PoC。"
                 "「効くものから」潰すための順序です。*\n")
    else:
        L.append("## CVE candidate prioritisation (EPSS / KEV / PoC)\n")
        L.append("> **Candidate != confirmed.** These are *candidate* CVEs guessed "
                 "from banner versions, re-ranked by external exploitability signals. "
                 "EPSS (exploit probability), CISA KEV (observed in-the-wild), and "
                 "public-PoC presence are **prioritisation signals**, not proof this "
                 "target is exploitable. Confirm by active testing.\n")
        if result.get("degraded"):
            L.append("> ⚠ Degraded fetch: " + _degraded_note(result, ja) + "\n")
        L.append("| Prio | CVE | EPSS | KEV | Public PoC | Basis |")
        L.append("|---|---|---|---|---|---|")
        for it in result["items"]:
            L.append(
                f"| {it['rank']} | {it['cve']} | {_fmt_pct(it['epss'])} "
                f"| {_kev_cell(it, ja)} | {_poc_cell(it['poc'], ja)} "
                f"| score {it['score']} |"
            )
        L.append("\n*Order: KEV (in-the-wild) > EPSS (probability) > public PoC — "
                 "so you work the most-actionable candidates first.*\n")
    return L


def _kev_cell(it: dict, ja: bool) -> str:
    if it["kev"]:
        d = it.get("kev_date") or ""
        return ("はい" if ja else "yes") + (f" ({d})" if d else "")
    return "—"


def _poc_cell(poc: Optional[bool], ja: bool) -> str:
    if poc is True:
        return "あり" if ja else "yes"
    if poc is False:
        return "未検出" if ja else "none-found"
    return "—"


def _degraded_note(result: dict, ja: bool) -> str:
    s = result.get("sources", {})
    if not result.get("online"):
        return ("オフライン実行のためEPSS/KEV/PoCは未取得。キャッシュがあればそれを使用。"
                if ja else
                "offline run — EPSS/KEV/PoC not fetched; cached values used if present.")
    bad = [k.upper() for k, ok in s.items() if not ok]
    if bad:
        return (("取得失敗: " if ja else "unavailable: ") + ", ".join(bad))
    return ("一部指標が未取得。" if ja else "some signals unavailable.")


def enrich_enabled() -> bool:
    """Online enrichment is opt-in so the PoC stays offline-first by default."""
    return os.environ.get("POC_CVE_ENRICH", "").strip().lower() in ("1", "true", "yes", "on")
