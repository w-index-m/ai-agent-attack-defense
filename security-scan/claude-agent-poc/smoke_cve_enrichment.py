"""No-network regression test for the CVE enrichment layer (cve_enrichment.py).

Verifies, with a FAKE http client and fixed sample responses (the real EPSS/KEV/
OSV hosts are not required):
  1. CVE-id extraction from recon candidate strings, incl. slash shorthand.
  2. Online prioritisation: KEV-first, then EPSS, then PoC; scores + ranks.
  3. SQLite cache: a second online call makes ZERO new http requests.
  4. Offline mode: never touches http, degrades gracefully, still lists ids.
  5. Graceful degradation when a source (KEV) is unreachable.
  6. No CVE candidates -> empty result and empty markdown.

Run: python3 smoke_cve_enrichment.py   (exit 0 = all pass)
"""
from __future__ import annotations

import os
import sys
import tempfile

import cve_enrichment as ce

# Fixed sample responses (shape matches the real APIs).
SAMPLE_EPSS = {
    "CVE-2021-41773": {"epss": 0.94321, "percentile": 0.99},  # KEV + high EPSS
    "CVE-2014-0160":  {"epss": 0.97555, "percentile": 0.999}, # Heartbleed, KEV
    "CVE-2021-23017": {"epss": 0.07123, "percentile": 0.70},  # not KEV, mid
    "CVE-2018-15473": {"epss": 0.00412, "percentile": 0.40},  # low, user-enum
}
SAMPLE_KEV = {"CVE-2021-41773": "2021-11-03", "CVE-2014-0160": "2022-05-04"}
SAMPLE_POC = {"CVE-2018-15473": True}  # a public PoC for the low-EPSS one


class FakeResp:
    def __init__(self, payload, status=200):
        self._p, self.status_code = payload, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._p


class FakeHTTP:
    """Minimal requests-like stub. kev_ok=False simulates an unreachable KEV."""
    def __init__(self, kev_ok=True):
        self.calls = 0
        self.kev_ok = kev_ok

    def get(self, url, params=None, timeout=None):
        self.calls += 1
        if url == ce.EPSS_URL:
            wanted = (params or {}).get("cve", "").split(",")
            data = [{"cve": c, **ce.SAMPLE[c]} for c in wanted if c in ce.SAMPLE]
            return FakeResp({"data": data})
        if url == ce.KEV_URL:
            if not self.kev_ok:
                raise RuntimeError("kev unreachable")
            return FakeResp({"vulnerabilities": [
                {"cveID": c, "dateAdded": d} for c, d in SAMPLE_KEV.items()]})
        if url.startswith(ce.OSV_VULN_URL):
            cid = url[len(ce.OSV_VULN_URL):].upper()
            if SAMPLE_POC.get(cid):
                return FakeResp({"references": [
                    {"type": "WEB", "url": "https://www.exploit-db.com/exploits/45233"}]})
            return FakeResp({}, status=404)
        raise AssertionError(f"unexpected url {url}")


ce.SAMPLE = SAMPLE_EPSS  # used by FakeHTTP.get for EPSS rows

FAILS = []


def check(name, cond):
    print(("PASS" if cond else "FAIL"), "-", name)
    if not cond:
        FAILS.append(name)


def main():
    # 1) extraction (incl. "CVE-2021-28164/28165/34429" shorthand; junk ignored)
    cands = [
        "CVE-2021-41773（パストラバーサル→RCE）",
        "CVE-2021-28164/28165/34429（パス正規化バイパス等）",
        "要確認（旧版は複数の既知CVEあり）",
        "設定注意（開発用サーバ）",
        "CVE-2021-41773（重複）",
    ]
    ids = ce.extract_cve_ids(cands)
    check("extract expands slash shorthand + dedups + drops non-CVE",
          ids == ["CVE-2021-41773", "CVE-2021-28164", "CVE-2021-28165",
                  "CVE-2021-34429"])

    tmp = tempfile.mkdtemp()
    cache = os.path.join(tmp, "cache.db")
    online_cands = ["CVE-2021-41773 x", "CVE-2014-0160 y", "CVE-2021-23017 z",
                    "CVE-2018-15473 w"]

    # 2) online prioritisation
    http = FakeHTTP()
    res = ce.prioritize(online_cands, online=True, cache_path=cache, http=http,
                        now=1_000_000.0)
    order = [it["cve"] for it in res["items"]]
    # KEV entries first (41773, 0160), ranked by score within KEV; then non-KEV
    # by score (23017 EPSS .07 > 15473 EPSS .004 but 15473 has a PoC +0.1).
    check("KEV candidates ranked first",
          set(order[:2]) == {"CVE-2021-41773", "CVE-2014-0160"})
    check("non-KEV candidates ranked after KEV", set(order[2:]) ==
          {"CVE-2021-23017", "CVE-2018-15473"})
    by = {it["cve"]: it for it in res["items"]}
    check("Heartbleed (EPSS .97+KEV) outscores 41773 (EPSS .94+KEV)",
          by["CVE-2014-0160"]["score"] > by["CVE-2021-41773"]["score"])
    check("KEV flag + date surfaced", by["CVE-2021-41773"]["kev"] and
          by["CVE-2021-41773"]["kev_date"] == "2021-11-03")
    check("PoC signal surfaced for 15473", by["CVE-2018-15473"]["poc"] is True)
    check("PoC nudges low-EPSS above bare mid? (sanity: 15473 poc bonus applied)",
          by["CVE-2018-15473"]["score"] >= 0.004 + 0.1 - 1e-9)
    check("online run not degraded", res["degraded"] is False)
    check("ranks are 1..N", [it["rank"] for it in res["items"]] == [1, 2, 3, 4])

    # 3) cache: a second identical online call issues NO new http calls
    http2 = FakeHTTP()
    res2 = ce.prioritize(online_cands, online=True, cache_path=cache, http=http2,
                         now=1_000_050.0)
    check("second call served fully from cache (0 http calls)", http2.calls == 0)
    check("cached result matches fresh ordering",
          [i["cve"] for i in res2["items"]] == order)

    # 4) offline mode never touches http and degrades, but still lists ids
    http3 = FakeHTTP()
    res3 = ce.prioritize(online_cands, online=False, cache_path=os.path.join(tmp, "c2.db"),
                         http=http3, now=1_000_000.0)
    check("offline issues 0 http calls", http3.calls == 0)
    check("offline is degraded", res3["degraded"] is True)
    check("offline still lists all candidate ids", len(res3["items"]) == 4)

    # 5) degraded when KEV source is unreachable (fresh cache dir)
    httpK = FakeHTTP(kev_ok=False)
    res5 = ce.prioritize(online_cands, online=True,
                         cache_path=os.path.join(tmp, "c3.db"), http=httpK,
                         now=1_000_000.0)
    check("KEV failure -> sources.kev False", res5["sources"]["kev"] is False)
    check("KEV failure -> degraded True", res5["degraded"] is True)
    check("EPSS still applied despite KEV failure",
          any(it["epss"] for it in res5["items"]))

    # 6) no candidates -> empty result + empty markdown
    res6 = ce.prioritize(["要確認（なし）", "設定注意"], online=True,
                         cache_path=os.path.join(tmp, "c4.db"), http=FakeHTTP())
    check("no CVE ids -> empty items", res6["items"] == [])
    check("render empty -> no markdown", ce.render_markdown(res6) == [])

    # render smoke (JA + EN) on the real result
    md_ja = "\n".join(ce.render_markdown(res, "ja"))
    md_en = "\n".join(ce.render_markdown(res, "en"))
    check("JA markdown has disclaimer + table header",
          "候補≠成立" in md_ja and "| 優先 | CVE |" in md_ja)
    check("EN markdown has disclaimer + table header",
          "Candidate != confirmed" in md_en and "| Prio | CVE |" in md_en)

    print()
    if FAILS:
        print(f"{len(FAILS)} FAILED:", ", ".join(FAILS))
        sys.exit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
