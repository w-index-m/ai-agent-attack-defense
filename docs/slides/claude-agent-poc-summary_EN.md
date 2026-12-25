# CLAUDE AGENT PoC — Two-tool-driven ReAct pentest agent (results summary)

Built by Claude / no existing SDK / offline via a mock LLM
(location: `security-scan/claude-agent-poc/`)

## What it is
- A ReAct loop driven by just two tools (`http_request` / `report_finding`) — from scratch, no agent SDK.
- Runs offline against a mock LLM. No external API key; fully local and reproducible.
- Targets a built-in vulnerable lab app (:5000); **evidence is built from real responses, never fabricated.**
- Integrates 16 attack classes, port scan, knowledge graph, kill-chains, reporting and a 3D UI.
- Minimal agent core, rich toolkit.

## End-to-end flow
`1) recon → 2) attack (16 classes) → 3) knowledge graph → 4) kill-chain correlation → 5) report`

## 16 verified vulnerability classes
All driven by the agent, confirmed by real responses.

| Group | Classes (OWASP / CWE) |
|---|---|
| Core (3) | SQLi 8 patterns (A03/CWE-89), cmdi (A03/CWE-78), traversal (A01/CWE-22) |
| Strix-parity (9) | xss (CWE-79), ssrf (A10/CWE-918), open_redirect (CWE-601), header_injection (CWE-113), mail_header_injection (CWE-93), mass_assignment (CWE-915), account_enum (CWE-204), clickjacking (CWE-1021), deserialize (A08/CWE-502) |
| App-specific (4) | second-order SQLi (CWE-89), idor/BOLA (CWE-639), csrf (CWE-352), session fixation (CWE-384) |

Note: idor/csrf/fixation need session (cookie) persistence, so a per-run `requests.Session` and `cookies` were added to `http_request`.

## Recon upgrade (port scan)
- TCP-connect + banner grab per port as a pseudo-client (zgrab2-like). Ports expanded **15 → 58**.
- Covers DB/cache/admin UI/mail/RPC/SMB/Docker/VNC and more.
- Banner version → **known-CVE candidates**:
  - Apache 2.4.49 → CVE-2021-41773, nginx<1.21 → CVE-2021-23017, OpenSSH 8.5-9.7 → CVE-2024-6387, vsftpd 2.3.4 → CVE-2011-2523, Squid / Exim / MySQL / Redis, etc.
- Hover a port tile for `<port>/tcp result`: service/banner/CVE candidates/test type.
- Note: CVE candidates are banner-version **guesses (confirm)**, not active exploitation.

## Knowledge graph (Fact-Intent)
- Cairn-style memory: accumulate recon (open ports) and attack (findings) facts **across runs**.
- Legend: **host ▶ attack surface (open ports) ▶ detected attack (class:severity) ▶ risk (outcome)**.
- Repeated runs build up knowledge; the whole picture fits one screen.

## Kill-chains (Strix recon × Cairn correlation)
Correlate accumulated facts into combined attack paths no single module reports (only paths with supporting facts).
- **[CRITICAL] Full host takeover (RCE)**: recon→traversal/SQLi foothold→cmdi/deserialize root→lateral+backdoor→takeover
- **[CRITICAL] Full data breach**: SQLi UNION extract→second-order SQLi dumps DB→IDOR every user's PII→impersonation
- **[CRITICAL] SSRF internal pivot**: SSRF fetch internal metadata (secret)→cloud creds→internal pivot
- **[HIGH] Session takeover**: XSS steal cookie / fixation / CSRF→session hijack→impersonation

## Report export (Markdown, JA/EN)
"Report (MD)" button / `/report` generates and downloads a report from accumulated facts.
- Summary (counts by severity) / coverage table (every class × OWASP × CWE).
- Per finding: how it leaks / example payload / OWASP & CWE one-liners / risk / impact / real evidence / fix.
- Combined attack paths (kill-chains) / recommended mitigations.
- **Built only from accumulated real responses (facts); no unsupported claims.**

## Absorbed OSS strengths (Claude-Driven)
- **Strix**: per-class recon/exploit modules, scan-mode (quick / deep=all 16), banner → CVE version check.
- **Cairn**: Fact-Intent knowledge graph (memory), accumulation across runs, correlate facts → kill-chains.
- **CAI / METATRON / PentestGPT**: structured report / DB-record idea, OWASP/CWE framework mapping, coverage presentation.

## Important caveat (honest scope)
Class "confirmation" is verified against the **built-in vulnerable lab app (:5000)**.
- recon (ports/banner/CVE candidates) is a real measurement against the given TARGET host.
- But per-class scenarios use fixed mock-LLM scripts (for :5000's fixed paths), so pointing them at a real app like Juice Shop is a **technique demo, not confirmation**.
- For real apps, use `auto_vuln_scanner.py` etc. tuned to the target's actual paths.
- CVE candidates are banner-version guesses, not actively exploited confirmations.

## The crux: candidate != confirmed (Juice Shop)
A real scanner's detection is a "candidate"; it becomes confirmation only after a manual check. Both happened on Juice Shop.

- **x Product-search UNION = false positive**: UNION on `/rest/products/search` made the scanner flag a "candidate", but `q='` (one quote) returns success with 0 rows and **no error** → this build is not injectable here. The scanner's `confirm by hand` note was right (the diff was just a different search term → empty).
- **o Login SQLi = real confirmation**: `email=admin@juice-sh.op'--` on `/rest/user/login` comments out the password check → returns an **admin JWT** (`authentication.token`) = auth bypass. The JWT holds the admin record (email/MD5/role) = real data extracted.
- **The lesson**: 1) understand the technique via mock → 2) detect a "candidate" via real scan → 3) judge true/false by hand → 4) confirm impact with real data. **Never treat a candidate as confirmed** — that discipline avoids false positives.
- Details: `security-scan/claude-agent-poc/real-scan-results.md`.

## How to run (WSL2 / offline)
```bash
git pull
pip install flask requests
python3 security-scan/sqli-lab/vulnerable_app.py   # target (:5000/:5001)
python3 security-scan/claude-agent-poc/gui.py        # GUI (:5500)
# open http://127.0.0.1:5500/ -> Full scan
```

## Summary
- A 2-tool minimal agent runs recon→16 attacks→knowledge graph→kill-chains→report end to end.
- three.js bundled + mock LLM = fully offline. JA/EN UI and JA/EN reports.
- Strix/Cairn/CAI/METATRON/PentestGPT strengths unified, Claude-Driven.
