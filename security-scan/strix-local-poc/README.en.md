# Strix local-execution PoC (no Docker required)

English translation of [`README.md`](README.md) (Japanese is the source of truth; see
that file for any future updates). Artifacts from the PoC of running
[usestrix/strix](https://github.com/usestrix/strix) v1.7.0 directly on the host without
a Docker daemon. For the full design notes see
[`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md)
(Japanese original: [`../strix-local-backend-notes.md`](../strix-local-backend-notes.md)).

> ⚠️ Strix is an authorized penetration-testing tool. Only ever point it at targets you own or have permission to test.

## Files

| File | Contents |
|---|---|
| `strix-local-backend.patch` | A 3-file diff applied to strix: adds the `local` backend, gates the Docker pre-check, and gates the caido integration per backend. |
| `poc_local_backend.py` | Verification 1, LLM-independent. Confirms that the `local` backend starts a session, executes on the host, and materializes the source tree. |
| `poc_caido_free.py` | Verification 3, LLM-independent. Confirms `create_or_reuse(backend=local)` completes without caido, with `caido_client=None` and no proxy env injected. |
| `mock_llm_server.py` | Verifications 4-5. An OpenAI-compatible mock LLM server that needs no real LLM key. It answers connectivity checks (non-streaming) with `OK`, and drives the real agent loop (streaming) through a scripted sequence of tool calls (`exec_command` → `create_vulnerability_report` → `finish_scan`), taking Strix to full completion end-to-end. `exec_command` actually reproduces the `/login` SQLi bypass in `security-scan/sqli-lab` via a real `curl`, and feeds that real result into `create_vulnerability_report`. See "Verification 4" / "Verification 5" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md) for details. |
| `mock_llm_server_deserialize.py` | Verification 6. A different scenario built by rewriting `mock_llm_server.py`'s script: swaps the vulnerability class from SQLi to insecure deserialization (pickle) → RCE via `/deserialize`, and expands the turn count from 2 steps to 5 (build payload → send → verify → file report → finish). Demonstrates that the script (tool names, arguments, turn count) can be freely swapped out. See "Verification 6" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md) for details. |
| `mock_llm_server_chain.py` | Verification 7. A script that reproduces not a single vulnerability but a two-stage attack chain — SSRF (`/fetch_url`) → IDOR (`/idor_login` → `/idor_account`) — in a single scan. Along the way, it discovered and reproduced a Strix-side behavior where the first tool call's result drops out of the later conversation context. See "Verification 7" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md) for details. |
| `mock_llm_server_juiceshop.py` | Added 2026-11-27. Targets **OWASP Juice Shop** (a third-party practice demo app, `docker run -d -p 3000:3000 bkimminich/juice-shop`) instead of this repo's own sqli-lab. `exec_command` actually reproduces, via a real `curl`, a UNION-based SQLi (`/rest/products/search`, 10 columns, closing with `'))`, pulling every table definition out of `sqlite_master`) that the user had already manually verified beforehand. Not wired into `local_scan_server.py`'s `/scan/strix` (the GUI path); like the other variants it's meant to be run manually (start this file instead of `mock_llm_server.py 8899`, then run `uv run --project <STRIX_LOCAL_DIR> strix -n -t ./ --scan-mode quick --max-budget 10` while the target listens on 127.0.0.1:3000). |
| `mock_llm_server_mass_assignment.py` | Added 2026-12-22. Swaps the vulnerability class from SQLi to mass assignment in `sqli-lab`'s `/signup` (`is_admin=true` is reflected straight into the new account). Same 5-step shape as `mock_llm_server_deserialize.py` (build payload → send → verify with a second account → file report → finish). Run to completion with a real `uv run strix` in the cloud sandbox; confirmed via `.state/agents.db` that the `exec_command` result (the real `curl` response `'is_admin': 'true'`) is the actual server response, not scripted text. For the Windows reproduction steps see "Addendum (2026-12-22): mass_assignment variant" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md). |
| `mock_llm_server_ssrf.py` | Added 2026-12-22. Swaps the vulnerability class to SSRF in `sqli-lab`'s `/fetch_url` (reaches the internal-only service's port and exfiltrates its secret). Reads the `VULN_APP_PORT`/`VULN_INTERNAL_PORT` environment variables to follow the actual ports. Run to completion with a real `uv run strix` in the cloud sandbox (HIGH, CVSS 8.6); confirmed via `.state/agents.db` that the `exec_command` result (the real `curl` response `Fetched: INTERNAL-SECRET-KEY-DO-NOT-EXPOSE`) is the actual server response, not scripted text. For the Windows reproduction steps see "Addendum (2026-12-22): ssrf variant" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md). |
| `mock_llm_server_account_enum.py` | Added 2026-12-22. Swaps the vulnerability class to account enumeration in `sqli-lab`'s `/register` (only the pre-registered `alice@example.com` returns `409`). Run to completion with a real `uv run strix` in the cloud sandbox (MEDIUM, CVSS 5.3); confirmed via `.state/agents.db` that the `exec_command` result is the actual server response, not scripted text. Note: the baseline (meant to be unregistered) side unexpectedly also returned `409` this run, but that was because the same email address had already been sent to `/register` once during a manual check just before (`KNOWN_EMAILS` is an in-process in-memory set, so it ended up depending on test ordering) — not an application bug. The dedicated check against the fixed pre-registered value `alice@example.com` (`VERIFY_CMD`) correctly confirmed the real server's `409` response. For the Windows reproduction steps see "Addendum (2026-12-22): account_enum variant" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md). |
| `mock_llm_server_xss.py` | Added 2026-12-22. Swaps the vulnerability class to reflected XSS in `sqli-lab`'s `/search` (the `q` parameter is reflected into HTML unescaped). Run to completion with a real `uv run strix` in the cloud sandbox (MEDIUM, CVSS 6.1); confirmed via `.state/agents.db` that the `exec_command` result (the raw `<script>alert(document.cookie)</script>` tag in the real `curl` response) is the actual server response, not scripted text. For the Windows reproduction steps see "Addendum (2026-12-22): xss variant" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md). |
| `mock_llm_server_traversal.py` | Added 2026-12-22. Swaps the vulnerability class to path traversal in `sqli-lab`'s `/file` (`../vulnerable_app.py` reads the application's own source code from outside `DOCS_DIR`). Run to completion with a real `uv run strix` in the cloud sandbox (HIGH, CVSS 7.5); confirmed via `.state/agents.db` that the `exec_command` result (the real source code content and an inline comment string that only exists in the source) is the actual server response, not scripted text. For the Windows reproduction steps see "Addendum (2026-12-22): traversal variant" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md). |
| `mock_llm_server_cmdi.py` | Added 2026-12-22. Swaps the vulnerability class to OS command injection in `sqli-lab`'s `/diag` (string concatenation under `shell=True` lets `;` run an arbitrary extra command). Run to completion with a real `uv run strix` in the cloud sandbox (CRITICAL, CVSS 9.8); confirmed via `.state/agents.db` that the `exec_command` result (the real `id` command output `uid=0(root) gid=0(root) groups=0(root)`) is the actual server response, not scripted text. For the Windows reproduction steps see "Addendum (2026-12-22): cmdi variant" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md). |
| `mock_llm_server_header_injection.py` | Added 2026-12-22. Swaps the vulnerability class to HTTP header injection in `sqli-lab`'s `/header_inject` (the `next` parameter is passed straight into the raw WSGI header list, so CR/LF lets an extra `Set-Cookie` header be injected). Run to completion with a real `uv run strix` in the cloud sandbox (MEDIUM, CVSS 5.4); confirmed via `.state/agents.db` that the `exec_command` result (the real raw header `Set-Cookie: hdrinj=1` in the real `curl` response) is the actual server response, not scripted text. For the Windows reproduction steps see "Addendum (2026-12-22): header_injection variant" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md). |
| `mock_llm_server_mail_header_injection.py` | Added 2026-12-22. Swaps the vulnerability class to mail header injection in `sqli-lab`'s `/contact` (CR/LF in the `to` parameter lets an extra `Bcc` header be injected into the raw message text that gets built). Run to completion with a real `uv run strix` in the cloud sandbox (MEDIUM, CVSS 6.5); confirmed via `.state/agents.db` that the `exec_command` result (the real `Bcc: attacker@evil.test` line in the real `curl` response) is the actual server response, not scripted text. For the Windows reproduction steps see "Addendum (2026-12-22): mail_header_injection variant" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md). |
| `mock_llm_server_clickjacking.py` | Added 2026-12-22. Swaps the vulnerability class to clickjacking in `sqli-lab`'s `/dashboard` (neither `X-Frame-Options` nor the `frame-ancestors` directive of `Content-Security-Policy` is sent, so it can be framed from any origin). Unlike the other scenarios, this is detected by the absence of a header rather than by an injectable parameter, so `exec_command` is built around a minimal iframe harness and a plain `curl` header check instead of an injection string. Run to completion with a real `uv run strix` in the cloud sandbox (LOW, CVSS 3.1); confirmed via `.state/agents.db` that the `exec_command` result (the real `curl` response confirming both headers are genuinely absent) is the actual server response, not scripted text. For the Windows reproduction steps see "Addendum (2026-12-22): clickjacking variant" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md). |
| `mock_llm_server_open_redirect.py` | Added 2026-12-22. Swaps the vulnerability class to the allowlist substring bypass in `sqli-lab`'s `/open_redirect` (embedding the allowed URL inside an attacker URL's own query string slips past the check). Run to completion with a real `uv run strix` in the cloud sandbox (MEDIUM, CVSS 4.3); confirmed via `.state/agents.db` that the `exec_command` result (the real `Location: https://evil.test/...` header in the real `curl` response) is the actual server response, not scripted text. For the Windows reproduction steps see "Addendum (2026-12-22): open_redirect variant" in [`../strix-local-backend-notes.en.md`](../strix-local-backend-notes.en.md). |

## Reproduction steps

```bash
# 1) Fetch strix and install dependencies
git clone https://github.com/usestrix/strix
cd strix && git checkout v1.7.0   # the patch is specific to v1.7.0; it will not apply cleanly to the latest main
uv sync

# 2) Apply the patch
git apply /path/to/strix-local-backend.patch

# 3a) Exercise the backend directly (no LLM needed)
#     Edit SRC_REPO inside poc_local_backend.py to match your target, then:
uv run python /path/to/poc_local_backend.py

# 3a') caido-independent verification (no LLM needed)
uv run python /path/to/poc_caido_free.py

# 3b) The real CLI (needs an LLM API key; run it inside the target directory)
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="anthropic/claude-sonnet-5-5"   # a LiteLLM model id
export LLM_API_KEY="<a valid key>"
uv run strix -n -t ./ --scan-mode quick --max-budget 10

# 3c) The real CLI, but with no real LLM key needed (mock LLM drives it to completion end-to-end, verifications 4-5)
#     With the target directory as ./ and sqli-lab's vulnerable_app.py already running on
#     VULN_APP_HOST=127.0.0.1, the script actually reproduces the SQLi auth bypass and reflects
#     it in the report.
python3 /path/to/mock_llm_server.py 8899 &
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run strix -n -t ./ --scan-mode quick --max-budget 10
```

## Launching from the "Run Strix" button in `vuln_triage.html` (via `scripts/local_scan_server.py`)

Once you have a working copy of Strix prepared per step 3c) above (cloned, patched, `uv sync`
done), you can launch it directly from the "Run Strix" button in the browser's
`vuln_triage.html`. See [`../local-scan-server-notes.md`](../local-scan-server-notes.md)
for details (Japanese only).

```bash
# One-time setup (same as 3c) above)
git clone https://github.com/usestrix/strix /path/to/strix
cd /path/to/strix
git checkout v1.7.0   # the patch is specific to v1.7.0; it will not apply cleanly to the latest main
git apply /path/to/strix-local-backend.patch
uv sync

# Point at your working copy's path before starting local_scan_server.py
export STRIX_LOCAL_DIR=/path/to/strix
python3 scripts/local_scan_server.py
```

If `vulnerable_app.py` / `mock_llm_server.py` aren't already running, the `/scan/strix`
endpoint itself starts them automatically (no need to launch them by hand first). The GUI
side explicitly requires a consent checkbox before it will actively send attack payloads
at this repo's own `sqli-lab` demo app. Results come back as `findings.sarif`, which
drops straight into `vuln_triage.html`'s existing SARIF import.

### On Windows: keep the screen on Windows, run only Strix on a WSL2 server

The `local` backend uses the OpenAI Agents SDK's `UnixLocalSandboxClient` (Unix-only), so
Strix cannot run through a `local_scan_server.py` started on Windows itself (confirmed on
real hardware on 2026-11-02: `run.json`'s `status` ends up `failed`). Because of that,
clicking "Run Strix" on a Windows-hosted server shows the reason and the steps right away,
without waiting several minutes (the same message appears at startup and in the
self-diagnostics).

`vuln_triage.html` is just a plain page opened in a browser; clicking a button only sends
an HTTP request to whatever URL is set in its connection settings. It doesn't care where
the server itself runs, so you can **keep the screen on the Windows browser and send only
the Strix request to a server started inside WSL2**. A server started inside WSL2 is
normally reachable from the Windows browser at `localhost` (a default WSL2 feature).

1. As usual, start `python scripts\local_scan_server.py` on Windows (PowerShell) on port
   8766 (this is where Semgrep, Trivy, gitleaks, netcheck, Cairn, etc. live).
2. In a WSL2 (Ubuntu) terminal, start a second server on port 8767. Cloning the working
   directory inside WSL itself is recommended (it's faster than a Windows-side
   `/mnt/c/...` folder).

   ```bash
   # One-time only
   curl -LsSf https://astral.sh/uv/install.sh | sh
   git clone https://github.com/w-index-m/ai-agent-attack-defense ~/ai-agent-attack-defense
   git clone https://github.com/usestrix/strix ~/strix
   cd ~/strix && git checkout v1.7.0
   git apply ~/ai-agent-attack-defense/security-scan/strix-local-poc/strix-local-backend.patch
   uv sync

   # Every time
   cd ~/ai-agent-attack-defense && git pull
   STRIX_LOCAL_DIR=~/strix VULN_APP_PORT=5100 VULN_INTERNAL_PORT=5101 \
     python3 scripts/local_scan_server.py --port 8767
   ```

   `VULN_APP_PORT=5100` avoids clashing with anything already using 5000/5001 on the
   Windows side when WSL2's "mirrored" networking mode shares ports with Windows (skip it
   if your environment doesn't clash).
3. In `vuln_triage.html`'s connection settings, set the "Strix endpoint" to
   `http://localhost:8767` (this is saved locally in the browser). From then on, only
   "Run Strix" goes to the WSL2 server; every other button still goes to the Windows
   server (8766) as before.

Audit logs are kept in a separate file per port (port 8767 writes to
`results/local-scan/audit-8767.jsonl`). Testing confirmed that if two servers write to the
same file at once, the sequence numbers collide and verification fails.

Status: confirmed on real hardware on 2026-11-03, on Windows 11 + WSL2 (Ubuntu), following
this procedure exactly — Strix ran and the SQLi auth-bypass finding made it into the
screen (also confirmed that the Windows browser reaches the WSL2 server at
`localhost:8767`). Step 2's commands are run inside the Ubuntu shell you get by typing
`wsl`, not inside PowerShell. If an old server is still running you'll get
`Address already in use`; stop it first with
`pkill -f "local_scan_server.py --port 8767"` before starting a new one.

By default the `sqli-lab` demo app starts on port 5000 (internal port 5001). If a
resident process on Windows (e.g. antivirus software) is already holding that port and
startup fails, you can change it with the `VULN_APP_PORT` environment variable before
starting `local_scan_server.py` (e.g. in PowerShell: `$env:VULN_APP_PORT="5100"`).

## Key points (see the design notes for details)

- The `local` backend uses the SDK's bundled `UnixLocalSandboxClient` to execute directly
  on the host.
- `LocalDir` expansion only permits source under the CWD (always satisfied with `-t ./`).
- caido is gated per backend. Under `local`, caido is never started and proxy tools
  degrade to "unavailable."
- External tools (nmap/ffuf/playwright) are not bundled on the host — it's safest to limit
  yourself to code-analysis-style scans.
- Note that container isolation is lost entirely in this mode.
