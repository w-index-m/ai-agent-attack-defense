# Design notes: running Strix locally (a Docker-free `local` backend)

English translation of [`strix-local-backend-notes.md`](strix-local-backend-notes.md)
(Japanese is the source of truth; see that file for any future updates).

Subject: research notes on running [usestrix/strix](https://github.com/usestrix/strix)
v1.7.0 directly on the host (e.g. a Claude Code cloud sandbox) without a Docker daemon.

> ⚠️ Strix is an authorized penetration-testing tool. Only ever point it at targets you own or have permission to test.

## Background

Strix isn't designed to "just work once you add an LLM API key" — it **launches an
isolated Docker container for the scan target and runs its agent (LLM ↔ tools) inside
that container**. So there are really two hard prerequisites:

- An LLM API key (`STRIX_LLM` / `LLM_API_KEY`, a LiteLLM model id)
- **A running Docker daemon**

Cloud sandboxes typically have no Docker-in-Docker (`docker info` is unreachable), so the
official local CLI mode doesn't work as-is. The managed version (app.strix.ai) can also be
blocked by network policy from reaching `app.strix.ai`.

> **Correction (2026-10-18)**: the above is environment-dependent. Re-checking in a
> different session (a Claude Code cloud execution environment), the `docker`/`dockerd`
> binaries turned out to be bundled, and manually starting `dockerd` let real containers
> run (`docker run hello-world` and so on worked; that environment used cgroup v1 with
> fairly broad capabilities). **"Cloud sandboxes don't have Docker-in-Docker" is not a
> general rule — it depends on each execution environment's own container runtime
> configuration.** However, that environment hit a different wall (its network allowlist
> blocked nearly every LLM provider and distribution source — everything except
> `api.anthropic.com` was refused, including the official Ollama site, GitHub Releases,
> and OpenRouter), so no LLM endpoint could be reached in the end and Strix still couldn't
> run. See the "Verification in a cloud sandbox" section of
> [`strix-local-poc/windows-wsl-ollama-setup.md`](strix-local-poc/windows-wsl-ollama-setup.md)
> for details (Japanese only).

## Execution flow (code map)

```
strix/interface/main.py            entry point (project.scripts: strix=...main:main)
  └─ interface/cli.py  run_cli()    args → scan_config
       └─ core/runner.py  run_strix_scan()
            ├─ runtime/session_manager.create_or_reuse()   ← starts the sandbox
            │     └─ runtime/backends.get_backend(name)    ← dispatches on STRIX_RUNTIME_BACKEND
            └─ agent loop (LLM ↔ tools/*)
```

- `runtime/backends.py`: a **registry** that picks a backend based on
  `STRIX_RUNTIME_BACKEND` (default `docker`). `register_backend(name, fn,
  supports_bind_mounts=...)` lets you add a custom backend.
- `runtime/docker_client.py`: subclasses the openai-agents SDK's `DockerSandboxClient` to
  grant the container NET_ADMIN/NET_RAW (for raw sockets, e.g. `nmap -sS`) and a
  `host.docker.internal` gateway.
- The `tools/shell` `exec_command` tool is **provided by the SDK itself**
  (`agents.sandbox.capabilities.tools.shell_tool.ShellTool`). Every command the agent runs
  goes through the sandbox session — in other words, "the session *is* the execution
  environment."

## Conclusion: no need to write this from scratch

The openai-agents SDK **already bundles a `UnixLocalSandboxClient` (a local Unix
sandbox)**.

```
.venv/.../agents/sandbox/sandboxes/unix_local.py
  class UnixLocalSandboxClient     # create() returns a session
  class UnixLocalSandboxSession    # runs commands directly on the host; workspace = manifest.root (the host filesystem)
```

The Docker backend (`_docker_backend`) is really just "construct the SDK's Client and
return a session," so swapping it out for the Unix version is enough.

## Implementation (a new backend, ~15 lines)

Add to `strix/runtime/backends.py`:

```python
async def _unix_local_backend(
    *, image, manifest, exposed_ports, bind_mounts=None,
):
    # image and bind_mounts are unused — the host filesystem is already the workspace
    from agents.sandbox.sandboxes.unix_local import (
        UnixLocalSandboxClient, UnixLocalSandboxClientOptions,
    )
    client = UnixLocalSandboxClient()
    options = UnixLocalSandboxClientOptions(exposed_ports=exposed_ports)
    session = await client.create(options=options, manifest=manifest)
    await session.start()
    return client, session

# No bind-mount support (= the source is materialized via manifest entries instead)
register_backend("local", _unix_local_backend, supports_bind_mounts=False)
```

To launch it:

```bash
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="anthropic/claude-sonnet-5-5"   # a LiteLLM model id
export LLM_API_KEY=...
uv run strix -n -t ./ --scan-mode quick --max-budget 10
```

Since `get_backend()` dispatches on `STRIX_RUNTIME_BACKEND`, the existing Docker path is
left untouched.

## Caveats (this is where the real work is)

| # | Issue | Details |
|---|---|---|
| ① | External tools aren't bundled | nmap / ffuf / caido (the proxy) / playwright etc. ship inside the Docker image. None of that exists locally — you'd need to install whatever tools you actually want via `apt`/`pip` on the host yourself. |
| ② | `UnixLocalSandboxSession` can't honor manifest users/groups | It explicitly does not support the manifest's user/group settings (stated directly in its code). Since `session_manager._host_identity_env` pushes uid/gid, the `local` path needs an adjustment so it isn't passed through. |
| ③ | Built around caido | The Docker backend connects to an in-container proxy (port 48080) via `bootstrap_caido()` at startup. There's no such thing locally — you'd either have to run caido on the host yourself, or disable the `proxy`-tool-dependent flow. |
| ④ | Loss of isolation (the most important point) | Giving up Docker isolation means tool execution happens directly on the host — the "attack execution environment" becomes the host itself. Only ever target something you have the rights to. `nmap -sS` and similar need root/capabilities. |
| ⑤ | Bind mounts vs. materialization | With `supports_bind_mounts=False`, `session_manager.build_manifest_entries()` expands the source into the workspace via `LocalDir`. Local code analysis with `-t ./` works fine this way. |

## Recommended scope (minimal PoC)

Limiting scope to `-t ./` (static analysis of local code, i.e. a code_review-style scan)
removes the need for network-facing tools (nmap/caido), sidestepping most of ①③④. That's
the realistic starting point for a PoC. A real scan still needs an LLM API key.

## Confirmed facts (verified in this environment)

- `uv sync` installs dependencies; `uv run strix --help` works correctly (v1.7.0).
- `docker info` is unreachable (a real scan via the local CLI is not possible here).
- `strix cloud login` gets a 403 reaching `app.strix.ai` due to network policy (the proxy
  refuses the CONNECT).
- Confirmed `unix_local.py` exists in the SDK.

## PoC results (implemented and verified)

Patched the 2 files described in the design, ran the PoC, and confirmed it works.
Patch: [`strix-local-poc/strix-local-backend.patch`](strix-local-poc/strix-local-backend.patch)
Verification script: [`strix-local-poc/poc_local_backend.py`](strix-local-poc/poc_local_backend.py)

### The patch applied (3 files)

1. `strix/runtime/backends.py`: added `_unix_local_backend` and registered it under
   `_BACKENDS["local"]`. Also added a **per-backend registry for caido support**
   (`_CAIDO_BACKENDS`, default `{"docker"}`) and `backend_supports_caido()`. Added a
   `supports_caido` argument to `register_backend`.
2. `strix/interface/main.py`: gated the Docker pre-checks (`check_docker_installed` /
   `pull_docker_image`) so they only run when `settings.runtime.backend == "docker"`.
3. `strix/runtime/session_manager.py`: **gated caido integration in `create_or_reuse` per
   backend**. For backends that don't support caido (`local`), it now (a) doesn't inject
   the caido proxy env vars (`http_proxy`/`https_proxy`/`ALL_PROXY`), (b) uses
   `exposed_ports=()`, (c) skips `resolve_exposed_port` and `bootstrap_caido`, and (d)
   leaves `caido_client=None`. Proxy tools fall back on the existing graceful-degradation
   path (`_ctx_client` being `None` → reported as "unavailable").

### Verification 1: exercising the backend directly (LLM-independent)

Running `poc_local_backend.py` via `uv run python`:

- `supported_backends()` → `['docker', 'local']`; `get_backend('local')` resolves fine.
- Even with `DOCKER_HOST=unix:///nonexistent-docker.sock`, **the session still starts
  successfully** (a `UnixLocalSandboxSession`). It never touches the Docker daemon at all.
- `session.exec(...)` actually **executes on the host** (`uname -a` reports the real host,
  `whoami=root`, `python3 --version=3.13.16`).
- `LocalDir` materializes the target source into the workspace; `ls repo` shows
  `netcheck / scripts / security-scan / …`.
- Ran the target repo's own `scripts/summarize.py` inside the session, and it completed
  (exit 0).

### Verification 2: wiring up the real CLI (`strix -n -t ./ --scan-mode quick`)

Starting the CLI with `STRIX_RUNTIME_BACKEND=local`:

- Before the patch: the startup Docker pre-check immediately halts with
  `DOCKER NOT AVAILABLE`.
- After the patch: gets past the Docker gate, through environment validation, and all the
  way to the **LLM preflight connection** — it only stops on `invalid x-api-key` because
  of the dummy key (reaching `api.anthropic.com` itself succeeded). → **The only remaining
  requirement is a valid LLM API key.** With a real key it would proceed into the agent
  loop via the local-session startup already proven in Verification 1.

### Verification 3: caido-independence (calling `create_or_reuse` with `local` directly)

Running `poc_caido_free.py`:

- `backend_supports_caido('local')=False` / `('docker')=True`.
- `create_or_reuse(backend=local)` returns a session **without ever calling the caido
  bootstrap**.
- `bundle["caido_client"] is None` (proxy tools degrade to "unavailable" — it doesn't
  crash).
- No caido proxy env is injected into the session (`echo $http_proxy $ALL_PROXY` comes
  back empty).
- Materializing the target source and `session.exec` both work normally.

→ This confirms the `local` backend **works completely without a caido sidecar**. For
code-analysis-style scans (any flow that doesn't use the `proxy` tool), you can run it with
no extra external dependency.

### Additional real behavior discovered during the PoC (supplementary design notes)

- **The `base_dir = Path.cwd()` constraint**: the SDK's `LocalDir` expansion rejects a
  source that isn't under the CWD with `LocalDirReadError (outside_base_dir)` (unless a
  source grant is given). Strix's normal usage, `-t ./` (target = current directory),
  always satisfies this, so it's harmless in practice. Targeting something outside the CWD
  needs either a source grant or moving the target under the CWD.
- **The Docker pre-check always runs unconditionally**: `main.py`'s
  `check_docker_installed` / `pull_docker_image` run without even looking at the backend
  setting, so gating them as described above is essential even under `local`.
- Symlinks aren't supported by `LocalDir` expansion (`symlink_not_supported`). It's safest
  to pass a tree with links like `.git` excluded.

### Verification 4: end-to-end completion with a mock LLM (no real LLM key needed, 2026-10-25)

"End-to-end scan completion with a real LLM key" was still unverified as of Verification
2, but it turned out that an **end-to-end run doesn't need a real LLM key at all**: a local
mock LLM server
([`strix-local-poc/mock_llm_server.py`](strix-local-poc/mock_llm_server.py)) that answers
the genuine requests Strix itself sends according to a script was enough to prove the run
completes end to end. Zero external network traffic, zero cost.

**Two stumbling blocks (and their causes):**

1. **Was returning a non-streaming response** — Strix was sending `stream:true`, but the
   server was answering with a single JSON blob, so the official OpenAI SDK's
   `AsyncStream` couldn't parse it and halted with
   `'tuple' object has no attribute 'choices'`. Fixed by switching to a proper
   **streaming (SSE) format**.
2. **Wasn't using `Transfer-Encoding: chunked`, just closing the connection to mark the
   end** — the same error recurred. Fixed by switching to explicit HTTP/1.1 chunked
   transfer encoding.
3. **Was always streaming** — the connectivity check ("Reply with just 'OK'") turned out
   to actually be a **non-streaming** request, so the same error came back a third time.
   Strix CLI's terse error display (`LLM CONNECTION FAILED`) wasn't enough to diagnose
   this, so I called `strix.interface.main.warm_up_llm()` directly to get a full stack
   trace, and traced it through `strix/interface/main.py` →
   `strix/interface/scan_setup.py` → `strix/config/models.py` →
   `agents/models/openai_chatcompletions.py`'s `get_response()` (non-streaming only).
   **Finally fixed it by branching on the request's `stream` field** — plain JSON when
   absent, chunked SSE when present.

**Completion result:**

```bash
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
python3 strix-local-poc/mock_llm_server.py 8899 &   # in another terminal, or in the background
uv run strix -n -t ./ --scan-mode quick --max-budget 10
```

- Reached `Penetration test initiated` → `in progress` → `completed`.
- The mock instructed `exec_command(cmd="ls -la && pwd")` → **`ls` genuinely ran on the
  host** (`Process exited with code 0`, execution time 0.0166 seconds), returning a real
  directory listing.
- The mock instructed `finish_scan(...)` → the scripted text flowed through the real
  report-generation pipeline and was actually written out as
  `strix_runs/<run_id>/penetration_test_report.md` / `findings.sarif` / `coverage.json`.
- Cost `$0.0000`, 0 billed LLM requests (the mock itself can't literally be "zero
  requests," but zero requests hit any paid API).
- As a side effect, this surfaced Strix's **actual full system prompt** and its **actual
  48 tool definitions** (`exec_command`, `apply_patch`, `finish_scan`, etc., with exact
  JSON schemas). It also revealed that `finish_scan` has a fairly strict design — "root
  agent only," "all fields required, no extra properties allowed," and so on.
- The only failure was telemetry delivery (`strix.gateway.scarf.sh`), blocked by this
  sandbox's network restrictions — a harmless error with no effect on the scan itself.

→ **This produced a free, zero-cost reproduction environment that's good enough for
detection-signature research: the "brain" (the LLM's judgment) is a scripted fake, but the
"hands and feet" (actual tool execution, logging, report generation) are real.**

### Verification 5: real report generation via `create_vulnerability_report` (no real LLM key needed, 2026-10-26)

Verification 4 only exercised `exec_command` → `finish_scan`; Strix's **actual
vulnerability-reporting feature** (`create_vulnerability_report`, whose schema is fairly
strict — 8 required CVSS breakdown fields, white-box code locations, a mandatory
`counterevidence` field, and more) was still unverified. The mock LLM's script was
extended to actually **file, via the real `create_vulnerability_report` tool**, the SQLi
auth-bypass already manually confirmed in `security-scan/sqli-lab` (the `admin' --` bypass
of `/login`; see `verification-log.ja.md`), to verify the real reporting pipeline
end to end.

**The script's flow** (implemented in `strix-local-poc/mock_llm_server.py`):

1. Connectivity check (`OK`, non-streaming) — same as Verification 4
2. `exec_command(cmd="curl ... /login?username=admin%27%20--&password=x")` — sends a real
   HTTP request to the real `vulnerable_app.py` (started bound to 127.0.0.1:5000 via
   `VULN_APP_HOST`, alongside the target directory), **actually reproducing the bypass**
3. `create_vulnerability_report(...)` — calls it with the real response body from the step
   above as `evidence`, the real source lines (`vulnerable_app.py` lines 58-61 and 65) as
   `fix_before`/`fix_after` in `code_locations`, and a CVSS vector
   (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`) in `cvss_breakdown`
4. `finish_scan(...)` — summarizes that one report has been filed

**Result:**

```bash
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
python3 strix-local-poc/mock_llm_server.py 8899 &
uv run strix -n -t ./ --scan-mode quick --max-budget 10
```

- The `create_vulnerability_report` call **was accepted normally, including its own
  validation**, and `Penetration test in progress` showed `Vulnerabilities 1 / CRITICAL: 1`
  at that point.
- Under `strix_runs/<run_id>/`, the real reporting pipeline produced
  `vulnerabilities/vuln-0001.md` / `vulnerabilities.json` / `vulnerabilities.csv` /
  `findings.sarif` (CWE-89, with `security-severity: 9.1`), and confirmed that the
  `evidence`, `technical_analysis`, PoC, and `code_locations`'
  `fix_before`/`fix_after` fed in via the script were reflected exactly as given.
- Cost `$0.0000`. Confirmed reproducible by starting completely from scratch — a fresh
  `git clone` + `v1.7.0` checkout + patch application.

→ Verified, for free and at zero cost, that **a "known finding driven by a script" can be
pushed all the way through Strix's actual vulnerability-reporting, CVSS-scoring, and
SARIF/CSV/Markdown output pipeline.** The part where "a real LLM discovers it on its own"
remains unverified (the same limitation as Verification 4).

### Verification 6: the script's vulnerability class and turn count can be freely swapped out (2026-10-27)

The mock LLM in Verifications 4-5 (`mock_llm_server.py`) ran a fixed script: "confirm the
SQLi auth bypass once → file a report → finish." To verify this **isn't tied to a specific
vulnerability class or turn count, and can be freely swapped out just by rewriting the
script** (its if/elif branches and tool arguments), a different scenario was actually
built and tested.

**Changes** (`mock_llm_server_deserialize.py`, as a diff from `mock_llm_server.py`):

- **Vulnerability class**: SQLi auth bypass → RCE via insecure deserialization in
  `/deserialize` (calling `pickle.loads()` on attacker-controlled data, CWE-502).
- **Turn count**: 2 steps (`exec_command` → `create_vulnerability_report`) →
  **5 steps** (① build payload → ② send → ③ verify the execution result →
  ④ `create_vulnerability_report` → ⑤ `finish_scan`).
- **The contents of exec_command**: a `curl`-based SQLi check → a 3-step command sequence:
  "generate a base64-encoded pickle payload whose `__reduce__` runs
  `os.system("id > /tmp/pickle_rce_proof.txt")` → POST it to `/deserialize` → `cat` the
  proof file to confirm."

**Result**: it completed without a hitch after the change, with zero changes to Strix's
own code (the side that interprets the script) — only the script file itself was rewritten.

```
Penetration test completed
Target  /tmp/strix_deser_target
Vulnerabilities  CRITICAL: 1 (Total: 1)
Cost $0.0000 · Tokens 0
```

The generated `vulnerabilities/vuln-0001.md` correctly came out as CVSS 9.8 (RCE, so
confidentiality/integrity/availability are all `H`) with CWE-502. More importantly, the
contents of `/tmp/pickle_rce_proof.txt` turned out to be the real output of the `id`
command (`uid=0(root) gid=0(root) groups=0(root)`, since this sandbox's process ran as
root) — confirming that **this was genuine OS command execution via `exec_command`, not a
fabrication.**

→ Confirmed that **the mock LLM's script is a general-purpose mechanism: tool names,
arguments, turn count, and target vulnerability class can all be freely customized.**
Verifying a new vulnerability class doesn't require touching Strix itself or the patch —
only the script file needs to change.

### Verification 7: reproducing an "attack chain" rather than a single vulnerability, plus a known behavior where the first tool call's result drops out of the later conversation (2026-10-27)

Verifications 4-6 each involved a single vulnerability (SQLi, or deserialization RCE).
This repository's `shared/taxonomy.json` has an `attack_chain` field describing chains of
multiple linked vulnerabilities (though its existing entries are a fixed list for specific
scenarios, not a general definition of patterns like SSRF/IDOR chains — so this wasn't
literally "checked against an existing definition"; stating that plainly here rather than
overclaiming it). Instead, **actually chaining two vulnerabilities together in a single
scan** demonstrated that the mock LLM's script isn't limited to confirming one isolated
vulnerability.

**The chain's contents** (`security-scan/sqli-lab/vulnerable_app.py`):

1. **SSRF** (`/fetch_url`): using an endpoint with no restriction on the target URL to
   fetch the secret from an internal-only service (127.0.0.1:5001) that isn't directly
   reachable from outside.
2. **IDOR** (`/idor_login` → `/idor_account`): staying logged in as a low-privilege
   account (alice) but changing only the `user_id` parameter to pull the admin account's
   (user_id=3) information (a recovery code).

The script ran in 5 steps (① SSRF → ② IDOR login → ③ IDOR pivot →
④ `create_vulnerability_report` → ⑤ `finish_scan`), filing it as a single chained report
(CVSS 7.7, CWE-918).

**Execution result and a known behavior discovered along the way:**

- `/fetch_url`, `/idor_login`, and `/idor_account` all showed up as real requests in the
  target app's actual access log (`vulnerable_app.py`'s Werkzeug log recorded
  `GET /fetch_url?...` / `GET /idor_login?...` / `GET /idor_account?...`, all with status
  200), confirming all three steps actually ran on the host.
- The result of the IDOR pivot
  (`Account 3: {...'private_note': 'Admin recovery codes: 1234-5678'}`) was recorded
  verbatim as the execution result in Strix's own session state (`.state/agents.db`).
- On the other hand, **the first step's (SSRF's) tool-call result alone never showed up in
  any later conversation context (the `messages` array of the next request to the mock
  LLM) across two independent runs, including a fresh clean-state re-run.** The target
  app's access log did confirm `GET /fetch_url?...` returning 200, so **the command itself
  definitely ran on the host** — but its result had dropped out of Strix's own
  conversation history (only the first step's execution result was ever missing from every
  later request sent to the model).

  To double-check reproducibility, I read `/tmp/mock_llm/requests.jsonl` directly (the raw
  log of every request the mock side received) and confirmed that the request for step 3
  had only 2 messages (the system prompt plus the initial user input) instead of the 4 it
  should have had if it included step 2's SSRF result, and that from step 4 onward the
  conversation history only ever started from the IDOR login's result.

→ **Discovered a previously-undocumented Strix-side behavior: "the first tool call's
result can drop out of the conversation-context construction under the `local` backend."**
Since the command itself definitely did run (the real effect/execution is genuine), it had
no effect on the report's content in this case (where the script hard-codes the evaluation
result anyway) — but **in real-world use, where the premise is "a real LLM reasons about
its own past actions to decide what to do next," this behavior could plausibly cause real
harm: step 2 onward proceeding without ever having seen step 1's observed result.**
Pinning down the root cause (a Strix bug, versus something specific to the `local`
backend's implementation) was out of scope for this PoC; the work here stopped at
confirming the phenomenon is reproducible.

### Unverified (out of scope for this PoC)

- End-to-end scan completion with a real LLM key, **driven by genuine intelligence**
  (Verifications 4-5 are mechanical completions driven by a script, not an AI actually
  reasoning its way to a finding).
- The dynamic-scan (live_test) flow that uses the `proxy` tool. Traffic-capture-based
  approaches can't be used under `local`, since there's no caido (fine as long as you stay
  within code-analysis-style scans).
- Dynamic scans that need external tools such as nmap (not installed on the host).

## Addendum (2026-12-22): mass_assignment variant run to completion in a cloud sandbox, plus real-hardware steps

Using `mock_llm_server_mass_assignment.py` (the same 5-step script shape as Verification
6's `mock_llm_server_deserialize.py`), swapped the vulnerability class to mass assignment
in `sqli-lab`'s `/signup` (`is_admin=true` is reflected straight into the new account), and
ran `uv run strix` to completion end-to-end in the cloud sandbox.

A stumbling block: pointing `-t ./` directly at the root of the `strix` repo's own checkout
fails, because `.venv` (which includes symlinks created by uv) isn't supported by `LocalDir`
expansion and raises `LocalDirReadError` (consistent with the known constraint above that
"symlinks aren't supported by `LocalDir` expansion"). The target needs to be a clean
directory containing only the plain target files, with no `.venv`/`.git`.

```bash
mkdir -p /tmp/strix_target_mass_assignment
cp security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_mass_assignment/
```

Reading `.state/agents.db` directly (the `agent_messages` table, `message_data` column)
confirmed that `exec_command`'s `output` is the actual server response
(`Account created: {'username': 'attacker', 'password': 'pw123', 'is_admin': 'true'}`)
and not scripted text. This confirms that the result was a genuine `curl` hit against a
live `/signup`, not a "fabricated report" produced by the script.

### Reproduction on real Windows hardware (WSL2)

Behavior on Windows itself hasn't been verified, but the procedure from
"Addendum (2026-10-27): the mock-LLM variant (Verifications 4-5) fully reproduced on WSL
too" in `windows-wsl-ollama-setup.md` should carry over directly if you just swap the
script and the target.

```bash
# 1) Install uv (first time only)
curl -LsSf https://astral.sh/uv/install.sh | sh
source $HOME/.local/bin/env

# 2) Fetch both repos, and apply the local-backend patch to strix (first time only)
git clone https://github.com/w-index-m/ai-agent-attack-defense.git ~/ai-agent-attack-defense
git clone https://github.com/usestrix/strix ~/strix
cd ~/strix && git checkout v1.7.0 && uv sync
git apply ~/ai-agent-attack-defense/security-scan/strix-local-poc/strix-local-backend.patch

# 3) sqli-lab's dependencies (a venv is recommended; WSL's stock Python refuses pip install under PEP 668)
python3 -m venv ~/venv && source ~/venv/bin/activate
pip install flask requests

# 4) Start the vulnerable target app (ports fixed at 5100/5101 to match mock_llm_server_mass_assignment.py's hard-coded values)
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 VULN_INTERNAL_PORT=5101 python3 vulnerable_app.py &

# 5) Start the mass_assignment mock LLM server
mkdir -p /tmp/mock_llm_mass_assignment
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
python3 mock_llm_server_mass_assignment.py 8899 &

# 6) Prepare the scan target as a clean directory under the CWD containing no .venv/.git
#    (don't target the strix checkout itself, to avoid symlink_not_supported)
mkdir -p /tmp/strix_target_mass_assignment
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_mass_assignment/

# 7) Run it
cd /tmp/strix_target_mass_assignment
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

On success, you should see `Penetration test completed` / `Vulnerabilities CRITICAL: 1
(Total: 1)` / `Cost $0.0000`, with a report titled "Mass Assignment in /signup allows
privilege escalation via is_admin" written out to
`strix_runs/<run-name>/vulnerabilities/vuln-0001.md` (this should match the cloud
sandbox's run exactly).

## Addendum (2026-12-22): ssrf variant run to completion in a cloud sandbox, plus real-hardware steps

Using `mock_llm_server_ssrf.py` (the same 5-step script shape), swapped the vulnerability
class to SSRF in `sqli-lab`'s `/fetch_url` (exfiltrating the internal-only
`internal_only_service`'s secret), and ran `uv run strix` to completion end-to-end in the
cloud sandbox (**HIGH, CVSS 8.6**).

Unlike `mock_llm_server_mass_assignment.py`, this script also reads the `VULN_APP_PORT` /
`VULN_INTERNAL_PORT` environment variables itself and reflects them into the payload's
port number (a lesson learned from an earlier `auto_vuln_scanner.py` real-hardware check,
where exactly this kind of missing environment-variable configuration caused a false
negative).

Reading `.state/agents.db` directly confirmed that `exec_command`'s `output` is the actual
server response (`Fetched: INTERNAL-SECRET-KEY-DO-NOT-EXPOSE`) and not scripted text. The
second call (swapping `127.0.0.1` for `localhost`) returned the identical real response
too, confirming this wasn't a coincidence.

### Reproduction on real Windows hardware (WSL2)

Behavior on Windows itself hasn't been verified, but it should reproduce the same way as
the `mass_assignment` variant, just swapping the script and the target.

```bash
# 1-3) Installing uv, patching strix with the local backend, and installing sqli-lab's
#      dependencies are the same as the mass_assignment variant (see above)

# 4) Start the vulnerable target app (mock_llm_server_ssrf.py reads VULN_APP_PORT /
#    VULN_INTERNAL_PORT from the environment, so set the same values for both)
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 VULN_INTERNAL_PORT=5101 python3 vulnerable_app.py &

# 5) Start the ssrf mock LLM server (passing the same environment variables through)
mkdir -p /tmp/mock_llm_ssrf
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 VULN_INTERNAL_PORT=5101 python3 mock_llm_server_ssrf.py 8899 &

# 6) Prepare the scan target as a clean directory under the CWD containing no .venv/.git
mkdir -p /tmp/strix_target_ssrf
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_ssrf/

# 7) Run it
cd /tmp/strix_target_ssrf
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

On success, you should see `Penetration test completed` / `Vulnerabilities HIGH: 1
(Total: 1)` / `Cost $0.0000`, with a report titled "SSRF in /fetch_url discloses an
internal-only service's secret" written out to
`strix_runs/<run-name>/vulnerabilities/vuln-0001.md` (this should match the cloud
sandbox's run exactly).

## Addendum (2026-12-22): account_enum variant run to completion in a cloud sandbox, plus real-hardware steps

Using `mock_llm_server_account_enum.py` (the same 5-step script shape), swapped the
vulnerability class to account enumeration in `sqli-lab`'s `/register` (only the
pre-registered `alice@example.com` returns `409` "already registered"), and ran
`uv run strix` to completion end-to-end in the cloud sandbox (**MEDIUM, CVSS 5.3**).

**A stumbling block**: on the first run, the baseline side of the script's
`SEND_PAYLOAD_CMD` (which sends both a supposedly-unregistered email address and the known
`alice@example.com`) unexpectedly also came back `409`. The cause: right before this, I'd
manually used `curl` to check `vulnerable_app.py`'s behavior, and in the process had
**already sent that same baseline email address to `/register` once**. `KNOWN_EMAILS` is
an in-process in-memory `set` with no persistence, but it does persist for as long as the
same Flask process stays running — so "the address that's supposed to be unregistered" had
already been flipped to "registered" by my own earlier test action. Not an application
bug — **a transient artifact of test ordering.**

The dedicated check against the fixed pre-registered value `alice@example.com`
(`VERIFY_CMD`) isn't affected by this ordering issue, and correctly got back the real
server's `"Error: this email is already registered."` response. Reading `.state/agents.db`
directly confirmed that `exec_command`'s output is this actual real response (not the
script's fixed text).

### Reproduction on real Windows hardware (WSL2)

Behavior on Windows itself hasn't been verified, but it should reproduce the same way as
the `mass_assignment` variant, just swapping the script and the target. Also, to avoid the
stumbling block above, **if you manually `curl`-check the same `vulnerable_app.py` process
beforehand, don't send the email address you're planning to use as the baseline** (if you
do send it by accident, restarting the `vulnerable_app.py` process resets `KNOWN_EMAILS`).

```bash
# 1-3) Installing uv, patching strix with the local backend, and installing sqli-lab's
#      dependencies are the same as the mass_assignment variant (see above)

# 4) Start the vulnerable target app
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) Start the account_enum mock LLM server (passing the same environment variable through)
mkdir -p /tmp/mock_llm_account_enum
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_account_enum.py 8899 &

# 6) Prepare the scan target as a clean directory under the CWD containing no .venv/.git
mkdir -p /tmp/strix_target_account_enum
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_account_enum/

# 7) Run it
cd /tmp/strix_target_account_enum
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

On success, you should see `Penetration test completed` / `Vulnerabilities MEDIUM: 1
(Total: 1)` / `Cost $0.0000`, with a report titled "Account Enumeration in /register via
distinct error response" written out to
`strix_runs/<run-name>/vulnerabilities/vuln-0001.md` (this should match the cloud
sandbox's run exactly).

## Addendum (2026-12-22): xss variant run to completion in a cloud sandbox, plus real-hardware steps

Using `mock_llm_server_xss.py` (the same 5-step script shape), swapped the vulnerability
class to reflected XSS in `sqli-lab`'s `/search` (the `q` parameter is reflected into HTML
unescaped), and ran `uv run strix` to completion end-to-end in the cloud sandbox
(**MEDIUM, CVSS 6.1**).

Reading `.state/agents.db` directly confirmed that `exec_command`'s `output` is the actual
server response (`<html><body>Results for:
<script>alert(document.cookie)</script></body></html>`) and not scripted text. The
re-verification step (grepping for just the `<script>` tag) returned the same real
response, matching the earlier manual `curl` check exactly.

During the run, Strix's self-update check and telemetry delivery
(`strix.gateway.scarf.sh` / `us.i.posthog.com`) were refused with `403` because this
sandbox's network allowlist doesn't include them, but that had no effect on the scan's
completion or results (a harmless side effect).

### Reproduction on real Windows hardware (WSL2)

Behavior on Windows itself hasn't been verified, but it should reproduce the same way as
the `mass_assignment` variant, just swapping the script and the target.

```bash
# 1-3) Installing uv, patching strix with the local backend, and installing sqli-lab's
#      dependencies are the same as the mass_assignment variant (see above)

# 4) Start the vulnerable target app
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) Start the xss mock LLM server (passing the same environment variable through)
mkdir -p /tmp/mock_llm_xss
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_xss.py 8899 &

# 6) Prepare the scan target as a clean directory under the CWD containing no .venv/.git
mkdir -p /tmp/strix_target_xss
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_xss/

# 7) Run it
cd /tmp/strix_target_xss
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

On success, you should see `Penetration test completed` / `Vulnerabilities MEDIUM: 1
(Total: 1)` / `Cost $0.0000`, with a report titled "Reflected XSS in /search via
unescaped q parameter" written out to
`strix_runs/<run-name>/vulnerabilities/vuln-0001.md` (this should match the cloud
sandbox's run exactly).

## Addendum (2026-12-22): traversal variant run to completion in a cloud sandbox, plus real-hardware steps

Using `mock_llm_server_traversal.py` (the same 5-step script shape), swapped the
vulnerability class to path traversal in `sqli-lab`'s `/file`
(`../vulnerable_app.py` reads the application's own source code from outside `DOCS_DIR`),
and ran `uv run strix` to completion end-to-end in the cloud sandbox (**HIGH, CVSS 7.5**).

Reading `.state/agents.db` directly confirmed that `exec_command`'s `output` is the actual
server response (the real opening docstring of `vulnerable_app.py`'s own source code) and
not scripted text. The re-verification step (grepping for the inline comment
`VULNERABLE: naive path concatenation`, which exists only in the source itself) returned
the same real response, confirming this wasn't a coincidence.

Note that in an earlier Windows real-hardware check using `auto_vuln_scanner.py`, the
`traversal` class's detection payload (hard-coded to `/etc/passwd`) was Linux-specific and
came back "no detection" on Windows — a lesson from that earlier check. This `strix` script
doesn't depend on any specific OS path, detecting instead via "the application reading its
own source" — so it should be able to detect the same way on real Windows hardware too.

### Reproduction on real Windows hardware (WSL2)

Behavior on Windows itself hasn't been verified, but it should reproduce the same way as
the `mass_assignment` variant, just swapping the script and the target.

```bash
# 1-3) Installing uv, patching strix with the local backend, and installing sqli-lab's
#      dependencies are the same as the mass_assignment variant (see above)

# 4) Start the vulnerable target app
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) Start the traversal mock LLM server (passing the same environment variable through)
mkdir -p /tmp/mock_llm_traversal
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_traversal.py 8899 &

# 6) Prepare the scan target as a clean directory under the CWD containing no .venv/.git
mkdir -p /tmp/strix_target_traversal
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_traversal/

# 7) Run it
cd /tmp/strix_target_traversal
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

On success, you should see `Penetration test completed` / `Vulnerabilities HIGH: 1
(Total: 1)` / `Cost $0.0000`, with a report titled "Path Traversal in /file discloses
application source code" written out to
`strix_runs/<run-name>/vulnerabilities/vuln-0001.md` (this should match the cloud
sandbox's run exactly).

## Addendum (2026-12-22): cmdi variant run to completion in a cloud sandbox, plus real-hardware steps

Using `mock_llm_server_cmdi.py` (the same 5-step script shape), swapped the vulnerability
class to OS command injection in `sqli-lab`'s `/diag` (string concatenation under
`shell=True` lets `;` run an arbitrary extra command), and ran `uv run strix` to
completion end-to-end in the cloud sandbox (**CRITICAL, CVSS 9.8**).

Reading `.state/agents.db` directly confirmed that `exec_command`'s `output` is the actual
server response (the real `id` command output
`uid=0(root) gid=0(root) groups=0(root)`) and not scripted text. The re-verification step
(grepping for just the `uid=N(name)` pattern) returned the same real response.

Note that in an earlier Windows real-hardware check using `auto_vuln_scanner.py`, the
`cmdi` class's detection logic (expecting the `id` command's `uid=` string in the output)
was Linux-specific and came back "no detection" on Windows, so the vulnerability's real
existence was instead confirmed manually using `whoami` — a lesson from that earlier
check. This `strix` script also depends on the Linux `id` command, so that constraint
still applies if you run it on real Windows hardware (though WSL2 itself is a Linux
environment, so `id` should be runnable there).

### Reproduction on real Windows hardware (WSL2)

Behavior on Windows itself hasn't been verified, but it should reproduce the same way as
the `mass_assignment` variant, just swapping the script and the target.

```bash
# 1-3) Installing uv, patching strix with the local backend, and installing sqli-lab's
#      dependencies are the same as the mass_assignment variant (see above)

# 4) Start the vulnerable target app
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) Start the cmdi mock LLM server (passing the same environment variable through)
mkdir -p /tmp/mock_llm_cmdi
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_cmdi.py 8899 &

# 6) Prepare the scan target as a clean directory under the CWD containing no .venv/.git
mkdir -p /tmp/strix_target_cmdi
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_cmdi/

# 7) Run it
cd /tmp/strix_target_cmdi
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

On success, you should see `Penetration test completed` / `Vulnerabilities CRITICAL: 1
(Total: 1)` / `Cost $0.0000`, with a report titled "OS Command Injection in /diag via
unsanitized host parameter" written out to
`strix_runs/<run-name>/vulnerabilities/vuln-0001.md` (this should match the cloud
sandbox's run exactly).

## Addendum (2026-12-22): header_injection variant run to completion in a cloud sandbox, plus real-hardware steps

Using `mock_llm_server_header_injection.py` (the same 5-step script shape), swapped the
vulnerability class to HTTP header injection in `sqli-lab`'s `/header_inject` (the `next`
parameter is passed straight into the raw WSGI header list, so CR/LF lets an extra
`Set-Cookie` header be injected), and ran `uv run strix` to completion end-to-end in the
cloud sandbox (**MEDIUM, CVSS 5.4**).

Reading `.state/agents.db` directly confirmed that `exec_command`'s `output` is the actual
server's raw header response (`HTTP/1.1 302 Found` followed by `Location: /evil` and
`Set-Cookie: hdrinj=1`) and not scripted text. The re-verification step (grepping for just
`Set-Cookie: hdrinj=1`) returned the same real response. This also exactly matches the
manual `curl` check performed earlier in this session's Windows real-hardware
verification.

### Reproduction on real Windows hardware (WSL2)

Behavior on Windows itself hasn't been verified, but it should reproduce the same way as
the `mass_assignment` variant, just swapping the script and the target.

```bash
# 1-3) Installing uv, patching strix with the local backend, and installing sqli-lab's
#      dependencies are the same as the mass_assignment variant (see above)

# 4) Start the vulnerable target app
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) Start the header_injection mock LLM server (passing the same environment variable through)
mkdir -p /tmp/mock_llm_header_injection
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_header_injection.py 8899 &

# 6) Prepare the scan target as a clean directory under the CWD containing no .venv/.git
mkdir -p /tmp/strix_target_header_injection
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_header_injection/

# 7) Run it
cd /tmp/strix_target_header_injection
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

On success, you should see `Penetration test completed` / `Vulnerabilities MEDIUM: 1
(Total: 1)` / `Cost $0.0000`, with a report titled "HTTP Response Header Injection (CRLF)
in /header_inject via next parameter" written out to
`strix_runs/<run-name>/vulnerabilities/vuln-0001.md` (this should match the cloud
sandbox's run exactly).

This completes running and confirming, via `strix`, every vulnerability class `sqli-lab`
has (`sqli`, `xss`, `traversal`, `cmdi`, `ssrf`, `mass_assignment`, `account_enum`,
`header_injection`).

## Addendum (2026-12-22): mail_header_injection variant run to completion in a cloud sandbox, plus real-hardware steps

Using `mock_llm_server_mail_header_injection.py` (the same 5-step script shape), swapped
the vulnerability class to mail header injection in `sqli-lab`'s `/contact` (CR/LF in the
`to` parameter lets an extra `Bcc` header be injected into the raw message text that gets
built), and ran `uv run strix` to completion end-to-end in the cloud sandbox
(**MEDIUM, CVSS 6.5**).

Reading `.state/agents.db` directly confirmed that `exec_command`'s `output` is the actual
server response (`To: victim@example.com` followed by the injected
`Bcc: attacker@evil.test` line) and not scripted text. The re-verification step (grepping
for just `Bcc: attacker@evil.test`) returned the same real response, matching the earlier
manual `curl` check exactly.

This lab never actually sends anything over SMTP by design (`/contact` just returns the
raw message it built as the HTTP response), so verification is always a matter of
comparing the response body's contents.

### Reproduction on real Windows hardware (WSL2)

Behavior on Windows itself hasn't been verified, but it should reproduce the same way as
the `mass_assignment` variant, just swapping the script and the target.

```bash
# 1-3) Installing uv, patching strix with the local backend, and installing sqli-lab's
#      dependencies are the same as the mass_assignment variant (see above)

# 4) Start the vulnerable target app
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) Start the mail_header_injection mock LLM server (passing the same environment variable through)
mkdir -p /tmp/mock_llm_mail_header_injection
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_mail_header_injection.py 8899 &

# 6) Prepare the scan target as a clean directory under the CWD containing no .venv/.git
mkdir -p /tmp/strix_target_mail_header_injection
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_mail_header_injection/

# 7) Run it
cd /tmp/strix_target_mail_header_injection
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

On success, you should see `Penetration test completed` / `Vulnerabilities MEDIUM: 1
(Total: 1)` / `Cost $0.0000`, with a report titled "Mail Header Injection in /contact via
unsanitized to parameter" written out to
`strix_runs/<run-name>/vulnerabilities/vuln-0001.md` (this should match the cloud
sandbox's run exactly).

## Addendum (2026-12-22): clickjacking variant run to completion in a cloud sandbox, plus real-hardware steps

Using `mock_llm_server_clickjacking.py` (the same 5-step script shape), swapped the
vulnerability class to clickjacking in `sqli-lab`'s `/dashboard` (neither
`X-Frame-Options` nor the `frame-ancestors` directive of `Content-Security-Policy` is
sent, so it can be framed from any origin), and ran `uv run strix` to completion
end-to-end in the cloud sandbox (**LOW, CVSS 3.1**).

Unlike the other scenarios, this vulnerability isn't the kind where "a specific injected
parameter works" — it's purely "a header that should exist simply doesn't," so the
script's `exec_command` is built around a minimal iframe harness (standing in for the
build-payload step) and a plain `curl` header check instead of an injection string.

Reading `.state/agents.db` directly confirmed that `exec_command`'s `output` is the actual
server response (the header block following `HTTP/1.1 200 OK`, where grepping for either
`X-Frame-Options` or `Content-Security-Policy` matches nothing and returns
`NO FRAMING HEADER FOUND`) and not scripted text. That strix itself scored this `LOW(3.1)`
via its own CVSS scoring is also consistent with the `cvss_breakdown` presented in the
script (a low-risk configuration with no scope change and no confidentiality impact).

### Reproduction on real Windows hardware (WSL2)

Behavior on Windows itself hasn't been verified, but it should reproduce the same way as
the `mass_assignment` variant, just swapping the script and the target.

```bash
# 1-3) Installing uv, patching strix with the local backend, and installing sqli-lab's
#      dependencies are the same as the mass_assignment variant (see above)

# 4) Start the vulnerable target app
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) Start the clickjacking mock LLM server (passing the same environment variable through)
mkdir -p /tmp/mock_llm_clickjacking
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_clickjacking.py 8899 &

# 6) Prepare the scan target as a clean directory under the CWD containing no .venv/.git
mkdir -p /tmp/strix_target_clickjacking
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_clickjacking/

# 7) Run it
cd /tmp/strix_target_clickjacking
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

On success, you should see `Penetration test completed` / `Vulnerabilities LOW: 1
(Total: 1)` / `Cost $0.0000`, with a report titled "Clickjacking: /dashboard sends no
framing-protection headers" written out to
`strix_runs/<run-name>/vulnerabilities/vuln-0001.md` (this should match the cloud
sandbox's run exactly).

## Addendum (2026-12-22): open_redirect variant run to completion in a cloud sandbox, plus real-hardware steps

Using `mock_llm_server_open_redirect.py` (the same 5-step script shape), swapped the
vulnerability class to the allowlist substring bypass in `sqli-lab`'s `/open_redirect`
(the `allowed in to` check is a plain substring test, so embedding the allowed URL inside
an attacker URL's own query string slips past it), and ran `uv run strix` to completion
end-to-end in the cloud sandbox (**MEDIUM, CVSS 4.3**).

Reading `.state/agents.db` directly confirmed that `exec_command`'s `output` is the actual
server's raw header response (`HTTP/1.1 302 FOUND` followed by
`Location: https://evil.test/?u=https://example-safe-partner.test/docs`) and not scripted
text. The re-verification step (grepping for just `Location: https://evil.test`) returned
the same real response, matching the earlier manual `curl` check exactly.

### Reproduction on real Windows hardware (WSL2)

Behavior on Windows itself hasn't been verified, but it should reproduce the same way as
the `mass_assignment` variant, just swapping the script and the target.

```bash
# 1-3) Installing uv, patching strix with the local backend, and installing sqli-lab's
#      dependencies are the same as the mass_assignment variant (see above)

# 4) Start the vulnerable target app
cd ~/ai-agent-attack-defense/security-scan/sqli-lab
VULN_APP_PORT=5100 python3 vulnerable_app.py &

# 5) Start the open_redirect mock LLM server (passing the same environment variable through)
mkdir -p /tmp/mock_llm_open_redirect
cd ~/ai-agent-attack-defense/security-scan/strix-local-poc
VULN_APP_PORT=5100 python3 mock_llm_server_open_redirect.py 8899 &

# 6) Prepare the scan target as a clean directory under the CWD containing no .venv/.git
mkdir -p /tmp/strix_target_open_redirect
cp ~/ai-agent-attack-defense/security-scan/sqli-lab/vulnerable_app.py /tmp/strix_target_open_redirect/

# 7) Run it
cd /tmp/strix_target_open_redirect
export STRIX_RUNTIME_BACKEND=local
export STRIX_LLM="openai/mock-model"
export OPENAI_API_BASE="http://127.0.0.1:8899/v1"
export OPENAI_API_KEY="dummy-mock-key"
uv run --project ~/strix strix -n -t ./ --scan-mode quick --max-budget 10
```

On success, you should see `Penetration test completed` / `Vulnerabilities MEDIUM: 1
(Total: 1)` / `Cost $0.0000`, with a report titled "Open Redirect Allowlist Bypass in
/open_redirect via substring check" written out to
`strix_runs/<run-name>/vulnerabilities/vuln-0001.md` (this should match the cloud
sandbox's run exactly).
