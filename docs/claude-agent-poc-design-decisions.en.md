# Claude-Built Pentest PoC — Design Notes: "Why We Built It This Way"

A readable walk-through of the **design decisions** behind a pentest agent we built from scratch, together with Claude (Claude Code).
The subject is `security-scan/claude-agent-poc/`.

This document is neither a "how to run it" guide nor a chronological build log. Those live separately in
[`CAPABILITIES.ja.md`](../security-scan/claude-agent-poc/CAPABILITIES.ja.md) (feature list) and
[`BUILD-JOURNEY.ja.md`](../security-scan/claude-agent-poc/BUILD-JOURNEY.ja.md) (development journey).
Here we cover only **why each design was chosen**, written so you can grasp the structure without touching anything.
We start with a picture of the whole, then a one-glance table, and then look at each decision one by one.

> The targets are only environments we own or are authorized to test, such as the PoC's built-in vulnerable lab app (`:5000`). The purpose is defense and education.

---

## 1. The Whole Picture — Starting with a Diagram

This PoC is made of a "brain" (the LLM) and "two hands" (the tools). The brain decides the next move, a hand fires a **real**
HTTP request, and the brain reads the **real** response that comes back. It repeats this — nothing more than a ReAct loop.

```
            ┌───────────── ReAct loop (up to 10 turns) ──────────────┐
            │                                                        │
   ┌────────┴────────┐   ① decide which tool to fire   ┌──────────────┐
   │   Brain (LLM)   │ ───────────────────────────▶ │ http_request │──┐
   │ mock / Groq /   │                               │  (real HTTP) │  │ real request
   │ local Ollama    │ ◀─────────────────────────── │              │  ▼
   └────────┬────────┘   ③ read the real response     └──────────────┘ ┌──────────────┐
            │              and plan the next move          ② response   │ Target app   │
            │                                                            │ (:5000 lab)  │
            │   ④ once confirmed                     ┌───────────────┐    └──────────────┘
            └──────────────────────────────────────▶│ report_finding │ → finish & report
                                                     └───────────────┘
```

There are only **these two** tools. The agent core is plain Python, about 260 lines, and its only real dependency is `requests`.
The surrounding recon, visualization, and reporting are added by the GUI, outside this loop.

End to end, the GUI runs in five stages:

```
① recon (ports / banners / CVE candidates)
      ▼
② attacks (16 classes: SQLi / cmdi (RCE) / traversal / XSS / SSRF / IDOR …)
      ▼
③ knowledge graph (Cairn-style Fact-Intent: facts accumulate across runs)
      ▼
④ kill chain (correlate accumulated facts into composite attack paths)
      ▼
⑤ report (Markdown, JA/EN: generated only from the real responses collected)
```

---

## 2. The Design at a Glance

| Part | What it is | Why built this way |
|---|---|---|
| **Only two tools** | `http_request` (real HTTP) / `report_finding` (finish & report) | With every action narrowed to two, you can audit end to end exactly what the agent can do. No implicit behavior. |
| **No existing SDK; self-built** | Plain Python, ~260 lines, only dependency is `requests` | Transparency. Keep the framework featherweight; let the model be the only heavy part. |
| **Mock LLM, offline-driven** | An OpenAI-compatible server returning a fixed script by turn count | No API key, free, deterministic. Same result every time, in CI and for learning the method. |
| **Honesty guard (the backbone)** | "Landed vs. not" is judged from the target's real response | Never take the LLM's self-report at face value. "Candidate ≠ confirmation", enforced by design. |
| **Pluggable brain** | mock / Groq / local Ollama (OpenAI-compatible) | Swap just the brain for learning, CI, and production; the framework stays the same. |
| **Best-of, self-implemented** | The essence of Strix / Cairn / CAI / METATRON / PentestGPT | Reimplement the *ideas* of off-the-shelf tools with no dependencies, unified in one GUI. |

---

## 3. Decision ① — Give the Agent Only Two Tools

We gave the agent exactly two powers:

- `http_request(method, path, params, …)` — sends a **real** HTTP request to the target and returns the **real** response (status, headers, body excerpt).
- `report_finding(title, severity, evidence)` — ends the assessment and records the final report.

**Why keep it minimal.** With only two tools, you can trace end to end "what this agent is capable of." There are no
hidden side effects and nothing that runs implicitly. All the LLM decides is "**which** tool to call next with **which**
arguments"; the tool's result (the target's response) is always real. This removes any room for the brain to fabricate a result —
an invariant we establish right here.

For attacks that need a session (cookies) — IDOR / CSRF / session fixation — we did **not** add more tools. Instead we added a
per-run `requests.Session` and a `cookies` argument to `http_request`. **Never breaking the two-tool frame** was the consistent policy.

**Scope guard (added later).** The executor used to build the URL as `base_url + path`, with `path` chosen by the model. A path starting with `@` turned the configured host into userinfo, so the request could go to a different host. Now `build_target_url()` treats any path as relative to the root, refuses control characters anywhere and backslashes in the path part, and checks that the final URL has the target's scheme, host and port (with both `urllib.parse` and `urllib3` agreeing). A response hook checks every redirect hop the same way and does not follow one that leaves the target. The AI-guided path/parameter discovery and the honesty guard's baseline request go through the same guard. Regression test: `security-scan/claude-agent-poc/test_scope_guard.py`.

---

## 4. Decision ② — No Existing SDK; a Hand-Rolled ReAct Loop

The core uses **no** existing agent framework at all; it is plain Python. Inside, it is just a loop calling an OpenAI-compatible
`chat.completions` (non-streaming, `tool_calls` format) — the same shape as the mocks for CAI / PentestGPT / hackingBuddyGPT.
That is why the same style of scripted mock server can drive it directly.

**Why self-built.** A framework hides what is happening. To get both auditability and "featherweight (almost no dependencies),"
writing a few hundred lines yourself is faster.

This decision contrasts sharply with **HexStrike AI** (an MCP-integrated type) that drew attention the same year.

| | This PoC (Claude-built) | HexStrike AI |
|---|---|---|
| Type | **Dependency-free, two-tool self-built** agent | A platform that **bundles many existing tools** (MCP) |
| Composition | Plain Python, ~260 lines + GUI | Flask API server (~735 KB) + MCP agent (~218 KB) |
| Tools | Its own `http_request` / `report_finding`, just two | Bundles **150+** (nmap/nuclei/sqlmap/metasploit …) in a registry |
| Execution base | Only real HTTP to the target | `/api/command` runs arbitrary OS commands (in testing, `id` → `uid=0(root)`) |
| Precondition | localhost / authorized only | Exposes an arbitrary-command API, so **isolation is required** (Docker, network limits) |

This is not about which is better. The point is that we **covered both the "bundling" type and the "self-built" type**.
The bundling type has high real-world firepower but mandates isolation; the self-built type has minimal firepower but keeps every
operation visible and can be kept on the safe side.

---

## 5. Decision ③ — Drive It Offline with a Mock LLM First

For the brain, we did not plug in a real LLM at first; we prepared a **mock LLM**. The mock is an OpenAI-compatible server that
simply returns a fixed script based on the turn count (it ignores the goal prompt).

```
turn 1 → http_request(GET /login, username="admin' --")   ← fire per the script
turn 2 → report_finding(...)                               ← but the evidence is
         evidence = built from the previous REAL tool_result   (never fabricated)
```

**Why start from a mock.**

- **Reproducible, free, deterministic.** No API key and no network needed; you get the same result every time, in CI and locally.
- **Good for learning the method.** You can verify "does an attack really land with just the two-tool loop," without the model's whims.
- **Verifying the no-fabrication design.** Even the mock builds the report's `evidence` **from the previous real response**.
  Rather than writing the answer into the script, it quotes the real data the tool returned — we secured this one point with the mock first.

The important caveat: the mock script targets the fixed paths of the `:5000` lab. So pointing it at another real app such as
Juice Shop works as a **"method demo"** but is **not a "confirmation."** Real-app confirmation is handled separately in ④ below.

---

## 6. Decision ④ — Make "Candidate ≠ Confirmation" a Mechanism (the backbone)

This is the most important design decision in the PoC. **Even if the agent (or the mock) emits `report_finding`, it is judged
"not landed" unless a real response backs it up.** The LLM's self-report is not trusted as is.

It is "not landed" if any of the following hold:

- (a) all responses are 4xx/5xx (the endpoint does not exist)
- (b) all responses are identical across different payloads (e.g., an SPA just returns the same screen)
- (c) identical to a benign (baseline) request (the payload had no effect)
- cannot connect to the target (status 0) → explicitly "not landed (connection failed)" (the run completes rather than crashing)

**Why go this far.** What automatic detection produces is only a **candidate**. It becomes a **confirmation** only when verified by
hand. Blur this distinction and you drown in false positives, stealing the defender's time.

In fact, when `:5000` was occupied by a different Go service and every payload returned 404, the PoC correctly judged "all not landed."
Pointing the target back to the correct lab (`:5055`) made SQLi / cmdi land as CRITICAL and traversal as HIGH.
This is a live demonstration of **"whether something landed is judged solely by the target's real response."**

### A Real Example on Juice Shop — False Positive and True Positive

A clear case where "candidate ≠ confirmation" happened both ways on a real app (details in
[`real-scan-results.md`](../security-scan/claude-agent-poc/real-scan-results.md)).

| | ❌ Product-search UNION (was a false positive) | ⭕ Login SQLi (was a true positive) |
|---|---|---|
| Target | `GET /rest/products/search` | `POST /rest/user/login` |
| Scanner output | a "candidate" + a `confirm by hand` note | — |
| Checked by hand | sending `q='` (one quote) returned **no error, a normal 0 results** | `email=admin@juice-sh.op'--` **comments out the password condition** |
| Conclusion | this version is not injectable; the diff was just 0 hits from a different search term | an admin JWT is returned → **authentication bypass lands** |
| Meaning | the scanner's "confirm by hand" note was right | the JWT holds the admin record (email/MD5/role) → confirmed down to real data extraction |

The sequence of the lesson is consistent: **① understand the method with the mock → ② detect a candidate with a real scan →
③ judge true/false by hand → ④ confirm impact with real data.** Not treating a candidate as a confirmation is the crux of verification.

---

## 7. Decision ⑤ — Make the Brain (LLM) Pluggable

Because the agent core is OpenAI-compatible, you can swap just the brain (the deciding part).

| Brain | Character | Use |
|---|---|---|
| **Mock LLM** | offline, free, deterministic | demo / CI / learning the method |
| **Groq (cloud)** | fast, 70B-class | when you want adaptive exploration of an unknown target |
| **Local Ollama** | fully offline, free, works even at 8B-class | when you don't want to go out to the network |

**Why make it pluggable.** The framework (a few hundred lines, almost no dependencies) stays light, and **only the model is heavy.**
Learning uses the mock, CI uses the mock, production uses a real LLM — all switched over the same wiring.

The things we stumbled on in real use pay off here too:

- **429/503 resilience:** if you hit a rate limit on Groq's free tier or under parallel runs, honor `Retry-After` and retry.
  The total wait is capped (90 s), so a hard limit fails fast with a clear message instead of hanging.
- **Keys never in URL/logs:** passed from the browser to the server via POST.
- **Guards for weak models:** small local models tend to report without grounds, so we strengthen the prompt and, if the model
  answers in plain text without calling a tool, nudge it a few times before giving up. Combined with ④'s not-landed judgment, this is a **double safety catch.**

---

## 8. Decision ⑥ — Reimplement the "Best Of" OSS with No Dependencies

We reimplemented the **essence of the ideas** of commercial / OSS pentest tools without adding dependencies, unified into one GUI.

| Borrowed from | The idea borrowed | Implementation in this PoC |
|---|---|---|
| **Strix** | per-class recon/attack modules, scan-mode (quick / deep = all 16 classes), banner → CVE candidate | 16 attack-class modules + port scan (15 → 58 ports) |
| **Cairn** | Fact-Intent knowledge graph (memory), accumulation across runs, correlation | host ▶ attack surface ▶ detection ▶ risk, accumulated on one screen |
| **CAI / METATRON / PentestGPT** | structured reports, OWASP/CWE mapping, coverage presentation | JA/EN Markdown report (a table of all classes × OWASP × CWE) |

Correlating the accumulated facts synthesizes **composite attack paths (kill chains)** that no single module can see
(only for paths where the facts are present). Example: `SQLi UNION extraction → second-order SQLi dumps the whole DB → IDOR reaches
every user's sensitive data → impersonation`. Here too the basis is real responses only; no groundless path is created.

---

## 9. Where We Draw the Line (what we don't do = the ethical boundary)

Design is decided not only by what you do, but by **what you don't do.**

- Attacks go only **as far as proving they land** (fire `whoami` / `id` once or so). No privilege escalation, no persistent shell, no backdoor.
- The CVE layer (known RCEs in Apache/Samba/sudo, etc.) is **candidate presentation and real-tool guidance only.** No active exploitation.
- Targets are **localhost / RFC1918 / authorized only.** Always run in an authorized environment.
- The non-Web area in the figure (Wireshark/Rubeus/John/Aircrack = packets, AD, wireless, passwords) is **out of scope by design.**

---

## 10. Summary — Four Axes Running Through the Design

1. **Candidate ≠ confirmation.** An auto-detected candidate and a confirmation backed by a real response are different things.
2. **"Landed vs. not" is judged by the target's real response.** Never take the LLM's self-report at face value (the honesty guard).
3. **The brain (LLM) is pluggable.** The framework is featherweight — a few hundred lines, almost no dependencies — and only the model is heavy.
4. **Cover both the bundling type and the self-built type.** Understand both a platform type like HexStrike and a minimal self-built type like this PoC.

A minimal agent with just two tools runs end to end: recon → 16 attacks → knowledge graph → kill chain → report.
Its backbone, throughout, was one kind of honesty: never admit that something landed except from a real response.

### Related documents
- Feature list: [`CAPABILITIES.ja.md`](../security-scan/claude-agent-poc/CAPABILITIES.ja.md)
- Development journey: [`BUILD-JOURNEY.ja.md`](../security-scan/claude-agent-poc/BUILD-JOURNEY.ja.md)
- Results summary: [`claude-agent-poc-summary_EN.md`](slides/claude-agent-poc-summary_EN.md)
- Real-scan results: [`real-scan-results.md`](../security-scan/claude-agent-poc/real-scan-results.md)
- HexStrike hands-on verification: [`oss-pentest-agent-hexstrike-investigation.ja.md`](../security-scan/oss-pentest-agent-hexstrike-investigation.ja.md)
