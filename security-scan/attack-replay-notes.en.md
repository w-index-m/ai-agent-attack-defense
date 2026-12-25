# attack-replay visualization notes (check-only)

日本語: [`attack-replay-notes.md`](attack-replay-notes.md)

Summary of `attack-replay.html` — a self-contained local HTML that replays attack/scan event logs as
"**which host, what (phase/action), when, and whether it succeeded**" (check-only, for defense /
forensics) — and `scripts/scanlog_to_replay.py`, which builds its input. Neither reaches the network;
they only visualize the data you load, in the browser.

## What it shows

- **What was done where**: per host:port (= service), the deepest phase reached.
- **What succeeded (OK)**: success = ✓ and glow; blocked/failed-only = dashed and dim.
- **Where it is heading now**: during replay, a wire + pulse runs from the attacker to the current
  target (host → host on a pivot). The current target hexagon glows white.
- **Which SQLi payload got through**: SQLi is recorded per payload, listed as ✓passed / ✗blocked.
- **What happens if it gets through (estimated risk)**: clicking a node shows what was done on that
  host:port, with an estimated risk in Japanese (e.g. SQLi → admin takeover / user list & passwords
  stolen; cmdi/redis-rce/php2shell → server takeover; ssrf → internal reach / key theft; exfil → data
  exfiltration).

## Input (event JSONL)

One JSON object per line; keys accept several aliases.

```json
{"time":"2026-12-23T07:33:00Z","src":"203.0.113.9","host":"edge-01","port":443,
 "phase":"exploit","action":"sqli","result":"200 ok","detail":"payload: ' OR 1=1 -- => auth bypass (passed)"}
```

- `phase`: enum / auth / exploit / post / pivot / exfil (maps to this repo's R1–R35 stages).
- `result`: outcome. `ok` / `accepted` / `200`-ish = success; `blocked` / `denied` / `401` / `403` /
  `5xx` = failure. If omitted, treated as "performed = success".
- A `src` that is an external IP (not a host) becomes an attacker node; an internal host becomes a
  pivot source.
- No `time` → appearance order; no `host` → `(unknown)`; the service name is inferred from `port`.

## Panels

- **Summary**: events / hosts involved / phases / duration / exploit / exfil.
- **Target map (cyber view)**: hexagon nodes colored & glowing by the deepest phase reached. Attacker
  node, wire, and a current-action line "src → host:port (service) phase action ✓/✗". ▶play / speed
  (slow/normal/fast) / loop. **Click a node for details** (time, phase, action, result, estimated
  risk, detail; with passed/blocked counts and the SQLi passed/blocked breakdown).
- **Phase timeline** (enum→auth→exploit→post→pivot→exfil by time), **per-host activity**, **pivot
  flow**, **event log**.
- Samples: "Sample (multi-service)" = fingerprint Apache/nginx/PHP → CVE check → branch into SQLi
  etc. → pivot → exfil. "Juice Shop example" = OWASP Juice Shop (:3000) flow (login SQLi → UNION →
  IDOR → XSS → admin → exfil).

## Building input from a real scan

`scripts/scanlog_to_replay.py` converts a web access log (the real requests fired at the target app
by `auto_vuln_scanner.py` etc.) into the event JSONL above (check-only, read-only).

```bash
python3 scripts/scanlog_to_replay.py --log access.log --host prod-web-01 --port 5000 --out replay.jsonl
# load the resulting replay.jsonl into attack-replay.html
```

- Auto-detects Werkzeug dev-server / Common Log format.
- Infers phase (enum/auth/exploit) from payload traces in the path/query; sets result from the HTTP
  status. A single-target scan has no pivot/exfil (as in reality). The richness (event/node count)
  scales with the target's size; scan multiple hosts/ports for a multi-node map.

## Making a progress video

Play `attack-replay.html`, screenshot each step (e.g. with Playwright), and assemble into MP4/GIF
with ffmpeg. Real scans are fast, so use the replay's speed/loop to show "slow progress".

## Related tools (this repo's vulnerability-scan visualization)

- `scripts/run_checks.py`: host-side checks (OS patch, per-software version, config audit) in one pass.
- `scripts/aggregate_host_checks.py` + `fleet-dashboard.html`: fleet overview, run from the screen,
  triage (exception management) / priority / re-scan diff. See [`run-checks-notes.md`](run-checks-notes.md).
- `scripts/cloud_posture_check.py` / `scripts/network_device_config_check.py`: cloud / device misconfig.
- `claude-agent-poc/*-pattern-results.md`: SQLi/cmdi/traversal patterns with threats and business risk.

## Quality assessment (honest)

- **Script health**: the scripts added this session (`run_checks.py`, `aggregate_host_checks.py`,
  `cloud_posture_check.py`, `network_device_config_check.py`, `scanlog_to_replay.py`) all parse,
  handle arguments correctly, and are stdlib-centric. The detection-regression suite (21 scripts +
  8 rule checks) and the consistency check pass. `attack-replay.html` was verified with Playwright:
  all panels, replay, node detail, risk display, no console errors.
- **Limits (so as not to overstate)**:
  - `scanlog_to_replay.py`'s phase inference is a heuristic over path/query traces; complex or other
    log formats are missed. True success is approximated from the HTTP status.
  - Service names and estimated risks are map-based; unknown actions/ports get a generic label.
  - A single-target scan yields a single node (widen the target set for a multi-node map).
  - "Estimated risk" is a general assumption; real impact depends on the environment's config,
    privileges, and data.

## Ideas to make the visualization clearer

In rough priority order:

1. **Severity summary at the top**: show "hosts compromised", "admin takeover yes/no", "exfil yes/no"
   prominently (currently you must inspect nodes).
2. **Explicit kill-chain path**: highlight attacker → … → exfil as one arrowed path (turn the pivot
   section into a diagram).
3. **One-line summary in node detail**: lead with the most severe outcome for that host:port (e.g.
   443 → admin takeover achieved).
4. **Filters**: by phase / outcome (passed only) / host.
5. **Stronger real-data integration**: give `scanlog_to_replay.py` service/risk hint columns, or an
   adapter that converts agent-PoC (strix/cairn, …) logs directly into attack-replay format.
6. **Export**: save the current state as PNG or a Markdown report.
7. **Timeline hover/zoom**: hover a timeline dot for detail; zoom when the span is long.

## Check-only policy

attack-replay.html and scanlog_to_replay.py only read and render the logs/events you give them; they
perform no attacks and no network calls. Targets must be this repo's own deliberately-vulnerable demo
app, or logs you legitimately obtained from your own organization.
