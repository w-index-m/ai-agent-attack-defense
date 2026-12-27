# R52: Meterpreter-style C2 and staging (`meterpreter_c2_check.py`)

日本語: [meterpreter-c2-check-notes.md](meterpreter-c2-check-notes.md)

These notes are **detection only**. They do not explain how to use Metasploit or how to build payloads or stagers.
Use them only on logs from networks you own or are authorized to monitor.

## What it looks for

When an implant such as Meterpreter runs on a compromised web or application server, the server calls back to an
operator's listener (handler), receives the main body (the stage), and keeps talking to the same address afterwards.
The content is often encrypted, so R52 looks only at the **shape of the traffic** (size, order, timing). It also works on
firewall or flow logs that do not say which process opened the connection.

| Sub-signature | Shape | Defaults |
|---|---|---|
| `stage_two_step` | A small flow to an external address (first contact, stager fetch), then a large inbound transfer from the same address | small = received <= 64 KiB; large = received >= 200 KiB and >= 3x sent; within 300 s |
| `stage_inline` | One connection that receives a lot and then stays open (the reverse_tcp shape, where the stage connection becomes the session) | received >= 200 KiB and >= 3x sent; open >= 300 s |
| `beacon` | Small flows to the same address at an almost fixed interval (HTTP-style polling or reconnect attempts) | >= 8 flows, >= 10 min, median gap 1 s to 1 h, >= 80 % of gaps within 1/3x to 3x the median, coefficient of variation of those gaps <= 0.25 |
| `stage_inline_small` | Same shape as `stage_inline` with a smaller stage (the script stages of PHP and Python Meterpreter) | received >= 24 KiB and >= 3x sent; open >= 300 s |
| `beacon_backoff` | Small flows to the same address whose gaps grow by an almost fixed step (the start of HTTP(S) polling, and the reset after every command) | 15+ gaps in a row, step 0.02 to 1 s (tolerance: half the step or 0.03 s, whichever is larger), growing 1 s or more in total |
| `stage_small` | Only when the same address also shows `beacon` or `beacon_backoff`: a flow receiving >= 24 KiB (>= 3x sent) counts as staging | never on its own |

Levels:

- One sub-signature → **medium**
- Staging (`stage_*`) and a beacon (`beacon` or `beacon_backoff`) on the same source → destination → **high**
- A medium result plus a confidence booster (below) → **high**

**On common ports such as 80/443, staging alone is not reported.** OS updates and package downloads have exactly the
"small fetch (index) → large fetch (package)" shape. If the same address also shows a beacon, the pair is high whatever
the port (that is how HTTPS-style sessions are caught). Stageless payloads have no staging step; they are seen through the
beacon, or by R37/R38 on the process side.

All defaults live in one place, [`meterpreter-c2-indicators.json`](meterpreter-c2-indicators.json), which both the script
and the Sigma follow (`tools/check_consistency.py` catches drift).

## Checked against the public Metasploit source (2026-12-28)

The first version had not compared its defaults with the real thing, so they were checked against the public Metasploit
source (rapid7/metasploit-framework and rapid7/metasploit-payloads, master) and the file-size listings of the released
packages (metasploit-payloads 2.0.262, metasploit_payloads-mettle 1.0.50). The packages were only listed, not extracted or run.

| Item | Value in the public source | How R52 uses it |
|---|---|---|
| Default listener ports | reverse handlers 4444 (`lib/msf/core/handler/reverse.rb`), reverse_http 8080, reverse_https 8443 | only 4444 is a booster (8080 and 8443 are too common) |
| Windows stage (metsrv) | x86 212,502 bytes, x64 269,334 bytes | above the 200 KiB threshold (x86 only just) |
| Linux (mettle) | about 1.1 MB | above |
| Python stage | meterpreter.py (96,368 bytes) is sent zlib-compressed and base64-encoded (about 29.6 KB by local calculation), then stdapi (about 28 KB compressed) is loaded automatically | **below 200 KiB** → `stage_inline_small` and `stage_small` added |
| PHP stage | meterpreter.php 87,572 bytes | **below** → same |
| Reconnect after a drop | every 10 s (`SessionRetryWait`) for up to 1 h (`SessionRetryTotal`) | caught by `beacon` (high with 4444 in a simulated log) |
| Stager retries | every 5 s, 10 times (`StagerRetryWait`, `StagerRetryCount`) | over in 50 s, too short to count |
| HTTP(S) polling | after each empty poll the wait grows by 100 ms, capped at 10 s, and resets when a command arrives (Python `meterpreter.py`, Windows `server_transport_winhttp.c`) | **the first 15 minutes and active sessions are not regular, so `beacon` missed them** → `beacon_backoff` added |

With `beacon_backoff`, simulated logs are caught when idle for 15 minutes, with a command every 5 minutes and with a command every
30 seconds. Exponential retries (0.1, 0.2, 0.4 ... s), a fixed interval with ±0.02 s jitter, and gaps that grow at random are not
counted. `beacon_backoff` needs **sub-second timestamps** (Zeek, proxy logs with milliseconds); with 1-second resolution the 0.1 s
steps cannot be seen.

## Confidence boosters (never alert on their own)

- **Default listener port 4444**: the well-known default for Metasploit reverse_tcp handlers. It is trivial to change and
  some legitimate software uses it, so it is a booster only. 8080 and 8443 are left out as too common.
- **Typical stager download commands** (process events): `certutil -urlcache`, `bitsadmin /transfer`, PowerShell downloads
  (WebClient, Invoke-WebRequest, ...), `mshta`/`regsvr32` given a URL, `wget`/`curl` saving into `/tmp`, `/dev/shm` or
  `/var/tmp`, or piping into a shell. The script counts one only when **the command line contains the same destination
  (IP or host name)** and it ran within 1 hour (default).

A booster seen on its own is shown as `[R52-booster-only] info` and is not a hit (exit code 0). The absence of port 4444
or of such a command is not reassurance.

## False positives (allowlists)

Legitimate periodic traffic has the beacon shape too. Allowlist by **destination** (allowlisting a source alone hides that
server if it is the one compromised):

- monitoring and EDR agents, telemetry, license checks, health checks
- OS, package and container image update servers, backup and sync destinations

```bash
python3 scripts/meterpreter_c2_check.py --log-path flows.jsonl \
  --allow-dest-host monitoring.example --allow-dest 192.0.2.0/24 --allow-process /opt/datadog-agent/bin/agent
```

Private, loopback and link-local destinations are out of scope (`--include-private` to include them), and so are rows whose
`src_network_zone` is not server/production/dmz/backend (`--any-zone`). Logs without a zone field (Zeek, for example) are
taken in full.

In the Sigma, replace the placeholders in each event rule's `filter_allowlisted_dest` (`192.0.2.0/24`, `.monitoring.example`).

## Relation to other rules (no overlap)

- **R1, R4, R31, R33** look at the **kind** of destination (LLM API, chat, exchange, webhook/OAST). R52 looks at the
  **shape** of the traffic, whatever the destination.
- **R37** looks at a PHP/web-server process connecting out (the process name is the clue), **R38** at an interactive shell
  on a socket, **R39** at suspicious .php files in the web root. R37–R39 cover the generic reverse shell; R52 is narrowed to
  **multi-step staging and periodic callbacks**. Both can fire in one incident; R6 ties them together.
- **R7** (many tools from one parent), **R8** (executables in the web root) and **R40/R41** (privilege escalation) read
  other logs.

## Supported logs

- JSON Lines (one flow per line): `ts`, `src_ip`, `dst_ip`, `dst_port`, `dst_host` (optional), `bytes_in` (received by the
  source), `bytes_out`, `duration` (seconds), `src_network_zone` (optional), `image` (optional). Zeek JSON field names
  (`id.orig_h`, `id.resp_h`, `id.resp_p`, `orig_bytes`, `resp_bytes`) work as they are.
- Process lines (`command_line` and `host_ip`) mixed into the same file are used for the booster.
- Zeek `conn.log` (tab-separated with a `#fields` line). `resp_bytes` is read as bytes received.

Flows are assumed to be recorded at the **end** of the connection (Zeek, firewall session-end logs). With start-only logs
the size and duration are unknown and staging cannot be seen (beacons still can).

## Sigma vs. the script

[`detections/sigma/r52_meterpreter_c2_staging.yml`](detections/sigma/r52_meterpreter_c2_staging.yml) has 14 documents.

| Document | Kind | Level |
|---|---|---|
| `r52_small_egress_flow`, `r52_large_inbound_flow`, `r52_large_inbound_flow_uncommon_port` | label one flow | informational |
| `r52_two_step_staging` | `temporal_ordered` correlation (small → large, 5 min, source + destination IP) | medium |
| `r52_inline_stage_session` | one flow | medium |
| `r52_inline_small_stage_session` | one flow (>= 24 KiB, PHP / Python) | medium |
| `r52_beacon_candidate` | `event_count` correlation (8+ in 1 h) | **low** |
| `r52_beacon_after_staging` | `temporal` correlation (large inbound + beacon candidate, 1 h, any port) | high |
| `r52_default_handler_port` | one flow (4444) | informational (booster) |
| two-step staging + 4444 / long stage connection on 4444 | `temporal` correlation / one flow | high |
| `r52_stager_cradle_process` | process_creation | informational (booster) |
| stager command + staging (two documents) | `temporal` correlation (`aliases` join `host_ip` and `src_ip`, 1 h) | high |

Three things Sigma cannot do; only the script has them:

1. **Regular intervals**: Sigma correlations only count. That is why `r52_beacon_candidate` is low. Add the regularity in
   your SIEM if you can: per source + destination, take the gap to the previous flow (Splunk `streamstats current=f
   last(_time)`, Elastic ES|QL or a transform) and require a coefficient of variation <= 0.25. On Zeek logs a dedicated beacon
   analyzer such as RITA also works.
2. **Received vs. sent ratio** (received >= 3x sent): Sigma cannot compare two fields.
3. **Growing intervals** (`beacon_backoff`) and the smaller stage that goes with them (`stage_small`): Sigma only sees the count (`r52_beacon_candidate`, low).

The synthetic logs show these differences as they are: Sigma's count-only correlation flags irregular API calls (negative)
as low and the script does not; Sigma flags a long two-way sync (negative) as medium and the script does not; a source with
only an HTTPS beacon (positive) is medium in the script and low in Sigma. The two polling sources with growing gaps (positive)
are high and medium in the script and low in Sigma. A long connection to an outside SSH host (negative) is flagged medium only
by Sigma, which cannot compare received and sent.

For the join with process events, change `aliases` to the field your EDR uses for the host IP (ECS: `host.ip`).

## Verification gates

| Gate | Result |
|---|---|
| Gate 0 (does it fire mechanically) | All 14 Sigma documents load in pySigma 2.5.0 (`temporal_ordered`, `bytes_in|gte`/`lte`, correlations of correlations and `aliases` are parsed). |
| Gate 1 (vulnerable/fixed pair) | Not applicable (a log detection rule, not an application flaw). |
| Gate 2 (positive/negative on synthetic data) | Three synthetic logs (positive JSON Lines 439 lines and Zeek conn.log 27 flows, negative 245 lines). The script finds 10 positive pairs (4 medium, 6 high) and nothing in the negatives (an OS update on 443, an allowlisted monitoring heartbeat, irregular API calls, a user zone, only 5 flows, 4444 only / command only (info), a short large download, internal destinations, an allowlisted destination, a long two-way connection, a job every 2 hours, exponential retries, a short 50 KB download, a long connection to an outside SSH host). `run_detection_regression.py` has an exit-code case and 2 output checks. Running the 14 Sigma documents over the same logs (with a small evaluator written during this work) agrees with the script per source except for the differences above, and every one of the 14 documents fired at least once. Defaults were checked against the public source (table above). |
| Gate 3 (primary source) | Not applicable (a traffic-shape heuristic, not tied to a campaign or CVE). |

Limits (claiming Gate 2 does not mean hiding them):

- **Not checked by running real Meterpreter traffic.** The defaults were compared with the public source and the package file
  sizes (table above), but the bytes actually sent vary by version, options and which extensions load. Tune the thresholds to
  your environment (`--min-stage-bytes`, `--window-seconds`, `--min-beacons`, `--max-cv`; the smaller stage and the backoff step
  are `stage_small_min_bytes_in` and `backoff_*` in the JSON).
- The smaller stage (24 KiB) counts only on a connection that stays open or together with polling. A single HTTP(S) stage
  download cannot be told apart from an ordinary download on its own.
- An operator can add more jitter or route traffic through legitimate services (CDNs, cloud). Jitter beyond a CV of 0.25 and
  gaps longer than 1 hour are not caught, and allowlisting a legitimate service also hides traffic routed through it.
- Stageless payloads have no staging step (use the beacon and R37/R38).
- A proxy that keeps one TLS connection alive for many requests makes a beacon look like fewer flows.
- The Sigma evaluation used a small evaluator written during this work; the rules were not converted to or run on a real
  SIEM backend.
