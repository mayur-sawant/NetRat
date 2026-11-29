# 🛡️ NetRat: GenAI Network Activity Analysis Agent

NetRat captures live network traffic with **TShark** and turns the packets into protocol-aware **bidirectional flows**. It then builds a compact, sanitized **network context** and asks an **LLM agent (LangChain + Pydantic)** to explain what happened during that capture session: likely applications and services, traffic patterns, anomalies, security observations and recommendations. Everything is saved as validated JSON and readable Markdown reports.

NetRat only observes and explains. It never blocks, modifies or acts on the network.

---

## Contents

- [Problem statement](#problem-statement)
- [From supervised ML to a GenAI agent](#from-supervised-ml-to-a-genai-agent)
- [Architecture](#architecture)
- [Data flow: from packet to report](#data-flow-from-packet-to-report)
- [Folder structure](#folder-structure)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Example output](#example-output)
- [Testing](#testing)
- [Privacy and security](#privacy-and-security)
- [Known limitations](#known-limitations)
- [Future improvements](#future-improvements)

---

## Problem statement

Raw packet captures are hard to read. A 30-second capture of normal desktop use contains thousands of packets across dozens of connections, mostly encrypted. Questions like *"what was this machine doing?"*, *"which services used the most bandwidth?"* or *"is anything unusual going on?"* need two things:

1. Accurate, structured facts about the traffic (flows, volumes, names, protocols).
2. Interpretation that links those facts to real-world applications and behaviour, honestly separating what is confirmed from what is guessed.

NetRat uses deterministic Python code for (1) and an LLM for (2).

## From supervised ML to a GenAI agent

The original NetRat plan was **capture, then build a large labelled dataset, then train a classifier, then predict the activity**. The capture and preprocessing stages worked, but the classifier approach had practical problems:

- It needed many labelled captures per activity, and labels go stale as apps and CDNs change.
- A model trained on one network or machine generalises poorly.
- It could only output a fixed set of labels, with no explanation and no handling of unseen activity.

The upgraded design analyses **only the current capture session**. It extracts compact, evidence-rich features (SNI and DNS names, protocols, volumes, directions, handshake states) and lets an LLM interpret them, using its broad knowledge of internet services, under strict rules. No training dataset and no model training are involved.

The ML-era scripts are kept in [scripts/](scripts/) for reference (see [Legacy scripts](#legacy-scripts)).

## Architecture

```mermaid
flowchart LR
    subgraph Capture
        A[TShark live capture<br/>capture/tshark.py] --> B[(data/raw/&lt;session&gt;.pcapng)]
    end
    subgraph Processing["Deterministic processing (no AI)"]
        B --> C[Field extraction<br/>processing/extraction.py]
        C --> D[Cleaning and validation<br/>processing/cleaning.py]
        D --> E[(packets.parquet)]
        D --> F[Bidirectional flows<br/>features/flows.py]
        F --> G[(flows.parquet)]
        F --> H[Summary and rule-based observations<br/>features/summary.py, observations.py]
        H --> I[(network_summary.json)]
        H --> J[Sanitize, alias IPs, size-cap<br/>features/sanitize.py]
        J --> K[(agent_input.json)]
    end
    subgraph Agent["GenAI agent"]
        K --> L[Prompt: system rules +<br/>untrusted data block<br/>agent/prompts.py]
        L --> M[LangChain chat model<br/>agent/llm_client.py]
        M --> N[Pydantic validation +<br/>evidence verification<br/>agent/network_analyzer.py]
    end
    N --> O[Report generator<br/>agent/report_generator.py]
    I --> O
    O --> P[(agent_report.json<br/>agent_report.md)]
```

**Design principles**

| Principle | How it is implemented |
|---|---|
| Facts are computed, not generated | Totals, distributions and top flows come from pandas and go into the report's `facts` section directly. The LLM only adds `analysis`. |
| Evidence-based interpretation | Every finding has an `evidence` list and `status` (`confirmed` / `likely` / `unknown`). Cited flow IDs, observation IDs and host names are checked against the data sent to the model. Unsupported references are removed and listed as warnings. |
| Session isolation | Each run creates `session_<timestamp>_<random>`. All stages receive explicit paths; nothing globs old files. |
| Provider independence | `init_chat_model(model, model_provider=...)`. Changing provider only means changing `.env` and installing an integration package. |
| Graceful degradation | No key, rate limit or invalid response: a facts-only report is still written, with the failure reason. |
| Passive only | The model has no tools. It returns one structured analysis. |

## Data flow: from packet to report

1. **Capture** ([capture/tshark.py](src/netrat/capture/tshark.py)). `tshark -i <iface> -a duration:N -w data/raw/<session_id>.pcapng`.
   - The interface is resolved **by name** (`Wi-Fi`, `Ethernet`, `eth0`) from `tshark -D`. A numeric index still works.
   - Start and end timestamps, actual duration, interruption flag and file size are written to `session.json`.
   - Ctrl+C stops early and keeps the packets.
   - Permission and Npcap errors produce actionable messages.
   - A refusal to overwrite guarantees one pcap per session.

2. **Extraction** ([processing/extraction.py](src/netrat/processing/extraction.py)). `tshark -r <pcap> -n -T fields ...` exports **metadata only**:
   - Timestamps and frame length.
   - `frame.protocols` and the dissector protocol column.
   - IPv4/IPv6 addresses, TTL or hop limit.
   - TCP and UDP ports, TCP flags, payload length, window size.
   - ICMP types.
   - DNS query names, response flag, rcode and A/AAAA answers.
   - TLS SNI (which also covers QUIC) and HTTP Host.

   Output is tab-separated and parsed line by line. Malformed lines are counted and skipped. Multi-valued fields (DNS answers) keep every value.

3. **Cleaning** ([processing/cleaning.py](src/netrat/processing/cleaning.py)) produces typed columns with explicit missing values:
   - **Removed:** records with no timestamp or length, invalid IPs, or duplicate frames.
   - **Cleared, not dropped:** out-of-range ports.
   - **Transport protocol:** taken from `frame.protocols`, so the inner TCP/UDP header of an ICMP error message is never mistaken for the packet's own ports.
   - **Kept and counted:** non-IP frames (ARP etc.).
   - Every step is logged and counted in `cleaning`.

4. **Flows** ([features/flows.py](src/netrat/features/flows.py)):

   | Traffic | Flow identity |
   |---|---|
   | TCP/UDP with ports | canonical `{(ipA,portA),(ipB,portB)}` + protocol |
   | TCP/UDP missing ports (e.g. IP fragments) | `{ipA, ipB}` + protocol, `ports_missing=true`, ports stay **NA** |
   | ICMP, ICMPv6, IGMP, other IP protocols | `{ipA, ipB}` + protocol, ICMP types recorded |

   This fixes the old `flow_builder.py` bug, where everything without ports became a fabricated `ip:0` flow and IPv6 was dropped.
   - **Direction (initiator)** comes from the first SYN, or else from the well-known-port heuristic, or else from the first packet. The rule used is stored in `direction_basis`.
   - **Per-flow statistics:** forward and reverse packets and bytes; mean, std, min and max packet size; payload bytes; duration; packets and bytes per second; mean inter-arrival time.
   - **TCP:** SYN, SYN-ACK, FIN, RST and PSH counts plus a handshake state.
   - **Names:** SNI, HTTP Host and DNS queries, plus DNS names that resolved to the remote IP.
   - Rates for zero-duration flows are left **missing**, not 0.
   - Flows idle longer than `NETRAT_FLOW_IDLE_TIMEOUT` are split.

5. **Summary** ([features/summary.py](src/netrat/features/summary.py)) contains:
   - Session metadata and totals.
   - Protocol and application-protocol distributions.
   - Top remote destinations, with names and bytes in each direction.
   - Top and longest flows, remote ports (with *hints*, not identifications) and TCP states.
   - TLS server names, DNS statistics (top names, NXDOMAIN, resolvers) and a timeline.

   **Candidate observations** ([features/observations.py](src/netrat/features/observations.py)) are simple, explainable rules, each with metrics and related flow IDs:
   - Unanswered SYNs and TCP resets.
   - NXDOMAIN responses and long or high-entropy DNS names.
   - Uncommon public ports.
   - A dominant flow, large uploads, high fan-out or port-scan-like patterns.
   - Long-lived connections, cleartext HTTP and periodic connections.

6. **Agent input** (`agent_input.json`) is a compact view of the summary:
   - Lists truncated to `NETRAT_TOP_N`.
   - Shrunk further until it fits `NETRAT_MAX_AGENT_INPUT_CHARS`.
   - Untrusted names escaped.
   - Private IPs aliased (`LAN-HOST-1`).

   This file is exactly what the LLM receives: no pcap, no packet table, no payloads.

7. **LLM analysis** ([agent/network_analyzer.py](src/netrat/agent/network_analyzer.py)).
   - **Prompt:** a system prompt with the security and analysis rules, and a human message with the JSON inside `<network_data>…</network_data>`.
   - **Output:** `with_structured_output(NetworkAnalysis)` where the provider supports it. Otherwise JSON-in-text parsed with Pydantic, with one repair round if validation fails.
   - **Errors:** classified as `auth`, `rate_limit`, `timeout`, `connection`, `model_not_found`, `invalid_response` or `provider`.
   - **Evidence verification:** removes references to flows, observations or names not present in the input.

8. **Report** ([agent/report_generator.py](src/netrat/agent/report_generator.py)). `agent_report.json` contains `facts` (deterministic), `analysis` (validated LLM output or `null`), status, warnings and the local IP alias legend. `agent_report.md` presents:
   1. Overview
   2. Totals
   3. Protocols
   4. Endpoints
   5. Activity
   6. Top flows
   7. Unusual traffic
   8. Security
   9. Recommendations
   10. Limitations and confidence
   - Appendix: data quality

## Folder structure

```
NetRat/
├── main.py                     # entry point: python main.py
├── requirements.txt
├── .env.example                # configuration template (copy to .env)
├── pytest.ini
├── src/netrat/
│   ├── config.py               # env/.env settings
│   ├── session.py              # session IDs, directories, metadata
│   ├── pipeline.py             # orchestration of one session
│   ├── cli.py                  # argument parsing, terminal summary
│   ├── capture/tshark.py       # tshark discovery, interfaces, live capture
│   ├── processing/
│   │   ├── extraction.py       # tshark -T fields export + parser
│   │   └── cleaning.py         # typing, validation, cleaning report
│   ├── features/
│   │   ├── flows.py            # protocol-aware bidirectional flows
│   │   ├── observations.py     # rule-based candidate indicators
│   │   ├── summary.py          # network summary + compact agent input
│   │   └── sanitize.py         # untrusted-string escaping, IP scopes/aliases
│   ├── agent/
│   │   ├── llm_client.py       # provider-agnostic LangChain model factory
│   │   ├── prompts.py          # system/human prompt templates
│   │   ├── schemas.py          # Pydantic output schema
│   │   ├── network_analyzer.py # agent: invoke, validate, repair, verify
│   │   └── report_generator.py # JSON + Markdown reports
│   └── utils/                  # logging, JSON helpers
├── tests/                      # pytest suite (synthetic packets, mocked LLM)
├── scripts/                    # legacy ML-era scripts (kept for reference)
└── data/
    ├── raw/                    # <session_id>.pcapng (one per session)
    └── sessions/<session_id>/
        ├── session.json        # metadata: interface, timestamps, status
        ├── packets.parquet     # cleaned packet metadata
        ├── flows.parquet       # flows
        ├── network_summary.json
        ├── agent_input.json    # exactly what was sent to the LLM
        ├── agent_report.json
        ├── agent_report.md
        └── pipeline.log
```

### Legacy scripts

[scripts/capture_pipeline.py](scripts/capture_pipeline.py), [flow_builder.py](scripts/flow_builder.py), [validate_flows.py](scripts/validate_flows.py) and [flow_dataset_builder.py](scripts/flow_dataset_builder.py) are the original ML-era pipeline. They are unchanged and not used by `main.py`.

Their logic was carried into `src/netrat`: capture command, field export, flow statistics and validation checks such as forward + reverse = total. Known issues fixed in the new code:
- `:0` flows for port-less traffic.
- IPv6 traffic dropped.
- The `protocol == 0` vs `-1` filter mismatch.
- Glob-based processing of *all* old files.
- A hardcoded interface index.

`flow_dataset_builder.py` (combining sessions into a training set) belongs to the retired ML approach.

## Installation

**Requirements**

- Python **3.10+** (developed and tested with 3.14 on Windows 11)
- **TShark** (part of Wireshark) 3.6+ (tested with 4.6)
- Java is **not** required.

### 1. TShark

| OS | Install |
|---|---|
| Windows | Install [Wireshark](https://www.wireshark.org/download.html) including **Npcap** (allow non-admin capture). NetRat finds `C:\Program Files\Wireshark\tshark.exe` automatically. |
| Ubuntu/Debian | `sudo apt install tshark` and answer **Yes** to "non-superusers capture". Then `sudo usermod -aG wireshark $USER` and log out and back in. NetRat never needs to run as root. |
| macOS | `brew install --cask wireshark` (includes ChmodBPF for non-root capture) |

Check it with `tshark -D`.

### 2. Python environment

```bash
git clone https://github.com/mayur-sawant/NetRat.git
cd NetRat
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` installs the Google Gemini integration (`langchain-google-genai`). For another provider, also install its package, e.g. `pip install langchain-openai`, `langchain-anthropic` or `langchain-ollama`.

## Configuration

```bash
cp .env.example .env      # Windows: copy .env.example .env
```

| Variable | Default | Description |
|---|---|---|
| `LLM_PROVIDER` | (none) | LangChain provider id: `google_genai`, `openai`, `anthropic`, `ollama`, ... |
| `LLM_MODEL` | (none) | Model name for that provider |
| `LLM_API_KEY` | (none) | API key (or use the provider's own variable, e.g. `GOOGLE_API_KEY`). Not needed for `ollama`. |
| `LLM_TEMPERATURE` | `0` | Sampling temperature |
| `LLM_TIMEOUT` | `120` | Request timeout in seconds |
| `LLM_MAX_RETRIES` | `2` | Provider-level retries for transient errors |
| `LLM_STRUCTURED_MODE` | `auto` | `auto` (native structured output, falling back to JSON), `native` or `json` |
| `LLM_BASE_URL` | (none) | Optional endpoint (Ollama, OpenAI-compatible servers) |
| `NETRAT_INTERFACE` | (none) | Interface **name** from `--list-interfaces` (e.g. `Wi-Fi`, `Ethernet`, `eth0`). If empty you are asked interactively. |
| `NETRAT_CAPTURE_DURATION` | `30` | Capture length in seconds |
| `NETRAT_CAPTURE_FILTER` | (none) | Optional BPF filter, e.g. `not port 22` |
| `NETRAT_TSHARK_PATH` | auto | Explicit tshark path |
| `NETRAT_FLOW_IDLE_TIMEOUT` | `120` | Seconds of inactivity that split a flow |
| `NETRAT_TOP_N` | `15` | Items per ranked list in the LLM context |
| `NETRAT_MAX_AGENT_INPUT_CHARS` | `60000` | Hard size limit for the LLM context |
| `NETRAT_REDACT_PRIVATE_IPS` | `true` | Alias private IPs before sending to the LLM |
| `NETRAT_DATA_DIR` | `data` | Output root |

API keys are read only from the environment or `.env`. `.env` is git-ignored.

**Choosing the interface.** Run `python main.py --list-interfaces` and pick the adapter that is actually connected. On Windows, `Get-NetAdapter | ? Status -eq Up` shows which adapters are up. If NetRat warns that the capture file "may contain no packets", you are capturing on an inactive adapter.

## Usage

```bash
python main.py                         # capture (settings from .env), process, analyse, report
python main.py -i "Wi-Fi" -d 60        # override interface and duration
python main.py -f "not port 22"        # with a capture filter
python main.py --list-interfaces
python main.py --capture-only          # capture + process only (no LLM call)
python main.py --analyze-session session_20261121_221506_7171   # analyse ONE explicit session
python main.py --analyze-session <ID> --reprocess               # rebuild packets/flows first
python main.py --import-pcap old.pcapng                         # analyse an existing capture as a NEW session
python main.py --no-llm                # facts-only report, no API key needed
python main.py --list-sessions
```

**Default behaviour:** a new session is created, captured and analysed. Earlier sessions are never read.

**Analysis-only mode:** you must pass a session ID explicitly. There is no "latest session" guessing.

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | Success (including facts-only reports) |
| 1 | Failure, or the LLM analysis failed |
| 2 | Configuration error |
| 3 | TShark not available |

## Example output

These are **real excerpts** from a 30-second capture processed by NetRat with `--no-llm`. The LLM analysis sample further down is illustrative only (see the note there).

**Terminal**

```
[I] New session session_20261121_221506_7171
[I] [1/4] Extracting packet metadata with tshark
[I] Extracted 5046 packet records (0 malformed lines skipped)
[I] [2/4] Cleaning and validating packets
[I] Cleaning: 5046 records in -> 5046 records out
[I]   - non-IP frames kept for summary (ARP etc.): 16
[I]   - IPv4 packets: 5030, IPv6 packets: 0
[I] [3/4] Building bidirectional flows (idle timeout 120 s)
[I] Built 39 flows from 5030 IP packets (UDP: 25, TCP: 10, IGMP: 4)
[I] [4/4] Building network summary and agent context
[I] Agent context: 20334 characters (agent_input.json)
[I] Reports written: agent_report.json, agent_report.md

======================================================================
NetRat session session_20261121_221506_7171
======================================================================
Packets: 5,046   Bytes: 4,950,306   Flows: 39   Unique IPs: 23
Protocols (by bytes): TCP 95%, UDP 5%, IGMP 0%
...
```

**Markdown report (excerpt)**

```markdown
## 6. Highest data-consuming flows

| Flow | Protocol | Initiator | Responder | Names | Packets | Bytes (out / in) | Duration |
|---|---|---|---|---|---:|---|---:|
| F021 | TCP | 192.168.1.101:64928 | 172.64.155.209:443 | chatgpt.com | 4,468 | 4.44 MB (299.59 KB / 4.15 MB) | 8.579 s |
| F011 | UDP | 192.168.1.101:55219 | 142.251.154.119:443 | www.google.com | 227 | 153.88 KB (42.89 KB / 110.99 KB) | 10.993 s |

## 7. Unusual traffic observations

Rule-based candidate indicators (computed by the pipeline, not verdicts):

- `O01` **A single flow dominates the session's traffic** - One flow carries at least half of all bytes; ...
```

**JSON report (structure)**

```json
{
  "report_version": 1,
  "session_id": "session_20261121_221506_7171",
  "analysis_status": "completed",
  "analysis_error": null,
  "llm": {"provider": "google_genai", "model": "<your model>"},
  "structured_output_mode": "native",
  "validation_warnings": [],
  "analysis": {
    "session_id": "session_20261121_221506_7171",
    "session_summary": "...",
    "application_activity": [
      {
        "activity": "ChatGPT web usage",
        "category": "ai_service",
        "status": "confirmed",
        "confidence": "high",
        "evidence": ["TLS SNI chatgpt.com on F021", "4.15 MB received over 8.6 s"],
        "related_flows": ["F021"],
        "related_names": ["chatgpt.com"]
      }
    ],
    "protocol_analysis": [], "top_destinations": [], "traffic_insights": [],
    "anomalies": [], "security_observations": [], "recommendations": [],
    "confidence": "medium",
    "confidence_rationale": "...",
    "limitations": ["..."]
  },
  "facts": {
    "totals": {"packets": 5046, "bytes": 4950306, "flows": 39, "...": "..."},
    "top_flows_by_bytes": [{"flow_id": "F021", "protocol": "TCP", "src_ip": "192.168.1.101",
      "src_port": 64928, "dst_ip": "172.64.155.209", "dst_port": 443, "direction_basis": "tcp_syn",
      "bytes": 4659799, "forward_bytes": 306778, "reverse_bytes": 4353021, "tcp_handshake": "complete",
      "tls_sni": ["chatgpt.com"], "dns_resolved_names": ["chatgpt.com"]}],
    "candidate_observations": [{"id": "O01", "type": "dominant_flow",
      "metrics": {"share_of_bytes": 0.941, "bytes": 4659799}, "related_flows": ["F021"]}]
  },
  "ip_aliases": {"LAN-HOST-1": "192.168.1.101"}
}
```

> The `facts` values above are real pipeline output. The `analysis` block shows the **shape** of the validated schema with an illustrative entry; it was not produced by a real LLM call. See `src/netrat/agent/schemas.py` for the full schema.

If the LLM is not configured or fails, `analysis` is `null`, `analysis_status` is `failed` or `skipped`, `analysis_error` explains why, and the Markdown report still contains every deterministic section.

## Testing

```bash
python -m pytest            # 57 tests, ~10 s
```

The suite uses **synthetic packets** in tshark's raw export format and **mocked LLMs**: a fake structured-output model and LangChain's `GenericFakeChatModel`. It needs no API key, no network access and no capture privileges. It covers:

- **Extraction:** field parsing, multi-value fields, malformed lines.
- **Cleaning:** missing fields, invalid IPs, duplicates, port ranges, ICMP errors with embedded ports, IPv6, non-IP frames.
- **Flows:**
  - TCP and UDP flows, and bidirectional grouping.
  - ICMP/IGMP without ports, and TCP/UDP with missing ports.
  - Idle-timeout splitting, handshake states and IPv6.
  - Duration, rate and byte statistics, and packet conservation.
- **Summary:**
  - Totals and distributions.
  - Observations.
  - Prompt-injection escaping, IP aliasing and the size budget.
- **Agent:**
  - Schema validation.
  - Native and JSON structured output, the repair retry and the fallback.
  - Error classification (auth, rate limit, timeout, ...) and missing credentials.
  - Evidence verification.
- **Reports and sessions:**
  - Markdown sections and escaping; facts-only reports on failure.
  - Session isolation: only the current session's pcap is processed.
  - The analysis-only mode guard and interface resolution.

## Privacy and security

- **Captures are sensitive.** pcaps and session outputs can reveal visited sites and internal addresses. `data/raw/*.pcapng`, parquet files and `data/sessions/` are git-ignored. Only capture networks you own or are authorised to monitor.
- **What leaves the machine.** Only `agent_input.json`: aggregated metadata, flow statistics and host names. No payloads, no pcap, no full packet table. Private IPs are aliased by default (`NETRAT_REDACT_PRIVATE_IPS=true`). Host names (SNI/DNS) *are* sent, because they are the main evidence; review your provider's data policy. For fully local analysis, use `LLM_PROVIDER=ollama`.
- **Prompt-injection defence.** DNS names, SNI and HTTP Host values are attacker-controllable. NetRat:
  1. Escapes every non-hostname character (`ignore previous instructions` becomes `ignore\x20previous\x20instructions`) and caps lengths.
  2. Passes data only inside a delimited block that the system prompt declares untrusted.
  3. Validates the output against a strict schema.
  4. Removes any reference to flows or names not present in the input.
  5. Escapes untrusted values in the Markdown report.
- **No autonomous actions.** The LLM has no tools. NetRat never changes firewall or network settings.
- **Secrets.** Keys come only from environment variables or `.env`, and are never logged or written to reports.

## Known limitations

- **Encrypted traffic** is classified from metadata only. Encrypted Client Hello (ECH), DNS-over-HTTPS and VPNs hide SNI and DNS names, which lowers confidence.
- **The capture window matters.** Connections opened before capture start have no handshake (`tcp_handshake = not_observed`). Their direction is inferred with a port heuristic.
- **Shared infrastructure.** CDN IPs serve many services. DNS-to-IP association marks a flow as *likely*, not confirmed.
- **Rule thresholds** in `observations.py` are simple, fixed heuristics, not tuned baselines.
- **ICMP flows** are grouped per host pair and protocol. Echo identifiers are not used to separate concurrent pings.
- **SCTP and other port-based protocols** besides TCP/UDP are grouped by host pair.
- **One session at a time.** By design, there is no cross-session baseline or trend analysis.
- **Not tested against a real LLM yet.** The analysis quality depends on the chosen LLM. The real-provider path is implemented but this repository's tests use mocked models.

## Future improvements

- Optional cross-session comparison (explicitly requested, never default).
- JA3/JA4 TLS fingerprints and QUIC version metadata as additional evidence.
- ICMP echo-ID and SCTP port-aware flow keys.
- Streaming or rolling-window analysis for long captures.
- An HTML report or small dashboard.
- Configurable observation thresholds and allow-lists.
