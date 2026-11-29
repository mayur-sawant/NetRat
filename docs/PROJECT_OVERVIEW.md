# NetRat: Complete Project Overview

## 1. One-line summary

**NetRat is a Python tool that captures live network traffic, turns raw packets into structured network flows, and uses an LLM agent (LangChain + Pydantic) to explain what the machine was doing (which apps, which services, anything unusual) in an evidence-based, validated report.**

---

## 2. The problem

A packet capture is a huge list of low-level events. Thirty seconds of normal use can produce 5,000 to 15,000 packets across dozens of connections, and most of them are encrypted. A human looking at that in Wireshark can't quickly answer:

- What was this computer doing during the capture?
- Which services and applications generated the traffic?
- Which connections used the most bandwidth?
- Is anything unusual or potentially suspicious?

Answering these needs two different skills:

1. **Precise measurement**: counting packets and bytes, grouping packets into connections, working out who started each connection.
2. **Interpretation**: knowing that `rr3---sn-xyz.googlevideo.com` means YouTube video, or that repeated unanswered SYN packets may mean a blocked service or scanning.

Software is good at the first and bad at the second. LLMs are the opposite. NetRat uses each for what it is good at.

---

## 3. How the project evolved

### Phase 1: original plan (traditional ML)

```
Capture -> process -> build a large labelled dataset -> train a classifier -> predict activity
```

What was built and worked:
- Packet capture with TShark (`scripts/capture_pipeline.py`)
- Conversion to CSV and Parquet with cleaning
- Flow construction (`scripts/flow_builder.py`)
- Flow validation (`scripts/validate_flows.py`)
- Combining flows into a training dataset (`scripts/flow_dataset_builder.py`)

The classifier was never made reliable. The reasons:

| Problem | Explanation |
|---|---|
| Data hunger | Each activity ("youtube", "browsing", ...) needs many labelled captures |
| Label drift | Apps and CDNs change constantly, so labels go stale |
| Poor generalisation | A model trained on one network or machine fails on another |
| Closed label set | It can only output the labels it was trained on |
| No explanation | It can't say *why* it chose a label |

Bugs found in the original code:
- Every packet without ports (ICMP, IGMP, IP fragments) got port `0`, creating artificial `ip:0` flows.
- All IPv6 traffic was dropped.
- Non-IP packets were filled with protocol `-1`, but the filter removed protocol `0`, so they slipped through.
- Scripts processed every file in the folder, mixing old sessions with new ones.
- The interface was a hardcoded index (`"5"`), which pointed to the wrong adapter when the machine's network changed. This produced empty captures.

### Phase 2: current design (GenAI agent)

```
Capture current session -> extract metadata -> clean -> build flows -> compute summary
-> build compact, sanitized context -> LLM agent -> validate -> JSON + Markdown report
```

Key decisions:
- **Analyse only the current session.** No historical dataset, no training.
- **Python computes every number.** The LLM only interprets.
- **The LLM must cite evidence**, and the code checks those citations.
- **The LLM gets a compact summary**, never the pcap or raw packets.
- **Passive only.** The agent has no tools and can't change anything.

---

## 4. Architecture

```mermaid
flowchart TD
    A[TShark live capture] --> B[(session .pcapng)]
    B --> C[Field extraction - metadata only]
    C --> D[Cleaning and validation]
    D --> E[Bidirectional protocol-aware flows]
    E --> F[Network summary + rule-based observations]
    F --> G[Sanitize + alias IPs + size limit]
    G --> H[LLM via LangChain]
    H --> I[Pydantic validation + evidence check]
    I --> J[JSON + Markdown report]
    F --> J
```

The system has two halves:

| Deterministic half (pure Python) | AI half (LLM) |
|---|---|
| Capture, parsing, cleaning | Identify likely applications and services |
| Flow construction and statistics | Explain traffic patterns |
| Totals, distributions, top lists | Assess anomalies and give benign explanations |
| Rule-based candidate observations | Security observations and recommendations |
| **Always runs, always correct** | **Optional; validated before use** |

---

## 5. The pipeline step by step

### Step 1: Capture
- Runs `tshark -i <interface> -a duration:<N> -w data/raw/<session_id>.pcapng`.
- The interface is chosen **by name** and looked up in `tshark -D`.
- Every run gets a unique session ID such as `session_20261121_221506_7171` (timestamp plus 4 random hex characters).
- Start and end time, actual duration and an "interrupted" flag are saved.
- Ctrl+C stops early but keeps the packets.
- Permission and driver errors are translated into clear instructions.

### Step 2: Extraction
- Runs `tshark -r <pcap> -n -T fields -e ...` to export about 30 header fields per packet.
- `-n` disables DNS lookups during export, for speed and privacy.
- Fields include: time, length, protocol stack (`frame.protocols`), IPv4/IPv6 addresses, TTL, TCP and UDP ports, TCP flags, payload length, ICMP type, DNS query, answer and response code, **TLS SNI** (the website name sent at the start of an encrypted connection, also for QUIC) and HTTP Host.
- **No payload contents** are extracted.
- Output is tab-separated. Lines with the wrong number of columns are counted as malformed and skipped, not allowed to crash the program.

### Step 3: Cleaning
- Converts text to proper types (integers, booleans, timestamps).
- **Removes** genuinely bad records: no timestamp, no length, invalid IP address, duplicate frame number.
- **Clears** impossible values, such as ports above 65535, to "missing" instead of dropping the packet.
- **Missing stays missing.** A packet with no port gets `NA`, never `0`.
- Determines the real transport protocol from the protocol stack string, e.g. `eth:ethertype:ip:icmp:ip:udp`. This avoids a subtle trap: ICMP error messages contain a copy of the original UDP/TCP header, and a naive parser would read those inner ports as the packet's own.
- Keeps non-IP frames (like ARP) for counting, but they don't become flows.
- Records every operation in a cleaning report (records in and out, and how many were dropped for each reason).

### Step 4: Flow construction
A **flow** is one conversation between two endpoints.

| Traffic type | How a flow is identified |
|---|---|
| TCP / UDP with ports | both IP:port endpoints + protocol |
| TCP / UDP missing ports | both IPs + protocol, flagged `ports_missing` |
| ICMP / IGMP / others | both IPs + protocol (no fake ports) |

- **Bidirectional:** the two endpoints are sorted, so A→B and B→A belong to the same flow.
- **Direction:** the code works out who started the conversation (the *initiator*):
  1. The sender of the TCP SYN packet, if seen.
  2. Otherwise, the side *not* using a well-known port (<1024). Clients use high random ports and servers use low ones.
  3. Otherwise, the sender of the first packet.

  The rule used is stored in `direction_basis`, so the result is transparent.
- **Idle timeout:** if the same endpoints are silent for more than 120 s (configurable), a new flow starts.
- **Per-flow statistics:** packets and bytes in each direction; packet size min, max, mean and standard deviation; payload bytes; duration; packets and bytes per second; average gap between packets; SYN, SYN-ACK, FIN, RST and PSH counts; handshake state (`complete`, `syn_no_reply`, `syn_without_synack`, `not_observed`); ICMP types; TLS SNI; HTTP hosts; DNS queries.
- **DNS association:** if a DNS answer said `www.youtube.com → 142.250.x.x`, flows to that IP are tagged with `www.youtube.com`.
- Rates for single-instant flows are left missing rather than set to 0, because the true value is undefined.

### Step 5: Summary and observations
- **Totals:** packets, bytes, flows, unique IPs, IPv4/IPv6/non-IP counts, average rates.
- **Protocol distribution:** packets, bytes, flows and share for each protocol.
- **Top destinations:** grouped by remote IP, with names, ports and bytes sent and received.
- **Top flows** by bytes and by duration.
- **Remote ports**, with *hints* such as "443 → https/quic". These are hints only, never proof.
- **DNS statistics:** top names, NXDOMAIN failures, which resolvers were used.
- **TLS server names** ranked by bytes.
- **Timeline:** traffic split into 10 time buckets.
- **Candidate observations:** simple, explainable rules. Each has an ID (`O01`...), metrics and related flow IDs:
  - TCP SYN with no reply, and TCP resets
  - DNS NXDOMAIN responses
  - Very long or random-looking DNS names (possible tunnelling or DGA)
  - Uncommon ports to public IPs
  - One flow dominating traffic (≥ 50 % of bytes)
  - Large uploads
  - High fan-out (one host contacting 50+ remotes) or port-scan-like patterns
  - Connections lasting most of the capture
  - Unencrypted HTTP
  - Regularly repeating short connections (keep-alive or possible beaconing)

These are **indicators, not verdicts**. Each comes with a benign explanation.

### Step 6: Agent input (what the LLM sees)
- A compact version of the summary: top N items per list, about 10 to 20 KB of JSON.
- **Untrusted names are escaped.** Host names come from the network, so an attacker could register a name containing a sentence meant to trick the AI. Any character not valid in a hostname is turned into an escape code, e.g. `ignore previous instructions` becomes `ignore\x20previous\x20instructions`.
- **Private IPs are aliased.** `192.168.1.101` becomes `LAN-HOST-1` before sending. The mapping stays local.
- **Size limit:** if the JSON is too big, the lists are halved until it fits.
- Saved as `agent_input.json`, so you can see exactly what left the machine.

### Step 7: LLM analysis
- **Model creation:** LangChain's `init_chat_model` builds the model from `.env` settings, so switching from Gemini to OpenAI, Claude or a local Ollama model needs no code change.
- **Prompt:** a **system prompt** holds all the rules: treat network data as untrusted, never identify an app from IP or port alone, cite flow IDs, separate confirmed / likely / unknown, and anomalies aren't proof. A **human message** holds the data inside `<network_data> ... </network_data>`.
- **Structured output:** the model must return the `NetworkAnalysis` Pydantic schema. The code first tries the provider's native structured output. If that is unsupported or fails, it asks for plain JSON and parses it. If the JSON is invalid, the error is sent back to the model once for a corrected answer.
- **Error handling:** errors are classified as authentication, rate limit, timeout, connection, model not found, invalid response or provider error, each with a clear message.
- **Evidence verification:** after validation, any flow ID, observation ID or host name the model mentions that isn't in the input is removed and listed as a warning. This blocks hallucinated evidence.

### Step 8: Report
- `agent_report.json` has a `facts` section (Python-computed, always present) and an `analysis` section (validated AI output, or `null` if the AI step failed or was skipped).
- `agent_report.md` is a readable report with these sections:
  1. Session overview
  2. Totals
  3. Protocol distribution
  4. Top endpoints
  5. Likely application activity
  6. Highest data-consuming flows
  7. Unusual traffic observations
  8. Security concerns
  9. Recommendations
  10. Limitations and confidence
  - Appendix: data quality
- Untrusted text is escaped in the Markdown too, so it can't break tables.

---

## 6. Technologies and why each was chosen

| Technology | Role | Why |
|---|---|---|
| **TShark** | Capture and protocol decoding | Industry-standard dissectors (TLS, QUIC, DNS...). No need to write parsers |
| **Python** | Whole pipeline | Fast development, strong data ecosystem |
| **pandas / NumPy** | Packet and flow processing | Vectorised groupby aggregations over thousands of packets |
| **PyArrow / Parquet** | Storage | Typed, compressed, columnar; supports list columns |
| **LangChain** | LLM integration | One interface for many providers; prompt templates; structured output |
| **Pydantic** | Output schema | Strict validation of LLM output; enums; required evidence |
| **python-dotenv** | Configuration | Keeps API keys in `.env`, out of code and git |
| **pytest** | Testing | Synthetic packets and fake LLMs; no network needed |
| **ipaddress (stdlib)** | IP validation and scope | Detects private, public, multicast and broadcast addresses |

---

## 7. Security and privacy design

| Risk | Mitigation |
|---|---|
| Prompt injection through DNS/SNI names | Escape non-hostname characters, cap length, wrap data in an "untrusted" block, strict output schema |
| LLM hallucinating evidence | Evidence verification removes unknown flow IDs and names |
| LLM making up numbers | Numbers come only from Python (`facts`) |
| Leaking internal network layout | Private IPs replaced by aliases before sending |
| Sending sensitive content | Only metadata summaries are sent; no payloads, pcaps or packet tables |
| Leaking API keys | Keys only in `.env`, which is git-ignored; never logged |
| Agent taking harmful actions | The model has no tools; analysis is passive only |
| Captures committed to git | pcaps, parquet and `data/sessions/` are git-ignored |

---

## 8. Results on real data

| Capture | Packets | Flows | Notes |
|---|---|---|---|
| `demo` (30 s, browsing) | 5,046 | 39 | 4.4 MB to `chatgpt.com` dominated; QUIC to Google/YouTube; 16 ARP frames; 4 IGMP flows with no fake ports |
| `youtube` (14 MB) | 14,102 | 23 | Processed in about 8 s |
| Live 8 s on Ethernet | 3,104 | 8 | Live capture verified end to end |

Tests: **57 passing**, covering extraction, cleaning, flows, summary, sanitization, the agent, reports and session isolation.

---

## 9. Limitations (be honest about these in interviews)

- Identification is based on metadata. Encrypted Client Hello, DNS-over-HTTPS and VPNs hide names and reduce confidence.
- Connections that started before the capture have no handshake, so their direction is inferred.
- CDN IPs are shared by many services, so DNS-based association is "likely", not "confirmed".
- The observation rules use fixed thresholds, not a learned baseline.
- ICMP flows are grouped per host pair only.
- Analysis covers one session at a time; there is no long-term trend analysis.
- The real LLM call path is implemented but has been tested only with mocked models.

## 10. Future work

- Optional cross-session comparison
- TLS fingerprints (JA3/JA4) as extra evidence
- Rolling or streaming analysis for long captures
- HTML dashboard
- Configurable thresholds and allow-lists

---

## 11. Explaining it in an interview

### 30-second pitch
> "NetRat is a network traffic analyzer I built in Python. It captures live traffic with TShark, extracts only header metadata, and groups packets into bidirectional, protocol-aware flows with per-direction statistics. It also pulls out evidence such as TLS SNI and DNS names. I originally planned a supervised ML classifier, but labelled data was impractical and the model wouldn't generalise. So I redesigned it: Python computes all the facts, and an LLM via LangChain interprets a compact summary. The output is forced into a Pydantic schema, and every finding has to cite flow IDs, which the code verifies so the model can't invent evidence. I also defended against prompt injection, because DNS names are attacker-controlled."

### Likely questions and good answers

**Why did you move away from ML?**
I needed many labelled captures per activity, the labels go stale as services change, and the model only knows its fixed labels. An LLM already knows what `googlevideo.com` or `chatgpt.com` are and can explain its reasoning. I removed the training step entirely.

**How do you stop the LLM from hallucinating?**
Three layers. First, Python computes every number and the report keeps those separate as `facts`. Second, the Pydantic schema requires evidence and a confirmed / likely / unknown status for each finding. Third, after validation I check that every cited flow ID, observation ID and host name actually exists in the input; anything else is removed and reported as a warning.

**What is prompt injection here and how did you handle it?**
Anyone can register a domain, and the SNI or DNS name appears in my data. If a name contained "ignore previous instructions", a naive prompt would pass that to the model as text. I escape every non-hostname character, so sentences become inert escape codes. I put data in a delimited block that the system prompt declares untrusted. The output must also match a strict schema.

**What was the `:0` flow bug?**
The old code filled missing ports with 0, so all ICMP, IGMP and fragment traffic between two hosts merged into one fake flow `ip:0 ↔ ip:0`. Now flow identity depends on the protocol: port-based for TCP and UDP, host-pair for everything else, and missing ports stay `NA` with a flag.

**How do you know who started a connection?**
From the SYN packet if it was captured. Otherwise from the port heuristic: clients use high ephemeral ports and servers use well-known low ports. As a last resort, from the first packet. I store which rule was used in `direction_basis`.

**Why does ICMP need special handling?**
ICMP error messages include a copy of the original packet's IP and UDP/TCP headers. TShark then reports those inner ports, so a naive parser assigns UDP ports to an ICMP packet. I determine the real transport from the protocol stack string and ignore ports for ICMP.

**How is the provider made swappable?**
LangChain's `init_chat_model` builds the right chat model from a provider name in `.env`. The rest of the code only uses the standard chat-model interface.

**What happens if the API fails?**
Errors are classified (auth, rate limit, timeout...), and the pipeline still writes a facts-only report with the reason. The session is saved, so you can re-run just the analysis later with `--analyze-session`.

**How did you test without spending API credits?**
I built synthetic packets in TShark's raw format and used fake LLMs: a custom fake with structured output and LangChain's `GenericFakeChatModel`. That let me test success, malformed responses, repair retries, rate limits and hallucinated references.

**How do you guarantee only the current session is analysed?**
Every run creates a unique session folder and pcap name. Every stage receives explicit file paths from a `Session` object, and nothing searches folders for "all files". Analysis-only mode requires an explicit session ID.

**Why Parquet instead of CSV?**
It preserves types (nullable integers, timestamps, list columns such as SNI names), it's compressed, and it loads much faster.

### Suggested resume bullets
- Built **NetRat**, a Python network traffic analysis agent that captures live traffic with **TShark**, builds protocol-aware bidirectional flows with **pandas**, and generates evidence-based activity reports with an **LLM via LangChain**.
- Redesigned an unreliable supervised-ML classifier into a **GenAI pipeline**: deterministic feature extraction plus LLM interpretation with **Pydantic-validated structured output** and automatic evidence verification against flow IDs.
- Hardened the LLM pipeline against **prompt injection** from attacker-controlled DNS/TLS names, and added privacy controls (private-IP aliasing, metadata-only context).
- Fixed flow-construction bugs (fabricated port-0 flows, dropped IPv6, ICMP inner-header ports) and wrote **57 pytest tests** using synthetic packets and mocked LLMs.
