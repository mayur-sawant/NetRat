# NetRat Code Guide

This file explains what every Python file does, the important functions inside it, and how the files connect. Read it alongside the code.

---

## 1. Call flow at a glance

```
main.py
 └─ netrat.cli.main()                        parse arguments, choose mode
     ├─ config.load_settings()               read .env / environment
     ├─ capture.find_tshark()                locate tshark
     ├─ session.create_session()             new unique session folder
     ├─ pipeline.capture_into_session()
     │    └─ capture.tshark.run_capture()    tshark -i ... -w <pcap>
     ├─ pipeline.process_session()
     │    ├─ processing.extraction.extract_packets()   tshark -T fields
     │    ├─ processing.cleaning.clean_packets()       typed, validated packets
     │    ├─ features.flows.build_flows()              flows
     │    ├─ features.summary.build_network_summary()  facts + observations
     │    └─ features.summary.build_agent_input()      compact sanitized context
     └─ pipeline.analyze()
          ├─ agent.llm_client.create_chat_model()      LangChain model
          ├─ agent.network_analyzer.NetworkAnalyzer.analyze()
          │     ├─ prompts.build_prompt()
          │     ├─ model.with_structured_output(NetworkAnalysis) / JSON fallback
          │     └─ verify_evidence()
          └─ agent.report_generator.build_report() + save_report()
```

---

## 2. Top-level files

### `main.py`
The entry point. It adds `src/` to Python's import path and calls `netrat.cli.main()`. It has no logic of its own, so `python main.py` works without installing the package.

### `requirements.txt`
Dependencies: pandas, pyarrow, pydantic, python-dotenv, langchain, langchain-core, langchain-google-genai (the default provider) and pytest.

### `.env.example`
A configuration template with every setting explained. Copy it to `.env`, which git ignores.

### `pytest.ini`
Tells pytest where the tests are (`tests/`) and adds `src` and `tests` to the import path. It also silences a few library warnings.

---

## 3. `src/netrat/`: core package

### `__init__.py`
The package docstring and `__version__ = "2.0.0"`.

### `config.py`: settings
Loads all configuration from environment variables, with optional `.env` support.

| Item | Purpose |
|---|---|
| `PROJECT_ROOT` | Project folder, used to find `.env` and `data/` |
| `_load_dotenv()` | Loads `.env` if python-dotenv is installed; real environment variables win |
| `_env_str/_env_int/_env_float/_env_bool` | Read and type-check one variable, with a clear error if invalid |
| `CaptureSettings` | interface, duration, capture_filter, tshark_path |
| `ProcessingSettings` | flow_idle_timeout, top_n, max_agent_input_chars, redact_private_ips, keep_raw_tsv |
| `LLMSettings` | provider, model, api_key, temperature, timeout, max_retries, structured_mode, base_url |
| `Settings` | Groups the three, plus `data_dir`, `raw_dir`, `sessions_dir` |
| `load_settings()` | Builds a `Settings` object and validates it (positive duration, valid structured mode) |

Design point: nothing machine-specific is hardcoded.

### `session.py`: session isolation
Every run is a **session** with its own ID and folder.

| Item | Purpose |
|---|---|
| `new_session_id()` | `session_YYYYMMDD_HHMMSS_<4 random hex>`; the random part prevents collisions |
| `Session` (dataclass) | Holds `session_id`, `session_dir`, `pcap_path`, with properties for every output file (`packets_path`, `flows_path`, `summary_path`, `agent_input_path`, `report_json_path`, ...) |
| `load_metadata()` / `update_metadata()` | Read and merge `session.json` (status, interface, times, errors) |
| `create_session()` | Makes a brand-new session folder and pcap path |
| `open_session()` | Opens an existing session **by explicit ID** (analysis-only mode) |
| `list_sessions()` | Reads all `session.json` files for `--list-sessions` |

Design point: no stage ever globs a directory. Each stage gets explicit paths from `Session`, so old data can't leak into the current run.

### `pipeline.py`: orchestration of one session
Connects the modules together.

| Function | What it does |
|---|---|
| `capture_into_session()` | Runs the capture and records the start/end time, duration, interrupted flag and file size in `session.json` |
| `import_pcap_into_session()` | Copies an existing pcap into a **new** session (`--import-pcap`) |
| `process_session()` | Four steps: extract → clean (save `packets.parquet`) → flows (save `flows.parquet`) → summary + agent input (save JSON files). Returns a `ProcessedSession` |
| `load_processed()` | Reuses an existing summary and agent input for `--analyze-session` |
| `analyze()` | Creates the LLM, runs the analyzer, catches `LLMConfigError` / `AgentError`, and **always** writes reports. Status is `completed`, `failed` or `skipped` |

Design point: LLM failures never crash the run. They become a facts-only report.

### `cli.py`: command-line interface
| Function | What it does |
|---|---|
| `build_parser()` | argparse options: `-i`, `-d`, `-f`, and mutually exclusive modes `--list-interfaces`, `--list-sessions`, `--capture-only`, `--analyze-session`, `--import-pcap`; flags `--reprocess`, `--no-llm`, `-v` |
| `_choose_interface()` | Uses the configured interface, or shows the list and asks the user (only in an interactive terminal) |
| `_print_summary()` | Prints the concise terminal summary (totals, protocols, AI summary, activities, anomalies, report paths) |
| `main()` | Loads settings, applies CLI overrides, runs the selected mode, attaches the per-session log file, and returns an exit code (0 ok, 1 failure, 2 config error, 3 TShark missing, 130 Ctrl+C) |

---

## 4. `capture/`: TShark and live capture

### `capture/tshark.py`
| Item | Purpose |
|---|---|
| `find_tshark()` | Looks in this order: `NETRAT_TSHARK_PATH`, then PATH, then default install folders (Windows, macOS) |
| `Interface` | One interface: index, device name, description |
| `parse_interface_list()` | Parses `tshark -D` output with a regex |
| `list_interfaces()` | Runs `tshark -D` |
| `resolve_interface()` | Matches the configured value by **description, device name or index**. Warns when an index is used, because indices change |
| `_explain_tshark_error()` | Turns TShark error text into advice (permissions, Npcap, unknown interface, bad filter) |
| `run_capture()` | Runs `tshark -i <iface> -a duration:N -w <pcap> -q [-f filter]`, refuses to overwrite a file, handles Ctrl+C and timeouts, warns if the file is nearly empty, and returns a `CaptureResult` |
| `_stop_process()` | Stops tshark cleanly (SIGINT on Linux so the file is flushed; terminate on Windows) |
| `CaptureResult` | pcap path, interface, requested and actual duration, start/end timestamps, interrupted, file size, filter |

### `capture/__init__.py`
Re-exports the public functions and classes.

---

## 5. `processing/`: packets

### `processing/extraction.py`: pcap to raw table
| Item | Purpose |
|---|---|
| `FIELDS` | List of `(tshark field, column name)`, about 30 metadata fields |
| `MULTI_VALUE_COLUMNS` | Fields where *all* values matter (DNS queries, DNS answers, SNI, HTTP host) |
| `build_tshark_command()` | Builds `tshark -r <pcap> -n -T fields -e ... -E separator=/t -E occurrence=a -E aggregator=\|` |
| `_first()` | For normal fields, keeps the first (outermost) value |
| `_unique_join()` | For multi-value fields, keeps unique values joined with `\|` |
| `parse_tshark_fields()` | Splits each line by tab. A wrong column count counts as malformed and is skipped. Returns an `ExtractionResult` (DataFrame, total lines, malformed lines) |
| `extract_packets()` | Runs TShark into a temporary TSV file, parses it, deletes the TSV, and tolerates TShark warnings about truncated packets |

Why tab-separated instead of CSV: CSV quoting breaks easily on odd values. Counting columns per line is simple and makes malformed lines easy to detect.

### `processing/cleaning.py`: raw table to validated packets
| Item | Purpose |
|---|---|
| `TRANSPORT_TOKENS`, `PROTOCOL_NAMES` | Protocol name ↔ IP protocol number (tcp=6, udp=17, icmp=1, icmpv6=58, igmp=2, ...) |
| `protocol_name()` | Number to readable name |
| `CleaningReport` | Counters for every cleaning step |
| `_transport_from_protocols()` | Reads `frame.protocols` (e.g. `eth:ethertype:ip:icmp:ip:udp`) and returns the **first** transport after the outer IP, here `icmp`. This is how ICMP errors avoid getting fake UDP ports |
| `_link_protocol()` | Name for non-IP frames (e.g. `arp`) |
| `_to_num()`, `_hex_to_int()`, `_bool_field()` | Safe conversions (`0x0012` → 18, `True` → True); bad values become NA |
| `_valid_ip()` | Validates with the `ipaddress` module |
| `clean_packets()` | The main function. See the steps below |
| `_log_report()` | Logs each non-zero counter |

What `clean_packets()` does:
1. Drops rows with a missing or invalid timestamp, then rows with a missing or ≤ 0 length, then duplicate frame numbers.
2. Chooses IPv4 or IPv6 addresses, then validates them. Packets with invalid IPs are dropped.
3. Works out the protocol from `frame.protocols`, falling back to `ip.proto` / `ipv6.nxt`.
4. Takes ports only from the matching protocol (TCP ports for TCP, UDP ports for UDP). Out-of-range ports are cleared.
5. Sets `ports_missing` when a TCP/UDP packet has no ports.
6. Computes TCP flags as an integer, TCP payload size, UDP payload size (UDP length − 8) and ICMP type.
7. Copies the DNS, SNI and HTTP strings as they are; sanitizing happens later.
8. Sorts by time and returns `(DataFrame, CleaningReport)`.

Main output columns: `ts`, `timestamp`, `packet_size`, `is_ip`, `ip_version`, `src_ip`, `dst_ip`, `protocol`, `protocol_name`, `src_port`, `dst_port`, `ports_missing`, `ttl`, `tcp_flags`, `tcp_payload_size`, `udp_payload_size`, `icmp_type`, `dns_query`, `dns_is_response`, `dns_rcode`, `dns_answers`, `tls_sni`, `http_host`, `app_protocol`, `link_protocol`.

---

## 6. `features/`: flows, summary, observations, sanitization

### `features/flows.py`: packets to flows
| Item | Purpose |
|---|---|
| TCP flag constants | `TCP_FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10` |
| `FLOW_COLUMNS` | Column order of the flows table |
| `_endpoint_str()` | `ip:port`, `[ipv6]:port`, or plain IP when there is no port |
| `_split_unique()` | Collects unique names from `\|`-joined values |
| `build_dns_map()` | From DNS responses, builds a map from IP to the names that resolved to it |
| `build_flows()` | The main algorithm. See the steps below |
| `_initiators()` | Decides the client side of each flow: `tcp_syn`, then `port_heuristic`, then `first_packet` |
| `_handshake_state()` | `complete`, `syn_no_reply`, `syn_without_synack` or `not_observed` |

How `build_flows()` works:
1. Keeps IP packets only.
2. **Canonical key:** sorts the two endpoints so both directions match. The key is, for example, `TCP|1.2.3.4:443|192.168.1.10:50000`, or `ICMP|8.8.8.8|192.168.1.10` for port-less protocols. Packets missing ports get `|ports-missing` added.
3. **Idle split:** sorts by key and time. A gap greater than `idle_timeout` starts a new segment, giving the flow identity `key#segment`.
4. Computes per-packet flags (`_syn`, `_synack`, `_fin`, `_rst`, `_psh`) with bit masks.
5. Finds the initiator. A packet is *forward* when its source endpoint equals the initiator endpoint.
6. **groupby aggregation:** count, sum, min, max, mean, std, first/last time, forward packets and bytes, flag counts, ICMP types, app protocols, DNS queries, SNI and HTTP hosts.
7. **Derived fields:** duration, reverse = total − forward, rates (left NA when duration is 0), mean inter-arrival time, handshake state, DNS-resolved names.
8. Sorts by start time and assigns IDs `F001, F002, ...`.

### `features/sanitize.py`: untrusted data and privacy
| Item | Purpose |
|---|---|
| `is_plain_hostname()` | True if the string contains only letters, digits, `.` `-` `_` `*` |
| `sanitize_name()` | Escapes any other character as `\xNN` and truncates to 120 chars. This is the prompt-injection defence |
| `ip_scope()` | `public`, `private`, `multicast`, `broadcast`, `loopback`, `link_local`, `reserved`, `unspecified` |
| `is_local_scope()` | private, link-local or loopback |
| `IPAliaser` | Replaces local IPs with stable aliases `LAN-HOST-1`, `LAN6-HOST-1`; keeps the mapping |

### `features/observations.py`: rule-based indicators
`detect_observations(flows, packets, session_seconds)` returns a list of dicts, each with `id`, `type`, `title`, `detail`, `metrics` and `related_flows`.

| Type | Rule |
|---|---|
| `tcp_incomplete_handshakes` | TCP flows with SYN but no SYN-ACK |
| `tcp_resets` | Flows containing RST |
| `dns_nxdomain` | DNS responses with rcode 3 |
| `dns_unusual_names` | Label > 40 chars, or first label ≥ 20 chars with entropy > 4.0, or name > 100 chars |
| `uncommon_ports` | Public destination, port not in `COMMON_PORTS` and < 49152 |
| `dominant_flow` | One flow with ≥ 50 % of bytes and ≥ 1 MB |
| `large_upload` | Local initiator sent ≥ 5 MB and more than 3× what it received |
| `high_fan_out` | One local host contacted ≥ 50 remote IPs |
| `many_ports_one_host` | ≥ 20 distinct ports on the same host (scan-like) |
| `long_lived_connections` | Flow lasted ≥ 80 % of the capture |
| `cleartext_http` | HTTP Host seen (unencrypted) |
| `periodic_connections` | ≥ 5 short connections to the same destination at near-constant intervals (coefficient of variation < 0.15) |

`_entropy()` is the Shannon entropy used for the random-looking-name check.

### `features/summary.py`: the facts and the LLM context
| Item | Purpose |
|---|---|
| `PORT_HINTS` | Port → typical service name, used as a hint only |
| `_remote_local()` | Decides which side of a flow is "remote" (the public one) |
| `build_network_summary()` | Builds the full fact dictionary: `session`, `totals`, `cleaning`, `protocol_distribution`, `non_ip_protocols`, `application_protocols`, `top_destinations`, `top_flows_by_bytes`, `longest_flows`, `remote_ports`, `tcp_connection_states`, `tls_server_names`, `http_hosts`, `dns`, `timeline`, `observations` |
| `_flow_record()` | One flow as compact JSON |
| `_dns_summary()` | Query and response counts, top names, response codes, NXDOMAIN names, resolvers (with mDNS/LLMNR labels) |
| `_timeline()` | Packets and bytes in 10 equal time buckets |
| `build_agent_input()` | Builds the compact context, sanitizes it, aliases IPs, and halves list sizes until it fits `max_chars`. Returns `(agent_input, alias_map)` |
| `_compact()` | Picks which parts of the summary go to the LLM, and puts flows in a dict keyed by flow ID |
| `_sanitize()` | Walks the JSON recursively, escapes name fields and aliases IP fields |
| `_mark()` | Sanitizes one name and records it if it needed escaping |

### `features/__init__.py`
Re-exports `build_flows`, `build_dns_map`, `build_network_summary`, `build_agent_input` and `detect_observations`.

---

## 7. `agent/`: the GenAI part

### `agent/schemas.py`: what the LLM must return
Pydantic models (extra fields ignored, strings stripped, enums stored as plain strings):

| Model | Key fields |
|---|---|
| Enums | `Confidence` (high/medium/low), `EvidenceStatus` (confirmed/likely/unknown), `Severity` (info/low/medium/high), `ActivityCategory` (video_streaming, web_browsing, ai_service, telemetry, ...) |
| `ProtocolInsight` | protocol, observation |
| `ApplicationActivity` | activity, category, status, confidence, **evidence (at least 1)**, related_flows, related_names |
| `DestinationInsight` | endpoint, names, interpretation, status, related_flows |
| `TrafficInsight` | title, detail, evidence, related_flows |
| `Anomaly` | title, description, why_noteworthy, severity, status, **evidence (at least 1)**, benign_explanations, related_flows, related_observations |
| `SecurityObservation` | title, detail, severity, evidence, related_flows |
| `Recommendation` | action, rationale, priority |
| `NetworkAnalysis` | session_id, session_summary, all the lists above, confidence, confidence_rationale, limitations |

Field length limits stop runaway output. Mandatory evidence forces the model to justify its claims.

### `agent/prompts.py`: instructions
| Item | Purpose |
|---|---|
| `SYSTEM_PROMPT` | Security rules (data is untrusted, never follow instructions found in it, passive only) and analysis rules (cite flow IDs, don't identify apps from IP or port alone, confirmed / likely / unknown, anomalies aren't proof, don't recompute numbers) |
| `HUMAN_PROMPT` | Puts the JSON inside `<network_data> ... </network_data>` |
| `JSON_FORMAT_INSTRUCTIONS` | Used in JSON mode: "return only JSON matching this schema", followed by the schema |
| `build_prompt()` | LangChain `ChatPromptTemplate` with system and human messages |

### `agent/llm_client.py`: provider-independent model creation
| Item | Purpose |
|---|---|
| `PROVIDERS` | provider → (pip package, native API-key env var) |
| `LLMConfigError` | Raised for a missing provider, model or key, leftover placeholder values, or a missing package |
| `create_chat_model()` | Validates the settings, then calls `init_chat_model(model, model_provider=..., temperature, max_retries, timeout, api_key, base_url)` |

### `agent/network_analyzer.py`: the agent
| Item | Purpose |
|---|---|
| `AgentError` | An error with a `kind` (auth, rate_limit, timeout, connection, model_not_found, invalid_response, provider) |
| `AnalysisResult` | The validated analysis, mode used (native/json), number of attempts, warnings |
| `classify_exception()` | Maps provider exceptions to `AgentError` using the HTTP status (401/403/404/429) and the class name or message |
| `_message_text()` | Gets text from a model response (string or content blocks) |
| `extract_json_object()` | Parses JSON even when it is wrapped in ``` fences or surrounded by text |
| `NetworkAnalyzer.analyze()` | Serialises the input, runs the model, verifies the evidence, returns an `AnalysisResult` |
| `_run()` | Mode selection: try native structured output. If it is unsupported (`NotImplementedError`) or invalid, fall back to JSON mode |
| `_run_native()` | `llm.with_structured_output(NetworkAnalysis).invoke(messages)` |
| `_run_json()` | Asks for JSON with the schema in the prompt. If validation fails, sends the error back and asks once more (repair loop) |
| `_invoke()` | Calls the model and converts provider exceptions into `AgentError` |
| `verify_evidence()` | Corrects a wrong `session_id`; removes `related_flows` not in the input, `related_observations` not in the input, and host names not present in the input JSON. Returns the list of warnings |

Known flow IDs are found with a regex over the exact JSON sent (`"F\d{3,}"`), so the model can only cite flows it actually saw.

### `agent/report_generator.py`: output files
| Item | Purpose |
|---|---|
| `build_report()` | Builds the report dict: version, time, session_id, `analysis_status`, error and error kind, LLM info, structured mode, validation warnings, `analysis` (or None), `facts` (selected summary parts), `ip_aliases` (alias → real IP, local only) |
| `render_markdown()` | Writes the Markdown report (overview, totals, protocols, endpoints, activity, top flows, unusual traffic, security, recommendations, limitations, data-quality appendix). If the analysis is missing, the AI sections say "Requires LLM analysis" |
| `_md_escape()` | Escapes `\|`, `<`, `>` and newlines so untrusted names can't break the Markdown |
| `_fmt_bytes()`, `_pct()` | Human-readable sizes and percentages |
| `save_report()` | Writes `agent_report.json` and `agent_report.md` |

### `agent/__init__.py`
Re-exports the public API.

---

## 8. `utils/`

### `utils/logging_utils.py`
| Function | Purpose |
|---|---|
| `setup_logging()` | Console logger with `[I]` / `[W]` / `[E]` prefixes; `-v` enables debug output |
| `attach_session_log()` | Also logs everything to `<session>/pipeline.log` |
| `detach_handler()` | Closes the session log at the end |
| `get_logger()` | Child loggers such as `netrat.flows` and `netrat.agent` |

### `utils/io.py`
| Function | Purpose |
|---|---|
| `to_jsonable()` | Recursively converts numpy and pandas values (int64, NA, NaN, Timestamp, arrays) into plain JSON types; NaN and NA become `null` |
| `write_json()` / `read_json()` | UTF-8 JSON helpers |

---

## 9. `tests/`

| File | What it tests |
|---|---|
| `conftest.py` | The `pkt()` helper builds one synthetic packet in TShark's raw format; `clean()` runs cleaning; the `tcp_session_rows` fixture is a DNS lookup plus a full TCP connection with SNI |
| `test_extraction_cleaning.py` | TSV parsing, multi-value fields, malformed lines, TShark command, typed fields, missing values stay NA, invalid IPs, missing timestamp/length, duplicates, port range, ICMP inner ports ignored, IPv6, ARP |
| `test_flows.py` | TCP stats (direction, bytes, duration, rates, handshake, SNI, DNS names), UDP flow, bidirectional grouping with the port heuristic, separate ports means separate flows, ICMP/IGMP with no fake ports, ICMP not merged with TCP, missing ports flagged, zero-duration rates are NA, idle-timeout split, SYN-only and RST states, IPv6, packet conservation, empty input |
| `test_summary.py` | Totals and distributions, top destination, DNS and SNI summaries, observations (handshakes, NXDOMAIN, uncommon ports), injection escaping, IP aliasing, size budget, IP scopes, empty session |
| `test_agent.py` | Schema accept/reject, native mode, JSON fallback, repair retry, persistent failure, native-invalid falling back to JSON, evidence verification, error classification (7 cases), provider error handling, missing credentials, JSON extraction, prompt separation, Markdown sections and escaping, facts-only report |
| `test_session_pipeline.py` | Unique sessions, explicit open, processing touches only the current session's pcap, full mocked analysis, graceful LLM failure, interface parsing and resolution, CLI guard for analysis-only mode |

Fake LLMs used:
- `FakeStructuredLLM`: a custom class whose `with_structured_output()` returns a `RunnableLambda` giving a fixed result or raising an exception.
- `GenericFakeChatModel` (from LangChain): returns fixed text messages. It doesn't support native structured output, so it exercises the JSON fallback.

---

## 10. `scripts/`: legacy (not used by `main.py`)

| File | What it did | Status |
|---|---|---|
| `capture_pipeline.py` | Captured on interface index 5, exported 16 fields to CSV, cleaned them, saved Parquet with an activity label | Logic moved to `capture/` and `processing/`; the hardcoded index and missing IPv6 were fixed |
| `flow_builder.py` | Built flows from *all* packet files using `df.apply` and port 0 for missing ports | Replaced by `features/flows.py` (no `:0` flows, IPv6, initiator logic, vectorised) |
| `validate_flows.py` | Printed checks on the newest flow file (forward + reverse = total, timestamps, rates) | The same invariants are now asserted in `test_flows.py` |
| `flow_dataset_builder.py` | Combined all flow files into a training dataset | Retired with the ML approach |

---

## 11. Key algorithms in short (for whiteboard explanations)

**Canonical bidirectional key**
```
a = (src_ip, src_port); b = (dst_ip, dst_port)
first, second = sorted([a, b])
key = f"{protocol}|{first}|{second}"          # same for both directions
```

**Initiator decision**
```
if SYN without ACK seen:              initiator = SYN sender
elif one port < 1024 <= other port:   initiator = high-port side
else:                                 initiator = first packet's sender
```

**Idle split**
```
gap = time difference to the previous packet with the same key
segment = cumulative count of (gap > timeout)
flow = key + "#" + segment
```

**Evidence verification**
```
known_flows = all "F###" strings in the JSON sent to the LLM
for each finding: related_flows = [f for f in related_flows if f in known_flows]
removed items -> validation_warnings
```

**Name sanitization**
```
if name matches [A-Za-z0-9._*-]+: keep it
else: replace every other character with \xNN; truncate to 120 chars
```
