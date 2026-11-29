# How to Run NetRat

This guide takes you from a fresh machine to a finished network activity report.

---

## 1. Prerequisites

| Requirement | Version | Why |
|---|---|---|
| Python | 3.10 or newer (tested on 3.14) | Runs the pipeline |
| Wireshark / TShark | 3.6 or newer (tested on 4.6.7) | Captures and decodes packets |
| Npcap (Windows only) | Bundled with the Wireshark installer | Packet-capture driver |
| LLM API key | Any LangChain-supported provider | Needed only for the AI analysis |

You don't need Java.

---

## 2. Install TShark

### Windows
1. Download Wireshark from https://www.wireshark.org/download.html.
2. During setup, keep **Npcap** selected and allow capture by non-admin users.
3. You don't need to add TShark to PATH. NetRat finds `C:\Program Files\Wireshark\tshark.exe` automatically.

### Ubuntu / Debian
```bash
sudo apt install tshark            # answer "Yes" to: allow non-superusers to capture
sudo usermod -aG wireshark $USER   # then log out and log back in
```
NetRat never needs to run as root.

### macOS
```bash
brew install --cask wireshark
```

### Check it works
```bash
tshark -D
```
This should print a numbered list of interfaces.

---

## 3. Set up Python

From the project folder:

```bash
python -m venv .venv
```

Activate it:

| OS | Command |
|---|---|
| Windows (PowerShell) | `.venv\Scripts\Activate.ps1` |
| Windows (cmd) | `.venv\Scripts\activate.bat` |
| Linux / macOS | `source .venv/bin/activate` |

Then install the dependencies:

```bash
pip install -r requirements.txt
```

> **Note for this machine:** the old `.venv` folder points to a Python 3.13 that no longer exists. Delete it and recreate it with the commands above. Also, the plain `pip` on PATH belongs to a different Python. Use `python -m pip ...` to be sure you install into the right interpreter.

---

## 4. Configure

```bash
copy .env.example .env        # Windows
cp .env.example .env          # Linux / macOS
```

Open `.env` and set at least:

```ini
LLM_PROVIDER=google_genai
LLM_MODEL=<a model your account can use, e.g. a Gemini model name>
LLM_API_KEY=<your API key>

NETRAT_INTERFACE=Ethernet
NETRAT_CAPTURE_DURATION=30
```

### Choosing the LLM provider

| Provider | `LLM_PROVIDER` | Extra package |
|---|---|---|
| Google Gemini | `google_genai` | already in `requirements.txt` |
| OpenAI | `openai` | `pip install langchain-openai` |
| Anthropic Claude | `anthropic` | `pip install langchain-anthropic` |
| Ollama (local, no key) | `ollama` | `pip install langchain-ollama` |

### Choosing the interface

```bash
python main.py --list-interfaces
```

Pick the adapter that is actually connected. On Windows you can check with:

```powershell
Get-NetAdapter | Where-Object Status -eq 'Up'
```

Use the **name** (`Wi-Fi`, `Ethernet`, `eth0`), not the number. Numbers can change between reboots.

If NetRat says *"Capture file is only N bytes - it may contain no packets"*, you picked an inactive adapter.

---

## 5. Run it

### Normal run: capture, analyse, report
```bash
python main.py
```
While it captures, use the network normally (open YouTube, browse, etc.) so there is something to analyse.

### Common variations

| Goal | Command |
|---|---|
| Choose interface and duration | `python main.py -i "Wi-Fi" -d 60` |
| Use a capture filter | `python main.py -f "not port 22"` |
| Capture only, analyse later | `python main.py --capture-only` |
| Analyse one specific session | `python main.py --analyze-session session_20261121_221506_7171` |
| Rebuild packets and flows first | `python main.py --analyze-session <ID> --reprocess` |
| Analyse an existing pcap file | `python main.py --import-pcap data/raw/youtube_20260821_021853.pcapng` |
| Run without an API key | `python main.py --no-llm` |
| List previous sessions | `python main.py --list-sessions` |
| Show detailed logs | add `-v` |
| Show all options | `python main.py --help` |

Press **Ctrl+C** during a capture to stop it early. The packets captured so far are kept and analysed.

---

## 6. Where the results go

Each run creates its own folder:

```
data/sessions/session_YYYYMMDD_HHMMSS_xxxx/
    agent_report.md        <- open this one: the readable report
    agent_report.json      <- the same report in structured form
    network_summary.json   <- every statistic the pipeline computed
    agent_input.json       <- exactly what was sent to the LLM
    flows.parquet          <- one row per network flow
    packets.parquet        <- one row per packet (metadata only)
    session.json           <- interface, times, status
    pipeline.log           <- full log of the run
data/raw/session_YYYYMMDD_HHMMSS_xxxx.pcapng   <- the raw capture
```

To look at the parquet files in Python:

```python
import pandas as pd
flows = pd.read_parquet("data/sessions/<session_id>/flows.parquet")
print(flows.sort_values("total_bytes", ascending=False).head())
```

---

## 7. Run the tests

```bash
python -m pytest
```

This runs 57 tests in about 10 seconds. They don't need an API key, internet access or capture permissions, because they use synthetic packets and fake LLMs.

---

## 8. Troubleshooting

| Message | Fix |
|---|---|
| `tshark was not found` | Install Wireshark, or set `NETRAT_TSHARK_PATH` in `.env` |
| `Capture permission denied` | Linux: join the `wireshark` group and log in again. Windows: reinstall Npcap with non-admin capture allowed |
| `Interface 'X' not found. Available: ...` | Use a name from `--list-interfaces` |
| `Capture file is only 444 bytes` | Wrong or inactive adapter; choose the connected one |
| `LLM_PROVIDER is not set` | Create `.env` from `.env.example` |
| `still contain the .env.example placeholders` | Replace `your-model-name` and `your-api-key-here` in `.env` |
| `needs the integration package: pip install ...` | Run the `pip install` command shown in the message |
| `LLM authentication failed` | Wrong API key |
| `LLM rate limit or quota exceeded` | Wait and run `--analyze-session <ID>` again. The capture is already saved |
| `No module named pytest` / `pandas` | Install into the interpreter you run: `python -m pip install -r requirements.txt` |

If the AI step fails for any reason, you still get a report with all the statistics. Fix the problem, then re-run only the analysis with `--analyze-session <ID>`.
