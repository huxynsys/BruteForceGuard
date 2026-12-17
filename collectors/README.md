# Collectors

Small Python helpers that turn log records into BruteForceGuard events and send them to `POST /api/v1/events/`.
They are **examples and building blocks**, not daemons. For a live feed of an SSH server's log, or to add login
reporting to your own application, use the recipes in the main README, section
"Connect a system you want to protect".

| Path | What it does |
|---|---|
| `linux/ssh_auth_parser.py` | `parse_line` / `parse_file` turn sshd `auth.log` lines (failed and accepted password or key) into events. |
| `linux/collect_and_send.py` | Demo: parses the bundled `sample_logs/auth.log` and sends it. It does not follow a live log. |
| `windows/security_parser.py` | `normalize_windows_event` converts a Windows Security log record (as a dict) into an event. |
| `json/json_collector.py` | `normalize_json_event` / `load_json_file` convert JSON records (for example `sample_logs/events.json`). |
| `agent/bfg_agent.py` | Live daemon: follows an sshd or nginx/Apache log, remembers its position, retries during outages. Standard library only. |
| `agent/bfg_client.py` | One-file client for your own app, with a safe `client_ip()` helper. |
| `common/` | `NormalizedAuthEvent` (the event shape), `send_event` (HTTP sender) and `send_events` (batch runner). |
| `sample_logs/` | Fake logs for trying the parsers. |

## Run the demo

From the repository root:

```bash
pip install -r collectors/requirements.txt
export BFG_API_URL=http://localhost:8080/api/v1/events/    # the full URL, ending in /api/v1/events/
export BFG_INGEST_TOKEN=<your ingest token>                # required when INGEST_API_TOKENS is set
python -m collectors.linux.collect_and_send
```

`BFG_API_URL` and `BFG_INGEST_TOKEN` are read from the environment or from a `.env` file in the current folder.
Never put the token in code or commit it.
