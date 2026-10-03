# Shodan Monitor Export

<p align="center">
<img src="https://github.com/ORG/REPO/blob/main/assets/Little-Cedar-Group-logo-3c-dark-transparent.svg?raw=true" alt="Little Cedar Group" width="120" />
</p>

Built for Little Cedar Group to pull Shodan results for hosts covered by external discovery scans. Monitored addresses live in Shodan Monitor. This export uses that account's API key to list those alerts, look up each host, and write every open service to a CSV for review.

Clone the repo on the host that will run it. Paths below are relative to that directory.

## Requirements

- Python 3.10+
- A Shodan API key for the account that owns the monitors
- Hosts already added under Shodan Monitor (network alerts)
- Network access to `api.shodan.io`

## Layout

```text
./
├── Shodan_Pull            # wrapper: loads the key and runs the export
├── shodan_import.py       # exporter
├── requirements.txt
├── api/
│   └── shodan.env         # local only, chmod 600, not committed
├── .venv/                 # local virtualenv, not committed
└── shodan_monitor_*.csv   # output, not committed
```

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
chmod +x Shodan_Pull
```

If zsh offers to correct `venv` or `pip`, run `unsetopt correct`, or keep using `python3 -m venv` and `python3 -m pip`.

### API key

Create the key file on the host. Do not commit it.

```bash
mkdir -p api
nano api/shodan.env
chmod 600 api/shodan.env
```

Contents, with no quotes and no spaces around `=`:

```bash
SHODAN_API_KEY=replace-with-your-key
```

Keep the key out of `shodan_import.py`, `Shodan_Pull`, and the command line. `--api-key` shows up in shell history and `ps`.

## Usage

```bash
./Shodan_Pull
```

The wrapper loads `api/shodan.env`, runs `.venv/bin/python`, and writes the CSV in this directory with mode `600`.

```bash
./Shodan_Pull --filename monitored.csv
./Shodan_Pull --delay 1.5
./Shodan_Pull --retries 5
./Shodan_Pull --output-dir /path/to/output
```

Direct run:

```bash
source .venv/bin/activate
set -a
source api/shodan.env
set +a
python3 shodan_import.py --output-dir .
```

### What it pulls

1. Active Monitor alerts for the API key
2. IPs from those alerts (single addresses and networks up to 256 hosts)
3. Current services for each IP

One CSV row per open service. A host Shodan has no banners for still gets one stub row.

### Output

Default name: `shodan_monitor_YYYYMMDD_HHMMSS.csv`.

Columns: alert name, alert id, IP, port, transport, product, version, org, ISP, ASN, hostnames, domains, country, city, OS, module, timestamp, truncated banner.

The run also prints alert names and looked-up IPs to the terminal. Treat that output and the CSV as infrastructure data. Do not paste either into tickets, chat, or a commit.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | CSV written |
| 1 | Key, API, network, or file error |
| 2 | No monitored IPs on this key |
| 3 | Every host lookup failed |

Rate limits and connection errors are retried (`--retries`, default 3). One host with no Shodan data is skipped; the rest of the run continues.

## What stays out of git

`.gitignore` already excludes:

- `api/shodan.env` and `.env`
- `*.csv`
- `.venv/`

Before the first push, confirm none of those are staged:

```bash
git status
git check-ignore -v api/shodan.env shodan_monitor_*.csv .venv
```

## Security notes

| Do | Don't |
|---|---|
| Keep the key in `api/shodan.env` at mode `600` | Commit the key or paste it into a script |
| Run `./Shodan_Pull` | Pass `--api-key` on the command line |
| Leave the key only on the host that runs the job | Copy `shodan.env` into the repo or a shared folder |

If the key file is exposed, rotate it in the Shodan account and update `api/shodan.env` only.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `permission denied: ./Shodan_Pull` | Run `chmod +x Shodan_Pull`, or `bash Shodan_Pull` |
| `Missing API key file` | `api/shodan.env` is missing |
| `SHODAN_API_KEY is empty` | The env file needs `SHODAN_API_KEY=...` |
| `Missing venv python` | Create `.venv` and install `requirements.txt` |
| `Invalid API key` | Typo, revoked key, or extra spaces or quotes |
| Warning about mode `644` | Run `chmod 600 api/shodan.env` |
| Exit 2, no monitored IPs | This key has no active network alerts |
| `skip:` on one host | Shodan has no data for that IP, or it failed after retries |
| Exit 3 | Every lookup failed; check the key, quota, and network |

Count alerts without printing the IP list:

```bash
source .venv/bin/activate
set -a; source api/shodan.env; set +a
python3 -c "import os, shodan; alerts=shodan.Shodan(os.environ['SHODAN_API_KEY']).alerts(include_expired=False) or []; print(len(alerts), 'alert(s)')"
```

## Files

| File | Purpose |
|---|---|
| `Shodan_Pull` | Load the key and run the export |
| `shodan_import.py` | Monitor-only CSV exporter |
| `requirements.txt` | Python dependency (`shodan`) |
| `api/shodan.env` | API key, created on the host, never committed |
