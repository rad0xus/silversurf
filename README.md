# silversurf

Silversurf | Security Assessment & Investigation Platform

Python-based security assessment platform spanning scoped network reconnaissance, service enumeration, web attack-surface mapping, and evidence-driven vulnerability analysis through modular task orchestration.

## Platform

- Linux is the primary supported platform.
- Python 3.13 or a compatible Python 3 runtime.
- Nmap is required for the network scan task.
- Use only against systems for which you have explicit permission.

## Installation

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -U pip pytest
.venv/bin/python -m pip install -r requirements.txt
```

The runtime implementation uses the Python standard library. `pytest` is the test dependency.

## Usage

```bash
python3 main.py --help
python3 main.py --version
python3 main.py 127.0.0.1
python3 main.py https://target.example --workspace ./workspaces
```

Run from outside the repository root as well; repository instruction and module paths are resolved from `main.py`'s directory.

## Pipeline

1. Validate target scope.
2. Create or reuse one target workspace.
3. Load global and module instructions.
4. Run read-only network preflight.
5. Request consent for a conservative initial TCP Nmap scan.
6. Parse Nmap XML and build a service inventory.
7. Request consent for bounded HTTP/HTTPS discovery.
8. Retain in-scope responses for passive fingerprinting and surface mapping.
9. Create contextual investigation leads and manual checkpoints.
10. Preserve evidence and emit the final task summary.

Active Nmap and HTTP discovery always require separate exact-operation consent. Fingerprinting and surface mapping are passive on collected responses.

## Workspace

Each target receives a collision-resistant workspace under `workspaces/` containing:

- `nmap/`
- `evidence/`
- `findings/`
- `logs/`
- `reports/`
- `tmp/`

## Module status

Authentication, clickjacking, CORS, CSRF, GraphQL, path traversal, prototype pollution, SSRF, web cache deception, and WebSocket modules provide passive analysis or manual methodology. They do not perform active exploitation unless a dedicated approved task is implemented.

## Testing

```bash
.venv/bin/python -m pytest -q
python3 -m compileall -q .
```
