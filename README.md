<img width="1538" height="468" alt="github-banner" src="https://github.com/user-attachments/assets/41812bea-6613-4c31-add8-74a7ce74b4c9" />

 <div align="center">

# Silversurf

**Security Assessment & Investigation Framework**

[![Python](https://img.shields.io/badge/Python-3.13+-blue.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey.svg)](#)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

</div>

---

## Overview

Silversurf is a Python-based security assessment framework for discovering, enumerating and investigating attack surfaces.

It brings network reconnaissance, service enumeration and web security analysis into one workflow. Its architecture connects discovered services with further investigation, while keeping scope, consent, task execution and collected evidence under control.

The aim is simple: spend less time repeating enumeration and more time understanding what a target exposes and where to investigate next.

## Features

- **Network reconnaissance** — connectivity checks, VPN and route awareness, Nmap scanning and service enumeration.
- **Web discovery** — HTTP service discovery and response collection.
- **Attack-surface analysis** — technology fingerprinting, endpoint discovery, parameter extraction and client-side surface analysis.
- **Web security** — investigation modules covering authentication, CORS, CSRF, SSRF, path traversal, GraphQL, WebSockets and more.
- **Task orchestration** — task dependencies, execution state, timeouts and manual checkpoints.
- **Scope and consent** — target validation and approval before controlled assessment operations.
- **Evidence and findings** — structured records for observations, investigation results and findings.

## Assessment Workflow

```mermaid
flowchart LR
    A[Target] --> B[Scope & Connectivity]
    B --> C[Network Reconnaissance]
    C --> D[Service Enumeration]
    D --> E[Web Service Discovery]
    E --> F[Attack-Surface Analysis]
    F --> G[Vulnerability Investigation]
    G --> H[Evidence & Findings]
```

## Web Security Modules

| Module | Area |
|---|---|
| Authentication | Authentication weaknesses |
| Clickjacking | UI redressing |
| CORS | Cross-origin resource sharing |
| CSRF | Cross-site request forgery |
| GraphQL | GraphQL security |
| Path Traversal | File path manipulation |
| Prototype Pollution | JavaScript object manipulation |
| SSRF | Server-side request forgery |
| Web Cache Deception | Cache and origin discrepancies |
| WebSockets | WebSocket security |

## Installation

**Requirements:** Linux, Python 3.13 or compatible, Nmap.

```bash
git clone https://github.com/rad0xus/silversurf.git
cd silversurf

python -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
```

## Usage

```bash
python main.py --help
python main.py --version
python main.py 127.0.0.1
```

For an assessment with a custom workspace:

```bash
python main.py https://target.example --workspace ./workspaces
```

Only assess systems you own or have explicit permission to test.

## Project Structure

```text
silversurf/
├── core/           # Orchestration, scope, consent, evidence
├── network/        # Connectivity, VPN and routing
├── discovery/      # Nmap and service discovery
├── modules/
│   └── web/        # Web analysis and vulnerability modules
├── data/           # Detection patterns and signatures
├── instructions/   # Assessment guidance
├── tests/
└── main.py
```

## Development

Run the test suite:

```bash
pytest
```

Check Python source compilation:

```bash
python -m compileall -q .
```

## Roadmap

Silversurf is being developed toward a connected assessment workflow: service-aware investigation, contextual analysis across vulnerability classes, evidence-backed findings and more useful guidance on what to examine next.

## License

See [LICENSE](LICENSE).
