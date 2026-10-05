# AegisTrace: Cyber Intrusion & Forensic Correlation Platform

> Explainable intrusion detection, multi-source log forensics, and automated MITRE ATT&CK incident correlation.

AegisTrace ingests raw security logs (Linux `auth.log` / `secure`, Nginx/Apache web access logs, CSV, and JSON/NDJSON audit trails), identifies suspicious behavior with explainable detection heuristics, joins related events across disparate systems using **Union-Find**, and reconstructs the full multi-stage **attack sequence timeline**. Every finding links directly back to the raw log lines as forensic evidence.

---

## Overview

Traditional SIEM tools often produce overwhelming alert noise: thousands of disconnected alerts for password guessing, web scans, and privilege escalation without explaining the unified story.

AegisTrace connects the dots:
> *An attacker from `203.0.113.45` progressed through 8 attack stages (Reconnaissance → Exploitation → Credential Access → Initial Access → Privilege Escalation → Persistence → Defense Evasion → Exfiltration) over 65 minutes, starting at 01:48 UTC and achieving unauthorized access as `deploy` and `mike`.*

---

## Problem Statement

When investigating a suspected security breach, Security Operations Center (SOC) analysts and incident responders face three major hurdles:
1. **Alert Fragmentation:** A single intrusion triggers alerts across web servers, SSH daemons, and OS kernel logs under different identifiers (an IP address on web, a local username in SSH). Analysts must manually correlate these events.
2. **The "Black-Box" Problem:** Many machine learning anomaly detectors output opaque anomaly scores without explaining *why* an event was flagged or how to remediate it.
3. **Evidence Verification:** Correlating claims with raw, un-tampered server log lines is tedious and error-prone when dealing with tens of thousands of lines.

AegisTrace solves this by combining deterministic rule-based heuristics with graph-based Union-Find entity clustering, giving analysts an explainable attack story backed by verbatim log line evidence.

---

## Features

| Capability | Technical Implementation |
|---|---|
| **Multi-Format Ingestion** | Auto-detects Linux `auth.log` / `secure` (syslog classic & ISO-8601), Nginx/Apache combined & common web logs, and generic CSV/JSON audit exports. Unparseable lines are gracefully skipped and reported. |
| **Explainable Detection Rules** | 9 deterministic rules mapped to MITRE ATT&CK techniques with configurable sliding windows and thresholds. |
| **Union-Find Correlation** | Connects IP addresses and accounts into unified multi-stage incidents using Disjoint-Set Union-Find. |
| **Kill-Chain Timeline Reconstruction** | Arranges correlated alerts chronologically, maps them to MITRE kill-chain stages, and builds human-readable narratives. |
| **Interactive Raw Log Viewer** | Renders uploaded log lines with severity-colored wavy underlines, context-preserving folding of normal lines, and popover explanation drawers. |
| **Attack Replay Mode** | One-click forensic replay stepping through the incident chronologically directly on the raw log text. |
| **Automated Remediation Commands** | Generates tailored copy-paste bash containment commands (`ufw deny`, `passwd -l`, `userdel`, `kill`). |
| **Forensic Report Export** | Generates detailed Markdown and JSON incident reports via both web UI and REST API. |
| **Dual-Mode Persistence** | Automatic In-Memory fallback for zero-dependency local development, with production PostgreSQL bulk UNNEST streaming. |
| **Self-Evaluating Accuracy Benchmark** | Evaluates detection accuracy, false positives, and recall against ground-truth labeled benchmark logs (`attack.log`, `normal.log`). |

---

## Architecture

```mermaid
flowchart LR
    subgraph Browser ["Web Client (React 19 + Vite 8)"]
        UI[Forensic Workspace<br/>Timeline & Log Viewer]
    end

    subgraph API ["Backend API (Node.js + Express 5)"]
        P[Parsers<br/>Auth / Web / CSV / JSON] --> N[Normalized Events<br/>ts, ip, user, action, raw]
        N --> D[Detectors<br/>9 MITRE-mapped rules]
        D --> C[Correlator<br/>Union-Find on IP/User<br/>+ Scoring + Story]
        C --> S{Storage Driver}
    end

    subgraph Storage ["Persistence Layer"]
        S -->|DATABASE_URL set| PG[(PostgreSQL<br/>Bulk UNNEST)]
        S -->|DATABASE_URL unset| MEM[(In-Memory<br/>Zero-Setup Store)]
    end

    S --> UI
```

---

## Tech Stack

- **Backend:** Node.js (>=20), Express 5, PostgreSQL (`pg`), Multer, Vitest
- **Frontend:** React 19, Vite 8, TailwindCSS 4, React Router 7, Recharts, Lucide React
- **Algorithms:** Disjoint-Set Union-Find with path compression, Two-Pointer sliding session windows
- **Standards:** MITRE ATT&CK Enterprise Framework

---

## Project Structure

```
aegis-trace/
├── client/                     # Frontend SPA (React 19 + Vite + TailwindCSS 4)
│   ├── src/
│   │   ├── components/         # LogViewer, EventsTable, ActivityChart, Layout
│   │   ├── pages/              # Home (Ingest), Analysis (Workspace), Incident (Details)
│   │   ├── lib/                # Formatting utilities & constants
│   │   └── api.js              # HTTP client abstraction
│   └── package.json
├── server/                     # Backend API & Detection Engine
│   ├── src/
│   │   ├── detectors/          # Detection rules (auth, commands, web, config)
│   │   ├── parsers/            # Format parsers (authlog, weblog, structured)
│   │   ├── lib/                # MITRE mappings, session grouping, math helpers
│   │   ├── routes/             # REST endpoints (uploads, samples, export)
│   │   ├── analyze.js          # Pipeline orchestrator
│   │   ├── correlate.js        # Union-Find correlation & story builder
│   │   ├── db.js               # Database connection manager (PG + fallback)
│   │   ├── store.js            # Dual-mode storage engine (PG + In-Memory)
│   │   └── index.js            # Entry point
│   ├── test/                   # Vitest unit & API integration suites
│   ├── scripts/                # Synthetic log generator with PRNG
│   └── package.json
├── samples/                    # Realistic benchmark log datasets
├── docs/                       # Architecture, Baseline, and Interview notes
├── PROJECT_AUDIT.md            # Comprehensive project inspection report
├── render.yaml                 # Cloud deployment specification
└── README.md
```

---

## Installation

### Prerequisites
- Node.js (version 20 or higher)
- npm (version 10 or higher)
- *Optional:* PostgreSQL (for persistent production database storage)

---

## Environment Variables

Copy `.env.example` to `server/.env` (or configure in your deployment platform):

```env
# Database connection URL (optional - omitting defaults to In-Memory mode)
DATABASE_URL=postgresql://user:password@localhost:5432/aegistrace

# API server port
PORT=5050

# Allowed CORS origins (comma-separated, or * for any)
CORS_ORIGIN=http://localhost:5173
```

> **Note:** If `DATABASE_URL` is omitted, AegisTrace automatically boots in **In-Memory mode**, requiring zero external database setup!

---

## Running Locally

### 1. Start the API Server
```bash
cd server
npm install
npm run dev
# Server listening on http://localhost:5050
```

### 2. Start the Frontend Client
In a new terminal:
```bash
cd client
npm install
npm run dev
# Vite dev server running on http://localhost:5173
```

Open `http://localhost:5173` in your browser. You can click **"Try the demo"** to immediately analyze the bundled benchmark attack scenario.

---

## Testing

AegisTrace features a comprehensive automated testing suite covering parsers, detection heuristics, end-to-end multi-stage attack scenarios, and HTTP REST API routes:

```bash
cd server
npm test
```

**61 Automated Tests (Vitest):**
- **Parsers:** Timestamp extraction (syslog & RFC3339), URL percent-decoding, malformed line resilience, CSV/JSON alias matching.
- **Detectors:** Verifies detection rules fire on genuine attacks and stay quiet on look-alike benign cases (e.g. typos, routine system administration).
- **Scenario Benchmark:** End-to-end evaluation against 3-day realistic enterprise logs with planted attacks.
- **API Suite:** Validates endpoint contracts, security headers, input validation boundaries, and forensic export.

---

## API Documentation

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Health check returning status and active storage mode (`memory` \| `postgres`) |
| `GET` | `/api/rules` | Returns active detection rules, metadata, and configurable thresholds |
| `GET` | `/api/samples/:name` | Downloads raw benchmark sample files (`attack.log`, `normal.log`) |
| `POST` | `/api/uploads` | Multipart upload for up to 10 log files |
| `POST` | `/api/uploads/sample` | One-click execution of the planted attack benchmark |
| `GET` | `/api/uploads` | Lists recent analysis runs |
| `GET` | `/api/uploads/:id` | Returns analysis summary, flagged entities, and identified incidents |
| `GET` | `/api/uploads/:id/incidents/:ref` | Fetches full incident story, MITRE tags, and evidence events |
| `GET` | `/api/uploads/:id/incidents/:ref/export` | Exports forensic report (`?format=markdown` or `?format=json`) |
| `GET` | `/api/uploads/:id/annotated` | Returns structured log lines with folding gaps for the viewer |
| `GET` | `/api/uploads/:id/lines` | Retrieves raw log line slices (`?file=auth.log&from=1&to=50`) |
| `GET` | `/api/uploads/:id/events` | Paginated search across parsed events with filters |
| `DELETE` | `/api/uploads/:id` | Deletes an analysis run |

---

## Future Improvements

- [ ] **STIX 2.1 / SARIF Export:** Native export into standardized cyber threat intelligence formats.
- [ ] **Dynamic Rule Management:** Allow analysts to modify detection thresholds and create custom regex rules via the UI.
- [ ] **Real-Time Log Ingestion:** Support for syslog UDP/TCP streaming via vector or fluentbit.
- [ ] **Multi-Tenant Workspaces:** Support for organizational separation and team-based incident assignment.

---

## Author

**Vasala Vignesh**  
GitHub: [@vignesh28102006](https://github.com/vignesh28102006)  
Project Repository: [https://github.com/vignesh28102006/aegis-trace](https://github.com/vignesh28102006/aegis-trace)

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
