# Project Audit: AegisTrace (Cybersecurity Log Analysis & Intrusion Detection Platform)

**Audit Date:** 2026-10-06  
**Auditor:** Automated Engineering Pair (Antigravity)  
**Status:** Completed (Phase 1 Baseline Audit)

---

## 1. What the Project Does

The application is an end-to-end **Cybersecurity Incident Detection and Forensic Log Correlation Platform**. It ingests raw server and application logs, identifies anomalous and malicious behaviors using deterministic rule-based detectors, clusters related signals across multiple log sources into structured security incidents using graph/disjoint-set algorithms (**Union-Find**), reconstructs the complete **MITRE ATT&CK kill-chain timeline**, and generates plain-English narratives and actionable remediation commands for security analysts.

### Key Capabilities:
- **Multi-Format Ingestion:** Auto-detects and ingests Linux SSH `auth.log` / `secure`, Nginx/Apache Combined/Common web access logs, structured CSV, and JSON/NDJSON audit logs.
- **Rule-Based Detection Engine:** Executes 9 explainable detection heuristics covering credential access, web reconnaissance, exploitation payloads, privilege escalation, persistence mechanisms, defense evasion, and data exfiltration.
- **Entity Correlation (Union-Find):** Links disparate entities (IP addresses, user accounts, sessions) when an attacker transitions from scanning/probing to credential compromise and privilege escalation.
- **Incident Scoring & Staging:** Calculates a 0–100 risk score based on the highest-severity alert, cumulative secondary alerts, and a multi-stage kill-chain traversal multiplier.
- **Forensic Evidence & Replay:** Every alert maps directly to raw log lines with source file names and line numbers. The web frontend provides a log viewer with syntax highlighting, wavy severity underlines, context-preserving folding, and an interactive step-by-step attack replay.
- **Self-Evaluation Engine:** Evaluates detection precision and recall against labeled synthetic datasets (`attack.log`, `normal.log`).

---

## 2. Architecture

The system uses a decoupled client-server architecture:

```
[ Browser / Analyst ]
        │  (HTTP / REST / JSON)
        ▼
[ Client: React 19 + Vite 8 SPA ]
   ├── Log Viewer (Annotated file with context folding & inline popovers)
   ├── Incident Timeline & Attack Replay Engine
   ├── Activity Histogram & Event Search Explorer
   └── Markdown Incident Report Exporter
        │
        ▼
[ Backend API: Express 5 (Node.js ES Modules) ]
   ├── Ingestion & Auto-detection (/api/uploads)
   ├── Parsers (authlog, weblog, structured CSV/JSON)
   ├── Detection Engine (In-Memory pure functions)
   ├── Correlator (Union-Find clustering & MITRE ATT&CK mapping)
   └── Persistence Layer (PostgreSQL with bulk unnest queries)
        │
        ▼
[ PostgreSQL Database (Neon / Local) ]
   ├── uploads (run metadata & cached summary JSONB)
   ├── events (normalized log records with indexed sequence & timestamp)
   ├── incidents (correlated attack clusters)
   └── alerts (rule findings linked to incidents and event sequence IDs)
```

---

## 3. Technologies Used

| Layer | Technology | Purpose |
|---|---|---|
| **Runtime** | Node.js (>=20) | High-performance asynchronous backend execution |
| **Backend Framework** | Express 5.2.1 | REST API routing and HTTP server |
| **Database** | PostgreSQL (`pg` 8.23.1) | Relational persistence, JSONB document storage, array operations |
| **File Handling** | Multer 2.4.0 | Multipart form-data handling for multi-file log uploads |
| **Frontend Framework** | React 19.2.8 | Declarative component UI |
| **Build Tool** | Vite 8.3.0 | Modern HMR and bundling |
| **Styling** | TailwindCSS 4.3.3 (`@tailwindcss/vite`) | Utility-first styling with custom dark theme tokens |
| **Routing** | React Router 7.18.4 | Client-side SPA routing (`/`, `/analysis/:id`, `/analysis/:id/incidents/:ref`) |
| **Icons & Charts** | Lucide React, Recharts | Security UI iconography and temporal event density histogram |
| **Testing** | Vitest 5.0.3 | Fast unit and end-to-end scenario testing |
| **Linter** | Oxlint 1.81.0 | Fast Rust-based JavaScript linter |

---

## 4. Important Modules

### Backend (`server/src/`)
- **`parsers/`**:
  - `authlog.js`: Parses Linux `auth.log` / `secure` (syslog classic & ISO-8601 timestamps, sshd failure/success, sudo invocations, su commands).
  - `weblog.js`: Parses Nginx/Apache Combined & Common logs; handles URL decoding, HTTP methods, and status codes.
  - `structured.js`: Flexible CSV, JSON, and NDJSON parser using alias dictionaries for timestamp, IP, username, action, and payload fields.
  - `index.js`: Format heuristic detection and unified multi-file time-sorting.
- **`detectors/`**:
  - `auth.js`: Detects `brute_force`, `password_spray`, `compromised_login`, and `unusual_login` using sliding session windows.
  - `commands.js`: Regex classification for suspicious admin commands (`/etc/shadow`, `useradd`, crontab, log wiping, exfiltration utilities) and sudo denial spikes.
  - `web.js`: Detects `recon_scan` (directory probing, scanner UAs), `web_attack` (SQLi, XSS, Path Traversal, Command Injection, Log4j/JNDI), and `data_exfiltration` (anomalous byte transfers).
  - `config.js`: Centralized detection thresholds (window durations, failure thresholds, byte multipliers).
- **`correlate.js`**:
  - Implements `UnionFind` to merge alerts sharing compromised IPs and users into unified incidents.
  - Generates human-readable narrative summaries, MITRE ATT&CK sequences, and shell remediation commands.
- **`store.js` & `db.js`**:
  - Database persistence layer using PostgreSQL `unnest` multi-row inserts for bulk event streaming.
- **`scripts/generate-logs.js`**:
  - Synthetic log generator with deterministic Mulberry32 PRNG for realistic noise, normal user behavior, and multi-stage attacks.

### Frontend (`client/src/`)
- **`pages/Home.jsx`**: Multi-file drag-and-drop uploader with sample shortcuts and past upload history.
- **`pages/Analysis.jsx`**: High-level verdict, self-evaluation accuracy scorecard, interactive log viewer, entity risk tables, and event search.
- **`pages/Incident.jsx`**: Detailed kill-chain breakdown, step-by-step evidence drawer, copy-to-clipboard remediation bash commands, and markdown incident report download.
- **`components/LogViewer.jsx`**: Custom log rendering component that highlights flagged lines, collapses repetitive benign blocks, and supports interactive attack replay.

---

## 5. How to Run It

### Prerequisites
- Node.js 20+
- PostgreSQL database instance (local PostgreSQL or cloud Neon connection string)

### Steps
1. **Server Setup**:
   ```bash
   cd server
   cp .env.example .env
   # Edit .env with a valid DATABASE_URL
   npm install
   npm run dev    # Server runs on http://localhost:5050
   ```
2. **Client Setup**:
   ```bash
   cd client
   npm install
   npm run dev    # Vite dev server runs on http://localhost:5173
   ```
3. **Running Tests**:
   ```bash
   cd server
   npm test       # Executes 47 Vitest tests across parsers, detectors, and scenarios
   ```

---

## 6. Current Problems & Vulnerabilities

1. **Workspace Directory Structure:**
   - Source code was previously organized inside nested subdirectories rather than directly at the workspace root, requiring flattening for clean builds and repository management.
2. **Hard Database Dependency & Abrupt Process Termination:**
   - `server/src/db.js` executes `process.exit(1)` immediately on module import if `DATABASE_URL` is undefined. This prevents running offline, executing standalone CLI tools, or running API route tests without a live PostgreSQL server.
3. **Fragmented Service Naming & Metadata:**
   - Service naming, UI branding, and package metadata were previously fragmented across disparate identifiers (`intruder-server`, `client`, `backend-api`). Standardizing under a cohesive project identity (`AegisTrace`) is required.
4. **Missing API Route & Integration Tests:**
   - Vitest only tests parser and detector functions in-memory; there are zero integration tests for Express HTTP endpoints (`/api/uploads`, `/api/health`, `/api/rules`).
5. **No Offline / In-Memory Database Fallback:**
   - Because PostgreSQL is mandatory for `POST /api/uploads`, a developer cannot quickly run or demonstrate the web app without provisioning a remote or local PostgreSQL database.
6. **Input Validation Gaps:**
   - The log upload endpoint lacks validation on the `year` body parameter (allowing non-numeric or absurd years).
   - In `server/src/routes/uploads.js`, `GET /:id/lines` accepts query params `from` and `to` without validating that `from <= to` or constraining the requested slice range.
7. **Security Hardening Deficiencies:**
   - Missing HTTP security headers (`Helmet`, `X-Content-Type-Options`, `X-Frame-Options`).
   - Missing request rate limiting (`express-rate-limit`) on upload endpoints.
8. **Lack of Request Logging & Observability:**
   - No structured request logger; errors are logged via raw `console.error`.

---

## 7. Recommended Improvements

1. **Flatten Project Hierarchy:**
   - Move all source directories (`client`, `server`, `samples`, configs) to the root workspace.
2. **Dual-Mode Persistence (SQLite / In-Memory Fallback):**
   - Provide an automatic SQLite / In-Memory store fallback when `DATABASE_URL` is omitted, allowing zero-friction local development and demonstration.
3. **Unify Project Identity & Metadata:**
   - Establish a clean, professional name (AegisTrace) and unified branding across packages, UI, docs, and deployment metadata.
4. **Comprehensive Input Validation & Security Middleware:**
   - Add input validation schema guards for all route parameters and query arguments.
   - Add security middleware (Helmet, rate limiting, sanitization).
5. **Automated API Integration Tests:**
   - Add `supertest` or native fetch integration tests validating HTTP routes, file upload limits, and sample endpoints.
6. **Structured Logging & Health Instrumentation:**
   - Replace unstructured console outputs with clean request logging and detailed health check diagnostics.
7. **Export Capabilities:**
   - Add a server-side endpoint for incident export in standard formats (SARIF or Markdown report API).

---

## 8. High-Value Features That Can Be Added

- **CLI Mode (`cli.js`):** Run log analysis directly from the terminal (`node bin/cli.js auth.log`) and output colorized summaries or JSON reports.
- **Rule Customization API:** Allow analysts to dynamically adjust detection thresholds via UI/API without modifying source code.
- **STIX 2.1 / SARIF Export:** Export detected incidents in standard threat intelligence exchange formats.
- **Multi-Tenant / Tag-Based Filtering:** Group logs by host/environment (`production`, `staging`, `k8s`).

---

## 9. Interview Discussion Guide (What to Master)

- **Detection Paradigms:** Why explainable deterministic rules with sliding windows outperform opaque black-box machine learning for security log analysis.
- **Correlation Logic:** How Union-Find (Disjoint-Set) groups disparate entities into coherent attack graphs with $O(\alpha(n))$ near-constant amortized time complexity.
- **Kill-Chain Mapping:** Understanding the MITRE ATT&CK progression (Reconnaissance $\rightarrow$ Exploitation $\rightarrow$ Credential Access $\rightarrow$ Initial Access $\rightarrow$ Privilege Escalation $\rightarrow$ Persistence $\rightarrow$ Defense Evasion $\rightarrow$ Exfiltration).
- **High-Throughput Ingestion:** How PostgreSQL `unnest` multi-array streaming reduces round-trips when inserting thousands of events.
