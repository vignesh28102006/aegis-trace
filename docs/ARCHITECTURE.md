# AegisTrace System Architecture

## 1. Executive Overview

**AegisTrace** is an explainable intrusion detection and security log forensic platform. Unlike opaque black-box machine-learning security tools, AegisTrace is built on deterministic, explainable heuristic detectors mapped directly to the **MITRE ATT&CK** matrix, coupled with a **Union-Find (Disjoint-Set)** entity correlation engine.

It accepts raw logs from heterogeneous systems (Linux audit/auth logs, Nginx/Apache web access logs, structured SIEM CSV/JSON exports), normalizes them into a canonical event stream, flags anomalous sequences, groups correlated alerts into unified multi-stage incidents, and presents analysts with an interactive forensic workspace featuring raw log playback and actionable remediation commands.

---

## 2. High-Level Architecture & Component Decomposition

```mermaid
flowchart TD
    subgraph Client ["Frontend (React 19 + Vite 8 SPA)"]
        UI_Home[Home / Log Ingest]
        UI_Analysis[Analysis Workspace & LogViewer]
        UI_Incident[Incident Timeline & Remediation]
        UI_Replay[Attack Replay Controller]
    end

    subgraph API ["Backend API (Express 5 / Node.js)"]
        Router[Uploads & Analysis Router]
        Parsers[Unified Parser Pipeline]
        Detectors[Explainable Detection Engine]
        Correlator[Union-Find Correlator & Story Builder]
        Evaluator[Ground-Truth Benchmark Evaluator]
        Store[Storage Adapter / Persistence Layer]
    end

    subgraph Database ["PostgreSQL Relational Storage"]
        T_Uploads[(uploads table)]
        T_Events[(events table)]
        T_Incidents[(incidents table)]
        T_Alerts[(alerts table)]
    end

    UI_Home -->|Multipart Form Upload / Sample Run| Router
    Router --> Parsers
    Parsers -->|Normalized Event Stream| Detectors
    Detectors -->|Alerts with MITRE Tags| Correlator
    Correlator -->|Correlated Incidents & Timelines| Store
    Evaluator -.->|Benchmark Scoring| Store
    Store -->|Bulk UNNEST Inserts| Database
    Database -->|Query Incidents, Alerts, Annotated Logs| Store
    Store --> Router
    Router --> UI_Analysis
    Router --> UI_Incident
```

---

## 3. Data Flow: Ingestion to Forensic Replay

1. **Ingestion (`POST /api/uploads` or `/api/uploads/sample`):**
   - The user submits one or more log files (up to 10 files, 25MB each).
   - Multer retains the payload in memory (`multer.memoryStorage()`) to prevent filesystem pollution.
   - Text is checked for null bytes (`\u0000`) to reject binary files immediately.

2. **Parsing & Normalization (`parsers/index.js`):**
   - The file format is determined either through user override or heuristic auto-detection (`detectFormat` inspecting file extensions and regex pattern matching on initial lines).
   - The appropriate parser (`parseAuthLog`, `parseWebLog`, `parseCsv`, `parseJson`) normalizes diverse records into the canonical `Event` schema:
     ```typescript
     interface Event {
       seq: number;          // Global sequential index across all files
       ts: Date;             // Standardized UTC timestamp
       source: 'auth' | 'web' | 'generic';
       file: string;         // Originating filename
       lineNo: number;       // Line number in original file
       ip: string | null;    // Source IPv4/IPv6
       user: string | null;  // Normalized username/account
       action: 'login' | 'sudo' | 'http' | 'session' | 'other';
       outcome: 'success' | 'failure' | null;
       method: string | null;// HTTP verb (GET, POST, etc.)
       path: string | null;  // URL path
       status: number | null;// HTTP response status code
       bytes: number | null; // Response payload size
       detail: string | null;// Contextual metadata (User-Agent, command, etc.)
       raw: string;          // Verbatim source line
     }
     ```
   - All events from all uploaded files are merged into a single timeline sorted chronologically: `a.ts - b.ts || a.lineNo - b.lineNo`, and assigned a sequential index `seq`.

3. **Detection Execution (`detectors/index.js`):**
   - Pure functions evaluate the sorted event array against pre-configured detection rules.
   - Events are segmented into temporal sessions (bursts separated by a configurable gap, e.g., 15 minutes) to ensure that a burst of 100 failed logins generates one consolidated alert rather than 100 duplicate alerts.
   - Each alert captures the detection rule, kill-chain stage, severity, entity key, description, MITRE ATT&CK technique IDs, and an array of `evidence` referencing exact event sequence numbers (`seq`).

4. **Entity Correlation & Story Generation (`correlate.js`):**
   - Alerts are grouped into entities (`ip:<addr>` or `user:<name>`).
   - A Disjoint-Set Union-Find data structure unions entities whenever:
     - An alert inherently binds an IP and a user (e.g., `compromised_login`).
     - A previously flagged suspicious IP successfully authenticates as an account.
   - Connected components form distinct **Incidents**.
   - An incident risk score (0–100) is calculated combining base alert weight, secondary alert damping, and a kill-chain progression bonus.
   - A chronological narrative summary and contextual shell commands (e.g., `ufw deny`, `userdel`, `passwd -l`) are generated.

5. **Persistence (`store.js`):**
   - The entire analysis run is committed inside an atomic PostgreSQL transaction (`withTransaction`).
   - Events are streamed into PostgreSQL in 2,000-row chunks using the SQL `UNNEST` array function, avoiding thousands of individual insert round-trips.
   - Incidents and alerts are inserted with foreign keys linking alerts to events.

---

## 4. Main Modules & Algorithmic Design

### A. Union-Find Entity Clustering (`UnionFind`)
```javascript
class UnionFind {
  constructor() { this.parent = new Map(); }
  find(x) {
    if (!this.parent.has(x)) this.parent.set(x, x);
    let root = x;
    while (this.parent.get(root) !== root) root = this.parent.get(root);
    this.parent.set(x, root); // Path compression
    return root;
  }
  union(a, b) {
    this.parent.set(this.find(a), this.find(b));
  }
}
```
- **Why Union-Find?** In security analysis, an attacker often appears under multiple identities: an external IP address scanning a web port, then brute-forcing SSH, then logging in as a low-privileged account (`deploy`), and finally escalating to `root`. Union-Find clusters these disparate alerts into a single cohesive incident graph in nearly $O(\alpha(N))$ time.
- **Noise Protection:** Only *flagged* IPs create bridges to accounts. Normal shared egress IPs (e.g., office NAT) do not bridge unrelated users.

### B. Sliding Session Windows (`sessions` & `maxInWindow`)
- To prevent alert fatigue, events for a given entity are partitioned into sessions:
  `if (event.ts - lastEvent.ts > sessionGapMs) startNewSession()`
- `maxInWindow(events, windowMs)` uses a two-pointer sliding window to find peak failure density in linear $O(N)$ time.

### C. MITRE ATT&CK Mapping Matrix (`lib/mitre.js`)
All 9 detection heuristics and system commands map directly to official MITRE Enterprise ATT&CK techniques:
- Brute Force: `T1110.001` (Password Guessing)
- Password Spraying: `T1110.003` (Password Spraying)
- Compromised Login: `T1078` (Valid Accounts)
- Sudo Elevation / Admin rights: `T1548.003` (Abuse Elevation Control) / `T1003.008` (Credential Dumping: `/etc/shadow`)
- Persistence (crontab, useradd, authorized_keys): `T1053.003`, `T1136.001`, `T1098.004`
- Defense Evasion (log wiping, service stops): `T1070.002`, `T1562.001`
- Exfiltration (`tar`, `scp`, large web transfers): `T1560.001`, `T1048`, `T1213`

---

## 5. Database Schema & Indexing Strategy

- **`uploads`**: Stores analysis metadata, file inventory, parsed line counts, and JSONB summary statistics (histogram, top entities, benchmark evaluation).
- **`events`**: Normalized event records.
  - *Indexes:* `(upload_id, seq)` for evidence lookup; `(upload_id, ip)` and `(upload_id, username)` for entity filtering; `(upload_id, ts)` for time-range slicing.
- **`incidents`**: Identified attack incidents with ref (`INC-001`), severity, score, affected entities, and JSONB story.
- **`alerts`**: Individual rule detections linked to incidents, with an `INTEGER[]` array of event sequence numbers (`evidence`).

---

## 6. Error Handling & Resilience

- **Parser Fault Tolerance:** Malformed, partial, or unrecognized log lines never abort parsing. They are counted as `skipped` lines and surfaced in the UI so analysts know data quality metrics.
- **Safe URI Decoding:** Web log paths are decoded using `try { decodeURIComponent(path) } catch { path = rawPath }` because real attack payloads often contain illegal percent-encoding.
- **Transaction Atomicity:** `withTransaction` wraps analysis persistence in `BEGIN ... COMMIT` and triggers `ROLLBACK` on any error, preventing orphaned upload records.
