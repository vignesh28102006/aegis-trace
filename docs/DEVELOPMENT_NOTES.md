# AegisTrace Development Notes & Technical Study Guide

## 1. Project Overview (The "Elevator Pitch")

> **AegisTrace** is an explainable intrusion detection and security log forensic platform built with Node.js/Express, React, and PostgreSQL. It ingests Linux authentication logs, Nginx/Apache web access logs, and structured SIEM exports, analyzes them using deterministic rule-based heuristics mapped to MITRE ATT&CK, correlates disparate alerts across users and IPs using Union-Find into coherent incident graphs, and provides security analysts with an interactive forensic log viewer featuring step-by-step attack playback and automated remediation commands.

---

## 2. Key Architecture Concepts to Master

### Why Explainable Rules Instead of Machine Learning?
- **The Problem with Black-Box ML in SOCs:** Machine learning anomaly detectors (e.g., autoencoders or isolation forests) output a scalar anomaly score without context. In a Security Operations Center (SOC), an analyst cannot act on "Line #432 has an anomaly score of 0.89". They need to know *what happened*, *which rule triggered*, and *what the risk is*.
- **The AegisTrace Solution:** AegisTrace rules are pure, deterministic functions: `(events, config) -> alerts`. Every alert provides human-readable context (e.g., *"203.0.113.45 attempted 46 failed logins in 5 minutes across 8 accounts"*), tags the exact MITRE ATT&CK technique (`T1110.001`), and provides an array of exact log line sequence numbers (`evidence`) as forensic proof.
- **Explainability:** An analyst can immediately defend findings to engineering or management because every claim traces back to verbatim log lines.

### How Correlation Works: The Union-Find Algorithm
- In multi-stage cyber attacks, the attacker rarely stays within one protocol or identity:
  1. An unknown IP `203.0.113.45` performs a web vulnerability scan (`GET /.env`, `GET /adminer.php`).
  2. The same IP initiates an SSH brute-force attack against account `deploy`.
  3. The brute-force succeeds (Compromised Login alert).
  4. The attacker runs `sudo cat /etc/shadow` as user `deploy` and copies database backups.
- If we only group alerts by IP or by username, we would produce multiple disconnected alerts.
- **The Disjoint-Set Union (Union-Find) approach:**
  - Entities are represented as strings: `ip:203.0.113.45`, `user:deploy`.
  - When an alert inherently links an IP and a user (e.g., `compromised_login`), we invoke `union("ip:203.0.113.45", "user:deploy")`.
  - Path compression in `find()` ensures nearly $O(1)$ amortized lookup time ($O(\alpha(N))$ Inverse Ackermann complexity).
  - The connected components represent the full perimeter of the security incident.

### The Kill-Chain Staging & Scoring Formula
- Incidents are scored from 0 to 100:
  $$\text{Score} = \min\left(100, \text{Base} + 0.25 \times \sum \text{Others} + 10 \times (\text{Stages} - 1)\right)$$
- Where:
  - $\text{Base}$ is the highest individual severity weight in the incident (Critical: 80, High: 50, Medium: 25, Low: 10).
  - Secondary alerts are damped by 75% to prevent an aggressive port scanner from generating a false Critical score solely through alert volume.
  - A 10-point bonus is awarded for each distinct MITRE ATT&CK stage traversed (e.g., Reconnaissance $\rightarrow$ Credential Access $\rightarrow$ Privilege Escalation $\rightarrow$ Exfiltration).
  - Result: A standalone port scan remains **Medium**; a multi-stage intrusion that breaches credentials, escalates privilege, and extracts data reaches **Critical (100/100)**.

---

## 3. High-Throughput Ingestion: The PostgreSQL `UNNEST` Pattern

### The Problem
When ingesting an audit export containing 20,000 log events:
- Executing 20,000 individual `INSERT INTO events ...` queries incurs prohibitive network round-trip overhead.
- Traditional parameterized bulk inserts (`INSERT INTO events VALUES ($1, $2, ...), ($16, $17, ...)`) hit PostgreSQL's 65,535 parameter limit and require massive SQL string construction.

### The Solution: Array Unnesting
```sql
INSERT INTO events (upload_id, seq, ts, source, file, line_no, ip, username, action, outcome, method, path, status_code, bytes, detail, raw)
SELECT $1, * FROM unnest($2::int[], $3::timestamptz[], $4::text[], $5::text[], $6::int[], $7::text[], $8::text[],
                         $9::text[], $10::text[], $11::text[], $12::text[], $13::int[], $14::bigint[], $15::text[], $16::text[])
```
- In Node.js, we pass 16 typed JavaScript arrays of up to 2,000 elements each.
- PostgreSQL unpacks all columns in parallel in C-level memory.
- Ingestion time for ~5,000 events drops to **under 35 milliseconds**.

---

## 4. Parser Architecture & Resilient Design

1. **Format Auto-Detection Heuristic:**
   - Detects CSV and JSON by file extension and structural bracket inspections.
   - Evaluates the first 20 lines against regular expressions for syslog classic (`Oct  3 02:10:01`) vs Nginx combined (`1.2.3.4 - - [03/Oct/2026:01:50:02 +0000]`).
2. **Defensive Parsing:**
   - Log files from real production servers are frequently corrupted, truncated, or contain unknown third-party daemon logs.
   - Rather than throwing an unhandled exception and crashing the upload, unparseable lines increment `skipped` counters and are safely bypassed.
   - Attack payloads in web URLs frequently violate RFC URI encoding rules (e.g., raw binary bytes or unescaped SQL characters). AegisTrace wraps `decodeURIComponent` in a try-catch block, falling back safely to raw paths.

---

## 5. Summary of Key Files to Study

| File Path | Core Responsibility |
|---|---|
| [`server/src/analyze.js`](../server/src/analyze.js) | Orchestrates detection, correlation, entity ranking, and timeline histograms |
| [`server/src/correlate.js`](../server/src/correlate.js) | Implements Union-Find, incident scoring, and remediation command generation |
| [`server/src/detectors/index.js`](../server/src/detectors/index.js) | Central rule registry and MITRE ATT&CK technique mapper |
| [`server/src/detectors/auth.js`](../server/src/detectors/auth.js) | Brute-force, spray, and compromised credential detection heuristics |
| [`server/src/store.js`](../server/src/store.js) | Bulk unnest streaming, incident/alert queries, and annotated log folding logic |
| [`client/src/components/LogViewer.jsx`](../client/src/components/LogViewer.jsx) | Interactive log visualization, wavy severity underlines, and replay stepping |
