# AegisTrace Interview Preparation Guide

This guide prepares you to confidently discuss and defend the design, architecture, implementation, and algorithmic decisions of **AegisTrace** in technical interviews.

---

## 1. 60-Second Project Explanation (The Elevator Pitch)

> "AegisTrace is a multi-source cyber intrusion detection and forensic correlation platform I developed with Node.js, Express, React, and PostgreSQL. It addresses a fundamental problem in modern security operations: raw log alerts are usually fragmented, noisy, and lack explainability. AegisTrace ingests Linux authentication logs, Nginx/Apache web logs, and structured SIEM exports, parses them into a canonical event model, and applies 9 deterministic heuristic detectors mapped to MITRE ATT&CK techniques.
>
> What makes AegisTrace unique is its correlation engine: using a Disjoint-Set Union-Find algorithm with path compression, it connects disparate IP addresses, user accounts, and timestamps into a single, cohesive attack graph. It reconstructs the complete kill-chain sequence, calculates an explainable risk score, and provides analysts with an interactive raw-log replay along with instant bash containment commands."

---

## 2. 2-Minute Detailed Explanation

> "In a traditional SOC, an analyst investigating a breach might see an alert for 40 failed SSH logins, another alert for web directory probing, and another for a large HTTP transfer. Treating these as isolated events wastes critical incident response time.
>
> AegisTrace solves this through a four-stage pipeline:
> 1. **Ingestion & Normalization:** It auto-detects and ingests multiple log formats—handling syslog classic, ISO-8601, web combined logs, and CSV/JSON. Unparseable lines are gracefully skipped and tracked rather than crashing the pipeline. All events are merged into a chronologically sorted timeline with global sequence numbers.
> 2. **Deterministic Detection:** Rather than using opaque, unexplainable ML models, AegisTrace uses pure functional detectors with sliding session windows. Each rule targets a specific attack pattern—like password spraying, compromised logins, sensitive command execution, or path traversal—and tags it with the corresponding MITRE ATT&CK technique ID.
> 3. **Graph Correlation:** Alerts are keyed to entities (`ip:...` or `user:...`). Using a Union-Find data structure, we union entities whenever an event bridges them—such as a flagged IP successfully logging into a user account. The connected components form our incidents. We then calculate a 0–100 risk score based on the highest-severity alert, a damped sum of secondary alerts, and a kill-chain progression bonus.
> 4. **Forensic Workspace:** The web UI highlights suspicious lines with wavy severity underlines, folds repetitive benign lines, and lets the analyst 'replay' the attacker's journey step-by-step.
>
> During this development session, I also added a dual-mode persistence architecture with an automated In-Memory storage fallback, security middleware, input validation guards, an automated REST API test suite, and a forensic report export endpoint."

---

## 3. Architecture Explanation

### Data Flow Diagram
```
Raw Logs -> [Format Detection] -> [Normalization to Canonical Event]
         -> [Sliding-Window Detectors] -> [Union-Find Entity Correlation]
         -> [Incident Scoring & Story Builder] -> [Storage Engine (PostgreSQL / In-Memory)]
         -> [REST API & Forensic React UI]
```

- **Separation of Concerns:**
  - `parsers/`: Decoupled parsing logic. Adding a new log format (e.g., Windows Event Logs) only requires adding a parser; the detection engine remains completely untouched.
  - `detectors/`: Pure functions `(events, config) -> alerts`. Fully stateless, deterministic, and unit-testable.
  - `correlate.js`: Pure graph algorithms (`UnionFind`) and narrative builders.
  - `store.js`: Storage abstraction with dual implementations (PostgreSQL bulk array unnesting for production, and in-memory Map driver for zero-dependency local development).

---

## 4. Why Each Technology Was Selected

| Technology | Rationale & Tradeoffs |
|---|---|
| **Node.js (v20+)** | High-performance asynchronous non-blocking I/O for streaming file parsing and network requests. Native ES modules and built-in fetch. |
| **Express 5** | Minimalist, battle-tested HTTP routing with native promise error handling and middleware pipeline. |
| **PostgreSQL** | Relational integrity with JSONB document support and native array functions (`UNNEST`, `ANY()`), enabling bulk streaming of thousands of events in one round-trip. |
| **React 19 + Vite 8** | Fast client-side rendering with sub-second HMR and production bundle optimization. |
| **TailwindCSS 4** | Ultra-fast tokenized CSS styling with custom theme variables for dark security dashboard aesthetics. |
| **Vitest** | Native ESM test runner; 5-10x faster than Jest with built-in coverage and watch mode. |

---

## 5. Most Difficult Technical Problem

### The Challenge
**Connecting multi-protocol attack steps without creating a giant tangled graph of false associations.**
In real enterprise logs, users often share IP addresses (e.g., corporate NATs or office Wi-Fi), and attackers pivot across multiple accounts. If you naively link every user who ever logged in from an IP, an entire company would be merged into a single false-positive incident.

---

## 6. How It Was Solved

### The Implementation
1. **Conditional Unioning in Union-Find:**
   We only union an `ip:...` entity with a `user:...` entity if:
   - The alert *inherently* binds them (e.g., `compromised_login`: source IP logged in as user `deploy` after failures).
   - An IP that was *already flagged* by a high-severity alert achieves a successful login.
   A shared office IP running normal employee logins never triggers a union, preserving clean separation between legitimate traffic and malicious incidents.
2. **Two-Pointer Sliding Window Sessioning:**
   Instead of generating 50 alerts for 50 rapid-fire failed logins, events within a configurable session gap (`sessionGapMs = 15m`) are consolidated into a single alert carrying the peak failure count and the full evidence array.

---

## 7. Database Explanation

### PostgreSQL Array Unnesting Pattern
*Existing implementation — understand before interview.*
- When ingesting 5,000 log events, executing 5,000 individual `INSERT` queries would take seconds due to TCP latency.
- AegisTrace passes 16 arrays (one per column) into PostgreSQL's `UNNEST($1::int[], $2::timestamptz[], ...)` function inside a single SQL query. PostgreSQL unpacks the arrays in parallel at the C engine level, inserting 5,000 events in **under 35 milliseconds**.

### Dual-Mode In-Memory Fallback Driver
*Modified/implemented during this development.*
- In `store.js` and `db.js`, I introduced an in-memory storage driver that mirrors all relational queries using native Maps and Array methods.
- If `DATABASE_URL` is omitted, the application boots instantly without external dependencies, making local demos, evaluations, and CI testing friction-free.

---

## 8. API Explanation

*Modified/implemented during this development.*
- **`GET /api/health`**: Returns status and active storage mode (`postgres` vs `memory`).
- **`GET /api/rules`**: Returns enriched detection rule metadata (name, stage, severity, description, thresholds).
- **`POST /api/uploads`**: Multipart endpoint with file validation, year bounds checks, and format overrides.
- **`GET /api/uploads/:id/incidents/:ref/export`**: Dual-format forensic export (`?format=markdown` or `?format=json`).
- **`GET /api/uploads/:id/lines`**: Query parameter validation (`from <= to`, range cap of 2,000 lines).

---

## 9. Security Considerations

*Modified/implemented during this development.*
- **Security Headers:** Added middleware injecting `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `X-XSS-Protection`.
- **Defensive Percent-Decoding:** In `parsers/weblog.js`, wrapped `decodeURIComponent` in a try-catch fallback to prevent malformed attack payloads from throwing uncaught errors.
- **Null-Byte Binary Shield:** Rejects files containing `\u0000` before parsing.
- **Parameterized SQL:** All PostgreSQL queries strictly use parameterized queries (`$1, $2`), preventing SQL injection.

---

## 10. Testing Strategy

*Modified/implemented during this development.*
- **61 Automated Vitest Tests:**
  - 13 parser tests (timestamps, timezones, malformed lines).
  - 17 detector tests (verifying detections fire on attacks and stay silent on benign look-alikes).
  - 17 scenario benchmark tests (multi-stage attack against 3 days of realistic enterprise traffic).
  - 14 REST API integration tests (using ephemeral server instances and native fetch).

---

## 11. Performance Considerations

- **Memory vs Database:** Parsing and correlation run entirely in-memory in $O(N \log N)$ time (dominated by sorting events chronologically). Database persistence occurs only once at the end of the analysis.
- **Context Folding:** Instead of rendering 50,000 DOM nodes in the browser, `getAnnotated` folds consecutive normal lines into gaps, rendering only flagged lines and 2 lines of surrounding context.

---

## 12. Future Improvements

- Streaming real-time ingestion via WebSocket / Syslog UDP.
- Export to STIX 2.1 / SARIF threat intelligence formats.
- Dynamic custom rule creation via web UI.

---

## 13. 20 Likely Interviewer Questions & Answers

### Q1: Can you walk me through the lifecycle of an uploaded log file?
**Answer:** The file is received by Express via Multer in memory. It passes a null-byte binary check, then format auto-detection examines file extension and regex patterns in the first 20 lines. The appropriate parser normalizes each line into a canonical `Event` object with a unified timestamp. All events across uploaded files are chronologically sorted and assigned sequential IDs. Pure detector functions evaluate sliding session windows to produce alerts tagged with MITRE ATT&CK IDs. The Union-Find correlator clusters entities into incidents, assigns a 0–100 risk score, and generates a story. The entire state is then persisted to PostgreSQL or the In-Memory store, returning the upload ID to the frontend.

### Q2: Why did you use Union-Find instead of Breadth-First Search (BFS) or Depth-First Search (DFS) for event correlation?
**Answer:** Both BFS/DFS and Union-Find can identify connected components. However, Union-Find is an online algorithm: as alerts stream in, we can perform disjoint-set unions incrementally in near $O(1)$ amortized time ($O(\alpha(N))$ with path compression) without maintaining an explicit adjacency list or re-traversing the graph. It also makes conditional linking very clean: we only union when an alert specifically bridges an IP and a user.

### Q3: What is the time complexity of your detection and correlation pipeline?
**Answer:** 
- Normalization & parsing: $O(N)$ where $N$ is total log lines.
- Sorting events: $O(N \log N)$ to establish global chronological order.
- Detectors: $O(N)$ using two-pointer sliding windows for density checks.
- Union-Find correlation: $O(A \cdot \alpha(E))$ where $A$ is alert count and $E$ is entity count.
The overall pipeline is dominated by the initial sort: $O(N \log N)$. For 5,000 events, execution takes ~30ms.

### Q4: Why did you choose explainable rules instead of an ML model?
**Answer:** In cybersecurity incident response, an alert must be defensible. If a SOC analyst is going to block a production IP address or reset a senior engineer's credentials, they cannot rely on a black-box anomaly score of 0.87. AegisTrace alerts state exactly why they fired ("46 failed logins in 5 minutes against 8 usernames"), cite the MITRE technique (`T1110.001`), and provide the verbatim log lines as evidence.

### Q5: How do you prevent false positives on legitimate system administrators?
**Answer:** We calibrate rules specifically against administrative patterns:
- For `unusual_login`, we build a baseline of at least 3 historical logins per user before flagging an IP as anomalous.
- Routine sudo commands like `sudo systemctl restart nginx` are explicitly filtered out from the sensitive commands list, which strictly targets credential dumping (`/etc/shadow`), backdoor creation (`useradd`, `authorized_keys`), log wiping, and exfiltration tools (`tar /var/www`, `scp`).

### Q6: How does the scoring algorithm work?
**Answer:** Incident score is calculated as:
$$\text{Score} = \min(100, \text{Base} + 0.25 \times \text{OtherAlerts} + 10 \times (\text{Stages} - 1))$$
Base is the severity of the top alert (Critical: 80, High: 50, Medium: 25, Low: 10). Secondary alerts are damped by 75% to prevent noisy scanners from inflating the score artificially. Each additional kill-chain stage adds a 10-point bonus, ensuring that multi-stage attacks reach Critical (100).

### Q7: How does AegisTrace handle unparseable or corrupted log lines?
**Answer:** Real-world logs are frequently noisy or contain unhandled daemon logs. AegisTrace never crashes on an unparseable line. Instead, it increments a `skipped` counter for that file and proceeds. The UI displays the parsed vs skipped counts so the analyst has visibility into data quality.

### Q8: How did you implement dual-mode persistence?
**Answer:** *Implemented during this development.* I decoupled the storage layer in `store.js` using an interface that checks `isPostgresConfigured`. If `DATABASE_URL` is set, it uses `pg.Pool` with bulk `UNNEST` SQL queries. If omitted, it automatically delegates to an in-memory driver backed by native Maps that replicates the exact query behavior, including line slicing, entity filtering, and event search.

### Q9: How do you prevent SQL injection when searching raw log lines?
**Answer:** In PostgreSQL mode, all queries use parameterized placeholders (`$1, $2, ...`). For the text search query `raw ILIKE $n`, user search queries are escaped for `%`, `_`, and `\`, and passed as bound parameters rather than concatenated into the SQL string.

### Q10: How does the raw log viewer avoid lagging with thousands of lines?
**Answer:** *Existing implementation — understand before interview.* If you render 20,000 DOM rows in React, the browser will drop frames. AegisTrace solves this on the backend in `getAnnotated()` by folding long runs of normal lines into "gap" items (`{ type: 'gap', count: 154, fromLine: 12, toLine: 166 }`), keeping only flagged lines plus 2 lines of surrounding context. The UI renders small, lightweight gap bars that the analyst can expand on-demand.

### Q11: What MITRE ATT&CK techniques does AegisTrace detect?
**Answer:** 
- Password Guessing (`T1110.001`) & Password Spraying (`T1110.003`)
- Valid Accounts (`T1078`)
- OS Credential Dumping (`T1003.008`)
- Local Account Creation (`T1136.001`) & SSH Authorized Keys (`T1098.004`)
- Scheduled Task/Cron (`T1053.003`)
- Indicator Removal/Clear Logs (`T1070.002`)
- Data Archive (`T1560.001`) & Exfiltration (`T1048`)

### Q12: How do you handle timezone offsets in log timestamps?
**Answer:** Linux syslog timestamps (`Oct  3 02:10:01`) lack year and timezone; we parse them assuming UTC and accept an optional reference year parameter. Nginx/Apache logs include explicit offsets (e.g. `+0530`); we parse UTC milliseconds and subtract the offset (`utc - offset * 60_000`) so all events align on a true UTC timeline.

### Q13: What security headers did you add and why?
**Answer:** *Implemented during this development.* In `app.js`, I added middleware setting `X-Content-Type-Options: nosniff` to prevent MIME-sniffing attacks, `X-Frame-Options: DENY` to prevent clickjacking in iframes, `Referrer-Policy: strict-origin-when-cross-origin`, and `X-XSS-Protection: 1; mode=block`.

### Q14: How did you test the API?
**Answer:** *Implemented during this development.* In `server/test/api.test.js`, I created an automated test suite that launches the Express application on an ephemeral port (`server.listen(0)`) and exercises the REST API via native global `fetch()`. It tests 14 scenarios including health checks, sample processing, pagination, line slicing boundaries, invalid input rejections (400), and report exports.

### Q15: What happens if an attacker uploads a huge binary file to crash the server?
**Answer:** *Implemented during this development.* Multer enforces a 25MB file size limit and a maximum of 10 files per request. Additionally, the route checks `buffer.toString('utf8').includes('\u0000')`. If null bytes are detected, it immediately throws a `415 Unsupported Media Type` error before any parsing takes place.

### Q16: How do you calculate the median response size for exfiltration detection?
**Answer:** `median(nums)` sorts the byte array of successful HTTP responses in $O(M \log M)$ and selects the midpoint. An alert fires only if a request's size is both $\ge 5\text{MB}$ and $\ge 50\times$ the median response size, preventing normal static assets (like video or bundled JS) from triggering false alarms.

### Q17: What was your approach to conventional commits during development?
**Answer:** I structured commits around coherent, verifiable milestones: `chore:` for structure and identity initialization, `feat:` for storage dual-mode, input validation, and API testing, and `docs:` for comprehensive architecture and interview documentation. Each commit was verified against git status, diffs, and test runs.

### Q18: Can AegisTrace be used as a CLI tool?
**Answer:** The core parsing, detection, and correlation modules are decoupled from Express and can be called directly from Node.js scripts or CLI wrappers by passing a file buffer to `parseFiles()` and running `analyze()`.

### Q19: What are the trade-offs of using Multer memory storage vs disk storage?
**Answer:** Memory storage keeps files in RAM buffers, avoiding disk I/O latency and eliminating the need to clean up temporary upload files on disk. The trade-off is RAM consumption, which we mitigate by capping file sizes to 25MB and limiting concurrent files to 10.

### Q20: If you had another sprint on this project, what would you prioritize?
**Answer:** I would implement a streaming parser using Node.js Transform streams for multi-gigabyte log files, add STIX 2.1 threat intelligence JSON export, and introduce real-time syslog UDP ingestion.
