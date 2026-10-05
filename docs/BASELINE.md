# Baseline Verification Report

**Verification Date:** 2026-10-06  
**Environment:** Node.js v22+, Windows 10/11, PowerShell  
**Project:** AegisTrace

---

## 1. Dependency Installation

### Backend (`server/`)
- Command: `npm install`
- Packages: 128 packages audited
- Result: **Passed** (0 vulnerabilities)

### Frontend (`client/`)
- Command: `npm install`
- Packages: 85 packages audited
- Result: **Passed** (0 vulnerabilities)

---

## 2. Test Suite Execution

### Backend Vitest Suite
- Command: `npm test`
- Scope: In-memory parser and detector tests
- Results:
  - `test/parsers.test.js`: 13 / 13 passed
  - `test/detectors.test.js`: 17 / 17 passed
  - `test/scenario.test.js`: 17 / 17 passed
- Total: **47 passed (100%)**
- Execution Duration: **881 ms**

*Note on coverage gap:* Existing tests solely cover pure functions in `src/parsers/` and `src/detectors/`. No tests currently verify the Express HTTP API layer (`src/app.js`, `src/routes/uploads.js`) or database queries (`src/store.js`).

---

## 3. Code Quality & Linting

### Client Linter (`oxlint`)
- Command: `npm run lint`
- Files analyzed: 12 files
- Rules checked: 104 rules
- Errors: **0 errors**
- Warnings: **11 warnings**
  - Minor React lifecycle warnings (`set-state-in-effect`, `no-unused-expressions` in toggle handler, `only-export-components` on UI color map).

---

## 4. Production Build Verification

### Client Bundle (`vite build`)
- Command: `npm run build`
- Output:
  - `dist/index.html`: 0.95 kB (gzip: 0.51 kB)
  - `dist/assets/index-*.css`: 34.89 kB (gzip: 6.84 kB)
  - `dist/assets/index-*.js`: 765.18 kB (gzip: 228.43 kB)
- Result: **Passed** (built cleanly in 5.44s)

---

## 5. Runtime Execution & Server Startup

### Server Launch Verification
- Command: `node src/index.js`
- Outcome: **Exited with code 1**
  - Error: `DATABASE_URL is not set (copy .env.example to .env)`
- **Root Cause:** `server/src/db.js` invokes `process.exit(1)` synchronously at top-level import if `process.env.DATABASE_URL` is undefined.
- **Architectural Impact:** The server cannot be started locally or evaluated in offline demos without external PostgreSQL infrastructure, even though the parsing and detection pipeline is entirely memory-based.
- **Remediation Plan:** Implement dual-mode storage (automatic In-Memory fallback store when `DATABASE_URL` is omitted, while retaining full PostgreSQL bulk streaming when `DATABASE_URL` is configured).
