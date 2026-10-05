# Changelog

All notable changes to the AegisTrace project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-10-06

### Added
- **Unified Project Architecture & Metadata:** Standardized AegisTrace system architecture with unified client, server, and deployment specifications.
- **Dual-Mode Persistence Architecture:** Added an automated in-memory storage fallback driver alongside production PostgreSQL bulk UNNEST streaming, allowing immediate zero-friction local development without database dependencies.
- **Security Middleware:** Integrated security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `X-XSS-Protection`).
- **Input Validation:** Added parameter validation guards for log line range queries (`from <= to`, slice size caps), upload year bounds, and event search pagination limits.
- **Forensic Incident Export:** Introduced `GET /api/uploads/:id/incidents/:ref/export` supporting both formatted Markdown and structured JSON forensic reports.
- **Comprehensive API Integration Suite:** Added automated integration test suite in `server/test/api.test.js` covering all REST endpoints with ephemeral server instances.
- **Technical Documentation:** Added comprehensive `docs/ARCHITECTURE.md`, `docs/DEVELOPMENT_NOTES.md`, and `docs/BASELINE.md`.

### Improved
- **Storage Resilience:** Eliminated abrupt `process.exit(1)` upon startup when `DATABASE_URL` is omitted.
- **Rule Metadata:** Enriched `/api/rules` with full descriptive names, kill-chain stages, default severities, and detection descriptions.
- **Code Hygiene:** Cleaned up unused React imports and expressions in the frontend codebase.
