# Contributing to AegisTrace

Thank you for your interest in contributing to AegisTrace! We welcome community contributions, bug reports, and enhancements.

## Code of Conduct
Please be respectful, constructive, and professional in all interactions and code reviews.

## Development Workflow

1. **Fork & Clone:**
   ```bash
   git clone https://github.com/vignesh28102006/aegis-trace.git
   cd aegis-trace
   ```

2. **Backend Setup:**
   ```bash
   cd server
   npm install
   npm test     # Run all unit and integration tests
   npm run dev  # Starts dev server on http://localhost:5050
   ```

3. **Frontend Setup:**
   ```bash
   cd client
   npm install
   npm run lint # Verify zero lint errors
   npm run dev  # Starts Vite frontend on http://localhost:5173
   ```

4. **Pull Requests:**
   - Ensure all existing tests pass (`npm test` in `server/`).
   - Add targeted tests for any new parser, rule heuristic, or API endpoint.
   - Use conventional commit messages (`feat: ...`, `fix: ...`, `test: ...`, `docs: ...`).
