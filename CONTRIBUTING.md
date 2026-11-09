# Contributing to AegisOps

Thank you for your interest in contributing to AegisOps. We welcome pull requests, bug reports, feature requests, and new scanner adapters.

---

## Code of Conduct

Please treat all members of the community with respect and empathy. We are committed to providing a welcoming, harassment-free environment for everyone.

---

## Getting Started

### Prerequisites

- Node.js v20+
- npm v10+
- Docker and Docker Compose (v24.0+ / v2.20+)
- PostgreSQL 16 (or use the containerized version in `docker-compose.yml`)

### Setting Up Your Local Environment

1. Fork and clone the repository:
   ```bash
   git clone https://github.com/<your-username>/aegis-ops.git
   cd aegis-ops
   ```

2. Install workspace dependencies:
   ```bash
   npm install
   ```

3. Configure environment variables:
   ```bash
   cp .env.example .env
   ```

4. Start PostgreSQL in the background:
   ```bash
   docker compose up -d aegisops-db
   ```

5. Run database migrations:
   ```bash
   npm run db:migrate
   ```

6. Seed initial test data:
   ```bash
   npm run --workspace=packages/db seed
   ```

7. Run the development server:
   ```bash
   npm run dev:web
   ```
   Open [http://localhost:3000](http://localhost:3000) in your browser.

---

## Adding a Scanner Adapter

All scanner normalization logic resides in `packages/scanner-engine`.

To add a new scanner engine:

1. Create an adapter file in `packages/scanner-engine/src/adapters/<engine-name>.ts`.
2. Implement the engine runner interface:
   - Accept checkout path and execution options.
   - Run the binary safely as an unprivileged process without Docker socket dependency.
   - Normalize output into OASIS SARIF v2.1.0 format.
3. Compute a deterministic fingerprint for each finding: `sha256(ruleId + ":" + normalizedFilePath + ":" + snippetHash)`.
4. Add unit test fixtures verifying sample output parsing in `packages/scanner-engine/__tests__/`.

---

## Testing & Validation

Before submitting your pull request, verify that all checks pass:

```bash
# Type-check all workspaces
npm run typecheck

# Run test suites
npm run test

# Verify production build
npm run build
```

---

## Commit Guidelines

We follow Conventional Commits:

- `feat(web)`: Add new UI feature or page
- `feat(scanner)`: Add or enhance scanner adapter
- `fix(triage)`: Fix bug in triage deduplication
- `docs(readme)`: Update documentation
- `refactor(db)`: Clean up database queries or models

Example:
```bash
git commit -m "feat(scanner): add semgrep SARIF v2.1.0 adapter"
```

---

## Security Vulnerabilities

If you discover a security vulnerability, please do not create a public issue. Email sudhinjyothis@gmail.com directly.
