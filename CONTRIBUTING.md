# Contributing to AegisOps 🛡️

Thank you for your interest in contributing to AegisOps! We welcome pull requests, bug reports, feature requests, and new scanner adapters from the security and developer community.

---

## 📋 Code of Conduct

Please treat all members of the community with respect and empathy. We are committed to providing a welcoming and harassment-free environment for everyone.

---

## 🚀 Getting Started

### Prerequisites
- **Node.js**: v20 or higher
- **npm**: v10 or higher
- **Docker & Docker Compose**: v24.0+ / v2.20+
- **PostgreSQL**: v16 (or use the containerized version in `docker-compose.yml`)

### Setting Up Your Local Environment

1. **Fork and Clone**:
   ```bash
   git clone https://github.com/<your-username>/aegis-ops.git
   cd aegis-ops
   ```

2. **Install Workspace Dependencies**:
   ```bash
   npm install
   ```

3. **Configure Environment Variables**:
   ```bash
   cp .env.example .env
   ```

4. **Start PostgreSQL in Background**:
   ```bash
   docker compose up -d aegisops-db
   ```

5. **Run Database Migrations**:
   ```bash
   npm run db:migrate
   ```

6. **Seed Initial Data**:
   ```bash
   npm run --workspace=packages/db seed
   ```

7. **Run the Development Server**:
   ```bash
   npm run dev:web
   ```
   Open [http://localhost:3000](http://localhost:3000) in your browser.

---

## 🔌 Adding a New Scanner Engine Adapter

All scanner normalization logic resides in [`packages/scanner-engine`](./packages/scanner-engine).

To contribute a new scanner adapter:
1. Create a new adapter file in `packages/scanner-engine/src/adapters/<engine-name>.ts`.
2. Implement the engine runner interface:
   - Accept checkout path and execution options.
   - Run the binary safely (without Docker socket dependency).
   - Normalize output into OASIS SARIF v2.1.0 format.
3. Compute a deterministic fingerprint for each finding: `sha256(ruleId + ":" + normalizedFilePath + ":" + snippetHash)`.
4. Add unit test fixtures verifying sample output parsing in `packages/scanner-engine/__tests__/`.

---

## 🧪 Testing & Validation

Before submitting your pull request, please verify:

```bash
# Type check all workspaces
npm run typecheck

# Run tests
npm run test

# Verify production build succeeds
npm run build
```

---

## 📝 Commit Guidelines

We use [Conventional Commits](https://www.conventionalcommits.org/):

- `feat(web)`: Add new UI feature or page
- `feat(scanner)`: Add or enhance scanner adapter
- `fix(triage)`: Fix bug in triage deduplication
- `docs(readme)`: Improve documentation
- `refactor(db)`: Clean up database queries or models

Example:
```bash
git commit -m "feat(scanner): add semgrep SARIF v2.1.0 adapter"
```

---

## 🔒 Security Vulnerabilities

If you discover a security vulnerability, please **do not** create a public issue. Follow our [Responsible Disclosure Policy](README.md#-security--vulnerability-disclosure) and email **security@aegisops.dev**.

