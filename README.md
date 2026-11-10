# AegisOps

Open-source, self-hosted DevSecOps orchestration and vulnerability management platform.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Next.js](https://img.shields.io/badge/Next.js-14-black)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5-blue)](https://www.typescriptlang.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791)](https://www.postgresql.org/)

AegisOps is a self-hosted alternative to commercial vulnerability management and ASPM platforms (such as Snyk or GitHub Advanced Security). It orchestrates security tools across secret detection, static code analysis (SAST), software composition analysis (SCA), container scanning, and infrastructure-as-code (IaC) into a single SARIF v2.1.0 database.

---

## Why AegisOps?

Most vulnerability management platforms suffer from two recurring issues:

1. **High cost**: Per-seat or per-contributor pricing that scales poorly as engineering teams grow.
2. **Insecure runner requirements**: Many CI/CD scanners require mounting `/var/run/docker.sock` or running privileged Docker-in-Docker (DinD), creating host escape and privilege escalation risks.

AegisOps solves this by running pre-compiled scanner binaries directly inside unprivileged worker containers. No Docker socket is exposed, no privileged capabilities are required, and all scan outputs are normalized to OASIS SARIF v2.1.0 for consistent deduplication and triage.

---

## Features

- **Unified SARIF Ingestion & Deduplication**: Aggregates disparate scanner outputs and deduplicates findings using a composite key (`project_id`, `tool_id`, `fingerprint`). Triage states (`FALSE_POSITIVE`, `ACCEPTED_RISK`) persist across re-scans.
- **EPSS & CVSS Prioritization**: Pairs CVSS v3.1 severity scores with real-time Exploit Prediction Scoring System (EPSS) probabilities to highlight issues actively targeted in the wild.
- **Supply Chain & SBOM Tracking**: Generates and inspects CycloneDX 1.5 and SPDX manifests, maps transitive dependency pathways (root-to-leaf), and verifies SLSA Level 3 build provenance.
- **Opt-In Scanner Control**: Every imported repository starts with scanners disabled. Teams opt into specific tools per repository through the UI or via `.aegisops.yml`.
- **Zero-Privilege Architecture**: Scanners run as standalone static binaries inside worker processes without Docker socket access or container breakout vectors.
- **Real-Time Job Telemetry**: Embedded live terminal streaming scan output, stage progress tracking, and downloadable SARIF/CycloneDX artifacts.
- **Enterprise-Ready Networking**: Native support for outbound HTTP/HTTPS forward proxies, custom root CA certificate bundles, and automated retention policies.

---

## Architecture

AegisOps runs as a multi-container stack:

```
                            +--------------------------+
                            |       User Browser       |
                            +------------+-------------+
                                         | HTTPS (443)
                                         v
                            +--------------------------+
                            |   Nginx Reverse Proxy    |
                            |   - TLS termination      |
                            |   - HTTP -> HTTPS        |
                            +------------+-------------+
                                         |
                                         v
                            +--------------------------+
                            |   AegisOps Web (Next.js) |
                            |   - App Router UI        |
                            |   - REST API & Webhooks  |
                            |   - Drizzle ORM          |
                            +------+-------------+-----+
                                   |             |
               Database Operations |             | Enqueue jobs
                                   v             v
       +-----------------------------+         +-----------------------------+
       |      PostgreSQL 16 DB       |         |   AegisOps Worker (Node)    |
       |  - Projects & Integrations  |<=======>|  - pg-boss queue consumer   |
       |  - Normalized SARIF data    | pg-boss |  - Ephemeral workspace      |
       |  - Scan audit history       | queues  |  - Statically linked tools: |
       +-----------------------------+         |    * /usr/local/bin/gitleaks|
                                               |    * /usr/local/bin/trivy   |
                                               |    * /usr/local/bin/opengrep|
                                               |    * /usr/local/bin/checkov |
                                               |    * /usr/local/bin/nuclei  |
                                               +-----------------------------+
```

### Security Considerations

- **No Docker Socket Mounting**: The worker container does not mount `/var/run/docker.sock` and has no Docker CLI access.
- **Ephemeral Scans**: Repositories are cloned to ephemeral directories under `/tmp/aegisops-scans/<job-id>` and removed immediately after SARIF parsing.
- **Least Privilege**: Application containers run under unprivileged system users.

---

## Supported Scanners

| Engine | Domain | Category | Status | Output Format |
| :--- | :--- | :--- | :--- | :--- |
| **Gitleaks** | Secrets | API keys, tokens, credentials | Active | Native SARIF v2.1.0 |
| **Trivy** | SCA & SBOM | Dependency CVEs, licenses, EPSS | Active Adapter | CycloneDX 1.5 / SARIF |
| **Semgrep / Opengrep** | SAST | Code analysis & AST rules | Adapter Ready | Normalized SARIF v2.1.0 |
| **Grype** | Container | Image layer vulnerabilities | Adapter Ready | Normalized SARIF v2.1.0 |
| **Checkov** | IaC | Terraform, Kubernetes, CloudFormation | Adapter Ready | Normalized SARIF v2.1.0 |
| **Nuclei / ZAP** | DAST | External target & API probing | Adapter Ready | Normalized SARIF v2.1.0 |

---

## Quickstart

### Prerequisites

- Docker 24.0+
- Docker Compose v2.20+
- 2 vCPU and 4 GB RAM minimum

### 1. Clone the repository

```bash
git clone https://github.com/sudhinjyothis/aegis-ops.git
cd aegis-ops
```

### 2. Configure environment variables

Copy the example configuration:

```bash
cp .env.example .env
```

Adjust `.env` as needed:

```env
POSTGRES_USER=aegisops
POSTGRES_PASSWORD=your_secure_password
NEXT_PUBLIC_APP_URL=https://localhost
```

### 3. Start the containers

```bash
docker compose up -d
```

### 4. Initialize database schema

Run database migrations:

```bash
docker compose exec aegisops-web npm run db:migrate
```

Optionally seed sample data for local testing:

```bash
docker compose exec aegisops-web npm run --workspace=packages/db seed
```

### 5. Access the web interface

- **HTTPS**: `https://localhost` (or your host IP)
- **HTTP**: `http://localhost` (redirects automatically to HTTPS)

#### Default Administrative Credentials

On a fresh installation, log in with the initial super administrator credentials:

| Field | Default Value |
| :--- | :--- |
| **Username** | `admin` |
| **Initial Password** | `AegisOps_Admin_2026!` |
| **Role** | Super Admin (`admin`) |

Upon your first sign-in using the default credentials, you will be required to change your password immediately before accessing the dashboard and platform features.

---

## Repository Configuration (`.aegisops.yml`)

You can define scan rules and gating policies in code by adding a `.aegisops.yml` file to the root of any repository:

```yaml
version: "1.0"

scanners:
  gitleaks:
    enabled: true
    depth: 50
    redact_findings: true
  trivy:
    enabled: true
    severity: [CRITICAL, HIGH]
    ignore_unfixed: true
  semgrep:
    enabled: true
    rulesets:
      - p/security-audit
      - p/owasp-top-ten
  checkov:
    enabled: false
  nuclei:
    enabled: false

gating:
  fail_on:
    severity: HIGH
    epss_score_above: 0.35
  allow_build_on_warn: false

exclusions:
  - "**/tests/**"
  - "**/fixtures/**"
  - "**/*.min.js"
  - "vendor/**"

notifications:
  slack:
    channel: "#appsec-alerts"
    on: [CRITICAL]
```

---

## Project Structure

```
aegis-ops/
├── apps/
│   ├── web/               # Next.js 14 App Router (UI, API routes)
│   └── worker/            # Background worker (pg-boss + scanner execution)
├── packages/
│   ├── db/                # Drizzle ORM schema, migrations, seed data
│   └── scanner-engine/    # Multi-engine adapters & SARIF normalizer
├── docker/
│   ├── Dockerfile.web     # Next.js production container
│   ├── Dockerfile.worker  # Worker container with pre-installed static binaries
│   └── nginx/             # Nginx reverse proxy with TLS termination
├── docs/                  # Architecture notes and UI specifications
├── docker-compose.yml     # Service definitions
└── package.json           # Workspace root
```

---

## Local Development

For developers working directly on the codebase:

```bash
# Install dependencies across all workspaces
npm install

# Run database migrations
npm run db:migrate

# Open Drizzle Studio database explorer
npm run db:studio

# Run web app locally
npm run dev:web

# Run background worker locally
npm run dev:worker

# Type-check all packages
npm run typecheck
```

---

## Contributing

Contributions are welcome. Please refer to [CONTRIBUTING.md](CONTRIBUTING.md) for local development guidelines, testing standards, and pull request conventions.

---

## Security

To report a security vulnerability, please do not open a public issue. Email details to sudhinjyothis@gmail.com.

---

## License

This project is licensed under the Apache License 2.0. See the [LICENSE](LICENSE) file for details.
