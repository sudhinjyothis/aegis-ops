# AegisOps 🛡️

<div align="center">

**Open-Source, Self-Hostable DevSecOps Orchestration & Unified Vulnerability Management Platform**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Next.js](https://img.shields.io/badge/Next.js-14.2_App_Router-black?logo=next.js)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.4-blue?logo=typescript)](https://www.typescriptlang.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791?logo=postgresql)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/Docker-Zero--DinD_Architecture-2496ED?logo=docker)](https://www.docker.com/)
[![SARIF](https://img.shields.io/badge/OASIS-SARIF_v2.1.0-8083ff)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

[Quickstart](#-quickstart-with-docker-compose) •
[Key Features](#-key-features) •
[Platform Views](#-the-7-platform-views) •
[Architecture](#-system-architecture--security-model) •
[Scanner Matrix](#-supported-scanners--integrations) •
[Manifest (`.aegisops.yml`)](#-declarative-configuration-aegisopsyml) •
[Contributing](#-contributing)

</div>

---

## 📌 Overview

**AegisOps** is an open-source, self-hosted alternative to proprietary Application Security Posture Management (ASPM) and developer security platforms (such as Snyk, GitHub Advanced Security, and Prisma Cloud). 

Instead of dealing with fragmented vendor dashboards, expensive per-seat pricing, and complex Kubernetes operators, AegisOps orchestrates best-of-breed open-source security engines—spanning **Secret Detection**, **Static Analysis (SAST)**, **Software Composition Analysis (SCA)**, **Container Scanning**, **Infrastructure as Code (IaC)**, and **Dynamic Analysis (DAST)**—into a single, normalized **OASIS SARIF v2.1.0** triage database.

### Why AegisOps?

- **🔒 Zero-Privilege Execution**: Operates with **zero privileged Docker-in-Docker** and **no `/var/run/docker.sock` mounting**, eliminating container breakout risks.
- **⚡ Fingerprint-Based Deduplication**: Normalizes disparate scanner outputs into a unique `(project_id, tool_id, fingerprint)` index. Re-scans track line shifts, and developer triage decisions (`FALSE_POSITIVE`, `ACCEPTED_RISK`) are preserved across commits.
- **🎯 Real-World Exploit Intelligence**: Side-by-side EPSS (Exploit Prediction Scoring System) v3.0 probability vs. CVSS v3.1 severity scores, letting teams focus on vulnerabilities actively exploited in the wild.
- **📦 Native SBOM & SLSA Level 3 Attestation**: Generates and exports CycloneDX 1.5 (JSON/XML) and SPDX manifests with visual transitive dependency graph chains and cryptographic build provenance.
- **🎨 Obsidian Telemetry UI**: High-density, purpose-built dark security console crafted with Next.js 14 App Router, Tailwind CSS, and shadcn/ui components.

---

## ✨ Key Features

| Capability | Description |
| :--- | :--- |
| **Unified Vulnerability Triage** | Master-detail split triage view with 6-stage pipeline visualization, syntax-highlighted code diffs, and inline leak previews. |
| **Granular Scanner Opt-In** | Every connected repository begins with all tools disabled by default. Teams opt into scanners per-repository through UI toggles or code manifests. |
| **Declarative Security (`.aegisops.yml`)** | Version-controlled security-as-code configuration specifying severity fail thresholds, path exclusions, and scan frequencies. |
| **Real-time Terminal Console** | Live ANSI stream viewer with search filtering, autoscroll lock, and downloadable raw SARIF/CycloneDX artifacts. |
| **Transitive Dependency Pathways** | Interactive dependency chain visualizer detailing the exact root-to-leaf vulnerable package path (e.g., `express` &rarr; `body-parser` &rarr; `qs`). |
| **Enterprise Readiness** | Corporate forward proxy support (`HTTP_PROXY`, `HTTPS_PROXY`), custom root CA bundle injection, and automated data retention policies. |

---

## 🖥️ The 7 Platform Views

AegisOps ships with 7 carefully crafted views designed for security engineers and developers:

```
┌────────────────────────────────────────────────────────────────────────┐
│                          AegisOps Workspace                            │
├────────────────────┬───────────────────────────────────────────────────┤
│ 1. Dashboard       │ Posture score, MTTR telemetry & SLA risk timeline │
│ 2. Findings Triage │ 6-stage stepper, code diff viewer & auto-PR draft │
│ 3. Repo Settings   │ 2x3 scanner Bento grid & live .aegisops.yml sync  │
│ 4. Repo Catalog    │ Fleet health grades (A-F) & active scanner pills  │
│ 5. Scan Jobs       │ Elapsed ticker, telemetry & live ANSI terminal    │
│ 6. SBOM Explorer   │ CycloneDX export, ecosystems & SLSA L3 attestation│
│ 7. Platform Config │ Engine registry, SCM webhooks & proxy/CA settings │
└────────────────────┴───────────────────────────────────────────────────┘
```

1. **Executive Dashboard (`/`)**: Fleet-wide security posture score, mean time to remediate (MTTR), active scanner cluster status, and SLA breach timelines.
2. **Unified Vulnerability Triage (`/findings`)**: Split-pane triage interface with EPSS exploit probabilities, CVSS vectors, syntax-highlighted code diff preview, and one-click remediation drawers.
3. **Scanner Integrations & Gating (`/projects/[id]`)**: 2x3 Bento grid managing tool policies, live-synced `.aegisops.yml` manifest preview, policy simulation, and scanner coverage donut charts.
4. **Connected Repositories Catalog (`/projects`)**: Fleet inventory displaying health grades, monitored branches, active tool pills, and direct triggers for manual scans.
5. **Scan Job Console (`/jobs`)**: Real-time scan pipeline tracker, runner node telemetry, downloadable SARIF/SBOM artifacts, and embedded live terminal console with search and word-wrap.
6. **SBOM & Supply Chain Explorer (`/sbom`)**: Multi-ecosystem component inventory (npm, PyPI, Go, Maven, Cargo), root-to-leaf transitive dependency pathways, and SLSA Level 3 provenance verification.
7. **Platform & Engine Settings (`/scanners`, `/settings`)**: Scanner engine version matrix, SCM integrations (GitHub App, GitLab), corporate proxy configuration, custom CA certificates, and artifact retention rules.

---

## 🏗️ System Architecture & Security Model

AegisOps is engineered from the ground up for strict security environments (cloud VPCs, air-gapped on-premises, and corporate networks).

```
                                    +-----------------------+
                                    |     User / Browser    |
                                    +-----------+-----------+
                                                | HTTPS (443 / 80)
                                                v
                              +-----------------------------------+
                              |       Nginx (Reverse Proxy)       |
                              |   - Automated TLS / Certbot       |
                              |   - SSL Termination & Proxy Pass  |
                              +-----------------+-----------------+
                                                |
                                                v
                              +-----------------------------------+
                              |      AegisOps Web (Next.js 14)    |
                              |   - App Router UI (SSR / RSC)     |
                              |   - REST API Routes & Webhooks    |
                              |   - Drizzle ORM Data Layer        |
                              +--------+-----------------+--------+
                                       |                 |
                   Database Operations |                 | Enqueue Scans
                                       v                 v
     +-----------------------------------+             +-----------------------------------+
     |        PostgreSQL 16 DB           |             |      AegisOps Worker (Node.js)    |
     |   - Projects & Integrations       | <=========> |   - pg-boss Queue Consumer        |
     |   - Normalized SARIF Findings     |   pg-boss   |   - Ephemeral Workspace Checkout  |
     |   - Fingerprint Deduplication     |   Queues    |   - Statically Linked Binaries:   |
     |   - Scan Jobs & Audit Logs        |             |     * /usr/local/bin/gitleaks     |
     +-----------------------------------+             |     * /usr/local/bin/trivy        |
                                                       |     * /usr/local/bin/opengrep     |
                                                       |     * /usr/local/bin/checkov      |
                                                       |     * /usr/local/bin/nuclei       |
                                                       +-----------------------------------+
```

### Why No Docker-in-Docker (DinD)?

Traditional CI-based security scanners often mount `/var/run/docker.sock` or launch unconfined Docker-in-Docker containers to execute tools. This exposes the host system to privilege escalation and container breakout attacks.

**AegisOps takes a zero-privilege approach**:
1. The `aegisops-worker` image packages pre-compiled, statically linked standalone scanner binaries directly into `/usr/local/bin/`.
2. Repositories are cloned into isolated temporary execution directories (`/tmp/aegisops-scans/<job-id>`).
3. Binaries execute as unprivileged processes via Node.js `child_process` and output standard SARIF v2.1.0 reports.
4. Temporary directories and checkouts are scrubbed immediately after ingestion.

---

## 🔌 Supported Scanners & Integrations

AegisOps integrates leading open-source security tools under a common normalization engine:

| Engine | Domain | Category | Integration Status | Standard Output |
| :--- | :--- | :--- | :---: | :--- |
| **[Gitleaks](https://github.com/gitleaks/gitleaks)** | Secrets | Hardcoded Credentials & API Keys | ✅ **Active** | Native SARIF v2.1.0 |
| **[Trivy](https://github.com/aquasecurity/trivy)** | SCA & SBOM | Dependency CVEs, Licenses & EPSS | 🔄 **Active Adapter** | CycloneDX 1.5 / SARIF |
| **[Semgrep / Opengrep](https://github.com/opengrep/opengrep)** | SAST | AST-based Static Code Analysis | 🔄 **Adapter Ready** | Normalized SARIF v2.1.0 |
| **[Grype](https://github.com/anchore/grype)** | Container | Base Image & Layer Vulnerabilities | 🔄 **Adapter Ready** | Normalized SARIF v2.1.0 |
| **[Checkov](https://github.com/bridgecrewio/checkov)** | IaC | Terraform, CloudFormation, K8s | 🔄 **Adapter Ready** | Normalized SARIF v2.1.0 |
| **[OWASP ZAP / Nuclei](https://github.com/projectdiscovery/nuclei)** | DAST | Active Target Web & API Probing | 🔄 **Adapter Ready** | Normalized SARIF v2.1.0 |

---

## 🚀 Quickstart with Docker Compose

### Prerequisites
- [Docker Engine](https://docs.docker.com/engine/install/) (v24.0+)
- [Docker Compose](https://docs.docker.com/compose/install/) (v2.20+)
- Minimum 2 vCPU and 4 GB RAM recommended

### 1. Clone the Repository
```bash
git clone https://github.com/your-org/aegis-ops.git
cd aegis-ops
```

### 2. Configure Environment Variables
Copy the example environment configuration:
```bash
cp .env.example .env
```
*(Optional)* Customize your database credentials or domain in `.env`:
```env
POSTGRES_USER=aegisops
POSTGRES_PASSWORD=your_secure_password
NEXT_PUBLIC_APP_URL=https://localhost
```

### 3. Launch Services
Start the full stack (Database, Web UI, Scanner Worker, and Nginx Reverse Proxy):
```bash
docker compose up -d
```

### 4. Initialize Database Schema
Run database migrations inside the running web container:
```bash
docker compose exec aegisops-web npm run db:migrate
```

*(Optional)* Seed initial demonstration data:
```bash
docker compose exec aegisops-web npm run --workspace=packages/db seed
```

### 5. Access the Platform
Open your browser and navigate to:
- **HTTPS (Production with TLS)**: `https://localhost` (or your server's IP / domain)
- **HTTP**: `http://localhost` (automatically redirects to HTTPS)

---

## ⚙️ Declarative Configuration (`.aegisops.yml`)

Place an `.aegisops.yml` file in the root of any monitored repository to declare security policies as code:

```yaml
version: "1.0"

# Scanner Engine Opt-in Configuration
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

# CI/CD and Pre-Receive Gating Rules
gating:
  fail_on:
    severity: HIGH
    epss_score_above: 0.35
  allow_build_on_warn: false

# Global Path Exclusions
exclusions:
  - "**/tests/**"
  - "**/fixtures/**"
  - "**/*.min.js"
  - "vendor/**"

# Notification Channels
notifications:
  slack:
    channel: "#appsec-alerts"
    on: [CRITICAL]
```

---

## 🛠️ Monorepo Structure & Local Development

AegisOps is organized as an npm workspace monorepo:

```
aegis-ops/
├── apps/
│   ├── web/               # Next.js 14 App Router (UI, Server Components, API routes)
│   └── worker/            # Node.js pg-boss queue worker & scanner executor
├── packages/
│   ├── db/                # Drizzle ORM schema, migration scripts, and seed files
│   └── scanner-engine/    # Multi-engine adapters & SARIF v2.1.0 normalizer
├── docker/
│   ├── Dockerfile.web     # Multi-stage Next.js production build
│   ├── Dockerfile.worker  # Scanner image with statically linked CLI binaries
│   └── nginx/             # Nginx reverse proxy with TLS auto-provisioning
├── docs/                  # Architecture specs, screen designs, and brand guides
├── docker-compose.yml     # Multi-container orchestration specification
└── package.json           # Workspace root package manifest
```

### Local Development Commands

```bash
# Install dependencies across all workspaces
npm install

# Run database migrations
npm run db:migrate

# Launch Drizzle Studio database explorer (http://localhost:4983)
npm run db:studio

# Run Next.js web application locally
npm run dev:web

# Run background worker locally
npm run dev:worker

# Type-check all packages
npm run typecheck
```

---

## 🔒 Security & Vulnerability Disclosure

Security is at the heart of AegisOps. If you discover a potential vulnerability within the platform:

1. **Do not open a public issue.**
2. Send a detailed vulnerability report to **security@aegisops.dev** (or submit a private vulnerability advisory on GitHub).
3. Include reproduction steps, affected components, and potential impact.
4. The maintainers will acknowledge receipt within 48 hours and coordinate remediation.

---

## 🤝 Contributing

We welcome contributions from the AppSec and DevSecOps community! Whether you are adding a new scanner adapter, improving SARIF normalization, or polishing the UI:

1. Fork the repository and create your branch: `git checkout -b feature/awesome-scanner`.
2. Commit your changes following [Conventional Commits](https://www.conventionalcommits.org/): `git commit -m "feat(scanner): add semgrep SARIF parser adapter"`.
3. Verify type-safety and formatting: `npm run typecheck && npm run test`.
4. Open a Pull Request against the `main` branch.

Please review our [Contributing Guidelines](CONTRIBUTING.md) and [Code of Conduct](CODE_OF_CONDUCT.md) before getting started.

---

## 📄 License

AegisOps is open-source software licensed under the **[Apache License 2.0](LICENSE)**.

```
Copyright 2026 AegisOps Contributors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
```

---

<div align="center">
Built with 🛡️ by AppSec engineers, for AppSec engineers.
</div>
