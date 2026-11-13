import { pool } from './index';
import { hashPassword } from './auth';

async function runManualMigration() {
  console.log('Running AegisOps database schema initialization...');

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // Enable uuid-ossp if available
    await client.query(`CREATE EXTENSION IF NOT EXISTS "uuid-ossp";`);

    // 1. Projects
    await client.query(`
      CREATE TABLE IF NOT EXISTS projects (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        name TEXT NOT NULL,
        repo_url TEXT NOT NULL,
        default_branch TEXT NOT NULL DEFAULT 'main',
        description TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    // 2. Project Integrations
    await client.query(`
      CREATE TABLE IF NOT EXISTS project_integrations (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        tool_id TEXT NOT NULL,
        enabled BOOLEAN NOT NULL DEFAULT FALSE,
        config JSONB NOT NULL DEFAULT '{}'::jsonb,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE UNIQUE INDEX IF NOT EXISTS project_integrations_project_tool_idx 
        ON project_integrations (project_id, tool_id);
    `);

    // 3. Scan Jobs
    await client.query(`
      CREATE TABLE IF NOT EXISTS scan_jobs (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        tool_id TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'queued',
        trigger TEXT NOT NULL DEFAULT 'manual',
        commit_sha TEXT,
        branch TEXT,
        started_at TIMESTAMPTZ,
        completed_at TIMESTAMPTZ,
        duration_ms INTEGER,
        findings_count INTEGER NOT NULL DEFAULT 0,
        raw_report JSONB,
        error_message TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS scan_jobs_project_idx ON scan_jobs (project_id);
      CREATE INDEX IF NOT EXISTS scan_jobs_status_idx ON scan_jobs (status);
      CREATE INDEX IF NOT EXISTS scan_jobs_tool_idx ON scan_jobs (tool_id);
    `);

    // 4. Findings with SARIF Fingerprint Deduplication
    await client.query(`
      CREATE TABLE IF NOT EXISTS findings (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        scan_job_id UUID REFERENCES scan_jobs(id) ON DELETE SET NULL,
        tool_id TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        rule_name TEXT,
        severity TEXT NOT NULL DEFAULT 'MEDIUM',
        title TEXT NOT NULL,
        description TEXT,
        file_path TEXT NOT NULL,
        start_line INTEGER,
        end_line INTEGER,
        start_column INTEGER,
        end_column INTEGER,
        snippet TEXT,
        fingerprint TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'OPEN',
        triage_notes TEXT,
        triaged_by TEXT,
        triaged_at TIMESTAMPTZ,
        raw_sarif JSONB,
        first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        resolved_at TIMESTAMPTZ
      );
      CREATE UNIQUE INDEX IF NOT EXISTS findings_project_tool_fingerprint_idx 
        ON findings (project_id, tool_id, fingerprint);
      CREATE INDEX IF NOT EXISTS findings_project_status_idx ON findings (project_id, status);
      CREATE INDEX IF NOT EXISTS findings_severity_idx ON findings (severity);
      CREATE INDEX IF NOT EXISTS findings_tool_idx ON findings (tool_id);
    `);

    // 5. System Settings (e.g. GitHub tokens, integration keys)
    await client.query(`
      CREATE TABLE IF NOT EXISTS system_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    // 6. Users & Access Management (Air-Gapped Local Auth & RBAC)
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        username TEXT NOT NULL UNIQUE,
        email TEXT,
        name TEXT,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'admin',
        must_change_password BOOLEAN NOT NULL DEFAULT TRUE,
        is_active BOOLEAN NOT NULL DEFAULT TRUE,
        last_login_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS users_username_idx ON users (username);
      CREATE INDEX IF NOT EXISTS users_email_idx ON users (email);
    `);

    // 7. Software Bill of Materials (SBOM) Components
    await client.query(`
      CREATE TABLE IF NOT EXISTS sbom_components (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        scan_job_id UUID REFERENCES scan_jobs(id) ON DELETE SET NULL,
        name VARCHAR(255) NOT NULL,
        version VARCHAR(100) NOT NULL,
        ecosystem VARCHAR(50) NOT NULL,
        purl TEXT NOT NULL,
        type VARCHAR(50) NOT NULL DEFAULT 'Library',
        dependency_path TEXT,
        is_direct BOOLEAN NOT NULL DEFAULT FALSE,
        license VARCHAR(255) NOT NULL DEFAULT 'Unknown',
        license_risk VARCHAR(30) NOT NULL DEFAULT 'unknown',
        raw_component JSONB,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE UNIQUE INDEX IF NOT EXISTS sbom_comp_proj_purl_idx ON sbom_components (project_id, purl);
      CREATE INDEX IF NOT EXISTS sbom_comp_project_idx ON sbom_components (project_id);
      CREATE INDEX IF NOT EXISTS sbom_comp_ecosystem_idx ON sbom_components (ecosystem);
      CREATE INDEX IF NOT EXISTS sbom_comp_name_idx ON sbom_components (name);
    `);

    // 7. DAST Targets
    await client.query(`
      CREATE TABLE IF NOT EXISTS dast_targets (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        project_id UUID REFERENCES projects(id) ON DELETE SET NULL,
        name TEXT NOT NULL,
        target_url TEXT NOT NULL,
        environment TEXT NOT NULL DEFAULT 'staging',
        profile TEXT NOT NULL DEFAULT 'owasp',
        rate_limit INTEGER NOT NULL DEFAULT 100,
        auth_header TEXT,
        cookie TEXT,
        custom_headers JSONB,
        status TEXT NOT NULL DEFAULT 'idle',
        last_scan_at TIMESTAMPTZ,
        last_findings_count INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS dast_targets_url_idx ON dast_targets (target_url);
      CREATE INDEX IF NOT EXISTS dast_targets_status_idx ON dast_targets (status);
    `);

    // 8. DAST Scans
    await client.query(`
      CREATE TABLE IF NOT EXISTS dast_scans (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        target_id UUID NOT NULL REFERENCES dast_targets(id) ON DELETE CASCADE,
        project_id UUID REFERENCES projects(id) ON DELETE SET NULL,
        target_url TEXT NOT NULL,
        profile TEXT NOT NULL DEFAULT 'owasp',
        rate_limit INTEGER NOT NULL DEFAULT 100,
        status TEXT NOT NULL DEFAULT 'queued',
        started_at TIMESTAMPTZ,
        completed_at TIMESTAMPTZ,
        duration_ms INTEGER,
        findings_count INTEGER NOT NULL DEFAULT 0,
        critical_count INTEGER NOT NULL DEFAULT 0,
        high_count INTEGER NOT NULL DEFAULT 0,
        medium_count INTEGER NOT NULL DEFAULT 0,
        low_count INTEGER NOT NULL DEFAULT 0,
        raw_findings JSONB,
        error_message TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS dast_scans_target_idx ON dast_scans (target_id);
      CREATE INDEX IF NOT EXISTS dast_scans_status_idx ON dast_scans (status);
    `);

    // Seed default super admin if database has no users
    const userCountRes = await client.query('SELECT COUNT(*) FROM users');
    if (parseInt(userCountRes.rows[0].count, 10) === 0) {
      const defaultAdminUsername = process.env.DEFAULT_ADMIN_USERNAME || 'admin';
      const defaultAdminEmail = process.env.DEFAULT_ADMIN_EMAIL || 'admin@aegisops.internal';
      const defaultAdminPassword = process.env.DEFAULT_ADMIN_PASSWORD || 'AegisOps_Admin_2026!';
      const initialHash = hashPassword(defaultAdminPassword);

      await client.query(`
        INSERT INTO users (username, email, name, password_hash, role, must_change_password, is_active)
        VALUES ($1, $2, $3, $4, 'admin', TRUE, TRUE)
        ON CONFLICT (username) DO NOTHING
      `, [defaultAdminUsername, defaultAdminEmail, 'AegisOps Super Admin', initialHash]);

      console.log(`[Migration] Seeded default super admin "${defaultAdminUsername}" (password change required on first sign-in).`);
    }

    await client.query('COMMIT');
    console.log('Database initialization completed successfully.');
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Migration failed:', error);
    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
}

runManualMigration();
