import { pool } from './index';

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
