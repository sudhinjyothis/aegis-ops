import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema';
import { eq, and, sql } from 'drizzle-orm';
export { eq, and, or, desc, asc, sql } from 'drizzle-orm';
import type { NewFinding } from './schema/findings';
import { hashPassword } from './auth';

const connectionString =
  process.env.DATABASE_URL ||
  'postgresql://aegisops:aegisops_secret_dev_pass@localhost:5432/aegisops';

// Configure connection pool
export const pool = new Pool({
  connectionString,
  max: 10,
  idleTimeoutMillis: 30000,
});

export const db = drizzle(pool, { schema });

/**
 * Deduplicate and upsert findings from a SARIF scan execution.
 * Preserves human triage states (FALSE_POSITIVE, ACCEPTED_RISK) while updating
 * last_seen_at, line numbers, and re-opening any previously FIXED finding if re-detected.
 */
export async function upsertScanFindings(
  projectId: string,
  scanJobId: string,
  newFindings: Omit<NewFinding, 'id' | 'projectId' | 'scanJobId'>[]
) {
  if (newFindings.length === 0) return [];

  const results = [];
  for (const item of newFindings) {
    const inserted = await db
      .insert(schema.findings)
      .values({
        ...item,
        projectId,
        scanJobId,
        status: item.status || 'OPEN',
      })
      .onConflictDoUpdate({
        target: [schema.findings.projectId, schema.findings.toolId, schema.findings.fingerprint],
        set: {
          scanJobId,
          startLine: item.startLine,
          endLine: item.endLine,
          startColumn: item.startColumn,
          endColumn: item.endColumn,
          snippet: item.snippet,
          title: item.title,
          description: item.description,
          rawSarif: item.rawSarif,
          lastSeenAt: sql`NOW()`,
          // Re-open if previously marked FIXED, but protect human triage decisions
          status: sql`CASE 
            WHEN findings.status = 'FIXED' THEN 'OPEN'
            ELSE findings.status
          END`,
        },
      })
      .returning();

    results.push(inserted[0]);
  }

  return results;
}

/**
 * Upsert normalized CycloneDX SBOM components for a project.
 * Uses (project_id, purl) composite key for deduplication.
 */
export async function upsertSbomComponents(
  projectId: string,
  scanJobId: string,
  components: Omit<schema.NewSbomComponentRecord, 'id' | 'projectId' | 'scanJobId' | 'createdAt' | 'updatedAt'>[]
) {
  if (components.length === 0) return [];
  const results = [];
  for (const item of components) {
    const inserted = await db
      .insert(schema.sbomComponents)
      .values({
        ...item,
        projectId,
        scanJobId,
      })
      .onConflictDoUpdate({
        target: [schema.sbomComponents.projectId, schema.sbomComponents.purl],
        set: {
          scanJobId,
          version: item.version,
          license: item.license,
          licenseRisk: item.licenseRisk,
          isDirect: item.isDirect,
          dependencyPath: item.dependencyPath,
          rawComponent: item.rawComponent,
          updatedAt: sql`NOW()`,
        },
      })
      .returning();
    results.push(inserted[0]);
  }
  return results;
}

export async function getSystemSetting(key: string): Promise<string | null> {
  try {
    const row = await db.query.systemSettings.findFirst({
      where: eq(schema.systemSettings.key, key),
    });
    return row ? row.value : null;
  } catch {
    return null;
  }
}

export async function setSystemSetting(key: string, value: string): Promise<void> {
  try {
    await db
      .insert(schema.systemSettings)
      .values({ key, value, updatedAt: new Date() })
      .onConflictDoUpdate({
        target: schema.systemSettings.key,
        set: { value, updatedAt: new Date() },
      });
  } catch (err) {
    console.warn(`[DB] Failed to persist system setting "${key}":`, err);
  }
}

/**
 * Ensures the `users` table exists and seeds the initial super admin account
 * if no user accounts exist in the database.
 */
export async function ensureDefaultAdminUser(): Promise<void> {
  try {
    const check = await pool.query(`
      SELECT EXISTS (
        SELECT FROM information_schema.tables 
        WHERE table_schema = 'public' AND table_name = 'users'
      );
    `);

    if (!check.rows[0]?.exists) {
      await pool.query(`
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
    }

    const countRes = await pool.query('SELECT COUNT(*) FROM users');
    if (parseInt(countRes.rows[0]?.count || '0', 10) === 0) {
      const defaultAdminUsername = process.env.DEFAULT_ADMIN_USERNAME || 'admin';
      const defaultAdminEmail = process.env.DEFAULT_ADMIN_EMAIL || 'admin@aegisops.internal';
      const defaultAdminPassword = process.env.DEFAULT_ADMIN_PASSWORD || 'AegisOps_Admin_2026!';
      const initialHash = hashPassword(defaultAdminPassword);

      await pool.query(`
        INSERT INTO users (username, email, name, password_hash, role, must_change_password, is_active)
        VALUES ($1, $2, $3, $4, 'admin', TRUE, TRUE)
        ON CONFLICT (username) DO NOTHING
      `, [defaultAdminUsername, defaultAdminEmail, 'AegisOps Super Admin', initialHash]);

      console.log(`[DB] Seeded default super admin "${defaultAdminUsername}" (password change required on first login).`);
    }
  } catch (err) {
    console.error('[DB] Failed to ensure default admin user:', err);
  }
}

export * from './schema';
export * from './auth';
export * from './crypto';
export { schema };
