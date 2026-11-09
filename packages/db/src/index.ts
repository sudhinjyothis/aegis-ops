import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema';
import { eq, and, sql } from 'drizzle-orm';
import type { NewFinding } from './schema/findings';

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

export * from './schema';
export { schema };
