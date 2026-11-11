import { pgTable, text, integer, jsonb, timestamp, uuid, uniqueIndex, index, numeric } from 'drizzle-orm/pg-core';
import { relations } from 'drizzle-orm';
import { projects } from './projects';
import { scanJobs } from './scan-jobs';
import type { SupportedTool } from './integrations';

export const SEVERITY_LEVELS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const;
export type SeverityLevel = typeof SEVERITY_LEVELS[number];

export const FINDING_STATUSES = ['OPEN', 'FIXED', 'FALSE_POSITIVE', 'ACCEPTED_RISK'] as const;
export type FindingStatus = typeof FINDING_STATUSES[number];

export const findings = pgTable(
  'findings',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    scanJobId: uuid('scan_job_id').references(() => scanJobs.id, { onDelete: 'set null' }),
    toolId: text('tool_id').$type<SupportedTool>().notNull(),
    ruleId: text('rule_id').notNull(),
    ruleName: text('rule_name'),
    severity: text('severity').$type<SeverityLevel>().notNull().default('MEDIUM'),
    title: text('title').notNull(),
    description: text('description'),
    filePath: text('file_path').notNull(),
    startLine: integer('start_line'),
    endLine: integer('end_line'),
    startColumn: integer('start_column'),
    endColumn: integer('end_column'),
    snippet: text('snippet'),
    // Deterministic SARIF fingerprint for deduplication across scans
    fingerprint: text('fingerprint').notNull(),
    status: text('status').$type<FindingStatus>().notNull().default('OPEN'),
    triageNotes: text('triage_notes'),
    triagedBy: text('triaged_by'),
    triagedAt: timestamp('triaged_at', { withTimezone: true }),
    rawSarif: jsonb('raw_sarif').$type<Record<string, unknown>>(),

    // Threat & Vulnerability Intelligence (FIRST.org EPSS & NVD/OSV CVSS)
    cveId: text('cve_id'),
    cvssScore: numeric('cvss_score', { precision: 3, scale: 1 }),
    cvssVector: text('cvss_vector'),
    epssScore: numeric('epss_score', { precision: 6, scale: 5 }),
    epssPercentile: numeric('epss_percentile', { precision: 6, scale: 5 }),
    enrichedAt: timestamp('enriched_at', { withTimezone: true }),

    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).defaultNow().notNull(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).defaultNow().notNull(),
    resolvedAt: timestamp('resolved_at', { withTimezone: true }),
  },
  (table) => ({
    // SARIF Fingerprint Deduplication Index: Only 1 unique finding per (project, tool, fingerprint)
    projectToolFingerprintIdx: uniqueIndex('findings_project_tool_fingerprint_idx').on(
      table.projectId,
      table.toolId,
      table.fingerprint
    ),
    projectStatusIdx: index('findings_project_status_idx').on(table.projectId, table.status),
    severityIdx: index('findings_severity_idx').on(table.severity),
    toolIdx: index('findings_tool_idx').on(table.toolId),
    cveIdx: index('findings_cve_idx').on(table.cveId),
  })
);

/**
 * Global cache for external Vulnerability Intelligence (EPSS & CVSS)
 * Allows instant lookups across projects and avoids redundant external API calls.
 */
export const cveMetadataCache = pgTable('cve_metadata_cache', {
  cveId: text('cve_id').primaryKey(),
  cvssScore: numeric('cvss_score', { precision: 3, scale: 1 }),
  cvssVector: text('cvss_vector'),
  cvssSeverity: text('cvss_severity'),
  epssScore: numeric('epss_score', { precision: 6, scale: 5 }),
  epssPercentile: numeric('epss_percentile', { precision: 6, scale: 5 }),
  cweIds: text('cwe_ids').array(),
  description: text('description'),
  cachedAt: timestamp('cached_at', { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
});

export const findingsRelations = relations(findings, ({ one }) => ({
  project: one(projects, {
    fields: [findings.projectId],
    references: [projects.id],
  }),
  scanJob: one(scanJobs, {
    fields: [findings.scanJobId],
    references: [scanJobs.id],
  }),
}));

export type Finding = typeof findings.$inferSelect;
export type NewFinding = typeof findings.$inferInsert;
export type CveMetadataCache = typeof cveMetadataCache.$inferSelect;
export type NewCveMetadataCache = typeof cveMetadataCache.$inferInsert;
