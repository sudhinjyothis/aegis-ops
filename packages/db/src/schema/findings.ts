import { pgTable, text, integer, jsonb, timestamp, uuid, uniqueIndex, index } from 'drizzle-orm/pg-core';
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
  })
);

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
