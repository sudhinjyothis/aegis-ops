import { pgTable, text, integer, jsonb, timestamp, uuid, index } from 'drizzle-orm/pg-core';
import { relations } from 'drizzle-orm';
import { projects } from './projects';
import { findings } from './findings';
import type { SupportedTool } from './integrations';

export const SCAN_JOB_STATUSES = ['queued', 'running', 'completed', 'failed', 'cancelled'] as const;
export type ScanJobStatus = typeof SCAN_JOB_STATUSES[number];

export const scanJobs = pgTable(
  'scan_jobs',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    toolId: text('tool_id').$type<SupportedTool>().notNull(),
    status: text('status').$type<ScanJobStatus>().notNull().default('queued'),
    trigger: text('trigger').notNull().default('manual'), // manual | webhook_push | webhook_pr | schedule
    commitSha: text('commit_sha'),
    branch: text('branch'),
    startedAt: timestamp('started_at', { withTimezone: true }),
    completedAt: timestamp('completed_at', { withTimezone: true }),
    durationMs: integer('duration_ms'),
    findingsCount: integer('findings_count').default(0).notNull(),
    rawReport: jsonb('raw_report').$type<Record<string, unknown> | null>(),
    errorMessage: text('error_message'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => ({
    projectIdx: index('scan_jobs_project_idx').on(table.projectId),
    statusIdx: index('scan_jobs_status_idx').on(table.status),
    toolIdx: index('scan_jobs_tool_idx').on(table.toolId),
  })
);

export const scanJobsRelations = relations(scanJobs, ({ one, many }) => ({
  project: one(projects, {
    fields: [scanJobs.projectId],
    references: [projects.id],
  }),
  findings: many(findings),
}));

export type ScanJob = typeof scanJobs.$inferSelect;
export type NewScanJob = typeof scanJobs.$inferInsert;
