import { pgTable, text, integer, jsonb, timestamp, uuid, index } from 'drizzle-orm/pg-core';
import { relations } from 'drizzle-orm';
import { projects } from './projects';

export const DAST_TARGET_ENVIRONMENTS = ['production', 'staging', 'development', 'internal'] as const;
export type DastTargetEnvironment = (typeof DAST_TARGET_ENVIRONMENTS)[number];

export const DAST_PROFILES = ['web_app', 'api', 'full', 'cve', 'misconfig', 'quick', 'owasp'] as const;
export type DastProfile = (typeof DAST_PROFILES)[number];

export const dastTargets = pgTable(
  'dast_targets',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    projectId: uuid('project_id').references(() => projects.id, { onDelete: 'set null' }),
    name: text('name').notNull(),
    targetUrl: text('target_url').notNull(),
    environment: text('environment').$type<DastTargetEnvironment>().notNull().default('staging'),
    profile: text('profile').$type<DastProfile>().notNull().default('web_app'),
    rateLimit: integer('rate_limit').notNull().default(100),
    authHeader: text('auth_header'),
    cookie: text('cookie'),
    customHeaders: jsonb('custom_headers').$type<Record<string, string>>(),
    allowedDomains: text('allowed_domains'),
    scanProfile: text('scan_profile').$type<'fast' | 'full-crawl'>().notNull().default('fast'),
    crawlDepth: integer('crawl_depth').notNull().default(3),
    excludeRegex: text('exclude_regex').notNull().default('logout|signout|destroy'),
    authType: text('auth_type').$type<'none' | 'bearertoken' | 'cookie' | 'header' | 'basicauth' | 'dynamic'>().notNull().default('none'),
    encryptedAuthPayload: text('encrypted_auth_payload'),
    status: text('status').notNull().default('idle'), // idle | scanning | passed | vulnerable | failed
    lastScanAt: timestamp('last_scan_at', { withTimezone: true }),
    lastFindingsCount: integer('last_findings_count').default(0).notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => ({
    urlIdx: index('dast_targets_url_idx').on(table.targetUrl),
    statusIdx: index('dast_targets_status_idx').on(table.status),
  })
);

export const dastScans = pgTable(
  'dast_scans',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    targetId: uuid('target_id')
      .notNull()
      .references(() => dastTargets.id, { onDelete: 'cascade' }),
    projectId: uuid('project_id').references(() => projects.id, { onDelete: 'set null' }),
    targetUrl: text('target_url').notNull(),
    profile: text('profile').$type<DastProfile>().notNull().default('web_app'),
    scanProfile: text('scan_profile').$type<'fast' | 'full-crawl'>().notNull().default('fast'),
    authType: text('auth_type').$type<'none' | 'bearertoken' | 'cookie' | 'header' | 'basicauth' | 'dynamic'>().notNull().default('none'),
    rateLimit: integer('rate_limit').notNull().default(100),
    status: text('status').notNull().default('queued'), // queued | running | completed | failed | cancelled
    startedAt: timestamp('started_at', { withTimezone: true }),
    completedAt: timestamp('completed_at', { withTimezone: true }),
    durationMs: integer('duration_ms'),
    findingsCount: integer('findings_count').default(0).notNull(),
    criticalCount: integer('critical_count').default(0).notNull(),
    highCount: integer('high_count').default(0).notNull(),
    mediumCount: integer('medium_count').default(0).notNull(),
    lowCount: integer('low_count').default(0).notNull(),
    rawFindings: jsonb('raw_findings').$type<Array<Record<string, unknown>>>(),
    crawledUrls: jsonb('crawled_urls').$type<string[]>(),
    logs: text('logs'),
    errorMessage: text('error_message'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => ({
    targetIdx: index('dast_scans_target_idx').on(table.targetId),
    statusIdx: index('dast_scans_status_idx').on(table.status),
  })
);

export const dastTargetsRelations = relations(dastTargets, ({ one, many }) => ({
  project: one(projects, {
    fields: [dastTargets.projectId],
    references: [projects.id],
  }),
  scans: many(dastScans),
}));

export const dastScansRelations = relations(dastScans, ({ one }) => ({
  target: one(dastTargets, {
    fields: [dastScans.targetId],
    references: [dastTargets.id],
  }),
  project: one(projects, {
    fields: [dastScans.projectId],
    references: [projects.id],
  }),
}));

export type DastTarget = typeof dastTargets.$inferSelect;
export type NewDastTarget = typeof dastTargets.$inferInsert;
export type DastScan = typeof dastScans.$inferSelect;
export type NewDastScan = typeof dastScans.$inferInsert;

