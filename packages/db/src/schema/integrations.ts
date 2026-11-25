import { pgTable, text, boolean, jsonb, timestamp, uuid, uniqueIndex } from 'drizzle-orm/pg-core';
import { relations } from 'drizzle-orm';
import { projects } from './projects';

export const SUPPORTED_TOOLS = ['gitleaks', 'trivy', 'opengrep', 'checkov', 'container', 'nuclei'] as const;
export type SupportedTool = typeof SUPPORTED_TOOLS[number];

export type DastAuthType = 'none' | 'bearertoken' | 'cookie' | 'header' | 'basicauth' | 'dynamic';
export type DastScanProfile = 'fast' | 'full-crawl';

export interface DastAuthConfig {
  token?: string;
  cookies?: Array<{ key: string; value: string }>;
  headers?: Array<{ key: string; value: string }>;
  username?: string;
  password?: string;
  templateType?: string;
  dynamicTemplateYaml?: string;
  variables?: Record<string, string>;
}

export interface DastIntegrationConfig {
  targetUrl?: string;
  allowedDomains?: string[];
  scanProfile?: DastScanProfile;
  crawlDepth?: number;
  excludeRegex?: string;
  authType?: DastAuthType;
  encryptedAuthPayload?: string | null;
  hasStoredAuth?: boolean;
}

export type IntegrationConfig = Record<string, unknown> | DastIntegrationConfig;

export const projectIntegrations = pgTable(
  'project_integrations',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    toolId: text('tool_id').$type<SupportedTool>().notNull(),
    // Strictly disabled by default — user explicitly opts in per tool via UI
    enabled: boolean('enabled').notNull().default(false),
    // Tool-specific custom configs (e.g. baseline path, target URL for nuclei, flags)
    config: jsonb('config').$type<IntegrationConfig>().default({}).notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => ({
    projectToolIdx: uniqueIndex('project_integrations_project_tool_idx').on(table.projectId, table.toolId),
  })
);

export const projectIntegrationsRelations = relations(projectIntegrations, ({ one }) => ({
  project: one(projects, {
    fields: [projectIntegrations.projectId],
    references: [projects.id],
  }),
}));

export type ProjectIntegration = typeof projectIntegrations.$inferSelect;
export type NewProjectIntegration = typeof projectIntegrations.$inferInsert;
