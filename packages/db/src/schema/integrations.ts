import { pgTable, text, boolean, jsonb, timestamp, uuid, uniqueIndex } from 'drizzle-orm/pg-core';
import { relations } from 'drizzle-orm';
import { projects } from './projects';

export const SUPPORTED_TOOLS = ['gitleaks', 'trivy', 'opengrep', 'checkov', 'container', 'nuclei'] as const;
export type SupportedTool = typeof SUPPORTED_TOOLS[number];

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
    config: jsonb('config').$type<Record<string, unknown>>().default({}).notNull(),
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
