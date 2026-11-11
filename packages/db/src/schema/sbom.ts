import { pgTable, uuid, text, varchar, boolean, timestamp, jsonb, index, uniqueIndex } from 'drizzle-orm/pg-core';
import { relations } from 'drizzle-orm';
import { projects } from './projects';
import { scanJobs } from './scan-jobs';

export const sbomComponents = pgTable(
  'sbom_components',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    projectId: uuid('project_id')
      .notNull()
      .references(() => projects.id, { onDelete: 'cascade' }),
    scanJobId: uuid('scan_job_id').references(() => scanJobs.id, { onDelete: 'set null' }),
    name: varchar('name', { length: 255 }).notNull(),
    version: varchar('version', { length: 100 }).notNull(),
    ecosystem: varchar('ecosystem', { length: 50 }).notNull(), // npm, pypi, go, cargo, mvn, deb, etc.
    purl: text('purl').notNull(),
    type: varchar('type', { length: 50 }).default('Library').notNull(), // Library, Framework, Container Base
    dependencyPath: text('dependency_path'),
    isDirect: boolean('is_direct').default(false).notNull(),
    license: varchar('license', { length: 255 }).default('Unknown').notNull(),
    licenseRisk: varchar('license_risk', { length: 30 }).default('unknown').notNull(), // permissive, copyleft, unknown
    rawComponent: jsonb('raw_component'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => ({
    projectPurlIdx: uniqueIndex('sbom_comp_proj_purl_idx').on(table.projectId, table.purl),
    projectIdx: index('sbom_comp_project_idx').on(table.projectId),
    ecosystemIdx: index('sbom_comp_ecosystem_idx').on(table.ecosystem),
    nameIdx: index('sbom_comp_name_idx').on(table.name),
  })
);

export const sbomComponentsRelations = relations(sbomComponents, ({ one }) => ({
  project: one(projects, {
    fields: [sbomComponents.projectId],
    references: [projects.id],
  }),
  scanJob: one(scanJobs, {
    fields: [sbomComponents.scanJobId],
    references: [scanJobs.id],
  }),
}));

export type SbomComponentRecord = typeof sbomComponents.$inferSelect;
export type NewSbomComponentRecord = typeof sbomComponents.$inferInsert;

