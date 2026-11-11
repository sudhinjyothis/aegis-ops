import React from 'react';
import { db, schema } from '@aegisops/db';
import { desc } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { ProjectListClient } from '@/components/projects/project-list-client';

export const dynamic = 'force-dynamic';

export default async function ProjectsPage() {
  let projects: any[] = [];
  try {
    projects = await db.query.projects.findMany({
      orderBy: [desc(schema.projects.createdAt)],
      with: {
        integrations: true,
        scanJobs: {
          limit: 10,
          orderBy: [desc(schema.scanJobs.createdAt)],
        },
        findings: true,
      },
    });
  } catch (err) {
    console.error('Projects page fetch error:', err);
  }

  const totalCriticals = projects.reduce(
    (acc, p) =>
      acc +
      (p.findings?.filter((f: any) => f.severity === 'CRITICAL' && f.status === 'OPEN').length ||
        0),
    0
  );

  return (
    <div className="flex-1 flex flex-col">
      <Header
        title="Projects & Repositories"
        subtitle="Manage DevSecOps repositories, scanner integrations, and scan triggers"
        criticalCount={totalCriticals}
      />
      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <ProjectListClient initialProjects={projects as any} />
      </div>
    </div>
  );
}
