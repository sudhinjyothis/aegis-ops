import React from 'react';
import { db, schema } from '@aegisops/db';
import { desc } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import {
  ScanJobsMasterClient,
  ScanJobItem,
  ProjectItem,
} from '@/components/jobs/scan-jobs-master-client';

export const dynamic = 'force-dynamic';

export default async function ScanJobsPage() {
  let serializedJobs: ScanJobItem[] = [];
  let serializedProjects: ProjectItem[] = [];

  try {
    const [rawJobs, rawProjects] = await Promise.all([
      db.query.scanJobs.findMany({
        orderBy: [desc(schema.scanJobs.createdAt)],
        with: {
          project: true,
        },
      }),
      db.query.projects.findMany({
        orderBy: [desc(schema.projects.updatedAt)],
      }),
    ]);

    serializedProjects = rawProjects.map((p) => ({
      id: p.id,
      name: p.name,
      repoUrl: p.repoUrl,
      defaultBranch: p.defaultBranch,
    }));

    serializedJobs = rawJobs.map((j: any) => ({
      id: j.id,
      projectId: j.projectId,
      toolId: j.toolId,
      status: j.status,
      trigger: j.trigger,
      commitSha: j.commitSha,
      branch: j.branch,
      startedAt: j.startedAt instanceof Date ? j.startedAt.toISOString() : (j.startedAt ? String(j.startedAt) : null),
      completedAt: j.completedAt instanceof Date ? j.completedAt.toISOString() : (j.completedAt ? String(j.completedAt) : null),
      durationMs: j.durationMs,
      findingsCount: Number(j.findingsCount || 0),
      errorMessage: j.errorMessage,
      createdAt: j.createdAt instanceof Date ? j.createdAt.toISOString() : (j.createdAt ? String(j.createdAt) : ''),
      updatedAt: j.updatedAt instanceof Date ? j.updatedAt.toISOString() : (j.updatedAt ? String(j.updatedAt) : ''),
      project: j.project ? {
        id: j.project.id,
        name: j.project.name,
        repoUrl: j.project.repoUrl,
        defaultBranch: j.project.defaultBranch,
      } : null,
    }));
  } catch (err) {
    console.error('Scan jobs fetch error:', err);
  }

  return (
    <div className="flex-1 flex flex-col min-h-screen bg-[#051424]">
      <Header
        title="Scan Job History & Executions"
        subtitle="Auditable execution logs, pipeline diagnostics, and SARIF telemetry across all repositories"
      />
      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <ScanJobsMasterClient
          initialJobs={serializedJobs}
          initialProjects={serializedProjects}
        />
      </div>
    </div>
  );
}
