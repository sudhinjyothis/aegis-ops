import React from 'react';
import Link from 'next/link';
import { db, schema } from '@aegisops/db';
import { eq, desc } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { ProjectSettingsClient } from '@/components/projects/project-settings-client';
import { ArrowLeft } from 'lucide-react';

export const dynamic = 'force-dynamic';

export default async function ProjectDetailPage({ params }: { params: { id: string } }) {
  let project: any = null;

  try {
    project = await db.query.projects.findFirst({
      where: eq(schema.projects.id, params.id),
      with: {
        integrations: true,
        scanJobs: {
          limit: 10,
          orderBy: [desc(schema.scanJobs.createdAt)],
        },
        findings: {
          orderBy: [desc(schema.findings.severity)],
          limit: 20,
        },
      },
    });
  } catch (err) {
    console.error('Project query error:', err);
  }

  if (!project) {
    return (
      <div className="flex-1 flex flex-col min-h-screen bg-[#051424]">
        <Header
          title="Repository Settings"
          subtitle="Configure scanner integrations and policy enforcement gates"
        />
        <div className="p-16 max-w-xl w-full mx-auto text-center flex flex-col items-center justify-center gap-3">
          <ArrowLeft className="w-8 h-8 text-[#908fa0]" />
          <h2 className="font-sans text-[18px] font-bold text-[#d4e4fa]">
            Repository Not Found
          </h2>
          <p className="font-mono text-[12px] text-[#908fa0]">
            The repository &ldquo;{params.id}&rdquo; was not found in the database.
          </p>
          <Link
            href="/projects"
            className="mt-3 px-4 py-2 rounded-lg bg-[#8083ff] text-[#0d0096] font-sans text-[12px] font-bold hover:bg-[#494bd6] hover:text-white transition-colors"
          >
            Back to Repositories
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="flex-1 flex flex-col min-h-screen bg-[#051424]">
      <Header
        title={project.name}
        subtitle="Scanner Integrations & Gating Rules — Policy Engine v1.8"
      />

      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <ProjectSettingsClient
          project={project}
          initialIntegrations={project.integrations || []}
        />
      </div>
    </div>
  );
}
