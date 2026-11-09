import React from 'react';
import Link from 'next/link';
import { db, schema } from '@aegisops/db';
import { eq, desc } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { ProjectSettingsClient } from '@/components/projects/project-settings-client';
import { ProjectScanButton } from '@/components/projects/project-scan-button';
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

  // Graceful fallback for UI demonstration if requested project not in DB
  const resolvedProject = project || {
    id: params.id,
    name: params.id === 'demo' ? 'org/payment-gateway-api' : params.id,
    repoUrl: 'https://github.com/acme-corp/payment-gateway-api',
    defaultBranch: 'main',
    description: 'DevSecOps Monitored Repository',
    integrations: [
      { id: 'int-1', toolId: 'gitleaks', enabled: true, config: {} },
      { id: 'int-2', toolId: 'trivy', enabled: true, config: {} },
      { id: 'int-3', toolId: 'opengrep', enabled: false, config: {} },
      { id: 'int-4', toolId: 'checkov', enabled: false, config: {} },
      { id: 'int-5', toolId: 'container', enabled: false, config: {} },
      { id: 'int-6', toolId: 'nuclei', enabled: false, config: {} },
    ],
  };

  return (
    <div className="flex-1 flex flex-col min-h-screen bg-[#051424]">
      <Header
        title={resolvedProject.name}
        subtitle="Scanner Integrations & Gating Rules — Policy Engine v1.8"
        actions={
          <div className="flex items-center gap-3">
            <Link
              href="/projects"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#c7c4d7] hover:text-[#d4e4fa] rounded-lg text-xs font-mono transition"
            >
              <ArrowLeft className="w-3.5 h-3.5" /> Back to Repositories
            </Link>
            <ProjectScanButton projectId={resolvedProject.id} />
          </div>
        }
      />

      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <ProjectSettingsClient
          project={resolvedProject}
          initialIntegrations={resolvedProject.integrations}
        />
      </div>
    </div>
  );
}
