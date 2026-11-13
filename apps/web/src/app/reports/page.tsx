import React from 'react';
import { db, schema } from '@aegisops/db';
import { desc } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { ReportsDashboardClient } from '@/components/reports/reports-dashboard-client';

export const dynamic = 'force-dynamic';

export default async function ReportsPage() {
  let serializedProjects: any[] = [];
  let serializedMetrics: any[] = [];
  let serializedSbomMetrics: any[] = [];

  try {
    const [rawProjects, rawFindings, rawSbom] = await Promise.all([
      db.query.projects.findMany({
        orderBy: [desc(schema.projects.updatedAt)],
      }),
      db.query.findings.findMany({
        columns: {
          id: true,
          projectId: true,
          toolId: true,
          severity: true,
          status: true,
          epssScore: true,
        },
        limit: 10000,
      }),
      db.query.sbomComponents.findMany({
        columns: {
          id: true,
          projectId: true,
          ecosystem: true,
          isDirect: true,
          license: true,
          licenseRisk: true,
        },
        limit: 10000,
      }),
    ]);

    serializedProjects = rawProjects.map((p) => ({
      id: p.id,
      name: p.name,
      repoUrl: p.repoUrl,
      defaultBranch: p.defaultBranch,
      description: p.description,
    }));

    serializedMetrics = rawFindings.map((f) => ({
      projectId: f.projectId,
      toolId: f.toolId,
      severity: f.severity,
      status: f.status,
      epssScore: f.epssScore ? String(f.epssScore) : null,
    }));

    serializedSbomMetrics = rawSbom.map((c) => ({
      id: c.id,
      projectId: c.projectId,
      ecosystem: c.ecosystem,
      isDirect: c.isDirect,
      license: c.license,
      licenseRisk: c.licenseRisk,
    }));
  } catch (err) {
    console.error('Failed to load reports page data:', err);
  }

  return (
    <div className="flex-1 flex flex-col">
      <Header
        title="Security Reports & Deliverables"
        subtitle="Generate customized audit-ready PDF assessments and downloadable CSV datasets across opted-in scanners and SBOM manifests"
      />
      <div className="p-6 w-full max-w-[1600px] mx-auto">
        <ReportsDashboardClient
          projects={serializedProjects}
          findingsMetrics={serializedMetrics}
          sbomMetrics={serializedSbomMetrics}
        />
      </div>
    </div>
  );
}
