import React from 'react';
import { db, schema } from '@aegisops/db';
import { count, eq, and, desc } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { ExecutiveDashboard } from '@/components/dashboard/executive-dashboard';

export const dynamic = 'force-dynamic';

export default async function DashboardPage() {
  // Query live metrics from database with safe fallback handling
  let totalProjects = 0;
  let totalFindings = 0;
  let criticalFindings = 0;
  let highFindings = 0;
  let mediumFindings = 0;
  let openSecrets = 0;
  let liveFindings: any[] = [];

  try {
    const projectCountRes = await db.select({ value: count() }).from(schema.projects);
    totalProjects = projectCountRes[0]?.value || 0;

    const findingsCountRes = await db.select({ value: count() }).from(schema.findings);
    totalFindings = findingsCountRes[0]?.value || 0;

    const criticalRes = await db
      .select({ value: count() })
      .from(schema.findings)
      .where(and(eq(schema.findings.severity, 'CRITICAL'), eq(schema.findings.status, 'OPEN')));
    criticalFindings = criticalRes[0]?.value || 0;

    const highRes = await db
      .select({ value: count() })
      .from(schema.findings)
      .where(and(eq(schema.findings.severity, 'HIGH'), eq(schema.findings.status, 'OPEN')));
    highFindings = highRes[0]?.value || 0;

    const mediumRes = await db
      .select({ value: count() })
      .from(schema.findings)
      .where(and(eq(schema.findings.severity, 'MEDIUM'), eq(schema.findings.status, 'OPEN')));
    mediumFindings = mediumRes[0]?.value || 0;

    const secretRes = await db
      .select({ value: count() })
      .from(schema.findings)
      .where(and(eq(schema.findings.toolId, 'gitleaks'), eq(schema.findings.status, 'OPEN')));
    openSecrets = secretRes[0]?.value || 0;

    // Fetch up to 10 live findings with associated project details
    const rawFindings = await db.query.findings.findMany({
      orderBy: [desc(schema.findings.firstSeenAt)],
      limit: 10,
      with: {
        project: true,
      },
    });

    liveFindings = rawFindings.map((f: any) => ({
      id: f.id,
      ruleId: f.ruleId,
      title: f.title,
      severity: f.severity,
      toolId: f.toolId,
      filePath: f.filePath,
      firstSeenAt: f.firstSeenAt,
      projectId: f.projectId,
      projectName: f.project?.name || 'monitored-repo',
    }));
  } catch (dbErr) {
    console.warn('Database query fallback (e.g. initial start before migration):', dbErr);
  }

  const dashboardData = {
    totalProjects,
    totalFindings,
    criticalFindings,
    highFindings,
    mediumFindings,
    openSecrets,
    liveFindings,
  };

  return (
    <div className="flex-1 flex flex-col min-w-0 bg-[#051424]">
      {/* Executive Top Command Header */}
      <Header criticalCount={criticalFindings || 3} />

      {/* Main Executive Content View */}
      <div className="p-6 max-w-[1680px] w-full mx-auto">
        <ExecutiveDashboard data={dashboardData} />
      </div>
    </div>
  );
}
