import React from 'react';
import { db, schema } from '@aegisops/db';
import { count, eq, and, or, desc } from 'drizzle-orm';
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
  let lowFindings = 0;
  let openSecrets = 0;
  let liveFindings: any[] = [];
  let toolCoverage: Record<string, { enabledCount: number; totalCount: number }> = {
    gitleaks: { enabledCount: 0, totalCount: 0 },
    opengrep: { enabledCount: 0, totalCount: 0 },
    trivy: { enabledCount: 0, totalCount: 0 },
    checkov: { enabledCount: 0, totalCount: 0 },
    container: { enabledCount: 0, totalCount: 0 },
    nuclei: { enabledCount: 0, totalCount: 0 },
  };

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

    const lowRes = await db
      .select({ value: count() })
      .from(schema.findings)
      .where(
        and(
          or(eq(schema.findings.severity, 'LOW'), eq(schema.findings.severity, 'INFO')),
          eq(schema.findings.status, 'OPEN')
        )
      );
    lowFindings = lowRes[0]?.value || 0;

    const secretRes = await db
      .select({ value: count() })
      .from(schema.findings)
      .where(and(eq(schema.findings.toolId, 'gitleaks'), eq(schema.findings.status, 'OPEN')));
    openSecrets = secretRes[0]?.value || 0;

    toolCoverage = {
      gitleaks: { enabledCount: 0, totalCount: totalProjects },
      opengrep: { enabledCount: 0, totalCount: totalProjects },
      trivy: { enabledCount: 0, totalCount: totalProjects },
      checkov: { enabledCount: 0, totalCount: totalProjects },
      container: { enabledCount: 0, totalCount: totalProjects },
      nuclei: { enabledCount: 0, totalCount: totalProjects },
    };

    const toolIntegrations = await db
      .select({
        toolId: schema.projectIntegrations.toolId,
        enabled: schema.projectIntegrations.enabled,
      })
      .from(schema.projectIntegrations);

    toolIntegrations.forEach((item) => {
      if (toolCoverage[item.toolId] && item.enabled) {
        toolCoverage[item.toolId].enabledCount++;
      }
    });

    // Fetch up to 100 live findings with associated project details
    const rawFindings = await db.query.findings.findMany({
      orderBy: [desc(schema.findings.firstSeenAt)],
      limit: 100,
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
      firstSeenAt: f.firstSeenAt instanceof Date ? f.firstSeenAt.toISOString() : (f.firstSeenAt ? String(f.firstSeenAt) : ''),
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
    lowFindings,
    openSecrets,
    liveFindings,
    toolCoverage,
  };

  return (
    <div className="flex-1 flex flex-col min-w-0 bg-[#051424]">
      {/* Executive Top Command Header */}
      <Header criticalCount={criticalFindings} />

      {/* Main Executive Content View */}
      <div className="p-6 max-w-[1680px] w-full mx-auto">
        <ExecutiveDashboard data={dashboardData} />
      </div>
    </div>
  );
}
