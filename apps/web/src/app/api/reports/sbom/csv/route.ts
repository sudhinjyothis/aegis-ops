import { NextRequest, NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { eq, and, desc } from 'drizzle-orm';

export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  try {
    const { searchParams } = new URL(req.url);
    const projectId = searchParams.get('projectId') || 'all';
    const ecosystemFilter = searchParams.get('ecosystem') || 'ALL';
    const licenseRiskFilter = searchParams.get('licenseRisk') || 'ALL';

    // 1. Fetch Project & Latest Job info
    let project: any = null;
    let latestJob: any = null;

    if (projectId !== 'all') {
      project = await db.query.projects.findFirst({
        where: eq(schema.projects.id, projectId),
      });
      latestJob = await db.query.scanJobs.findFirst({
        where: eq(schema.scanJobs.projectId, projectId),
        orderBy: [desc(schema.scanJobs.createdAt)],
      });
    }

    // 2. Fetch SBOM components
    const conditions = [];
    if (projectId !== 'all') {
      conditions.push(eq(schema.sbomComponents.projectId, projectId));
    }
    if (ecosystemFilter !== 'ALL') {
      conditions.push(eq(schema.sbomComponents.ecosystem, ecosystemFilter));
    }
    if (licenseRiskFilter !== 'ALL') {
      conditions.push(eq(schema.sbomComponents.licenseRisk, licenseRiskFilter));
    }

    const components = await db.query.sbomComponents.findMany({
      where: conditions.length > 0 ? and(...conditions) : undefined,
      orderBy: [desc(schema.sbomComponents.createdAt)],
      with: {
        project: true,
      },
      limit: 10000,
    });

    // 3. Fetch vulnerability findings to map CVE counts per component
    const findingConditions = [];
    if (projectId !== 'all') {
      findingConditions.push(eq(schema.findings.projectId, projectId));
    }
    const rawFindings = await db.query.findings.findMany({
      where: findingConditions.length > 0 ? and(...findingConditions) : undefined,
      columns: {
        id: true,
        toolId: true,
        title: true,
        filePath: true,
        ruleName: true,
        cveId: true,
        severity: true,
      },
      limit: 10000,
    });

    // Map component name -> finding counts & severities
    const cveMap = new Map<string, { total: number; highestSev: string }>();
    for (const f of rawFindings) {
      if (f.toolId === 'trivy' || f.toolId === 'container') {
        const titleMatch = f.title?.match(/in\s+([a-zA-Z0-9_\-./@]+)/i);
        const pkg = titleMatch ? titleMatch[1].toLowerCase() : f.filePath?.split('/').pop()?.toLowerCase();
        if (pkg) {
          const current = cveMap.get(pkg) || { total: 0, highestSev: f.severity };
          current.total++;
          cveMap.set(pkg, current);
        }
      }
    }

    // 4. Build CSV Rows
    const csvHeaders = [
      'Component Name',
      'Version',
      'Ecosystem',
      'Package URL (PURL)',
      'Component Type',
      'Dependency Scope',
      'SPDX License',
      'License Compliance Risk',
      'Associated Vulnerabilities (CVEs)',
      'Project / Repository Name',
      'Repository URL',
      'Branch',
      'Commit SHA',
      'Cataloged Timestamp',
    ];

    const escapeCsv = (val: string | number | null | undefined): string => {
      if (val === null || val === undefined) return '""';
      const str = String(val);
      if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes('\r')) {
        return `"${str.replace(/"/g, '""')}"`;
      }
      return `"${str}"`;
    };

    const rows = components.map((c) => {
      const projName = c.project?.name || project?.name || 'All Repositories';
      const repoUrl = c.project?.repoUrl || project?.repoUrl || '';
      const branch = latestJob?.branch || c.project?.defaultBranch || project?.defaultBranch || 'main';
      const commitSha = latestJob?.commitSha || 'HEAD';
      const cveInfo = cveMap.get(c.name.toLowerCase());
      const cveDisplay = cveInfo ? `${cveInfo.total} (${cveInfo.highestSev})` : '0';

      return [
        escapeCsv(c.name),
        escapeCsv(c.version),
        escapeCsv(c.ecosystem),
        escapeCsv(c.purl),
        escapeCsv(c.type || 'Library'),
        escapeCsv(c.isDirect ? 'Direct' : 'Transitive'),
        escapeCsv(c.license || 'Unknown'),
        escapeCsv(c.licenseRisk || 'unknown'),
        escapeCsv(cveDisplay),
        escapeCsv(projName),
        escapeCsv(repoUrl),
        escapeCsv(branch),
        escapeCsv(commitSha),
        escapeCsv(c.createdAt ? new Date(c.createdAt).toISOString() : ''),
      ].join(',');
    });

    const csvContent = '\uFEFF' + [csvHeaders.join(','), ...rows].join('\r\n');
    const projectNameClean = (project?.name || 'consolidated-portfolio').replace(/[^a-zA-Z0-9_-]/g, '_');
    const dateStr = new Date().toISOString().slice(0, 10);
    const filename = `aegisops-sbom-${projectNameClean}-${dateStr}.csv`;

    return new NextResponse(csvContent, {
      status: 200,
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="${filename}"`,
        'Cache-Control': 'no-store, max-age=0',
      },
    });
  } catch (err: any) {
    console.error('Error generating SBOM CSV report:', err);
    return NextResponse.json({ error: 'Failed to generate SBOM CSV report' }, { status: 500 });
  }
}

