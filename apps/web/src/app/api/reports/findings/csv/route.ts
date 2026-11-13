import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { eq, and, inArray, desc, gte } from 'drizzle-orm';
import type { SeverityLevel, FindingStatus, SupportedTool } from '@aegisops/db';
import { resolveFindingCwe } from '@/lib/cwe';

export const dynamic = 'force-dynamic';

function escapeCsv(val: unknown): string {
  if (val === null || val === undefined) return '';
  const str = String(val);
  if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes('\r')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

const MODULE_TO_TOOLS: Record<string, SupportedTool[]> = {
  sast: ['opengrep'],
  sca: ['trivy'],
  secrets: ['gitleaks'],
  container: ['container'],
  dast: ['nuclei'],
  checkov: ['checkov'],
  iac: ['checkov'],
};

const TOOL_DOMAIN_LABELS: Record<string, { domain: string; engine: string }> = {
  opengrep: { domain: 'SAST (Static Code)', engine: 'Opengrep OSS' },
  trivy: { domain: 'SCA (Dependencies)', engine: 'Trivy FS' },
  gitleaks: { domain: 'Secrets Detection', engine: 'Gitleaks' },
  container: { domain: 'Container Image Scan', engine: 'Trivy Image' },
  nuclei: { domain: 'DAST (Live Target)', engine: 'Nuclei' },
  checkov: { domain: 'IaC Policy', engine: 'Checkov' },
};

export async function GET(request: Request) {
  try {
    const { searchParams } = new URL(request.url);
    const projectId = searchParams.get('projectId');
    const modulesParam = searchParams.get('modules');
    const minSeverity = (searchParams.get('minSeverity') || 'ALL').toUpperCase();
    const statusParam = (searchParams.get('status') || 'OPEN').toUpperCase();

    // Determine tool filter from opted-in modules
    let allowedTools: SupportedTool[] = [];
    if (modulesParam && modulesParam.trim() !== '') {
      const selectedModules = modulesParam.toLowerCase().split(',').map((m) => m.trim());
      for (const mod of selectedModules) {
        if (MODULE_TO_TOOLS[mod]) {
          allowedTools.push(...MODULE_TO_TOOLS[mod]);
        } else if (schema.SUPPORTED_TOOLS.includes(mod as SupportedTool)) {
          allowedTools.push(mod as SupportedTool);
        }
      }
      // Deduplicate
      allowedTools = Array.from(new Set(allowedTools));
    }

    const conditions = [];

    if (projectId && projectId !== 'all') {
      conditions.push(eq(schema.findings.projectId, projectId));
    }

    if (allowedTools.length > 0) {
      conditions.push(inArray(schema.findings.toolId, allowedTools));
    }

    if (statusParam && statusParam !== 'ALL') {
      conditions.push(eq(schema.findings.status, statusParam as FindingStatus));
    }

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    const rawFindings = await db.query.findings.findMany({
      where: whereClause,
      orderBy: [desc(schema.findings.firstSeenAt)],
      with: {
        project: true,
      },
      limit: 10000,
    });

    // Filter by min severity in memory
    const minRank = SEVERITY_RANK[minSeverity] || 0;
    const filteredFindings = minRank > 0
      ? rawFindings.filter((f) => (SEVERITY_RANK[f.severity.toUpperCase()] || 0) >= minRank)
      : rawFindings;

    const headers = [
      'Finding ID',
      'Project Name',
      'Repository URL',
      'Branch / Default Branch',
      'Security Domain',
      'Tool Engine',
      'Severity',
      'Rule / Advisory ID',
      'Rule Name',
      'CWE / CVE ID',
      'CVSS Score',
      'EPSS Percentile',
      'EPSS Score',
      'File / Resource Path',
      'Start Line',
      'End Line',
      'Finding Title',
      'Description / Remediation',
      'Triage Status',
      'First Seen (UTC)',
      'Last Seen (UTC)',
    ];

    const rows: string[] = [headers.join(',')];

    for (const f of filteredFindings) {
      const domainInfo = TOOL_DOMAIN_LABELS[f.toolId] || { domain: f.toolId, engine: f.toolId };
      const epssPct = f.epssScore ? `${(Number(f.epssScore) * 100).toFixed(1)}%` : '';

      const row = [
        escapeCsv(f.id),
        escapeCsv(f.project?.name || 'Unknown Project'),
        escapeCsv(f.project?.repoUrl || ''),
        escapeCsv(f.project?.defaultBranch || 'main'),
        escapeCsv(domainInfo.domain),
        escapeCsv(domainInfo.engine),
        escapeCsv(f.severity),
        escapeCsv(f.ruleId),
        escapeCsv(f.ruleName || ''),
        escapeCsv(f.cveId || (f.toolId === 'opengrep' ? resolveFindingCwe(f).cweId : '')),
        escapeCsv(f.cvssScore !== null ? String(f.cvssScore) : ''),
        escapeCsv(epssPct),
        escapeCsv(f.epssScore !== null ? String(f.epssScore) : ''),
        escapeCsv(f.filePath),
        escapeCsv(f.startLine !== null ? String(f.startLine) : ''),
        escapeCsv(f.endLine !== null ? String(f.endLine) : ''),
        escapeCsv(f.title),
        escapeCsv(f.description || ''),
        escapeCsv(f.status),
        escapeCsv(f.firstSeenAt ? new Date(f.firstSeenAt).toISOString() : ''),
        escapeCsv(f.lastSeenAt ? new Date(f.lastSeenAt).toISOString() : ''),
      ];

      rows.push(row.join(','));
    }

    // Prepend UTF-8 BOM for Excel / spreadsheet compatibility
    const csvContent = '\uFEFF' + rows.join('\r\n');

    const projectName = filteredFindings[0]?.project?.name?.replace(/[^a-zA-Z0-9_-]/g, '_') || 'all-projects';
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const filename = `aegisops-findings-${projectName}-${timestamp}.csv`;

    return new NextResponse(csvContent, {
      status: 200,
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="${filename}"`,
        'Cache-Control': 'no-store, no-cache, must-revalidate',
      },
    });
  } catch (error: any) {
    console.error('Failed to export CSV report:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

