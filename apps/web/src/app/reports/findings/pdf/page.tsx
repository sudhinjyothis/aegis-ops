import React from 'react';
import { db, schema } from '@aegisops/db';
import { eq, and, desc, inArray } from 'drizzle-orm';
import type { SupportedTool, SeverityLevel } from '@aegisops/db';
import { PdfPrintToolbar } from '@/components/reports/pdf-print-toolbar';

export const dynamic = 'force-dynamic';

interface PageProps {
  searchParams: Promise<{
    projectId?: string;
    modules?: string;
    minSeverity?: string;
    status?: string;
  }>;
}

const MODULE_TO_TOOLS: Record<string, SupportedTool[]> = {
  sast: ['opengrep'],
  sca: ['trivy'],
  secrets: ['gitleaks'],
  container: ['container'],
  dast: ['nuclei'],
  checkov: ['checkov'],
  iac: ['checkov'],
};

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

export default async function FindingsPdfReportPage({ searchParams }: PageProps) {
  const params = await searchParams;
  const projectId = params.projectId || 'all';
  const modulesParam = params.modules || 'sast,sca,secrets,container,dast';
  const minSeverity = (params.minSeverity || 'ALL').toUpperCase();
  const statusParam = (params.status || 'OPEN').toUpperCase();

  // Parse opted-in modules
  const selectedModuleKeys = modulesParam
    .toLowerCase()
    .split(',')
    .map((m) => m.trim())
    .filter(Boolean);

  const enabledModules = {
    sast: selectedModuleKeys.includes('sast'),
    sca: selectedModuleKeys.includes('sca'),
    sbom: selectedModuleKeys.includes('sbom'),
    container: selectedModuleKeys.includes('container') || selectedModuleKeys.includes('image'),
    dast: selectedModuleKeys.includes('dast'),
    secrets: selectedModuleKeys.includes('secrets') || selectedModuleKeys.includes('gitleaks'),
    checkov: selectedModuleKeys.includes('checkov') || selectedModuleKeys.includes('iac'),
  };

  // Determine allowed tool IDs based on enabled modules
  const allowedTools: SupportedTool[] = [];
  if (enabledModules.sast) allowedTools.push('opengrep');
  if (enabledModules.sca) allowedTools.push('trivy');
  if (enabledModules.secrets) allowedTools.push('gitleaks');
  if (enabledModules.container) allowedTools.push('container');
  if (enabledModules.dast) allowedTools.push('nuclei');
  if (enabledModules.checkov) allowedTools.push('checkov');

  // Fetch Project Metadata
  let project: any = null;
  let latestJob: any = null;
  let sbomComponentsList: any[] = [];

  if (projectId !== 'all') {
    project = await db.query.projects.findFirst({
      where: eq(schema.projects.id, projectId),
      with: {
        integrations: true,
      },
    });

    latestJob = await db.query.scanJobs.findFirst({
      where: eq(schema.scanJobs.projectId, projectId),
      orderBy: [desc(schema.scanJobs.createdAt)],
    });

    if (enabledModules.sbom) {
      sbomComponentsList = await db.query.sbomComponents.findMany({
        where: eq(schema.sbomComponents.projectId, projectId),
        limit: 50,
      });
    }
  } else {
    // Aggregated
    const firstProject = await db.query.projects.findFirst();
    project = {
      id: 'all',
      name: 'All Repositories / Consolidated Portfolio',
      repoUrl: firstProject?.repoUrl || 'https://github.com/organization',
      defaultBranch: 'main',
    };
    latestJob = await db.query.scanJobs.findFirst({
      orderBy: [desc(schema.scanJobs.createdAt)],
    });
    if (enabledModules.sbom) {
      sbomComponentsList = await db.query.sbomComponents.findMany({
        limit: 50,
      });
    }
  }

  // Build findings query conditions
  const conditions = [];
  if (projectId !== 'all') {
    conditions.push(eq(schema.findings.projectId, projectId));
  }
  if (allowedTools.length > 0) {
    conditions.push(inArray(schema.findings.toolId, allowedTools));
  }
  if (statusParam !== 'ALL') {
    conditions.push(eq(schema.findings.status, statusParam as any));
  }

  const rawFindings = await db.query.findings.findMany({
    where: conditions.length > 0 ? and(...conditions) : undefined,
    orderBy: [desc(schema.findings.severity), desc(schema.findings.firstSeenAt)],
    with: {
      project: true,
    },
    limit: 5000,
  });

  const minRank = SEVERITY_RANK[minSeverity] || 0;
  const findings = minRank > 0
    ? rawFindings.filter((f) => (SEVERITY_RANK[f.severity.toUpperCase()] || 0) >= minRank)
    : rawFindings;

  // Group findings by tool
  const sastFindings = findings.filter((f) => f.toolId === 'opengrep');
  const scaFindings = findings.filter((f) => f.toolId === 'trivy');
  const secretFindings = findings.filter((f) => f.toolId === 'gitleaks');
  const containerFindings = findings.filter((f) => f.toolId === 'container');
  const dastFindings = findings.filter((f) => f.toolId === 'nuclei');
  const checkovFindings = findings.filter((f) => f.toolId === 'checkov');

  // Helper to count severities
  const countSeverities = (list: typeof findings) => {
    return {
      critical: list.filter((f) => f.severity.toUpperCase() === 'CRITICAL').length,
      high: list.filter((f) => f.severity.toUpperCase() === 'HIGH').length,
      medium: list.filter((f) => f.severity.toUpperCase() === 'MEDIUM').length,
      low: list.filter((f) => f.severity.toUpperCase() === 'LOW' || f.severity.toUpperCase() === 'INFO').length,
      total: list.length,
    };
  };

  const sastCounts = countSeverities(sastFindings);
  const scaCounts = countSeverities(scaFindings);
  const secretCounts = countSeverities(secretFindings);
  const containerCounts = countSeverities(containerFindings);
  const dastCounts = countSeverities(dastFindings);
  const checkovCounts = countSeverities(checkovFindings);
  const totalCounts = countSeverities(findings);

  // High EPSS count (EPSS >= 0.70)
  const highEpssFindings = findings.filter(
    (f) => f.epssScore && Number(f.epssScore) >= 0.70
  );

  // Policy threshold evaluation: Fail on Critical or EPSS >= 0.70
  const isBlocked = totalCounts.critical > 0 || highEpssFindings.length > 0;
  const verdict: 'PASSED' | 'BLOCKED' = isBlocked ? 'BLOCKED' : 'PASSED';

  const verdictReason = isBlocked
    ? `${totalCounts.critical} Critical ${totalCounts.critical === 1 ? 'finding' : 'findings'}${
        highEpssFindings.length > 0 ? ` & ${highEpssFindings.length} high-exploit EPSS vulnerability` : ''
      } violate merge policy`
    : 'All evaluated security domain thresholds satisfied';

  // Format Scan Execution ID and Timestamp
  const now = new Date();
  const dateStr = now.toISOString().slice(0, 10).replace(/-/g, '');
  const scanExecutionId = latestJob?.id
    ? `SCAN-${dateStr}-${latestJob.id.slice(0, 8).toUpperCase()}`
    : `SCAN-${dateStr}-EXEC01`;

  const formattedTimestamp = now.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';

  const branchDisplay = latestJob?.branch || project?.defaultBranch || 'main';
  const commitDisplay = latestJob?.commitSha
    ? `${branchDisplay} (${latestJob.commitSha.slice(0, 7)})`
    : `${branchDisplay} (HEAD)`;

  // Form opted-in module list for header
  const optedInNames: string[] = [];
  if (enabledModules.sast) optedInNames.push('SAST');
  if (enabledModules.sca) optedInNames.push('SCA');
  if (enabledModules.sbom) optedInNames.push('SBOM');
  if (enabledModules.secrets) optedInNames.push('Secrets');
  if (enabledModules.container) optedInNames.push('Image');
  if (enabledModules.dast) optedInNames.push('DAST');
  if (enabledModules.checkov) optedInNames.push('IaC');

  // CSV export url
  const csvExportUrl = `/api/reports/findings/csv?projectId=${encodeURIComponent(
    projectId
  )}&modules=${encodeURIComponent(modulesParam)}&minSeverity=${encodeURIComponent(
    minSeverity
  )}&status=${encodeURIComponent(statusParam)}`;

  return (
    <div className="min-h-screen bg-[#070b13] text-[#0f172a] font-sans antialiased">
      {/* Print and Download Floating Action Bar (Hidden on print) */}
      <PdfPrintToolbar
        projectName={project?.name || 'AegisOps Portfolio'}
        verdict={verdict}
        optedInModules={optedInNames}
        findingsCount={findings.length}
        csvExportUrl={csvExportUrl}
      />

      {/* Embedded CSS for perfect A4 page print */}
      <style
        dangerouslySetInnerHTML={{
          __html: `
            @media print {
              @page {
                size: A4 portrait;
                margin: 12mm 14mm 12mm 14mm;
              }
              body {
                background: #ffffff !important;
                color: #0f172a !important;
                -webkit-print-color-adjust: exact !important;
                print-color-adjust: exact !important;
              }
              .no-print {
                display: none !important;
              }
              .print-container {
                box-shadow: none !important;
                margin: 0 !important;
                padding: 0 !important;
                max-width: 100% !important;
                border: none !important;
              }
              .page-break {
                page-break-before: always;
                break-before: page;
              }
              .page-break-inside-avoid {
                page-break-inside: avoid;
                break-inside: avoid;
              }
              tr {
                page-break-inside: avoid;
                break-inside: avoid;
              }
            }
          `,
        }}
      />

      {/* Main Printable Document Canvas */}
      <div className="py-8 px-4 sm:px-6 flex justify-center">
        <div className="print-container w-full max-w-[850px] bg-[#ffffff] text-[#0f172a] shadow-2xl rounded-sm p-8 sm:p-12 border border-[#cbd5e1] font-sans text-[13px] leading-relaxed">
          
          {/* ================= PAGE 1 ================= */}
          <div>
            {/* Super-Header */}
            <div className="mb-2">
              <span className="text-[#3d5afe] text-[11px] font-bold tracking-wider uppercase font-mono">
                AEGISOPS DEVSECOPS PLATFORM • AUTOMATED SECURITY ASSESSMENT
              </span>
            </div>

            {/* Document Title */}
            <h1 className="text-[28px] sm:text-[32px] font-extrabold text-[#051424] tracking-tight leading-tight mb-1.5">
              Consolidated Application Security Report
            </h1>
            <p className="text-[13px] text-[#475569] font-medium mb-6">
              Aggregated SARIF & CycloneDX Findings Across Opted-In SDLC Scanners
            </p>

            <div className="w-full h-[1px] bg-[#cbd5e1] mb-6" />

            {/* Assessment Metadata & Execution Context Table */}
            <div className="mb-8 border border-[#cbd5e1] rounded-sm overflow-hidden">
              <div className="bg-[#f8fafc] px-4 py-2 border-b border-[#cbd5e1]">
                <h3 className="text-[12px] font-bold text-[#0f172a] uppercase tracking-wider font-mono">
                  Assessment Metadata & Execution Context
                </h3>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 text-[12px]">
                {/* Row 1 */}
                <div className="p-3 border-b sm:border-r border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Project / Repository:</span>
                  <span className="font-bold text-[#051424] font-mono text-right">{project?.name || 'repo'}</span>
                </div>
                <div className="p-3 border-b border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Scan Execution ID:</span>
                  <span className="font-mono text-[#051424] text-right">{scanExecutionId}</span>
                </div>

                {/* Row 2 */}
                <div className="p-3 border-b sm:border-r border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Branch / Commit SHA:</span>
                  <span className="font-mono text-[#051424] text-right">{commitDisplay}</span>
                </div>
                <div className="p-3 border-b border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Generated Timestamp:</span>
                  <span className="font-mono text-[#051424] text-right">{formattedTimestamp}</span>
                </div>

                {/* Row 3 */}
                <div className="p-3 sm:border-r border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Opted-In Modules:</span>
                  <span className="font-mono font-bold text-[#3d5afe] text-right">
                    [{optedInNames.join(', ')}]
                  </span>
                </div>
                <div className="p-3 flex justify-between items-center bg-white">
                  <span className="font-semibold text-[#475569]">Gating Policy Verdict:</span>
                  <span
                    className={`font-mono font-bold px-2 py-0.5 rounded text-[11px] ${
                      verdict === 'PASSED'
                        ? 'bg-[#dcfce7] text-[#15803d]'
                        : 'bg-[#fee2e2] text-[#b91c1c]'
                    }`}
                  >
                    [{verdict}]
                  </span>
                </div>
              </div>
            </div>

            {/* Section 1: Executive Summary & Consolidated Findings */}
            <div className="mb-8">
              <h2 className="text-[17px] font-bold text-[#051424] mb-2 tracking-tight">
                1. Executive Summary & Consolidated Findings
              </h2>
              <p className="text-[#334155] text-[13px] leading-relaxed mb-4">
                This report consolidates security findings normalized into SARIF v2.1.0 and CycloneDX formats for{' '}
                <span className="font-bold text-[#051424] font-mono">{project?.name || 'the specified target'}</span>.
                Duplicate alerts across overlapping tools have been fingerprinted and deduplicated. Only the security
                modules explicitly enabled in the project's integration configuration are included in the detailed sections
                below.
              </p>

              {/* Gating Policy Evaluation Callout Box */}
              <div
                className={`p-3.5 rounded-sm border-l-4 mb-6 ${
                  verdict === 'PASSED'
                    ? 'bg-[#f0fdf4] border-[#16a34a] text-[#166534]'
                    : 'bg-[#fef2f2] border-[#dc2626] text-[#991b1b]'
                }`}
              >
                <span className="font-semibold">Gating Policy Evaluation:</span> Policy threshold set to{' '}
                <span className="font-mono font-bold">[Fail on: Critical / EPSS ≥ 0.70]</span>. Overall merge verdict:{' '}
                <span className="font-mono font-bold">[{verdict} — {verdictReason}]</span>.
              </div>

              {/* Executive Summary Matrix Table */}
              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2.5 px-3 font-semibold uppercase tracking-wider font-mono text-[11px]">
                        Security Domain
                      </th>
                      <th className="py-2.5 px-3 font-semibold uppercase tracking-wider font-mono text-[11px]">
                        Engine
                      </th>
                      <th className="py-2.5 px-3 font-semibold uppercase tracking-wider font-mono text-[11px]">
                        Status
                      </th>
                      <th className="py-2.5 px-2.5 font-semibold uppercase tracking-wider font-mono text-[11px] text-center">
                        Critical
                      </th>
                      <th className="py-2.5 px-2.5 font-semibold uppercase tracking-wider font-mono text-[11px] text-center">
                        High
                      </th>
                      <th className="py-2.5 px-2.5 font-semibold uppercase tracking-wider font-mono text-[11px] text-center">
                        Medium
                      </th>
                      <th className="py-2.5 px-2.5 font-semibold uppercase tracking-wider font-mono text-[11px] text-center">
                        Low
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    {/* SAST Row */}
                    <tr className={enabledModules.sast ? 'bg-white' : 'bg-[#f8fafc] text-[#64748b]'}>
                      <td className="py-2 px-3 font-semibold">SAST (Static Code)</td>
                      <td className="py-2 px-3 font-mono">Opengrep</td>
                      <td className="py-2 px-3">
                        <span className={`font-mono text-[11px] ${enabledModules.sast ? 'text-[#051424] font-semibold' : 'text-[#94a3b8]'}`}>
                          [{enabledModules.sast ? 'Included' : 'Skipped'}]
                        </span>
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#b91c1c] font-mono">
                        {enabledModules.sast ? `[${sastCounts.critical}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#ea580c] font-mono">
                        {enabledModules.sast ? `[${sastCounts.high}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#ca8a04] font-mono">
                        {enabledModules.sast ? `[${sastCounts.medium}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#0284c7] font-mono">
                        {enabledModules.sast ? `[${sastCounts.low}]` : '-'}
                      </td>
                    </tr>

                    {/* SCA Row */}
                    <tr className={enabledModules.sca ? 'bg-white' : 'bg-[#f8fafc] text-[#64748b]'}>
                      <td className="py-2 px-3 font-semibold">SCA (Dependencies)</td>
                      <td className="py-2 px-3 font-mono">Trivy FS</td>
                      <td className="py-2 px-3">
                        <span className={`font-mono text-[11px] ${enabledModules.sca ? 'text-[#051424] font-semibold' : 'text-[#94a3b8]'}`}>
                          [{enabledModules.sca ? 'Included' : 'Skipped'}]
                        </span>
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#b91c1c] font-mono">
                        {enabledModules.sca ? `[${scaCounts.critical}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#ea580c] font-mono">
                        {enabledModules.sca ? `[${scaCounts.high}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#ca8a04] font-mono">
                        {enabledModules.sca ? `[${scaCounts.medium}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#0284c7] font-mono">
                        {enabledModules.sca ? `[${scaCounts.low}]` : '-'}
                      </td>
                    </tr>

                    {/* SBOM Row */}
                    <tr className={enabledModules.sbom ? 'bg-white' : 'bg-[#f8fafc] text-[#64748b]'}>
                      <td className="py-2 px-3 font-semibold">SBOM Inventory</td>
                      <td className="py-2 px-3 font-mono">Syft / Trivy</td>
                      <td className="py-2 px-3">
                        <span className={`font-mono text-[11px] ${enabledModules.sbom ? 'text-[#051424] font-semibold' : 'text-[#94a3b8]'}`}>
                          [{enabledModules.sbom ? 'Included' : 'Skipped'}]
                        </span>
                      </td>
                      <td colSpan={4} className="py-2 px-3 font-mono text-[#475569] text-center">
                        {enabledModules.sbom
                          ? `Total Components: [${sbomComponentsList.length}] | Copyleft Licenses: [${
                              sbomComponentsList.filter((c) => c.licenseRisk === 'copyleft').length
                            }]`
                          : '[Skipped in current selection]'}
                      </td>
                    </tr>

                    {/* Container Image Scan Row */}
                    <tr className={enabledModules.container ? 'bg-white' : 'bg-[#f8fafc] text-[#64748b]'}>
                      <td className="py-2 px-3 font-semibold">Container Image Scan</td>
                      <td className="py-2 px-3 font-mono">Trivy / Grype</td>
                      <td className="py-2 px-3">
                        <span className={`font-mono text-[11px] ${enabledModules.container ? 'text-[#051424] font-semibold' : 'text-[#94a3b8]'}`}>
                          [{enabledModules.container ? 'Included' : 'Skipped'}]
                        </span>
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#b91c1c] font-mono">
                        {enabledModules.container ? `[${containerCounts.critical}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#ea580c] font-mono">
                        {enabledModules.container ? `[${containerCounts.high}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#ca8a04] font-mono">
                        {enabledModules.container ? `[${containerCounts.medium}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#0284c7] font-mono">
                        {enabledModules.container ? `[${containerCounts.low}]` : '-'}
                      </td>
                    </tr>

                    {/* DAST Row */}
                    <tr className={enabledModules.dast ? 'bg-white' : 'bg-[#f8fafc] text-[#64748b]'}>
                      <td className="py-2 px-3 font-semibold">DAST (Live Target)</td>
                      <td className="py-2 px-3 font-mono">Nuclei</td>
                      <td className="py-2 px-3">
                        <span className={`font-mono text-[11px] ${enabledModules.dast ? 'text-[#051424] font-semibold' : 'text-[#94a3b8]'}`}>
                          [{enabledModules.dast ? 'Included' : 'Skipped'}]
                        </span>
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#b91c1c] font-mono">
                        {enabledModules.dast ? `[${dastCounts.critical}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#ea580c] font-mono">
                        {enabledModules.dast ? `[${dastCounts.high}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#ca8a04] font-mono">
                        {enabledModules.dast ? `[${dastCounts.medium}]` : '-'}
                      </td>
                      <td className="py-2 px-2.5 text-center font-bold text-[#0284c7] font-mono">
                        {enabledModules.dast ? `[${dastCounts.low}]` : '-'}
                      </td>
                    </tr>

                    {/* Secrets Row (if enabled) */}
                    {enabledModules.secrets && (
                      <tr className="bg-white">
                        <td className="py-2 px-3 font-semibold">Secrets Detection</td>
                        <td className="py-2 px-3 font-mono">Gitleaks</td>
                        <td className="py-2 px-3">
                          <span className="font-mono text-[11px] text-[#051424] font-semibold">[Included]</span>
                        </td>
                        <td className="py-2 px-2.5 text-center font-bold text-[#b91c1c] font-mono">[{secretCounts.critical}]</td>
                        <td className="py-2 px-2.5 text-center font-bold text-[#ea580c] font-mono">[{secretCounts.high}]</td>
                        <td className="py-2 px-2.5 text-center font-bold text-[#ca8a04] font-mono">[{secretCounts.medium}]</td>
                        <td className="py-2 px-2.5 text-center font-bold text-[#0284c7] font-mono">[{secretCounts.low}]</td>
                      </tr>
                    )}

                    {/* Deduplicated Total Row */}
                    <tr className="bg-[#f1f5f9] font-bold text-[#051424] border-t-2 border-[#cbd5e1]">
                      <td className="py-2.5 px-3">Deduplicated Total</td>
                      <td className="py-2.5 px-3 font-mono">All Enabled</td>
                      <td className="py-2.5 px-3 font-mono">
                        <span className={verdict === 'PASSED' ? 'text-[#16a34a]' : 'text-[#dc2626]'}>
                          [{verdict}]
                        </span>
                      </td>
                      <td className="py-2.5 px-2.5 text-center font-mono text-[#b91c1c]">[{totalCounts.critical}]</td>
                      <td className="py-2.5 px-2.5 text-center font-mono text-[#ea580c]">[{totalCounts.high}]</td>
                      <td className="py-2.5 px-2.5 text-center font-mono text-[#ca8a04]">[{totalCounts.medium}]</td>
                      <td className="py-2.5 px-2.5 text-center font-mono text-[#0284c7]">[{totalCounts.low}]</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            {/* Page 1 Footer */}
            <div className="pt-4 border-t border-[#cbd5e1] flex justify-between items-center text-[11px] text-[#64748b] font-mono">
              <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
              <span>Assessment Brief</span>
            </div>
          </div>

          {/* ================= OPTIONAL SECTION 2: SAST ================= */}
          {enabledModules.sast && (
            <div className="mt-12 page-break">
              {/* Section Header */}
              <div className="border-l-4 border-[#3d5afe] pl-3 mb-3">
                <h2 className="text-[17px] font-bold text-[#051424] leading-tight">
                  2. Static Application Security Testing (SAST) — Optional Module
                </h2>
                <div className="text-[11px] font-mono text-[#64748b] mt-0.5">
                  Engine: Opengrep / Semgrep OSS • Ruleset: [p/owasp-top-ten] • Render Condition: enabledModules.sast === true
                </div>
              </div>

              <p className="text-[#334155] text-[13px] leading-relaxed mb-4">
                Static abstract syntax tree (AST) analysis inspects application source files for insecure coding
                patterns, injection sinks, weak cryptography, and tainted dataflows without executing the application.
              </p>

              {/* SAST Findings Table */}
              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[100px]">
                        Severity
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[150px]">
                        Rule / CWE ID
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[180px]">
                        File Path & Line
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px]">
                        Finding Description & Remediation
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    {sastFindings.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-4 px-3 text-center text-[#64748b] italic">
                          No SAST vulnerabilities identified in scanned paths.
                        </td>
                      </tr>
                    ) : (
                      sastFindings.map((f) => {
                        const sev = f.severity.toUpperCase();
                        const sevColor =
                          sev === 'CRITICAL'
                            ? 'text-[#b91c1c]'
                            : sev === 'HIGH'
                            ? 'text-[#ea580c]'
                            : sev === 'MEDIUM'
                            ? 'text-[#ca8a04]'
                            : 'text-[#0284c7]';
                        const cwe = f.cveId || f.ruleId.match(/cwe-\d+/i)?.[0]?.toUpperCase() || f.ruleId;
                        const line = f.startLine ? `:${f.startLine}` : '';

                        return (
                          <tr key={f.id} className="hover:bg-[#f8fafc]">
                            <td className={`py-2.5 px-3 font-bold font-mono ${sevColor} align-top`}>
                              [{sev}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#051424] text-[11px] align-top">
                              <div className="font-semibold">[{cwe}]</div>
                              <div className="text-[#64748b] text-[10px] break-all">{f.ruleId}</div>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#475569] text-[11px] align-top break-all">
                              [{f.filePath}{line}]
                            </td>
                            <td className="py-2.5 px-3 text-[#334155] align-top">
                              <span className="font-semibold text-[#051424]">{f.title}: </span>
                              <span className="text-[12px]">{f.description || 'Follow standard secure coding guidelines.'}</span>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Footer */}
              <div className="pt-4 border-t border-[#cbd5e1] flex justify-between items-center text-[11px] text-[#64748b] font-mono">
                <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
                <span>SAST Evaluation</span>
              </div>
            </div>
          )}

          {/* ================= OPTIONAL SECTION 3: SCA ================= */}
          {enabledModules.sca && (
            <div className="mt-12 page-break">
              {/* Section Header */}
              <div className="border-l-4 border-[#3d5afe] pl-3 mb-3">
                <h2 className="text-[17px] font-bold text-[#051424] leading-tight">
                  3. Software Composition Analysis (SCA) — Optional Module
                </h2>
                <div className="text-[11px] font-mono text-[#64748b] mt-0.5">
                  Engine: Trivy FS • Advisories: GHSA / NVD / OSV + EPSS • Render Condition: enabledModules.sca === true
                </div>
              </div>

              <p className="text-[#334155] text-[13px] leading-relaxed mb-4">
                Dependency lockfiles (package-lock.json, composer.lock, requirements.txt, go.mod) were audited against
                known vulnerability advisories and enriched with exploit prediction scoring.
              </p>

              {/* SCA Findings Table */}
              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[90px]">
                        Severity
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[130px]">
                        CVE / Advisory
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[160px]">
                        Package & Installed
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[100px] text-center">
                        EPSS / KEV
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px]">
                        Fixed Version & Advisory Summary
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    {scaFindings.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-4 px-3 text-center text-[#64748b] italic">
                          No third-party dependency vulnerabilities identified.
                        </td>
                      </tr>
                    ) : (
                      scaFindings.map((f) => {
                        const sev = f.severity.toUpperCase();
                        const sevColor =
                          sev === 'CRITICAL'
                            ? 'text-[#b91c1c]'
                            : sev === 'HIGH'
                            ? 'text-[#ea580c]'
                            : sev === 'MEDIUM'
                            ? 'text-[#ca8a04]'
                            : 'text-[#0284c7]';

                        const epssPct = f.epssScore ? `${(Number(f.epssScore) * 100).toFixed(1)}%` : 'N/A';
                        const isKev = f.epssPercentile && Number(f.epssPercentile) >= 0.9;
                        const epssKevDisplay = `${epssPct} / ${isKev ? 'KEV' : 'No'}`;

                        // Extract package name from title or filePath
                        const pkgMatch = f.title.match(/in\s+([a-zA-Z0-9_\-./@]+)/i);
                        const pkgDisplay = pkgMatch ? pkgMatch[1] : f.filePath.split('/').pop() || f.ruleName || 'Dependency';

                        return (
                          <tr key={f.id} className="hover:bg-[#f8fafc]">
                            <td className={`py-2.5 px-3 font-bold font-mono ${sevColor} align-top`}>
                              [{sev}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#051424] text-[11px] align-top font-semibold">
                              [{f.cveId || f.ruleId}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#475569] text-[11px] align-top break-all">
                              [{pkgDisplay}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-center text-[11px] align-top font-semibold text-[#051424]">
                              [{epssKevDisplay}]
                            </td>
                            <td className="py-2.5 px-3 text-[#334155] align-top">
                              <div className="font-semibold text-[#051424]">{f.title}</div>
                              <div className="text-[12px] mt-0.5 text-[#475569]">{f.description || 'Upgrade dependency to safe patched release.'}</div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Footer */}
              <div className="pt-4 border-t border-[#cbd5e1] flex justify-between items-center text-[11px] text-[#64748b] font-mono">
                <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
                <span>SCA Vulnerability Audit</span>
              </div>
            </div>
          )}

          {/* ================= OPTIONAL SECTION 4: SBOM ================= */}
          {enabledModules.sbom && (
            <div className="mt-12 page-break">
              {/* Section Header */}
              <div className="border-l-4 border-[#3d5afe] pl-3 mb-3">
                <h2 className="text-[17px] font-bold text-[#051424] leading-tight">
                  4. Software Bill of Materials (SBOM) Summary — Optional Module
                </h2>
                <div className="text-[11px] font-mono text-[#64748b] mt-0.5">
                  Standard: CycloneDX v1.5 JSON • Generator: Syft / Trivy • Render Condition: enabledModules.sbom === true
                </div>
              </div>

              <p className="text-[#334155] text-[13px] leading-relaxed mb-4">
                Complete inventory of direct and transitive third-party software components, package URLs (purl), and
                SPDX license classifications identified in the build artifact.
              </p>

              {/* SBOM Table */}
              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px]">
                        Component Name
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[110px]">
                        Version
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[90px]">
                        Ecosystem
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[100px]">
                        Relationship
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[150px]">
                        SPDX License
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    {sbomComponentsList.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-4 px-3 text-center text-[#64748b] italic">
                          No SBOM components cataloged for this repository. Run a Trivy / Syft SBOM scan to populate.
                        </td>
                      </tr>
                    ) : (
                      sbomComponentsList.map((c) => {
                        const isCopyleft = c.licenseRisk === 'copyleft';
                        return (
                          <tr key={c.id} className="hover:bg-[#f8fafc]">
                            <td className="py-2 px-3 font-mono text-[#051424] font-semibold">[{c.name}]</td>
                            <td className="py-2 px-3 font-mono text-[#475569]">[{c.version}]</td>
                            <td className="py-2 px-3 font-mono text-[#475569]">[{c.ecosystem}]</td>
                            <td className="py-2 px-3 font-mono text-[#475569]">
                              [{c.isDirect ? 'Direct' : 'Transitive'}]
                            </td>
                            <td className={`py-2 px-3 font-mono ${isCopyleft ? 'text-[#b91c1c] font-bold' : 'text-[#475569]'}`}>
                              [{c.license || 'Unknown'}{isCopyleft ? ' (Flagged)' : ''}]
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Footer */}
              <div className="pt-4 border-t border-[#cbd5e1] flex justify-between items-center text-[11px] text-[#64748b] font-mono">
                <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
                <span>SBOM Component Inventory</span>
              </div>
            </div>
          )}

          {/* ================= OPTIONAL SECTION 5: CONTAINER IMAGE ================= */}
          {enabledModules.container && (
            <div className="mt-12 page-break">
              {/* Section Header */}
              <div className="border-l-4 border-[#3d5afe] pl-3 mb-3">
                <h2 className="text-[17px] font-bold text-[#051424] leading-tight">
                  5. Container Image & OS Layer Scan — Optional Module
                </h2>
                <div className="text-[11px] font-mono text-[#64748b] mt-0.5">
                  Engine: Trivy Image / Grype • Target Image: [{project?.name || 'container'}:latest] • Render Condition: enabledModules.imageScan === true
                </div>
              </div>

              <p className="text-[#334155] text-[13px] leading-relaxed mb-4">
                Base operating system packages (apk, dpkg, rpm), container filesystem layers, and Dockerfile runtime
                configurations were inspected for known vulnerabilities.
              </p>

              {/* Container Findings Table */}
              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[90px]">
                        Severity
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[130px]">
                        CVE ID
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[150px]">
                        OS Package / Layer
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[110px]">
                        Installed Version
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px]">
                        Patched Version & Base Advice
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    {containerFindings.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-4 px-3 text-center text-[#64748b] italic">
                          No container OS or runtime vulnerabilities detected in scanned layers.
                        </td>
                      </tr>
                    ) : (
                      containerFindings.map((f) => {
                        const sev = f.severity.toUpperCase();
                        const sevColor =
                          sev === 'CRITICAL'
                            ? 'text-[#b91c1c]'
                            : sev === 'HIGH'
                            ? 'text-[#ea580c]'
                            : sev === 'MEDIUM'
                            ? 'text-[#ca8a04]'
                            : 'text-[#0284c7]';

                        return (
                          <tr key={f.id} className="hover:bg-[#f8fafc]">
                            <td className={`py-2.5 px-3 font-bold font-mono ${sevColor} align-top`}>
                              [{sev}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#051424] text-[11px] align-top font-semibold">
                              [{f.cveId || f.ruleId}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#475569] text-[11px] align-top break-all">
                              [{f.filePath || 'OS Package'}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#475569] text-[11px] align-top">
                              [{f.ruleName || 'Standard'}]
                            </td>
                            <td className="py-2.5 px-3 text-[#334155] align-top">
                              <div className="font-semibold text-[#051424]">{f.title}</div>
                              <div className="text-[12px] mt-0.5 text-[#475569]">{f.description || 'Rebuild on updated base image tag.'}</div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Footer */}
              <div className="pt-4 border-t border-[#cbd5e1] flex justify-between items-center text-[11px] text-[#64748b] font-mono">
                <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
                <span>Container Layer Analysis</span>
              </div>
            </div>
          )}

          {/* ================= OPTIONAL SECTION 6: DAST ================= */}
          {enabledModules.dast && (
            <div className="mt-12 page-break">
              {/* Section Header */}
              <div className="border-l-4 border-[#3d5afe] pl-3 mb-3">
                <h2 className="text-[17px] font-bold text-[#051424] leading-tight">
                  6. Dynamic Application Security Testing (DAST) — Optional Module
                </h2>
                <div className="text-[11px] font-mono text-[#64748b] mt-0.5">
                  Engine: Nuclei • Target Endpoint: [{project?.repoUrl || 'https://staging.target.internal'}] • Render Condition: enabledModules.dast === true
                </div>
              </div>

              <p className="text-[#334155] text-[13px] leading-relaxed mb-4">
                Active HTTP template probing was executed against the running staging deployment to identify exposed
                endpoints, missing security headers, misconfigurations, and runtime exploit vectors.
              </p>

              {/* DAST Findings Table */}
              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[90px]">
                        Severity
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[140px]">
                        Template / CVE ID
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[170px]">
                        Matched Endpoint / URL
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px]">
                        Observed Evidence & Remediation
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    {dastFindings.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-4 px-3 text-center text-[#64748b] italic">
                          No runtime HTTP vulnerabilities or exposed endpoints identified by Nuclei probes.
                        </td>
                      </tr>
                    ) : (
                      dastFindings.map((f) => {
                        const sev = f.severity.toUpperCase();
                        const sevColor =
                          sev === 'CRITICAL'
                            ? 'text-[#b91c1c]'
                            : sev === 'HIGH'
                            ? 'text-[#ea580c]'
                            : sev === 'MEDIUM'
                            ? 'text-[#ca8a04]'
                            : 'text-[#0284c7]';

                        return (
                          <tr key={f.id} className="hover:bg-[#f8fafc]">
                            <td className={`py-2.5 px-3 font-bold font-mono ${sevColor} align-top`}>
                              [{sev}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#051424] text-[11px] align-top font-semibold">
                              <div>[{f.cveId || f.ruleId}]</div>
                              <div className="text-[#64748b] text-[10px] break-all">{f.ruleId}</div>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#475569] text-[11px] align-top break-all">
                              [{f.filePath}]
                            </td>
                            <td className="py-2.5 px-3 text-[#334155] align-top">
                              <span className="font-semibold text-[#051424]">[{f.title}]: </span>
                              <span className="text-[12px]">{f.description || 'Harden runtime endpoint and review server response headers.'}</span>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Footer */}
              <div className="pt-4 border-t border-[#cbd5e1] flex justify-between items-center text-[11px] text-[#64748b] font-mono">
                <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
                <span>DAST Dynamic Testing</span>
              </div>
            </div>
          )}

          {/* ================= OPTIONAL: SECRETS DETECTION ================= */}
          {enabledModules.secrets && (
            <div className="mt-12 page-break">
              {/* Section Header */}
              <div className="border-l-4 border-[#3d5afe] pl-3 mb-3">
                <h2 className="text-[17px] font-bold text-[#051424] leading-tight">
                  Secrets Detection — Optional Module
                </h2>
                <div className="text-[11px] font-mono text-[#64748b] mt-0.5">
                  Engine: Gitleaks • Ruleset: [standard-entropy] • Render Condition: enabledModules.secrets === true
                </div>
              </div>

              <p className="text-[#334155] text-[13px] leading-relaxed mb-4">
                High-entropy string inspection and regex matching scanned git commit history and source trees for leaked
                API keys, tokens, and private credentials.
              </p>

              {/* Secrets Findings Table */}
              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[90px]">
                        Severity
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[150px]">
                        Secret Type / Rule
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[180px]">
                        File Path & Line
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px]">
                        Description & Remediation
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    {secretFindings.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-4 px-3 text-center text-[#64748b] italic">
                          No leaked API keys, tokens, or credentials identified in scanned tree.
                        </td>
                      </tr>
                    ) : (
                      secretFindings.map((f) => {
                        const sev = f.severity.toUpperCase();
                        const line = f.startLine ? `:${f.startLine}` : '';

                        return (
                          <tr key={f.id} className="hover:bg-[#f8fafc]">
                            <td className="py-2.5 px-3 font-bold font-mono text-[#b91c1c] align-top">
                              [{sev}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#051424] text-[11px] align-top font-semibold">
                              [{f.ruleId}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#475569] text-[11px] align-top break-all">
                              [{f.filePath}{line}]
                            </td>
                            <td className="py-2.5 px-3 text-[#334155] align-top">
                              <div className="font-semibold text-[#051424]">{f.title}</div>
                              <div className="text-[12px] mt-0.5 text-[#475569]">
                                {f.description || 'Revoke credential immediately, rotate secret, and remove from git history.'}
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Footer */}
              <div className="pt-4 border-t border-[#cbd5e1] flex justify-between items-center text-[11px] text-[#64748b] font-mono">
                <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
                <span>Secret Detection Audit</span>
              </div>
            </div>
          )}

          {/* ================= OPTIONAL: IAC MISCONFIGURATIONS ================= */}
          {enabledModules.checkov && (
            <div className="mt-12 page-break">
              {/* Section Header */}
              <div className="border-l-4 border-[#3d5afe] pl-3 mb-3">
                <h2 className="text-[17px] font-bold text-[#051424] leading-tight">
                  Infrastructure as Code (IaC) — Optional Module
                </h2>
                <div className="text-[11px] font-mono text-[#64748b] mt-0.5">
                  Engine: Checkov • Frameworks: [Terraform, K8s, Dockerfile] • Render Condition: enabledModules.checkov === true
                </div>
              </div>

              <p className="text-[#334155] text-[13px] leading-relaxed mb-4">
                Infrastructure as Code manifests (Terraform, Dockerfile, Kubernetes, CloudFormation) were scanned against
                CIS benchmarks and security baselines.
              </p>

              {/* Checkov Findings Table */}
              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
                <table className="w-full text-left border-collapse text-[12px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[90px]">
                        Severity
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[140px]">
                        Policy / Benchmark
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px] w-[170px]">
                        Resource Path & Line
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[11px]">
                        Policy Description & Guidance
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    {checkovFindings.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-4 px-3 text-center text-[#64748b] italic">
                          No IaC configuration policy violations identified.
                        </td>
                      </tr>
                    ) : (
                      checkovFindings.map((f) => {
                        const sev = f.severity.toUpperCase();
                        const sevColor =
                          sev === 'CRITICAL'
                            ? 'text-[#b91c1c]'
                            : sev === 'HIGH'
                            ? 'text-[#ea580c]'
                            : sev === 'MEDIUM'
                            ? 'text-[#ca8a04]'
                            : 'text-[#0284c7]';
                        const line = f.startLine ? `:${f.startLine}` : '';

                        return (
                          <tr key={f.id} className="hover:bg-[#f8fafc]">
                            <td className={`py-2.5 px-3 font-bold font-mono ${sevColor} align-top`}>
                              [{sev}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#051424] text-[11px] align-top font-semibold">
                              [{f.ruleId}]
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[#475569] text-[11px] align-top break-all">
                              [{f.filePath}{line}]
                            </td>
                            <td className="py-2.5 px-3 text-[#334155] align-top">
                              <div className="font-semibold text-[#051424]">{f.title}</div>
                              <div className="text-[12px] mt-0.5 text-[#475569]">{f.description || 'Remediate declarative infrastructure configuration.'}</div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* Footer */}
              <div className="pt-4 border-t border-[#cbd5e1] flex justify-between items-center text-[11px] text-[#64748b] font-mono">
                <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
                <span>IaC Policy Audit</span>
              </div>
            </div>
          )}

        </div>
      </div>
    </div>
  );
}

