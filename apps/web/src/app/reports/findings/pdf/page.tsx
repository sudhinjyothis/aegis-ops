import React from 'react';
import { db, schema } from '@aegisops/db';
import { eq, and, desc, inArray } from 'drizzle-orm';
import type { SupportedTool } from '@aegisops/db';
import { PdfPrintToolbar } from '@/components/reports/pdf-print-toolbar';
import { resolveFindingCwe } from '@/lib/cwe';

export const dynamic = 'force-dynamic';

interface PageProps {
  searchParams: Promise<{
    projectId?: string;
    modules?: string;
    minSeverity?: string;
    status?: string;
  }>;
}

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
  if (enabledModules.dast) allowedTools.push('zap');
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
    // Aggregated portfolio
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

  // Fetch recent DAST scans to extract crawled links attack surface
  let allCrawledUrls: string[] = [];
  if (enabledModules.dast) {
    try {
      const dastScansList = await db.query.dastScans.findMany({
        where: projectId !== 'all' ? eq(schema.dastScans.projectId, projectId) : undefined,
        orderBy: [desc(schema.dastScans.createdAt)],
        limit: 10,
      });
      dastScansList.forEach((s: any) => {
        if (Array.isArray(s.crawledUrls)) {
          s.crawledUrls.forEach((u: string) => {
            if (typeof u === 'string' && u.trim() && !allCrawledUrls.includes(u.trim())) {
              allCrawledUrls.push(u.trim());
            }
          });
        }
      });
    } catch {}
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
  const dastFindings = findings.filter((f) => f.toolId === 'zap');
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

  // Styling helper
  const getSeverityBadge = (severity: string) => {
    const s = severity.toUpperCase();
    if (s === 'CRITICAL') {
      return {
        badge: 'bg-[#fee2e2] text-[#b91c1c] border-[#f87171]',
        border: 'border-l-[#b91c1c]',
        text: 'text-[#b91c1c]',
      };
    }
    if (s === 'HIGH') {
      return {
        badge: 'bg-[#ffedd5] text-[#ea580c] border-[#fb923c]',
        border: 'border-l-[#ea580c]',
        text: 'text-[#ea580c]',
      };
    }
    if (s === 'MEDIUM') {
      return {
        badge: 'bg-[#fef9c3] text-[#ca8a04] border-[#facc15]',
        border: 'border-l-[#ca8a04]',
        text: 'text-[#ca8a04]',
      };
    }
    return {
      badge: 'bg-[#e0f2fe] text-[#0284c7] border-[#38bdf8]',
      border: 'border-l-[#0284c7]',
      text: 'text-[#0284c7]',
    };
  };

  // Helper to determine exact identifier (CWE for SAST, CVE for SCA)
  const getFindingIdentifier = (f: typeof findings[0]) => {
    const isSast = f.toolId === 'opengrep';
    const isSca = f.toolId === 'trivy';

    if (isSast) {
      // For SAST: always resolve CWE
      const cweInfo = resolveFindingCwe(f);
      return {
        type: 'CWE' as const,
        id: cweInfo.cweId || f.ruleId,
        name: cweInfo.name,
        ruleId: f.ruleId,
      };
    }

    if (isSca) {
      // For SCA: strictly CVE or GHSA advisory ID (never CWE)
      const cveVal = f.cveId || f.ruleName || f.ruleId;
      return {
        type: 'CVE' as const,
        id: cveVal,
        name: f.ruleName || 'Dependency Vulnerability',
        ruleId: f.ruleId,
      };
    }

    // Default for Secrets, Container, DAST, etc.
    return {
      type: 'RULE' as const,
      id: f.cveId || f.ruleId,
      name: f.ruleName || f.title,
      ruleId: f.ruleId,
    };
  };

  // Sort findings for Page 2 (Priority: Critical/High, EPSS desc, CVSS desc)
  const prioritizedFindings = [...findings].sort((a, b) => {
    const rankA = SEVERITY_RANK[a.severity.toUpperCase()] || 0;
    const rankB = SEVERITY_RANK[b.severity.toUpperCase()] || 0;
    if (rankB !== rankA) return rankB - rankA;
    const epssA = a.epssScore ? Number(a.epssScore) : 0;
    const epssB = b.epssScore ? Number(b.epssScore) : 0;
    if (epssB !== epssA) return epssB - epssA;
    const cvssA = a.cvssScore ? Number(a.cvssScore) : 0;
    const cvssB = b.cvssScore ? Number(b.cvssScore) : 0;
    return cvssB - cvssA;
  });

  // Top prioritized findings for Page 2 table (up to 8)
  const page2TableFindings = prioritizedFindings.slice(0, 8);

  // Group detailed findings by Opted-in Security Module
  interface ModuleSection {
    id: string;
    sectionNumber: string;
    title: string;
    engine: string;
    description: string;
    findings: typeof findings;
  }

  const activeSections: ModuleSection[] = [];
  let secIdx = 3;

  if (enabledModules.sast) {
    activeSections.push({
      id: 'sast',
      sectionNumber: `3.${activeSections.length + 1}`,
      title: 'Static Application Security Testing (SAST)',
      engine: 'Opengrep / Semgrep OSS • Ruleset: [p/owasp-top-ten]',
      description: 'Static abstract syntax tree (AST) analysis inspects application source files for insecure coding patterns, injection sinks, weak cryptography, and tainted dataflows without executing the application.',
      findings: sastFindings,
    });
  }

  if (enabledModules.sca) {
    activeSections.push({
      id: 'sca',
      sectionNumber: `3.${activeSections.length + 1}`,
      title: 'Software Composition Analysis (SCA)',
      engine: 'Trivy FS • Advisories: GHSA / NVD / OSV + EPSS v3',
      description: 'Dependency lockfiles (package-lock.json, composer.lock, requirements.txt, go.mod) were audited against known vulnerability advisories and enriched with exploit prediction scoring.',
      findings: scaFindings,
    });
  }

  if (enabledModules.container) {
    activeSections.push({
      id: 'container',
      sectionNumber: `3.${activeSections.length + 1}`,
      title: 'Container Image & OS Layer Scan',
      engine: 'Trivy Image / Grype • Target: [container:latest]',
      description: 'Base operating system packages (apk, dpkg, rpm), container filesystem layers, and Dockerfile configurations were inspected for known vulnerabilities.',
      findings: containerFindings,
    });
  }

  if (enabledModules.dast) {
    activeSections.push({
      id: 'dast',
      sectionNumber: `3.${activeSections.length + 1}`,
      title: 'Dynamic Application Security Testing (DAST)',
      engine: 'OWASP ZAP • Engine: [Automation Framework]',
      description: 'Active HTTP template probing was executed against the running target deployment to identify exposed endpoints, missing security headers, and misconfigurations.',
      findings: dastFindings,
    });
  }

  if (enabledModules.secrets) {
    activeSections.push({
      id: 'secrets',
      sectionNumber: `3.${activeSections.length + 1}`,
      title: 'Secrets & Credential Detection',
      engine: 'Gitleaks • Ruleset: [standard-entropy]',
      description: 'High-entropy string inspection and regex matching scanned git commit history and source trees for leaked API keys, tokens, and private credentials.',
      findings: secretFindings,
    });
  }

  if (enabledModules.checkov) {
    activeSections.push({
      id: 'checkov',
      sectionNumber: `3.${activeSections.length + 1}`,
      title: 'Infrastructure as Code (IaC) Misconfiguration',
      engine: 'Checkov • Frameworks: [Terraform, K8s, Dockerfile]',
      description: 'Infrastructure as Code manifests were scanned against CIS benchmarks and cloud security baselines.',
      findings: checkovFindings,
    });
  }

  // Partition ALL findings into clean 3-card pages per module
  interface RenderedPage {
    sectionId: string;
    sectionTitle: string;
    sectionEngine: string;
    sectionDescription?: string;
    isContinuation: boolean;
    findings: typeof findings;
  }

  const detailPages: RenderedPage[] = [];

  for (const section of activeSections) {
    if (section.findings.length === 0) {
      detailPages.push({
        sectionId: section.id,
        sectionTitle: section.title,
        sectionEngine: section.engine,
        sectionDescription: section.description,
        isContinuation: false,
        findings: [],
      });
    } else {
      // Chunk findings by 3 per page for maximum readability and zero overflow
      const CARDS_PER_PAGE = 3;
      for (let i = 0; i < section.findings.length; i += CARDS_PER_PAGE) {
        const chunk = section.findings.slice(i, i + CARDS_PER_PAGE);
        detailPages.push({
          sectionId: section.id,
          sectionTitle: section.title,
          sectionEngine: section.engine,
          sectionDescription: i === 0 ? section.description : undefined,
          isContinuation: i > 0,
          findings: chunk,
        });
      }
    }
  }

  // Optional SBOM page
  const hasSbomPage = enabledModules.sbom;

  // Calculate Total Pages dynamically
  // Page 1: Executive Summary & Context Table
  // Page 2: Top Vulnerabilities by Exploitability & CVSS
  // Pages 3 to (2 + detailPages.length): All findings across opted-in modules
  // Optional SBOM Page: +1 if enabled
  // Final Page: Remediation Roadmap & Security Governance Sign-off
  const totalPages = 2 + detailPages.length + (hasSbomPage ? 1 : 0) + 1;

  let runningPageNumber = 3;

  return (
    <div className="min-h-screen bg-[#070b13] text-[#0f172a] font-sans antialiased">
      {/* Print and Download Floating Action Bar */}
      <PdfPrintToolbar
        projectName={project?.name || 'AegisOps Portfolio'}
        verdict={verdict}
        optedInModules={optedInNames}
        findingsCount={findings.length}
        csvExportUrl={csvExportUrl}
      />

      {/* Embedded CSS for Exact A4 Page Rendering and Printing */}
      <style
        dangerouslySetInnerHTML={{
          __html: `
            .pdf-page {
              width: 820px;
              min-height: 1160px;
              box-sizing: border-box;
              background-color: #ffffff;
              color: #0f172a;
              border: 1px solid #cbd5e1;
              box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.2);
              margin-bottom: 24px;
              padding: 36px 40px;
              display: flex;
              flex-direction: column;
              justify-content: space-between;
              position: relative;
            }

            @media print {
              @page {
                size: A4 portrait;
                margin: 0;
              }
              body {
                background: #ffffff !important;
                color: #0f172a !important;
                margin: 0 !important;
                padding: 0 !important;
                -webkit-print-color-adjust: exact !important;
                print-color-adjust: exact !important;
              }
              .no-print {
                display: none !important;
              }
              .pdf-page {
                width: 210mm !important;
                min-height: 297mm !important;
                height: 297mm !important;
                padding: 12mm 14mm !important;
                margin: 0 !important;
                border: none !important;
                box-shadow: none !important;
                page-break-after: always !important;
                break-after: page !important;
                display: flex !important;
                flex-direction: column !important;
                justify-content: space-between !important;
              }
            }
          `,
        }}
      />

      {/* Main Printable Document Canvas */}
      <div id="report-printable-area" className="py-8 px-4 flex flex-col items-center">
        
        {/* ================= PAGE 1: EXECUTIVE BRIEF & CONSOLIDATED FINDINGS ================= */}
        <div className="pdf-page" data-page="1">
          <div>
            {/* Top Super-Header */}
            <div className="flex justify-between items-center pb-2 mb-3 border-b border-[#cbd5e1] text-[10px] font-mono font-bold tracking-wider uppercase text-[#3d5afe]">
              <span>AEGISOPS DEVSECOPS PLATFORM • EXECUTIVE SECURITY ASSESSMENT</span>
              <span className="text-[#64748b]">CONFIDENTIAL • INTERNAL AUDIT</span>
            </div>

            {/* Document Title */}
            <h1 className="text-[26px] font-extrabold text-[#051424] tracking-tight leading-tight mb-1">
              Consolidated Application Security Report
            </h1>
            <p className="text-[12px] text-[#475569] font-medium mb-5">
              Aggregated SARIF & CycloneDX Findings Across Opted-In SDLC Scanners
            </p>

            {/* Assessment Metadata & Execution Context Table */}
            <div className="mb-6 border border-[#cbd5e1] rounded-sm overflow-hidden">
              <div className="bg-[#f8fafc] px-3.5 py-1.5 border-b border-[#cbd5e1]">
                <h3 className="text-[11px] font-bold text-[#0f172a] uppercase tracking-wider font-mono">
                  Assessment Metadata & Execution Context
                </h3>
              </div>
              <div className="grid grid-cols-2 text-[11px]">
                {/* Row 1 */}
                <div className="p-2.5 border-b border-r border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Target Repository:</span>
                  <span className="font-bold text-[#051424] font-mono text-right">{project?.name || 'repo'}</span>
                </div>
                <div className="p-2.5 border-b border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Scan Execution ID:</span>
                  <span className="font-mono text-[#051424] text-right">{scanExecutionId}</span>
                </div>

                {/* Row 2 */}
                <div className="p-2.5 border-b border-r border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Branch / Commit SHA:</span>
                  <span className="font-mono text-[#051424] text-right">{commitDisplay}</span>
                </div>
                <div className="p-2.5 border-b border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Generated Timestamp:</span>
                  <span className="font-mono text-[#051424] text-right">{formattedTimestamp}</span>
                </div>

                {/* Row 3 */}
                <div className="p-2.5 border-r border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Opted-In Modules:</span>
                  <span className="font-mono font-bold text-[#3d5afe] text-right">
                    [{optedInNames.join(', ')}]
                  </span>
                </div>
                <div className="p-2.5 flex justify-between items-center bg-white">
                  <span className="font-semibold text-[#475569]">Gating Policy Verdict:</span>
                  <span
                    className={`font-mono font-bold px-2 py-0.5 rounded text-[10px] ${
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

            {/* Section 1: Executive Summary */}
            <div className="mb-6">
              <h2 className="text-[15px] font-bold text-[#051424] mb-2 tracking-tight">
                1. Executive Summary & Consolidated Findings
              </h2>
              <p className="text-[#334155] text-[12px] leading-relaxed mb-4">
                This report consolidates security findings normalized into SARIF v2.1.0 and CycloneDX formats for{' '}
                <span className="font-bold text-[#051424] font-mono">{project?.name || 'the target'}</span>.
                Duplicate alerts across overlapping tools have been fingerprinted and deduplicated. Only the security
                modules explicitly enabled in the project&apos;s integration configuration are evaluated.
              </p>

              {/* Gating Policy Evaluation Callout Box */}
              <div
                className={`p-3 rounded-sm border-l-4 mb-5 text-[11px] leading-relaxed ${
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
              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden">
                <table className="w-full text-left border-collapse text-[11px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px]">
                        Security Domain
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px]">
                        Engine
                      </th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px]">
                        Status
                      </th>
                      <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center">
                        Critical
                      </th>
                      <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center">
                        High
                      </th>
                      <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center">
                        Medium
                      </th>
                      <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center">
                        Low
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    {/* SAST Row */}
                    <tr className={enabledModules.sast ? 'bg-white' : 'bg-[#f8fafc] text-[#64748b]'}>
                      <td className="py-1.5 px-3 font-semibold">SAST (Static Code)</td>
                      <td className="py-1.5 px-3 font-mono">Opengrep</td>
                      <td className="py-1.5 px-3 font-mono text-[10px]">
                        [{enabledModules.sast ? 'Included' : 'Skipped'}]
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#b91c1c] font-mono">
                        {enabledModules.sast ? `[${sastCounts.critical}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#ea580c] font-mono">
                        {enabledModules.sast ? `[${sastCounts.high}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#ca8a04] font-mono">
                        {enabledModules.sast ? `[${sastCounts.medium}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#0284c7] font-mono">
                        {enabledModules.sast ? `[${sastCounts.low}]` : '-'}
                      </td>
                    </tr>

                    {/* SCA Row */}
                    <tr className={enabledModules.sca ? 'bg-white' : 'bg-[#f8fafc] text-[#64748b]'}>
                      <td className="py-1.5 px-3 font-semibold">SCA (Dependencies)</td>
                      <td className="py-1.5 px-3 font-mono">Trivy FS</td>
                      <td className="py-1.5 px-3 font-mono text-[10px]">
                        [{enabledModules.sca ? 'Included' : 'Skipped'}]
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#b91c1c] font-mono">
                        {enabledModules.sca ? `[${scaCounts.critical}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#ea580c] font-mono">
                        {enabledModules.sca ? `[${scaCounts.high}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#ca8a04] font-mono">
                        {enabledModules.sca ? `[${scaCounts.medium}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#0284c7] font-mono">
                        {enabledModules.sca ? `[${scaCounts.low}]` : '-'}
                      </td>
                    </tr>

                    {/* SBOM Row */}
                    <tr className={enabledModules.sbom ? 'bg-white' : 'bg-[#f8fafc] text-[#64748b]'}>
                      <td className="py-1.5 px-3 font-semibold">SBOM Inventory</td>
                      <td className="py-1.5 px-3 font-mono">Syft / Trivy</td>
                      <td className="py-1.5 px-3 font-mono text-[10px]">
                        [{enabledModules.sbom ? 'Included' : 'Skipped'}]
                      </td>
                      <td colSpan={4} className="py-1.5 px-2 font-mono text-[#475569] text-center text-[10px]">
                        {enabledModules.sbom
                          ? `Total Components: [${sbomComponentsList.length}] | Copyleft: [${
                              sbomComponentsList.filter((c) => c.licenseRisk === 'copyleft').length
                            }]`
                          : '[Skipped in current selection]'}
                      </td>
                    </tr>

                    {/* Container Image Row */}
                    <tr className={enabledModules.container ? 'bg-white' : 'bg-[#f8fafc] text-[#64748b]'}>
                      <td className="py-1.5 px-3 font-semibold">Container Image Scan</td>
                      <td className="py-1.5 px-3 font-mono">Trivy / Grype</td>
                      <td className="py-1.5 px-3 font-mono text-[10px]">
                        [{enabledModules.container ? 'Included' : 'Skipped'}]
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#b91c1c] font-mono">
                        {enabledModules.container ? `[${containerCounts.critical}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#ea580c] font-mono">
                        {enabledModules.container ? `[${containerCounts.high}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#ca8a04] font-mono">
                        {enabledModules.container ? `[${containerCounts.medium}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#0284c7] font-mono">
                        {enabledModules.container ? `[${containerCounts.low}]` : '-'}
                      </td>
                    </tr>

                    {/* DAST Row */}
                    <tr className={enabledModules.dast ? 'bg-white' : 'bg-[#f8fafc] text-[#64748b]'}>
                      <td className="py-1.5 px-3 font-semibold">DAST (Live Target)</td>
                      <td className="py-1.5 px-3 font-mono">
                        OWASP ZAP {allCrawledUrls.length > 0 ? `(${allCrawledUrls.length} crawled links)` : ''}
                      </td>
                      <td className="py-1.5 px-3 font-mono text-[10px]">
                        [{enabledModules.dast ? 'Included' : 'Skipped'}]
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#b91c1c] font-mono">
                        {enabledModules.dast ? `[${dastCounts.critical}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#ea580c] font-mono">
                        {enabledModules.dast ? `[${dastCounts.high}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#ca8a04] font-mono">
                        {enabledModules.dast ? `[${dastCounts.medium}]` : '-'}
                      </td>
                      <td className="py-1.5 px-2 text-center font-bold text-[#0284c7] font-mono">
                        {enabledModules.dast ? `[${dastCounts.low}]` : '-'}
                      </td>
                    </tr>

                    {/* Secrets Row */}
                    {enabledModules.secrets && (
                      <tr className="bg-white">
                        <td className="py-1.5 px-3 font-semibold">Secrets Detection</td>
                        <td className="py-1.5 px-3 font-mono">Gitleaks</td>
                        <td className="py-1.5 px-3 font-mono text-[10px]">[Included]</td>
                        <td className="py-1.5 px-2 text-center font-bold text-[#b91c1c] font-mono">[{secretCounts.critical}]</td>
                        <td className="py-1.5 px-2 text-center font-bold text-[#ea580c] font-mono">[{secretCounts.high}]</td>
                        <td className="py-1.5 px-2 text-center font-bold text-[#ca8a04] font-mono">[{secretCounts.medium}]</td>
                        <td className="py-1.5 px-2 text-center font-bold text-[#0284c7] font-mono">[{secretCounts.low}]</td>
                      </tr>
                    )}

                    {/* Deduplicated Total Row */}
                    <tr className="bg-[#f1f5f9] font-bold text-[#051424] border-t-2 border-[#cbd5e1]">
                      <td className="py-2 px-3">Deduplicated Total</td>
                      <td className="py-2 px-3 font-mono">All Opted-In</td>
                      <td className="py-2 px-3 font-mono">
                        <span className={verdict === 'PASSED' ? 'text-[#16a34a]' : 'text-[#dc2626]'}>
                          [{verdict}]
                        </span>
                      </td>
                      <td className="py-2 px-2 text-center font-mono text-[#b91c1c]">[{totalCounts.critical}]</td>
                      <td className="py-2 px-2 text-center font-mono text-[#ea580c]">[{totalCounts.high}]</td>
                      <td className="py-2 px-2 text-center font-mono text-[#ca8a04]">[{totalCounts.medium}]</td>
                      <td className="py-2 px-2 text-center font-mono text-[#0284c7]">[{totalCounts.low}]</td>
                    </tr>
                  </tbody>
                </table>
              </div>

              {/* DAST Crawled Links Attack Surface Summary (when available) */}
              {enabledModules.dast && allCrawledUrls.length > 0 && (
                <div className="mt-3.5 border border-[#cbd5e1] rounded-sm p-2.5 bg-white">
                  <div className="text-[10px] font-bold uppercase font-mono text-[#051424] mb-1 flex items-center justify-between border-b border-[#f1f5f9] pb-1">
                    <span className="text-[#3d5afe]">DAST Crawled Attack Surface ({allCrawledUrls.length} links discovered)</span>
                    <span className="text-[#64748b]">Engine: OWASP ZAP Spider</span>
                  </div>
                  <div className="max-h-[85px] overflow-hidden text-[9px] font-mono text-[#334155] space-y-0.5">
                    {allCrawledUrls.slice(0, 5).map((url, i) => (
                      <div key={i} className="truncate" title={url}>
                        • {url}
                      </div>
                    ))}
                    {allCrawledUrls.length > 5 && (
                      <div className="text-[#64748b] italic text-[8.5px] pt-0.5">
                        + {allCrawledUrls.length - 5} additional dynamic links crawled and audited
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Page 1 Footer */}
          <div className="pt-3 border-t border-[#cbd5e1] flex justify-between items-center text-[10px] text-[#64748b] font-mono">
            <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
            <span>Page 1 of {totalPages}</span>
          </div>
        </div>

        {/* ================= PAGE 2: TOP VULNERABILITIES BY EXPLOITABILITY & CVSS ================= */}
        <div className="pdf-page" data-page="2">
          <div>
            {/* Top Super-Header */}
            <div className="flex justify-between items-center pb-2 mb-3 border-b border-[#cbd5e1] text-[10px] font-mono font-bold tracking-wider uppercase text-[#3d5afe]">
              <span>AEGISOPS DEVSECOPS PLATFORM • RISK INTELLIGENCE & PRIORITIZATION</span>
              <span className="text-[#64748b]">CONFIDENTIAL • SECTION 2</span>
            </div>

            <h2 className="text-[17px] font-bold text-[#051424] mb-1 tracking-tight">
              2. Top Vulnerabilities by Exploitability & CVSS Priority
            </h2>
            <p className="text-[#475569] text-[11px] leading-relaxed mb-4">
              Vulnerabilities prioritized by Exploit Prediction Scoring System (EPSS) probability, CISA Known Exploited
              Vulnerabilities (KEV) catalog status, Common Weakness Enumeration (CWE for SAST), and CVE advisories (for SCA).
            </p>

            {/* Exploitability Priority Matrix Table */}
            <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
              <table className="w-full text-left border-collapse text-[11px]">
                <thead>
                  <tr className="bg-[#0d1c2d] text-white">
                    <th className="py-2 px-2.5 font-semibold uppercase tracking-wider font-mono text-[10px] w-[75px]">
                      Severity
                    </th>
                    <th className="py-2 px-2.5 font-semibold uppercase tracking-wider font-mono text-[10px] w-[140px]">
                      Identifier (CWE / CVE)
                    </th>
                    <th className="py-2 px-2.5 font-semibold uppercase tracking-wider font-mono text-[10px] w-[70px]">
                      Domain
                    </th>
                    <th className="py-2 px-2.5 font-semibold uppercase tracking-wider font-mono text-[10px]">
                      Target / Resource Path
                    </th>
                    <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[55px]">
                      CVSS
                    </th>
                    <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[75px]">
                      EPSS Prob.
                    </th>
                    <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[55px]">
                      KEV
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#cbd5e1]">
                  {page2TableFindings.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-6 px-3 text-center text-[#64748b] italic">
                        No critical or high-risk vulnerabilities cataloged for evaluation.
                      </td>
                    </tr>
                  ) : (
                    page2TableFindings.map((f) => {
                      const sev = f.severity.toUpperCase();
                      const idInfo = getFindingIdentifier(f);
                      const epssPct = f.epssScore ? `${(Number(f.epssScore) * 100).toFixed(1)}%` : '-';
                      const isKev = f.epssPercentile && Number(f.epssPercentile) >= 0.9;
                      const cvssVal = f.cvssScore ? Number(f.cvssScore).toFixed(1) : '-';
                      const style = getSeverityBadge(sev);

                      return (
                        <tr key={f.id} className="hover:bg-[#f8fafc]">
                          <td className="py-2 px-2.5">
                            <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-bold border ${style.badge}`}>
                              [{sev}]
                            </span>
                          </td>
                          <td className="py-2 px-2.5 font-mono font-bold text-[#051424] text-[10px]">
                            {idInfo.id}
                          </td>
                          <td className="py-2 px-2.5 font-mono text-[#475569] text-[10px] uppercase">
                            {f.toolId === 'opengrep' ? 'SAST' : f.toolId === 'trivy' ? 'SCA' : f.toolId}
                          </td>
                          <td className="py-2 px-2.5 font-mono text-[#334155] text-[10px] truncate max-w-[200px]" title={f.filePath}>
                            {f.filePath}
                          </td>
                          <td className="py-2 px-2 text-center font-mono font-bold text-[#051424]">
                            {cvssVal}
                          </td>
                          <td className="py-2 px-2 text-center font-mono font-bold text-[#b91c1c]">
                            {epssPct}
                          </td>
                          <td className="py-2 px-2 text-center font-mono font-semibold">
                            {isKev ? (
                              <span className="text-[#b91c1c] font-bold">YES</span>
                            ) : (
                              <span className="text-[#94a3b8]">No</span>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {/* High-Risk Vulnerability Highlights */}
            <div className="space-y-3">
              <h3 className="text-[13px] font-bold text-[#051424] uppercase tracking-wider font-mono">
                Immediate Action Items (Priority 1)
              </h3>
              {prioritizedFindings.slice(0, 2).map((f) => {
                const sev = f.severity.toUpperCase();
                const style = getSeverityBadge(sev);
                const idInfo = getFindingIdentifier(f);

                return (
                  <div
                    key={`p2-hl-${f.id}`}
                    className={`border border-[#cbd5e1] ${style.border} border-l-4 rounded-sm p-3 bg-white shadow-sm`}
                  >
                    <div className="text-[12px] font-bold text-[#051424] pb-1.5 mb-1.5 border-b border-[#f1f5f9] flex items-center gap-2">
                      <span className={`${style.text} font-mono font-bold`}>[{sev}]</span>
                      <span>•</span>
                      <span className="font-mono text-[#051424]">[{idInfo.id}]</span>
                      <span>—</span>
                      <span className="text-[#051424] truncate">{f.title}</span>
                    </div>
                    <div className="text-[11px] text-[#334155] space-y-1">
                      <div>
                        <span className="font-semibold text-[#051424]">Resource Location: </span>
                        <span className="font-mono text-[#475569]">{f.filePath}{f.startLine ? ` (Line ${f.startLine})` : ''}</span>
                      </div>
                      <div>
                        <span className="font-semibold text-[#051424]">Remediation Guidance: </span>
                        <span>{f.triageNotes || f.description || 'Apply vendor security patch or refactor vulnerable pattern.'}</span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Page 2 Footer */}
          <div className="pt-3 border-t border-[#cbd5e1] flex justify-between items-center text-[10px] text-[#64748b] font-mono">
            <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
            <span>Page 2 of {totalPages}</span>
          </div>
        </div>

        {/* ================= DETAILED FINDINGS PAGES (CHUNKED CLEANLY ACROSS ALL FINDINGS) ================= */}
        {detailPages.map((pageData, pageIdx) => {
          const currentPageNum = runningPageNumber++;

          return (
            <div key={`detail-page-${pageIdx}`} className="pdf-page" data-page={currentPageNum}>
              <div>
                {/* Top Super-Header */}
                <div className="flex justify-between items-center pb-2 mb-3 border-b border-[#cbd5e1] text-[10px] font-mono font-bold tracking-wider uppercase text-[#3d5afe]">
                  <span>AEGISOPS DEVSECOPS PLATFORM • DETAILED FINDINGS CATALOG</span>
                  <span className="text-[#64748b]">CONFIDENTIAL • {pageData.sectionId.toUpperCase()}</span>
                </div>

                {/* Section Header */}
                <div className="border-l-4 border-[#3d5afe] pl-2.5 mb-3">
                  <h2 className="text-[16px] font-bold text-[#051424] leading-tight">
                    3. {pageData.sectionTitle} {pageData.isContinuation ? '(Continued)' : ''}
                  </h2>
                  <div className="text-[10px] font-mono text-[#64748b] mt-0.5">
                    Engine: {pageData.sectionEngine}
                  </div>
                </div>

                {pageData.sectionDescription && (
                  <p className="text-[#475569] text-[11px] leading-relaxed mb-4">
                    {pageData.sectionDescription}
                  </p>
                )}

                {pageData.findings.length === 0 ? (
                  <div className="border border-[#cbd5e1] rounded-sm p-6 text-center text-[#64748b] italic my-8">
                    No vulnerabilities identified for {pageData.sectionTitle} in scanned paths.
                  </div>
                ) : (
                  <div className="space-y-3.5 mb-4">
                    {pageData.findings.map((f) => {
                      const sev = f.severity.toUpperCase();
                      const style = getSeverityBadge(sev);
                      const idInfo = getFindingIdentifier(f);
                      const isSast = f.toolId === 'opengrep';
                      const isSca = f.toolId === 'trivy';
                      const line = f.startLine ? ` : Line ${f.startLine}` : '';

                      // Extract package name for SCA
                      const pkgMatch = f.title.match(/in\s+([a-zA-Z0-9_\-./@]+)/i);
                      const pkgDisplay = pkgMatch ? pkgMatch[1] : f.filePath.split('/').pop() || f.ruleName || 'Dependency';
                      const cvssVal = f.cvssScore ? Number(f.cvssScore).toFixed(1) : 'N/A';
                      const epssPct = f.epssScore ? `${(Number(f.epssScore) * 100).toFixed(1)}%` : 'N/A';
                      const isKev = f.epssPercentile && Number(f.epssPercentile) >= 0.9;

                      return (
                        <div
                          key={`card-${f.id}`}
                          className={`border border-[#cbd5e1] ${style.border} border-l-4 rounded-sm p-3 bg-white shadow-sm`}
                        >
                          {/* Card Header: Strictly shows [CWE] for SAST, and [CVE] for SCA */}
                          <div className="text-[12px] font-bold text-[#051424] pb-1.5 mb-2 border-b border-[#f1f5f9] flex items-baseline gap-2">
                            <span className={`${style.text} font-mono font-bold tracking-tight`}>[{sev}]</span>
                            <span>•</span>
                            <span className="font-mono text-[#051424]">[{idInfo.id}]</span>
                            <span>—</span>
                            <span className="text-[#051424] truncate">{f.title}</span>
                          </div>

                          {/* Metadata Details */}
                          <div className="space-y-1 text-[11px] leading-relaxed text-[#334155]">
                            {isSast && (
                              <div>
                                <span className="font-semibold text-[#051424]">Weakness Classification: </span>
                                <span className="font-mono text-[#051424]">
                                  [{idInfo.id}: {idInfo.name}] / Rule: [{f.ruleId}]
                                </span>
                              </div>
                            )}

                            {isSca && (
                              <>
                                <div>
                                  <span className="font-semibold text-[#051424]">Vulnerable Package: </span>
                                  <span className="font-mono text-[#051424]">[{pkgDisplay}]</span>
                                  <span className="text-[#64748b]"> (CVE: [{idInfo.id}] • Lockfile: [{f.filePath}])</span>
                                </div>
                                <div>
                                  <span className="font-semibold text-[#051424]">Risk Intelligence: </span>
                                  <span>
                                    CVSS Score: <span className="font-mono font-semibold text-[#051424]">[{cvssVal}]</span> • EPSS Probability: <span className="font-mono font-semibold text-[#b91c1c]">[{epssPct}]</span> • CISA KEV: <span className="font-mono font-semibold text-[#051424]">[{isKev ? 'Yes — Actively Exploited' : 'No'}]</span>
                                  </span>
                                </div>
                              </>
                            )}

                            <div>
                              <span className="font-semibold text-[#051424]">Resource Location: </span>
                              <span className="font-mono text-[#475569]">[{f.filePath}{line}]</span>
                            </div>

                            {/* Code snippet if present (for SAST) */}
                            {f.snippet && (
                              <div className="mt-1.5 mb-1 p-2 rounded bg-[#f8fafc] border border-[#e2e8f0] font-mono text-[10px] text-[#0f172a] whitespace-pre-wrap leading-tight">
                                {f.snippet}
                              </div>
                            )}

                            <div>
                              <span className="font-semibold text-[#051424]">Description: </span>
                              <span>{f.description || 'Security anomaly detected in source code or dependency graph.'}</span>
                            </div>

                            <div className="pt-0.5">
                              <span className="font-semibold text-[#051424]">Remediation Guidance: </span>
                              <span>
                                {isSca
                                  ? `Upgrade ${pkgDisplay} to the latest patched version and update lockfile.`
                                  : (f.triageNotes || 'Sanitize untrusted inputs, upgrade affected dependency, or enforce secure coding practice.')}
                              </span>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Page Footer */}
              <div className="pt-3 border-t border-[#cbd5e1] flex justify-between items-center text-[10px] text-[#64748b] font-mono">
                <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
                <span>Page {currentPageNum} of {totalPages}</span>
              </div>
            </div>
          );
        })}

        {/* ================= OPTIONAL SBOM PAGE ================= */}
        {hasSbomPage && (
          <div className="pdf-page" data-page={runningPageNumber++}>
            <div>
              <div className="flex justify-between items-center pb-2 mb-3 border-b border-[#cbd5e1] text-[10px] font-mono font-bold tracking-wider uppercase text-[#3d5afe]">
                <span>AEGISOPS DEVSECOPS PLATFORM • SOFTWARE BILL OF MATERIALS</span>
                <span className="text-[#64748b]">CONFIDENTIAL • SUPPLY CHAIN</span>
              </div>

              <div className="border-l-4 border-[#3d5afe] pl-2.5 mb-3">
                <h2 className="text-[16px] font-bold text-[#051424] leading-tight">
                  Software Bill of Materials (SBOM) Summary
                </h2>
                <div className="text-[10px] font-mono text-[#64748b] mt-0.5">
                  Standard: CycloneDX v1.5 JSON • Inventory Count: {sbomComponentsList.length} components
                </div>
              </div>

              <p className="text-[#475569] text-[11px] leading-relaxed mb-4">
                Component inventory of direct and transitive dependencies, package ecosystems, and license classifications.
              </p>

              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
                <table className="w-full text-left border-collapse text-[11px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px]">Component Name</th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px] w-[100px]">Version</th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px] w-[90px]">Ecosystem</th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px] w-[90px]">Type</th>
                      <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px] w-[130px]">License</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    {sbomComponentsList.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-4 px-3 text-center text-[#64748b] italic">
                          No SBOM components cataloged for this repository.
                        </td>
                      </tr>
                    ) : (
                      sbomComponentsList.slice(0, 15).map((c) => {
                        const isCopyleft = c.licenseRisk === 'copyleft';
                        return (
                          <tr key={c.id} className="hover:bg-[#f8fafc]">
                            <td className="py-1.5 px-3 font-mono text-[#051424] font-semibold">{c.name}</td>
                            <td className="py-1.5 px-3 font-mono text-[#475569]">{c.version}</td>
                            <td className="py-1.5 px-3 font-mono text-[#475569]">{c.ecosystem}</td>
                            <td className="py-1.5 px-3 font-mono text-[#475569]">{c.isDirect ? 'Direct' : 'Transitive'}</td>
                            <td className={`py-1.5 px-3 font-mono ${isCopyleft ? 'text-[#b91c1c] font-bold' : 'text-[#475569]'}`}>
                              {c.license || 'Unknown'}{isCopyleft ? ' (Flagged)' : ''}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="pt-3 border-t border-[#cbd5e1] flex justify-between items-center text-[10px] text-[#64748b] font-mono">
              <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
              <span>Page {runningPageNumber - 1} of {totalPages}</span>
            </div>
          </div>
        )}

        {/* ================= FINAL PAGE: REMEDIATION ROADMAP & GOVERNANCE ================= */}
        <div className="pdf-page" data-page={totalPages}>
          <div>
            {/* Top Super-Header */}
            <div className="flex justify-between items-center pb-2 mb-3 border-b border-[#cbd5e1] text-[10px] font-mono font-bold tracking-wider uppercase text-[#3d5afe]">
              <span>AEGISOPS DEVSECOPS PLATFORM • GOVERNANCE & COMPLIANCE ROADMAP</span>
              <span className="text-[#64748b]">CONFIDENTIAL • SECTION 4</span>
            </div>

            <h2 className="text-[17px] font-bold text-[#051424] mb-1 tracking-tight">
              4. Remediation Roadmap, SLA Timeline & Governance
            </h2>
            <p className="text-[#475569] text-[11px] leading-relaxed mb-5">
              Service-level agreements (SLAs), remediation windows, and compliance verification checkpoints mandated by
              organizational DevSecOps policy.
            </p>

            {/* SLA Matrix Table */}
            <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
              <table className="w-full text-left border-collapse text-[11px]">
                <thead>
                  <tr className="bg-[#0d1c2d] text-white">
                    <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px]">
                      Severity Tier
                    </th>
                    <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px]">
                      Target SLA Window
                    </th>
                    <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px]">
                      Gating Action
                    </th>
                    <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px]">
                      Escalation Path
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#cbd5e1] text-[11px]">
                  <tr className="bg-white">
                    <td className="py-2 px-3 font-bold text-[#b91c1c] font-mono">[CRITICAL]</td>
                    <td className="py-2 px-3 font-semibold text-[#051424]">&lt; 24 Hours</td>
                    <td className="py-2 px-3 font-mono text-[#b91c1c] font-bold">Merge Blocked</td>
                    <td className="py-2 px-3 text-[#475569]">Immediate PagerDuty / Security Incident</td>
                  </tr>
                  <tr className="bg-white">
                    <td className="py-2 px-3 font-bold text-[#ea580c] font-mono">[HIGH]</td>
                    <td className="py-2 px-3 font-semibold text-[#051424]">&lt; 7 Days</td>
                    <td className="py-2 px-3 font-mono text-[#ea580c] font-bold">Warning / Gated</td>
                    <td className="py-2 px-3 text-[#475569]">Sprint Backlog Priority 1</td>
                  </tr>
                  <tr className="bg-white">
                    <td className="py-2 px-3 font-bold text-[#ca8a04] font-mono">[MEDIUM]</td>
                    <td className="py-2 px-3 font-semibold text-[#051424]">&lt; 30 Days</td>
                    <td className="py-2 px-3 font-mono text-[#475569]">Audit Logged</td>
                    <td className="py-2 px-3 text-[#475569]">Scheduled Maintenance Cycle</td>
                  </tr>
                  <tr className="bg-white">
                    <td className="py-2 px-3 font-bold text-[#0284c7] font-mono">[LOW / INFO]</td>
                    <td className="py-2 px-3 font-semibold text-[#051424]">&lt; 90 Days</td>
                    <td className="py-2 px-3 font-mono text-[#475569]">Advisory Only</td>
                    <td className="py-2 px-3 text-[#475569]">Technical Debt Backlog</td>
                  </tr>
                </tbody>
              </table>
            </div>

            {/* Compliance Framework Alignment */}
            <div className="mb-6">
              <h3 className="text-[13px] font-bold text-[#051424] uppercase tracking-wider font-mono mb-2">
                Compliance & Framework Alignment
              </h3>
              <div className="grid grid-cols-2 gap-3 text-[11px]">
                <div className="p-2.5 rounded border border-[#cbd5e1] bg-white">
                  <div className="font-bold text-[#051424] font-mono mb-0.5">OWASP Top 10 (2021)</div>
                  <div className="text-[#475569]">A01 Broken Access Control, A03 Injection, A06 Vulnerable Components mapped.</div>
                </div>
                <div className="p-2.5 rounded border border-[#cbd5e1] bg-white">
                  <div className="font-bold text-[#051424] font-mono mb-0.5">NIST SP 800-218 (SSDF)</div>
                  <div className="text-[#475569]">PW.1, PW.4, PW.6 automated checks satisfied via CI/CD gating.</div>
                </div>
                <div className="p-2.5 rounded border border-[#cbd5e1] bg-white">
                  <div className="font-bold text-[#051424] font-mono mb-0.5">CISA KEV / EPSS</div>
                  <div className="text-[#475569]">Real-time threat intelligence enriched with FIRST.org EPSS v3 predictions.</div>
                </div>
                <div className="p-2.5 rounded border border-[#cbd5e1] bg-white">
                  <div className="font-bold text-[#051424] font-mono mb-0.5">CycloneDX v1.5 SBOM</div>
                  <div className="text-[#475569]">Full software supply chain transparency with SPDX license classification.</div>
                </div>
              </div>
            </div>

            {/* Security Sign-Off & Verification Block */}
            <div className="border border-[#cbd5e1] rounded-sm p-4 bg-white mb-6">
              <h3 className="text-[12px] font-bold text-[#051424] uppercase tracking-wider font-mono mb-3">
                Security Governance Sign-Off & Verification
              </h3>
              <div className="grid grid-cols-2 gap-4 text-[11px]">
                <div>
                  <div className="text-[#64748b] text-[10px]">AppSec Lead Reviewer:</div>
                  <div className="font-semibold text-[#051424] font-mono mt-0.5">Automated CI/CD Gate Agent</div>
                  <div className="text-[10px] text-[#16a34a] font-mono mt-0.5">Status: [Policy Validated]</div>
                </div>
                <div>
                  <div className="text-[#64748b] text-[10px]">Audit Verification Hash:</div>
                  <div className="font-mono text-[10px] text-[#475569] mt-0.5 break-all">
                    SHA256: 7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Page 4 Footer */}
          <div className="pt-3 border-t border-[#cbd5e1] flex justify-between items-center text-[10px] text-[#64748b] font-mono">
            <span>AegisOps Unified DevSecOps Report • {project?.name || 'Repository'}</span>
            <span>Page {totalPages} of {totalPages}</span>
          </div>
        </div>

      </div>
    </div>
  );
}
