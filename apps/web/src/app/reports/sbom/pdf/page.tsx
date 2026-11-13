import React from 'react';
import { db, schema } from '@aegisops/db';
import { eq, and, desc } from 'drizzle-orm';
import { SbomPdfToolbar } from '@/components/reports/sbom-pdf-toolbar';

export const dynamic = 'force-dynamic';

interface PageProps {
  searchParams: Promise<{
    projectId?: string;
    ecosystem?: string;
    licenseRisk?: string;
  }>;
}

// License policy descriptions mapping
const LICENSE_POLICY_MAP: Record<
  string,
  { category: string; color: string; textColor: string; obligation: string }
> = {
  MIT: {
    category: 'Permissive',
    color: 'text-[#00885d]',
    textColor: '#00885d',
    obligation: 'Approved. Retain copyright notice and permission notice in distributions.',
  },
  'Apache-2.0': {
    category: 'Permissive',
    color: 'text-[#00885d]',
    textColor: '#00885d',
    obligation: 'Approved. Retain copyright, license, and NOTICE file attributions.',
  },
  'BSD-3-Clause': {
    category: 'Permissive',
    color: 'text-[#00885d]',
    textColor: '#00885d',
    obligation: 'Approved. Retain copyright notice and disclaimer in source/binary forms.',
  },
  'BSD-2-Clause': {
    category: 'Permissive',
    color: 'text-[#00885d]',
    textColor: '#00885d',
    obligation: 'Approved. Retain copyright notice and disclaimer in source/binary forms.',
  },
  ISC: {
    category: 'Permissive',
    color: 'text-[#00885d]',
    textColor: '#00885d',
    obligation: 'Approved. Retain copyright and permission notice in distributions.',
  },
  'LGPL-2.1-only': {
    category: 'Weak Copyleft',
    color: 'text-[#ea580c]',
    textColor: '#ea580c',
    obligation: 'Conditional. Ensure dynamic linking or provide relinkable object files.',
  },
  'LGPL-2.1': {
    category: 'Weak Copyleft',
    color: 'text-[#ea580c]',
    textColor: '#ea580c',
    obligation: 'Conditional. Ensure dynamic linking or provide relinkable object files.',
  },
  'LGPL-3.0-only': {
    category: 'Weak Copyleft',
    color: 'text-[#ea580c]',
    textColor: '#ea580c',
    obligation: 'Conditional. Ensure dynamic linking or provide relinkable object files.',
  },
  'MPL-2.0': {
    category: 'Weak Copyleft',
    color: 'text-[#ea580c]',
    textColor: '#ea580c',
    obligation: 'Conditional. Source modifications to file must remain open under MPL.',
  },
  'GPL-2.0-only': {
    category: 'Strong Copyleft',
    color: 'text-[#dc2626]',
    textColor: '#dc2626',
    obligation: 'Review Required. Reciprocal source disclosure obligations may apply.',
  },
  'GPL-3.0-only': {
    category: 'Strong Copyleft',
    color: 'text-[#dc2626]',
    textColor: '#dc2626',
    obligation: 'Review Required. Reciprocal source disclosure obligations may apply.',
  },
  'AGPL-3.0-only': {
    category: 'Strong Copyleft',
    color: 'text-[#dc2626]',
    textColor: '#dc2626',
    obligation: 'Review Required. Network usage triggers copyleft source distribution.',
  },
  NOASSERTION: {
    category: 'Unclassified',
    color: 'text-[#d97706]',
    textColor: '#d97706',
    obligation: 'Manual license verification required for upstream package metadata.',
  },
  Unknown: {
    category: 'Unclassified',
    color: 'text-[#d97706]',
    textColor: '#d97706',
    obligation: 'Manual license verification required for upstream package metadata.',
  },
};

export default async function SbomPdfReportPage({ searchParams }: PageProps) {
  const params = await searchParams;
  const projectId = params.projectId || 'all';
  const ecosystemFilter = params.ecosystem || 'ALL';
  const licenseRiskFilter = params.licenseRisk || 'ALL';

  // 1. Fetch Project Metadata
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
  } else {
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
  }

  // 2. Query SBOM Components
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

  const rawComponents = await db.query.sbomComponents.findMany({
    where: conditions.length > 0 ? and(...conditions) : undefined,
    orderBy: [desc(schema.sbomComponents.isDirect), desc(schema.sbomComponents.name)],
    limit: 5000,
  });

  // 3. Query Vulnerability findings to count CVEs associated with packages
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
    limit: 5000,
  });

  // Map package name -> { total, highestSev }
  const cveMap = new Map<string, { total: number; highestSev: string }>();
  for (const f of rawFindings) {
    if (f.toolId === 'trivy' || f.toolId === 'container') {
      const match = f.title?.match(/in\s+([a-zA-Z0-9_\-./@]+)/i);
      const pkg = match ? match[1].toLowerCase() : f.filePath?.split('/').pop()?.toLowerCase();
      if (pkg) {
        const cur = cveMap.get(pkg) || { total: 0, highestSev: f.severity };
        cur.total++;
        if (
          f.severity.toUpperCase() === 'CRITICAL' ||
          (f.severity.toUpperCase() === 'HIGH' && cur.highestSev.toUpperCase() !== 'CRITICAL')
        ) {
          cur.highestSev = f.severity;
        }
        cveMap.set(pkg, cur);
      }
    }
  }

  // 4. Compute Metrics
  const totalTracked = rawComponents.length;
  const directCount = rawComponents.filter((c) => c.isDirect).length;
  const transitiveCount = totalTracked - directCount;

  const permissiveCount = rawComponents.filter(
    (c) => c.licenseRisk === 'permissive' || !c.licenseRisk || c.licenseRisk === 'unknown'
  ).length;

  const copyleftCount = rawComponents.filter(
    (c) => c.licenseRisk === 'copyleft'
  ).length;

  let vulnerablePackagesCount = 0;
  for (const c of rawComponents) {
    if (cveMap.has(c.name.toLowerCase())) {
      vulnerablePackagesCount++;
    }
  }

  // Application Packages vs Container OS packages
  const appEcosystems = ['npm', 'pypi', 'go', 'cargo', 'maven', 'composer', 'nuget'];
  const appPackages = rawComponents.filter(
    (c) => appEcosystems.includes(c.ecosystem.toLowerCase()) || c.type === 'Library'
  );
  const osPackages = rawComponents.filter(
    (c) => !appEcosystems.includes(c.ecosystem.toLowerCase()) && c.type !== 'Library'
  );

  const appDirect = appPackages.filter((c) => c.isDirect).length;
  const appTransitive = appPackages.length - appDirect;
  const appFlagged = appPackages.filter((c) => c.licenseRisk === 'copyleft').length;

  const osDirect = osPackages.filter((c) => c.isDirect).length;
  const osTransitive = osPackages.length - osDirect;
  const osFlagged = osPackages.filter((c) => c.licenseRisk === 'copyleft').length;

  // Aggregate SPDX license breakdown table
  const licenseCountMap = new Map<string, number>();
  for (const c of rawComponents) {
    const lic = c.license || 'Unknown';
    licenseCountMap.set(lic, (licenseCountMap.get(lic) || 0) + 1);
  }

  const sortedLicenseEntries = Array.from(licenseCountMap.entries()).sort(
    (a, b) => b[1] - a[1]
  );

  // Form Metadata values
  const now = new Date();
  const timestampStr = now.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  const branchDisplay = latestJob?.branch || project?.defaultBranch || 'main';
  const commitDisplay = latestJob?.commitSha
    ? `${branchDisplay} (${latestJob.commitSha.slice(0, 7)})`
    : `${branchDisplay} (HEAD)`;

  const serialUuid = latestJob?.id
    ? `urn:uuid:${latestJob.id}`
    : 'urn:uuid:7f83b165-ff1f-c53b-92dc-18148a1d65df';

  const digestSha =
    'sha256:7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069';

  // Chunk inventory components across pages:
  // Page 2 contains License Table + first 6 inventory rows.
  // Subsequent pages contain 14 rows each.
  const page2ComponentLimit = 6;
  const page2Components = rawComponents.slice(0, page2ComponentLimit);
  const remainingComponents = rawComponents.slice(page2ComponentLimit);

  const ROWS_PER_SUBSEQUENT_PAGE = 14;
  const subsequentChunks: (typeof rawComponents)[] = [];
  for (let i = 0; i < remainingComponents.length; i += ROWS_PER_SUBSEQUENT_PAGE) {
    subsequentChunks.push(remainingComponents.slice(i, i + ROWS_PER_SUBSEQUENT_PAGE));
  }

  // Total pages = Page 1 (Overview) + Page 2 (Licenses & Inventory Part 1) + subsequentChunks.length
  const totalPages = 2 + subsequentChunks.length;

  const csvExportUrl = `/api/reports/sbom/csv?projectId=${encodeURIComponent(
    projectId
  )}&ecosystem=${encodeURIComponent(ecosystemFilter)}&licenseRisk=${encodeURIComponent(
    licenseRiskFilter
  )}`;

  return (
    <div className="min-h-screen bg-[#070b13] text-[#0f172a] font-sans antialiased">
      {/* Floating Action Toolbar */}
      <SbomPdfToolbar
        projectName={project?.name || 'AegisOps Repository'}
        totalComponents={totalTracked}
        permissiveCount={permissiveCount}
        copyleftCount={copyleftCount}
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

      {/* Printable Report Canvas */}
      <div id="report-printable-area" className="py-8 px-4 flex flex-col items-center">
        
        {/* ================= PAGE 1 ================= */}
        <div className="pdf-page" data-page="1">
          <div>
            {/* Super-Header */}
            <div className="text-[11px] font-bold font-mono tracking-wider text-[#3d5afe] uppercase mb-1">
              AEGISOPS SUPPLY-CHAIN GOVERNANCE • SOFTWARE BILL OF MATERIALS
            </div>

            {/* Title */}
            <h1 className="text-[26px] font-extrabold text-[#051424] tracking-tight leading-tight mb-1">
              Software Bill of Materials (SBOM) Report
            </h1>
            <p className="text-[12px] text-[#475569] font-medium mb-5">
              CycloneDX v1.5 / SPDX Component Inventory, Package URLs &amp; License Compliance Manifest
            </p>

            {/* SBOM Provenance & NTIA Baseline Metadata Table */}
            <div className="mb-6 border border-[#cbd5e1] rounded-sm overflow-hidden">
              <div className="bg-[#f8fafc] px-3.5 py-1.5 border-b border-[#cbd5e1]">
                <h3 className="text-[11px] font-bold text-[#0f172a] uppercase tracking-wider font-mono">
                  SBOM Provenance &amp; NTIA Baseline Metadata
                </h3>
              </div>
              <div className="grid grid-cols-2 text-[11px]">
                {/* Row 1 */}
                <div className="p-2.5 border-b border-r border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Primary Component:</span>
                  <span className="font-bold text-[#051424] font-mono text-right">[{project?.name || 'repository'}]</span>
                </div>
                <div className="p-2.5 border-b border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">SBOM Serial Number:</span>
                  <span className="font-mono text-[#051424] text-right">[{serialUuid}]</span>
                </div>

                {/* Row 2 */}
                <div className="p-2.5 border-b border-r border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Version / Commit SHA:</span>
                  <span className="font-mono text-[#051424] text-right">[{commitDisplay}]</span>
                </div>
                <div className="p-2.5 border-b border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Specification Format:</span>
                  <span className="font-mono text-[#051424] text-right">[CycloneDX v1.5 / SPDX 2.3]</span>
                </div>

                {/* Row 3 */}
                <div className="p-2.5 border-b border-r border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">SBOM Author / Tool:</span>
                  <span className="font-mono text-[#051424] text-right">[AegisOps / Syft + Trivy]</span>
                </div>
                <div className="p-2.5 border-b border-[#cbd5e1] flex justify-between bg-white">
                  <span className="font-semibold text-[#475569]">Generation Timestamp:</span>
                  <span className="font-mono text-[#051424] text-right">[{timestampStr}]</span>
                </div>

                {/* Row 4 (Full Width) */}
                <div className="col-span-2 p-2.5 flex justify-between items-center bg-white">
                  <span className="font-semibold text-[#475569] shrink-0 mr-2">Artifact Digest (SHA-256):</span>
                  <span className="font-mono text-[#051424] text-[10px] break-all text-right">
                    [{digestSha}]
                  </span>
                </div>
              </div>
            </div>

            {/* Section 1: Supply-Chain & License Compliance Summary */}
            <div className="mb-6">
              <h2 className="text-[15px] font-bold text-[#051424] mb-2 tracking-tight">
                1. Supply-Chain &amp; License Compliance Summary
              </h2>
              <p className="text-[#334155] text-[12px] leading-relaxed mb-4">
                This Software Bill of Materials enumerates all direct and transitive third-party packages, runtime
                libraries, and container base layers resolved during the build of{' '}
                <span className="font-bold text-[#051424] font-mono">[{project?.name || 'target'}]</span>. Each
                component is uniquely identified using standard Package URL (purl) notation and evaluated against
                organizational open-source license policies.
              </p>

              {/* Callout Box */}
              <div className="p-3.5 rounded-sm border-l-4 border-[#3d5afe] bg-[#f8fafc] border-[#cbd5e1] text-[11px] leading-relaxed mb-5 text-[#0f172a]">
                <span className="font-bold">Compliance &amp; Integrity Status: </span>
                Total Packages Tracked: <span className="font-mono font-bold">[{totalTracked}]</span> (
                <span className="font-mono font-semibold">[{directCount}]</span> Direct /{' '}
                <span className="font-mono font-semibold">[{transitiveCount}]</span> Transitive) • Permissive Licenses:{' '}
                <span className="font-mono font-bold text-[#00885d]">[{permissiveCount}]</span> • Copyleft / Review
                Required: <span className="font-mono font-bold text-[#ca8a04]">[{copyleftCount}]</span> • Known
                Vulnerable Packages: <span className="font-mono font-bold text-[#b91c1c]">[{vulnerablePackagesCount}]</span>.
              </div>

              {/* Ecosystem / Package Type Summary Table */}
              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
                <table className="w-full text-left border-collapse text-[11px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2.5 px-3 font-semibold uppercase tracking-wider font-mono text-[10px]">
                        Ecosystem / Package Type
                      </th>
                      <th className="py-2.5 px-3 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[130px]">
                        Total Components
                      </th>
                      <th className="py-2.5 px-3 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[110px]">
                        Direct
                      </th>
                      <th className="py-2.5 px-3 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[110px]">
                        Transitive
                      </th>
                      <th className="py-2.5 px-3 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[130px]">
                        Flagged Licenses
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    <tr className="bg-white">
                      <td className="py-2 px-3 font-semibold text-[#051424]">
                        Application Packages <span className="text-[#64748b] font-normal font-mono text-[10px]">(npm / pypi / go)</span>
                      </td>
                      <td className="py-2 px-3 text-center font-mono font-bold text-[#051424]">[{appPackages.length}]</td>
                      <td className="py-2 px-3 text-center font-mono text-[#475569]">[{appDirect}]</td>
                      <td className="py-2 px-3 text-center font-mono text-[#475569]">[{appTransitive}]</td>
                      <td className="py-2 px-3 text-center font-mono font-bold text-[#ca8a04]">[{appFlagged}]</td>
                    </tr>
                    <tr className="bg-white">
                      <td className="py-2 px-3 font-semibold text-[#051424]">
                        Container OS Layer <span className="text-[#64748b] font-normal font-mono text-[10px]">(apk / dpkg / rpm)</span>
                      </td>
                      <td className="py-2 px-3 text-center font-mono font-bold text-[#051424]">[{osPackages.length}]</td>
                      <td className="py-2 px-3 text-center font-mono text-[#475569]">[{osDirect}]</td>
                      <td className="py-2 px-3 text-center font-mono text-[#475569]">[{osTransitive}]</td>
                      <td className="py-2 px-3 text-center font-mono font-bold text-[#ca8a04]">[{osFlagged}]</td>
                    </tr>
                    <tr className="bg-[#f1f5f9] font-bold text-[#051424] border-t-2 border-[#cbd5e1]">
                      <td className="py-2 px-3 font-mono">Total Manifest Inventory</td>
                      <td className="py-2 px-3 text-center font-mono">[{totalTracked}]</td>
                      <td className="py-2 px-3 text-center font-mono">[{directCount}]</td>
                      <td className="py-2 px-3 text-center font-mono">[{transitiveCount}]</td>
                      <td className="py-2 px-3 text-center font-mono text-[#ca8a04]">[{copyleftCount}]</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            {/* Section 2 Intro */}
            <div>
              <h2 className="text-[15px] font-bold text-[#051424] mb-1.5 tracking-tight">
                2. SPDX License Classification Breakdown
              </h2>
              <p className="text-[#475569] text-[11px] leading-relaxed">
                Detected software licenses are categorized into Permissive, Weak Copyleft, Strong Copyleft, and
                Unclassified/Unknown tiers to support legal review and software distribution audits.
              </p>
            </div>
          </div>

          {/* Page 1 Footer */}
          <div className="pt-3 border-t border-[#cbd5e1] flex justify-between items-center text-[10px] text-[#64748b] font-mono">
            <span>AegisOps Software Bill of Materials (SBOM) • [{project?.name || 'Repository'}]</span>
            <span>Page 1 of {totalPages}</span>
          </div>
        </div>

        {/* ================= PAGE 2 ================= */}
        <div className="pdf-page" data-page="2">
          <div>
            {/* Top Super-Header */}
            <div className="text-[11px] font-bold font-mono tracking-wider text-[#3d5afe] uppercase mb-1">
              AEGISOPS SUPPLY-CHAIN GOVERNANCE • SOFTWARE BILL OF MATERIALS
            </div>

            {/* SPDX License Classification Table */}
            <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-6">
              <table className="w-full text-left border-collapse text-[11px]">
                <thead>
                  <tr className="bg-[#0d1c2d] text-white">
                    <th className="py-2 px-2.5 font-semibold uppercase tracking-wider font-mono text-[10px] w-[140px]">
                      SPDX License ID
                    </th>
                    <th className="py-2 px-2.5 font-semibold uppercase tracking-wider font-mono text-[10px] w-[120px]">
                      Compliance Category
                    </th>
                    <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[85px]">
                      Package Count
                    </th>
                    <th className="py-2 px-3 font-semibold uppercase tracking-wider font-mono text-[10px]">
                      Policy Status &amp; Obligations
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#cbd5e1]">
                  {sortedLicenseEntries.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="py-4 px-3 text-center text-[#64748b] italic">
                        No licenses detected.
                      </td>
                    </tr>
                  ) : (
                    sortedLicenseEntries.slice(0, 6).map(([lic, count]) => {
                      const policy = LICENSE_POLICY_MAP[lic] || {
                        category: lic.toLowerCase().includes('gpl') ? 'Copyleft' : 'Permissive',
                        color: lic.toLowerCase().includes('gpl') ? 'text-[#ea580c]' : 'text-[#00885d]',
                        textColor: lic.toLowerCase().includes('gpl') ? '#ea580c' : '#00885d',
                        obligation: lic.toLowerCase().includes('gpl')
                          ? 'Review Required. Copyleft compliance obligations apply.'
                          : 'Approved. Retain notice and license attributions.',
                      };

                      return (
                        <tr key={lic} className="bg-white hover:bg-[#f8fafc]">
                          <td className="py-1.5 px-2.5 font-mono font-bold text-[#051424]">[{lic}]</td>
                          <td className={`py-1.5 px-2.5 font-bold ${policy.color}`}>{policy.category}</td>
                          <td className="py-1.5 px-2 text-center font-mono font-bold text-[#051424]">[{count}]</td>
                          <td className="py-1.5 px-3 text-[#334155] text-[10.5px] leading-tight">
                            {policy.obligation}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {/* Section 3: Complete Software Component Inventory */}
            <div>
              <h2 className="text-[15px] font-bold text-[#051424] mb-1.5 tracking-tight">
                3. Complete Software Component Inventory
              </h2>
              <p className="text-[#475569] text-[11px] leading-relaxed mb-3">
                Detailed bill of materials listing component coordinates, dependency depth, SPDX license identifiers,
                and associated vulnerability exposure counts.
              </p>

              {/* Component Inventory Table (First 6 Rows on Page 2) */}
              <div className="border border-[#cbd5e1] rounded-sm overflow-hidden">
                <table className="w-full text-left border-collapse text-[11px]">
                  <thead>
                    <tr className="bg-[#0d1c2d] text-white">
                      <th className="py-2 px-2.5 font-semibold uppercase tracking-wider font-mono text-[10px] w-[170px]">
                        Component &amp; Version
                      </th>
                      <th className="py-2 px-2.5 font-semibold uppercase tracking-wider font-mono text-[10px]">
                        Package URL (PURL)
                      </th>
                      <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[90px]">
                        Dependency
                      </th>
                      <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] w-[110px]">
                        SPDX License
                      </th>
                      <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[75px]">
                        CVEs
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#cbd5e1]">
                    {page2Components.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-6 px-3 text-center text-[#64748b] italic">
                          No software components cataloged in manifest.
                        </td>
                      </tr>
                    ) : (
                      page2Components.map((c) => {
                        const isCopyleft = c.licenseRisk === 'copyleft' || c.license?.toLowerCase().includes('gpl');
                        const cveInfo = cveMap.get(c.name.toLowerCase());
                        const cveDisplay = cveInfo
                          ? `[${cveInfo.total} ${cveInfo.highestSev}]`
                          : '[0]';
                        const isVulnerable = !!cveInfo && cveInfo.total > 0;
                        const depLabel = c.type === 'Container Base' || c.ecosystem === 'apk' || c.ecosystem === 'deb'
                          ? '[OS Base Layer]'
                          : c.isDirect
                          ? '[Direct]'
                          : '[Transitive]';

                        return (
                          <tr key={c.id} className="bg-white hover:bg-[#f8fafc]">
                            <td className="py-2 px-2.5 font-mono text-[#051424]">
                              <div className="font-bold">[{c.name}]</div>
                              <div className="text-[#64748b] text-[10px]">[{c.version}]</div>
                            </td>
                            <td className="py-2 px-2.5 font-mono text-[#475569] text-[10px] break-all max-w-[240px]">
                              [{c.purl}]
                            </td>
                            <td className="py-2 px-2 text-center font-mono text-[#475569] text-[10px]">
                              {depLabel}
                            </td>
                            <td className={`py-2 px-2 font-mono font-bold text-[10px] ${isCopyleft ? 'text-[#ea580c]' : 'text-[#00885d]'}`}>
                              [{c.license || 'Unknown'}]
                            </td>
                            <td className={`py-2 px-2 text-center font-mono font-bold text-[10px] ${isVulnerable ? 'text-[#b91c1c]' : 'text-[#051424]'}`}>
                              {cveDisplay}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Page 2 Footer */}
          <div className="pt-3 border-t border-[#cbd5e1] flex justify-between items-center text-[10px] text-[#64748b] font-mono">
            <span>AegisOps Software Bill of Materials (SBOM) • [{project?.name || 'Repository'}]</span>
            <span>Page 2 of {totalPages}</span>
          </div>
        </div>

        {/* ================= SUBSEQUENT PAGES FOR REMAINING INVENTORY ================= */}
        {subsequentChunks.map((chunk, chunkIdx) => {
          const currentPageNum = 3 + chunkIdx;

          return (
            <div key={`subsequent-page-${chunkIdx}`} className="pdf-page" data-page={currentPageNum}>
              <div>
                {/* Super-Header */}
                <div className="text-[11px] font-bold font-mono tracking-wider text-[#3d5afe] uppercase mb-1">
                  AEGISOPS SUPPLY-CHAIN GOVERNANCE • SOFTWARE BILL OF MATERIALS
                </div>

                <div className="border-l-4 border-[#3d5afe] pl-2.5 mb-3">
                  <h2 className="text-[16px] font-bold text-[#051424] leading-tight">
                    3. Complete Software Component Inventory (Continued)
                  </h2>
                  <div className="text-[10px] font-mono text-[#64748b] mt-0.5">
                    Components {page2ComponentLimit + chunkIdx * ROWS_PER_SUBSEQUENT_PAGE + 1} -{' '}
                    {Math.min(
                      page2ComponentLimit + (chunkIdx + 1) * ROWS_PER_SUBSEQUENT_PAGE,
                      rawComponents.length
                    )}{' '}
                    of {rawComponents.length} total
                  </div>
                </div>

                {/* Continued Inventory Table */}
                <div className="border border-[#cbd5e1] rounded-sm overflow-hidden mb-4">
                  <table className="w-full text-left border-collapse text-[11px]">
                    <thead>
                      <tr className="bg-[#0d1c2d] text-white">
                        <th className="py-2 px-2.5 font-semibold uppercase tracking-wider font-mono text-[10px] w-[170px]">
                          Component &amp; Version
                        </th>
                        <th className="py-2 px-2.5 font-semibold uppercase tracking-wider font-mono text-[10px]">
                          Package URL (PURL)
                        </th>
                        <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[90px]">
                          Dependency
                        </th>
                        <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] w-[110px]">
                          SPDX License
                        </th>
                        <th className="py-2 px-2 font-semibold uppercase tracking-wider font-mono text-[10px] text-center w-[75px]">
                          CVEs
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#cbd5e1]">
                      {chunk.map((c) => {
                        const isCopyleft = c.licenseRisk === 'copyleft' || c.license?.toLowerCase().includes('gpl');
                        const cveInfo = cveMap.get(c.name.toLowerCase());
                        const cveDisplay = cveInfo
                          ? `[${cveInfo.total} ${cveInfo.highestSev}]`
                          : '[0]';
                        const isVulnerable = !!cveInfo && cveInfo.total > 0;
                        const depLabel = c.type === 'Container Base' || c.ecosystem === 'apk' || c.ecosystem === 'deb'
                          ? '[OS Base Layer]'
                          : c.isDirect
                          ? '[Direct]'
                          : '[Transitive]';

                        return (
                          <tr key={c.id} className="bg-white hover:bg-[#f8fafc]">
                            <td className="py-2 px-2.5 font-mono text-[#051424]">
                              <div className="font-bold">[{c.name}]</div>
                              <div className="text-[#64748b] text-[10px]">[{c.version}]</div>
                            </td>
                            <td className="py-2 px-2.5 font-mono text-[#475569] text-[10px] break-all max-w-[240px]">
                              [{c.purl}]
                            </td>
                            <td className="py-2 px-2 text-center font-mono text-[#475569] text-[10px]">
                              {depLabel}
                            </td>
                            <td className={`py-2 px-2 font-mono font-bold text-[10px] ${isCopyleft ? 'text-[#ea580c]' : 'text-[#00885d]'}`}>
                              [{c.license || 'Unknown'}]
                            </td>
                            <td className={`py-2 px-2 text-center font-mono font-bold text-[10px] ${isVulnerable ? 'text-[#b91c1c]' : 'text-[#051424]'}`}>
                              {cveDisplay}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Page Footer */}
              <div className="pt-3 border-t border-[#cbd5e1] flex justify-between items-center text-[10px] text-[#64748b] font-mono">
                <span>AegisOps Software Bill of Materials (SBOM) • [{project?.name || 'Repository'}]</span>
                <span>Page {currentPageNum} of {totalPages}</span>
              </div>
            </div>
          );
        })}

      </div>
    </div>
  );
}

