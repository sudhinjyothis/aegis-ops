import React from 'react';
import { db, schema } from '@aegisops/db';
import { desc, sql } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { SbomExplorerClient, SbomComponent } from '@/components/sbom/sbom-explorer-client';

export const dynamic = 'force-dynamic';

export default async function SbomPage() {
  let serializedComponents: SbomComponent[] = [];
  let serializedProjects: Array<{ id: string; name: string }> = [];

  try {
    const [rawProjects, rawComponents, cveFindings] = await Promise.all([
      db.query.projects.findMany({
        orderBy: [desc(schema.projects.updatedAt)],
      }),
      db.query.sbomComponents.findMany({
        orderBy: [desc(schema.sbomComponents.updatedAt)],
        with: {
          project: true,
        },
      }),
      db.query.findings.findMany({
        where: sql`cve_id IS NOT NULL`,
      }),
    ]);

    serializedProjects = rawProjects.map((p) => ({
      id: p.id,
      name: p.name,
    }));

    // Build lookup for CVE findings by (projectId + ':' + packageNameLower)
    // and (projectId + ':' + packageNameLower + '@' + version)
    const packageAdvisoriesMap = new Map<string, any[]>();

    for (const f of cveFindings) {
      const desc = f.description || '';
      // Description format in Trivy:
      // "Package: uuid\nInstalled Version: 8.3.2\nVulnerability CVE-2026-41907..."
      const pkgMatch = desc.match(/Package:\s*([^\r\n]+)/i);
      const verMatch = desc.match(/Installed Version:\s*([^\r\n]+)/i);

      let pkgName = pkgMatch ? pkgMatch[1].trim().toLowerCase() : '';
      let pkgVer = verMatch ? verMatch[1].trim() : '';

      // If not in description, check rawSarif locations: "package-lock.json: axios@0.21.1"
      const rawSarifAny = f.rawSarif as any;
      if (!pkgName && rawSarifAny?.locations?.[0]?.message?.text) {
        const locText = rawSarifAny.locations[0].message.text;
        const locMatch = locText.match(/:\s*([a-zA-Z0-9@/._-]+)@([a-zA-Z0-9._-]+)/);
        if (locMatch) {
          pkgName = locMatch[1].trim().toLowerCase();
          pkgVer = locMatch[2].trim();
        }
      }

      // If still not found, check if title has it
      if (!pkgName) {
        const titleMatch = f.title?.match(/in\s+([a-zA-Z0-9@/._-]+)/i);
        if (titleMatch) {
          pkgName = titleMatch[1].trim().toLowerCase();
        }
      }

      if (pkgName) {
        // Strip npm scope if present for fallback matching
        const baseName = pkgName.includes('/') ? pkgName.split('/')[1] : pkgName;

        const keys = [
          `${f.projectId}:${pkgName}@${pkgVer}`,
          `${f.projectId}:${pkgName}`,
          `${f.projectId}:${baseName}@${pkgVer}`,
          `${f.projectId}:${baseName}`,
        ];

        for (const k of keys) {
          if (!packageAdvisoriesMap.has(k)) {
            packageAdvisoriesMap.set(k, []);
          }
          packageAdvisoriesMap.get(k)!.push(f);
        }
      }
    }

    const severityWeight: Record<string, number> = {
      CRITICAL: 4,
      HIGH: 3,
      MEDIUM: 2,
      LOW: 1,
    };

    serializedComponents = rawComponents.map((c: any) => {
      const compNameLower = (c.name || '').toLowerCase();
      const compVersion = (c.version || '').trim();

      // Look up matching advisories in order of specificity:
      // 1. projectId:name@version
      // 2. projectId:name
      const advisories =
        packageAdvisoriesMap.get(`${c.projectId}:${compNameLower}@${compVersion}`) ||
        packageAdvisoriesMap.get(`${c.projectId}:${compNameLower}`) ||
        [];

      // Pick highest severity advisory for primary badge
      let primaryFinding: any = null;
      if (advisories.length > 0) {
        primaryFinding = advisories.reduce((prev, curr) => {
          const wPrev = severityWeight[(prev.severity || '').toUpperCase()] || 0;
          const wCurr = severityWeight[(curr.severity || '').toUpperCase()] || 0;
          return wCurr > wPrev ? curr : prev;
        }, advisories[0]);
      }

      const cveAdvisory = primaryFinding
        ? {
            cveId: primaryFinding.cveId || primaryFinding.ruleId || 'CVE-UNKNOWN',
            severity: (primaryFinding.severity || 'MEDIUM').toUpperCase(),
            cvss: primaryFinding.cvssScore ? Number(primaryFinding.cvssScore) : 5.0,
            title: primaryFinding.title || 'Security Advisory',
            isBackdoor: (primaryFinding.title || '').toLowerCase().includes('backdoor'),
            isPatched: false,
            epss: primaryFinding.epssScore ? Number(primaryFinding.epssScore) : null,
            epssPercentile: primaryFinding.epssPercentile ? Number(primaryFinding.epssPercentile) : null,
          }
        : null;

      return {
        id: c.id,
        projectId: c.projectId,
        projectName: c.project?.name || 'Project',
        name: c.name,
        version: c.version,
        ecosystem: c.ecosystem,
        purl: c.purl,
        type: c.type || 'Library',
        dependencyPath: c.dependencyPath || (c.isDirect ? 'Direct Dependency' : 'Transitive Dependency'),
        isDirect: Boolean(c.isDirect),
        license: c.license || 'Unknown',
        licenseRisk: (c.licenseRisk || 'unknown') as 'permissive' | 'copyleft' | 'unknown',
        cveAdvisory,
        usedInProjects: 1,
      };
    });

    // Sort components: Vulnerable ones first (CRITICAL -> HIGH -> MEDIUM -> LOW), then by name
    serializedComponents.sort((a, b) => {
      const sevA = a.cveAdvisory ? severityWeight[a.cveAdvisory.severity] || 0 : 0;
      const sevB = b.cveAdvisory ? severityWeight[b.cveAdvisory.severity] || 0 : 0;
      if (sevA !== sevB) {
        return sevB - sevA; // Higher severity first
      }
      return a.name.localeCompare(b.name);
    });
  } catch (err) {
    console.error('SBOM page database query error:', err);
  }

  return (
    <div className="flex-1 flex flex-col min-h-screen bg-[#051424]">
      <Header
        title="Software Bill of Materials (SBOM)"
        subtitle="CycloneDX v1.5 inventory, package purl resolution, CVE cross-correlation, and license compliance"
      />
      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <SbomExplorerClient
          initialComponents={serializedComponents}
          initialProjects={serializedProjects}
        />
      </div>
    </div>
  );
}
