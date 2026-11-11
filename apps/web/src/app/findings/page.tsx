import React from 'react';
import { db, schema } from '@aegisops/db';
import { desc } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { FindingsTriageClient } from '@/components/findings/findings-triage-client';

export const dynamic = 'force-dynamic';

export default async function FindingsPage() {
  let serializedFindings: any[] = [];
  let serializedProjects: any[] = [];
  try {
    const [rawFindings, rawProjects] = await Promise.all([
      db.query.findings.findMany({
        orderBy: [desc(schema.findings.firstSeenAt)],
        with: {
          project: true,
        },
      }),
      db.query.projects.findMany({
        orderBy: [desc(schema.projects.updatedAt)],
      }),
    ]);

    serializedProjects = rawProjects.map((p) => ({
      id: p.id,
      name: p.name,
      repoUrl: p.repoUrl,
      defaultBranch: p.defaultBranch,
      description: p.description,
    }));

    serializedFindings = rawFindings.map((f: any) => ({
      id: f.id,
      projectId: f.projectId,
      toolId: f.toolId,
      ruleId: f.ruleId,
      ruleName: f.ruleName,
      severity: f.severity,
      title: f.title,
      description: f.description,
      filePath: f.filePath,
      startLine: f.startLine,
      endLine: f.endLine,
      startColumn: f.startColumn,
      endColumn: f.endColumn,
      snippet: f.snippet,
      fingerprint: f.fingerprint,
      status: f.status,
      triageNotes: f.triageNotes,
      triagedBy: f.triagedBy,
      triagedAt: f.triagedAt instanceof Date ? f.triagedAt.toISOString() : (f.triagedAt ? String(f.triagedAt) : null),
      rawSarif: f.rawSarif,
      cveId: f.cveId,
      cvssScore: f.cvssScore !== null && f.cvssScore !== undefined ? String(f.cvssScore) : null,
      cvssVector: f.cvssVector,
      epssScore: f.epssScore !== null && f.epssScore !== undefined ? String(f.epssScore) : null,
      epssPercentile: f.epssPercentile !== null && f.epssPercentile !== undefined ? String(f.epssPercentile) : null,
      enrichedAt: f.enrichedAt instanceof Date ? f.enrichedAt.toISOString() : (f.enrichedAt ? String(f.enrichedAt) : null),
      firstSeenAt: f.firstSeenAt instanceof Date ? f.firstSeenAt.toISOString() : (f.firstSeenAt ? String(f.firstSeenAt) : ''),
      lastSeenAt: f.lastSeenAt instanceof Date ? f.lastSeenAt.toISOString() : (f.lastSeenAt ? String(f.lastSeenAt) : null),
      project: f.project,
    }));
  } catch (err) {
    console.error('Findings page query error:', err);
  }

  return (
    <div className="flex-1 flex flex-col">
      <Header
        title="Unified Vulnerability Triage"
        subtitle="Deduplicated SARIF v2.1.0 findings across secret detection, SCA, SAST, IaC, and DAST"
      />
      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <FindingsTriageClient
          initialFindings={serializedFindings}
          initialProjects={serializedProjects}
        />
      </div>
    </div>
  );
}
