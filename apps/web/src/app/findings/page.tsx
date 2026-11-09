import React from 'react';
import { db, schema } from '@aegisops/db';
import { desc } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { FindingsTriageClient } from '@/components/findings/findings-triage-client';

export const dynamic = 'force-dynamic';

export default async function FindingsPage() {
  let serializedFindings: any[] = [];
  try {
    const rawFindings = await db.query.findings.findMany({
      orderBy: [desc(schema.findings.firstSeenAt)],
      with: {
        project: true,
      },
    });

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
        <FindingsTriageClient initialFindings={serializedFindings} />
      </div>
    </div>
  );
}
