import React from 'react';
import { db, schema } from '@aegisops/db';
import { desc } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { FindingsTriageClient } from '@/components/findings/findings-triage-client';

export const dynamic = 'force-dynamic';

export default async function FindingsPage() {
  let findings: any[] = [];
  try {
    findings = await db.query.findings.findMany({
      orderBy: [desc(schema.findings.firstSeenAt)],
      with: {
        project: true,
      },
    });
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
        <FindingsTriageClient initialFindings={findings as any} />
      </div>
    </div>
  );
}
