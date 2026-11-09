import React from 'react';
import { db, schema } from '@aegisops/db';
import { desc } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { ScanJobConsole } from '@/components/jobs/scan-job-console';

export const dynamic = 'force-dynamic';

export default async function ScanJobsPage() {
  let latestJob: any = null;
  try {
    latestJob = await db.query.scanJobs.findFirst({
      orderBy: [desc(schema.scanJobs.createdAt)],
      with: {
        project: true,
      },
    });
  } catch (err) {
    console.error('Scan jobs fetch error:', err);
  }

  return (
    <div className="flex-1 flex flex-col min-h-screen bg-[#051424]">
      <Header
        title="Scan Job Audit & Execution"
        subtitle="Live streaming container telemetry, pipeline step execution, and SARIF ingestion"
      />
      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <ScanJobConsole job={latestJob} />
      </div>
    </div>
  );
}
