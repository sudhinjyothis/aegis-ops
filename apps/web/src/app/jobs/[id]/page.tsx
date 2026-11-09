import React from 'react';
import { db, schema } from '@aegisops/db';
import { eq } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { ScanJobConsole } from '@/components/jobs/scan-job-console';

export const dynamic = 'force-dynamic';

export default async function ScanJobDetailPage({ params }: { params: { id: string } }) {
  let job: any = null;
  try {
    job = await db.query.scanJobs.findFirst({
      where: eq(schema.scanJobs.id, params.id),
      with: {
        project: true,
      },
    });
  } catch (err) {
    console.error('Scan job detail query error:', err);
  }

  return (
    <div className="flex-1 flex flex-col min-h-screen bg-[#051424]">
      <Header
        title={job ? `Scan Execution #${job.id.slice(0, 8)}` : `Scan Execution #${params.id}`}
        subtitle="Live streaming container telemetry, pipeline step execution, and SARIF ingestion"
      />
      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <ScanJobConsole job={job} />
      </div>
    </div>
  );
}
