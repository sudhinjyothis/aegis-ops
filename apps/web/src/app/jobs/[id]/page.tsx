import React from 'react';
import { db, schema } from '@aegisops/db';
import { eq } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { ScanJobConsole } from '@/components/jobs/scan-job-console';

export const dynamic = 'force-dynamic';

export default async function ScanJobDetailPage({ params }: { params: { id: string } }) {
  let serializedJob: any = null;
  try {
    const rawJob = await db.query.scanJobs.findFirst({
      where: eq(schema.scanJobs.id, params.id),
      with: {
        project: true,
      },
    });

    if (rawJob) {
      serializedJob = {
        ...rawJob,
        startedAt: rawJob.startedAt instanceof Date ? rawJob.startedAt.toISOString() : (rawJob.startedAt ? String(rawJob.startedAt) : null),
        completedAt: rawJob.completedAt instanceof Date ? rawJob.completedAt.toISOString() : (rawJob.completedAt ? String(rawJob.completedAt) : null),
        createdAt: rawJob.createdAt instanceof Date ? rawJob.createdAt.toISOString() : (rawJob.createdAt ? String(rawJob.createdAt) : ''),
        updatedAt: rawJob.updatedAt instanceof Date ? rawJob.updatedAt.toISOString() : (rawJob.updatedAt ? String(rawJob.updatedAt) : ''),
      };
    }
  } catch (err) {
    console.error('Scan job detail query error:', err);
  }

  return (
    <div className="flex-1 flex flex-col min-h-screen bg-[#051424]">
      <Header
        title={serializedJob ? `Scan Execution #${serializedJob.id.slice(0, 8)}` : `Scan Execution #${params.id}`}
        subtitle="Live streaming container telemetry, pipeline step execution, and SARIF ingestion"
      />
      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <ScanJobConsole job={serializedJob} />
      </div>
    </div>
  );
}
