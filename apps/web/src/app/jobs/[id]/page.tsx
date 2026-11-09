import React from 'react';
import { Header } from '@/components/layout/header';
import { ScanJobConsole } from '@/components/jobs/scan-job-console';

export const dynamic = 'force-dynamic';

export default function ScanJobDetailPage({ params }: { params: { id: string } }) {
  return (
    <div className="flex-1 flex flex-col min-h-screen bg-[#051424]">
      <Header
        title={`Scan Execution #${params.id}`}
        subtitle="Live streaming container telemetry, pipeline step execution, and SARIF ingestion"
      />
      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <ScanJobConsole />
      </div>
    </div>
  );
}

