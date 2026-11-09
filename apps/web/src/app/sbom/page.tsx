import React from 'react';
import { Header } from '@/components/layout/header';
import { SbomExplorerClient } from '@/components/sbom/sbom-explorer-client';

export const dynamic = 'force-dynamic';

export default function SbomPage() {
  return (
    <div className="flex-1 flex flex-col min-h-screen bg-[#051424]">
      <Header
        title="Software Bill of Materials (SBOM)"
        subtitle="CycloneDX v1.5 inventory, package purl resolution, CVE cross-correlation, and license compliance"
      />
      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <SbomExplorerClient />
      </div>
    </div>
  );
}

