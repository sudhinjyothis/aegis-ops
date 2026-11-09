import React from 'react';
import { Header } from '@/components/layout/header';
import { PlatformSettingsClient } from '@/components/settings/platform-settings-client';

export const dynamic = 'force-dynamic';

export default function SettingsPage() {
  return (
    <div className="flex-1 flex flex-col min-h-screen bg-[#051424]">
      <Header
        title="On-Premises Settings & Engine Integrations"
        subtitle="Standalone binary security pipeline, SCM authentication, forward proxy, and audit retention"
      />
      <div className="p-6 w-full max-w-[1700px] mx-auto">
        <PlatformSettingsClient />
      </div>
    </div>
  );
}

