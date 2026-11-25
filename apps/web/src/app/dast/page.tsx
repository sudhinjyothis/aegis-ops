import React from 'react';
import { db, schema } from '@aegisops/db';
import { desc } from 'drizzle-orm';
import { Header } from '@/components/layout/header';
import { DastDashboardClient } from '@/components/dast/dast-dashboard-client';

export const dynamic = 'force-dynamic';

export default async function DastPage() {
  let targets: any[] = [];
  let scans: any[] = [];
  let projects: Array<{ id: string; name: string }> = [];

  try {
    const [rawTargets, rawScans, rawProjects] = await Promise.all([
      db.query.dastTargets.findMany({
        orderBy: [desc(schema.dastTargets.createdAt)],
        with: {
          project: {
            columns: {
              id: true,
              name: true,
            },
          },
        },
      }),
      db.query.dastScans.findMany({
        orderBy: [desc(schema.dastScans.createdAt)],
        limit: 50,
        with: {
          target: {
            columns: {
              id: true,
              name: true,
              environment: true,
            },
          },
          project: {
            columns: {
              id: true,
              name: true,
            },
          },
        },
      }),
      db.query.projects.findMany({
        orderBy: [desc(schema.projects.name)],
        columns: {
          id: true,
          name: true,
        },
      }),
    ]);

    targets = rawTargets.map((t) => ({
      ...t,
      createdAt: t.createdAt.toISOString(),
      updatedAt: t.updatedAt.toISOString(),
      lastScanAt: t.lastScanAt ? t.lastScanAt.toISOString() : null,
    }));

    scans = rawScans.map((s) => ({
      ...s,
      createdAt: s.createdAt.toISOString(),
      updatedAt: s.updatedAt.toISOString(),
      startedAt: s.startedAt ? s.startedAt.toISOString() : null,
      completedAt: s.completedAt ? s.completedAt.toISOString() : null,
    }));

    projects = rawProjects;
  } catch (error) {
    console.error('Error loading DAST dashboard server data:', error);
  }

  return (
    <div className="flex flex-col min-h-screen bg-[#051424]">
      <Header
        title="DAST Dynamic Scanner"
        subtitle="Black-box Web Application & API vulnerability scanning powered by OWASP ZAP (Protocol & API Mode)"
      />
      <main className="flex-1 p-6 max-w-7xl w-full mx-auto">
        <DastDashboardClient
          initialTargets={targets}
          initialScans={scans}
          projects={projects}
        />
      </main>
    </div>
  );
}

