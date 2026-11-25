import { NextRequest, NextResponse } from 'next/server';
import { getSystemSetting, setSystemSetting } from '@aegisops/db';
import PgBoss from 'pg-boss';

export const dynamic = 'force-dynamic';

const VALID_ENGINE_IDS = ['gitleaks', 'trivy', 'opengrep', 'checkov', 'nuclei', 'katana'] as const;
type EngineId = (typeof VALID_ENGINE_IDS)[number];

const ENGINE_BINARY_PATHS: Record<EngineId, string> = {
  gitleaks:  '/usr/local/bin/gitleaks',
  trivy:     '/usr/local/bin/trivy',
  opengrep:  '/usr/local/bin/opengrep',
  checkov:   '/usr/local/bin/checkov',
  nuclei:    '/usr/local/bin/nuclei',
  katana:    '/usr/local/bin/katana',
};

const ENGINE_UPDATE_QUEUE = 'engine-update';

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { engineId, downloadUrl, targetVersion } = body as {
      engineId: string;
      downloadUrl?: string;
      targetVersion?: string;
    };

    if (!engineId || !VALID_ENGINE_IDS.includes(engineId as EngineId)) {
      return NextResponse.json(
        { error: `Invalid engineId. Must be one of: ${VALID_ENGINE_IDS.join(', ')}` },
        { status: 400 }
      );
    }

    const effectiveDownloadUrl = engineId === 'checkov' ? (downloadUrl || 'pip') : downloadUrl;

    if (!effectiveDownloadUrl || !targetVersion) {
      return NextResponse.json(
        { error: 'downloadUrl and targetVersion are required' },
        { status: 400 }
      );
    }

    // Check runner is online
    const rawTelemetry = await getSystemSetting('runner_telemetry');
    if (!rawTelemetry) {
      return NextResponse.json(
        { error: 'Runner is offline. Cannot enqueue engine update.' },
        { status: 503 }
      );
    }
    const telemetry = JSON.parse(rawTelemetry);
    const heartbeatAge = Math.round(
      (Date.now() - new Date(telemetry.lastHeartbeat ?? 0).getTime()) / 1000
    );
    if (telemetry.status !== 'online' || heartbeatAge > 45) {
      return NextResponse.json(
        { error: 'Runner is offline. Cannot enqueue engine update.' },
        { status: 503 }
      );
    }

    // Check no active update already in progress for this engine
    const rawUpdateStatus = await getSystemSetting('engine_update_status');
    const updateStatusMap = rawUpdateStatus ? JSON.parse(rawUpdateStatus) : {};
    const existing = updateStatusMap[engineId];
    if (existing && ['checking', 'downloading', 'installing'].includes(existing.status)) {
      return NextResponse.json(
        { error: `Engine ${engineId} update already in progress (status: ${existing.status})` },
        { status: 409 }
      );
    }

    // Mark as 'checking' immediately so the UI reflects it
    updateStatusMap[engineId] = {
      status: 'checking',
      startedAt: new Date().toISOString(),
    };
    await setSystemSetting('engine_update_status', JSON.stringify(updateStatusMap));

    // Enqueue the update job via pg-boss
    const connectionString = process.env.DATABASE_URL;
    if (!connectionString) {
      return NextResponse.json({ error: 'DATABASE_URL not configured' }, { status: 500 });
    }

    const boss = new PgBoss({ connectionString });
    await boss.start();

    const jobId = await boss.send(ENGINE_UPDATE_QUEUE, {
      engineId,
      targetVersion,
      downloadUrl: effectiveDownloadUrl,
      binaryPath: ENGINE_BINARY_PATHS[engineId as EngineId],
    });

    await boss.stop({ destroy: false });

    return NextResponse.json({ queued: true, jobId }, { status: 202 });
  } catch (err: any) {
    return NextResponse.json({ error: err.message }, { status: 500 });
  }
}

