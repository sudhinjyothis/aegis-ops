import { NextResponse } from 'next/server';
import { getSystemSetting } from '@aegisops/db';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const rawTelemetry = await getSystemSetting('runner_telemetry');

    if (!rawTelemetry) {
      return NextResponse.json({
        isOnline: false,
        status: 'offline',
        version: 'v0.1.0',
        scanners: {},
        lastHeartbeat: null,
        heartbeatAgeSeconds: null,
        message: 'Awaiting worker heartbeat check-in...',
      });
    }

    const telemetry = JSON.parse(rawTelemetry);
    const lastHeartbeatTime = telemetry.lastHeartbeat ? new Date(telemetry.lastHeartbeat).getTime() : 0;
    const now = Date.now();
    const heartbeatAgeSeconds = Math.max(0, Math.round((now - lastHeartbeatTime) / 1000));

    // Worker is considered active if heartbeat was within the last 45 seconds
    const isOnline = telemetry.status === 'online' && heartbeatAgeSeconds <= 45;

    return NextResponse.json({
      ...telemetry,
      isOnline,
      status: isOnline ? 'online' : 'offline',
      heartbeatAgeSeconds,
    });
  } catch (err: any) {
    return NextResponse.json(
      { isOnline: false, status: 'error', error: err.message },
      { status: 500 }
    );
  }
}

