import os from 'os';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { boss, QUEUE_NAME } from './boss';
import { handleScanJob, type ScanJobPayload } from './handlers/scan-job-handler';
import { handleDastScanJob, type DastScanPayload } from './handlers/dast-scan-handler';
import { handleEngineUpdateJob, type EngineUpdateJobData } from './jobs/engine-update';
import { VulnerabilityEnricher } from './jobs/enrichment';
import { LicenseEnrichmentJob } from './jobs/license-enrichment';
import { ScannerRegistry } from '@aegisops/scanner-engine';
import { setSystemSetting } from '@aegisops/db';

const execFileAsync = promisify(execFile);

const ENGINE_UPDATE_QUEUE = 'engine-update';

/** Run a binary's version command and extract the semver string from its output. */
async function runVersionCmd(binaryPath: string, args: string[]): Promise<string | null> {
  try {
    const { stdout, stderr } = await execFileAsync(binaryPath, args, { timeout: 15000 });
    const output = (stdout + stderr).trim();
    const match = output.match(/(\d+\.\d+\.\d+)/);
    return match ? `v${match[1]}` : null;
  } catch {
    return null;
  }
}

/** Collect installed versions for all scanner engines. */
async function collectScannerVersions(): Promise<Record<string, string | null>> {
  const zapPlugin = ScannerRegistry.get('zap') as { getVersion?: () => Promise<string | null> } | undefined;
  const [gitleaks, trivy, opengrep, checkov, zap] = await Promise.all([
    runVersionCmd('/usr/local/bin/gitleaks',  ['version']),
    runVersionCmd('/usr/local/bin/trivy',     ['--version']),
    runVersionCmd('/usr/local/bin/opengrep',  ['--version']),
    runVersionCmd('/usr/local/bin/checkov',   ['--version']),
    zapPlugin?.getVersion ? zapPlugin.getVersion() : Promise.resolve(null),
  ]);
  return { gitleaks, trivy, opengrep, checkov, zap };
}

async function publishHeartbeat(
  availMap: Record<string, boolean>,
  scannerVersions: Record<string, string | null>
) {
  try {
    const memUsage = process.memoryUsage();
    const appMemoryMb = Math.round(memUsage.rss / (1024 * 1024));
    const appHeapMb = Math.round(memUsage.heapUsed / (1024 * 1024));

    const telemetry = {
      status: 'online',
      version: 'v0.1.0',
      nodeVersion: process.version,
      platform: os.platform(),
      arch: os.arch(),
      uptimeSeconds: Math.round(process.uptime()),
      appMemoryMb,
      appHeapMb,
      scanners: availMap,
      scannerVersions,
      queueName: QUEUE_NAME,
      lastHeartbeat: new Date().toISOString(),
    };

    await setSystemSetting('runner_telemetry', JSON.stringify(telemetry));
  } catch (err) {
    console.warn('[Worker] Failed to publish heartbeat:', err);
  }
}

async function startWorker() {
  console.log('====================================================');
  console.log('       AegisOps Security Scanner Worker Starting    ');
  console.log('====================================================');

  const availMap = await ScannerRegistry.getAvailabilityMap();
  console.log('Scanner Binary Availability:');
  for (const [tool, isAvail] of Object.entries(availMap)) {
    console.log(`  - ${tool.padEnd(10)}: ${isAvail ? 'AVAILABLE (OK)' : 'NOT FOUND / STUB'}`);
  }

  // Collect installed versions at startup
  console.log('Collecting scanner binary versions...');
  const scannerVersions = await collectScannerVersions();
  for (const [tool, ver] of Object.entries(scannerVersions)) {
    console.log(`  - ${tool.padEnd(10)}: ${ver ?? 'unknown'}`);
  }

  // Publish immediate startup heartbeat with versions
  await publishHeartbeat(availMap, scannerVersions);

  // Periodically re-publish heartbeat (versions may change after engine-update jobs)
  const heartbeatTimer = setInterval(async () => {
    // Re-collect versions every 5 heartbeats (~75s) to pick up updates without
    // slowing down normal heartbeats (each version cmd takes ~500ms)
    const freshVersions = await collectScannerVersions();
    publishHeartbeat(availMap, freshVersions);
  }, 15000);

  boss.on('error', (error) => {
    console.error('[pg-boss] Error:', error);
  });

  await boss.start();
  console.log(`[Worker] Connected to PostgreSQL queue: "${QUEUE_NAME}"`);

  // Register scan job handler
  await boss.work<ScanJobPayload>(QUEUE_NAME, async (job) => {
    console.log(`[Worker] Received job ${job.id} for project ${job.data.projectId}`);
    await handleScanJob(job.data);
  });

  // Register dedicated DAST scan job handler
  await boss.work<DastScanPayload>('dast-scans', async (job) => {
    console.log(`[Worker] Received DAST job ${job.id} for target ${job.data.targetUrl}`);
    await handleDastScanJob(job.data);
  });

  // Register engine-update job handler (single-concurrency to prevent race conditions)
  await boss.work<EngineUpdateJobData>(
    ENGINE_UPDATE_QUEUE,
    { teamSize: 1, teamConcurrency: 1 },
    async (job) => {
      console.log(`[Worker] Engine update job ${job.id}: ${job.data.engineId} -> ${job.data.targetVersion}`);
      await handleEngineUpdateJob(job.data);
    }
  );

  // Register threat intelligence enrichment job handler
  await boss.work('enrichment', async () => {
    console.log('[Worker] Executing threat intelligence enrichment task...');
    await VulnerabilityEnricher.backfillFindings();
  });

  // Run initial threat intelligence and license backfills in background on startup
  setTimeout(() => {
    VulnerabilityEnricher.backfillFindings().catch((err) => {
      console.warn('[Worker] Initial vulnerability enrichment warning:', err);
    });
    LicenseEnrichmentJob.backfillUnknownLicenses().catch((err) => {
      console.warn('[Worker] Initial license enrichment warning:', err);
    });
  }, 3000);

  console.log('[Worker] Listening for incoming scan jobs, engine-update jobs, and enrichment jobs...');

  // Graceful shutdown
  const shutdown = async () => {
    console.log('\n[Worker] Gracefully shutting down worker...');
    clearInterval(heartbeatTimer);
    try {
      await setSystemSetting(
        'runner_telemetry',
        JSON.stringify({
          status: 'offline',
          lastHeartbeat: new Date().toISOString(),
          message: 'Worker gracefully shut down',
        })
      );
    } catch {}
    await boss.stop();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

startWorker().catch((err) => {
  console.error('[Worker] Fatal startup error:', err);
  process.exit(1);
});
