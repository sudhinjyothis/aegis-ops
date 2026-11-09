import { boss, QUEUE_NAME } from './boss';
import { handleScanJob, type ScanJobPayload } from './handlers/scan-job-handler';
import { ScannerRegistry } from '@aegisops/scanner-engine';

async function startWorker() {
  console.log('====================================================');
  console.log('       AegisOps Security Scanner Worker Starting    ');
  console.log('====================================================');

  const availMap = await ScannerRegistry.getAvailabilityMap();
  console.log('Scanner Binary Availability:');
  for (const [tool, isAvail] of Object.entries(availMap)) {
    console.log(`  - ${tool.padEnd(10)}: ${isAvail ? 'AVAILABLE (OK)' : 'NOT FOUND / STUB'}`);
  }

  boss.on('error', (error) => {
    console.error('[pg-boss] Error:', error);
  });

  await boss.start();
  console.log(`[Worker] Connected to PostgreSQL queue: "${QUEUE_NAME}"`);

  await boss.work<ScanJobPayload>(QUEUE_NAME, async (job) => {
    console.log(`[Worker] Received job ${job.id} for project ${job.data.projectId}`);
    await handleScanJob(job.data);
  });

  console.log('[Worker] Listening for incoming scan jobs...');

  // Graceful shutdown
  const shutdown = async () => {
    console.log('\n[Worker] Gracefully shutting down worker...');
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
