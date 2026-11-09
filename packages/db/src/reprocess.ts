import { pool, db, schema, upsertScanFindings } from './index';
import { SarifNormalizer } from '@aegisops/scanner-engine';
import { eq } from 'drizzle-orm';

async function reprocessScanJobs() {
  console.log('[Reprocess] Starting scan jobs reprocessing...');
  const client = await pool.connect();

  try {
    const jobs = await db.query.scanJobs.findMany({
      where: eq(schema.scanJobs.status, 'completed'),
    });

    console.log(`[Reprocess] Found ${jobs.length} completed scan jobs.`);

    for (const job of jobs) {
      if (!job.rawReport) {
        console.log(`[Reprocess] Job ${job.id} has no rawReport, skipping.`);
        continue;
      }

      console.log(`[Reprocess] Processing job ${job.id} (tool: ${job.toolId})...`);

      // First delete old collapsed findings for this job
      await db
        .delete(schema.findings)
        .where(eq(schema.findings.scanJobId, job.id));

      const normalized = SarifNormalizer.normalize(
        job.toolId as any,
        job.rawReport as Record<string, unknown>
      );

      console.log(`[Reprocess] Normalized ${normalized.length} findings from raw SARIF report.`);

      const upserted = await upsertScanFindings(
        job.projectId,
        job.id,
        normalized.map((f) => ({
          toolId: f.toolId,
          ruleId: f.ruleId,
          ruleName: f.ruleName,
          severity: f.severity,
          title: f.title,
          description: f.description,
          filePath: f.filePath,
          startLine: f.startLine,
          endLine: f.endLine,
          startColumn: f.startColumn,
          endColumn: f.endColumn,
          snippet: f.snippet,
          fingerprint: f.fingerprint,
          status: f.status,
          rawSarif: f.rawSarif,
        }))
      );

      console.log(`[Reprocess] Successfully upserted ${upserted.length} findings for job ${job.id}.`);
    }

    console.log('[Reprocess] Completed successfully!');
  } catch (err) {
    console.error('[Reprocess] Failed:', err);
  } finally {
    client.release();
    await pool.end();
  }
}

reprocessScanJobs();

