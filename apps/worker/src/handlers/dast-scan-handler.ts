import * as os from 'os';
import { db, schema, upsertScanFindings } from '@aegisops/db';
import { eq } from 'drizzle-orm';
import { ScannerRegistry } from '@aegisops/scanner-engine';

export interface DastScanPayload {
  scanId: string;
  targetId: string;
  targetUrl: string;
  profile?: string;
  scanProfile?: 'fast' | 'full-crawl';
  zapScanMode?: 'baseline' | 'traditional-active' | 'api';
  openApiUrl?: string;
  maxSpiderDurationMins?: number;
  maxActiveScanDurationMins?: number;
  rateLimit?: number;
  allowedDomains?: string;
  crawlDepth?: number;
  excludeRegex?: string;
  authType?: string;
  encryptedAuthPayload?: string;
  authHeader?: string;
  cookie?: string;
  customHeaders?: Record<string, string>;
  projectId?: string | null;
}

export async function handleDastScanJob(payload: DastScanPayload): Promise<void> {
  const {
    scanId,
    targetId,
    targetUrl,
    profile = 'web_app',
    scanProfile = 'fast',
    zapScanMode,
    openApiUrl,
    maxSpiderDurationMins = 3,
    maxActiveScanDurationMins = 10,
    rateLimit = 100,
    allowedDomains,
    crawlDepth = 3,
    excludeRegex = '.*logout.*|.*signout.*|.*destroy.*',
    authType = 'none',
    encryptedAuthPayload,
    authHeader,
    cookie,
    customHeaders,
    projectId,
  } = payload;

  const effectiveZapMode =
    zapScanMode || (scanProfile === 'fast' ? 'baseline' : 'traditional-active');

  const startTime = Date.now();
  console.log(`[DAST Worker] Starting OWASP ZAP DAST scan job ${scanId} for target "${targetUrl}" (mode: ${effectiveZapMode}, auth: ${authType})...`);

  try {
    let accumulatedLogs = `[INF] Initializing AegisOps OWASP ZAP DAST runner for target "${targetUrl}"...\n[INF] Mode: ${effectiveZapMode.toUpperCase()} • Auth: ${authType.toUpperCase()}\n[INF] Engine: OWASP ZAP Automation Framework (Lightweight Protocol/API Mode)\n`;
    let lastFlushTime = Date.now();

    const onLog = async (chunk: string) => {
      accumulatedLogs += chunk;
      console.log(`[DAST Worker ${scanId.slice(0, 8)}] ${chunk.trim()}`);

      const now = Date.now();
      if (now - lastFlushTime > 2000) {
        lastFlushTime = now;
        try {
          await db
            .update(schema.dastScans)
            .set({
              logs: accumulatedLogs.slice(-200000),
              updatedAt: new Date(),
            })
            .where(eq(schema.dastScans.id, scanId));
        } catch {}
      }
    };

    // 1. Mark scan as running
    await db
      .update(schema.dastScans)
      .set({
        status: 'running',
        startedAt: new Date(),
        logs: accumulatedLogs,
        updatedAt: new Date(),
      })
      .where(eq(schema.dastScans.id, scanId));

    await db
      .update(schema.dastTargets)
      .set({
        status: 'scanning',
        updatedAt: new Date(),
      })
      .where(eq(schema.dastTargets.id, targetId));

    // 2. Resolve OWASP ZAP plugin
    const plugin = ScannerRegistry.get('zap');
    if (!plugin) {
      throw new Error('OWASP ZAP DAST scanner engine is not registered in worker.');
    }

    // 3. Execute OWASP ZAP scan with real-time log callback
    const executionResult = await plugin.execute({
      projectId: projectId || 'dast-standalone',
      scanJobId: scanId,
      repoDir: os.tmpdir(),
      targetUrl,
      config: {
        targetUrl,
        profile,
        scanProfile,
        zapScanMode: effectiveZapMode,
        openApiUrl,
        maxSpiderDurationMins,
        maxActiveScanDurationMins,
        rateLimit,
        allowedDomains,
        crawlDepth,
        excludeRegex,
        authType,
        encryptedAuthPayload,
        authHeader,
        cookie,
        customHeaders,
      },
      onLog,
      timeoutMs: (maxSpiderDurationMins + maxActiveScanDurationMins + 5) * 60 * 1000,
    });

    const durationMs = Date.now() - startTime;
    const findings = executionResult.findings || [];
    const crawledUrls = executionResult.crawledUrls || [];

    if (executionResult.stdout && !accumulatedLogs.includes(executionResult.stdout)) {
      accumulatedLogs += '\n' + executionResult.stdout;
    }
    if (executionResult.stderr) {
      accumulatedLogs += '\n' + executionResult.stderr;
    }
    if (crawledUrls.length > 0) {
      accumulatedLogs += `\n[INF] Discovered and audited ${crawledUrls.length} crawled attack surface links:\n${crawledUrls.map((u) => `  - ${u}`).join('\n')}\n`;
    }
    accumulatedLogs += `\n[INF] Scan execution completed in ${Math.round(durationMs / 1000)}s. Identified ${findings.length} findings across ${crawledUrls.length} links.\n`;

    // 4. Calculate severity distribution
    let criticalCount = 0;
    let highCount = 0;
    let mediumCount = 0;
    let lowCount = 0;

    for (const f of findings) {
      const sev = (f.severity || '').toUpperCase();
      if (sev === 'CRITICAL') criticalCount++;
      else if (sev === 'HIGH') highCount++;
      else if (sev === 'MEDIUM') mediumCount++;
      else if (sev === 'LOW') lowCount++;
    }

    console.log(
      `[DAST Worker] OWASP ZAP scan finished in ${durationMs}ms with ${findings.length} findings (Crit: ${criticalCount}, High: ${highCount}, Med: ${mediumCount}, Low: ${lowCount}).`
    );

    // 5. If associated with a registered project, upsert into global findings table
    if (projectId) {
      try {
        await upsertScanFindings(
          projectId,
          scanId,
          findings.map((f) => ({
            toolId: 'zap',
            ruleId: f.ruleId,
            ruleName: f.ruleName,
            severity: f.severity,
            title: f.title,
            description: f.description,
            filePath: f.filePath || targetUrl,
            startLine: f.startLine,
            endLine: f.endLine,
            startColumn: f.startColumn,
            endColumn: f.endColumn,
            snippet: f.snippet,
            fingerprint: f.fingerprint,
            status: f.status,
            rawSarif: f.rawSarif,
            cveId: f.cveId,
            cvssScore: f.cvssScore,
          }))
        );
      } catch (err) {
        console.warn('[DAST Worker] Could not link DAST findings to project findings table:', err);
      }
    }

    // 6. Update scan and target records
    const targetStatus = findings.length > 0 ? 'vulnerable' : 'passed';

    await db
      .update(schema.dastScans)
      .set({
        status: 'completed',
        completedAt: new Date(),
        durationMs,
        findingsCount: findings.length,
        criticalCount,
        highCount,
        mediumCount,
        lowCount,
        rawFindings: findings as any,
        crawledUrls: crawledUrls as any,
        logs: accumulatedLogs.slice(-200000),
        updatedAt: new Date(),
      })
      .where(eq(schema.dastScans.id, scanId));

    await db
      .update(schema.dastTargets)
      .set({
        status: targetStatus,
        lastScanAt: new Date(),
        lastFindingsCount: findings.length,
        updatedAt: new Date(),
      })
      .where(eq(schema.dastTargets.id, targetId));

    console.log(`[DAST Worker] Job ${scanId} successfully finalized.`);
  } catch (error: any) {
    const errorMsg = error?.message || 'Unknown DAST scan execution error';
    console.error(`[DAST Worker] Scan job ${scanId} failed:`, errorMsg);
    accumulatedLogs += `\n[ERR] Scan job failed: ${errorMsg}\n`;

    await db
      .update(schema.dastScans)
      .set({
        status: 'failed',
        errorMessage: errorMsg,
        logs: accumulatedLogs.slice(-200000),
        completedAt: new Date(),
        durationMs: Date.now() - startTime,
        updatedAt: new Date(),
      })
      .where(eq(schema.dastScans.id, scanId));

    await db
      .update(schema.dastTargets)
      .set({
        status: 'failed',
        updatedAt: new Date(),
      })
      .where(eq(schema.dastTargets.id, targetId));
  }
}

