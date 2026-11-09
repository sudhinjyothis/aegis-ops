import { execFile } from 'child_process';
import { promisify } from 'util';
import * as fs from 'fs/promises';
import * as path from 'path';
import { db, schema, upsertScanFindings, getSystemSetting } from '@aegisops/db';
import { eq, and } from 'drizzle-orm';
import { ScannerRegistry } from '@aegisops/scanner-engine';
import type { ToolId } from '@aegisops/scanner-engine';

const execFileAsync = promisify(execFile);

export interface ScanJobPayload {
  scanJobId: string;
  projectId: string;
  toolId: ToolId;
  repoUrl: string;
  commitSha?: string;
  branch?: string;
}

export async function handleScanJob(payload: ScanJobPayload): Promise<void> {
  const { scanJobId, projectId, toolId, repoUrl, commitSha, branch } = payload;
  console.log(`[Worker] Starting scan job ${scanJobId} for project ${projectId} with tool ${toolId}`);

  const workDir = process.env.SCANNER_WORK_DIR || '/tmp/aegisops-scans';
  const targetDir = path.join(workDir, `job-${scanJobId}`);
  const startTime = Date.now();

  try {
    // 1. Verify project tool integration is enabled
    const integration = await db.query.projectIntegrations.findFirst({
      where: and(
        eq(schema.projectIntegrations.projectId, projectId),
        eq(schema.projectIntegrations.toolId, toolId)
      ),
    });

    if (integration && !integration.enabled) {
      console.warn(`[Worker] Tool ${toolId} is explicitly DISABLED for project ${projectId}. Cancelling job.`);
      await db
        .update(schema.scanJobs)
        .set({
          status: 'cancelled',
          errorMessage: `Scanner ${toolId} is disabled in project integration settings.`,
          updatedAt: new Date(),
        })
        .where(eq(schema.scanJobs.id, scanJobId));
      return;
    }

    // 2. Mark job as running
    await db
      .update(schema.scanJobs)
      .set({
        status: 'running',
        startedAt: new Date(),
        updatedAt: new Date(),
      })
      .where(eq(schema.scanJobs.id, scanJobId));

    // 3. Prepare clean checkout directory
    await fs.mkdir(targetDir, { recursive: true });

    let cloneUrl = repoUrl;
    try {
      const githubToken =
        (await getSystemSetting('github_token')) ||
        process.env.GITHUB_TOKEN ||
        process.env.GITHUB_PAT ||
        '';

      if (githubToken && repoUrl.includes('github.com') && !repoUrl.includes('@')) {
        cloneUrl = repoUrl.replace('https://github.com/', `https://x-access-token:${githubToken}@github.com/`);
      }
    } catch {
      // Ignore if DB not ready
    }

    const safeLoggedUrl = cloneUrl.replace(/x-access-token:[^@]+@/, 'x-access-token:***@');
    console.log(`[Worker] Cloning repository ${safeLoggedUrl} into ${targetDir}...`);
    // Shallow clone to optimize bandwidth and speed
    const cloneArgs = ['clone', '--depth', '1'];
    if (branch) {
      cloneArgs.push('--branch', branch);
    }
    cloneArgs.push(cloneUrl, targetDir);

    await execFileAsync('git', cloneArgs, { timeout: 120000 });

    // 4. Resolve scanner plugin from registry
    const plugin = ScannerRegistry.get(toolId);
    if (!plugin) {
      throw new Error(`Unsupported security scanner tool: ${toolId}`);
    }

    // 5. Execute scanner plugin
    console.log(`[Worker] Executing scanner plugin: ${plugin.name}...`);
    const executionResult = await plugin.execute({
      projectId,
      scanJobId,
      repoDir: targetDir,
      config: integration?.config,
      timeoutMs: 300000,
    });

    if (!executionResult.success) {
      throw new Error(executionResult.error || 'Scanner execution failed with non-zero exit code.');
    }

    console.log(
      `[Worker] Scan completed in ${executionResult.durationMs}ms. Found ${executionResult.findings.length} findings.`
    );

    // 6. Deduplicate & upsert normalized findings into PostgreSQL
    await upsertScanFindings(
      projectId,
      scanJobId,
      executionResult.findings.map((f) => ({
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

    // 7. Update scan job status to completed
    await db
      .update(schema.scanJobs)
      .set({
        status: 'completed',
        completedAt: new Date(),
        durationMs: Date.now() - startTime,
        findingsCount: executionResult.findings.length,
        rawReport: executionResult.rawSarifReport as Record<string, unknown>,
        updatedAt: new Date(),
      })
      .where(eq(schema.scanJobs.id, scanJobId));

    console.log(`[Worker] Scan job ${scanJobId} finished successfully.`);
  } catch (error: any) {
    const scrubbedError = (error?.message || 'Unknown scan worker error').replace(
      /x-access-token:[^@]+@/g,
      'x-access-token:***@'
    );
    console.error(`[Worker] Scan job ${scanJobId} failed:`, scrubbedError);
    await db
      .update(schema.scanJobs)
      .set({
        status: 'failed',
        completedAt: new Date(),
        durationMs: Date.now() - startTime,
        errorMessage: scrubbedError,
        updatedAt: new Date(),
      })
      .where(eq(schema.scanJobs.id, scanJobId));
  } finally {
    // 8. Always clean up cloned repository directory
    try {
      await fs.rm(targetDir, { recursive: true, force: true });
    } catch (cleanupErr) {
      console.error(`[Worker] Failed to cleanup temp directory ${targetDir}:`, cleanupErr);
    }
  }
}
