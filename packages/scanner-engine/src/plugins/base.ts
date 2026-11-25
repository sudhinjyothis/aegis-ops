import { spawn } from 'child_process';
import * as fs from 'fs/promises';
import * as path from 'path';
import * as os from 'os';
import type {
  ScannerPlugin,
  ToolId,
  ScannerCategory,
  ScanOptions,
  ScanExecutionResult,
  NormalizedFinding,
} from '../types';
import { SarifNormalizer } from '../normalizer/sarif-normalizer';

export abstract class BaseScannerPlugin implements ScannerPlugin {
  abstract readonly toolId: ToolId;
  abstract readonly name: string;
  abstract readonly category: ScannerCategory;
  abstract readonly description: string;
  abstract readonly binaryPath: string;
  abstract readonly isImplemented: boolean;
  abstract readonly milestone: number;

  public async isAvailable(): Promise<boolean> {
    try {
      await fs.access(this.binaryPath, fs.constants.X_OK);
      return true;
    } catch {
      return false;
    }
  }

  abstract buildCommand(
    options: ScanOptions,
    reportOutputPath: string
  ): { command: string; args: string[] };

  public parseSarif(rawSarif: string | Record<string, unknown>): NormalizedFinding[] {
    return SarifNormalizer.normalize(this.toolId, rawSarif);
  }

  /**
   * Safe subprocess execution with timeout, output capture, and temporary SARIF file management
   */
  public async execute(options: ScanOptions): Promise<ScanExecutionResult> {
    if (!this.isImplemented) {
      return {
        toolId: this.toolId,
        success: false,
        exitCode: null,
        stdout: '',
        stderr: '',
        durationMs: 0,
        reportPath: '',
        findings: [],
        error: `Scanner ${this.name} is a Milestone ${this.milestone} stub and is not yet active.`,
      };
    }

    const startTime = Date.now();
    const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), `aegisops-${this.toolId}-`));
    const reportOutputPath = path.join(tempDir, `report-${options.scanJobId}.sarif`);

    const { command, args } = this.buildCommand(options, reportOutputPath);
    const timeoutMs = options.timeoutMs || 300000; // 5 minutes default

    return new Promise<ScanExecutionResult>((resolve) => {
      let stdout = '';
      let stderr = '';
      let timedOut = false;

      const child = spawn(command, args, {
        cwd: options.repoDir,
      });

      child.stdout.on('data', (data) => {
        const chunk = data.toString();
        stdout += chunk;
        if (options.onLog) {
          try {
            options.onLog(chunk);
          } catch {}
        }
      });

      child.stderr.on('data', (data) => {
        const chunk = data.toString();
        stderr += chunk;
        if (options.onLog) {
          try {
            options.onLog(chunk);
          } catch {}
        }
      });

      const timer = setTimeout(() => {
        timedOut = true;
        child.kill('SIGTERM');
        setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {}
        }, 4000);
      }, timeoutMs);

      child.on('error', async (err) => {
        clearTimeout(timer);
        const durationMs = Date.now() - startTime;
        await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
        resolve({
          toolId: this.toolId,
          success: false,
          exitCode: -1,
          stdout,
          stderr: stderr + '\n' + err.message,
          durationMs,
          reportPath: '',
          findings: [],
          error: err.message,
        });
      });

      child.on('close', async (exitCode) => {
        clearTimeout(timer);
        const durationMs = Date.now() - startTime;
        const code = exitCode !== null ? exitCode : (timedOut ? -1 : 0);

        // Check if this exit code is an acceptable "vulnerabilities found" code
        const isAcceptableExit = this.isAcceptableExitCode(code);

        let findings: NormalizedFinding[] = [];
        let rawReportObj: Record<string, unknown> | null = null;

        try {
          // Read generated SARIF report file if present
          let actualReportPath = reportOutputPath;
          let fileExists = await fs
            .access(actualReportPath)
            .then(() => true)
            .catch(() => false);

          if (!fileExists) {
            // Checkov and other tools may output to <tempDir>/results_sarif.sarif
            const altPath = path.join(tempDir, 'results_sarif.sarif');
            if (await fs.access(altPath).then(() => true).catch(() => false)) {
              actualReportPath = altPath;
              fileExists = true;
            }
          }

          if (fileExists) {
            const fileContent = await fs.readFile(actualReportPath, 'utf-8');
            if (fileContent.trim().length > 0) {
              rawReportObj = JSON.parse(fileContent);
              findings = this.parseSarif(rawReportObj!);
            }
          } else if (stdout.trim().startsWith('{') || stdout.trim().startsWith('[')) {
            // Some tools stream SARIF directly to stdout
            rawReportObj = JSON.parse(stdout);
            findings = this.parseSarif(rawReportObj!);
          }
        } catch (parseErr) {
          console.error(`[${this.toolId}] Failed to parse SARIF output:`, parseErr);
        } finally {
          // Cleanup temporary output directory
          await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
        }

        const hasFatalError = Boolean(!isAcceptableExit || timedOut);

        resolve({
          toolId: this.toolId,
          success: !hasFatalError,
          exitCode: code,
          stdout,
          stderr,
          durationMs,
          reportPath: reportOutputPath,
          findings,
          rawSarifReport: rawReportObj,
          error: timedOut
            ? 'Execution timed out'
            : hasFatalError
            ? stderr || `Process failed with exit code ${code}`
            : undefined,
        });
      });
    });
  }

  /**
   * Override in sub-classes where non-zero exit codes signal findings rather than crash
   */
  protected isAcceptableExitCode(code: number | null): boolean {
    return code === 0;
  }
}
