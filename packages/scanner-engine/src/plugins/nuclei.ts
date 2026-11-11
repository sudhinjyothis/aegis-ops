import { BaseScannerPlugin } from './base';
import type { ToolId, ScannerCategory, ScanOptions } from '../types';

/**
 * Milestone 5 Stub: Nuclei Adapter
 * Dynamic Application Security Testing (DAST) using community vulnerability templates against live endpoints.
 */
export class NucleiPlugin extends BaseScannerPlugin {
  readonly toolId: ToolId = 'nuclei';
  readonly name = 'Nuclei (DAST)';
  readonly category: ScannerCategory = 'dast';
  readonly description =
    'Fast and customizable vulnerability scanner targeting live web services and API endpoints.';
  readonly binaryPath: string = process.env.NUCLEI_BINARY_PATH || '/usr/local/bin/nuclei';
  readonly isImplemented = true;
  readonly milestone = 5;

  public buildCommand(
    options: ScanOptions,
    reportOutputPath: string
  ): { command: string; args: string[] } {
    const target = options.targetUrl || (options.config?.targetUrl as string) || 'http://localhost';
    return {
      command: this.binaryPath,
      args: ['-target', target, '-sarif-export', reportOutputPath, '-silent'],
    };
  }

  protected override isAcceptableExitCode(code: number | null): boolean {
    return code === 0 || code === 1;
  }
}
