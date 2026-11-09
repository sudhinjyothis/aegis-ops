import { BaseScannerPlugin } from './base';
import type { ToolId, ScannerCategory, ScanOptions } from '../types';

/**
 * Milestone 3 Stub: Opengrep Adapter
 * Static Application Security Testing (SAST) using open-source Semgrep/Opengrep engine.
 */
export class OpengrepPlugin extends BaseScannerPlugin {
  readonly toolId: ToolId = 'opengrep';
  readonly name = 'Opengrep (SAST)';
  readonly category: ScannerCategory = 'sast';
  readonly description =
    'Fast, open-source static code analysis engine to identify security antipatterns and vulnerabilities.';
  readonly binaryPath: string = process.env.OPENGREP_BINARY_PATH || '/usr/local/bin/opengrep';
  readonly isImplemented = false; // Stub - Active in Milestone 3
  readonly milestone = 3;

  public buildCommand(
    options: ScanOptions,
    reportOutputPath: string
  ): { command: string; args: string[] } {
    return {
      command: this.binaryPath,
      args: ['scan', '--sarif', '--output', reportOutputPath, options.repoDir],
    };
  }
}
