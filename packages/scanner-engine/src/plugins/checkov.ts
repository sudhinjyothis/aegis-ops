import * as path from 'path';
import { BaseScannerPlugin } from './base';
import type { ToolId, ScannerCategory, ScanOptions } from '../types';

/**
 * Checkov Adapter: Infrastructure as Code (IaC) security scanner
 */
export class CheckovPlugin extends BaseScannerPlugin {
  readonly toolId: ToolId = 'checkov';
  readonly name = 'Checkov (IaC)';
  readonly category: ScannerCategory = 'iac';
  readonly description =
    'Static code analysis for Infrastructure-as-Code to prevent cloud misconfigurations before deployment.';
  readonly binaryPath: string = process.env.CHECKOV_BINARY_PATH || '/usr/local/bin/checkov';
  readonly isImplemented = true;
  readonly milestone = 4;

  public buildCommand(
    options: ScanOptions,
    reportOutputPath: string
  ): { command: string; args: string[] } {
    const outputDir = path.dirname(reportOutputPath);
    return {
      command: this.binaryPath,
      args: [
        '-d',
        options.repoDir,
        '--output',
        'sarif',
        '--output-file-path',
        outputDir,
        '--soft-fail',
        '--compact',
      ],
    };
  }

  protected override isAcceptableExitCode(code: number | null): boolean {
    return code === 0 || code === 1 || code === 2;
  }
}
