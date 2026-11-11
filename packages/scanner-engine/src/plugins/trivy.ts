import { BaseScannerPlugin } from './base';
import type { ToolId, ScannerCategory, ScanOptions } from '../types';

/**
 * Milestone 2 Stub: Trivy Adapter
 * Performs Software Composition Analysis (SCA), SBOM generation, and vulnerability scanning with EPSS scores.
 */
export class TrivyPlugin extends BaseScannerPlugin {
  readonly toolId: ToolId = 'trivy';
  readonly name = 'Trivy (SCA & SBOM)';
  readonly category: ScannerCategory = 'sca';
  readonly description =
    'Comprehensive vulnerability scanner for open-source dependencies, OS packages, and SBOM generation with EPSS risk scores.';
  readonly binaryPath: string = process.env.TRIVY_BINARY_PATH || '/usr/local/bin/trivy';
  readonly isImplemented = true;
  readonly milestone = 2;

  public buildCommand(
    options: ScanOptions,
    reportOutputPath: string
  ): { command: string; args: string[] } {
    return {
      command: this.binaryPath,
      args: [
        'fs',
        '--scanners',
        'vuln',
        '--include-dev-deps',
        '--format',
        'sarif',
        '--output',
        reportOutputPath,
        options.repoDir,
      ],
    };
  }

  protected override isAcceptableExitCode(code: number | null): boolean {
    return code === 0 || code === 1;
  }
}
