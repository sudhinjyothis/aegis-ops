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
  readonly isImplemented = true;
  readonly milestone = 3;

  public buildCommand(
    options: ScanOptions,
    reportOutputPath: string
  ): { command: string; args: string[] } {
    const args = ['scan', '--sarif', '--output', reportOutputPath, '--no-git-ignore'];

    if (options.config?.rulesPath && typeof options.config.rulesPath === 'string') {
      args.push('--config', options.config.rulesPath);
    } else {
      args.push('--config', 'auto');
    }

    args.push(options.repoDir);

    return {
      command: this.binaryPath,
      args,
    };
  }

  protected override isAcceptableExitCode(code: number | null): boolean {
    return code === 0 || code === 1;
  }
}
