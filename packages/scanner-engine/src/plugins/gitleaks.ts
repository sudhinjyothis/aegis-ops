import { BaseScannerPlugin } from './base';
import type { ToolId, ScannerCategory, ScanOptions } from '../types';

export class GitleaksPlugin extends BaseScannerPlugin {
  readonly toolId: ToolId = 'gitleaks';
  readonly name = 'Gitleaks';
  readonly category: ScannerCategory = 'secret';
  readonly description =
    'Pre-commit and repository secret scanner detecting hardcoded API keys, tokens, and credentials.';
  readonly binaryPath: string = process.env.GITLEAKS_BINARY_PATH || '/usr/local/bin/gitleaks';
  readonly isImplemented = true;
  readonly milestone = 1;

  public buildCommand(
    options: ScanOptions,
    reportOutputPath: string
  ): { command: string; args: string[] } {
    const args: string[] = [
      'detect',
      '--source',
      options.repoDir,
      '--report-format',
      'sarif',
      '--report-path',
      reportOutputPath,
      '--no-banner',
      '--redact',
    ];

    // Optional config overrides
    if (options.config?.baselinePath && typeof options.config.baselinePath === 'string') {
      args.push('--baseline-path', options.config.baselinePath);
    }

    if (options.config?.gitleaksConfigPath && typeof options.config.gitleaksConfigPath === 'string') {
      args.push('--config', options.config.gitleaksConfigPath);
    }

    return {
      command: this.binaryPath,
      args,
    };
  }

  /**
   * Gitleaks returns exit code 0 when clean, and code 1 when secrets/leaks are detected.
   * Both are normal operational outcomes where SARIF is successfully generated.
   */
  protected override isAcceptableExitCode(code: number | null): boolean {
    return code === 0 || code === 1;
  }
}
