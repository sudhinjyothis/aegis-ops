import { BaseScannerPlugin } from './base';
import type { ToolId, ScannerCategory, ScanOptions } from '../types';

/**
 * Container Image Scanner Adapter (Trivy Image)
 * Performs vulnerability & secret detection across OCI/Docker container image layers,
 * base OS packages (glibc, musl, openssl), and application runtime packages.
 */
export class ContainerPlugin extends BaseScannerPlugin {
  readonly toolId: ToolId = 'container';
  readonly name = 'Trivy (Container Image)';
  readonly category: ScannerCategory = 'container';
  readonly description =
    'Inspects base container layers, OS packages, and packaged binaries for zero-day vulnerabilities inside OCI/Docker images.';
  readonly binaryPath: string = process.env.TRIVY_BINARY_PATH || '/usr/local/bin/trivy';
  readonly isImplemented = true;
  readonly milestone = 2;

  public buildCommand(
    options: ScanOptions,
    reportOutputPath: string
  ): { command: string; args: string[] } {
    const targetImage =
      (options.config?.targetImageTag as string) ||
      (options.config?.imageRepo as string) ||
      (options.config?.imageTag as string) ||
      'app:latest';

    return {
      command: this.binaryPath,
      args: [
        'image',
        '--scanners',
        'vuln,secret',
        '--format',
        'sarif',
        '--output',
        reportOutputPath,
        targetImage,
      ],
    };
  }

  protected override isAcceptableExitCode(code: number | null): boolean {
    return code === 0 || code === 1;
  }
}

