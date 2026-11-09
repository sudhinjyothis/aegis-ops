import { BaseScannerPlugin } from './base';
import type { ToolId, ScannerCategory, ScanOptions } from '../types';

/**
 * Milestone 4 Stub: Checkov Adapter
 * Infrastructure as Code (IaC) security scanner for Terraform, CloudFormation, Kubernetes, and Helm.
 */
export class CheckovPlugin extends BaseScannerPlugin {
  readonly toolId: ToolId = 'checkov';
  readonly name = 'Checkov (IaC)';
  readonly category: ScannerCategory = 'iac';
  readonly description =
    'Static code analysis for Infrastructure-as-Code to prevent cloud misconfigurations before deployment.';
  readonly binaryPath: string = process.env.CHECKOV_BINARY_PATH || '/usr/local/bin/checkov';
  readonly isImplemented = false; // Stub - Active in Milestone 4
  readonly milestone = 4;

  public buildCommand(
    options: ScanOptions,
    reportOutputPath: string
  ): { command: string; args: string[] } {
    return {
      command: this.binaryPath,
      args: ['-d', options.repoDir, '--output', 'sarif', '--output-file-path', reportOutputPath],
    };
  }
}
