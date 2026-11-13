import { BaseScannerPlugin } from './base';
import type { ToolId, ScannerCategory, ScanOptions } from '../types';

/**
 * Nuclei DAST Scanner Plugin
 * Dynamic Application Security Testing (DAST) using curated vulnerability templates
 * against live web services, staging APIs, and target endpoints.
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
    const target =
      options.targetUrl ||
      (options.config?.targetUrl as string) ||
      'http://localhost';

    const rateLimit = Number(options.config?.rateLimit || 100);
    const profile = String(options.config?.profile || 'owasp').toLowerCase();
    const authHeader = options.config?.authHeader as string | undefined;
    const cookie = options.config?.cookie as string | undefined;
    const customHeaders = options.config?.customHeaders as Record<string, string> | undefined;

    const args: string[] = [
      '-target',
      target,
      '-sarif-export',
      reportOutputPath,
      '-rate-limit',
      String(rateLimit),
      '-concurrency',
      '25',
      '-timeout',
      '10',
      '-silent',
      '-no-interactsh', // ensure headless execution without blocking
    ];

    // Configure profile tags
    switch (profile) {
      case 'web_app':
      case 'web':
        // Full OWASP Top 10 Web Application vulnerability suite (XSS, SQLi, SSRF, LFI, RCE, IDOR, Traversal)
        args.push('-tags', 'owasp-top-10,xss,sqli,lfi,rce,ssrf,traversal,injection,cors,auth-bypass');
        break;
      case 'api':
      case 'owasp_api':
        // OWASP API Security Top 10 (REST, GraphQL, JWT, BOLA, OpenAPI, Auth)
        args.push('-tags', 'owasp-top-10,api,graphql,jwt,token,auth,swagger,openapi');
        break;
      case 'owasp':
        // Combined OWASP Web App & API Top 10
        args.push('-tags', 'owasp-top-10,xss,sqli,lfi,rce,ssrf,api,injection,cors,auth-bypass');
        break;
      case 'cve':
        args.push('-tags', 'cve,rce,critical,high');
        break;
      case 'misconfig':
        args.push('-tags', 'misconfig,exposure,config,ssl,header,panel,disclosure');
        break;
      case 'quick':
        args.push('-tags', 'cve,misconfig,exposure');
        break;
      case 'full':
      default:
        // Run standard comprehensive Nuclei template set across all web app, API, and infra templates
        break;
    }

    // Add authorization header if configured
    if (authHeader && authHeader.trim()) {
      const headerVal = authHeader.toLowerCase().startsWith('bearer ')
        ? authHeader.trim()
        : `Bearer ${authHeader.trim()}`;
      args.push('-H', `Authorization: ${headerVal}`);
    }

    // Add cookie header if configured
    if (cookie && cookie.trim()) {
      args.push('-H', `Cookie: ${cookie.trim()}`);
    }

    // Add any custom headers
    if (customHeaders && typeof customHeaders === 'object') {
      for (const [key, value] of Object.entries(customHeaders)) {
        if (key && value) {
          args.push('-H', `${key.trim()}: ${String(value).trim()}`);
        }
      }
    }

    return {
      command: this.binaryPath,
      args,
    };
  }

  protected override isAcceptableExitCode(code: number | null): boolean {
    return code === 0 || code === 1;
  }
}
