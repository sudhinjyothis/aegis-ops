import * as fs from 'fs/promises';
import * as path from 'path';
import * as crypto from 'crypto';
import { BaseScannerPlugin } from './base';
import type {
  ToolId,
  ScannerCategory,
  ScanOptions,
  ScanExecutionResult,
  NormalizedFinding,
} from '../types';

export type ZapScanMode = 'baseline' | 'traditional-active' | 'api';
export type ZapAuthType = 'none' | 'bearertoken' | 'cookie' | 'header';

const ALGORITHM = 'aes-256-gcm';

function getDerivedKey(customKey?: string): Buffer {
  const secret = customKey || process.env.ENCRYPTION_KEY || 'aegisops-super-secret-encryption-key-32b';
  return crypto.createHash('sha256').update(secret).digest();
}

export function decryptZapAuthPayload<T = any>(encryptedStr: string, customKey?: string): T {
  if (!encryptedStr || typeof encryptedStr !== 'string') {
    throw new Error('Invalid encrypted payload: non-empty string required');
  }

  const parts = encryptedStr.split(':');
  if (parts.length !== 3) {
    throw new Error('Invalid encrypted payload format: expected iv:authTag:ciphertext');
  }

  const [ivHex, authTagHex, cipherHex] = parts;
  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(authTagHex, 'hex');
  const ciphertext = Buffer.from(cipherHex, 'hex');

  const key = getDerivedKey(customKey);
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  const plaintext = decrypted.toString('utf8');

  try {
    return JSON.parse(plaintext) as T;
  } catch {
    return plaintext as unknown as T;
  }
}

export function redactZapSecrets(input: string): string {
  if (!input) return '';
  return input
    .replace(/(apikey=)[^&\s"']+/gi, '$1[REDACTED]')
    .replace(/(authorization:\s*bearer\s+)[^\s"']+/gi, '$1[REDACTED]')
    .replace(/(cookie:\s*)[^\r\n"']+/gi, '$1[REDACTED_COOKIES]');
}

function yamlEscape(val: string): string {
  return JSON.stringify(String(val));
}

function escapeRegexHost(host: string): string {
  return host.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

interface ReplacerRule {
  description: string;
  urlRegex: string;
  headerName: string;
  headerValue: string;
}

function buildReplacerRules(
  authType: ZapAuthType,
  payload: any,
  targetUrl: string
): ReplacerRule[] {
  let hostPattern = '.*';
  try {
    const parsed = new URL(targetUrl);
    hostPattern = `https?://${escapeRegexHost(parsed.hostname)}(:\\d+)?/.*`;
  } catch {}

  const rules: ReplacerRule[] = [];

  if (authType === 'bearertoken') {
    const raw = String(payload?.token || '').trim();
    const token = raw.toLowerCase().startsWith('bearer ') ? raw.slice(7).trim() : raw;
    if (token) {
      rules.push({
        description: 'AegisOps Bearer Token Auth',
        urlRegex: hostPattern,
        headerName: 'Authorization',
        headerValue: `Bearer ${token}`,
      });
    }
  } else if (authType === 'cookie') {
    const cookies = Array.isArray(payload?.cookies)
      ? payload.cookies
      : typeof payload?.cookie === 'string'
      ? payload.cookie.split(';').map((pair: string) => {
          const [k, ...v] = pair.trim().split('=');
          return { key: k.trim(), value: v.join('=').trim() };
        })
      : [];

    const cookieStr = cookies
      .filter((c: any) => c && c.key)
      .map((c: any) => `${c.key}=${c.value || ''}`)
      .join('; ');

    if (cookieStr) {
      rules.push({
        description: 'AegisOps Session Cookie Auth',
        urlRegex: hostPattern,
        headerName: 'Cookie',
        headerValue: cookieStr,
      });
    }
  } else if (authType === 'header') {
    const headersList = Array.isArray(payload?.headers)
      ? payload.headers
      : typeof payload?.customHeaders === 'object' && payload?.customHeaders !== null
      ? Object.entries(payload.customHeaders).map(([k, v]) => ({ key: k, value: String(v) }))
      : [];

    for (const h of headersList) {
      if (h && h.key) {
        rules.push({
          description: `AegisOps Custom Header (${h.key})`,
          urlRegex: hostPattern,
          headerName: String(h.key),
          headerValue: String(h.value || ''),
        });
      }
    }
  }

  return rules;
}

export interface ZapPlanOptions {
  targetUrl: string;
  zapScanMode: ZapScanMode;
  openApiUrl?: string;
  maxSpiderDurationMins: number;
  maxActiveScanDurationMins: number;
  excludeRegex: string;
  workDir: string;
  reportFile: string;
  replacerRules: ReplacerRule[];
}

export function generateZapAutomationPlanYaml(opts: ZapPlanOptions): string {
  const excludeList = opts.excludeRegex
    ? opts.excludeRegex
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean)
    : ['.*logout.*|.*signout.*|.*destroy.*'];

  const lines: string[] = [
    'env:',
    '  contexts:',
    '    - name: "aegisops-context"',
    '      urls:',
    `        - ${yamlEscape(opts.targetUrl)}`,
    '      includePaths: []',
    '      excludePaths:',
  ];

  for (const ex of excludeList) {
    lines.push(`        - ${yamlEscape(ex)}`);
  }

  lines.push(
    '  parameters:',
    '    failOnError: true',
    '    failOnWarning: false',
    '    progressToStdout: false',
    'jobs:'
  );

  if (opts.replacerRules.length > 0) {
    lines.push(
      '  - type: replacer',
      '    parameters:',
      '      deleteAllRules: true',
      '    rules:'
    );
    for (const r of opts.replacerRules) {
      lines.push(
        `      - description: ${yamlEscape(r.description)}`,
        `        url: ${yamlEscape(r.urlRegex)}`,
        '        matchType: "req_header"',
        `        matchString: ${yamlEscape(r.headerName)}`,
        '        matchRegex: false',
        `        replacement: ${yamlEscape(r.headerValue)}`
      );
    }
  }

  if (opts.zapScanMode === 'api') {
    const apiUrl = opts.openApiUrl?.trim() || opts.targetUrl;
    lines.push(
      '  - type: openapi',
      '    parameters:',
      `      apiUrl: ${yamlEscape(apiUrl)}`,
      `      targetUrl: ${yamlEscape(opts.targetUrl)}`,
      '      context: "aegisops-context"'
    );
  } else {
    lines.push(
      '  - type: spider',
      '    parameters:',
      '      context: "aegisops-context"',
      `      maxDuration: ${Math.max(1, Math.round(opts.maxSpiderDurationMins))}`
    );
  }

  lines.push(
    '  - type: passiveScan-wait',
    '    parameters:',
    '      maxDuration: 2'
  );

  if (opts.zapScanMode === 'traditional-active' || opts.zapScanMode === 'api') {
    lines.push(
      '  - type: activeScan',
      '    parameters:',
      '      context: "aegisops-context"',
      `      maxScanDurationInMins: ${Math.max(1, Math.round(opts.maxActiveScanDurationMins))}`
    );
  }

  lines.push(
    '  - type: report',
    '    parameters:',
    '      template: "sarif-json"',
    `      reportDir: ${yamlEscape(opts.workDir)}`,
    `      reportFile: ${yamlEscape(opts.reportFile)}`,
    '      reportTitle: "AegisOps OWASP ZAP DAST Report"'
  );

  return lines.join('\n') + '\n';
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * OWASP ZAP DAST Plugin using ZAP Automation Framework over REST API.
 * Runs in lightweight protocol/API mode (zaproxy:bare) without headless browser overhead.
 */
export class ZapPlugin extends BaseScannerPlugin {
  readonly toolId: ToolId = 'zap';
  readonly name = 'OWASP ZAP (DAST)';
  readonly category: ScannerCategory = 'dast';
  readonly description =
    'Lightweight protocol & API Dynamic Application Security Testing powered by OWASP ZAP Automation Framework.';
  readonly binaryPath: string = process.env.ZAP_DAEMON_URL || 'http://aegisops-zap:8090';
  readonly isImplemented = true;
  readonly milestone = 5;

  private getZapDaemonUrl(): string {
    return (process.env.ZAP_DAEMON_URL || 'http://aegisops-zap:8090').replace(/\/+$/, '');
  }

  private getZapApiKey(): string {
    return process.env.ZAP_API_KEY || 'aegisops-zap-api-key';
  }

  private getSharedWorkspaceRoot(): string {
    return process.env.SCAN_WORKSPACE_DIR || '/tmp/scans';
  }

  public override async isAvailable(): Promise<boolean> {
    try {
      const url = `${this.getZapDaemonUrl()}/JSON/core/view/version/?apikey=${encodeURIComponent(
        this.getZapApiKey()
      )}`;
      const res = await fetch(url, { signal: AbortSignal.timeout(4000) });
      return res.ok;
    } catch {
      return false;
    }
  }

  public async getVersion(): Promise<string | null> {
    try {
      const url = `${this.getZapDaemonUrl()}/JSON/core/view/version/?apikey=${encodeURIComponent(
        this.getZapApiKey()
      )}`;
      const res = await fetch(url, { signal: AbortSignal.timeout(4000) });
      if (!res.ok) return null;
      const data = (await res.json()) as { version?: string };
      return data.version ? (data.version.startsWith('v') ? data.version : `v${data.version}`) : null;
    } catch {
      return null;
    }
  }

  public buildCommand(
    options: ScanOptions,
    reportOutputPath: string
  ): { command: string; args: string[] } {
    return {
      command: 'curl',
      args: [
        `${this.getZapDaemonUrl()}/JSON/automation/action/runPlan/`,
        '--get',
        `--data-urlencode`,
        `filePath=${reportOutputPath}`,
      ],
    };
  }

  public override async execute(options: ScanOptions): Promise<ScanExecutionResult> {
    const startTime = Date.now();
    const targetUrl = (options.targetUrl || (options.config?.targetUrl as string) || '').trim();

    if (!targetUrl) {
      return {
        toolId: this.toolId,
        success: false,
        exitCode: -1,
        stdout: '',
        stderr: 'Target URL is required for OWASP ZAP DAST scanning.',
        durationMs: 0,
        reportPath: '',
        findings: [],
        error: 'Target URL is missing. Configure a Target URL in Repository Settings -> OWASP ZAP (DAST).',
      };
    }

    const zapScanMode: ZapScanMode =
      (options.config?.zapScanMode as ZapScanMode) || 'traditional-active';
    const openApiUrl = (options.config?.openApiUrl as string | undefined)?.trim();
    const maxSpiderDurationMins = Number(options.config?.maxSpiderDurationMins || 3);
    const maxActiveScanDurationMins = Number(options.config?.maxActiveScanDurationMins || 10);
    const excludeRegex = String(
      options.config?.excludeRegex || '.*logout.*|.*signout.*|.*destroy.*'
    );
    const authType: ZapAuthType = (options.config?.authType as ZapAuthType) || 'none';
    const encryptedAuthPayload = options.config?.encryptedAuthPayload as string | undefined;

    const workspaceRoot = this.getSharedWorkspaceRoot();
    const jobWorkDir = path.join(workspaceRoot, options.scanJobId);
    const planFilePath = path.join(jobWorkDir, 'zap-plan.yaml');
    const reportFileName = 'zap-results.sarif';
    const reportOutputPath = path.join(jobWorkDir, reportFileName);

    let logBuffer = '';
    const emitLog = (msg: string) => {
      const safe = redactZapSecrets(msg);
      logBuffer += safe;
      options.onLog?.(safe);
    };

    try {
      // Ensure /tmp/scans/<jobId> exists with 0o777 so unprivileged `zap` (UID 1000) can write SARIF
      await fs.mkdir(jobWorkDir, { recursive: true, mode: 0o777 });
      await fs.chmod(jobWorkDir, 0o777);

      // Decrypt auth credentials in memory if configured
      let replacerRules: ReplacerRule[] = [];
      if (authType !== 'none') {
        let decryptedPayload: any = null;
        if (encryptedAuthPayload && encryptedAuthPayload.includes(':')) {
          try {
            decryptedPayload = decryptZapAuthPayload(encryptedAuthPayload);
          } catch (decErr: any) {
            emitLog(`[ZAP] Warning: Failed to decrypt auth credentials: ${decErr.message}\n`);
          }
        }
        if (!decryptedPayload) {
          decryptedPayload = options.config?.authPayload || {
            token: options.config?.authHeader || options.config?.token,
            cookie: options.config?.cookie,
            cookies: options.config?.cookies,
            customHeaders: options.config?.customHeaders,
            headers: options.config?.headers,
          };
        }
        replacerRules = buildReplacerRules(authType, decryptedPayload, targetUrl);
        if (replacerRules.length > 0) {
          emitLog(
            `[ZAP] Configured ${replacerRules.length} in-memory replacer auth rule(s) (authType="${authType}").\n`
          );
        }
      }

      if (zapScanMode === 'api' && !openApiUrl) {
        throw new Error('OpenAPI Spec URL is required when ZAP Scan Mode is set to "api".');
      }

      const planYaml = generateZapAutomationPlanYaml({
        targetUrl,
        zapScanMode,
        openApiUrl,
        maxSpiderDurationMins,
        maxActiveScanDurationMins,
        excludeRegex,
        workDir: jobWorkDir,
        reportFile: reportFileName,
        replacerRules,
      });

      await fs.writeFile(planFilePath, planYaml, { encoding: 'utf-8', mode: 0o644 });
      emitLog(
        `[ZAP] Generated ephemeral Automation Framework plan (${zapScanMode} mode) for "${targetUrl}".\n`
      );

      const daemonUrl = this.getZapDaemonUrl();
      const apiKey = this.getZapApiKey();

      // Trigger Automation Framework plan
      const runUrl = `${daemonUrl}/JSON/automation/action/runPlan/?apikey=${encodeURIComponent(
        apiKey
      )}&filePath=${encodeURIComponent(planFilePath)}`;

      emitLog(`[ZAP] Dispatching Automation Plan to OWASP ZAP daemon (${daemonUrl})...\n`);
      const runRes = await fetch(runUrl, { signal: AbortSignal.timeout(15000) });
      if (!runRes.ok) {
        const body = await runRes.text().catch(() => '');
        throw new Error(`ZAP runPlan failed with HTTP ${runRes.status}: ${body}`);
      }

      const runJson = (await runRes.json()) as { planId?: string | number; message?: string };
      const planId = runJson.planId;
      if (planId === undefined || planId === null) {
        throw new Error(`ZAP runPlan did not return a planId: ${JSON.stringify(runJson)}`);
      }

      emitLog(`[ZAP] Automation Plan started (planId: ${planId}). Polling progress every 3s...\n`);

      const timeoutMs =
        options.timeoutMs ||
        (maxSpiderDurationMins + maxActiveScanDurationMins + 5) * 60 * 1000;
      const seenMessages = new Set<string>();
      let finished = false;
      let planErrors: string[] = [];

      while (!finished) {
        if (Date.now() - startTime > timeoutMs) {
          throw new Error(`OWASP ZAP Automation Plan timed out after ${Math.round(timeoutMs / 1000)}s.`);
        }

        await sleep(3000);

        const progressUrl = `${daemonUrl}/JSON/automation/view/planProgress/?apikey=${encodeURIComponent(
          apiKey
        )}&planId=${encodeURIComponent(String(planId))}`;

        const progRes = await fetch(progressUrl, { signal: AbortSignal.timeout(10000) });
        if (!progRes.ok) {
          emitLog(`[ZAP] Warning: planProgress returned HTTP ${progRes.status}, retrying...\n`);
          continue;
        }

        const prog = (await progRes.json()) as {
          started?: string;
          finished?: string;
          info?: string[];
          warn?: string[];
          error?: string[];
        };

        for (const msg of prog.info || []) {
          const key = `INF:${msg}`;
          if (!seenMessages.has(key)) {
            seenMessages.add(key);
            emitLog(`[ZAP] ${msg}\n`);
          }
        }
        for (const msg of prog.warn || []) {
          const key = `WRN:${msg}`;
          if (!seenMessages.has(key)) {
            seenMessages.add(key);
            emitLog(`[ZAP] [WARN] ${msg}\n`);
          }
        }
        for (const msg of prog.error || []) {
          const key = `ERR:${msg}`;
          if (!seenMessages.has(key)) {
            seenMessages.add(key);
            emitLog(`[ZAP] [ERR] ${msg}\n`);
          }
        }

        if (prog.error && prog.error.length > 0) {
          planErrors = prog.error;
        }

        if (prog.finished && String(prog.finished).trim().length > 0) {
          finished = true;
          emitLog(`[ZAP] Automation Plan finished at ${prog.finished}.\n`);
        }
      }

      if (planErrors.length > 0) {
        throw new Error(`ZAP Automation Plan reported errors: ${planErrors.join('; ')}`);
      }

      // Parse SARIF report
      let findings: NormalizedFinding[] = [];
      let rawReportObj: Record<string, unknown> | null = null;

      const sarifExists = await fs
        .access(reportOutputPath)
        .then(() => true)
        .catch(() => false);

      if (sarifExists) {
        const content = await fs.readFile(reportOutputPath, 'utf-8');
        if (content.trim()) {
          rawReportObj = JSON.parse(content);
          findings = this.parseSarif(rawReportObj!);
        }
      } else {
        emitLog(`[ZAP] Warning: Expected SARIF report not found at ${reportOutputPath}.\n`);
      }

      const durationMs = Date.now() - startTime;
      emitLog(`[ZAP] Parsed ${findings.length} SARIF findings in ${Math.round(durationMs / 1000)}s.\n`);

      return {
        toolId: this.toolId,
        success: true,
        exitCode: 0,
        stdout: logBuffer,
        stderr: '',
        durationMs,
        reportPath: reportOutputPath,
        findings,
        rawSarifReport: rawReportObj,
        crawledUrls: [targetUrl],
      };
    } catch (err: any) {
      const durationMs = Date.now() - startTime;
      emitLog(`[ZAP] Scan failed: ${err.message}\n`);
      return {
        toolId: this.toolId,
        success: false,
        exitCode: -1,
        stdout: logBuffer,
        stderr: err.message,
        durationMs,
        reportPath: '',
        findings: [],
        error: err.message,
      };
    } finally {
      // Immediately wipe ephemeral zap-plan.yaml containing any decrypted replacer headers
      try {
        await fs.rm(planFilePath, { force: true });
      } catch {}
    }
  }
}
