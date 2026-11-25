import { spawn } from 'child_process';
import * as fs from 'fs/promises';
import * as path from 'path';
import * as os from 'os';
import * as crypto from 'crypto';
import { BaseScannerPlugin } from './base';
import type {
  ToolId,
  ScannerCategory,
  ScanOptions,
  ScanExecutionResult,
  NormalizedFinding,
} from '../types';
import { SarifNormalizer } from '../normalizer/sarif-normalizer';

const ALGORITHM = 'aes-256-gcm';

/**
 * Derives a consistent 32-byte key using SHA-256 over process.env.ENCRYPTION_KEY
 */
function getDerivedKey(customKey?: string): Buffer {
  const secret = customKey || process.env.ENCRYPTION_KEY || 'aegisops-super-secret-encryption-key-32b';
  return crypto.createHash('sha256').update(secret).digest();
}

/**
 * Decrypts an AES-256-GCM string (iv:authTag:ciphertext) back to string or parsed object
 */
export function decryptAuthPayload<T = any>(encryptedStr: string, customKey?: string): T {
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

/**
 * Redacts secrets, tokens, passwords, and sensitive file flags from logs and command lines
 */
export function redactSecretString(input: string): string {
  if (!input) return '';
  return input
    .replace(/(-sf|-secret-file)\s+([^\s]+)/gi, '$1 [REDACTED_SECRET_FILE]')
    .replace(/(-H|-headers)\s+([^\s]+)/gi, '$1 [REDACTED_AUTH_HEADER]')
    .replace(/(authorization:\s*bearer\s+)[^\s"']+/gi, '$1[REDACTED]')
    .replace(/(authorization:\s*basic\s+)[^\s"']+/gi, '$1[REDACTED]')
    .replace(/(cookie:\s*)[^\r\n"']+/gi, '$1[REDACTED_COOKIES]')
    .replace(/(token["']?\s*[:=]\s*["'])[^\s"']+(["'])/gi, '$1[REDACTED]$2')
    .replace(/(password["']?\s*[:=]\s*["'])[^\s"']+(["'])/gi, '$1[REDACTED]$2');
}

export type DastAuthType = 'none' | 'bearertoken' | 'cookie' | 'header' | 'basicauth' | 'dynamic';
export type DastScanProfile = 'fast' | 'full-crawl';

/**
 * Generates Nuclei-compatible nuclei-secrets.yaml content strictly scoped to domains
 */
export function generateNucleiSecretsYaml(
  authType: DastAuthType,
  domains: string[],
  payload: any,
  dynamicTemplatePath?: string
): string {
  const domainList = domains.length > 0 ? domains : ['*'];
  const domainLines = domainList.map((d) => `      - "${d.replace(/"/g, '\\"')}"`).join('\n');

  switch (authType) {
    case 'bearertoken': {
      const rawToken = (payload?.token || '').trim();
      const token = rawToken.toLowerCase().startsWith('bearer ') ? rawToken.slice(7).trim() : rawToken;
      return `static:
  - type: bearertoken
    domains:
${domainLines}
    token: "${token.replace(/"/g, '\\"')}"
`;
    }
    case 'cookie': {
      const cookies = Array.isArray(payload?.cookies)
        ? payload.cookies
        : typeof payload?.cookie === 'string'
        ? payload.cookie.split(';').map((pair: string) => {
            const [k, ...v] = pair.trim().split('=');
            return { key: k.trim(), value: v.join('=').trim() };
          })
        : [];

      const cookieLines = cookies
        .filter((c: any) => c && c.key)
        .map(
          (c: any) =>
            `      - key: "${String(c.key).replace(/"/g, '\\"')}"\n        value: "${String(c.value || '').replace(/"/g, '\\"')}"`
        )
        .join('\n');

      return `static:
  - type: cookie
    domains:
${domainLines}
    cookies:
${cookieLines}
`;
    }
    case 'header': {
      const headers = Array.isArray(payload?.headers)
        ? payload.headers
        : typeof payload?.customHeaders === 'object' && payload?.customHeaders !== null
        ? Object.entries(payload.customHeaders).map(([k, v]) => ({ key: k, value: String(v) }))
        : [];

      const headerLines = headers
        .filter((h: any) => h && h.key)
        .map(
          (h: any) =>
            `      - key: "${String(h.key).replace(/"/g, '\\"')}"\n        value: "${String(h.value || '').replace(/"/g, '\\"')}"`
        )
        .join('\n');

      return `static:
  - type: header
    domains:
${domainLines}
    headers:
${headerLines}
`;
    }
    case 'basicauth': {
      const username = String(payload?.username || '').replace(/"/g, '\\"');
      const password = String(payload?.password || '').replace(/"/g, '\\"');
      return `static:
  - type: basicauth
    domains:
${domainLines}
    username: "${username}"
    password: "${password}"
`;
    }
    case 'dynamic': {
      const templatePath = dynamicTemplatePath || payload?.templatePath || 'login-flow.yaml';
      const templateType = payload?.templateType || 'http';
      const variables = payload?.variables || {};
      const varLines = Object.entries(variables)
        .map(([k, v]) => `      ${k}: "${String(v).replace(/"/g, '\\"')}"`)
        .join('\n');

      return `dynamic:
  - template: "${templatePath}"
    type: ${templateType}
    domains:
${domainLines}
    variables:
${varLines}
`;
    }
    default:
      return '';
  }
}

/**
 * Formats Katana HTTP headers for static authentication (used with -H)
 */
export function generateKatanaHeaders(authType: DastAuthType, payload: any): string[] {
  const headers: string[] = [];
  if (authType === 'bearertoken') {
    const raw = (payload?.token || '').trim();
    const token = raw.toLowerCase().startsWith('bearer ') ? raw.slice(7).trim() : raw;
    if (token) headers.push(`Authorization: Bearer ${token}`);
  }
  if (authType === 'cookie') {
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
    if (cookieStr) headers.push(`Cookie: ${cookieStr}`);
  }
  if (authType === 'header') {
    const headersList = Array.isArray(payload?.headers)
      ? payload.headers
      : typeof payload?.customHeaders === 'object' && payload?.customHeaders !== null
      ? Object.entries(payload.customHeaders).map(([k, v]) => ({ key: k, value: String(v) }))
      : [];
    for (const h of headersList) {
      if (h && h.key) {
        headers.push(`${h.key}: ${h.value || ''}`);
      }
    }
  }
  if (authType === 'basicauth') {
    const user = payload?.username || '';
    const pass = payload?.password || '';
    const encoded = Buffer.from(`${user}:${pass}`).toString('base64');
    headers.push(`Authorization: Basic ${encoded}`);
  }
  return headers;
}

/**
 * Helper to probe technologies safely on the target endpoint.
 * Returns an array of discovered technology tags (e.g. ['tomcat', 'apache', 'swagger', 'spring']).
 * If technology detection fails or returns nothing, returns an empty array without throwing.
 */
export async function detectTargetTechnologies(
  binaryPath: string,
  targetUrl: string,
  workDir: string,
  secretsFilePath: string | null,
  timeoutMs: number,
  onLog?: (chunk: string) => void
): Promise<{ techNames: string[]; techTags: string[] }> {
  return new Promise((resolve) => {
    const techDetectionArgs = [
      '-u',
      targetUrl,
      '-t',
      'http/technologies/',
      '-nmhe',
      '-silent',
      '-jsonl',
      '-duc',
      '-no-interactsh',
    ];

    if (secretsFilePath) {
      techDetectionArgs.push('-secret-file', secretsFilePath);
    }

    const techNames: Set<string> = new Set();
    const techTags: Set<string> = new Set();

    // Standard noise tags in Nuclei template metadata that should NOT be treated as tech stack tags
    const excludedTags = new Set([
      'tech',
      'technology',
      'discovery',
      'intrusive',
      'generic',
      'panel',
      'login',
      'detect',
      'detection',
      'status',
      'error',
      'info',
      'misconfig',
      'exposure',
    ]);

    let outputJsonl = '';
    const child = spawn(binaryPath, techDetectionArgs, { cwd: workDir, stdio: ['ignore', 'pipe', 'pipe'] });

    const timer = setTimeout(() => {
      try {
        child.kill('SIGTERM');
      } catch {}
      resolve({ techNames: Array.from(techNames), techTags: Array.from(techTags) });
    }, timeoutMs);

    child.stdout.on('data', (data) => {
      outputJsonl += data.toString();
    });

    child.stderr.on('data', () => {
      // Ignore stderr for non-fatal tech probe
    });

    child.on('error', () => {
      clearTimeout(timer);
      resolve({ techNames: Array.from(techNames), techTags: Array.from(techTags) });
    });

    child.on('close', () => {
      clearTimeout(timer);
      try {
        const lines = outputJsonl.split('\n');
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed || !trimmed.startsWith('{')) continue;
          try {
            const parsed = JSON.parse(trimmed);
            const info = parsed.info || {};
            const name = info.name || parsed['template-id'];
            if (name) techNames.add(name);

            // Extract tags
            const rawTags = Array.isArray(info.tags)
              ? info.tags
              : typeof info.tags === 'string'
              ? info.tags.split(',')
              : [];

            for (const tag of rawTags) {
              const cleanTag = String(tag).trim().toLowerCase();
              if (cleanTag && cleanTag.length > 1 && !excludedTags.has(cleanTag)) {
                techTags.add(cleanTag);
              }
            }

            // Also check metadata product/vendor
            const product = info.metadata?.product;
            if (product && typeof product === 'string') {
              const cleanProd = product.trim().toLowerCase();
              if (cleanProd && !excludedTags.has(cleanProd)) techTags.add(cleanProd);
            }
            const vendor = info.metadata?.vendor;
            if (vendor && typeof vendor === 'string') {
              const cleanVen = vendor.trim().toLowerCase();
              if (cleanVen && !excludedTags.has(cleanVen)) techTags.add(cleanVen);
            }
          } catch {}
        }
      } catch {}

      resolve({ techNames: Array.from(techNames), techTags: Array.from(techTags) });
    });
  });
}

/**
 * Authenticated DAST (Dynamic Application Security Testing) Plugin
 * Orchestrates ProjectDiscovery's Katana crawler and Nuclei scanner with
 * domain-scoped static and dynamic authentication via Nuclei's -secret-file (-sf).
 */
export class DastPlugin extends BaseScannerPlugin {
  readonly toolId: ToolId = 'nuclei';
  readonly name = 'Nuclei (DAST)';
  readonly category: ScannerCategory = 'dast';
  readonly description =
    'Authenticated Dynamic Application Security Testing using Katana crawler and Nuclei vulnerability scanner.';
  readonly binaryPath: string = process.env.NUCLEI_BINARY_PATH || '/usr/local/bin/nuclei';
  readonly katanaBinaryPath: string = process.env.KATANA_BINARY_PATH || '/usr/local/bin/katana';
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

    return {
      command: this.binaryPath,
      args: [
        '-u',
        target,
        '-tags',
        'dast,cve,xss,sqli,lfi,rce,ssrf,misconfig,exposure',
        '-s',
        'critical,high',
        '-etags',
        'dos,bruteforce,intrusive',
        '-sarif-export',
        reportOutputPath,
        '-duc',
        '-no-color',
        '-no-interactsh',
      ],
    };
  }

  protected override isAcceptableExitCode(code: number | null): boolean {
    return code === 0 || code === 1;
  }

  /**
   * Helper to spawn a process and stream redacted logs in real time
   */
  private spawnProcess(
    command: string,
    args: string[],
    cwd: string,
    timeoutMs: number,
    onLog?: (chunk: string) => void
  ): Promise<{ exitCode: number; stdout: string; stderr: string; timedOut: boolean }> {
    return new Promise((resolve) => {
      let stdout = '';
      let stderr = '';
      let timedOut = false;

      // Safe redacted command representation for log streams
      const commandLine = `${command} ${args.join(' ')}`;
      const safeCommandLine = redactSecretString(commandLine);
      if (onLog) {
        onLog(`[EXEC] ${safeCommandLine}\n`);
      }

      const child = spawn(command, args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] });

      child.stdout.on('data', (data) => {
        const chunk = data.toString();
        stdout += chunk;
        if (onLog) {
          onLog(redactSecretString(chunk));
        }
      });

      child.stderr.on('data', (data) => {
        const chunk = data.toString();
        stderr += chunk;
        if (onLog) {
          onLog(redactSecretString(chunk));
        }
      });

      const timer = setTimeout(() => {
        timedOut = true;
        child.kill('SIGTERM');
        setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {}
        }, 5000);
      }, timeoutMs);

      child.on('error', (err) => {
        clearTimeout(timer);
        resolve({
          exitCode: -1,
          stdout,
          stderr: stderr + '\n' + err.message,
          timedOut: false,
        });
      });

      child.on('close', (code) => {
        clearTimeout(timer);
        resolve({
          exitCode: code !== null ? code : timedOut ? -1 : 0,
          stdout,
          stderr,
          timedOut,
        });
      });
    });
  }

  /**
   * Main DAST execution orchestrator:
   * 1. Ephemeral Secret File Generation inside isolated <workDir>/auth/
   * 2. Crawler & Scanner Execution (Mode A: Fast or Mode B: Full-Crawl)
   * 3. Guaranteed Cleanup of secrets in finally block
   */
  public override async execute(options: ScanOptions): Promise<ScanExecutionResult> {
    const startTime = Date.now();
    const workDir = options.repoDir || os.tmpdir();
    const authDir = path.join(workDir, `auth-${options.scanJobId}`);
    const reportOutputPath = path.join(workDir, `nuclei-dast-${options.scanJobId}.sarif`);
    const jsonlOutputPath = path.join(workDir, `nuclei-dast-${options.scanJobId}.jsonl`);
    const crawledUrlsPath = path.join(workDir, `crawled-urls-${options.scanJobId}.txt`);

    const targetUrl =
      options.targetUrl ||
      (options.config?.targetUrl as string) ||
      '';

    if (!targetUrl || !targetUrl.trim()) {
      return {
        toolId: this.toolId,
        success: false,
        exitCode: -1,
        stdout: '',
        stderr: 'Target URL is required for DAST scanning.',
        durationMs: 0,
        reportPath: '',
        findings: [],
        error: 'Target URL is missing. Configure a Target URL in Repository Settings -> Nuclei (DAST).',
      };
    }

    const scanProfile: DastScanProfile =
      (options.config?.scanProfile as DastScanProfile) ||
      (options.config?.profile === 'full-crawl' ? 'full-crawl' : 'fast');

    const crawlDepth = Number(options.config?.crawlDepth || 3);
    const excludeRegex = String(options.config?.excludeRegex || 'logout|signout|destroy');
    const authType: DastAuthType = (options.config?.authType as DastAuthType) || 'none';
    const encryptedAuthPayload = options.config?.encryptedAuthPayload as string | undefined;

    let hasAuth = authType !== 'none';
    let secretsFilePath: string | null = null;
    let decryptedPayload: any = null;
    let totalStdout = '';
    let totalStderr = '';
    let crawledUrls: string[] = [];

    try {
      // 1. Ephemeral Auth Config Generation inside isolated auth directory
      if (hasAuth) {
        await fs.mkdir(authDir, { recursive: true });

        // Decrypt or parse auth payload
        if (encryptedAuthPayload && encryptedAuthPayload.includes(':')) {
          try {
            decryptedPayload = decryptAuthPayload(encryptedAuthPayload);
          } catch (decErr: any) {
            options.onLog?.(`[DAST] Warning: Failed to decrypt auth credentials: ${decErr.message}\n`);
          }
        }

        // Fallback to options.config raw auth objects if present (e.g. from direct API dispatch)
        if (!decryptedPayload) {
          decryptedPayload = options.config?.authPayload || {
            token: options.config?.authHeader || options.config?.token,
            cookie: options.config?.cookie,
            cookies: options.config?.cookies,
            customHeaders: options.config?.customHeaders,
            headers: options.config?.headers,
            username: options.config?.username,
            password: options.config?.password,
            dynamicTemplateYaml: options.config?.dynamicTemplateYaml,
            variables: options.config?.variables,
          };
        }

        // Resolve allowed domain(s) for credential scoping
        let allowedDomains: string[] = [];
        if (Array.isArray(options.config?.allowedDomains)) {
          allowedDomains = (options.config.allowedDomains as string[]).map((d) => d.trim()).filter(Boolean);
        } else if (typeof options.config?.allowedDomains === 'string') {
          allowedDomains = (options.config.allowedDomains as string)
            .split(',')
            .map((d) => d.trim())
            .filter(Boolean);
        }

        // If no explicit allowedDomains provided, strictly extract hostname from targetUrl
        if (allowedDomains.length === 0) {
          try {
            const parsed = new URL(targetUrl);
            allowedDomains = [parsed.hostname];
          } catch {
            allowedDomains = ['*'];
          }
        }

        // Handle dynamic YAML template file creation if dynamic auth
        let dynamicTemplateFilePath: string | undefined;
        if (authType === 'dynamic' && decryptedPayload?.dynamicTemplateYaml) {
          dynamicTemplateFilePath = path.join(authDir, 'login-flow.yaml');
          await fs.writeFile(dynamicTemplateFilePath, decryptedPayload.dynamicTemplateYaml, 'utf-8');
        }

        // Generate Nuclei secret config (must end in .yaml)
        const nucleiSecretsContent = generateNucleiSecretsYaml(
          authType,
          allowedDomains,
          decryptedPayload,
          dynamicTemplateFilePath
        );

        if (nucleiSecretsContent) {
          secretsFilePath = path.join(authDir, 'nuclei-secrets.yaml');
          await fs.writeFile(secretsFilePath, nucleiSecretsContent, 'utf-8');
          options.onLog?.(`[DAST] Auth credentials scoped to domains: [${allowedDomains.join(', ')}] with authType="${authType}".\n`);
        }

        // Generate Katana static headers if full-crawl profile
        let katanaHeaders: string[] = [];
        if (scanProfile === 'full-crawl') {
          katanaHeaders = generateKatanaHeaders(authType, decryptedPayload);
        }
      }

      // 2. Scanner Execution
      const timeoutMs = options.timeoutMs || 900000; // 15 min default for DAST

      if (scanProfile === 'full-crawl') {
        // Mode B: Full-Crawl + DAST Fuzzing
        // Step 1: Run Katana crawler
        options.onLog?.(`[DAST] Stage 1/2: Crawling target endpoint with Katana (depth: ${crawlDepth})...\n`);

        const katanaArgs = [
          '-u',
          targetUrl,
          '-d',
          String(crawlDepth),
          '-fs',
          'fqdn',
          '-jc',
          '-ef',
          'css,png,jpg,jpeg,gif,svg,woff,woff2,ttf',
          '-cos',
          excludeRegex,
          '-ct',
          '100', // Max 100 seconds crawl duration so crawler doesn't get stuck in deep JS loops
          '-o',
          crawledUrlsPath,
          '-duc',
          '-nc',
        ];

        // Pass headers directly as -H flags (Header: Value)
        if (hasAuth) {
          const authHeaders = generateKatanaHeaders(authType, decryptedPayload);
          for (const hdr of authHeaders) {
            katanaArgs.push('-H', hdr);
          }
        }

        const katanaRes = await this.spawnProcess(
          this.katanaBinaryPath,
          katanaArgs,
          workDir,
          Math.min(300000, Math.floor(timeoutMs / 3)), // up to 5 min for crawling
          options.onLog
        );

        totalStdout += katanaRes.stdout + '\n';
        totalStderr += katanaRes.stderr + '\n';

        let hasCrawledUrls = false;
        let targetFqdn = '';
        try {
          targetFqdn = new URL(targetUrl).hostname.toLowerCase();
        } catch {}

        try {
          const stat = await fs.stat(crawledUrlsPath);
          hasCrawledUrls = stat.size > 0;
          if (hasCrawledUrls) {
            const rawContent = await fs.readFile(crawledUrlsPath, 'utf-8');
            crawledUrls = rawContent
              .split('\n')
              .map((line) => line.trim())
              .filter((line) => {
                if (!line || (!line.startsWith('http://') && !line.startsWith('https://'))) {
                  return false;
                }
                if (!targetFqdn) return true;
                try {
                  return new URL(line).hostname.toLowerCase() === targetFqdn;
                } catch {
                  return false;
                }
              });
            crawledUrls = Array.from(new Set(crawledUrls));
            if (crawledUrls.length > 0) {
              await fs.writeFile(crawledUrlsPath, crawledUrls.join('\n') + '\n', 'utf-8');
            } else {
              hasCrawledUrls = false;
            }
          }
        } catch {}

        if (crawledUrls.length === 0) {
          crawledUrls = [targetUrl];
        }

        options.onLog?.(`[DAST] Katana crawler discovered ${crawledUrls.length} links/endpoints:\n`);
        for (const url of crawledUrls) {
          options.onLog?.(`  [CRAWLED LINK] ${url}\n`);
        }

        // Step 1.5: Adaptive Tech Detection Probe (identifies target technologies like Tomcat, Java, Spring, Swagger, Nginx, etc.)
        options.onLog?.(`[DAST] Detecting target technologies and frameworks...\n`);
        const { techNames, techTags } = await detectTargetTechnologies(
          this.binaryPath,
          targetUrl,
          workDir,
          secretsFilePath,
          30000,
          options.onLog
        );

        if (techNames.length > 0) {
          options.onLog?.(`[DAST] Target Tech Stack Identified: ${techNames.join(', ')}\n`);
          if (techTags.length > 0) {
            options.onLog?.(`[DAST] Extracted Technology Tags: [${techTags.join(', ')}]. Adding specialized tech-suite templates...\n`);
          }
        } else {
          options.onLog?.(`[DAST] No specific tech stack signature identified. Falling back cleanly to baseline comprehensive web vulnerability suite.\n`);
        }

        // Step 2: Run Nuclei on crawled URLs or targetUrl with baseline comprehensive + tech-specific tags
        options.onLog?.(`[DAST] Stage 2/2: Fuzzing crawled endpoints with comprehensive + tech-stack Nuclei templates...\n`);

        const nucleiArgs: string[] = [];
        if (hasCrawledUrls) {
          nucleiArgs.push('-l', crawledUrlsPath);
        } else {
          nucleiArgs.push('-u', targetUrl);
        }

        // Comprehensive baseline tags (OWASP Web, API, CVEs, Injection, Misconfig, Auth Bypass)
        const baseTags = ['dast', 'cve', 'xss', 'sqli', 'lfi', 'rce', 'ssrf', 'misconfig', 'exposure', 'auth-bypass'];
        const combinedTags = Array.from(new Set([...baseTags, ...techTags]));

        nucleiArgs.push(
          '-dast',
          '-tags',
          combinedTags.join(','),
          '-s',
          'critical,high,medium,low',
          '-etags',
          'dos,bruteforce,intrusive',
          '-nmhe', // Disable skipping host on errors so intentional test apps/WAF drops don't abort the scan
          '-rl',
          '50', // Conservative rate-limit to avoid overwhelming test apps or triggering cloud anti-DDoS
          '-sarif-export',
          reportOutputPath,
          '-jle',
          jsonlOutputPath,
          '-duc',
          '-no-color',
          '-no-interactsh'
        );

        if (secretsFilePath) {
          nucleiArgs.push('-secret-file', secretsFilePath);
        }

        const nucleiRes = await this.spawnProcess(
          this.binaryPath,
          nucleiArgs,
          workDir,
          timeoutMs - (Date.now() - startTime),
          options.onLog
        );

        totalStdout += nucleiRes.stdout;
        totalStderr += nucleiRes.stderr;
        if (nucleiRes.timedOut) {
          options.onLog?.(`[DAST] Warning: Nuclei scan timed out before completing all templates.\n`);
        }
      } else {
        // Mode A: Fast Web Vulnerability Scan
        crawledUrls = [targetUrl];
        options.onLog?.(`[DAST] Executing Web Vulnerability Nuclei scan against "${targetUrl}"...\n`);
        options.onLog?.(`[DAST] Target endpoint: ${targetUrl}\n`);

        // Adaptive Tech Detection Probe
        options.onLog?.(`[DAST] Detecting target technologies and frameworks...\n`);
        const { techNames, techTags } = await detectTargetTechnologies(
          this.binaryPath,
          targetUrl,
          workDir,
          secretsFilePath,
          30000,
          options.onLog
        );

        if (techNames.length > 0) {
          options.onLog?.(`[DAST] Target Tech Stack Identified: ${techNames.join(', ')}\n`);
          if (techTags.length > 0) {
            options.onLog?.(`[DAST] Extracted Technology Tags: [${techTags.join(', ')}]. Adding specialized tech-suite templates...\n`);
          }
        } else {
          options.onLog?.(`[DAST] No specific tech stack signature identified. Falling back cleanly to baseline comprehensive web vulnerability suite.\n`);
        }

        const baseTags = ['dast', 'cve', 'xss', 'sqli', 'lfi', 'rce', 'ssrf', 'misconfig', 'exposure', 'auth-bypass'];
        const combinedTags = Array.from(new Set([...baseTags, ...techTags]));

        const nucleiArgs = [
          '-dast',
          '-u',
          targetUrl,
          '-tags',
          combinedTags.join(','),
          '-s',
          'critical,high,medium,low',
          '-etags',
          'dos,bruteforce,intrusive',
          '-nmhe',
          '-rl',
          '50',
          '-sarif-export',
          reportOutputPath,
          '-jle',
          jsonlOutputPath,
          '-duc',
          '-no-color',
          '-no-interactsh',
        ];

        if (secretsFilePath) {
          nucleiArgs.push('-secret-file', secretsFilePath);
        }

        const nucleiRes = await this.spawnProcess(
          this.binaryPath,
          nucleiArgs,
          workDir,
          timeoutMs,
          options.onLog
        );

        totalStdout += nucleiRes.stdout;
        totalStderr += nucleiRes.stderr;
        if (nucleiRes.timedOut) {
          options.onLog?.(`[DAST] Warning: Nuclei scan timed out before completing all templates.\n`);
        }
      }

      // 3. Parse and normalize SARIF report (with incremental JSONL fallback if SARIF was not flushed)
      let findings: NormalizedFinding[] = [];
      let rawReportObj: Record<string, unknown> | null = null;

      try {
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
        }
      } catch (parseErr: any) {
        options.onLog?.(`[DAST] Warning: Failed to parse Nuclei SARIF output: ${parseErr.message}\n`);
      }

      if (findings.length === 0) {
        try {
          const jsonlExists = await fs
            .access(jsonlOutputPath)
            .then(() => true)
            .catch(() => false);

          if (jsonlExists) {
            const jsonlContent = await fs.readFile(jsonlOutputPath, 'utf-8');
            const lines = jsonlContent.split('\n').map((l) => l.trim()).filter(Boolean);
            for (const line of lines) {
              try {
                const item = JSON.parse(line);
                const templateId = String(item['template-id'] || 'unknown-rule');
                const info = item.info || {};
                const ruleName = String(info.name || templateId);
                const matchedAt = String(item['matched-at'] || item.host || targetUrl);
                const rawSev = String(info.severity || 'medium').toUpperCase();
                const severity = (
                  ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(rawSev) ? rawSev : 'MEDIUM'
                ) as NormalizedFinding['severity'];

                const classification = info.classification || {};
                const rawCve = classification['cve-id'];
                const rawCwe = classification['cwe-id'];
                const cveId = Array.isArray(rawCve) && rawCve[0]
                  ? String(rawCve[0]).toUpperCase()
                  : Array.isArray(rawCwe) && rawCwe[0]
                  ? String(rawCwe[0]).toUpperCase()
                  : null;
                const cvssScore =
                  classification['cvss-score'] !== undefined && classification['cvss-score'] !== null
                    ? Number(classification['cvss-score']).toFixed(1)
                    : null;

                const matcherName = item['matcher-name'] ? String(item['matcher-name']) : '';
                const hash = crypto
                  .createHash('sha256')
                  .update(`${this.toolId}::${templateId}::${matchedAt}::${matcherName}`)
                  .digest('hex')
                  .substring(0, 16);

                findings.push({
                  toolId: this.toolId,
                  ruleId: templateId,
                  ruleName,
                  severity,
                  title: `${ruleName} in ${matchedAt}`,
                  description: String(info.description || `Detected security issue matching ${templateId}`),
                  filePath: matchedAt,
                  startLine: null,
                  endLine: null,
                  startColumn: null,
                  endColumn: null,
                  snippet: item['curl-command'] ? redactSecretString(String(item['curl-command'])) : null,
                  fingerprint: `${this.toolId}:${templateId}:${matchedAt}:0:0:${hash}`,
                  status: 'OPEN',
                  rawSarif: item,
                  cveId,
                  cvssScore,
                });
              } catch {}
            }
          }
        } catch (jsonlErr: any) {
          options.onLog?.(`[DAST] Warning: Failed to parse Nuclei JSONL fallback: ${jsonlErr.message}\n`);
        }
      }

      const durationMs = Date.now() - startTime;
      return {
        toolId: this.toolId,
        success: true,
        exitCode: 0,
        stdout: redactSecretString(totalStdout),
        stderr: redactSecretString(totalStderr),
        durationMs,
        reportPath: reportOutputPath,
        findings,
        rawSarifReport: rawReportObj,
        crawledUrls,
      };
    } catch (err: any) {
      const durationMs = Date.now() - startTime;
      return {
        toolId: this.toolId,
        success: false,
        exitCode: -1,
        stdout: redactSecretString(totalStdout),
        stderr: redactSecretString(totalStderr + '\n' + err.message),
        durationMs,
        reportPath: '',
        findings: [],
        crawledUrls,
        error: err.message,
      };
    } finally {
      // 3. Guaranteed Cleanup: Wipe ephemeral secrets directory immediately
      try {
        await fs.rm(authDir, { recursive: true, force: true });
      } catch {}
      try {
        await fs.rm(crawledUrlsPath, { force: true });
      } catch {}
      try {
        await fs.rm(jsonlOutputPath, { force: true });
      } catch {}
    }
  }
}
