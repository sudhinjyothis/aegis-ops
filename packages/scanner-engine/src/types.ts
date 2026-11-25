export type ToolId = 'gitleaks' | 'trivy' | 'opengrep' | 'checkov' | 'container' | 'nuclei';

export type ScannerCategory = 'secret' | 'sca' | 'sast' | 'iac' | 'container' | 'dast';

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type FindingStatus = 'OPEN' | 'FIXED' | 'FALSE_POSITIVE' | 'ACCEPTED_RISK';

export interface ScanOptions {
  projectId: string;
  scanJobId: string;
  repoDir: string;
  targetUrl?: string; // Primarily for DAST (nuclei)
  config?: Record<string, unknown>;
  timeoutMs?: number;
  onLog?: (chunk: string) => void;
}

export interface NormalizedFinding {
  toolId: ToolId;
  ruleId: string;
  ruleName: string;
  severity: SeverityLevel;
  title: string;
  description: string;
  filePath: string;
  startLine: number | null;
  endLine: number | null;
  startColumn: number | null;
  endColumn: number | null;
  snippet: string | null;
  fingerprint: string;
  status: FindingStatus;
  rawSarif: Record<string, unknown>;
  cveId?: string | null;
  cvssScore?: string | number | null;
  cvssVector?: string | null;
  epssScore?: string | number | null;
  epssPercentile?: string | number | null;
  enrichedAt?: Date | null;
}

export interface ScanExecutionResult {
  toolId: ToolId;
  success: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  reportPath: string;
  findings: NormalizedFinding[];
  rawSarifReport?: Record<string, unknown> | null;
  crawledUrls?: string[];
  error?: string;
}

export interface ScannerPlugin {
  readonly toolId: ToolId;
  readonly name: string;
  readonly category: ScannerCategory;
  readonly description: string;
  readonly binaryPath: string;
  readonly isImplemented: boolean;
  readonly milestone: number;

  /**
   * Checks whether the underlying scanner static binary is present and executable
   */
  isAvailable(): Promise<boolean>;

  /**
   * Constructs the CLI command and arguments for the scanner
   */
  buildCommand(options: ScanOptions, reportOutputPath: string): { command: string; args: string[] };

  /**
   * Executes the scanner against the target repository or URL
   */
  execute(options: ScanOptions): Promise<ScanExecutionResult>;

  /**
   * Normalizes the tool's raw SARIF v2.1.0 JSON into unified AegisOps findings
   */
  parseSarif(rawSarif: string | Record<string, unknown>): NormalizedFinding[];
}
