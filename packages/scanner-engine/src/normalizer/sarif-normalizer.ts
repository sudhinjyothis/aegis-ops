import * as crypto from 'crypto';
import type { ToolId, SeverityLevel, NormalizedFinding } from '../types';

export interface SarifLocation {
  physicalLocation?: {
    artifactLocation?: {
      uri?: string;
    };
    region?: {
      startLine?: number;
      endLine?: number;
      startColumn?: number;
      endColumn?: number;
      snippet?: {
        text?: string;
      };
    };
  };
}

export interface SarifRule {
  id: string;
  name?: string;
  shortDescription?: { text?: string };
  fullDescription?: { text?: string };
  defaultConfiguration?: { level?: string };
  properties?: Record<string, unknown>;
}

export interface SarifResult {
  ruleId?: string;
  ruleIndex?: number;
  message?: { text?: string };
  level?: string;
  locations?: SarifLocation[];
  partialFingerprints?: Record<string, string>;
  fingerprints?: Record<string, string>;
  properties?: Record<string, unknown>;
}

export interface SarifRun {
  tool: {
    driver: {
      name: string;
      version?: string;
      rules?: SarifRule[];
    };
  };
  results?: SarifResult[];
}

export interface SarifDocument {
  version: string;
  $schema?: string;
  runs: SarifRun[];
}

export class SarifNormalizer {
  /**
   * Normalizes a raw SARIF v2.1.0 JSON payload into AegisOps unified findings
   */
  public static normalize(
    toolId: ToolId,
    rawSarif: string | Record<string, unknown>
  ): NormalizedFinding[] {
    const doc: SarifDocument =
      typeof rawSarif === 'string'
        ? (JSON.parse(rawSarif) as SarifDocument)
        : (rawSarif as unknown as SarifDocument);

    if (!doc || !Array.isArray(doc.runs)) {
      return [];
    }

    const normalized: NormalizedFinding[] = [];

    for (const run of doc.runs) {
      // Map driver rules by ID and index for fast metadata enrichment
      const ruleMap = new Map<string, SarifRule>();
      const rulesList = run.tool?.driver?.rules || [];

      rulesList.forEach((rule, idx) => {
        if (rule.id) ruleMap.set(rule.id, rule);
        ruleMap.set(String(idx), rule);
      });

      const results = run.results || [];

      for (const res of results) {
        const ruleId = res.ruleId || 'unknown-rule';
        const ruleMeta =
          ruleMap.get(ruleId) ||
          (res.ruleIndex !== undefined ? ruleMap.get(String(res.ruleIndex)) : undefined);

        const ruleName =
          ruleMeta?.name ||
          ruleMeta?.shortDescription?.text ||
          ruleId;

        const description =
          res.message?.text ||
          ruleMeta?.fullDescription?.text ||
          ruleMeta?.shortDescription?.text ||
          `Detected security issue matching rule: ${ruleId}`;

        // Extract primary location
        const primaryLoc = res.locations?.[0]?.physicalLocation;
        const filePath = primaryLoc?.artifactLocation?.uri || 'unknown-file';
        const startLine = primaryLoc?.region?.startLine ?? null;
        const endLine = primaryLoc?.region?.endLine ?? startLine;
        const startColumn = primaryLoc?.region?.startColumn ?? null;
        const endColumn = primaryLoc?.region?.endColumn ?? null;
        const snippet = primaryLoc?.region?.snippet?.text ?? null;

        // Determine unified severity
        const severity = this.mapSeverity(res.level, ruleMeta, toolId);

        // Extract CVE or CWE identifier if present in rule or message
        let cveId: string | null = null;
        const cveMatch = ruleId.match(/CVE-\d{4}-\d+/i) || (description || '').match(/CVE-\d{4}-\d+/i);
        if (cveMatch) {
          cveId = cveMatch[0].toUpperCase();
        } else {
          // Extract CWE if present in rule properties, tags, or message
          const rawRuleProps = (ruleMeta?.properties || {}) as Record<string, any>;
          const rawProps = (res.properties || {}) as Record<string, any>;
          const rawCwe = rawRuleProps.cwe || rawProps.cwe;
          if (rawCwe) {
            const cweStr = Array.isArray(rawCwe) ? rawCwe[0] : String(rawCwe);
            const m = cweStr.match(/CWE-\d+/i);
            if (m) cveId = m[0].toUpperCase();
          }
          if (!cveId && Array.isArray(rawRuleProps.tags)) {
            for (const t of rawRuleProps.tags) {
              const m = String(t).match(/CWE-\d+/i);
              if (m) {
                cveId = m[0].toUpperCase();
                break;
              }
            }
          }
          if (!cveId) {
            const m = ruleId.match(/CWE-\d+/i) || (description || '').match(/CWE-\d+/i);
            if (m) cveId = m[0].toUpperCase();
          }
        }

        // Extract native CVSS score if present in SARIF properties
        const rawProps = (res.properties || {}) as Record<string, any>;
        const rawRuleProps = (ruleMeta?.properties || {}) as Record<string, any>;
        const rawScore =
          rawProps['security-severity'] ??
          rawRuleProps['security-severity'] ??
          rawProps.cvss ??
          rawRuleProps.cvss;
        const cvssScore = rawScore !== undefined && rawScore !== null ? Number(rawScore).toFixed(1) : null;

        // Generate deterministic deduplication fingerprint
        const fingerprint = this.computeFingerprint(toolId, ruleId, filePath, startLine, snippet, res);

        normalized.push({
          toolId,
          ruleId,
          ruleName,
          severity,
          title: `${ruleName} in ${filePath}${startLine ? `:${startLine}` : ''}`,
          description,
          filePath: filePath.replace(/^[./]+/, ''), // normalize relative paths
          startLine,
          endLine,
          startColumn,
          endColumn,
          snippet,
          fingerprint,
          status: 'OPEN',
          rawSarif: {
            ...(res as unknown as Record<string, unknown>),
            ruleProperties: rawRuleProps,
          },
          cveId,
          cvssScore,
        });
      }
    }

    return normalized;
  }

  /**
   * Deterministically calculates a fingerprint using SARIF partialFingerprints
   * or a stable SHA-256 hash of location, rule, and snippet.
   */
  private static computeFingerprint(
    toolId: ToolId,
    ruleId: string,
    filePath: string,
    startLine: number | null,
    snippet: string | null,
    res: SarifResult
  ): string {
    const normalizedPath = filePath.replace(/^[./]+/, '');
    const startCol = res.locations?.[0]?.physicalLocation?.region?.startColumn ?? 0;
    const endCol = res.locations?.[0]?.physicalLocation?.region?.endColumn ?? 0;

    // Stable cryptographic hash over semantic attributes ensuring every finding location is preserved
    const hashPayload = [
      toolId,
      ruleId,
      normalizedPath,
      startLine || 0,
      startCol,
      endCol,
      snippet ? snippet.trim() : '',
    ].join('::');

    const digest = crypto.createHash('sha256').update(hashPayload).digest('hex').substring(0, 16);
    return `${toolId}:${ruleId}:${normalizedPath}:${startLine || 0}:${startCol}:${digest}`;
  }

  /**
   * Maps SARIF level & rule properties to AegisOps unified severity:
   * CRITICAL, HIGH, MEDIUM, LOW, INFO
   */
  private static mapSeverity(level?: string, rule?: SarifRule, toolId?: ToolId): SeverityLevel {
    // Secret leaks classified as INFO per business requirements (information leakage)
    if (toolId === 'gitleaks') {
      return 'INFO';
    }

    const rawLevel = (level || rule?.defaultConfiguration?.level || '').toLowerCase();
    const tags = ((rule?.properties?.tags as string[]) || []).map((t) => t.toLowerCase());

    if (toolId === 'zap') {
      const risk = String(
        rule?.properties?.risk ||
          rule?.properties?.riskdesc ||
          tags.find((t) => /^(high|medium|low|informational|info)$/.test(t)) ||
          ''
      ).toLowerCase();
      if (risk.includes('high')) return 'HIGH';
      if (risk.includes('medium')) return 'MEDIUM';
      if (risk.includes('low')) return 'LOW';
      if (risk.includes('informational') || risk.includes('info')) return 'INFO';
    }

    if (tags.includes('critical') || tags.includes('security/critical')) {
      return 'CRITICAL';
    }

    switch (rawLevel) {
      case 'error':
        if (rule?.id && /(aws|gcp|azure|private-key|ssh-key|token)/i.test(rule.id)) {
          return 'CRITICAL';
        }
        return 'HIGH';
      case 'warning':
        return 'MEDIUM';
      case 'note':
        return 'LOW';
      case 'none':
      default:
        return 'INFO';
    }
  }
}
