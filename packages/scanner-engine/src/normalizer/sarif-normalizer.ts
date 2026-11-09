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
        const severity = this.mapSeverity(res.level, ruleMeta);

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
          rawSarif: res as unknown as Record<string, unknown>,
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
    // 1. Prefer native SARIF partialFingerprints if provided (e.g. Gitleaks secret hash)
    if (res.partialFingerprints) {
      const keys = Object.keys(res.partialFingerprints).sort();
      if (keys.length > 0) {
        const parts = keys.map((k) => `${k}=${res.partialFingerprints![k]}`).join(';');
        return `${toolId}:${ruleId}:${filePath}:${parts}`;
      }
    }

    if (res.fingerprints) {
      const keys = Object.keys(res.fingerprints).sort();
      if (keys.length > 0) {
        return `${toolId}:${ruleId}:${filePath}:${res.fingerprints[keys[0]]}`;
      }
    }

    // 2. Fallback to cryptographic hash over semantic attributes
    const normalizedPath = filePath.replace(/^[./]+/, '');
    const hashPayload = [
      toolId,
      ruleId,
      normalizedPath,
      startLine || 0,
      snippet ? snippet.trim() : '',
    ].join('::');

    const digest = crypto.createHash('sha256').update(hashPayload).digest('hex').substring(0, 16);
    return `${toolId}:${ruleId}:${normalizedPath}:${startLine || 0}:${digest}`;
  }

  /**
   * Maps SARIF level & rule properties to AegisOps unified severity:
   * CRITICAL, HIGH, MEDIUM, LOW, INFO
   */
  private static mapSeverity(level?: string, rule?: SarifRule): SeverityLevel {
    const rawLevel = (level || rule?.defaultConfiguration?.level || '').toLowerCase();
    const tags = ((rule?.properties?.tags as string[]) || []).map((t) => t.toLowerCase());

    if (tags.includes('critical') || tags.includes('security/critical')) {
      return 'CRITICAL';
    }

    switch (rawLevel) {
      case 'error':
        // If high CVSS or secret leak, default to HIGH (or CRITICAL if AWS/cloud secret)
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
