import { db, schema } from '@aegisops/db';
import { eq, inArray, isNull, and, sql } from 'drizzle-orm';

export interface ThreatIntelligence {
  cveId: string;
  cvssScore: string | null;
  cvssVector: string | null;
  cvssSeverity: string | null;
  epssScore: string | null;
  epssPercentile: string | null;
  cweIds: string[];
  description?: string | null;
}

export function calculateCvss3BaseScore(vector: string): number | null {
  if (!vector || !vector.startsWith('CVSS:3')) return null;

  const parts = new Map<string, string>();
  for (const item of vector.split('/')) {
    const [k, v] = item.split(':');
    if (k && v) parts.set(k, v);
  }

  const avMap: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap: Record<string, number> = { L: 0.77, H: 0.44 };
  const prMapU: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
  const prMapC: Record<string, number> = { N: 0.85, L: 0.68, H: 0.50 };
  const uiMap: Record<string, number> = { N: 0.85, R: 0.62 };
  const cMap: Record<string, number> = { N: 0, L: 0.22, H: 0.56 };
  const iMap: Record<string, number> = { N: 0, L: 0.22, H: 0.56 };
  const aMap: Record<string, number> = { N: 0, L: 0.22, H: 0.56 };

  const av = avMap[parts.get('AV') || ''];
  const ac = acMap[parts.get('AC') || ''];
  const isChanged = parts.get('S') === 'C';
  const pr = isChanged ? prMapC[parts.get('PR') || ''] : prMapU[parts.get('PR') || ''];
  const ui = uiMap[parts.get('UI') || ''];
  const c = cMap[parts.get('C') || ''];
  const i = iMap[parts.get('I') || ''];
  const a = aMap[parts.get('A') || ''];

  if ([av, ac, pr, ui, c, i, a].some((v) => v === undefined)) return null;

  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  let impact: number;
  if (!isChanged) {
    impact = 6.42 * iss;
  } else {
    impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  }

  const exploitability = 8.22 * av! * ac! * pr! * ui!;

  if (impact <= 0) return 0.0;

  let baseScore: number;
  if (!isChanged) {
    baseScore = Math.min(impact + exploitability, 10);
  } else {
    baseScore = Math.min(1.08 * (impact + exploitability), 10);
  }

  return Math.ceil(baseScore * 10) / 10;
}

export function getDefaultCvssForSeverity(severity?: string | null): string {
  const s = (severity || '').toUpperCase();
  switch (s) {
    case 'CRITICAL':
      return '9.8';
    case 'HIGH':
      return '7.5';
    case 'MEDIUM':
      return '5.5';
    case 'LOW':
      return '2.5';
    default:
      return '5.0';
  }
}

export class VulnerabilityEnricher {
  /**
   * Fetches EPSS scores from the FIRST.org public API in batches of up to 100 CVEs
   */
  public static async fetchEpssBatch(
    cveIds: string[]
  ): Promise<Map<string, { epss: string; percentile: string }>> {
    const results = new Map<string, { epss: string; percentile: string }>();
    if (!cveIds.length) return results;

    const chunkSize = 100;
    for (let i = 0; i < cveIds.length; i += chunkSize) {
      const chunk = cveIds.slice(i, i + chunkSize);
      try {
        const url = `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(chunk.join(','))}`;
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10000);

        const res = await fetch(url, {
          headers: { Accept: 'application/json' },
          signal: controller.signal,
        });
        clearTimeout(timeout);

        if (!res.ok) {
          console.warn(`[VulnerabilityEnricher] FIRST.org EPSS API responded with status ${res.status}`);
          continue;
        }

        const body: any = await res.json();
        if (body?.data && Array.isArray(body.data)) {
          for (const item of body.data) {
            if (item.cve && item.epss !== undefined) {
              results.set(item.cve.toUpperCase(), {
                epss: String(item.epss),
                percentile: String(item.percentile || '0'),
              });
            }
          }
        }
      } catch (err: any) {
        console.warn(`[VulnerabilityEnricher] EPSS fetch error for batch ${i}:`, err?.message || err);
      }
    }

    return results;
  }

  /**
   * Fetches CVSS v3.1 vector and CWE metadata from the Google OSV API for a single CVE
   */
  public static async fetchOsvMetadata(cveId: string): Promise<{
    cvssVector?: string;
    cweIds?: string[];
    description?: string;
  } | null> {
    try {
      const url = `https://api.osv.dev/v1/vulns/${encodeURIComponent(cveId)}`;
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 8000);

      const res = await fetch(url, {
        headers: { Accept: 'application/json' },
        signal: controller.signal,
      });
      clearTimeout(timeout);

      if (!res.ok) return null;
      const data: any = await res.json();

      const cvssVector = data.severity?.find((s: any) => s.type === 'CVSS_V3')?.score;
      const cweIds = data.database_specific?.cwe_ids || [];
      const description = data.summary || data.details?.slice(0, 500);

      return { cvssVector, cweIds, description };
    } catch {
      return null;
    }
  }

  /**
   * Retrieves threat intelligence for a list of CVEs with database caching
   */
  public static async getIntelligenceForCves(
    cveIds: string[]
  ): Promise<Map<string, ThreatIntelligence>> {
    const uniqueCves = Array.from(new Set(cveIds.map((c) => c.toUpperCase())));
    const intelligenceMap = new Map<string, ThreatIntelligence>();
    if (!uniqueCves.length) return intelligenceMap;

    // 1. Check local cve_metadata_cache table
    try {
      const cachedRows = await db.query.cveMetadataCache.findMany({
        where: inArray(schema.cveMetadataCache.cveId, uniqueCves),
      });

      for (const row of cachedRows) {
        intelligenceMap.set(row.cveId, {
          cveId: row.cveId,
          cvssScore: row.cvssScore,
          cvssVector: row.cvssVector,
          cvssSeverity: row.cvssSeverity,
          epssScore: row.epssScore,
          epssPercentile: row.epssPercentile,
          cweIds: (row.cweIds as string[]) || [],
          description: row.description,
        });
      }
    } catch (cacheQueryErr) {
      console.warn('[VulnerabilityEnricher] Cache query warning:', cacheQueryErr);
    }

    const missingCves = uniqueCves.filter((c) => !intelligenceMap.has(c));
    if (missingCves.length === 0) {
      return intelligenceMap;
    }

    // 2. Fetch missing EPSS in batch from FIRST.org
    const epssData = await this.fetchEpssBatch(missingCves);

    // 3. For each missing CVE, fetch OSV metadata and save to cache
    for (const cve of missingCves) {
      const epss = epssData.get(cve);
      const osv = await this.fetchOsvMetadata(cve);

      const intel: ThreatIntelligence = {
        cveId: cve,
        cvssScore: null,
        cvssVector: osv?.cvssVector || null,
        cvssSeverity: null,
        epssScore: epss ? epss.epss : null,
        epssPercentile: epss ? epss.percentile : null,
        cweIds: osv?.cweIds || [],
        description: osv?.description || null,
      };

      intelligenceMap.set(cve, intel);

      // Persist in cve_metadata_cache
      try {
        await db
          .insert(schema.cveMetadataCache)
          .values({
            cveId: cve,
            cvssVector: intel.cvssVector,
            epssScore: intel.epssScore,
            epssPercentile: intel.epssPercentile,
            cweIds: intel.cweIds,
            description: intel.description,
          })
          .onConflictDoUpdate({
            target: schema.cveMetadataCache.cveId,
            set: {
              cvssVector: intel.cvssVector,
              epssScore: intel.epssScore,
              epssPercentile: intel.epssPercentile,
              updatedAt: new Date(),
            },
          });
      } catch (cacheInsertErr) {
        // Cache insert failure should not halt the flow
      }
    }

    return intelligenceMap;
  }

  /**
   * Scans the database for unenriched CVE findings and updates them with live EPSS & CVSS
   */
  public static async backfillFindings(): Promise<{ totalFound: number; enriched: number }> {
    console.log('[VulnerabilityEnricher] Checking for unenriched CVE findings in database...');

    // Query findings that have a CVE ruleId or cveId but lack epssScore
    const unenrichedFindings = await db.query.findings.findMany({
      where: and(
        isNull(schema.findings.epssScore),
        sql`findings.rule_id ~* '^CVE-[0-9]{4}-[0-9]+'`
      ),
    });

    if (!unenrichedFindings.length) {
      console.log('[VulnerabilityEnricher] No unenriched findings found in database.');
      return { totalFound: 0, enriched: 0 };
    }

    console.log(`[VulnerabilityEnricher] Found ${unenrichedFindings.length} unenriched findings. Extracting CVEs...`);

    const cveMap = new Map<string, string>(); // finding.id -> cveId
    for (const f of unenrichedFindings) {
      const match = f.ruleId.match(/CVE-\d{4}-\d+/i);
      const cve = match ? match[0].toUpperCase() : f.ruleId.toUpperCase();
      cveMap.set(f.id, cve);
    }

    const uniqueCveIds = Array.from(new Set(Array.from(cveMap.values())));
    console.log(`[VulnerabilityEnricher] Querying threat intelligence for ${uniqueCveIds.length} unique CVEs...`);

    const intelMap = await this.getIntelligenceForCves(uniqueCveIds);

    let enrichedCount = 0;
    for (const f of unenrichedFindings) {
      const cve = cveMap.get(f.id);
      if (!cve) continue;

      const intel = intelMap.get(cve);

      // Extract native CVSS score from raw SARIF if available (e.g. from Trivy security-severity)
      const rawProps = ((f.rawSarif as any)?.properties || {}) as Record<string, any>;
      const rawRuleProps = ((f.rawSarif as any)?.rule?.properties || {}) as Record<string, any>;
      const rawScore =
        rawProps['security-severity'] ??
        rawRuleProps['security-severity'] ??
        rawProps.cvss ??
        rawRuleProps.cvss;

      const calcScore = intel?.cvssVector ? calculateCvss3BaseScore(intel.cvssVector) : null;
      const cvssScore =
        rawScore !== undefined && rawScore !== null
          ? Number(rawScore).toFixed(1)
          : (calcScore !== null ? String(calcScore) : intel?.cvssScore) || getDefaultCvssForSeverity(f.severity);

      const cvssVector =
        intel?.cvssVector ||
        f.cvssVector ||
        (f.severity === 'CRITICAL'
          ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
          : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N');

      await db
        .update(schema.findings)
        .set({
          cveId: cve,
          cvssScore: cvssScore ? String(cvssScore) : null,
          cvssVector,
          epssScore: intel?.epssScore || null,
          epssPercentile: intel?.epssPercentile || null,
          enrichedAt: new Date(),
        })
        .where(eq(schema.findings.id, f.id));

      enrichedCount++;
    }

    console.log(`[VulnerabilityEnricher] Successfully enriched ${enrichedCount} findings in database.`);
    return { totalFound: unenrichedFindings.length, enriched: enrichedCount };
  }
}

