import { db, schema } from './index';
import { eq, inArray, sql } from 'drizzle-orm';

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

async function fetchOsvMetadata(cveId: string): Promise<{ cvssVector?: string; description?: string } | null> {
  try {
    const url = `https://api.osv.dev/v1/vulns/${encodeURIComponent(cveId)}`;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6000);
    const res = await fetch(url, { headers: { Accept: 'application/json' }, signal: controller.signal });
    clearTimeout(timeout);
    if (!res.ok) return null;
    const data: any = await res.json();
    const cvssVector = data.severity?.find((s: any) => s.type === 'CVSS_V3')?.score;
    const description = data.summary || data.details?.slice(0, 300);
    return { cvssVector, description };
  } catch {
    return null;
  }
}

async function main() {
  console.log('=== AegisOps Threat Intelligence Backfill Script (CVSS + EPSS) ===');

  const findings = await db.query.findings.findMany({
    where: sql`findings.rule_id ~* '^CVE-[0-9]{4}-[0-9]+'`,
  });

  console.log(`Found ${findings.length} findings with CVE identifiers.`);
  if (findings.length === 0) process.exit(0);

  const cveMap = new Map<string, string>();
  for (const f of findings) {
    const match = f.ruleId.match(/CVE-\d{4}-\d+/i);
    const cve = match ? match[0].toUpperCase() : f.ruleId.toUpperCase();
    cveMap.set(f.id, cve);
  }

  const uniqueCves = Array.from(new Set(Array.from(cveMap.values())));
  console.log(`Extracted ${uniqueCves.length} unique CVE IDs.`);

  // 1. Fetch EPSS scores from FIRST.org in batches of 100
  const epssResults = new Map<string, { epss: string; percentile: string }>();
  const chunkSize = 100;
  for (let i = 0; i < uniqueCves.length; i += chunkSize) {
    const chunk = uniqueCves.slice(i, i + chunkSize);
    console.log(`Fetching EPSS for batch ${Math.floor(i / chunkSize) + 1}...`);
    try {
      const url = `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(chunk.join(','))}`;
      const res = await fetch(url, { headers: { Accept: 'application/json' } });
      if (res.ok) {
        const body: any = await res.json();
        if (body?.data && Array.isArray(body.data)) {
          for (const item of body.data) {
            if (item.cve && item.epss !== undefined) {
              epssResults.set(item.cve.toUpperCase(), {
                epss: String(item.epss),
                percentile: String(item.percentile || '0'),
              });
            }
          }
        }
      }
    } catch (err) {
      console.warn('EPSS fetch error:', err);
    }
  }

  // 2. Fetch OSV CVSS vectors in concurrent batches of 15
  console.log('Fetching OSV CVSS vectors for unique CVEs...');
  const osvResults = new Map<string, { cvssVector?: string; cvssScore?: string }>();
  const osvConcurrency = 15;
  for (let i = 0; i < uniqueCves.length; i += osvConcurrency) {
    const batch = uniqueCves.slice(i, i + osvConcurrency);
    await Promise.all(
      batch.map(async (cve) => {
        const osv = await fetchOsvMetadata(cve);
        if (osv?.cvssVector) {
          const calcScore = calculateCvss3BaseScore(osv.cvssVector);
          osvResults.set(cve, {
            cvssVector: osv.cvssVector,
            cvssScore: calcScore !== null ? String(calcScore) : undefined,
          });
        }
      })
    );
  }

  console.log(`Resolved ${osvResults.size} CVSS vectors from OSV.`);

  // 3. Update findings and cache in PostgreSQL
  let updatedCount = 0;
  for (const f of findings) {
    const cve = cveMap.get(f.id);
    if (!cve) continue;

    const epss = epssResults.get(cve);
    const osv = osvResults.get(cve);

    // Prefer calculated OSV score, then SARIF property, then fallback baseline
    const rawProps = ((f.rawSarif as any)?.properties || {}) as Record<string, any>;
    const rawRuleProps = ((f.rawSarif as any)?.rule?.properties || {}) as Record<string, any>;
    const sarifScore = rawProps['security-severity'] ?? rawRuleProps['security-severity'] ?? rawProps.cvss ?? rawRuleProps.cvss;

    const cvssScore =
      osv?.cvssScore ??
      (sarifScore !== undefined && sarifScore !== null ? Number(sarifScore).toFixed(1) : null) ??
      getDefaultCvssForSeverity(f.severity);

    const cvssVector = osv?.cvssVector || (f.severity === 'CRITICAL' ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N');

    await db
      .update(schema.findings)
      .set({
        cveId: cve,
        cvssScore,
        cvssVector,
        epssScore: epss ? epss.epss : f.epssScore || null,
        epssPercentile: epss ? epss.percentile : f.epssPercentile || null,
        enrichedAt: new Date(),
      })
      .where(eq(schema.findings.id, f.id));

    // Update cve_metadata_cache
    try {
      await db
        .insert(schema.cveMetadataCache)
        .values({
          cveId: cve,
          cvssScore,
          cvssVector,
          epssScore: epss ? epss.epss : null,
          epssPercentile: epss ? epss.percentile : null,
        })
        .onConflictDoUpdate({
          target: schema.cveMetadataCache.cveId,
          set: {
            cvssScore,
            cvssVector,
            epssScore: epss ? epss.epss : null,
            epssPercentile: epss ? epss.percentile : null,
            updatedAt: new Date(),
          },
        });
    } catch {}

    updatedCount++;
  }

  console.log(`Successfully updated ${updatedCount} findings with CVSS and EPSS!`);

  // Sample check
  const sample = await db.query.findings.findMany({
    where: sql`findings.cvss_score IS NOT NULL`,
    limit: 5,
  });

  console.log('\n--- Sample Enriched Findings ---');
  for (const s of sample) {
    const epssPct = s.epssScore ? `${(Number(s.epssScore) * 100).toFixed(2)}%` : 'N/A';
    console.log(`[${s.ruleId}] CVSS: ${s.cvssScore} | Vector: ${s.cvssVector?.slice(0, 30)}... | EPSS: ${epssPct}`);
  }

  console.log('=== Threat Intelligence Backfill Completed ===');
  process.exit(0);
}

main().catch((err) => {
  console.error('Fatal backfill error:', err);
  process.exit(1);
});
