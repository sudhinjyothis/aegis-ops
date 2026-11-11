import { db, schema } from '@aegisops/db';
import { eq, or } from 'drizzle-orm';
import { LicenseEnricher } from '@aegisops/scanner-engine';

export class LicenseEnrichmentJob {
  /**
   * Backfill all SBOM components in database that currently have an 'Unknown' license.
   */
  public static async backfillUnknownLicenses(limit: number = 500): Promise<{ updated: number; remaining: number }> {
    try {
      console.log('[LicenseEnrichment] Scanning database for SBOM components with Unknown licenses...');

      const candidates = await db.query.sbomComponents.findMany({
        where: or(
          eq(schema.sbomComponents.license, 'Unknown'),
          eq(schema.sbomComponents.license, 'UNKNOWN')
        ),
        limit,
      });

      if (candidates.length === 0) {
        console.log('[LicenseEnrichment] All SBOM components in database already have resolved licenses.');
        return { updated: 0, remaining: 0 };
      }

      console.log(`[LicenseEnrichment] Found ${candidates.length} components needing license enrichment. Resolving...`);

      let updatedCount = 0;
      // Process in batches of 15
      const batchSize = 15;
      for (let i = 0; i < candidates.length; i += batchSize) {
        const batch = candidates.slice(i, i + batchSize);
        await Promise.all(
          batch.map(async (comp) => {
            const resolution = await LicenseEnricher.resolveLicense(comp.name, comp.version, comp.ecosystem);
            if (resolution.license && resolution.license !== 'Unknown') {
              await db
                .update(schema.sbomComponents)
                .set({
                  license: resolution.license,
                  licenseRisk: resolution.licenseRisk,
                  updatedAt: new Date(),
                })
                .where(eq(schema.sbomComponents.id, comp.id));
              updatedCount++;
            }
          })
        );
      }

      console.log(`[LicenseEnrichment] Successfully enriched ${updatedCount} / ${candidates.length} components.`);
      return { updated: updatedCount, remaining: candidates.length - updatedCount };
    } catch (err) {
      console.warn('[LicenseEnrichment] Error during license backfill:', err);
      return { updated: 0, remaining: 0 };
    }
  }
}

