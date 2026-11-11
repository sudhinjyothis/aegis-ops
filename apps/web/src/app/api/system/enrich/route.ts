import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { sql, and } from 'drizzle-orm';
import PgBoss from 'pg-boss';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const [cveTotal, enrichedCount] = await Promise.all([
      db
        .select({ count: sql<number>`count(*)` })
        .from(schema.findings)
        .where(sql`findings.rule_id ~* '^CVE-[0-9]{4}-[0-9]+'`),
      db
        .select({ count: sql<number>`count(*)` })
        .from(schema.findings)
        .where(
          and(
            sql`findings.rule_id ~* '^CVE-[0-9]{4}-[0-9]+'`,
            sql`findings.epss_score IS NOT NULL`
          )
        ),
    ]);

    const total = Number(cveTotal[0]?.count || 0);
    const enriched = Number(enrichedCount[0]?.count || 0);
    const pending = Math.max(0, total - enriched);

    return NextResponse.json({
      success: true,
      stats: {
        totalCveFindings: total,
        enrichedFindings: enriched,
        pendingEnrichment: pending,
        coveragePercent: total > 0 ? Number(((enriched / total) * 100).toFixed(1)) : 100,
      },
    });
  } catch (error: any) {
    return NextResponse.json(
      { success: false, error: error?.message || 'Failed to query enrichment stats' },
      { status: 500 }
    );
  }
}

export async function POST() {
  try {
    const boss = new PgBoss(
      process.env.DATABASE_URL ||
        'postgresql://aegisops:aegisops_secret_dev_pass@localhost:5432/aegisops'
    );
    await boss.start();
    const jobId = await boss.send('enrichment', {});
    await boss.stop();

    return NextResponse.json({
      success: true,
      jobId,
      message: 'Enrichment job enqueued successfully.',
    });
  } catch (error: any) {
    return NextResponse.json(
      { success: false, error: error?.message || 'Failed to enqueue enrichment job' },
      { status: 500 }
    );
  }
}

