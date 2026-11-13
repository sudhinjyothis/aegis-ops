import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { eq } from 'drizzle-orm';
import { getQueueBoss } from '@/lib/queue';

export const dynamic = 'force-dynamic';

export async function POST(
  request: Request,
  { params }: { params: { id: string } }
) {
  try {
    const targetId = params.id;
    const body = await request.json().catch(() => ({}));

    // 1. Fetch target
    const target = await db.query.dastTargets.findFirst({
      where: eq(schema.dastTargets.id, targetId),
    });

    if (!target) {
      return NextResponse.json({ success: false, error: 'DAST target not found' }, { status: 404 });
    }

    const profile = (body.profile || target.profile || 'owasp') as any;
    const rateLimit = Number(body.rateLimit || target.rateLimit || 100);

    // 2. Create DAST scan record
    const [scanRecord] = await db
      .insert(schema.dastScans)
      .values({
        targetId: target.id,
        projectId: target.projectId,
        targetUrl: target.targetUrl,
        profile,
        rateLimit,
        status: 'queued',
      })
      .returning();

    // 3. Update target status
    await db
      .update(schema.dastTargets)
      .set({
        status: 'scanning',
        updatedAt: new Date(),
      })
      .where(eq(schema.dastTargets.id, target.id));

    // 4. Dispatch to worker queue
    const boss = await getQueueBoss();
    await boss.send('dast-scans', {
      scanId: scanRecord.id,
      targetId: target.id,
      targetUrl: target.targetUrl,
      profile,
      rateLimit,
      authHeader: target.authHeader || undefined,
      cookie: target.cookie || undefined,
      customHeaders: (target.customHeaders as Record<string, string>) || undefined,
      projectId: target.projectId || undefined,
    });

    return NextResponse.json({
      success: true,
      message: `DAST scan queued for ${target.name} (${target.targetUrl})`,
      data: scanRecord,
    });
  } catch (error: any) {
    console.error('DAST scan trigger error:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

