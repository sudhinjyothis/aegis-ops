import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { eq, desc } from 'drizzle-orm';

export const dynamic = 'force-dynamic';

export async function GET(
  _request: Request,
  { params }: { params: { id: string } }
) {
  try {
    const target = await db.query.dastTargets.findFirst({
      where: eq(schema.dastTargets.id, params.id),
      with: {
        project: true,
        scans: {
          orderBy: [desc(schema.dastScans.createdAt)],
          limit: 20,
        },
      },
    });

    if (!target) {
      return NextResponse.json({ success: false, error: 'Target not found' }, { status: 404 });
    }

    return NextResponse.json({ success: true, data: target });
  } catch (error: any) {
    console.error('Failed to get DAST target:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

export async function PATCH(
  request: Request,
  { params }: { params: { id: string } }
) {
  try {
    const body = await request.json();
    const updateData: Partial<typeof schema.dastTargets.$inferInsert> = {
      updatedAt: new Date(),
    };

    if (body.name !== undefined) updateData.name = String(body.name).trim();
    if (body.targetUrl !== undefined) {
      let url = String(body.targetUrl).trim();
      if (!url.startsWith('http://') && !url.startsWith('https://')) {
        url = `https://${url}`;
      }
      new URL(url); // validate
      updateData.targetUrl = url;
    }
    if (body.environment !== undefined) updateData.environment = body.environment;
    if (body.profile !== undefined) updateData.profile = body.profile;
    if (body.rateLimit !== undefined) updateData.rateLimit = Math.min(500, Math.max(10, Number(body.rateLimit)));
    if (body.authHeader !== undefined) updateData.authHeader = body.authHeader?.trim() || null;
    if (body.cookie !== undefined) updateData.cookie = body.cookie?.trim() || null;
    if (body.customHeaders !== undefined) updateData.customHeaders = body.customHeaders;
    if (body.projectId !== undefined) updateData.projectId = body.projectId || null;

    const [updated] = await db
      .update(schema.dastTargets)
      .set(updateData)
      .where(eq(schema.dastTargets.id, params.id))
      .returning();

    return NextResponse.json({ success: true, data: updated });
  } catch (error: any) {
    console.error('Failed to update DAST target:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

export async function DELETE(
  _request: Request,
  { params }: { params: { id: string } }
) {
  try {
    await db.delete(schema.dastTargets).where(eq(schema.dastTargets.id, params.id));
    return NextResponse.json({ success: true, message: 'Target deleted successfully' });
  } catch (error: any) {
    console.error('Failed to delete DAST target:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

