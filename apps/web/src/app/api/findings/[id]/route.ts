import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { eq } from 'drizzle-orm';
import type { FindingStatus } from '@aegisops/db';

export const dynamic = 'force-dynamic';

export async function PATCH(
  request: Request,
  { params }: { params: { id: string } }
) {
  try {
    const findingId = params.id;
    const body = await request.json();
    const { status, triageNotes, triagedBy = 'Security Lead' } = body;

    const updateData: Record<string, unknown> = {};

    if (status) {
      updateData.status = status as FindingStatus;
      updateData.triagedBy = triagedBy;
      updateData.triagedAt = new Date();

      if (status === 'FIXED') {
        updateData.resolvedAt = new Date();
      } else if (status === 'OPEN') {
        updateData.resolvedAt = null;
      }
    }

    if (triageNotes !== undefined) {
      updateData.triageNotes = triageNotes;
    }

    const [updated] = await db
      .update(schema.findings)
      .set(updateData)
      .where(eq(schema.findings.id, findingId))
      .returning();

    if (!updated) {
      return NextResponse.json({ success: false, error: 'Finding not found' }, { status: 404 });
    }

    return NextResponse.json({ success: true, data: updated });
  } catch (error: any) {
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}
