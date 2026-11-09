import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { eq, and } from 'drizzle-orm';

export const dynamic = 'force-dynamic';

export async function GET(
  request: Request,
  { params }: { params: { id: string } }
) {
  try {
    const integrations = await db.query.projectIntegrations.findMany({
      where: eq(schema.projectIntegrations.projectId, params.id),
    });

    return NextResponse.json({ success: true, data: integrations });
  } catch (error: any) {
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

export async function PATCH(
  request: Request,
  { params }: { params: { id: string } }
) {
  try {
    const body = await request.json();
    const { toolId, enabled, config } = body;

    if (!toolId) {
      return NextResponse.json({ success: false, error: 'toolId is required' }, { status: 400 });
    }

    const updateData: Record<string, unknown> = {
      updatedAt: new Date(),
    };

    if (typeof enabled === 'boolean') updateData.enabled = enabled;
    if (config !== undefined) updateData.config = config;

    const [updated] = await db
      .update(schema.projectIntegrations)
      .set(updateData)
      .where(
        and(
          eq(schema.projectIntegrations.projectId, params.id),
          eq(schema.projectIntegrations.toolId, toolId)
        )
      )
      .returning();

    return NextResponse.json({ success: true, data: updated });
  } catch (error: any) {
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}
