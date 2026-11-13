import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { eq } from 'drizzle-orm';

export const dynamic = 'force-dynamic';

export async function GET(
  _request: Request,
  { params }: { params: { id: string } }
) {
  try {
    const scan = await db.query.dastScans.findFirst({
      where: eq(schema.dastScans.id, params.id),
      with: {
        target: true,
        project: true,
      },
    });

    if (!scan) {
      return NextResponse.json({ success: false, error: 'DAST scan not found' }, { status: 404 });
    }

    return NextResponse.json({ success: true, data: scan });
  } catch (error: any) {
    console.error('Failed to get DAST scan:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

