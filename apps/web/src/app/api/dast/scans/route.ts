import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { desc } from 'drizzle-orm';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const scans = await db.query.dastScans.findMany({
      orderBy: [desc(schema.dastScans.createdAt)],
      limit: 50,
      with: {
        target: {
          columns: {
            id: true,
            name: true,
            environment: true,
          },
        },
        project: {
          columns: {
            id: true,
            name: true,
          },
        },
      },
    });

    return NextResponse.json({ success: true, data: scans });
  } catch (error: any) {
    console.error('Failed to fetch DAST scans:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

