import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { eq, and, desc, sql } from 'drizzle-orm';
import type { SeverityLevel, FindingStatus, SupportedTool } from '@aegisops/db';

export const dynamic = 'force-dynamic';

export async function GET(request: Request) {
  try {
    const { searchParams } = new URL(request.url);
    const projectId = searchParams.get('projectId');
    const severity = searchParams.get('severity') as SeverityLevel | null;
    const toolId = searchParams.get('toolId') as SupportedTool | null;
    const status = searchParams.get('status') as FindingStatus | null;

    const conditions = [];
    if (projectId) conditions.push(eq(schema.findings.projectId, projectId));
    if (severity) conditions.push(eq(schema.findings.severity, severity));
    if (toolId) conditions.push(eq(schema.findings.toolId, toolId));
    if (status) conditions.push(eq(schema.findings.status, status));

    const whereClause = conditions.length > 0 ? and(...conditions) : undefined;

    const allFindings = await db.query.findings.findMany({
      where: whereClause,
      orderBy: [desc(schema.findings.firstSeenAt)],
      with: {
        project: true,
      },
      limit: 100,
    });

    return NextResponse.json({ success: true, data: allFindings });
  } catch (error: any) {
    console.error('Failed to fetch findings:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}
