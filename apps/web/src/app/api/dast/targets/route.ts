import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { desc } from 'drizzle-orm';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const targets = await db.query.dastTargets.findMany({
      orderBy: [desc(schema.dastTargets.createdAt)],
      with: {
        project: {
          columns: {
            id: true,
            name: true,
          },
        },
      },
    });

    return NextResponse.json({ success: true, data: targets });
  } catch (error: any) {
    console.error('Failed to fetch DAST targets:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const {
      name,
      targetUrl,
      environment = 'staging',
      profile = 'owasp',
      rateLimit = 100,
      authHeader,
      cookie,
      customHeaders,
      projectId,
    } = body;

    if (!name || typeof name !== 'string' || !name.trim()) {
      return NextResponse.json({ success: false, error: 'Target name is required.' }, { status: 400 });
    }

    if (!targetUrl || typeof targetUrl !== 'string' || !targetUrl.trim()) {
      return NextResponse.json({ success: false, error: 'Valid target URL is required.' }, { status: 400 });
    }

    let normalizedUrl = targetUrl.trim();
    if (!normalizedUrl.startsWith('http://') && !normalizedUrl.startsWith('https://')) {
      normalizedUrl = `https://${normalizedUrl}`;
    }

    try {
      new URL(normalizedUrl);
    } catch {
      return NextResponse.json({ success: false, error: 'Invalid URL format.' }, { status: 400 });
    }

    const [newTarget] = await db
      .insert(schema.dastTargets)
      .values({
        name: name.trim(),
        targetUrl: normalizedUrl,
        environment,
        profile,
        rateLimit: Math.min(500, Math.max(10, Number(rateLimit) || 100)),
        authHeader: authHeader?.trim() || null,
        cookie: cookie?.trim() || null,
        customHeaders: customHeaders || {},
        projectId: projectId || null,
        status: 'idle',
      })
      .returning();

    return NextResponse.json({ success: true, data: newTarget }, { status: 201 });
  } catch (error: any) {
    console.error('Failed to create DAST target:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

