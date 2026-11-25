import { NextResponse } from 'next/server';
import { db, schema, encryptAuthPayload } from '@aegisops/db';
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

    // Redact encrypted payload for client safety
    const sanitized = targets.map((t) => {
      const hasStoredAuth = Boolean(t.encryptedAuthPayload && t.encryptedAuthPayload.trim().length > 0);
      const copy: any = { ...t, hasStoredAuth };
      delete copy.encryptedAuthPayload;
      return copy;
    });

    return NextResponse.json({ success: true, data: sanitized });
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
      profile = 'web_app',
      scanProfile = 'fast',
      rateLimit = 100,
      allowedDomains,
      crawlDepth = 3,
      excludeRegex = 'logout|signout|destroy',
      authType = 'none',
      authHeader,
      cookie,
      customHeaders,
      projectId,
      // Auth credential payload fields
      token,
      cookies,
      headers,
      username,
      password,
      dynamicTemplateYaml,
      variables,
      authPayload,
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

    // Encrypt auth credentials if authType is configured
    let encryptedAuthPayload: string | null = null;
    if (authType !== 'none') {
      let payloadToEncrypt: any = null;
      if (authPayload && typeof authPayload === 'object') {
        payloadToEncrypt = authPayload;
      } else if (authType === 'bearertoken' && (token || authHeader)) {
        payloadToEncrypt = { token: (token || authHeader || '').trim() };
      } else if (authType === 'cookie' && (cookies || cookie)) {
        payloadToEncrypt = { cookies: cookies || cookie };
      } else if (authType === 'header' && (headers || customHeaders)) {
        payloadToEncrypt = { headers: headers || customHeaders };
      } else if (authType === 'basicauth' && (username || password)) {
        payloadToEncrypt = { username: (username || '').trim(), password: password || '' };
      } else if (authType === 'dynamic' && (dynamicTemplateYaml || variables)) {
        payloadToEncrypt = {
          dynamicTemplateYaml: dynamicTemplateYaml || '',
          variables: variables || {},
        };
      }

      if (payloadToEncrypt) {
        encryptedAuthPayload = encryptAuthPayload(payloadToEncrypt);
      }
    }

    const [newTarget] = await db
      .insert(schema.dastTargets)
      .values({
        name: name.trim(),
        targetUrl: normalizedUrl,
        environment,
        profile,
        scanProfile: scanProfile === 'full-crawl' ? 'full-crawl' : 'fast',
        rateLimit: Math.min(500, Math.max(10, Number(rateLimit) || 100)),
        allowedDomains: Array.isArray(allowedDomains)
          ? allowedDomains.join(', ')
          : allowedDomains?.trim() || null,
        crawlDepth: Math.min(5, Math.max(1, Number(crawlDepth) || 3)),
        excludeRegex: excludeRegex?.trim() || 'logout|signout|destroy',
        authType,
        encryptedAuthPayload,
        authHeader: authHeader?.trim() || null,
        cookie: cookie?.trim() || null,
        customHeaders: customHeaders || {},
        projectId: projectId || null,
        status: 'idle',
      })
      .returning();

    const sanitized: any = { ...newTarget, hasStoredAuth: Boolean(encryptedAuthPayload) };
    delete sanitized.encryptedAuthPayload;

    return NextResponse.json({ success: true, data: sanitized }, { status: 201 });
  } catch (error: any) {
    console.error('Failed to create DAST target:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

