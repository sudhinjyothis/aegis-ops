import { NextResponse } from 'next/server';
import { db, schema, encryptAuthPayload } from '@aegisops/db';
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

    // Redact sensitive secrets from responses: never return plaintext or raw encrypted tokens
    const sanitizedIntegrations = integrations.map((item) => {
      if (item.toolId === 'nuclei' && item.config) {
        const conf = { ...(item.config as Record<string, any>) };
        const hasAuth = Boolean(conf.encryptedAuthPayload && conf.encryptedAuthPayload.trim().length > 0);
        conf.hasStoredAuth = hasAuth;
        delete conf.encryptedAuthPayload;
        delete conf.token;
        delete conf.password;
        delete conf.cookies;
        delete conf.headers;
        return {
          ...item,
          config: conf,
        };
      }
      return item;
    });

    return NextResponse.json({ success: true, data: sanitizedIntegrations });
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

    let finalConfig: Record<string, any> = { ...(config || {}) };

    // Process DAST (Nuclei) Authentication configuration & encryption
    if (toolId === 'nuclei') {
      const authType = finalConfig.authType || 'none';

      // Find existing integration to preserve encryptedAuthPayload if requested
      const existing = await db.query.projectIntegrations.findFirst({
        where: and(
          eq(schema.projectIntegrations.projectId, params.id),
          eq(schema.projectIntegrations.toolId, 'nuclei')
        ),
      });
      const existingConfig = (existing?.config || {}) as Record<string, any>;

      if (authType === 'none') {
        finalConfig.encryptedAuthPayload = null;
      } else if (finalConfig.keepExistingAuth) {
        finalConfig.encryptedAuthPayload = existingConfig.encryptedAuthPayload || null;
      } else {
        // Construct auth payload object from incoming fields
        let authPayloadToEncrypt: Record<string, any> | null = null;

        if (finalConfig.authPayload && typeof finalConfig.authPayload === 'object') {
          authPayloadToEncrypt = finalConfig.authPayload;
        } else if (authType === 'bearertoken' && finalConfig.token) {
          authPayloadToEncrypt = { token: finalConfig.token.trim() };
        } else if (authType === 'cookie' && finalConfig.cookies) {
          authPayloadToEncrypt = { cookies: finalConfig.cookies };
        } else if (authType === 'header' && finalConfig.headers) {
          authPayloadToEncrypt = { headers: finalConfig.headers };
        } else if (authType === 'basicauth' && (finalConfig.username || finalConfig.password)) {
          authPayloadToEncrypt = {
            username: (finalConfig.username || '').trim(),
            password: (finalConfig.password || '').trim(),
          };
        } else if (authType === 'dynamic' && (finalConfig.dynamicTemplateYaml || finalConfig.variables)) {
          authPayloadToEncrypt = {
            templateType: finalConfig.templateType || 'http',
            dynamicTemplateYaml: finalConfig.dynamicTemplateYaml || '',
            variables: finalConfig.variables || {},
          };
        }

        if (authPayloadToEncrypt) {
          finalConfig.encryptedAuthPayload = encryptAuthPayload(authPayloadToEncrypt);
        } else if (existingConfig.encryptedAuthPayload) {
          finalConfig.encryptedAuthPayload = existingConfig.encryptedAuthPayload;
        }
      }

      // Strictly scrub plaintext tokens/secrets from the object before database write
      delete finalConfig.token;
      delete finalConfig.password;
      delete finalConfig.cookies;
      delete finalConfig.headers;
      delete finalConfig.username;
      delete finalConfig.dynamicTemplateYaml;
      delete finalConfig.variables;
      delete finalConfig.authPayload;
      delete finalConfig.keepExistingAuth;
    }

    const updateData: Record<string, unknown> = {
      updatedAt: new Date(),
    };

    if (typeof enabled === 'boolean') updateData.enabled = enabled;
    if (config !== undefined) updateData.config = finalConfig;

    const [updated] = await db
      .insert(schema.projectIntegrations)
      .values({
        projectId: params.id,
        toolId,
        enabled: typeof enabled === 'boolean' ? enabled : false,
        config: finalConfig,
        updatedAt: new Date(),
      })
      .onConflictDoUpdate({
        target: [schema.projectIntegrations.projectId, schema.projectIntegrations.toolId],
        set: updateData,
      })
      .returning();

    // Redact encrypted payload before sending response to frontend
    const sanitizedResult = { ...updated };
    if (sanitizedResult.config && (sanitizedResult.config as any).encryptedAuthPayload) {
      const c = { ...(sanitizedResult.config as Record<string, any>) };
      c.hasStoredAuth = true;
      delete c.encryptedAuthPayload;
      sanitizedResult.config = c;
    }

    return NextResponse.json({ success: true, data: sanitizedResult });
  } catch (error: any) {
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}
