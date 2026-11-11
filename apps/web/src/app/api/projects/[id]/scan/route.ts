import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { eq, and } from 'drizzle-orm';
import { getQueueBoss } from '@/lib/queue';
import type { SupportedTool } from '@aegisops/db';

export const dynamic = 'force-dynamic';

export async function POST(
  request: Request,
  { params }: { params: { id: string } }
) {
  try {
    const projectId = params.id;
    const body = await request.json().catch(() => ({}));
    const targetToolId = body.toolId as SupportedTool | undefined;
    const branch = body.branch;

    // 1. Fetch project
    const project = await db.query.projects.findFirst({
      where: eq(schema.projects.id, projectId),
    });

    if (!project) {
      return NextResponse.json({ success: false, error: 'Project not found' }, { status: 404 });
    }

    // 2. Determine which tools to trigger
    let toolsToScan: SupportedTool[] = [];

    if (targetToolId) {
      // Validate that tool is enabled
      const integration = await db.query.projectIntegrations.findFirst({
        where: and(
          eq(schema.projectIntegrations.projectId, projectId),
          eq(schema.projectIntegrations.toolId, targetToolId)
        ),
      });

      if (!integration?.enabled) {
        return NextResponse.json(
          {
            success: false,
            error: `Tool ${targetToolId} is not enabled for this project. Enable it in integration settings first.`,
          },
          { status: 400 }
        );
      }
      toolsToScan = [targetToolId];
    } else {
      // Find all enabled tools
      const enabledIntegrations = await db.query.projectIntegrations.findMany({
        where: and(
          eq(schema.projectIntegrations.projectId, projectId),
          eq(schema.projectIntegrations.enabled, true)
        ),
      });

      toolsToScan = enabledIntegrations.map((i) => i.toolId as SupportedTool);
    }

    if (toolsToScan.length === 0) {
      return NextResponse.json(
        {
          success: false,
          error: 'No active scanners enabled for this project. Enable scanners in repository settings to scan.',
        },
        { status: 400 }
      );
    }

    const boss = await getQueueBoss();
    const createdJobs = [];

    // 3. Create scan jobs in DB and dispatch to pg-boss queue
    for (const toolId of toolsToScan) {
      const [jobRecord] = await db
        .insert(schema.scanJobs)
        .values({
          projectId,
          toolId,
          status: 'queued',
          trigger: body.trigger || 'manual',
          branch: branch || project.defaultBranch,
        })
        .returning();

      await boss.send('aegisops-scan-jobs', {
        scanJobId: jobRecord.id,
        projectId,
        toolId,
        repoUrl: project.repoUrl,
        branch: branch || project.defaultBranch,
      });

      createdJobs.push(jobRecord);
    }

    return NextResponse.json({
      success: true,
      message: `Enqueued ${createdJobs.length} scan job(s)`,
      data: createdJobs,
    });
  } catch (error: any) {
    console.error('Scan trigger error:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}
