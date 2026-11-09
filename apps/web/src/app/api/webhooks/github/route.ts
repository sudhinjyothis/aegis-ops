import { NextResponse } from 'next/server';
import { db, schema } from '@aegisops/db';
import { eq, and } from 'drizzle-orm';
import { getQueueBoss } from '@/lib/queue';
import type { SupportedTool } from '@aegisops/db';

export const dynamic = 'force-dynamic';

export async function POST(request: Request) {
  try {
    const event = request.headers.get('x-github-event') || 'push';
    const body = await request.json();

    console.log(`[GitHub Webhook] Received event "${event}"`);

    const repoUrl = body.repository?.clone_url || body.repository?.html_url;
    const repoFullName = body.repository?.full_name;
    const branch = body.ref?.replace('refs/heads/', '') || body.pull_request?.head?.ref || 'main';
    const commitSha = body.after || body.pull_request?.head?.sha;

    if (!repoFullName && !repoUrl) {
      return NextResponse.json({ success: false, message: 'Missing repository payload' }, { status: 400 });
    }

    // Lookup project by name or repo URL
    const project = await db.query.projects.findFirst({
      where: eq(schema.projects.name, repoFullName),
    });

    if (!project) {
      console.log(`[GitHub Webhook] Repository ${repoFullName} not registered in AegisOps. Ignoring.`);
      return NextResponse.json({ success: true, message: 'Repository not registered in AegisOps' });
    }

    // Check which tools are enabled for this repository
    const enabledIntegrations = await db.query.projectIntegrations.findMany({
      where: and(
        eq(schema.projectIntegrations.projectId, project.id),
        eq(schema.projectIntegrations.enabled, true)
      ),
    });

    if (enabledIntegrations.length === 0) {
      console.log(`[GitHub Webhook] All scanners disabled for ${project.name}. Skipping scan.`);
      return NextResponse.json({ success: true, message: 'No scanners enabled for project' });
    }

    const boss = await getQueueBoss();
    const queuedJobs = [];

    for (const integration of enabledIntegrations) {
      const toolId = integration.toolId as SupportedTool;

      const [job] = await db
        .insert(schema.scanJobs)
        .values({
          projectId: project.id,
          toolId,
          status: 'queued',
          trigger: `webhook_${event}`,
          branch,
          commitSha,
        })
        .returning();

      await boss.send('aegisops-scan-jobs', {
        scanJobId: job.id,
        projectId: project.id,
        toolId,
        repoUrl: project.repoUrl,
        branch,
        commitSha,
      });

      queuedJobs.push(job.id);
    }

    return NextResponse.json({
      success: true,
      message: `Enqueued ${queuedJobs.length} scan job(s) for ${project.name}`,
      jobIds: queuedJobs,
    });
  } catch (error: any) {
    console.error('[GitHub Webhook Error]:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}
