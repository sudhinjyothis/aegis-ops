import { NextResponse } from 'next/server';
import { db, schema, SUPPORTED_TOOLS } from '@aegisops/db';
import { eq } from 'drizzle-orm';
import { getQueueBoss } from '@/lib/queue';

export const dynamic = 'force-dynamic';

export async function POST(request: Request) {
  try {
    const body = await request.json().catch(() => ({}));
    const {
      name,
      repoUrl,
      defaultBranch = 'main',
      description = '',
      autoScan = true,
    } = body;

    if (!name || !repoUrl) {
      return NextResponse.json(
        { success: false, error: 'Repository name and clone URL are required.' },
        { status: 400 }
      );
    }

    // Check if project already exists
    let project = await db.query.projects.findFirst({
      where: eq(schema.projects.name, name),
    });

    if (!project) {
      // 1. Create project
      const [newProj] = await db
        .insert(schema.projects)
        .values({
          name,
          repoUrl,
          defaultBranch,
          description,
        })
        .returning();
      project = newProj;

      // 2. Initialize scanner integrations — Gitleaks ENABLED by default for imported repos!
      await db.insert(schema.projectIntegrations).values(
        SUPPORTED_TOOLS.map((toolId) => ({
          projectId: project!.id,
          toolId,
          enabled: toolId === 'gitleaks', // Secret scanning activated out-of-the-box
          config: {},
        }))
      );
    }

    let scanJobId: string | null = null;

    // 3. Optional immediate scan trigger
    if (autoScan) {
      const boss = await getQueueBoss();

      const [jobRecord] = await db
        .insert(schema.scanJobs)
        .values({
          projectId: project.id,
          toolId: 'gitleaks',
          status: 'queued',
          trigger: 'github_import',
          branch: defaultBranch,
        })
        .returning();

      await boss.send('aegisops-scan-jobs', {
        scanJobId: jobRecord.id,
        projectId: project.id,
        toolId: 'gitleaks',
        repoUrl: project.repoUrl,
        branch: defaultBranch,
      });

      scanJobId = jobRecord.id;
    }

    return NextResponse.json({
      success: true,
      message: `Successfully enrolled "${name}" into AegisOps.`,
      project,
      scanJobId,
    });
  } catch (error: any) {
    console.error('Failed to import GitHub project:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

