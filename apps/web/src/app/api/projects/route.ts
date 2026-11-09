import { NextResponse } from 'next/server';
import { db, schema, SUPPORTED_TOOLS } from '@aegisops/db';
import { desc } from 'drizzle-orm';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const allProjects = await db.query.projects.findMany({
      orderBy: [desc(schema.projects.createdAt)],
      with: {
        integrations: true,
        scanJobs: {
          limit: 5,
          orderBy: [desc(schema.scanJobs.createdAt)],
        },
        findings: true,
      },
    });

    return NextResponse.json({ success: true, data: allProjects });
  } catch (error: any) {
    console.error('Failed to fetch projects:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const { name, repoUrl, defaultBranch = 'main', description } = body;

    if (!name || !repoUrl) {
      return NextResponse.json(
        { success: false, error: 'name and repoUrl are required' },
        { status: 400 }
      );
    }

    // 1. Create project
    const [newProject] = await db
      .insert(schema.projects)
      .values({
        name,
        repoUrl,
        defaultBranch,
        description,
      })
      .returning();

    // 2. Initialize all scanners DISABLED by default (opt-in design)
    await db.insert(schema.projectIntegrations).values(
      SUPPORTED_TOOLS.map((toolId) => ({
        projectId: newProject.id,
        toolId,
        enabled: false, // Explicitly disabled
        config: {},
      }))
    );

    return NextResponse.json({ success: true, data: newProject }, { status: 201 });
  } catch (error: any) {
    console.error('Failed to create project:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}
