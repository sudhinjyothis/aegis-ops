import { NextResponse } from 'next/server';
import { listGitHubRepositories } from '@/lib/github';
import { db, schema } from '@aegisops/db';

export const dynamic = 'force-dynamic';

export async function GET(request: Request) {
  try {
    const { searchParams } = new URL(request.url);
    const search = searchParams.get('q')?.toLowerCase() || '';

    const githubResult = await listGitHubRepositories();
    if (!githubResult.success) {
      return NextResponse.json(
        { success: false, error: githubResult.error, repos: [] },
        { status: 400 }
      );
    }

    // Check which projects are already enrolled in AegisOps
    let existingProjectNames = new Set<string>();
    try {
      const existingProjects = await db.query.projects.findMany();
      existingProjectNames = new Set(existingProjects.map((p) => p.name.toLowerCase()));
    } catch {
      // In case DB is not yet migrated, fallback gracefully
    }

    const reposWithStatus = githubResult.repos
      .filter((r) => {
        if (!search) return true;
        return (
          r.name.toLowerCase().includes(search) ||
          r.full_name.toLowerCase().includes(search) ||
          (r.description && r.description.toLowerCase().includes(search))
        );
      })
      .map((r) => ({
        ...r,
        isImported: existingProjectNames.has(r.full_name.toLowerCase()),
      }));

    return NextResponse.json({
      success: true,
      repos: reposWithStatus,
      totalCount: reposWithStatus.length,
    });
  } catch (error: any) {
    console.error('Failed to list GitHub repos:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

