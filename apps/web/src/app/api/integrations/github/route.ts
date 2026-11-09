import { NextResponse } from 'next/server';
import {
  getActiveGitHubToken,
  testGitHubConnection,
} from '@/lib/github';
import { setSystemSetting, getSystemSetting } from '@aegisops/db';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const token = await getActiveGitHubToken();
    if (!token) {
      return NextResponse.json({
        connected: false,
        message: 'No GitHub token configured.',
      });
    }

    const result = await testGitHubConnection(token);
    if (!result.valid) {
      return NextResponse.json({
        connected: false,
        error: result.error,
      });
    }

    return NextResponse.json({
      connected: true,
      user: result.user,
      configuredViaEnv: Boolean(process.env.GITHUB_TOKEN || process.env.GITHUB_PAT),
    });
  } catch (error: any) {
    console.error('Failed to query GitHub status:', error);
    return NextResponse.json({ connected: false, error: error.message }, { status: 500 });
  }
}

export async function POST(request: Request) {
  try {
    const body = await request.json().catch(() => ({}));
    const { token } = body;

    if (!token || typeof token !== 'string' || !token.trim()) {
      return NextResponse.json(
        { success: false, error: 'A valid GitHub Personal Access Token is required.' },
        { status: 400 }
      );
    }

    const cleanToken = token.trim();
    // Validate token against GitHub API
    const validation = await testGitHubConnection(cleanToken);
    if (!validation.valid || !validation.user) {
      return NextResponse.json(
        {
          success: false,
          error: validation.error || 'GitHub token authentication failed. Check token scopes.',
        },
        { status: 401 }
      );
    }

    // Persist in system settings
    await setSystemSetting('github_token', cleanToken);
    await setSystemSetting('github_user', JSON.stringify(validation.user));

    return NextResponse.json({
      success: true,
      message: `Successfully connected to GitHub as @${validation.user.login}`,
      user: validation.user,
    });
  } catch (error: any) {
    console.error('Failed to save GitHub token:', error);
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

export async function DELETE() {
  try {
    await setSystemSetting('github_token', '');
    await setSystemSetting('github_user', '');
    return NextResponse.json({ success: true, message: 'GitHub connection disconnected.' });
  } catch (error: any) {
    return NextResponse.json({ success: false, error: error.message }, { status: 500 });
  }
}

