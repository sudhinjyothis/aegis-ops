import { getSystemSetting, setSystemSetting } from '@aegisops/db';

export interface GitHubUser {
  login: string;
  id: number;
  avatar_url: string;
  name: string | null;
  html_url: string;
  public_repos: number;
  total_private_repos?: number;
  company?: string | null;
}

export interface GitHubRepo {
  id: number;
  name: string;
  full_name: string;
  private: boolean;
  html_url: string;
  clone_url: string;
  default_branch: string;
  description: string | null;
  language: string | null;
  updated_at: string;
  stargazers_count: number;
  forks_count: number;
  open_issues_count: number;
}

const GITHUB_API_BASE = 'https://api.github.com';

export async function getActiveGitHubToken(): Promise<string | null> {
  const dbToken = await getSystemSetting('github_token');
  if (dbToken && dbToken.trim()) {
    return dbToken.trim();
  }
  return process.env.GITHUB_TOKEN || process.env.GITHUB_PAT || null;
}

export async function testGitHubConnection(tokenOverride?: string): Promise<{
  valid: boolean;
  user?: GitHubUser;
  error?: string;
}> {
  const token = tokenOverride || (await getActiveGitHubToken());
  if (!token) {
    return { valid: false, error: 'No GitHub token configured.' };
  }

  try {
    const res = await fetch(`${GITHUB_API_BASE}/user`, {
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'User-Agent': 'AegisOps-AppSec-Platform',
      },
      cache: 'no-store',
    });

    if (!res.ok) {
      const errBody = await res.json().catch(() => ({}));
      return {
        valid: false,
        error: errBody.message || `GitHub API error: HTTP ${res.status}`,
      };
    }

    const user = (await res.json()) as GitHubUser;
    return { valid: true, user };
  } catch (err: any) {
    return { valid: false, error: err.message || 'Failed to reach GitHub API.' };
  }
}

export async function listGitHubRepositories(tokenOverride?: string): Promise<{
  success: boolean;
  repos: GitHubRepo[];
  error?: string;
}> {
  const token = tokenOverride || (await getActiveGitHubToken());
  if (!token) {
    return { success: false, repos: [], error: 'GitHub token required to list repositories.' };
  }

  try {
    const res = await fetch(
      `${GITHUB_API_BASE}/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator,organization_member`,
      {
        headers: {
          Accept: 'application/vnd.github+json',
          Authorization: `Bearer ${token}`,
          'User-Agent': 'AegisOps-AppSec-Platform',
        },
        cache: 'no-store',
      }
    );

    if (!res.ok) {
      const errBody = await res.json().catch(() => ({}));
      return {
        success: false,
        repos: [],
        error: errBody.message || `Failed to fetch repositories: HTTP ${res.status}`,
      };
    }

    const repos = (await res.json()) as GitHubRepo[];
    return { success: true, repos };
  } catch (err: any) {
    return { success: false, repos: [], error: err.message || 'Network error reaching GitHub.' };
  }
}

export async function fetchPublicRepo(owner: string, repo: string, tokenOverride?: string): Promise<{
  success: boolean;
  repo?: GitHubRepo;
  error?: string;
}> {
  const token = tokenOverride || (await getActiveGitHubToken());
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'AegisOps-AppSec-Platform',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  try {
    const res = await fetch(`${GITHUB_API_BASE}/repos/${owner}/${repo}`, {
      headers,
      cache: 'no-store',
    });

    if (!res.ok) {
      return { success: false, error: `Repository not found (${res.status})` };
    }

    const data = (await res.json()) as GitHubRepo;
    return { success: true, repo: data };
  } catch (err: any) {
    return { success: false, error: err.message };
  }
}

