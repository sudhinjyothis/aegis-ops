'use client';

import React, { useState, useEffect } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  Folder,
  Plus,
  Play,
  Settings,
  SlidersHorizontal,
  GitBranch,
  ExternalLink,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  X,
  Search,
  Zap,
  RefreshCw,
  Star,
  FolderGit2,
  Globe,
  Lock,
  ShieldCheck,
  ShieldAlert,
  Clock,
  Activity,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

function GithubIcon(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 24 24" width="16" height="16" stroke="currentColor" strokeWidth="2" fill="none" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M15 22v-4a4.8 4.8 0 0 0-1-3.5c3 0 6-2 6-5.5.08-1.25-.27-2.48-1-3.5.28-1.15.28-2.35 0-3.5 0 0-1 0-3 1.5-2.64-.5-5.36-.5-8 0C6 2 5 2 5 2c-.3 1.15-.3 2.35 0 3.5A5.403 5.403 0 0 0 4 9c0 3.5 3 5.5 6 5.5-.39.49-.68 1.05-.85 1.65-.17.6-.22 1.23-.15 1.85v4" />
      <path d="M9 18c-4.51 2-5-2-7-2" />
    </svg>
  );
}

export const SUPPORTED_SCANNER_TOOLS = [
  { id: 'gitleaks', code: 'GL', name: 'Gitleaks Secrets', domain: 'Secrets' },
  { id: 'trivy', code: 'TR', name: 'Trivy SCA & SBOM', domain: 'SCA' },
  { id: 'opengrep', code: 'OG', name: 'Opengrep SAST', domain: 'SAST' },
  { id: 'checkov', code: 'CK', name: 'Checkov IaC', domain: 'IaC' },
  { id: 'nuclei', code: 'NC', name: 'Nuclei DAST', domain: 'DAST' },
] as const;

export interface ProjectWithDetails {
  id: string;
  name: string;
  repoUrl: string;
  defaultBranch: string;
  description?: string | null;
  createdAt: string | Date;
  integrations?: Array<{
    toolId: string;
    enabled: boolean;
  }>;
  scanJobs?: Array<{
    id: string;
    toolId: string;
    status: string;
    findingsCount?: number;
    durationMs?: number | null;
    completedAt?: string | Date | null;
    createdAt?: string | Date | null;
    trigger?: string;
    commitSha?: string | null;
    branch?: string | null;
  }>;
  findings?: Array<{
    id: string;
    severity: string;
    status: string;
  }>;
}

function formatTimeAgo(dateInput?: string | Date | null): string {
  if (!dateInput) return 'Never';
  const date = new Date(dateInput);
  if (isNaN(date.getTime())) return 'Never';
  const now = new Date();
  const seconds = Math.floor((now.getTime() - date.getTime()) / 1000);

  if (seconds < 45) return 'Just now';
  if (seconds < 90) return '1m ago';
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  const months = Math.floor(days / 30);
  return `${months}mo ago`;
}

export function ProjectListClient({
  initialProjects = [],
}: {
  initialProjects?: ProjectWithDetails[];
}) {
  const router = useRouter();

  // Process and compute live telemetry for each real database project
  const projects = (initialProjects || []).map((p) => {
    const openCriticals =
      p.findings?.filter((f) => f.severity === 'CRITICAL' && f.status === 'OPEN').length || 0;
    const openHighs =
      p.findings?.filter((f) => f.severity === 'HIGH' && f.status === 'OPEN').length || 0;
    const openMediums =
      p.findings?.filter((f) => f.severity === 'MEDIUM' && f.status === 'OPEN').length || 0;
    const openLows =
      p.findings?.filter(
        (f) => (f.severity === 'LOW' || f.severity === 'INFO') && f.status === 'OPEN'
      ).length || 0;

    const totalOpenFindings = openCriticals + openHighs + openMediums + openLows;

    // Zero-trust grade assignment based on open vulnerability profile
    let grade: 'A' | 'B' | 'C' | 'D' = 'A';
    if (openCriticals > 0) {
      grade = 'D';
    } else if (openHighs > 0) {
      grade = 'C';
    } else if (openMediums > 0) {
      grade = 'B';
    }

    const latestScan = p.scanJobs && p.scanJobs.length > 0 ? p.scanJobs[0] : null;

    return {
      ...p,
      openCriticals,
      openHighs,
      openMediums,
      openLows,
      totalOpenFindings,
      grade,
      latestScan,
    };
  });

  // Calculate live Fleet Telemetry metrics
  const totalProjects = projects.length;
  const tierABCount = projects.filter((p) => p.grade === 'A' || p.grade === 'B').length;
  const fleetPosturePercent = totalProjects > 0 ? Math.round((tierABCount / totalProjects) * 100) : 100;
  const zeroCriticalCount = projects.filter((p) => p.openCriticals === 0).length;

  const totalPossibleGates = totalProjects * SUPPORTED_SCANNER_TOOLS.length;
  const activeGatesCount = projects.reduce(
    (acc, p) => acc + (p.integrations?.filter((i) => i.enabled).length || 0),
    0
  );

  const completedScanJobs = projects
    .flatMap((p) => p.scanJobs || [])
    .filter((j) => j.status === 'completed' && j.durationMs && j.durationMs > 0);

  const avgLatencyMs =
    completedScanJobs.length > 0
      ? Math.round(
          completedScanJobs.reduce((acc, j) => acc + (j.durationMs || 0), 0) /
            completedScanJobs.length
        )
      : null;

  const [searchQuery, setSearchQuery] = useState('');
  const [gradeFilter, setGradeFilter] = useState('ALL');
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [scanningId, setScanningId] = useState<string | null>(null);

  // Manual enrollment form states
  const [name, setName] = useState('');
  const [repoUrl, setRepoUrl] = useState('');
  const [defaultBranch, setDefaultBranch] = useState('main');
  const [description, setDescription] = useState('');

  // GitHub integration states
  const [modalTab, setModalTab] = useState<'github' | 'manual'>('github');
  const [githubConnected, setGithubConnected] = useState(false);
  const [githubUser, setGithubUser] = useState<any>(null);
  const [githubToken, setGithubToken] = useState('');
  const [githubRepos, setGithubRepos] = useState<any[]>([]);
  const [loadingGithub, setLoadingGithub] = useState(false);
  const [githubSearch, setGithubSearch] = useState('');
  const [importingRepoId, setImportingRepoId] = useState<number | null>(null);
  const [githubError, setGithubError] = useState<string | null>(null);

  const checkGithubStatus = async () => {
    setLoadingGithub(true);
    setGithubError(null);
    try {
      const res = await fetch('/api/integrations/github');
      const data = await res.json();
      if (data.connected && data.user) {
        setGithubConnected(true);
        setGithubUser(data.user);
        loadGithubRepos();
      } else {
        setGithubConnected(false);
        setGithubUser(null);
      }
    } catch (err: any) {
      setGithubError(err.message);
    } finally {
      setLoadingGithub(false);
    }
  };

  const loadGithubRepos = async () => {
    setLoadingGithub(true);
    setGithubError(null);
    try {
      const res = await fetch('/api/integrations/github/repos');
      const data = await res.json();
      if (data.success) {
        setGithubRepos(data.repos || []);
      } else {
        setGithubError(data.error || 'Failed to list GitHub repositories.');
      }
    } catch (err: any) {
      setGithubError(err.message);
    } finally {
      setLoadingGithub(false);
    }
  };

  const handleConnectGithub = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!githubToken.trim()) return;
    setLoadingGithub(true);
    setGithubError(null);
    try {
      const res = await fetch('/api/integrations/github', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: githubToken.trim() }),
      });
      const data = await res.json();
      if (data.success) {
        setGithubConnected(true);
        setGithubUser(data.user);
        setGithubToken('');
        loadGithubRepos();
      } else {
        setGithubError(data.error || 'GitHub connection failed.');
      }
    } catch (err: any) {
      setGithubError(err.message);
    } finally {
      setLoadingGithub(false);
    }
  };

  const handleDisconnectGithub = async () => {
    try {
      await fetch('/api/integrations/github', { method: 'DELETE' });
      setGithubConnected(false);
      setGithubUser(null);
      setGithubRepos([]);
    } catch (err: any) {
      alert(err.message);
    }
  };

  const handleImportAndScan = async (repo: any) => {
    setImportingRepoId(repo.id);
    try {
      const res = await fetch('/api/integrations/github/import', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: repo.full_name,
          repoUrl: repo.clone_url || repo.html_url,
          defaultBranch: repo.default_branch || 'main',
          description: repo.description || '',
          autoScan: true,
        }),
      });
      const data = await res.json();
      if (data.success) {
        setIsModalOpen(false);
        router.refresh();
      } else {
        alert(data.error || 'Failed to import repository.');
      }
    } catch (err: any) {
      alert(err.message);
    } finally {
      setImportingRepoId(null);
    }
  };

  useEffect(() => {
    if (isModalOpen && modalTab === 'github') {
      checkGithubStatus();
    }
  }, [isModalOpen, modalTab]);

  const filteredProjects = projects.filter((proj) => {
    const matchesSearch =
      proj.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      proj.repoUrl.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (proj.description && proj.description.toLowerCase().includes(searchQuery.toLowerCase()));

    const matchesGrade = gradeFilter === 'ALL' || proj.grade === gradeFilter;

    return matchesSearch && matchesGrade;
  });

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);

    try {
      const res = await fetch('/api/projects', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, repoUrl, defaultBranch, description }),
      });

      const data = await res.json();
      if (data.success) {
        setIsModalOpen(false);
        setName('');
        setRepoUrl('');
        router.refresh();
      } else {
        alert(data.error || 'Failed to create project');
      }
    } catch (err: any) {
      alert(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleTriggerScan = async (projectId: string) => {
    setScanningId(projectId);
    try {
      const res = await fetch(`/api/projects/${projectId}/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });
      const data = await res.json();
      if (data.success) {
        router.refresh();
      } else {
        alert(data.error || 'Scan trigger failed');
      }
    } catch (err: any) {
      alert(err.message);
    } finally {
      setScanningId(null);
    }
  };

  return (
    <div className="w-full flex flex-col text-[#d4e4fa] pb-12 select-none">
      {/* Top View Sub-Header / Controls Area */}
      <div className="flex flex-col gap-4 mb-6">
        {/* Title Area & CTA */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex flex-col">
            <div className="flex items-center gap-3 mb-1">
              <h1 className="font-sans text-[24px] leading-8 font-bold text-[#d4e4fa] tracking-tight">
                Connected Repositories
              </h1>
              <span className="px-2.5 py-0.5 rounded-full bg-[#1c2b3c] font-mono text-[11px] text-[#c0c1ff] border border-[#273647]">
                {totalProjects} {totalProjects === 1 ? 'Repository' : 'Repositories'} Enrolled
              </span>
            </div>
            <p className="font-sans text-[13px] text-[#c7c4d7]">
              Manage enrolled repositories, active scanner gates, and continuous compliance grading across your organization.
            </p>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <Button
              variant="primary"
              onClick={() => setIsModalOpen(true)}
              className="bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[13px] font-semibold flex items-center gap-2 shadow-[0_0_12px_rgba(128,131,255,0.35)]"
            >
              <Plus className="w-4 h-4" />
              <span>Import Repository</span>
            </Button>
          </div>
        </div>

        {/* Live Fleet Telemetry Strip */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {/* Fleet Coverage */}
          <div className="p-4 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
              Fleet Coverage
            </span>
            <div className="flex items-baseline gap-1.5">
              <span className="font-sans text-[22px] font-bold text-[#d4e4fa]">
                {totalProjects}
              </span>
              <span className="font-mono text-[11px] text-[#908fa0]">
                {totalProjects === 1 ? 'Repo' : 'Repos'}
              </span>
            </div>
            <span className="font-mono text-[11px] text-[#4edea3] flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]" />
              {totalProjects > 0 ? 'Active in Registry' : 'No Repositories'}
            </span>
          </div>

          {/* Fleet Security Posture */}
          <div className="p-4 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
              Fleet Security Posture
            </span>
            <div className="flex items-baseline gap-1.5">
              <span className={`font-sans text-[22px] font-bold ${fleetPosturePercent >= 80 ? 'text-[#4edea3]' : fleetPosturePercent >= 50 ? 'text-[#c0c1ff]' : 'text-[#ffb4ab]'}`}>
                {fleetPosturePercent}%
              </span>
              <span className="font-mono text-[11px] text-[#908fa0]">Tier A/B</span>
            </div>
            <span className="font-mono text-[11px] text-[#908fa0] flex items-center gap-1">
              <span className={`w-1.5 h-1.5 rounded-full ${zeroCriticalCount === totalProjects && totalProjects > 0 ? 'bg-[#4edea3]' : 'bg-[#ffb4ab]'}`} />
              {zeroCriticalCount} / {totalProjects} Zero-Critical Gated
            </span>
          </div>

          {/* Active CI/CD Gates */}
          <div className="p-4 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
              Active Scanner Gates
            </span>
            <div className="flex items-baseline gap-1.5">
              <span className="font-sans text-[22px] font-bold text-[#c0c1ff]">
                {activeGatesCount}
              </span>
              <span className="font-mono text-[11px] text-[#908fa0]">
                / {totalPossibleGates > 0 ? totalPossibleGates : 5} Slots
              </span>
            </div>
            <span className="font-mono text-[11px] text-[#908fa0] flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-[#c0c1ff]" />
              {SUPPORTED_SCANNER_TOOLS.length} Scanner Engines Available
            </span>
          </div>

          {/* Avg Scan Duration */}
          <div className="p-4 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
              Avg Scan Latency
            </span>
            <div className="flex items-baseline gap-1.5">
              <span className="font-sans text-[22px] font-bold text-[#d4e4fa]">
                {avgLatencyMs !== null ? `${(avgLatencyMs / 1000).toFixed(1)}s` : 'N/A'}
              </span>
              <span className="font-mono text-[11px] text-[#908fa0]">
                {completedScanJobs.length > 0 ? `(${completedScanJobs.length} scans)` : 'No runs'}
              </span>
            </div>
            <span className="font-mono text-[11px] text-[#908fa0] flex items-center gap-1">
              <Zap className="w-3.5 h-3.5 text-[#4edea3]" />
              Standalone Static Binary Execution
            </span>
          </div>
        </div>

        {/* Filter & Search Toolbar */}
        <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3 p-2 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c]">
          <div className="flex items-center gap-2 flex-1">
            <div className="relative flex items-center flex-1">
              <Search className="w-4 h-4 text-[#908fa0] absolute left-3 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter repositories by name, repo URL, or description..."
                className="w-full h-8 pl-9 pr-12 rounded bg-[#122131] text-[#d4e4fa] font-sans text-[12px] placeholder:text-[#908fa0] focus:outline-none focus:bg-[#1c2b3c] transition-colors border border-[#1c2b3c]"
              />
              <span className="absolute right-2.5 px-1.5 py-0.5 rounded bg-[#273647] text-[#908fa0] font-mono text-[10px] select-none">
                ⌘K
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {/* Grade Filter Pills */}
            <div className="flex items-center bg-[#010f1f] border border-[#1c2b3c] p-0.5 rounded">
              {(['ALL', 'A', 'B', 'C', 'D'] as const).map((grade) => (
                <button
                  key={grade}
                  type="button"
                  onClick={() => setGradeFilter(grade)}
                  className={`px-2.5 py-1 rounded font-mono text-[11px] transition-colors ${
                    gradeFilter === grade
                      ? 'bg-[#1c2b3c] text-[#d4e4fa] font-bold shadow-sm'
                      : 'text-[#908fa0] hover:text-[#d4e4fa]'
                  }`}
                >
                  {grade === 'ALL' ? 'All Grades' : `Tier ${grade}`}
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Connected Repositories High-Density Telemetry Table */}
      <div className="rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] overflow-hidden shadow-lg">
        <div className="overflow-x-auto">
          <table className="w-full text-left font-sans text-[13px] border-collapse">
            <thead>
              <tr className="bg-[#010f1f] text-[#908fa0] font-mono text-[11px] uppercase tracking-wider h-9 border-b border-[#1c2b3c]">
                <th className="px-4 py-2 font-medium">Repository Details</th>
                <th className="px-4 py-2 font-medium">Active Scanners</th>
                <th className="px-4 py-2 font-medium text-center">Grade</th>
                <th className="px-4 py-2 font-medium">Open Vulnerabilities</th>
                <th className="px-4 py-2 font-medium">Last Scanned</th>
                <th className="px-4 py-2 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c2b3c]">
              {filteredProjects.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-16 text-center text-[#908fa0]">
                    <div className="flex flex-col items-center justify-center gap-3">
                      <FolderGit2 className="w-10 h-10 text-[#8083ff]" />
                      <div className="flex flex-col">
                        <span className="font-sans text-[15px] font-bold text-[#d4e4fa]">
                          {searchQuery || gradeFilter !== 'ALL'
                            ? 'No Repositories Match Filter'
                            : 'No Repositories Enrolled Yet'}
                        </span>
                        <span className="font-mono text-[12px] text-[#908fa0] max-w-md mt-1">
                          {searchQuery || gradeFilter !== 'ALL'
                            ? 'Try clearing your search query or tier filter.'
                            : 'Connect your GitHub account or enter a repository clone URL to start continuous security scanning.'}
                        </span>
                      </div>
                      {!searchQuery && gradeFilter === 'ALL' && (
                        <Button
                          type="button"
                          variant="primary"
                          onClick={() => setIsModalOpen(true)}
                          className="mt-2 bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[12px] font-bold px-4 py-2 flex items-center gap-2"
                        >
                          <Plus className="w-4 h-4" />
                          <span>Enroll Repository</span>
                        </Button>
                      )}
                    </div>
                  </td>
                </tr>
              ) : (
                filteredProjects.map((proj) => {
                  const settingsUrl = `/projects/${proj.id}`;

                  return (
                    <tr
                      key={proj.id}
                      className="hover:bg-[#122131] transition-colors h-14 group"
                    >
                      {/* Repository Details */}
                      <td className="px-4 py-2">
                        <div className="flex items-center gap-3">
                          <div className="w-8 h-8 rounded bg-[#1c2b3c] border border-[#273647] flex items-center justify-center text-[#908fa0] shrink-0">
                            <Folder className="w-4 h-4 text-[#c0c1ff]" />
                          </div>
                          <div className="flex flex-col min-w-0">
                            <div className="flex items-center gap-1.5">
                              <Link
                                href={settingsUrl}
                                className="font-sans text-[14px] font-semibold text-[#d4e4fa] hover:text-[#c0c1ff] transition-colors truncate"
                              >
                                {proj.name}
                              </Link>
                              <span className="px-1.5 py-0.5 rounded bg-[#1c2b3c] font-mono text-[10px] text-[#908fa0] shrink-0">
                                {proj.defaultBranch}
                              </span>
                            </div>
                            <div className="flex items-center gap-2 font-mono text-[11px] text-[#908fa0] truncate">
                              <span className="truncate">{proj.repoUrl}</span>
                              <span>•</span>
                              <span className="shrink-0">
                                Enrolled {formatTimeAgo(proj.createdAt)}
                              </span>
                            </div>
                          </div>
                        </div>
                      </td>

                      {/* Active Scanners */}
                      <td className="px-4 py-2">
                        <div className="flex items-center gap-1">
                          {SUPPORTED_SCANNER_TOOLS.map((tool) => {
                            const integration = proj.integrations?.find(
                              (i) => i.toolId === tool.id
                            );
                            const isActive = Boolean(integration?.enabled);

                            return (
                              <span
                                key={tool.id}
                                title={`${tool.name}: ${isActive ? 'Enabled' : 'Disabled'}`}
                                className={`px-1.5 py-0.5 rounded font-mono text-[10px] flex items-center gap-1 border transition-colors ${
                                  isActive
                                    ? 'bg-[#00885d]/20 text-[#4edea3] border-[#4edea3]/30'
                                    : 'bg-[#1c2b3c] text-[#908fa0]/60 border-[#273647]'
                                }`}
                              >
                                <span
                                  className={`w-1.5 h-1.5 rounded-full ${
                                    isActive ? 'bg-[#4edea3]' : 'bg-[#908fa0]/40'
                                  }`}
                                />
                                {tool.code}
                              </span>
                            );
                          })}
                        </div>
                      </td>

                      {/* Grade */}
                      <td className="px-4 py-2 text-center">
                        <span
                          className={`inline-flex items-center justify-center w-7 h-7 rounded font-mono text-[12px] font-bold ${
                            proj.grade === 'A'
                              ? 'bg-[#00885d]/25 text-[#4edea3] border border-[#4edea3]/40'
                              : proj.grade === 'B'
                              ? 'bg-[#8083ff]/25 text-[#c0c1ff] border border-[#8083ff]/40'
                              : proj.grade === 'C'
                              ? 'bg-[#ffa726]/20 text-[#ffa726] border border-[#ffa726]/40'
                              : 'bg-[#93000a]/40 text-[#ffb4ab] border border-[#ffb4ab]/40'
                          }`}
                        >
                          {proj.grade}
                        </span>
                      </td>

                      {/* Open Vulnerabilities */}
                      <td className="px-4 py-2">
                        {proj.totalOpenFindings === 0 ? (
                          <span className="px-2 py-0.5 rounded-full bg-[#00885d]/20 text-[#4edea3] font-mono text-[11px] flex items-center gap-1 w-max border border-[#4edea3]/30">
                            <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]" />
                            0 Findings — Clean
                          </span>
                        ) : (
                          <div className="flex flex-col gap-1">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              {proj.openCriticals > 0 && (
                                <span className="px-2 py-0.5 rounded-full bg-[#93000a]/40 text-[#ffb4ab] font-mono text-[10px] flex items-center gap-1 border border-[#ffb4ab]/30">
                                  <span className="w-1.5 h-1.5 rounded-full bg-[#ffb4ab] animate-pulse" />
                                  {proj.openCriticals} Crit
                                </span>
                              )}
                              {proj.openHighs > 0 && (
                                <span className="px-2 py-0.5 rounded-full bg-[#ffa726]/20 text-[#ffa726] font-mono text-[10px] border border-[#ffa726]/30">
                                  {proj.openHighs} High
                                </span>
                              )}
                              {proj.openMediums > 0 && (
                                <span className="px-2 py-0.5 rounded-full bg-[#8083ff]/20 text-[#c0c1ff] font-mono text-[10px] border border-[#8083ff]/30">
                                  {proj.openMediums} Med
                                </span>
                              )}
                              {proj.openLows > 0 && (
                                <span className="px-2 py-0.5 rounded-full bg-[#1c2b3c] text-[#c7c4d7] font-mono text-[10px] border border-[#273647]">
                                  {proj.openLows} Info
                                </span>
                              )}
                            </div>
                            <span className="font-mono text-[10px] text-[#908fa0]">
                              Total: {proj.totalOpenFindings} {proj.totalOpenFindings === 1 ? 'finding' : 'findings'}
                            </span>
                          </div>
                        )}
                      </td>

                      {/* Last Scanned */}
                      <td className="px-4 py-2 font-mono text-[11px] text-[#908fa0]">
                        {proj.latestScan ? (
                          <div className="flex flex-col">
                            <div className="flex items-center gap-1.5">
                              <span
                                className={`w-1.5 h-1.5 rounded-full ${
                                  proj.latestScan.status === 'completed'
                                    ? 'bg-[#4edea3]'
                                    : proj.latestScan.status === 'running'
                                    ? 'bg-[#8083ff] animate-pulse'
                                    : proj.latestScan.status === 'failed'
                                    ? 'bg-[#ffb4ab]'
                                    : 'bg-[#ffa726]'
                                }`}
                              />
                              <span className="text-[#d4e4fa] font-medium">
                                {formatTimeAgo(
                                  proj.latestScan.completedAt || proj.latestScan.createdAt
                                )}
                              </span>
                            </div>
                            <span className="text-[10px] text-[#908fa0] capitalize">
                              {proj.latestScan.toolId} • {proj.latestScan.status}
                              {proj.latestScan.durationMs
                                ? ` (${(proj.latestScan.durationMs / 1000).toFixed(1)}s)`
                                : ''}
                            </span>
                          </div>
                        ) : (
                          <div className="flex flex-col">
                            <span className="text-[#908fa0]">Never Scanned</span>
                            <span className="text-[10px] text-[#908fa0]/60">
                              Pending initial scan
                            </span>
                          </div>
                        )}
                      </td>

                      {/* Actions */}
                      <td className="px-4 py-2 text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          {/* Play Scan */}
                          <button
                            type="button"
                            onClick={() => handleTriggerScan(proj.id)}
                            disabled={scanningId === proj.id}
                            className="p-1.5 rounded hover:bg-[#1c2b3c] text-[#908fa0] hover:text-[#4edea3] transition-colors disabled:opacity-40"
                            title="Trigger Instant Pipeline Scan"
                          >
                            {scanningId === proj.id ? (
                              <RefreshCw className="w-4 h-4 animate-spin text-[#8083ff]" />
                            ) : (
                              <Play className="w-4 h-4 fill-current" />
                            )}
                          </button>

                          {/* Scanner Gates Settings */}
                          <Link
                            href={settingsUrl}
                            className="p-1.5 rounded hover:bg-[#1c2b3c] text-[#908fa0] hover:text-[#c0c1ff] transition-colors"
                            title="Configure Scanner Gates & Policy Settings"
                          >
                            <SlidersHorizontal className="w-4 h-4" />
                          </Link>

                          {/* Repository Settings Gear */}
                          <Link
                            href={settingsUrl}
                            className="p-1.5 rounded hover:bg-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] transition-colors"
                            title="Repository Settings"
                          >
                            <Settings className="w-4 h-4" />
                          </Link>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Import / Connect Repository Modal */}
      {isModalOpen && (
        <div className="fixed inset-0 z-50 bg-[#010f1f]/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl max-w-2xl w-full p-6 shadow-2xl relative flex flex-col max-h-[90vh]">
            <div className="flex items-center justify-between pb-3 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-2">
                <GithubIcon className="w-5 h-5 text-[#8083ff]" />
                <h3 className="font-sans text-[16px] font-bold text-[#d4e4fa]">
                  Connect &amp; Enroll Repository
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setIsModalOpen(false)}
                className="text-[#908fa0] hover:text-[#d4e4fa]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Modal Tabs */}
            <div className="flex items-center gap-2 pt-3 pb-2 border-b border-[#1c2b3c]">
              <button
                type="button"
                onClick={() => setModalTab('github')}
                className={`flex items-center gap-2 px-3 py-1.5 rounded-lg font-sans text-[12px] font-semibold transition-all ${
                  modalTab === 'github'
                    ? 'bg-[#1c2b3c] text-[#8083ff] border border-[#8083ff]/40 shadow-sm'
                    : 'text-[#908fa0] hover:text-[#d4e4fa] hover:bg-[#122131]'
                }`}
              >
                <GithubIcon className="w-3.5 h-3.5" />
                <span>GitHub Repositories</span>
                {githubConnected && (
                  <span className="w-2 h-2 rounded-full bg-[#4edea3]" />
                )}
              </button>

              <button
                type="button"
                onClick={() => setModalTab('manual')}
                className={`flex items-center gap-2 px-3 py-1.5 rounded-lg font-sans text-[12px] font-semibold transition-all ${
                  modalTab === 'manual'
                    ? 'bg-[#1c2b3c] text-[#8083ff] border border-[#8083ff]/40 shadow-sm'
                    : 'text-[#908fa0] hover:text-[#d4e4fa] hover:bg-[#122131]'
                }`}
              >
                <GitBranch className="w-3.5 h-3.5" />
                <span>Manual Git Clone URL</span>
              </button>
            </div>

            {/* Tab 1: GitHub Repositories */}
            {modalTab === 'github' && (
              <div className="flex-1 overflow-hidden flex flex-col pt-4">
                {githubConnected ? (
                  <>
                    {/* Connected Account Bar */}
                    <div className="flex items-center justify-between p-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c] mb-3">
                      <div className="flex items-center gap-2.5">
                        {githubUser?.avatar_url && (
                          <img
                            src={githubUser.avatar_url}
                            alt={githubUser.login}
                            className="w-7 h-7 rounded-full border border-[#273647]"
                          />
                        )}
                        <div className="flex flex-col">
                          <div className="flex items-center gap-2">
                            <span className="font-sans text-[13px] font-bold text-[#d4e4fa]">
                              @{githubUser?.login}
                            </span>
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[#00885d]/30 text-[#4edea3] border border-[#00885d]/50">
                              Connected
                            </span>
                          </div>
                          <span className="font-mono text-[10px] text-[#908fa0]">
                            {githubRepos.length} Repositories Available
                          </span>
                        </div>
                      </div>

                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={loadGithubRepos}
                          disabled={loadingGithub}
                          className="p-1.5 rounded hover:bg-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] transition-colors"
                          title="Refresh Repositories"
                        >
                          <RefreshCw className={`w-3.5 h-3.5 ${loadingGithub ? 'animate-spin text-[#8083ff]' : ''}`} />
                        </button>
                        <button
                          type="button"
                          onClick={handleDisconnectGithub}
                          className="font-mono text-[10px] text-[#ffb4ab] hover:underline"
                        >
                          Disconnect
                        </button>
                      </div>
                    </div>

                    {/* Search Bar */}
                    <div className="relative mb-3">
                      <Search className="w-3.5 h-3.5 text-[#908fa0] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        type="text"
                        value={githubSearch}
                        onChange={(e) => setGithubSearch(e.target.value)}
                        placeholder="Search your GitHub repositories..."
                        className="w-full bg-[#010f1f] border border-[#1c2b3c] rounded-lg pl-8 pr-3 py-1.5 text-[12px] text-[#d4e4fa] placeholder-[#908fa0] focus:outline-none focus:border-[#8083ff]"
                      />
                    </div>

                    {/* Repositories Scrollable List */}
                    <div className="flex-1 overflow-y-auto space-y-2 pr-1 max-h-[360px]">
                      {loadingGithub && githubRepos.length === 0 ? (
                        <div className="p-8 text-center text-[#908fa0] font-sans text-[13px] flex items-center justify-center gap-2">
                          <RefreshCw className="w-4 h-4 animate-spin text-[#8083ff]" />
                          <span>Fetching repositories from GitHub API...</span>
                        </div>
                      ) : githubRepos.length === 0 ? (
                        <div className="p-8 text-center text-[#908fa0] font-sans text-[13px]">
                          No repositories found.
                        </div>
                      ) : (
                        githubRepos
                          .filter((r) =>
                            r.full_name.toLowerCase().includes(githubSearch.toLowerCase()) ||
                            (r.description && r.description.toLowerCase().includes(githubSearch.toLowerCase()))
                          )
                          .map((r) => {
                            const isImporting = importingRepoId === r.id;
                            return (
                              <div
                                key={r.id}
                                className="p-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c] hover:border-[#273647] flex items-center justify-between gap-3 transition-colors"
                              >
                                <div className="flex flex-col min-w-0">
                                  <div className="flex items-center gap-2">
                                    {r.private ? (
                                      <Lock className="w-3.5 h-3.5 text-[#ffb4ab] shrink-0" />
                                    ) : (
                                      <Globe className="w-3.5 h-3.5 text-[#4edea3] shrink-0" />
                                    )}
                                    <span className="font-mono text-[13px] font-bold text-[#d4e4fa] truncate">
                                      {r.full_name}
                                    </span>
                                    {r.isImported && (
                                      <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[#1c2b3c] text-[#8083ff] border border-[#273647]">
                                        Enrolled
                                      </span>
                                    )}
                                  </div>

                                  {r.description && (
                                    <p className="font-sans text-[11px] text-[#908fa0] truncate mt-0.5">
                                      {r.description}
                                    </p>
                                  )}

                                  <div className="flex items-center gap-3 mt-1 font-mono text-[10px] text-[#908fa0]">
                                    {r.language && <span>{r.language}</span>}
                                    <span>Branch: {r.default_branch || 'main'}</span>
                                    {r.stargazers_count > 0 && (
                                      <span className="flex items-center gap-0.5">
                                        <Star className="w-3 h-3 text-[#ffb4ab]" />
                                        {r.stargazers_count}
                                      </span>
                                    )}
                                  </div>
                                </div>

                                <div className="shrink-0">
                                  {r.isImported ? (
                                    <span className="px-3 py-1.5 rounded-lg bg-[#122131] border border-[#1c2b3c] text-[#908fa0] font-mono text-[11px] flex items-center gap-1.5">
                                      <CheckCircle2 className="w-3.5 h-3.5 text-[#4edea3]" />
                                      <span>Enrolled</span>
                                    </span>
                                  ) : (
                                    <Button
                                      type="button"
                                      variant="primary"
                                      disabled={isImporting}
                                      onClick={() => handleImportAndScan(r)}
                                      className="bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[11px] font-bold flex items-center gap-1.5 px-3 py-1.5"
                                    >
                                      {isImporting ? (
                                        <>
                                          <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                                          <span>Enrolling...</span>
                                        </>
                                      ) : (
                                        <>
                                          <Zap className="w-3.5 h-3.5 fill-current" />
                                          <span>Import &amp; Scan</span>
                                        </>
                                      )}
                                    </Button>
                                  )}
                                </div>
                              </div>
                            );
                          })
                      )}
                    </div>
                  </>
                ) : (
                  /* GitHub Token Setup Form */
                  <div className="p-4 rounded-xl bg-[#010f1f] border border-[#1c2b3c] flex flex-col gap-4">
                    <div className="flex items-start gap-3">
                      <div className="w-10 h-10 rounded-lg bg-[#1c2b3c] border border-[#273647] flex items-center justify-center shrink-0 text-[#8083ff]">
                        <GithubIcon className="w-5 h-5" />
                      </div>
                      <div className="flex flex-col">
                        <h4 className="font-sans text-[14px] font-bold text-[#d4e4fa]">
                          Connect GitHub Account
                        </h4>
                        <p className="font-sans text-[12px] text-[#908fa0] mt-0.5 leading-relaxed">
                          Enter a GitHub Personal Access Token (PAT) with <code className="text-[#c0c1ff] bg-[#122131] px-1 py-0.5 rounded">repo</code> scope to discover, import, and continuously scan your repositories.
                        </p>
                      </div>
                    </div>

                    {githubError && (
                      <div className="p-3 rounded-lg bg-[#ffb4ab]/10 border border-[#ffb4ab]/30 text-[#ffb4ab] text-[12px] flex items-center gap-2">
                        <AlertTriangle className="w-4 h-4 shrink-0" />
                        <span>{githubError}</span>
                      </div>
                    )}

                    <form onSubmit={handleConnectGithub} className="space-y-3">
                      <div>
                        <label className="block font-mono text-[11px] text-[#908fa0] uppercase mb-1">
                          GitHub Personal Access Token (classic or fine-grained)
                        </label>
                        <input
                          type="password"
                          required
                          value={githubToken}
                          onChange={(e) => setGithubToken(e.target.value)}
                          placeholder="ghp_xxxxxxxxxxxxxxxxxxxx or github_pat_..."
                          className="w-full bg-[#0d1c2d] border border-[#1c2b3c] rounded-lg px-3 py-2 text-[12px] text-[#d4e4fa] placeholder-[#908fa0] focus:outline-none focus:border-[#8083ff] font-mono"
                        />
                      </div>

                      <div className="flex items-center justify-between pt-1">
                        <a
                          href="https://github.com/settings/tokens/new?scopes=repo,read:org,user:email&description=AegisOps+Security+Scanner"
                          target="_blank"
                          rel="noopener noreferrer"
                          className="font-mono text-[11px] text-[#8083ff] hover:underline flex items-center gap-1"
                        >
                          <span>Generate token on GitHub</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>

                        <Button
                          type="submit"
                          variant="primary"
                          disabled={loadingGithub || !githubToken.trim()}
                          className="bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[12px] font-semibold"
                        >
                          {loadingGithub ? 'Verifying...' : 'Connect GitHub'}
                        </Button>
                      </div>
                    </form>
                  </div>
                )}
              </div>
            )}

            {/* Tab 2: Manual Git Clone URL */}
            {modalTab === 'manual' && (
              <form onSubmit={handleCreateProject} className="space-y-4 mt-4">
                <div>
                  <label className="block font-mono text-[11px] text-[#908fa0] uppercase mb-1">
                    Repository Name (e.g. org/repo-name)
                  </label>
                  <input
                    type="text"
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="org/repo-name"
                    className="w-full bg-[#010f1f] border border-[#1c2b3c] rounded-lg px-3 py-2 text-[12px] text-[#d4e4fa] placeholder-[#908fa0] focus:outline-none focus:border-[#8083ff]"
                  />
                </div>

                <div>
                  <label className="block font-mono text-[11px] text-[#908fa0] uppercase mb-1">
                    Git Clone URL (HTTPS or SSH)
                  </label>
                  <input
                    type="text"
                    required
                    value={repoUrl}
                    onChange={(e) => setRepoUrl(e.target.value)}
                    placeholder="https://github.com/org/repo-name.git"
                    className="w-full bg-[#010f1f] border border-[#1c2b3c] rounded-lg px-3 py-2 text-[12px] text-[#d4e4fa] placeholder-[#908fa0] focus:outline-none focus:border-[#8083ff] font-mono"
                  />
                </div>

                <div>
                  <label className="block font-mono text-[11px] text-[#908fa0] uppercase mb-1">
                    Default Branch
                  </label>
                  <input
                    type="text"
                    required
                    value={defaultBranch}
                    onChange={(e) => setDefaultBranch(e.target.value)}
                    placeholder="main"
                    className="w-full bg-[#010f1f] border border-[#1c2b3c] rounded-lg px-3 py-2 text-[12px] text-[#d4e4fa] placeholder-[#908fa0] focus:outline-none focus:border-[#8083ff] font-mono"
                  />
                </div>

                <div>
                  <label className="block font-mono text-[11px] text-[#908fa0] uppercase mb-1">
                    Description (Optional)
                  </label>
                  <textarea
                    rows={2}
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    placeholder="Core backend payment gateway service"
                    className="w-full bg-[#010f1f] border border-[#1c2b3c] rounded-lg px-3 py-2 text-[12px] text-[#d4e4fa] placeholder-[#908fa0] focus:outline-none focus:border-[#8083ff]"
                  />
                </div>

                <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#1c2b3c]">
                  <button
                    type="button"
                    onClick={() => setIsModalOpen(false)}
                    className="px-4 py-2 text-[12px] text-[#908fa0] hover:text-[#d4e4fa]"
                  >
                    Cancel
                  </button>
                  <Button
                    type="submit"
                    variant="primary"
                    disabled={loading}
                    className="bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[12px] font-semibold"
                  >
                    {loading ? 'Enrolling...' : 'Enroll Repository'}
                  </Button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
