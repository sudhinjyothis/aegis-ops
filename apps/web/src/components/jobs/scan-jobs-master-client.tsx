'use client';

import React, { useState, useMemo } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  Radar,
  Search,
  Filter,
  Package,
  GitBranch,
  CheckCircle2,
  XCircle,
  Clock,
  RotateCw,
  Terminal,
  Zap,
  ArrowRight,
  ChevronRight,
  ChevronDown,
  Copy,
  Check,
  ExternalLink,
  ShieldAlert,
  Activity,
  Layers,
  FileCode,
  Hash,
  AlertTriangle,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

export interface ScanJobItem {
  id: string;
  projectId: string;
  toolId: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | string;
  trigger: string;
  commitSha?: string | null;
  branch?: string | null;
  startedAt?: string | null;
  completedAt?: string | null;
  durationMs?: number | null;
  findingsCount: number;
  errorMessage?: string | null;
  createdAt: string;
  updatedAt: string;
  project?: {
    id: string;
    name: string;
    repoUrl?: string | null;
    defaultBranch?: string | null;
  } | null;
}

export interface ProjectItem {
  id: string;
  name: string;
  repoUrl?: string | null;
  defaultBranch?: string | null;
}

export function ScanJobsMasterClient({
  initialJobs = [],
  initialProjects = [],
}: {
  initialJobs: ScanJobItem[];
  initialProjects: ProjectItem[];
}) {
  const router = useRouter();
  const [jobs, setJobs] = useState<ScanJobItem[]>(initialJobs);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Filters state
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedProjectId, setSelectedProjectId] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [toolFilter, setToolFilter] = useState<string>('ALL');
  const [triggerFilter, setTriggerFilter] = useState<string>('ALL');

  // Pagination state
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(10);

  // Projects lookup map
  const projectList = useMemo(() => {
    const map = new Map<string, ProjectItem>();
    for (const p of initialProjects) {
      if (p.id) map.set(p.id, p);
    }
    for (const j of jobs) {
      if (j.projectId && j.project?.name && !map.has(j.projectId)) {
        map.set(j.projectId, {
          id: j.projectId,
          name: j.project.name,
          repoUrl: j.project.repoUrl,
          defaultBranch: j.project.defaultBranch,
        });
      }
    }
    return Array.from(map.values());
  }, [initialProjects, jobs]);

  // Copy handler
  const handleCopy = (e: React.MouseEvent, text: string, id: string) => {
    e.stopPropagation();
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  // Scope jobs by repository
  const repoScopedJobs = useMemo(() => {
    if (selectedProjectId === 'ALL') return jobs;
    return jobs.filter((j) => j.projectId === selectedProjectId);
  }, [jobs, selectedProjectId]);

  // Overall KPI statistics based on current repository scope
  const stats = useMemo(() => {
    const total = repoScopedJobs.length;
    const completed = repoScopedJobs.filter((j) => j.status === 'completed').length;
    const running = repoScopedJobs.filter((j) => j.status === 'running').length;
    const failed = repoScopedJobs.filter((j) => j.status === 'failed').length;
    const queued = repoScopedJobs.filter((j) => j.status === 'queued').length;
    const totalFindings = repoScopedJobs.reduce((acc, j) => acc + (j.findingsCount || 0), 0);

    const completedWithDuration = repoScopedJobs.filter(
      (j) => j.status === 'completed' && j.durationMs && j.durationMs > 0
    );
    const avgDurationMs =
      completedWithDuration.length > 0
        ? Math.round(
            completedWithDuration.reduce((acc, j) => acc + (j.durationMs || 0), 0) /
              completedWithDuration.length
          )
        : 0;

    return {
      total,
      completed,
      running,
      failed,
      queued,
      totalFindings,
      avgDurationMs,
    };
  }, [repoScopedJobs]);

  // Engine Counts for the active repository scope
  const toolCounts = useMemo(() => {
    const norm = (j: ScanJobItem) => (j.toolId || '').toLowerCase();
    return {
      gitleaks: repoScopedJobs.filter((j) => norm(j) === 'gitleaks').length,
      trivy: repoScopedJobs.filter((j) => norm(j) === 'trivy').length,
      opengrep: repoScopedJobs.filter((j) => norm(j) === 'opengrep').length,
      checkov: repoScopedJobs.filter((j) => norm(j) === 'checkov').length,
      nuclei: repoScopedJobs.filter((j) => norm(j) === 'nuclei').length,
    };
  }, [repoScopedJobs]);

  // Filtered jobs
  const filteredJobs = useMemo(() => {
    return repoScopedJobs.filter((j) => {
      // Search matching
      const matchesSearch =
        searchQuery === '' ||
        j.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
        (j.branch || '').toLowerCase().includes(searchQuery.toLowerCase()) ||
        (j.commitSha || '').toLowerCase().includes(searchQuery.toLowerCase()) ||
        (j.project?.name || '').toLowerCase().includes(searchQuery.toLowerCase()) ||
        (j.errorMessage || '').toLowerCase().includes(searchQuery.toLowerCase());

      // Status matching
      const matchesStatus =
        statusFilter === 'ALL' || j.status.toLowerCase() === statusFilter.toLowerCase();

      // Tool matching
      const matchesTool =
        toolFilter === 'ALL' || (j.toolId || '').toLowerCase() === toolFilter.toLowerCase();

      // Trigger matching
      const matchesTrigger =
        triggerFilter === 'ALL' ||
        (j.trigger || '').toLowerCase() === triggerFilter.toLowerCase();

      return matchesSearch && matchesStatus && matchesTool && matchesTrigger;
    });
  }, [repoScopedJobs, searchQuery, statusFilter, toolFilter, triggerFilter]);

  // Pagination computations
  const totalPages = Math.max(1, Math.ceil(filteredJobs.length / pageSize));
  const safePage = Math.min(Math.max(1, currentPage), totalPages);
  const startIndex = (safePage - 1) * pageSize;
  const paginatedJobs = filteredJobs.slice(startIndex, startIndex + pageSize);

  // Active Project details
  const selectedProject = projectList.find((p) => p.id === selectedProjectId);
  const activeRepoName = selectedProject?.name || 'All Enrolled Repositories';

  // Format Duration helper
  const formatDuration = (ms?: number | null) => {
    if (!ms || ms <= 0) return '—';
    if (ms < 1000) return `${ms}ms`;
    const sec = (ms / 1000).toFixed(1);
    if (Number(sec) < 60) return `${sec}s`;
    const min = Math.floor(Number(sec) / 60);
    const remSec = Math.round(Number(sec) % 60);
    return `${min}m ${remSec}s`;
  };

  // Format Time Ago helper
  const formatTimeAgo = (dateStr?: string | null) => {
    if (!dateStr) return '—';
    const date = new Date(dateStr);
    const now = new Date();
    const diffSec = Math.floor((now.getTime() - date.getTime()) / 1000);

    if (diffSec < 60) return 'Just now';
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
    return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  };

  // Tool label & styling helper
  const getToolMeta = (toolId: string) => {
    const t = (toolId || '').toLowerCase();
    switch (t) {
      case 'gitleaks':
        return { name: 'Gitleaks Secrets', color: 'text-[#ffb4ab] bg-[#93000a]/20 border-[#ffb4ab]/30' };
      case 'trivy':
        return { name: 'Trivy SCA', color: 'text-[#f97316] bg-[#431407]/40 border-[#f97316]/30' };
      case 'opengrep':
        return { name: 'Opengrep SAST', color: 'text-[#4edea3] bg-[#00885d]/20 border-[#4edea3]/30' };
      case 'checkov':
        return { name: 'Checkov IaC', color: 'text-[#8083ff] bg-[#122131] border-[#8083ff]/30' };
      case 'nuclei':
        return { name: 'Nuclei DAST', color: 'text-[#ffb4ab] bg-[#93000a]/30 border-[#ffb4ab]/30' };
      default:
        return { name: toolId, color: 'text-[#d4e4fa] bg-[#122131] border-[#1c2b3c]' };
    }
  };

  // Status badge helper
  const renderStatusBadge = (status: string) => {
    const s = (status || '').toLowerCase();
    if (s === 'completed') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-[#00885d]/20 text-[#4edea3] border border-[#4edea3]/30 font-mono text-[11px] font-semibold">
          <CheckCircle2 className="w-3 h-3 text-[#4edea3]" />
          <span>Completed</span>
        </span>
      );
    }
    if (s === 'running') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-[#00375a]/40 text-[#8083ff] border border-[#8083ff]/40 font-mono text-[11px] font-semibold shadow-[0_0_8px_rgba(128,131,255,0.3)]">
          <RotateCw className="w-3 h-3 text-[#8083ff] animate-spin" />
          <span>Running</span>
        </span>
      );
    }
    if (s === 'failed') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-[#93000a]/30 text-[#ffb4ab] border border-[#ffb4ab]/30 font-mono text-[11px] font-semibold">
          <XCircle className="w-3 h-3 text-[#ffb4ab]" />
          <span>Failed</span>
        </span>
      );
    }
    if (s === 'queued') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-[#431407]/40 text-[#f97316] border border-[#f97316]/30 font-mono text-[11px] font-semibold">
          <Clock className="w-3 h-3 text-[#f97316]" />
          <span>Queued</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-[#1c2b3c] text-[#908fa0] border border-[#273647] font-mono text-[11px]">
        <span>{status}</span>
      </span>
    );
  };

  // Trigger badge helper
  const renderTriggerBadge = (trigger: string) => {
    const tr = (trigger || '').toLowerCase();
    let label = trigger;
    let icon = <Zap className="w-3 h-3" />;

    if (tr === 'manual') label = 'Manual Trigger';
    else if (tr === 'github_import') label = 'GitHub Import';
    else if (tr === 'webhook_push') label = 'Git Push';
    else if (tr === 'webhook_pr') label = 'Pull Request';
    else if (tr === 'schedule') label = 'Scheduled';

    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#010f1f] text-[#c7c4d7] border border-[#1c2b3c] font-mono text-[10px]">
        {icon}
        <span className="capitalize">{label}</span>
      </span>
    );
  };

  return (
    <div className="flex flex-col w-full gap-y-4">
      {/* 1. Context & Scope Bar */}
      <section className="w-full bg-[#0d1c2d] rounded-xl p-4 border border-[#1c2b3c] shadow-md flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-4">
          {/* Target Repository Dropdown */}
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-[#1c2b3c] border border-[#273647] flex items-center justify-center text-[#d4e4fa] shrink-0">
              <Package className="w-4 h-4 text-[#c0c1ff]" />
            </div>

            <div className="flex flex-col">
              <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                Filter by Repository Scope
              </span>
              <div className="relative flex items-center mt-0.5">
                <select
                  value={selectedProjectId}
                  onChange={(e) => {
                    setSelectedProjectId(e.target.value);
                    setCurrentPage(1);
                  }}
                  className="h-8 pl-2.5 pr-8 rounded-lg bg-[#010f1f] text-[#d4e4fa] font-sans text-[13px] font-semibold border border-[#1c2b3c] hover:border-[#8083ff]/50 focus:outline-none focus:border-[#8083ff] transition-all cursor-pointer appearance-none shadow-sm"
                >
                  <option value="ALL">All Enrolled Repositories ({jobs.length} scans)</option>
                  {projectList.map((proj) => {
                    const count = jobs.filter((j) => j.projectId === proj.id).length;
                    return (
                      <option key={proj.id} value={proj.id}>
                        {proj.name} ({count} {count === 1 ? 'scan' : 'scans'})
                      </option>
                    );
                  })}
                </select>
                <ChevronDown className="w-3.5 h-3.5 text-[#908fa0] absolute right-2.5 pointer-events-none" />
              </div>
            </div>
          </div>

          {/* Quick Scope Pill */}
          <div className="flex items-center gap-2 pt-3 sm:pt-0">
            {selectedProjectId !== 'ALL' ? (
              <Link
                href={`/projects/${selectedProjectId}`}
                className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#c0c1ff] font-mono text-[11px] transition-colors"
                title="View repository pipeline details"
              >
                <GitBranch className="w-3.5 h-3.5 text-[#4edea3]" />
                <span>{selectedProject?.name}</span>
                <ExternalLink className="w-3 h-3 ml-0.5" />
              </Link>
            ) : (
              <div className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#122131] border border-[#1c2b3c] text-[#c0c1ff] font-mono text-[11px]">
                <Layers className="w-3.5 h-3.5 text-[#8083ff]" />
                <span>Aggregated Pipeline Scope ({projectList.length} Repositories)</span>
              </div>
            )}
          </div>
        </div>

        {/* Global Action Buttons */}
        <div className="flex items-center gap-2">
          <Link href="/findings">
            <Button
              variant="secondary"
              size="sm"
              className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#d4e4fa] text-[12px] h-8 gap-1.5"
            >
              <ShieldAlert className="w-3.5 h-3.5 text-[#ffb4ab]" />
              <span>View Findings Console</span>
            </Button>
          </Link>

          <Link href="/projects">
            <Button
              variant="primary"
              size="sm"
              className="bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[12px] font-semibold h-8 px-3 gap-1.5 shadow-[0_0_12px_rgba(128,131,255,0.4)]"
            >
              <Zap className="w-3.5 h-3.5 fill-current" />
              <span>Run Pipeline Scan</span>
            </Button>
          </Link>
        </div>
      </section>

      {/* 2. Top-Level Metric KPI Cards */}
      <section className="w-full grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {/* Total Scans Card */}
        <div className="p-3.5 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1 shadow-sm">
          <div className="flex items-center justify-between text-[#908fa0] text-[10px] uppercase font-mono tracking-wider">
            <span>Total Executions</span>
            <Radar className="w-3.5 h-3.5 text-[#8083ff]" />
          </div>
          <span className="font-bold text-[20px] text-[#d4e4fa] font-mono">
            {stats.total}
          </span>
          <span className="text-[10px] text-[#908fa0]">All recorded scans</span>
        </div>

        {/* Completed Scans Card */}
        <div className="p-3.5 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1 shadow-sm">
          <div className="flex items-center justify-between text-[#908fa0] text-[10px] uppercase font-mono tracking-wider">
            <span>Completed</span>
            <CheckCircle2 className="w-3.5 h-3.5 text-[#4edea3]" />
          </div>
          <span className="font-bold text-[20px] text-[#4edea3] font-mono">
            {stats.completed}
          </span>
          <span className="text-[10px] text-[#4edea3]/80">
            {stats.total > 0 ? `${Math.round((stats.completed / stats.total) * 100)}% success rate` : '0%'}
          </span>
        </div>

        {/* In-Flight Scans Card */}
        <div className="p-3.5 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1 shadow-sm">
          <div className="flex items-center justify-between text-[#908fa0] text-[10px] uppercase font-mono tracking-wider">
            <span>In-Flight</span>
            <RotateCw className={`w-3.5 h-3.5 text-[#8083ff] ${stats.running > 0 ? 'animate-spin' : ''}`} />
          </div>
          <span className="font-bold text-[20px] text-[#c0c1ff] font-mono">
            {stats.running}
          </span>
          <span className="text-[10px] text-[#908fa0]">
            {stats.running > 0 ? 'Active containers' : 'Worker idle'}
          </span>
        </div>

        {/* Failed Scans Card */}
        <div className="p-3.5 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1 shadow-sm">
          <div className="flex items-center justify-between text-[#908fa0] text-[10px] uppercase font-mono tracking-wider">
            <span>Failed</span>
            <XCircle className="w-3.5 h-3.5 text-[#ffb4ab]" />
          </div>
          <span className="font-bold text-[20px] text-[#ffb4ab] font-mono">
            {stats.failed}
          </span>
          <span className="text-[10px] text-[#908fa0]">
            {stats.failed === 0 ? 'Zero failures' : 'Requires triage'}
          </span>
        </div>

        {/* Total Findings Yield */}
        <div className="p-3.5 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1 shadow-sm">
          <div className="flex items-center justify-between text-[#908fa0] text-[10px] uppercase font-mono tracking-wider">
            <span>Findings Yield</span>
            <ShieldAlert className="w-3.5 h-3.5 text-[#f97316]" />
          </div>
          <span className="font-bold text-[20px] text-[#f97316] font-mono">
            {stats.totalFindings}
          </span>
          <span className="text-[10px] text-[#908fa0]">Indexed in database</span>
        </div>

        {/* Average Duration Card */}
        <div className="p-3.5 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1 shadow-sm">
          <div className="flex items-center justify-between text-[#908fa0] text-[10px] uppercase font-mono tracking-wider">
            <span>Avg Duration</span>
            <Clock className="w-3.5 h-3.5 text-[#c0c1ff]" />
          </div>
          <span className="font-bold text-[20px] text-[#d4e4fa] font-mono">
            {formatDuration(stats.avgDurationMs)}
          </span>
          <span className="text-[10px] text-[#908fa0]">Execution runtime</span>
        </div>
      </section>

      {/* 3. Toolbar: Search, Status Pills, Engine & Trigger Dropdowns */}
      <section className="w-full bg-[#0d1c2d] rounded-xl p-3 border border-[#1c2b3c] shadow-md flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          {/* Search Box */}
          <div className="relative flex items-center w-72">
            <Search className="w-4 h-4 absolute left-2.5 text-[#908fa0] pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setCurrentPage(1);
              }}
              placeholder="Search ID, branch, commit, repo... (⌘F)"
              className="h-8 w-full pl-8 pr-12 rounded bg-[#010f1f] text-[#d4e4fa] placeholder-[#908fa0] font-sans text-[12px] border border-[#1c2b3c] focus:outline-none focus:border-[#c0c1ff] transition-all"
            />
            <span className="absolute right-2 font-mono text-[10px] text-[#908fa0] px-1.5 py-0.5 rounded bg-[#1c2b3c] pointer-events-none">
              ⌘F
            </span>
          </div>

          {/* Status Filter Pills */}
          <div className="flex items-center gap-1 bg-[#010f1f] p-0.5 rounded-lg border border-[#1c2b3c]">
            {[
              { id: 'ALL', label: `All (${repoScopedJobs.length})` },
              { id: 'completed', label: `Completed (${stats.completed})`, dotColor: '#4edea3' },
              { id: 'running', label: `Running (${stats.running})`, dotColor: '#8083ff' },
              { id: 'failed', label: `Failed (${stats.failed})`, dotColor: '#ffb4ab' },
              { id: 'queued', label: `Queued (${stats.queued})` },
            ].map((pill) => (
              <button
                key={pill.id}
                type="button"
                onClick={() => {
                  setStatusFilter(pill.id);
                  setCurrentPage(1);
                }}
                className={`px-2.5 py-1 rounded font-mono text-[11px] transition-colors flex items-center gap-1.5 ${
                  statusFilter === pill.id
                    ? 'bg-[#1c2b3c] text-[#c0c1ff] font-semibold shadow-sm'
                    : 'text-[#908fa0] hover:text-[#d4e4fa]'
                }`}
              >
                {pill.dotColor && <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: pill.dotColor }} />}
                <span>{pill.label}</span>
              </button>
            ))}
          </div>

          {/* Engine Dropdown */}
          <select
            value={toolFilter}
            onChange={(e) => {
              setToolFilter(e.target.value);
              setCurrentPage(1);
            }}
            className="h-8 px-2.5 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#c0c1ff] cursor-pointer"
          >
            <option value="ALL">Engine: All Tools ({repoScopedJobs.length})</option>
            <option value="gitleaks">Gitleaks Secrets ({toolCounts.gitleaks})</option>
            <option value="trivy">Trivy SCA ({toolCounts.trivy})</option>
            <option value="opengrep">Opengrep SAST ({toolCounts.opengrep})</option>
            <option value="checkov">Checkov IaC ({toolCounts.checkov})</option>
            <option value="nuclei">Nuclei DAST ({toolCounts.nuclei})</option>
          </select>

          {/* Trigger Dropdown */}
          <select
            value={triggerFilter}
            onChange={(e) => {
              setTriggerFilter(e.target.value);
              setCurrentPage(1);
            }}
            className="h-8 px-2.5 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#c0c1ff] cursor-pointer"
          >
            <option value="ALL">Trigger: All Sources</option>
            <option value="manual">Trigger: Manual Scan</option>
            <option value="github_import">Trigger: GitHub Import</option>
            <option value="webhook_push">Trigger: Git Push</option>
            <option value="webhook_pr">Trigger: Pull Request</option>
            <option value="schedule">Trigger: Scheduled</option>
          </select>
        </div>

        {/* Telemetry Count */}
        <div className="flex items-center gap-2 text-[#908fa0] font-mono text-[11px]">
          <span>
            Showing <strong className="text-[#d4e4fa]">{filteredJobs.length}</strong> of{' '}
            <strong className="text-[#d4e4fa]">{repoScopedJobs.length}</strong> scans
          </span>
        </div>
      </section>

      {/* 4. Master Scan Jobs Table */}
      <section className="w-full bg-[#0d1c2d] rounded-xl border border-[#1c2b3c] shadow-md overflow-hidden flex flex-col">
        <div className="px-4 py-3 bg-[#122131] border-b border-[#1c2b3c] flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Radar className="w-4 h-4 text-[#8083ff]" />
            <span className="font-sans text-[14px] font-semibold text-[#d4e4fa]">
              Scan Execution History
            </span>
            <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-[#273647] text-[#c0c1ff]">
              Master Registry
            </span>
          </div>

          <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#908fa0]">
            <span>Click any execution to inspect live terminal stream &amp; SARIF</span>
          </div>
        </div>

        <div className="w-full overflow-x-auto relative scrollbar-thin scrollbar-thumb-[#1c2b3c] scrollbar-track-transparent">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#010f1f] text-[#908fa0] font-mono text-[11px] uppercase tracking-wider border-b border-[#1c2b3c]">
                <th className="py-3 px-4">Execution ID</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Target Repository</th>
                <th className="py-3 px-4">Engine</th>
                <th className="py-3 px-4">Trigger</th>
                <th className="py-3 px-4">Findings Yield</th>
                <th className="py-3 px-4">Duration</th>
                <th className="py-3 px-4">Executed</th>
                <th className="py-3 px-4 text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c2b3c] font-sans text-[12px]">
              {filteredJobs.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-16 text-center text-[#908fa0]">
                    <div className="flex flex-col items-center justify-center gap-2">
                      <Radar className="w-8 h-8 text-[#8083ff] animate-pulse" />
                      <span className="font-sans text-[14px] text-[#d4e4fa] font-medium">
                        No scan executions match current filter
                      </span>
                      <span className="font-mono text-[11px] text-[#908fa0] max-w-sm">
                        {selectedProjectId !== 'ALL'
                          ? `No scans have been dispatched for ${activeRepoName} matching these criteria.`
                          : 'Trigger a scan on an enrolled repository to record container telemetry and execution traces.'}
                      </span>
                      <Link
                        href="/projects"
                        className="mt-2 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#8083ff] text-[#0d0096] font-sans text-[12px] font-semibold hover:bg-[#494bd6] hover:text-white transition-colors"
                      >
                        <Zap className="w-3.5 h-3.5 fill-current" />
                        <span>Go to Connected Repositories</span>
                      </Link>
                    </div>
                  </td>
                </tr>
              ) : (
                paginatedJobs.map((job) => {
                  const toolMeta = getToolMeta(job.toolId);
                  const isCopied = copiedId === job.id;
                  const shortId = job.id.slice(0, 8);

                  return (
                    <tr
                      key={job.id}
                      onClick={() => router.push(`/jobs/${job.id}`)}
                      className="cursor-pointer transition-colors hover:bg-[#122131]/70 text-[#c7c4d7] hover:text-[#d4e4fa] group"
                    >
                      {/* Execution ID */}
                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-1.5 font-mono text-[11px]">
                          <span className="text-[#8083ff] font-semibold group-hover:underline">
                            #SCAN-{shortId}
                          </span>
                          <button
                            type="button"
                            onClick={(e) => handleCopy(e, job.id, job.id)}
                            className="p-1 rounded hover:bg-[#1c2b3c] text-[#908fa0] hover:text-white transition-colors"
                            title="Copy Full Job UUID"
                          >
                            {isCopied ? (
                              <Check className="w-3 h-3 text-[#4edea3]" />
                            ) : (
                              <Copy className="w-3 h-3" />
                            )}
                          </button>
                        </div>
                      </td>

                      {/* Status */}
                      <td className="py-3 px-4 whitespace-nowrap">
                        {renderStatusBadge(job.status)}
                      </td>

                      {/* Target Repository */}
                      <td className="py-3 px-4">
                        <div className="flex flex-col">
                          <span className="font-semibold text-[#d4e4fa] truncate max-w-[180px]">
                            {job.project?.name || 'Repository N/A'}
                          </span>
                          <div className="flex items-center gap-1.5 text-[11px] font-mono text-[#908fa0]">
                            <GitBranch className="w-3 h-3 text-[#4edea3]" />
                            <span>{job.branch || 'main'}</span>
                            {job.commitSha && (
                              <>
                                <span>•</span>
                                <span className="text-[#c0c1ff]">
                                  {job.commitSha.slice(0, 7)}
                                </span>
                              </>
                            )}
                          </div>
                        </div>
                      </td>

                      {/* Engine */}
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span className={`px-2 py-0.5 rounded border text-[11px] font-mono font-medium ${toolMeta.color}`}>
                          {toolMeta.name}
                        </span>
                      </td>

                      {/* Trigger */}
                      <td className="py-3 px-4 whitespace-nowrap">
                        {renderTriggerBadge(job.trigger)}
                      </td>

                      {/* Findings Yield */}
                      <td className="py-3 px-4 whitespace-nowrap font-mono">
                        {job.status === 'completed' ? (
                          job.findingsCount > 0 ? (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#431407]/40 text-[#f97316] border border-[#f97316]/30 font-semibold text-[11px]">
                              <ShieldAlert className="w-3 h-3" />
                              <span>{job.findingsCount} findings</span>
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#00885d]/20 text-[#4edea3] border border-[#4edea3]/30 text-[11px]">
                              <Check className="w-3 h-3" />
                              <span>0 findings</span>
                            </span>
                          )
                        ) : job.status === 'failed' ? (
                          <span className="text-[#ffb4ab] text-[11px] flex items-center gap-1">
                            <AlertTriangle className="w-3 h-3" />
                            <span>Errored</span>
                          </span>
                        ) : (
                          <span className="text-[#908fa0] text-[11px]">—</span>
                        )}
                      </td>

                      {/* Duration */}
                      <td className="py-3 px-4 whitespace-nowrap font-mono text-[11px] text-[#908fa0]">
                        <div className="flex items-center gap-1">
                          <Clock className="w-3 h-3 text-[#908fa0]" />
                          <span>{formatDuration(job.durationMs)}</span>
                        </div>
                      </td>

                      {/* Executed At */}
                      <td className="py-3 px-4 whitespace-nowrap font-mono text-[11px] text-[#908fa0]">
                        <span title={new Date(job.createdAt).toLocaleString()}>
                          {formatTimeAgo(job.createdAt)}
                        </span>
                      </td>

                      {/* Inspect Link */}
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <span className="inline-flex items-center gap-1 text-[11px] font-mono text-[#8083ff] group-hover:text-white transition-colors">
                          <span>Inspect</span>
                          <ChevronRight className="w-3.5 h-3.5 transition-transform group-hover:translate-x-1" />
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Table Pagination Footer */}
        <div className="px-4 py-3 bg-[#010f1f] border-t border-[#1c2b3c] flex flex-wrap items-center justify-between gap-3 font-mono text-[11px] text-[#908fa0]">
          <div className="flex items-center gap-2">
            <span>
              Showing{' '}
              <strong className="text-[#d4e4fa]">
                {filteredJobs.length === 0 ? 0 : startIndex + 1}
              </strong>{' '}
              to{' '}
              <strong className="text-[#d4e4fa]">
                {Math.min(startIndex + pageSize, filteredJobs.length)}
              </strong>{' '}
              of <strong className="text-[#d4e4fa]">{filteredJobs.length}</strong> scan executions
            </span>
            {selectedProjectId !== 'ALL' && (
              <span className="text-[#8083ff]">(in {activeRepoName})</span>
            )}
          </div>

          <div className="flex items-center gap-4">
            {/* Rows Per Page Selector */}
            <div className="flex items-center gap-1.5">
              <span className="text-[#908fa0] text-[10px] uppercase">Per Page:</span>
              <select
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  setCurrentPage(1);
                }}
                className="h-7 px-2 rounded bg-[#122131] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] cursor-pointer focus:outline-none focus:border-[#8083ff]"
              >
                <option value={10}>10</option>
                <option value={25}>25</option>
                <option value={50}>50</option>
              </select>
            </div>

            {/* Pagination Button Controls */}
            <div className="flex items-center gap-1">
              <button
                type="button"
                disabled={safePage <= 1}
                onClick={() => setCurrentPage(1)}
                className="px-2 py-1 rounded bg-[#122131] hover:bg-[#1c2b3c] disabled:opacity-40 disabled:pointer-events-none text-[#d4e4fa] border border-[#1c2b3c] transition-colors"
                title="First Page"
              >
                «
              </button>
              <button
                type="button"
                disabled={safePage <= 1}
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 rounded bg-[#122131] hover:bg-[#1c2b3c] disabled:opacity-40 disabled:pointer-events-none text-[#d4e4fa] border border-[#1c2b3c] transition-colors"
              >
                Prev
              </button>
              <span className="px-3 py-1 rounded bg-[#0d1c2d] text-[#c0c1ff] font-semibold border border-[#1c2b3c]">
                Page {safePage} of {totalPages}
              </span>
              <button
                type="button"
                disabled={safePage >= totalPages}
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                className="px-2.5 py-1 rounded bg-[#122131] hover:bg-[#1c2b3c] disabled:opacity-40 disabled:pointer-events-none text-[#d4e4fa] border border-[#1c2b3c] transition-colors"
              >
                Next
              </button>
              <button
                type="button"
                disabled={safePage >= totalPages}
                onClick={() => setCurrentPage(totalPages)}
                className="px-2.5 py-1 rounded bg-[#122131] hover:bg-[#1c2b3c] disabled:opacity-40 disabled:pointer-events-none text-[#d4e4fa] border border-[#1c2b3c] transition-colors"
                title="Last Page"
              >
                »
              </button>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}

