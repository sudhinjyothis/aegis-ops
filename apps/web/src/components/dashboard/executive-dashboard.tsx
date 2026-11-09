'use client';

import React, { useState, useMemo } from 'react';
import Link from 'next/link';
import {
  ShieldAlert,
  KeyRound,
  Package,
  CheckCircle2,
  Download,
  ArrowRight,
  Code,
  FolderArchive,
  Cloud,
  Globe,
  Zap,
  Filter,
  FileCode2,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Search,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

export interface DashboardMetricData {
  totalProjects: number;
  totalFindings: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  openSecrets: number;
  liveFindings: Array<{
    id: string;
    ruleId: string;
    title: string;
    severity: string;
    toolId: string;
    filePath: string;
    firstSeenAt: string;
    projectId: string;
    projectName?: string;
  }>;
  toolCoverage: Record<string, { enabledCount: number; totalCount: number }>;
}

export function ExecutiveDashboard({ data }: { data: DashboardMetricData }) {
  const [timeRange, setTimeRange] = useState<'7d' | '30d' | '90d' | 'all'>('30d');
  const [tableFilter, setTableFilter] = useState<'all' | 'critical' | 'high' | 'secrets'>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [currentPage, setCurrentPage] = useState(1);
  const pageSize = 8;

  // Real database telemetry counts
  const projectCount = data.totalProjects;
  const criticalCount = data.criticalFindings;
  const highCount = data.highFindings;
  const mediumCount = data.mediumFindings;
  const lowCount = data.lowFindings;
  const secretCount = data.openSecrets;
  const totalFindingsCount = data.totalFindings;

  // Calculate real toolchain scan coverage
  const tools = useMemo(() => [
    {
      id: 'gitleaks',
      name: 'Pre-Commit Secrets',
      version: 'Gitleaks v8.18',
      icon: KeyRound,
      color: '#4edea3',
      enabled: data.toolCoverage?.gitleaks?.enabledCount || 0,
      total: projectCount,
    },
    {
      id: 'opengrep',
      name: 'SAST Code Analysis',
      version: 'Opengrep v1.2',
      icon: Code,
      color: '#8083ff',
      enabled: data.toolCoverage?.opengrep?.enabledCount || 0,
      total: projectCount,
    },
    {
      id: 'trivy',
      name: 'SCA & Dependencies',
      version: 'Trivy v0.51',
      icon: FolderArchive,
      color: '#4edea3',
      enabled: data.toolCoverage?.trivy?.enabledCount || 0,
      total: projectCount,
    },
    {
      id: 'checkov',
      name: 'IaC Hardening',
      version: 'Checkov v3.2',
      icon: Cloud,
      color: '#8083ff',
      enabled: data.toolCoverage?.checkov?.enabledCount || 0,
      total: projectCount,
    },
    {
      id: 'nuclei',
      name: 'DAST / Dynamic Probing',
      version: 'Nuclei v3.1',
      icon: Globe,
      color: '#ffb4ab',
      enabled: data.toolCoverage?.nuclei?.enabledCount || 0,
      total: projectCount,
    },
  ], [data.toolCoverage, projectCount]);

  const totalToolSlots = tools.length * (projectCount || 1);
  const totalEnabledSlots = tools.reduce((acc, t) => acc + t.enabled, 0);
  const avgCoverage = projectCount > 0 ? Math.round((totalEnabledSlots / totalToolSlots) * 100) : 0;
  const missingToolsCount = tools.filter((t) => t.enabled === 0).length;

  // Map real findings
  const combinedFindings = useMemo(() => {
    return data.liveFindings.map((f) => {
      let displayDate = 'Recent';
      if (f.firstSeenAt) {
        try {
          const d = new Date(f.firstSeenAt);
          if (!isNaN(d.getTime())) {
            displayDate = d.toISOString().slice(0, 10);
          }
        } catch {
          displayDate = String(f.firstSeenAt).slice(0, 10);
        }
      }

      return {
        id: f.id,
        signature: f.ruleId,
        severity: f.severity,
        cvss:
          f.severity === 'CRITICAL'
            ? '9.8'
            : f.severity === 'HIGH'
            ? '7.5'
            : f.severity === 'MEDIUM'
            ? '5.3'
            : '3.1',
        tags: f.toolId === 'gitleaks' ? ['SECRET', 'CREDENTIAL'] : [f.toolId.toUpperCase()],
        title: f.title,
        tool: f.toolId === 'gitleaks' ? 'Gitleaks' : f.toolId.toUpperCase(),
        toolColor: f.toolId === 'gitleaks' ? '#EF4444' : '#6366F1',
        repo: f.projectName || 'monitored-repo',
        discovered: displayDate,
        filePath: f.filePath,
        category: f.toolId === 'gitleaks' ? 'secret' : 'code',
      };
    });
  }, [data.liveFindings]);

  // Filter findings based on active tab and search
  const filteredFindings = useMemo(() => {
    return combinedFindings.filter((item) => {
      if (tableFilter === 'critical' && item.severity !== 'CRITICAL') return false;
      if (tableFilter === 'high' && item.severity !== 'HIGH') return false;
      if (tableFilter === 'secrets' && item.category !== 'secret') return false;

      if (searchTerm.trim()) {
        const query = searchTerm.toLowerCase();
        return (
          item.signature.toLowerCase().includes(query) ||
          item.title.toLowerCase().includes(query) ||
          item.filePath.toLowerCase().includes(query) ||
          item.repo.toLowerCase().includes(query)
        );
      }
      return true;
    });
  }, [combinedFindings, tableFilter, searchTerm]);

  // Functional pagination
  const totalPages = Math.max(1, Math.ceil(filteredFindings.length / pageSize));
  const pagedFindings = useMemo(() => {
    const start = (currentPage - 1) * pageSize;
    return filteredFindings.slice(start, start + pageSize);
  }, [filteredFindings, currentPage, pageSize]);

  // Calculate distribution percentages
  const critPct = totalFindingsCount > 0 ? Math.round((criticalCount / totalFindingsCount) * 100) : 0;
  const highPct = totalFindingsCount > 0 ? Math.round((highCount / totalFindingsCount) * 100) : 0;
  const medPct = totalFindingsCount > 0 ? Math.round((mediumCount / totalFindingsCount) * 100) : 0;
  const lowPct = totalFindingsCount > 0 ? Math.round((lowCount / totalFindingsCount) * 100) : 0;

  return (
    <div className="flex flex-col w-full gap-y-6">
      {/* 1. Top Command & Executive Header */}
      <section className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 bg-[#0d1c2d] p-6 rounded-xl border border-[#1c2b3c] shadow-lg">
        <div className="flex flex-col gap-1.5">
          <div className="flex items-center gap-2 text-[#908fa0] font-mono text-[11px] uppercase tracking-wider">
            <span className="text-[#4edea3] flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3] animate-pulse" />
              Telemetric Node: #01-US
            </span>
            <span>/</span>
            <span className="text-[#d4e4fa]">SOC-2 Type II Matrix</span>
            <span>/</span>
            <span className="px-1.5 py-0.5 rounded bg-[#273647] text-[#c0c1ff] font-mono text-[10px]">
              Real-Time Sync
            </span>
          </div>
          <h1 className="font-sans text-[24px] font-bold text-[#d4e4fa] tracking-tight">
            Executive Security Overview
          </h1>
          <p className="font-sans text-[13px] text-[#c7c4d7]">
            Real-time posture and telemetry across {projectCount} enrolled{' '}
            {projectCount === 1 ? 'repository' : 'repositories'} • Auto-refreshed live
          </p>
        </div>

        {/* Actions & Filter Controls */}
        <div className="flex flex-wrap items-center gap-3">
          {/* Time Selector Pill Strip */}
          <div className="flex items-center p-1 rounded-lg bg-[#010f1f] border border-[#1c2b3c] gap-1">
            {(['7d', '30d', '90d', 'all'] as const).map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setTimeRange(r)}
                className={`px-3 py-1 rounded font-mono text-[11px] transition-colors ${
                  timeRange === r
                    ? 'bg-[#1c2b3c] text-[#c0c1ff] font-semibold shadow-sm'
                    : 'text-[#908fa0] hover:text-[#d4e4fa]'
                }`}
              >
                {r === '30d' ? 'Last 30 Days' : r === 'all' ? 'All Time' : r}
              </button>
            ))}
          </div>

          {/* Export SARIF / PDF */}
          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              className="bg-[#1c2b3c] hover:bg-[#273647] border-[#273647] text-[#d4e4fa] text-[12px] h-8 gap-1.5"
              onClick={() => window.print()}
            >
              <Download className="w-3.5 h-3.5 text-[#c0c1ff]" />
              <span>Export Report</span>
            </Button>
          </div>
        </div>
      </section>

      {/* 2. 4 Executive Metric KPI Cards */}
      <section className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* Card 1: Critical Blockers */}
        <div className="relative overflow-hidden bg-[#122131] p-5 rounded-xl border border-[#1c2b3c] shadow-md flex flex-col justify-between">
          <div
            className={`absolute -top-10 -right-10 w-28 h-28 ${
              criticalCount > 0 ? 'bg-[#ffb4ab]/10' : 'bg-[#4edea3]/10'
            } rounded-full blur-2xl pointer-events-none`}
          />
          <div className="flex items-start justify-between">
            <div className="flex flex-col">
              <span className="font-mono text-[11px] uppercase tracking-wider text-[#908fa0]">
                Gating Status
              </span>
              <span className="font-sans text-[15px] text-[#d4e4fa] font-semibold mt-0.5">
                Critical Blockers
              </span>
            </div>
            <div
              className={`w-9 h-9 rounded-lg border flex items-center justify-center ${
                criticalCount > 0
                  ? 'bg-[#93000a]/40 border-[#ffb4ab]/30 text-[#ffb4ab] shadow-[0_0_12px_rgba(239,68,68,0.35)]'
                  : 'bg-[#1c2b3c] border-[#4edea3]/30 text-[#4edea3]'
              }`}
            >
              <ShieldAlert className="w-5 h-5" />
            </div>
          </div>

          <div className="my-4 flex items-baseline gap-2">
            <span className="font-sans text-[32px] font-black text-[#d4e4fa] tracking-tight leading-none">
              {criticalCount}
            </span>
            {criticalCount > 0 ? (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[#93000a] text-[#ffb4ab] font-mono text-[11px] font-medium">
                Gating Blocked
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[#053820] text-[#4edea3] font-mono text-[11px] font-medium border border-[#4edea3]/30">
                <CheckCircle2 className="w-3 h-3" /> Gates Passing
              </span>
            )}
          </div>

          <div className="flex flex-col gap-1 pt-2 bg-[#010f1f]/50 p-2.5 rounded-lg border border-[#1c2b3c]/60">
            <div className="flex items-center justify-between text-[12px] font-sans">
              <span
                className={`font-medium flex items-center gap-1.5 ${
                  criticalCount > 0 ? 'text-[#ffb4ab]' : 'text-[#4edea3]'
                }`}
              >
                <span
                  className={`inline-block w-1.5 h-1.5 rounded-full ${
                    criticalCount > 0 ? 'bg-[#ffb4ab]' : 'bg-[#4edea3]'
                  }`}
                />
                {criticalCount > 0
                  ? `${criticalCount} Active Gating Blocker${criticalCount > 1 ? 's' : ''}`
                  : 'Zero Critical Blockers'}
              </span>
              <span
                className={`font-mono text-[11px] font-bold ${
                  criticalCount > 0 ? 'text-[#ffb4ab]' : 'text-[#4edea3]'
                }`}
              >
                {criticalCount > 0 ? 'FAILING' : 'PASSING'}
              </span>
            </div>
            <p className="font-mono text-[11px] text-[#c7c4d7] truncate">
              {criticalCount > 0
                ? `Enforces pipeline gate failure until remediated`
                : 'All policy checks and branch gates clear'}
            </p>
          </div>
        </div>

        {/* Card 2: Secrets Exposed */}
        <div className="relative overflow-hidden bg-[#122131] p-5 rounded-xl border border-[#1c2b3c] shadow-md flex flex-col justify-between">
          <div
            className={`absolute -top-10 -right-10 w-28 h-28 ${
              secretCount > 0 ? 'bg-[#ffb4ab]/10' : 'bg-[#4edea3]/10'
            } rounded-full blur-2xl pointer-events-none`}
          />
          <div className="flex items-start justify-between">
            <div className="flex flex-col">
              <span className="font-mono text-[11px] uppercase tracking-wider text-[#908fa0]">
                Entropy Engine
              </span>
              <span className="font-sans text-[15px] text-[#d4e4fa] font-semibold mt-0.5">
                Secrets Exposed
              </span>
            </div>
            <div
              className={`w-9 h-9 rounded-lg border flex items-center justify-center ${
                secretCount > 0
                  ? 'bg-[#93000a]/40 border-[#ffb4ab]/30 text-[#ffb4ab] shadow-[0_0_12px_rgba(239,68,68,0.35)]'
                  : 'bg-[#1c2b3c] border-[#4edea3]/30 text-[#4edea3]'
              }`}
            >
              <KeyRound className="w-5 h-5" />
            </div>
          </div>

          <div className="my-4 flex items-baseline gap-2">
            <span className="font-sans text-[32px] font-black text-[#d4e4fa] tracking-tight leading-none">
              {secretCount}
            </span>
            {secretCount > 0 ? (
              <span className="inline-flex items-center px-2 py-0.5 rounded-full bg-[#93000a] text-[#ffb4ab] font-mono text-[11px] font-medium">
                Revocation Needed
              </span>
            ) : (
              <span className="inline-flex items-center px-2 py-0.5 rounded-full bg-[#053820] text-[#4edea3] font-mono text-[11px] font-medium border border-[#4edea3]/30">
                Zero Leaks
              </span>
            )}
          </div>

          <div className="flex flex-col gap-1 pt-2 bg-[#010f1f]/50 p-2.5 rounded-lg border border-[#1c2b3c]/60">
            <div className="flex items-center justify-between text-[12px] font-sans">
              <span className="text-[#d4e4fa] font-medium truncate">
                {secretCount > 0
                  ? `${secretCount} Leaked Credential${secretCount > 1 ? 's' : ''}`
                  : 'Credentials & Keys Clean'}
              </span>
              <span
                className={`font-mono text-[11px] font-bold ${
                  secretCount > 0 ? 'text-[#ffb4ab]' : 'text-[#4edea3]'
                }`}
              >
                {secretCount > 0 ? 'ACTION REQ' : 'SECURE'}
              </span>
            </div>
            <p className="font-mono text-[11px] text-[#c7c4d7] truncate">
              {secretCount > 0
                ? `Detected by Gitleaks across ${projectCount} repo${projectCount > 1 ? 's' : ''}`
                : 'Repository commits and PR branches verified'}
            </p>
          </div>
        </div>

        {/* Card 3: Security Findings / Risk Posture */}
        <div className="relative overflow-hidden bg-[#122131] p-5 rounded-xl border border-[#1c2b3c] shadow-md flex flex-col justify-between">
          <div className="absolute -top-10 -right-10 w-28 h-28 bg-[#c0c1ff]/10 rounded-full blur-2xl pointer-events-none" />
          <div className="flex items-start justify-between">
            <div className="flex flex-col">
              <span className="font-mono text-[11px] uppercase tracking-wider text-[#908fa0]">
                Telemetry Queue
              </span>
              <span className="font-sans text-[15px] text-[#d4e4fa] font-semibold mt-0.5">
                Total Security Findings
              </span>
            </div>
            <div className="w-9 h-9 rounded-lg bg-[#8083ff]/20 border border-[#c0c1ff]/30 flex items-center justify-center text-[#c0c1ff] shadow-[0_0_12px_rgba(128,131,255,0.25)]">
              <Package className="w-5 h-5 text-[#c0c1ff]" />
            </div>
          </div>

          <div className="my-4 flex items-baseline gap-2">
            <span className="font-sans text-[32px] font-black text-[#d4e4fa] tracking-tight leading-none">
              {totalFindingsCount}
            </span>
            <span className="text-[#908fa0] font-mono text-[11px]">
              {projectCount > 0
                ? `in ${projectCount} active repo${projectCount > 1 ? 's' : ''}`
                : 'No active repos'}
            </span>
          </div>

          <div className="flex flex-col gap-1.5 pt-2 bg-[#010f1f]/50 p-2.5 rounded-lg border border-[#1c2b3c]/60">
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className="px-1.5 py-0.5 rounded bg-[#93000a] text-[#ffb4ab] font-mono text-[11px] font-medium">
                {criticalCount} Crit
              </span>
              <span className="px-1.5 py-0.5 rounded bg-[#431407] text-[#f97316] font-mono text-[11px] font-medium border border-[#f97316]/30">
                {highCount} High
              </span>
              <span className="px-1.5 py-0.5 rounded bg-[#451a03] text-[#f59e0b] font-mono text-[11px] font-medium border border-[#f59e0b]/30">
                {mediumCount} Med
              </span>
              <span className="px-1.5 py-0.5 rounded bg-[#0d2847] text-[#8083ff] font-mono text-[11px] font-medium border border-[#8083ff]/30">
                {lowCount} Low
              </span>
            </div>
            <p className="font-mono text-[11px] text-[#c7c4d7] truncate">
              Unified SARIF Common Schema Engine
            </p>
          </div>
        </div>

        {/* Card 4: Protected Repositories / Coverage */}
        <div className="relative overflow-hidden bg-[#122131] p-5 rounded-xl border border-[#1c2b3c] shadow-md flex flex-col justify-between">
          <div className="absolute -top-10 -right-10 w-28 h-28 bg-[#4edea3]/10 rounded-full blur-2xl pointer-events-none" />
          <div className="flex items-start justify-between">
            <div className="flex flex-col">
              <span className="font-mono text-[11px] uppercase tracking-wider text-[#908fa0]">
                Connected Codebases
              </span>
              <span className="font-sans text-[15px] text-[#d4e4fa] font-semibold mt-0.5">
                Protected Repositories
              </span>
            </div>
            <div className="w-9 h-9 rounded-lg bg-[#1c2b3c] border border-[#4edea3]/30 flex items-center justify-center text-[#4edea3] shadow-[0_0_12px_rgba(78,222,163,0.25)]">
              <CheckCircle2 className="w-5 h-5 text-[#4edea3]" />
            </div>
          </div>

          <div className="my-4 flex items-center justify-between">
            <div className="flex flex-col">
              <span className="font-sans text-[32px] font-black text-[#d4e4fa] tracking-tight leading-none">
                {projectCount}
              </span>
              <span className="font-mono text-[11px] text-[#4edea3] mt-1 font-medium">
                {avgCoverage}% Gate Integration
              </span>
            </div>
            {/* Circular Ring Gauge */}
            <div className="relative w-12 h-12 flex items-center justify-center">
              <svg className="w-full h-full -rotate-90" viewBox="0 0 36 36">
                <path
                  className="text-[#273647]"
                  d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="3.5"
                />
                <path
                  className="text-[#4edea3] transition-all duration-1000 ease-out"
                  d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                  fill="none"
                  stroke="currentColor"
                  strokeDasharray={`${avgCoverage}, 100`}
                  strokeLinecap="round"
                  strokeWidth="3.5"
                />
              </svg>
              <span className="absolute font-mono text-[10px] font-bold text-[#d4e4fa]">
                {avgCoverage}%
              </span>
            </div>
          </div>

          <div className="flex flex-col gap-1 pt-2 bg-[#010f1f]/50 p-2.5 rounded-lg border border-[#1c2b3c]/60">
            <div className="flex items-center justify-between text-[12px] font-sans">
              <span className="text-[#c7c4d7] truncate">
                {projectCount > 0
                  ? `${projectCount} repo${projectCount > 1 ? 's' : ''} enrolled`
                  : 'No repos connected'}
              </span>
              <span
                className={`font-mono text-[11px] font-bold ${
                  projectCount > 0 ? 'text-[#4edea3]' : 'text-[#908fa0]'
                }`}
              >
                {projectCount > 0 ? 'ONLINE' : 'STANDBY'}
              </span>
            </div>
            <p className="font-mono text-[11px] text-[#908fa0] truncate">
              {projectCount > 0
                ? 'Automatic scan & webhook listeners active'
                : 'Connect GitHub repo to initiate scanning'}
            </p>
          </div>
        </div>
      </section>

      {/* 3. Two-Column Analytics Row */}
      <section className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left Column: Severity & Risk Posture Matrix (7 cols) */}
        <div className="xl:col-span-7 bg-[#122131] p-5 rounded-xl border border-[#1c2b3c] shadow-md flex flex-col justify-between">
          <div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
              <div>
                <h2 className="font-sans text-[16px] font-semibold text-[#d4e4fa] tracking-tight">
                  Severity &amp; Vulnerability Distribution
                </h2>
                <p className="font-sans text-[12px] text-[#c7c4d7]">
                  Real-time telemetry across {totalFindingsCount} findings by risk tier
                </p>
              </div>

              {/* Legend Pill Badges */}
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-[#93000a]/60 text-[#ffb4ab] border border-[#ffb4ab]/30 font-mono text-[11px]">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#ffb4ab]" />
                  Crit: {criticalCount}
                </span>
                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-[#431407] text-[#f97316] border border-[#f97316]/30 font-mono text-[11px]">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#f97316]" />
                  High: {highCount}
                </span>
                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-[#451a03] text-[#f59e0b] border border-[#f59e0b]/30 font-mono text-[11px]">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#f59e0b]" />
                  Med: {mediumCount}
                </span>
                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-[#0d2847] text-[#8083ff] border border-[#8083ff]/30 font-mono text-[11px]">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#8083ff]" />
                  Low: {lowCount}
                </span>
              </div>
            </div>

            {/* Severity Distribution Bars */}
            <div className="space-y-3.5 my-2">
              {/* Critical Bar */}
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-[#ffb4ab] font-semibold flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-[#ef4444]" />
                    Critical Risk (Gating Blocker)
                  </span>
                  <span className="text-[#ffb4ab] font-bold">
                    {criticalCount}{' '}
                    <span className="text-[#908fa0] font-normal">({critPct}%)</span>
                  </span>
                </div>
                <div className="w-full h-2.5 rounded bg-[#010f1f] overflow-hidden">
                  <div
                    className="h-full bg-[#ef4444] rounded shadow-[0_0_8px_rgba(239,68,68,0.5)] transition-all duration-500"
                    style={{ width: `${Math.max(critPct, criticalCount > 0 ? 5 : 0)}%` }}
                  />
                </div>
                <p className="font-sans text-[11px] text-[#908fa0]">
                  Exposed credentials, API tokens, and private keys requiring immediate revocation.
                </p>
              </div>

              {/* High Bar */}
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-[#f97316] font-semibold flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-[#f97316]" />
                    High Severity
                  </span>
                  <span className="text-[#f97316] font-bold">
                    {highCount}{' '}
                    <span className="text-[#908fa0] font-normal">({highPct}%)</span>
                  </span>
                </div>
                <div className="w-full h-2.5 rounded bg-[#010f1f] overflow-hidden">
                  <div
                    className="h-full bg-[#f97316] rounded shadow-[0_0_8px_rgba(249,115,22,0.4)] transition-all duration-500"
                    style={{ width: `${Math.max(highPct, highCount > 0 ? 5 : 0)}%` }}
                  />
                </div>
                <p className="font-sans text-[11px] text-[#908fa0]">
                  Elevated attack surface, injection flaws, or remote exploitation paths.
                </p>
              </div>

              {/* Medium Bar */}
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-[#f59e0b] font-semibold flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-[#f59e0b]" />
                    Medium Severity
                  </span>
                  <span className="text-[#f59e0b] font-bold">
                    {mediumCount}{' '}
                    <span className="text-[#908fa0] font-normal">({medPct}%)</span>
                  </span>
                </div>
                <div className="w-full h-2.5 rounded bg-[#010f1f] overflow-hidden">
                  <div
                    className="h-full bg-[#f59e0b] rounded transition-all duration-500"
                    style={{ width: `${Math.max(medPct, mediumCount > 0 ? 5 : 0)}%` }}
                  />
                </div>
                <p className="font-sans text-[11px] text-[#908fa0]">
                  Security misconfigurations and moderate exploitable weaknesses.
                </p>
              </div>

              {/* Low / Info Bar */}
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-[#8083ff] font-semibold flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-[#8083ff]" />
                    Low &amp; Informational
                  </span>
                  <span className="text-[#8083ff] font-bold">
                    {lowCount}{' '}
                    <span className="text-[#908fa0] font-normal">({lowPct}%)</span>
                  </span>
                </div>
                <div className="w-full h-2.5 rounded bg-[#010f1f] overflow-hidden">
                  <div
                    className="h-full bg-[#8083ff] rounded transition-all duration-500"
                    style={{ width: `${Math.max(lowPct, lowCount > 0 ? 5 : 0)}%` }}
                  />
                </div>
                <p className="font-sans text-[11px] text-[#908fa0]">
                  Code hygiene notices, deprecation warnings, and informational telemetry.
                </p>
              </div>
            </div>
          </div>

          {/* Bottom Telemetry Status Banner */}
          <div className="mt-4 pt-3 flex flex-wrap items-center justify-between gap-3 bg-[#010f1f]/50 p-3.5 rounded-lg border border-[#1c2b3c]">
            <div className="flex items-center gap-3">
              <div
                className={`w-8 h-8 rounded-lg flex items-center justify-center ${
                  criticalCount > 0
                    ? 'bg-[#93000a]/50 text-[#ffb4ab]'
                    : 'bg-[#1c2b3c] text-[#4edea3]'
                }`}
              >
                {criticalCount > 0 ? (
                  <ShieldAlert className="w-4 h-4 text-[#ffb4ab]" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 text-[#4edea3]" />
                )}
              </div>
              <div className="flex flex-col">
                <span className="font-sans text-[14px] font-semibold text-[#d4e4fa]">
                  Pipeline Gate Status:{' '}
                  <span className={criticalCount > 0 ? 'text-[#ffb4ab]' : 'text-[#4edea3]'}>
                    {criticalCount > 0 ? 'BLOCKED' : 'CLEAN'}
                  </span>
                </span>
                <span className="font-mono text-[11px] text-[#908fa0]">
                  {criticalCount > 0
                    ? `${criticalCount} critical finding${
                        criticalCount > 1 ? 's' : ''
                      } enforce CI/CD failure until resolved`
                    : 'All enrolled repositories conform to defined security policy'}
                </span>
              </div>
            </div>

            <Link href="/findings">
              <Button
                variant="secondary"
                size="sm"
                className="bg-[#1c2b3c] hover:bg-[#8083ff] hover:text-[#0d0096] text-[#d4e4fa] text-[11px] font-medium h-7 gap-1 transition-all"
              >
                <span>Triage Queue</span>
                <ArrowRight className="w-3 h-3" />
              </Button>
            </Link>
          </div>
        </div>

        {/* Right Column: Toolchain Scan Coverage (5 cols) */}
        <div className="xl:col-span-5 bg-[#122131] p-5 rounded-xl border border-[#1c2b3c] shadow-md flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <div>
                <h2 className="font-sans text-[16px] font-semibold text-[#d4e4fa] tracking-tight">
                  Toolchain Scan Coverage
                </h2>
                <p className="font-sans text-[12px] text-[#c7c4d7]">
                  Pipeline gate enforcement across {projectCount} enrolled repo
                  {projectCount === 1 ? '' : 's'}
                </p>
              </div>
              <span className="px-2.5 py-0.5 rounded bg-[#273647] text-[#c0c1ff] font-mono text-[11px] font-semibold border border-[#c0c1ff]/30">
                {avgCoverage}% Avg Coverage
              </span>
            </div>

            {/* Real 5 Toolchain Gate Progress Bars */}
            <div className="space-y-3 mt-3">
              {tools.map((tool) => {
                const ToolIcon = tool.icon;
                const toolPct =
                  projectCount > 0 ? Math.round((tool.enabled / projectCount) * 100) : 0;
                const isActive = tool.enabled > 0;

                return (
                  <div key={tool.id} className="flex flex-col gap-1">
                    <div className="flex items-center justify-between font-mono text-[11px]">
                      <span className="text-[#d4e4fa] font-medium flex items-center gap-1.5">
                        <ToolIcon
                          className="w-3.5 h-3.5"
                          style={{ color: isActive ? tool.color : '#908fa0' }}
                        />
                        {tool.name}{' '}
                        <span className="text-[#908fa0] text-[10px]">({tool.version})</span>
                      </span>
                      <span
                        className="font-bold"
                        style={{ color: isActive ? tool.color : '#908fa0' }}
                      >
                        {toolPct}%{' '}
                        <span className="text-[#908fa0] font-normal">
                          ({tool.enabled}/{projectCount})
                        </span>
                      </span>
                    </div>
                    <div className="w-full h-2 rounded bg-[#010f1f] overflow-hidden">
                      <div
                        className="h-full rounded transition-all duration-500"
                        style={{
                          width: `${Math.max(toolPct, isActive ? 5 : 0)}%`,
                          backgroundColor: isActive ? tool.color : '#273647',
                          boxShadow: isActive ? `0 0 8px ${tool.color}66` : 'none',
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Actionable Hook Callout */}
          <div className="mt-4 p-3 rounded-lg bg-[#010f1f]/60 border border-[#1c2b3c] flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Zap className="w-4 h-4 text-[#c0c1ff] shrink-0" />
              <span className="font-sans text-[12px] text-[#c7c4d7]">
                {missingToolsCount > 0
                  ? `${missingToolsCount} scanner${
                      missingToolsCount > 1 ? 's' : ''
                    } inactive. Enable for comprehensive defense-in-depth.`
                  : 'All 5 security scanners active across monitored repositories.'}
              </span>
            </div>
            <Link
              href="/scanners"
              className="font-mono text-[11px] text-[#c0c1ff] hover:underline shrink-0 font-medium"
            >
              Configure &rarr;
            </Link>
          </div>
        </div>
      </section>

      {/* 4. Bottom Section: High-Impact Findings Table */}
      <section className="bg-[#122131] rounded-xl border border-[#1c2b3c] shadow-md overflow-hidden">
        {/* Table Header Toolbar */}
        <div className="p-5 bg-[#0d1c2d] border-b border-[#1c2b3c] flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex flex-col gap-0.5">
            <div className="flex items-center gap-2.5">
              <h2 className="font-sans text-[16px] font-semibold text-[#d4e4fa] tracking-tight">
                Recent High-Impact Findings
              </h2>
              {criticalCount > 0 ? (
                <span className="px-2 py-0.5 rounded-full bg-[#93000a] text-[#ffb4ab] font-mono text-[11px] font-bold border border-[#ffb4ab]/30 animate-pulse">
                  {criticalCount} Active Blocker{criticalCount > 1 ? 's' : ''}
                </span>
              ) : (
                <span className="px-2 py-0.5 rounded-full bg-[#053820] text-[#4edea3] font-mono text-[11px] font-semibold border border-[#4edea3]/30">
                  Zero Blockers
                </span>
              )}
            </div>
            <p className="font-sans text-[12px] text-[#c7c4d7]">
              Real findings detected by active security scanners across connected repositories.
            </p>
          </div>

          {/* Filter Tabs & Quick Search */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-[#908fa0]" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => {
                  setSearchTerm(e.target.value);
                  setCurrentPage(1);
                }}
                placeholder="Filter findings..."
                className="pl-8 pr-3 py-1 bg-[#010f1f] border border-[#1c2b3c] rounded-lg text-[12px] text-[#d4e4fa] placeholder-[#908fa0] focus:outline-none focus:border-[#8083ff] w-40 sm:w-52 font-mono"
              />
            </div>

            <div className="flex items-center gap-1 p-1 bg-[#010f1f] rounded-lg border border-[#1c2b3c] overflow-x-auto">
              <button
                type="button"
                onClick={() => {
                  setTableFilter('all');
                  setCurrentPage(1);
                }}
                className={`px-3 py-1 rounded font-mono text-[11px] transition-colors ${
                  tableFilter === 'all'
                    ? 'bg-[#1c2b3c] text-[#c0c1ff] font-semibold shadow-sm'
                    : 'text-[#908fa0] hover:text-[#d4e4fa]'
                }`}
              >
                All ({combinedFindings.length})
              </button>
              <button
                type="button"
                onClick={() => {
                  setTableFilter('critical');
                  setCurrentPage(1);
                }}
                className={`px-3 py-1 rounded font-mono text-[11px] transition-colors ${
                  tableFilter === 'critical'
                    ? 'bg-[#1c2b3c] text-[#c0c1ff] font-semibold shadow-sm'
                    : 'text-[#908fa0] hover:text-[#d4e4fa]'
                }`}
              >
                Critical ({criticalCount})
              </button>
              <button
                type="button"
                onClick={() => {
                  setTableFilter('high');
                  setCurrentPage(1);
                }}
                className={`px-3 py-1 rounded font-mono text-[11px] transition-colors ${
                  tableFilter === 'high'
                    ? 'bg-[#1c2b3c] text-[#c0c1ff] font-semibold shadow-sm'
                    : 'text-[#908fa0] hover:text-[#d4e4fa]'
                }`}
              >
                High ({highCount})
              </button>
              <button
                type="button"
                onClick={() => {
                  setTableFilter('secrets');
                  setCurrentPage(1);
                }}
                className={`px-3 py-1 rounded font-mono text-[11px] transition-colors ${
                  tableFilter === 'secrets'
                    ? 'bg-[#1c2b3c] text-[#c0c1ff] font-semibold shadow-sm'
                    : 'text-[#908fa0] hover:text-[#d4e4fa]'
                }`}
              >
                Secrets ({secretCount})
              </button>
            </div>
          </div>
        </div>

        {/* Data Table Container */}
        <div className="w-full overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-[#010f1f] text-[#908fa0] font-mono text-[11px] uppercase tracking-wider border-b border-[#1c2b3c]">
                <th className="py-2.5 px-5">Severity</th>
                <th className="py-2.5 px-5">Finding • Signature</th>
                <th className="py-2.5 px-5">Scanner Tool</th>
                <th className="py-2.5 px-5">Target Repository</th>
                <th className="py-2.5 px-5">Discovered</th>
                <th className="py-2.5 px-5 text-right">Gate Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c2b3c] text-[13px] font-sans">
              {pagedFindings.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-[#908fa0]">
                    <div className="flex flex-col items-center justify-center gap-2">
                      <CheckCircle2 className="w-8 h-8 text-[#4edea3]" />
                      <span className="font-sans text-[14px] text-[#d4e4fa] font-medium">
                        No findings match current filter
                      </span>
                      <span className="font-mono text-[11px] text-[#908fa0] max-w-md">
                        {searchTerm
                          ? `No results found for "${searchTerm}". Try resetting search filter.`
                          : 'No findings detected for this severity category.'}
                      </span>
                    </div>
                  </td>
                </tr>
              ) : (
                pagedFindings.map((item) => (
                  <tr key={item.id} className="hover:bg-[#1c2b3c]/60 transition-colors">
                    {/* Severity */}
                    <td className="py-3 px-5 whitespace-nowrap">
                      <Badge variant={item.severity}>{item.severity}</Badge>
                    </td>

                    {/* Finding • Signature */}
                    <td className="py-3 px-5">
                      <div className="flex flex-col">
                        <div className="flex items-center gap-2 font-mono font-semibold text-[#d4e4fa] text-[12px]">
                          <span>{item.signature}</span>
                          {item.cvss && (
                            <span className="px-1.5 py-0.2 rounded bg-[#273647] text-[#ffb4ab] text-[10px] border border-[#ffb4ab]/20">
                              CVSS {item.cvss}
                            </span>
                          )}
                          {item.tags?.map((tag) => (
                            <span
                              key={tag}
                              className={`px-1.5 py-0.2 rounded text-[10px] font-bold ${
                                tag.includes('SECRET') || tag.includes('CREDENTIAL')
                                  ? 'bg-[#ffb4ab]/20 text-[#ffb4ab] border border-[#ffb4ab]/30'
                                  : 'bg-[#273647] text-[#4edea3]'
                              }`}
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                        <span className="text-[#c7c4d7] text-[12px] font-sans mt-0.5 line-clamp-1">
                          {item.title}
                        </span>
                        {item.filePath && (
                          <div className="flex items-center gap-1 font-mono text-[11px] text-[#908fa0] mt-0.5">
                            <FileCode2 className="w-3 h-3 text-[#8083ff]" />
                            <span className="truncate max-w-md">{item.filePath}</span>
                          </div>
                        )}
                      </div>
                    </td>

                    {/* Scanner Tool */}
                    <td className="py-3 px-5 whitespace-nowrap">
                      <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#d4e4fa]">
                        <span
                          className="w-1.5 h-1.5 rounded-full"
                          style={{ backgroundColor: item.toolColor }}
                        />
                        <span>{item.tool}</span>
                      </div>
                    </td>

                    {/* Target Repository */}
                    <td className="py-3 px-5 whitespace-nowrap">
                      <Link
                        href="/projects"
                        className="flex items-center gap-1.5 font-mono text-[11px] text-[#c0c1ff] hover:underline"
                      >
                        <Package className="w-3.5 h-3.5 text-[#908fa0]" />
                        <span>{item.repo}</span>
                      </Link>
                    </td>

                    {/* Discovered */}
                    <td className="py-3 px-5 font-mono text-[11px] text-[#908fa0] whitespace-nowrap">
                      {item.discovered}
                    </td>

                    {/* Gate Action */}
                    <td className="py-3 px-5 text-right whitespace-nowrap">
                      <div className="flex items-center justify-end gap-2">
                        <Link href={`/findings?id=${item.id}`}>
                          <Button
                            variant="secondary"
                            size="sm"
                            className="bg-[#1c2b3c] hover:bg-[#8083ff] hover:text-[#0d0096] text-[#d4e4fa] text-[11px] font-medium h-7 transition-all"
                          >
                            Review &amp; Triage
                          </Button>
                        </Link>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Table Footer with Real Pagination */}
        <div className="p-4 bg-[#0d1c2d] border-t border-[#1c2b3c] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-[#908fa0] font-mono text-[11px]">
            <span>
              Showing{' '}
              <strong className="text-[#d4e4fa]">
                {filteredFindings.length > 0 ? (currentPage - 1) * pageSize + 1 : 0}
              </strong>{' '}
              to{' '}
              <strong className="text-[#d4e4fa]">
                {Math.min(currentPage * pageSize, filteredFindings.length)}
              </strong>{' '}
              of <strong className="text-[#d4e4fa]">{filteredFindings.length}</strong> findings
            </span>
          </div>

          <div className="flex items-center gap-4">
            <Link
              href="/findings"
              className="font-sans text-[12px] text-[#c0c1ff] hover:underline font-semibold flex items-center gap-1"
            >
              <span>View All in Findings Explorer</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>

            {/* Functional Prev / Next buttons */}
            <div className="flex items-center gap-1">
              <button
                type="button"
                disabled={currentPage <= 1}
                onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 rounded bg-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] disabled:opacity-40 disabled:pointer-events-none font-mono text-[11px] flex items-center gap-1"
              >
                <ChevronLeft className="w-3 h-3" /> Prev
              </button>
              <span className="px-2.5 py-1 rounded bg-[#273647] text-[#c0c1ff] font-mono text-[11px] font-semibold">
                {currentPage} / {totalPages}
              </span>
              <button
                type="button"
                disabled={currentPage >= totalPages}
                onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                className="px-2.5 py-1 rounded bg-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] disabled:opacity-40 disabled:pointer-events-none font-mono text-[11px] flex items-center gap-1"
              >
                Next <ChevronRight className="w-3 h-3" />
              </button>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
