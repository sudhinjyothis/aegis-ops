'use client';

import React, { useState, useMemo } from 'react';
import Link from 'next/link';
import {
  FileText,
  Download,
  Printer,
  ShieldCheck,
  ShieldAlert,
  FolderGit2,
  CheckCircle2,
  Filter,
  CheckSquare,
  Square,
  Layers,
  Code,
  Package,
  HardDrive,
  Flame,
  KeyRound,
  ExternalLink,
  ChevronRight,
  Sparkles,
  Info,
  Database,
  Network,
  Lock,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

export interface ReportProjectItem {
  id: string;
  name: string;
  repoUrl: string;
  defaultBranch: string;
  description?: string | null;
}

export interface ReportFindingMetric {
  projectId: string;
  toolId: string;
  severity: string;
  status: string;
  epssScore?: string | null;
}

interface ReportsDashboardClientProps {
  projects: ReportProjectItem[];
  findingsMetrics: ReportFindingMetric[];
}

const AVAILABLE_MODULES = [
  {
    key: 'sast',
    name: 'Static Application Security Testing (SAST)',
    engine: 'Opengrep / Semgrep OSS',
    toolId: 'opengrep',
    icon: Code,
    color: 'text-[#4edea3]',
    bg: 'bg-[#00885d]/10 border-[#4edea3]/30',
    description: 'AST analysis for SQLi, XSS, insecure deserialization, and tainted dataflows.',
  },
  {
    key: 'sca',
    name: 'Software Composition Analysis (SCA)',
    engine: 'Trivy FS + EPSS / KEV',
    toolId: 'trivy',
    icon: Package,
    color: 'text-[#f97316]',
    bg: 'bg-[#431407]/20 border-[#f97316]/30',
    description: 'Dependency vulnerability audit with FIRST.org EPSS exploit probability scoring.',
  },
  {
    key: 'secrets',
    name: 'Secrets Detection',
    engine: 'Gitleaks',
    toolId: 'gitleaks',
    icon: KeyRound,
    color: 'text-[#ffb4ab]',
    bg: 'bg-[#93000a]/20 border-[#ffb4ab]/30',
    description: 'Entropy inspection for leaked API tokens, private keys, and cloud credentials.',
  },
  {
    key: 'container',
    name: 'Container Image & OS Layer Scan',
    engine: 'Trivy Image / Docker Engine',
    toolId: 'container',
    icon: HardDrive,
    color: 'text-[#8083ff]',
    bg: 'bg-[#122131] border-[#8083ff]/30',
    description: 'Operating system packages (apk, dpkg, rpm) and Dockerfile security configuration.',
  },
  {
    key: 'dast',
    name: 'Dynamic Application Security Testing (DAST)',
    engine: 'Nuclei OWASP Suite',
    toolId: 'nuclei',
    icon: Flame,
    color: 'text-[#f87171]',
    bg: 'bg-[#450a0a]/30 border-[#f87171]/30',
    description: 'Runtime HTTP probing for misconfigurations, exposed endpoints, and runtime CVEs.',
  },
  {
    key: 'checkov',
    name: 'Infrastructure as Code (IaC)',
    engine: 'Checkov CIS Benchmarks',
    toolId: 'checkov',
    icon: Layers,
    color: 'text-[#38bdf8]',
    bg: 'bg-[#082f49]/30 border-[#38bdf8]/30',
    description: 'Security baseline audits for Terraform, Kubernetes, Dockerfile, and CloudFormation.',
  },
  {
    key: 'sbom',
    name: 'Software Bill of Materials (SBOM)',
    engine: 'Syft / CycloneDX v1.5',
    toolId: 'sbom',
    icon: Network,
    color: 'text-[#c084fc]',
    bg: 'bg-[#3b0764]/30 border-[#c084fc]/30',
    description: 'Catalog of direct/transitive third-party components and copyleft license risks.',
  },
];

const SEVERITY_RANK: Record<string, number> = {
  ALL: 0,
  LOW: 2,
  MEDIUM: 3,
  HIGH: 4,
  CRITICAL: 5,
};

export function ReportsDashboardClient({
  projects,
  findingsMetrics,
}: ReportsDashboardClientProps) {
  const [activeTab, setActiveTab] = useState<'findings' | 'sbom'>('findings');
  const [selectedProjectId, setSelectedProjectId] = useState<string>('all');
  const [selectedModules, setSelectedModules] = useState<string[]>([
    'sast',
    'sca',
    'secrets',
    'container',
    'dast',
  ]);
  const [minSeverity, setMinSeverity] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('OPEN');

  // Toggle module
  const toggleModule = (modKey: string) => {
    setSelectedModules((prev) =>
      prev.includes(modKey) ? prev.filter((k) => k !== modKey) : [...prev, modKey]
    );
  };

  // Presets
  const applyPreset = (preset: 'all' | 'sast_sca' | 'code' | 'runtime' | 'none') => {
    if (preset === 'all') {
      setSelectedModules(AVAILABLE_MODULES.map((m) => m.key));
    } else if (preset === 'sast_sca') {
      setSelectedModules(['sast', 'sca']);
    } else if (preset === 'code') {
      setSelectedModules(['sast', 'secrets']);
    } else if (preset === 'runtime') {
      setSelectedModules(['container', 'dast']);
    } else if (preset === 'none') {
      setSelectedModules([]);
    }
  };

  // Filter metrics
  const activeToolIds = useMemo(() => {
    const tools: string[] = [];
    if (selectedModules.includes('sast')) tools.push('opengrep');
    if (selectedModules.includes('sca')) tools.push('trivy');
    if (selectedModules.includes('secrets')) tools.push('gitleaks');
    if (selectedModules.includes('container')) tools.push('container');
    if (selectedModules.includes('dast')) tools.push('nuclei');
    if (selectedModules.includes('checkov')) tools.push('checkov');
    return tools;
  }, [selectedModules]);

  const filteredMetrics = useMemo(() => {
    const minRank = SEVERITY_RANK[minSeverity] || 0;
    return findingsMetrics.filter((m) => {
      if (selectedProjectId !== 'all' && m.projectId !== selectedProjectId) return false;
      if (!activeToolIds.includes(m.toolId)) return false;
      if (statusFilter !== 'ALL' && m.status !== statusFilter) return false;
      const rank = SEVERITY_RANK[m.severity.toUpperCase()] || 0;
      if (rank < minRank) return false;
      return true;
    });
  }, [findingsMetrics, selectedProjectId, activeToolIds, statusFilter, minSeverity]);

  // Counts by tool & severity
  const summaryCounts = useMemo(() => {
    let crit = 0;
    let high = 0;
    let med = 0;
    let low = 0;
    let highEpss = 0;

    for (const f of filteredMetrics) {
      const s = f.severity.toUpperCase();
      if (s === 'CRITICAL') crit++;
      else if (s === 'HIGH') high++;
      else if (s === 'MEDIUM') med++;
      else low++;

      if (f.epssScore && Number(f.epssScore) >= 0.7) {
        highEpss++;
      }
    }

    const isBlocked = crit > 0 || highEpss > 0;

    return {
      critical: crit,
      high: high,
      medium: med,
      low: low,
      total: filteredMetrics.length,
      highEpss,
      verdict: isBlocked ? ('BLOCKED' as const) : ('PASSED' as const),
      verdictReason: isBlocked
        ? `${crit} Critical ${crit === 1 ? 'finding' : 'findings'}${
            highEpss > 0 ? ` & ${highEpss} high-exploit EPSS vulnerability` : ''
          } violate merge policy`
        : 'All evaluated security domain thresholds satisfied',
    };
  }, [filteredMetrics]);

  // Tool breakdowns
  const toolBreakdowns = useMemo(() => {
    return AVAILABLE_MODULES.filter((m) => m.key !== 'sbom').map((mod) => {
      const isOptedIn = selectedModules.includes(mod.key);
      const toolFindings = filteredMetrics.filter((f) => f.toolId === mod.toolId);
      return {
        ...mod,
        isOptedIn,
        critical: toolFindings.filter((f) => f.severity.toUpperCase() === 'CRITICAL').length,
        high: toolFindings.filter((f) => f.severity.toUpperCase() === 'HIGH').length,
        medium: toolFindings.filter((f) => f.severity.toUpperCase() === 'MEDIUM').length,
        low: toolFindings.filter((f) => f.severity.toUpperCase() === 'LOW' || f.severity.toUpperCase() === 'INFO').length,
        total: toolFindings.length,
      };
    });
  }, [filteredMetrics, selectedModules]);

  // Links
  const pdfUrl = `/reports/findings/pdf?projectId=${encodeURIComponent(
    selectedProjectId
  )}&modules=${encodeURIComponent(selectedModules.join(','))}&minSeverity=${encodeURIComponent(
    minSeverity
  )}&status=${encodeURIComponent(statusFilter)}`;

  const csvUrl = `/api/reports/findings/csv?projectId=${encodeURIComponent(
    selectedProjectId
  )}&modules=${encodeURIComponent(selectedModules.join(','))}&minSeverity=${encodeURIComponent(
    minSeverity
  )}&status=${encodeURIComponent(statusFilter)}`;

  const selectedProject = projects.find((p) => p.id === selectedProjectId);

  return (
    <div className="space-y-6">
      {/* Top Banner & Tab Navigation */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-[#1c2b3c] pb-4">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="text-[#8083ff] text-xs font-mono font-semibold uppercase tracking-wider">
              AegisOps Security Deliverables
            </span>
          </div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Audit & Security Reports</h1>
          <p className="text-[#908fa0] text-sm mt-0.5">
            Generate customized, executive-ready PDF assessments and downloadable CSV datasets across opted-in scanners.
          </p>
        </div>

        {/* Tab Switcher */}
        <div className="flex items-center bg-[#0d1c2d] p-1 rounded-lg border border-[#1c2b3c]">
          <button
            onClick={() => setActiveTab('findings')}
            className={`flex items-center gap-2 px-3.5 py-1.5 rounded-md text-xs font-semibold transition-all ${
              activeTab === 'findings'
                ? 'bg-[#8083ff] text-[#051424] shadow-sm'
                : 'text-[#908fa0] hover:text-white'
            }`}
          >
            <FileText className="w-3.5 h-3.5" />
            <span>Findings Assessment</span>
          </button>

          <button
            onClick={() => setActiveTab('sbom')}
            className={`flex items-center gap-2 px-3.5 py-1.5 rounded-md text-xs font-semibold transition-all ${
              activeTab === 'sbom'
                ? 'bg-[#8083ff] text-[#051424] shadow-sm'
                : 'text-[#908fa0] hover:text-white'
            }`}
          >
            <Network className="w-3.5 h-3.5" />
            <span>SBOM Inventory</span>
            <span className="text-[10px] px-1.5 py-0.2 bg-[#1c2b3c] text-[#8083ff] rounded font-mono">Phase 2</span>
          </button>
        </div>
      </div>

      {activeTab === 'findings' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* LEFT 7 COLS: Customization Configuration Panel */}
          <div className="lg:col-span-7 space-y-6">
            
            {/* Step 1: Target Project Selection */}
            <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl p-5 shadow-sm">
              <div className="flex items-center justify-between mb-3">
                <label className="text-sm font-semibold text-white flex items-center gap-2">
                  <FolderGit2 className="w-4 h-4 text-[#8083ff]" />
                  <span>1. Target Repository / Portfolio Scope</span>
                </label>
                <span className="text-[11px] font-mono text-[#908fa0]">
                  {projects.length} {projects.length === 1 ? 'repo' : 'repos'} registered
                </span>
              </div>

              <select
                value={selectedProjectId}
                onChange={(e) => setSelectedProjectId(e.target.value)}
                className="w-full bg-[#122131] border border-[#1c2b3c] rounded-lg px-3.5 py-2.5 text-sm text-[#d4e4fa] focus:outline-none focus:border-[#8083ff] transition-colors font-mono"
              >
                <option value="all">All Repositories / Consolidated Portfolio (Global Aggregate)</option>
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.defaultBranch})
                  </option>
                ))}
              </select>

              {selectedProject && (
                <div className="mt-3 p-3 bg-[#122131]/60 rounded-lg border border-[#1c2b3c] flex items-center justify-between text-xs text-[#908fa0]">
                  <div>
                    <span className="text-white font-semibold">{selectedProject.name}</span>
                    <span className="mx-2">•</span>
                    <span>Branch: <span className="font-mono text-[#d4e4fa]">{selectedProject.defaultBranch}</span></span>
                  </div>
                  <a
                    href={selectedProject.repoUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="text-[#8083ff] hover:underline flex items-center gap-1 font-mono text-[11px]"
                  >
                    <span>View Git Repo</span>
                    <ExternalLink className="w-3 h-3" />
                  </a>
                </div>
              )}
            </div>

            {/* Step 2: Opt-In Security Modules Selection */}
            <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl p-5 shadow-sm">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 mb-3">
                <label className="text-sm font-semibold text-white flex items-center gap-2">
                  <Layers className="w-4 h-4 text-[#8083ff]" />
                  <span>2. Opt-In Security Modules (Customized Report)</span>
                </label>
                <span className="text-[11px] text-[#4edea3] font-mono">
                  {selectedModules.length} of {AVAILABLE_MODULES.length} modules selected
                </span>
              </div>

              <p className="text-xs text-[#908fa0] mb-4">
                Select the exact assessment domains to include. The generated report will only render detailed tables
                and metrics for your opted-in modules.
              </p>

              {/* Quick Preset Buttons */}
              <div className="flex flex-wrap items-center gap-2 mb-4 pb-3 border-b border-[#1c2b3c]">
                <span className="text-[11px] font-mono text-[#64748b] mr-1">Presets:</span>
                <button
                  type="button"
                  onClick={() => applyPreset('all')}
                  className="px-2.5 py-1 text-[11px] font-mono bg-[#122131] hover:bg-[#1c2b3c] text-[#d4e4fa] rounded border border-[#1c2b3c] transition-colors"
                >
                  Full Suite
                </button>
                <button
                  type="button"
                  onClick={() => applyPreset('sast_sca')}
                  className="px-2.5 py-1 text-[11px] font-mono bg-[#122131] hover:bg-[#1c2b3c] text-[#d4e4fa] rounded border border-[#1c2b3c] transition-colors"
                >
                  SAST + SCA
                </button>
                <button
                  type="button"
                  onClick={() => applyPreset('code')}
                  className="px-2.5 py-1 text-[11px] font-mono bg-[#122131] hover:bg-[#1c2b3c] text-[#d4e4fa] rounded border border-[#1c2b3c] transition-colors"
                >
                  Code (SAST + Secrets)
                </button>
                <button
                  type="button"
                  onClick={() => applyPreset('runtime')}
                  className="px-2.5 py-1 text-[11px] font-mono bg-[#122131] hover:bg-[#1c2b3c] text-[#d4e4fa] rounded border border-[#1c2b3c] transition-colors"
                >
                  Runtime (Image + DAST)
                </button>
                <button
                  type="button"
                  onClick={() => applyPreset('none')}
                  className="px-2.5 py-1 text-[11px] font-mono bg-transparent hover:bg-[#122131] text-[#908fa0] rounded transition-colors"
                >
                  Clear All
                </button>
              </div>

              {/* Module Checkbox Grid */}
              <div className="space-y-2.5">
                {AVAILABLE_MODULES.map((mod) => {
                  const isChecked = selectedModules.includes(mod.key);
                  const Icon = mod.icon;

                  return (
                    <div
                      key={mod.key}
                      onClick={() => toggleModule(mod.key)}
                      className={`cursor-pointer p-3 rounded-lg border transition-all flex items-start justify-between gap-3 ${
                        isChecked
                          ? 'bg-[#122131] border-[#8083ff]/50 shadow-[0_0_8px_rgba(128,131,255,0.1)]'
                          : 'bg-[#0d1c2d]/60 border-[#1c2b3c] opacity-60 hover:opacity-100 hover:bg-[#122131]/40'
                      }`}
                    >
                      <div className="flex items-start gap-3">
                        <div className="mt-0.5 text-[#8083ff]">
                          {isChecked ? (
                            <CheckSquare className="w-4 h-4 text-[#8083ff]" />
                          ) : (
                            <Square className="w-4 h-4 text-[#64748b]" />
                          )}
                        </div>
                        <div>
                          <div className="flex items-center gap-2">
                            <Icon className={`w-3.5 h-3.5 ${mod.color}`} />
                            <span className="text-xs font-semibold text-white">{mod.name}</span>
                          </div>
                          <p className="text-[11px] text-[#908fa0] mt-0.5">{mod.description}</p>
                        </div>
                      </div>

                      <div className="shrink-0 text-right">
                        <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#051424] text-[#8083ff] border border-[#1c2b3c]">
                          {mod.engine}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Step 3: Filters & Thresholds */}
            <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl p-5 shadow-sm">
              <label className="text-sm font-semibold text-white flex items-center gap-2 mb-3">
                <Filter className="w-4 h-4 text-[#8083ff]" />
                <span>3. Findings Filters & Severity Threshold</span>
              </label>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="text-xs text-[#908fa0] block mb-1.5">Minimum Severity Gate</label>
                  <select
                    value={minSeverity}
                    onChange={(e) => setMinSeverity(e.target.value)}
                    className="w-full bg-[#122131] border border-[#1c2b3c] rounded-lg px-3 py-2 text-xs text-[#d4e4fa] focus:outline-none focus:border-[#8083ff]"
                  >
                    <option value="ALL">All Severities (Info, Low, Medium, High, Critical)</option>
                    <option value="LOW">Low and Above (Low, Med, High, Crit)</option>
                    <option value="MEDIUM">Medium and Above (Med, High, Crit)</option>
                    <option value="HIGH">High and Above (High, Crit)</option>
                    <option value="CRITICAL">Critical Only</option>
                  </select>
                </div>

                <div>
                  <label className="text-xs text-[#908fa0] block mb-1.5">Triage Status Filter</label>
                  <select
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                    className="w-full bg-[#122131] border border-[#1c2b3c] rounded-lg px-3 py-2 text-xs text-[#d4e4fa] focus:outline-none focus:border-[#8083ff]"
                  >
                    <option value="OPEN">Open Findings Only (Active Issues)</option>
                    <option value="ALL">All Findings (Including Fixed & Suppressed)</option>
                    <option value="FIXED">Fixed / Verified Resolved</option>
                    <option value="FALSE_POSITIVE">Suppressed / False Positive</option>
                  </select>
                </div>
              </div>
            </div>
          </div>

          {/* RIGHT 5 COLS: Live Report Summary & Deliverable CTAs */}
          <div className="lg:col-span-5 space-y-6">
            
            {/* Live Executive Summary Card */}
            <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl p-5 shadow-sm sticky top-6">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider font-mono">
                  Report Executive Summary
                </h3>
                <span className="text-[11px] font-mono text-[#8083ff]">Live Matrix Preview</span>
              </div>

              {/* Gating Policy Verdict Banner */}
              <div
                className={`p-3.5 rounded-lg border mb-5 flex items-start gap-3 ${
                  summaryCounts.verdict === 'PASSED'
                    ? 'bg-[#00885d]/10 border-[#4edea3]/30 text-[#4edea3]'
                    : 'bg-[#93000a]/20 border-[#ffb4ab]/30 text-[#ffb4ab]'
                }`}
              >
                {summaryCounts.verdict === 'PASSED' ? (
                  <ShieldCheck className="w-5 h-5 text-[#4edea3] shrink-0 mt-0.5" />
                ) : (
                  <ShieldAlert className="w-5 h-5 text-[#ffb4ab] shrink-0 mt-0.5" />
                )}
                <div>
                  <div className="font-bold text-xs uppercase font-mono tracking-wider">
                    Gating Policy: {summaryCounts.verdict}
                  </div>
                  <div className="text-[11px] text-white/90 mt-0.5">
                    {summaryCounts.verdictReason}
                  </div>
                  <div className="text-[10px] text-[#908fa0] mt-1 font-mono">
                    Criteria: Fail on Critical findings OR EPSS ≥ 0.70
                  </div>
                </div>
              </div>

              {/* Matrix Table Preview */}
              <div className="border border-[#1c2b3c] rounded-lg overflow-hidden mb-5">
                <table className="w-full text-left border-collapse text-[11px]">
                  <thead>
                    <tr className="bg-[#122131] text-[#908fa0] font-mono">
                      <th className="py-2 px-2.5 font-semibold">Domain</th>
                      <th className="py-2 px-2 text-center">Status</th>
                      <th className="py-2 px-2 text-center text-[#ffb4ab]">Crit</th>
                      <th className="py-2 px-2 text-center text-[#f97316]">High</th>
                      <th className="py-2 px-2 text-center text-[#facc15]">Med</th>
                      <th className="py-2 px-2 text-center text-[#38bdf8]">Low</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1c2b3c]">
                    {toolBreakdowns.map((t) => (
                      <tr
                        key={t.key}
                        className={t.isOptedIn ? 'bg-[#0d1c2d]' : 'bg-[#051424]/60 text-[#64748b]'}
                      >
                        <td className="py-1.5 px-2.5 font-medium truncate max-w-[130px]">
                          {t.name.split(' (')[0]}
                        </td>
                        <td className="py-1.5 px-2 text-center font-mono text-[10px]">
                          <span
                            className={
                              t.isOptedIn ? 'text-[#4edea3] font-semibold' : 'text-[#64748b]'
                            }
                          >
                            [{t.isOptedIn ? 'Inc' : 'Skip'}]
                          </span>
                        </td>
                        <td className="py-1.5 px-2 text-center font-mono font-bold text-[#ffb4ab]">
                          {t.isOptedIn ? t.critical : '-'}
                        </td>
                        <td className="py-1.5 px-2 text-center font-mono font-bold text-[#f97316]">
                          {t.isOptedIn ? t.high : '-'}
                        </td>
                        <td className="py-1.5 px-2 text-center font-mono font-bold text-[#facc15]">
                          {t.isOptedIn ? t.medium : '-'}
                        </td>
                        <td className="py-1.5 px-2 text-center font-mono font-bold text-[#38bdf8]">
                          {t.isOptedIn ? t.low : '-'}
                        </td>
                      </tr>
                    ))}
                    {/* Total Row */}
                    <tr className="bg-[#122131] font-bold text-white border-t border-[#1c2b3c]">
                      <td className="py-2 px-2.5 font-mono">Deduplicated Total</td>
                      <td className="py-2 px-2 text-center font-mono text-[10px]">
                        <span className={summaryCounts.verdict === 'PASSED' ? 'text-[#4edea3]' : 'text-[#ffb4ab]'}>
                          [{summaryCounts.verdict}]
                        </span>
                      </td>
                      <td className="py-2 px-2 text-center font-mono text-[#ffb4ab]">[{summaryCounts.critical}]</td>
                      <td className="py-2 px-2 text-center font-mono text-[#f97316]">[{summaryCounts.high}]</td>
                      <td className="py-2 px-2 text-center font-mono text-[#facc15]">[{summaryCounts.medium}]</td>
                      <td className="py-2 px-2 text-center font-mono text-[#38bdf8]">[{summaryCounts.low}]</td>
                    </tr>
                  </tbody>
                </table>
              </div>

              {/* Total Findings Banner */}
              <div className="bg-[#122131] p-3 rounded-lg border border-[#1c2b3c] flex items-center justify-between mb-5">
                <span className="text-xs text-[#908fa0]">Filtered Findings to Include:</span>
                <span className="text-sm font-bold font-mono text-white">
                  {summaryCounts.total} findings
                </span>
              </div>

              {/* Report Export Action CTAs */}
              <div className="space-y-3">
                <a
                  href={pdfUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="block w-full"
                >
                  <Button
                    className="w-full bg-[#8083ff] hover:bg-[#6c70ff] text-[#051424] font-bold text-sm h-11 px-4 gap-2 shadow-[0_0_16px_rgba(128,131,255,0.4)] transition-all"
                  >
                    <Printer className="w-4 h-4 fill-current" />
                    <span>Generate & Print PDF Report</span>
                    <ExternalLink className="w-3.5 h-3.5 opacity-70 ml-auto" />
                  </Button>
                </a>

                <a
                  href={csvUrl}
                  download
                  className="block w-full"
                >
                  <Button
                    variant="secondary"
                    className="w-full bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#d4e4fa] text-xs h-10 px-4 gap-2 transition-all"
                  >
                    <Download className="w-4 h-4 text-[#908fa0]" />
                    <span>Download Findings CSV</span>
                    <span className="text-[10px] font-mono text-[#908fa0] ml-auto">UTF-8 (.csv)</span>
                  </Button>
                </a>
              </div>

              <div className="mt-4 pt-3 border-t border-[#1c2b3c] flex items-center gap-1.5 text-[11px] text-[#64748b]">
                <Info className="w-3.5 h-3.5 shrink-0" />
                <span>PDF conforms to standard A4 3-page executive audit format.</span>
              </div>
            </div>
          </div>
        </div>
      ) : (
        /* SBOM PHASE 2 PLACEHOLDER CARD */
        <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl p-8 text-center max-w-2xl mx-auto space-y-4">
          <div className="w-12 h-12 rounded-full bg-[#122131] border border-[#8083ff]/30 text-[#8083ff] flex items-center justify-center mx-auto">
            <Network className="w-6 h-6" />
          </div>
          <h2 className="text-xl font-bold text-white">SBOM Inventory Deliverable</h2>
          <p className="text-xs text-[#908fa0] leading-relaxed">
            CycloneDX v1.5 and SPDX 2.3 bill-of-materials exports, license compliance matrices, and third-party dependency
            genealogy reporting will be configured here in Phase 2.
          </p>
          <div className="pt-2">
            <Button
              onClick={() => setActiveTab('findings')}
              className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-white text-xs"
            >
              Return to Findings Assessment Report
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

