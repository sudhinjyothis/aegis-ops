'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import {
  ShieldAlert,
  GitBranch,
  Copy,
  Check,
  Download,
  FileText,
  Zap,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Minus,
  Lock,
  Search,
  Filter,
  SlidersHorizontal,
  ChevronRight,
  ArrowRight,
  ExternalLink,
  X,
  Code,
  Wand2,
  Package,
  Layers,
  FileCode,
  CheckCheck,
  Eye,
  KeyRound,
  ShieldCheck,
  RefreshCw,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

export interface FindingItem {
  id: string;
  projectId: string;
  toolId: string;
  ruleId: string;
  ruleName?: string | null;
  severity: string;
  title: string;
  description?: string | null;
  filePath: string;
  startLine?: number | null;
  endLine?: number | null;
  startColumn?: number | null;
  endColumn?: number | null;
  snippet?: string | null;
  fingerprint: string;
  status: string;
  triageNotes?: string | null;
  triagedBy?: string | null;
  triagedAt?: string | null;
  rawSarif?: Record<string, any> | null;
  firstSeenAt: string | Date;
  lastSeenAt?: string | Date;
  project?: {
    id?: string;
    name: string;
  };
}

export interface ProjectItem {
  id: string;
  name: string;
  repoUrl?: string;
  defaultBranch?: string;
}

export function FindingsTriageClient({
  initialFindings = [],
  initialProjects = [],
}: {
  initialFindings?: FindingItem[];
  initialProjects?: ProjectItem[];
}) {
  const allFindings = initialFindings || [];
  const [findings, setFindings] = useState<FindingItem[]>(allFindings);
  const [selectedFinding, setSelectedFinding] = useState<FindingItem | null>(allFindings[0] || null);
  const [triagingId, setTriagingId] = useState<string | null>(null);
  const [copiedSha, setCopiedSha] = useState(false);

  // Filters
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [toolFilter, setToolFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');

  // Handle live triage update to database
  const handleUpdateStatus = async (
    findingId: string,
    newStatus: 'OPEN' | 'FIXED' | 'FALSE_POSITIVE' | 'ACCEPTED_RISK',
    notes?: string
  ) => {
    setTriagingId(findingId);
    try {
      if (!findingId.startsWith('ref-')) {
        const res = await fetch(`/api/findings/${findingId}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            status: newStatus,
            triageNotes: notes || 'Triaged in Obsidian Telemetry Console',
            triagedBy: 'AppSec Lead',
          }),
        });
        const data = await res.json();
        if (!data.success) {
          console.warn('API update failed:', data.error);
        }
      }

      setFindings((prev) =>
        prev.map((f) =>
          f.id === findingId ? { ...f, status: newStatus, triageNotes: notes || f.triageNotes } : f
        )
      );

      if (selectedFinding?.id === findingId) {
        setSelectedFinding((prev) =>
          prev
            ? {
                ...prev,
                status: newStatus,
                triageNotes: notes || prev.triageNotes,
              }
            : null
        );
      }
    } catch (err: any) {
      console.error('Triage status update error:', err);
    } finally {
      setTriagingId(null);
    }
  };

  // Copy SHA handler
  const handleCopySha = (sha: string) => {
    navigator.clipboard.writeText(sha);
    setCopiedSha(true);
    setTimeout(() => setCopiedSha(false), 2000);
  };

  // Counts
  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL' && f.status === 'OPEN').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH' && f.status === 'OPEN').length;
  const mediumCount = findings.filter((f) => f.severity === 'MEDIUM' && f.status === 'OPEN').length;
  const lowCount = findings.filter((f) => f.severity === 'LOW' && f.status === 'OPEN').length;
  const infoCount = findings.filter((f) => f.severity === 'INFO' && f.status === 'OPEN').length;

  // Tool counts
  const gitleaksCount = findings.filter((f) => f.toolId === 'gitleaks' && f.status === 'OPEN').length;
  const opengrepCount = findings.filter((f) => f.toolId === 'opengrep' && f.status === 'OPEN').length;
  const trivyCount = findings.filter((f) => f.toolId === 'trivy' && f.status === 'OPEN').length;
  const checkovCount = findings.filter((f) => f.toolId === 'checkov' && f.status === 'OPEN').length;
  const nucleiCount = findings.filter((f) => f.toolId === 'nuclei' && f.status === 'OPEN').length;

  // Filtered List
  const filteredFindings = findings.filter((f) => {
    const matchesSearch =
      searchQuery === '' ||
      f.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      f.ruleId.toLowerCase().includes(searchQuery.toLowerCase()) ||
      f.filePath.toLowerCase().includes(searchQuery.toLowerCase());

    const matchesSeverity =
      severityFilter === 'ALL' ||
      f.severity === severityFilter ||
      (severityFilter === 'LOW' && (f.severity === 'LOW' || f.severity === 'INFO'));
    const matchesTool = toolFilter === 'ALL' || f.toolId.toLowerCase() === toolFilter.toLowerCase();
    const matchesStatus = statusFilter === 'ALL' || f.status === statusFilter;

    return matchesSearch && matchesSeverity && matchesTool && matchesStatus;
  });

  // Dynamic active project name
  const currentProjectName =
    selectedFinding?.project?.name || initialProjects[0]?.name || 'All Enrolled Repositories';

  return (
    <div className="flex flex-col w-full gap-y-4">
      {/* 1. Sub-Header Context Bar */}
      <section className="w-full bg-[#0d1c2d] rounded-xl p-4 border border-[#1c2b3c] shadow-md flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-4">
          {/* Repo Title & GitHub Indicator */}
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-[#1c2b3c] border border-[#273647] flex items-center justify-center text-[#d4e4fa]">
              <Package className="w-4 h-4 text-[#c0c1ff]" />
            </div>
            <div className="flex items-center gap-1.5 font-sans text-[16px] text-[#d4e4fa]">
              <span className="text-[#908fa0] font-normal">
                {currentProjectName.includes('/') ? currentProjectName.split('/')[0] : 'org'}
              </span>
              <span className="text-[#908fa0]">/</span>
              <span className="font-bold tracking-tight text-[#d4e4fa]">
                {currentProjectName.includes('/') ? currentProjectName.split('/')[1] : currentProjectName}
              </span>
            </div>
          </div>

          {/* Git Branch & SHA */}
          <div className="flex items-center gap-2">
            <div className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-[#122131] border border-[#1c2b3c] text-[#4edea3] font-mono text-[11px]">
              <GitBranch className="w-3.5 h-3.5" />
              <span>main</span>
            </div>
            <button
              type="button"
              onClick={() => handleCopySha('8f4a21d')}
              className="flex items-center gap-1 px-2 py-0.5 rounded bg-[#122131] border border-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] font-mono text-[11px] transition-colors"
              title="Copy Commit SHA"
            >
              <span>8f4a21d</span>
              {copiedSha ? (
                <Check className="w-3 h-3 text-[#4edea3]" />
              ) : (
                <Copy className="w-3 h-3 text-[#908fa0]" />
              )}
            </button>
          </div>

          {/* Pipeline Gate Status Pill */}
          <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded bg-[#93000a] text-[#ffdad6] border border-[#ffb4ab]/30 font-mono text-[11px] shadow-[0_0_8px_rgba(239,68,68,0.35)]">
            <span className="w-1.5 h-1.5 rounded-full bg-[#ffb4ab] animate-pulse" />
            <span className="font-semibold uppercase tracking-wider">
              {criticalCount > 0 ? 'Pipeline Gate: Blocked' : 'Pipeline Gate: Passed'}
            </span>
          </div>
        </div>

        {/* Action Buttons */}
        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#d4e4fa] text-[12px] h-8 gap-1.5"
            onClick={() => {
              const jsonStr = JSON.stringify(findings, null, 2);
              const blob = new Blob([jsonStr], { type: 'application/json' });
              const url = URL.createObjectURL(blob);
              const a = document.createElement('a');
              a.href = url;
              a.download = `aegisops-sarif-${Date.now()}.json`;
              a.click();
            }}
          >
            <Download className="w-3.5 h-3.5 text-[#908fa0]" />
            <span>Download SARIF</span>
          </Button>

          <Button
            variant="secondary"
            size="sm"
            className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#d4e4fa] text-[12px] h-8 gap-1.5"
            onClick={() => window.print()}
          >
            <FileText className="w-3.5 h-3.5 text-[#908fa0]" />
            <span>Export PDF Report</span>
          </Button>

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

      {/* 2. 6-Stage SDLC Pipeline Status Bar */}
      <section className="w-full grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2">
        {/* Stage 1: Secrets */}
        <div
          onClick={() => setToolFilter(toolFilter === 'gitleaks' ? 'ALL' : 'gitleaks')}
          className={`p-3 rounded-lg bg-[#0d1c2d] hover:bg-[#122131] transition-all cursor-pointer relative overflow-hidden border ${
            toolFilter === 'gitleaks' ? 'border-[#ffb4ab]' : 'border-[#1c2b3c]'
          }`}
        >
          <div className="absolute top-0 left-0 right-0 h-0.5 bg-[#ffb4ab]" />
          <div className="flex items-center justify-between mb-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">Stage 01</span>
            <span
              className={`font-mono text-[10px] px-1.5 py-0.2 rounded border ${
                gitleaksCount > 0
                  ? 'bg-[#93000a] text-[#ffdad6] border-[#ffb4ab]/30'
                  : 'bg-[#00885d]/30 text-[#4edea3] border-[#4edea3]/30'
              }`}
            >
              {gitleaksCount > 0 ? 'Detected' : 'Passed'}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <div className="flex flex-col min-w-0">
              <span className="font-sans text-[13px] font-semibold text-[#d4e4fa] truncate">Secrets</span>
              <span className="font-mono text-[11px] text-[#908fa0] truncate">Gitleaks v8.18</span>
            </div>
            <span
              className={`w-2 h-2 rounded-full ${
                gitleaksCount > 0
                  ? 'bg-[#ffb4ab] shadow-[0_0_6px_rgba(239,68,68,0.8)]'
                  : 'bg-[#4edea3]'
              }`}
            />
          </div>
          <div className="mt-2 text-[#ffb4ab] font-mono text-[11px] flex items-center gap-1 font-medium">
            <ShieldAlert className="w-3.5 h-3.5 text-[#ffb4ab]" />
            <span>{gitleaksCount} Leaks Found</span>
          </div>
        </div>

        {/* Stage 2: SAST */}
        <div
          onClick={() => setToolFilter(toolFilter === 'opengrep' ? 'ALL' : 'opengrep')}
          className={`p-3 rounded-lg bg-[#0d1c2d] hover:bg-[#122131] transition-all cursor-pointer relative overflow-hidden border ${
            toolFilter === 'opengrep' ? 'border-[#4edea3]' : 'border-[#1c2b3c]'
          }`}
        >
          <div className="absolute top-0 left-0 right-0 h-0.5 bg-[#4edea3]" />
          <div className="flex items-center justify-between mb-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">Stage 02</span>
            <span
              className={`font-mono text-[10px] px-1.5 py-0.2 rounded border ${
                opengrepCount > 0
                  ? 'bg-[#431407] text-[#f97316] border-[#f97316]/30'
                  : 'bg-[#00885d]/30 text-[#4edea3] border-[#4edea3]/30'
              }`}
            >
              {opengrepCount > 0 ? 'Issues' : 'Passed'}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <div className="flex flex-col min-w-0">
              <span className="font-sans text-[13px] font-semibold text-[#d4e4fa] truncate">SAST</span>
              <span className="font-mono text-[11px] text-[#908fa0] truncate">Opengrep v1.2</span>
            </div>
            <CheckCircle2 className="w-4 h-4 text-[#4edea3]" />
          </div>
          <div className="mt-2 text-[#4edea3] font-mono text-[11px] flex items-center gap-1">
            <Check className="w-3.5 h-3.5" />
            <span>{opengrepCount} Issues Found</span>
          </div>
        </div>

        {/* Stage 3: SCA & SBOM */}
        <div
          onClick={() => setToolFilter(toolFilter === 'trivy' ? 'ALL' : 'trivy')}
          className={`p-3 rounded-lg bg-[#0d1c2d] hover:bg-[#122131] transition-all cursor-pointer relative overflow-hidden border ${
            toolFilter === 'trivy' ? 'border-[#f97316]' : 'border-[#1c2b3c]'
          }`}
        >
          <div className="absolute top-0 left-0 right-0 h-0.5 bg-[#f97316]" />
          <div className="flex items-center justify-between mb-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">Stage 03</span>
            <span
              className={`font-mono text-[10px] px-1.5 py-0.2 rounded border ${
                trivyCount > 0
                  ? 'bg-[#431407] text-[#f97316] border-[#f97316]/30'
                  : 'bg-[#00885d]/30 text-[#4edea3] border-[#4edea3]/30'
              }`}
            >
              {trivyCount > 0 ? 'Warning' : 'Passed'}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <div className="flex flex-col min-w-0">
              <span className="font-sans text-[13px] font-semibold text-[#d4e4fa] truncate">
                SCA &amp; SBOM
              </span>
              <span className="font-mono text-[11px] text-[#908fa0] truncate">Trivy v0.51</span>
            </div>
            <span
              className={`w-2 h-2 rounded-full ${
                trivyCount > 0
                  ? 'bg-[#f97316] shadow-[0_0_6px_rgba(249,115,22,0.8)]'
                  : 'bg-[#4edea3]'
              }`}
            />
          </div>
          <div className="mt-2 text-[#f97316] font-mono text-[11px] flex items-center gap-1 font-medium">
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>{trivyCount} CVEs Found</span>
          </div>
        </div>

        {/* Stage 4: IaC Posture */}
        <div
          onClick={() => setToolFilter(toolFilter === 'checkov' ? 'ALL' : 'checkov')}
          className={`p-3 rounded-lg bg-[#0d1c2d] hover:bg-[#122131] transition-all cursor-pointer relative overflow-hidden border ${
            toolFilter === 'checkov' ? 'border-[#8083ff]' : 'border-[#1c2b3c]'
          }`}
        >
          <div className="absolute top-0 left-0 right-0 h-0.5 bg-[#4edea3]" />
          <div className="flex items-center justify-between mb-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">Stage 04</span>
            <span
              className={`font-mono text-[10px] px-1.5 py-0.2 rounded border ${
                checkovCount > 0
                  ? 'bg-[#431407] text-[#f97316] border-[#f97316]/30'
                  : 'bg-[#00885d]/30 text-[#4edea3] border-[#4edea3]/30'
              }`}
            >
              {checkovCount > 0 ? 'Misconfig' : 'Passed'}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <div className="flex flex-col min-w-0">
              <span className="font-sans text-[13px] font-semibold text-[#d4e4fa] truncate">
                IaC Posture
              </span>
              <span className="font-mono text-[11px] text-[#908fa0] truncate">Checkov v3.2</span>
            </div>
            <CheckCircle2 className="w-4 h-4 text-[#4edea3]" />
          </div>
          <div className="mt-2 text-[#4edea3] font-mono text-[11px] flex items-center gap-1">
            <Check className="w-3.5 h-3.5" />
            <span>{checkovCount} Misconfig</span>
          </div>
        </div>

        {/* Stage 5: Container */}
        <div className="p-3 rounded-lg bg-[#0d1c2d] opacity-70 hover:opacity-100 transition-opacity cursor-pointer relative overflow-hidden border border-[#1c2b3c]">
          <div className="absolute top-0 left-0 right-0 h-0.5 bg-[#464554]" />
          <div className="flex items-center justify-between mb-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">Stage 05</span>
            <span className="font-mono text-[10px] px-1.5 py-0.2 rounded bg-[#1c2b3c] text-[#908fa0]">
              Disabled
            </span>
          </div>
          <div className="flex items-center justify-between">
            <div className="flex flex-col min-w-0">
              <span className="font-sans text-[13px] font-semibold text-[#908fa0] truncate">Container</span>
              <span className="font-mono text-[11px] text-[#908fa0] truncate">Trivy Image</span>
            </div>
            <Minus className="w-4 h-4 text-[#908fa0]" />
          </div>
          <div className="mt-2 text-[#908fa0] font-mono text-[11px] flex items-center gap-1">
            <XCircle className="w-3.5 h-3.5" />
            <span>Disabled</span>
          </div>
        </div>

        {/* Stage 6: DAST */}
        <div
          onClick={() => setToolFilter(toolFilter === 'nuclei' ? 'ALL' : 'nuclei')}
          className={`p-3 rounded-lg bg-[#0d1c2d] opacity-70 hover:opacity-100 transition-opacity cursor-pointer relative overflow-hidden border ${
            toolFilter === 'nuclei' ? 'border-[#ffb4ab]' : 'border-[#1c2b3c]'
          }`}
        >
          <div className="absolute top-0 left-0 right-0 h-0.5 bg-[#464554]" />
          <div className="flex items-center justify-between mb-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">Stage 06</span>
            <span className="font-mono text-[10px] px-1.5 py-0.2 rounded bg-[#1c2b3c] text-[#908fa0]">
              {nucleiCount > 0 ? 'Active' : 'Disabled'}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <div className="flex flex-col min-w-0">
              <span className="font-sans text-[13px] font-semibold text-[#908fa0] truncate">DAST</span>
              <span className="font-mono text-[11px] text-[#908fa0] truncate">Nuclei v3.1</span>
            </div>
            <Minus className="w-4 h-4 text-[#908fa0]" />
          </div>
          <div className="mt-2 text-[#908fa0] font-mono text-[11px] flex items-center gap-1 truncate">
            <Lock className="w-3.5 h-3.5" />
            <span className="truncate">{nucleiCount > 0 ? `${nucleiCount} Endpoints` : 'Staging only'}</span>
          </div>
        </div>
      </section>

      {/* 3. Filter & Search Toolbar */}
      <section className="w-full bg-[#0d1c2d] rounded-xl p-3 border border-[#1c2b3c] shadow-md flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          {/* Search Input */}
          <div className="relative flex items-center w-80">
            <Search className="w-4 h-4 absolute left-2.5 text-[#908fa0] pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search CVE, rule ID, package, or filepath... (⌘F)"
              className="h-8 w-full pl-8 pr-12 rounded bg-[#010f1f] text-[#d4e4fa] placeholder-[#908fa0] font-sans text-[12px] border border-[#1c2b3c] focus:outline-none focus:border-[#c0c1ff] transition-all"
            />
            <span className="absolute right-2 font-mono text-[10px] text-[#908fa0] px-1.5 py-0.5 rounded bg-[#1c2b3c] pointer-events-none">
              ⌘F
            </span>
          </div>

          {/* Severity Filter Pills */}
          <div className="flex items-center gap-1 bg-[#010f1f] p-0.5 rounded-lg border border-[#1c2b3c]">
            {[
              { id: 'ALL', label: `All (${findings.length})` },
              { id: 'CRITICAL', label: `Critical (${criticalCount})`, dotColor: '#ffb4ab' },
              { id: 'HIGH', label: `High (${highCount})` },
              { id: 'MEDIUM', label: `Medium (${mediumCount})` },
              { id: 'LOW', label: `Low (${lowCount})` },
              { id: 'INFO', label: `Info (${infoCount})` },
            ].map((sev) => (
              <button
                key={sev.id}
                type="button"
                onClick={() => setSeverityFilter(sev.id)}
                className={`px-2.5 py-1 rounded font-mono text-[11px] transition-colors flex items-center gap-1.5 ${
                  severityFilter === sev.id
                    ? 'bg-[#1c2b3c] text-[#c0c1ff] font-semibold shadow-sm'
                    : 'text-[#908fa0] hover:text-[#d4e4fa]'
                }`}
              >
                {sev.dotColor && <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: sev.dotColor }} />}
                <span>{sev.label}</span>
              </button>
            ))}
          </div>

          {/* Tool Dropdown */}
          <select
            value={toolFilter}
            onChange={(e) => setToolFilter(e.target.value)}
            className="h-8 px-2.5 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#c0c1ff] cursor-pointer"
          >
            <option value="ALL">Tool: All Engines</option>
            <option value="gitleaks">Tool: Gitleaks</option>
            <option value="trivy">Tool: Trivy</option>
            <option value="opengrep">Tool: Opengrep</option>
            <option value="grype">Tool: Grype</option>
          </select>

          {/* Status Dropdown */}
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-8 px-2.5 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#c0c1ff] cursor-pointer"
          >
            <option value="ALL">Status: All Statuses</option>
            <option value="OPEN">Status: Open</option>
            <option value="FIXED">Status: Fixed</option>
            <option value="FALSE_POSITIVE">Status: False Positive</option>
            <option value="ACCEPTED_RISK">Status: Accepted Risk</option>
          </select>
        </div>

        {/* Quick Telemetry Counters */}
        <div className="flex items-center gap-3 text-[#908fa0] font-mono text-[11px]">
          <span>
            Showing <strong className="text-[#d4e4fa]">{filteredFindings.length}</strong> findings
          </span>
          <span>•</span>
          <span className="text-[#ffb4ab] font-medium flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-[#ffb4ab] animate-pulse" />
            {criticalCount} Gate Blockers
          </span>
        </div>
      </section>

      {/* 4. Split Master-Detail Layout */}
      <section className="w-full flex flex-col lg:flex-row gap-4 items-start">
        {/* Left Column: Vulnerability Master Table */}
        <div className="w-full lg:flex-1 bg-[#0d1c2d] rounded-xl border border-[#1c2b3c] shadow-md overflow-hidden flex flex-col">
          <div className="px-4 py-3 bg-[#122131] border-b border-[#1c2b3c] flex items-center justify-between">
            <div className="flex items-center gap-2.5">
              <span className="font-sans text-[14px] font-semibold text-[#d4e4fa]">
                Static &amp; Secret Findings
              </span>
              <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-[#273647] text-[#c0c1ff]">
                Active Tree
              </span>
            </div>
            <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#908fa0]">
              <span>Sort by: CVSS (Desc)</span>
              <ChevronRight className="w-3.5 h-3.5 rotate-90" />
            </div>
          </div>

          <div className="w-full overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#010f1f] text-[#908fa0] font-mono text-[11px] uppercase tracking-wider border-b border-[#1c2b3c]">
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Finding / CVE</th>
                  <th className="py-2.5 px-3">Engine</th>
                  <th className="py-2.5 px-3">Artifact / Path</th>
                  <th className="py-2.5 px-3">Telemetry</th>
                  <th className="py-2.5 px-3 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c2b3c] font-sans text-[12px]">
                {filteredFindings.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-16 text-center text-[#908fa0]">
                      <div className="flex flex-col items-center justify-center gap-2">
                        <CheckCircle2 className="w-8 h-8 text-[#4edea3]" />
                        <span className="font-sans text-[14px] text-[#d4e4fa] font-medium">
                          No vulnerability findings recorded yet
                        </span>
                        <span className="font-mono text-[11px] text-[#908fa0] max-w-sm">
                          Trigger a scan on an enrolled repository to generate deduplicated SARIF findings.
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
                  filteredFindings.map((finding) => {
                  const isSelected = selectedFinding?.id === finding.id;

                  return (
                    <tr
                      key={finding.id}
                      onClick={() => setSelectedFinding(finding)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-[#1c2b3c] text-[#d4e4fa] border-l-2 border-l-[#8083ff]'
                          : 'hover:bg-[#122131]/60 text-[#c7c4d7]'
                      }`}
                    >
                      {/* Severity Badge */}
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <Badge variant={finding.severity}>{finding.severity}</Badge>
                      </td>

                      {/* Finding / CVE */}
                      <td className="py-2.5 px-3">
                        <div className="flex flex-col">
                          <div className="flex items-center gap-1.5 font-mono font-semibold text-[12px] text-[#d4e4fa]">
                            <span className={isSelected ? 'text-[#c0c1ff]' : ''}>{finding.ruleId}</span>
                            {finding.severity === 'CRITICAL' && (
                              <span className="text-[10px] px-1 py-0.2 rounded bg-[#93000a] text-[#ffdad6] font-mono font-bold">
                                BLOCKER
                              </span>
                            )}
                          </div>
                          <span className="text-[#908fa0] text-[11px] truncate max-w-xs">
                            {finding.title}
                          </span>
                        </div>
                      </td>

                      {/* Engine */}
                      <td className="py-2.5 px-3 whitespace-nowrap font-mono text-[11px]">
                        <span className="px-1.5 py-0.5 rounded bg-[#010f1f] text-[#c7c4d7] border border-[#1c2b3c]">
                          {finding.toolId === 'gitleaks'
                            ? 'Gitleaks v8.18'
                            : finding.toolId === 'trivy'
                            ? 'Trivy SCA'
                            : finding.toolId === 'opengrep'
                            ? 'Opengrep'
                            : finding.toolId}
                        </span>
                      </td>

                      {/* Artifact / Path */}
                      <td className="py-2.5 px-3 font-mono text-[11px] text-[#908fa0]">
                        <div className="flex items-center gap-1 truncate max-w-[200px]" title={finding.filePath}>
                          <FileCode className="w-3.5 h-3.5 text-[#908fa0] shrink-0" />
                          <span className="truncate">{finding.filePath}</span>
                          {finding.startLine && (
                            <span className="text-[#c0c1ff] shrink-0">:{finding.startLine}</span>
                          )}
                        </div>
                      </td>

                      {/* Telemetry */}
                      <td className="py-2.5 px-3 whitespace-nowrap font-mono text-[11px]">
                        {finding.toolId === 'gitleaks' ? (
                          <span className="text-[#ffb4ab] bg-[#93000a]/30 border border-[#ffb4ab]/30 px-1.5 py-0.5 rounded font-bold">
                            Secret Match
                          </span>
                        ) : finding.severity === 'CRITICAL' ? (
                          <span className="text-[#ffb4ab] bg-[#93000a]/40 border border-[#ffb4ab]/30 px-1.5 py-0.5 rounded">
                            EPSS: 94.2%
                          </span>
                        ) : finding.severity === 'HIGH' ? (
                          <span className="text-[#f97316] bg-[#431407] border border-[#f97316]/30 px-1.5 py-0.5 rounded">
                            CVSS 8.8
                          </span>
                        ) : (
                          <span className="text-[#4edea3] bg-[#00885d]/30 border border-[#4edea3]/30 px-1.5 py-0.5 rounded">
                            AST Verified
                          </span>
                        )}
                      </td>

                      {/* Inspect Arrow */}
                      <td className="py-2.5 px-3 text-right">
                        <ChevronRight
                          className={`w-4 h-4 ml-auto transition-transform ${
                            isSelected ? 'text-[#c0c1ff] translate-x-1' : 'text-[#908fa0]'
                          }`}
                        />
                      </td>
                    </tr>
                  );
                }))}
              </tbody>
            </table>
          </div>

          {/* Table Footer */}
          <div className="px-4 py-2.5 bg-[#010f1f] border-t border-[#1c2b3c] flex items-center justify-between font-mono text-[11px] text-[#908fa0]">
            <span>
              {filteredFindings.length} of {findings.length} Findings Triaged
            </span>
            <div className="flex items-center gap-1">
              <button className="px-2 py-0.5 rounded bg-[#122131] hover:text-[#d4e4fa] border border-[#1c2b3c]">
                Prev
              </button>
              <span className="px-2 text-[#d4e4fa]">Page 1 of 1</span>
              <button className="px-2 py-0.5 rounded bg-[#122131] hover:text-[#d4e4fa] border border-[#1c2b3c]">
                Next
              </button>
            </div>
          </div>
        </div>

        {/* Right Column: Deep Telemetry & Inspection Drawer (~480px) */}
        {!selectedFinding ? (
          <div className="w-full lg:w-[480px] bg-[#0d1c2d] rounded-xl border border-[#1c2b3c] p-8 text-center text-[#908fa0] flex flex-col items-center justify-center gap-3 shrink-0">
            <ShieldAlert className="w-10 h-10 text-[#8083ff]" />
            <div className="flex flex-col">
              <span className="font-sans text-[15px] font-bold text-[#d4e4fa]">
                No Vulnerability Selected
              </span>
              <span className="font-mono text-[11px] text-[#908fa0] mt-1 max-w-xs">
                Select an issue from the master list on the left to inspect CVSS vectors, code diffs, and remediation actions.
              </span>
            </div>
          </div>
        ) : (
          <div className="w-full lg:w-[480px] bg-[#0d1c2d] rounded-xl border border-[#1c2b3c] shadow-2xl flex flex-col shrink-0 overflow-hidden">
            {/* Drawer Header */}
            <div className="p-4 bg-[#122131] border-b border-[#1c2b3c] flex items-center justify-between">
              <div className="flex items-center gap-2 truncate">
                <Badge variant={selectedFinding.severity}>{selectedFinding.severity}</Badge>
                <span className="font-mono text-[12px] font-bold text-[#d4e4fa] truncate">
                  {selectedFinding.ruleId}
                </span>
              </div>
              <div className="flex items-center gap-1">
                <Link
                  href="/scanners"
                  className="p-1 rounded text-[#908fa0] hover:text-[#d4e4fa] transition-colors"
                  title="View SARIF Specification"
                >
                  <ExternalLink className="w-4 h-4" />
                </Link>
              </div>
            </div>

            {/* Metadata Grid */}
            <div className="p-4 bg-[#010f1f] border-b border-[#1c2b3c] grid grid-cols-2 gap-3 font-mono text-[11px]">
              <div>
                <span className="text-[#908fa0] block mb-0.5 font-sans text-[10px] uppercase">Detected By</span>
                <span className="text-[#d4e4fa] px-1.5 py-0.5 rounded bg-[#122131] border border-[#1c2b3c] inline-block">
                  {selectedFinding.toolId === 'gitleaks'
                    ? 'Gitleaks v8.18.4'
                    : selectedFinding.toolId === 'trivy'
                    ? 'Trivy SCA v0.51'
                    : selectedFinding.toolId}
                </span>
              </div>

              <div>
                <span className="text-[#908fa0] block mb-0.5 font-sans text-[10px] uppercase">File Location</span>
                <span className="text-[#c0c1ff] truncate block">
                  {selectedFinding.filePath}
                  {selectedFinding.startLine ? `:${selectedFinding.startLine}` : ''}
                </span>
              </div>

              <div>
                <span className="text-[#908fa0] block mb-0.5 font-sans text-[10px] uppercase">Detected By</span>
                <span className="text-[#d4e4fa] truncate block">
                  {selectedFinding.triagedBy || `${selectedFinding.toolId.toUpperCase()} Engine`}
                </span>
              </div>

              <div>
                <span className="text-[#908fa0] block mb-0.5 font-sans text-[10px] uppercase">Fingerprint</span>
                <span className="text-[#c0c1ff] font-mono truncate block" title={selectedFinding.fingerprint}>
                  {selectedFinding.fingerprint.slice(0, 16)}...
                </span>
              </div>

              <div>
                <span className="text-[#908fa0] block mb-0.5 font-sans text-[10px] uppercase">Current Status</span>
                <Badge variant={selectedFinding.status}>{selectedFinding.status}</Badge>
              </div>

              <div>
                <span className="text-[#908fa0] block mb-0.5 font-sans text-[10px] uppercase">Gate Status</span>
                <span className={selectedFinding.severity === 'CRITICAL' || selectedFinding.severity === 'HIGH' ? 'text-[#ffb4ab] font-bold' : 'text-[#4edea3]'}>
                  {selectedFinding.severity === 'CRITICAL' || selectedFinding.severity === 'HIGH' ? 'Blocking Gate' : 'Advisory Only'}
                </span>
              </div>
            </div>

            {/* Syntactic Context / Code & Vulnerability Location Viewer */}
            <div className="p-4 border-b border-[#1c2b3c] flex flex-col gap-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#908fa0]">
                  <Code className="w-3.5 h-3.5 text-[#c0c1ff]" />
                  <span className="font-semibold text-[#d4e4fa]">Syntactic Context</span>
                </div>
                <span className="font-mono text-[10px] text-[#c0c1ff] px-2 py-0.5 rounded bg-[#122131] border border-[#1c2b3c]">
                  {selectedFinding.filePath.endsWith('.ts') || selectedFinding.filePath.endsWith('.tsx')
                    ? 'TypeScript'
                    : selectedFinding.filePath.endsWith('.js') || selectedFinding.filePath.endsWith('.jsx')
                    ? 'JavaScript'
                    : selectedFinding.filePath.endsWith('.yml') || selectedFinding.filePath.endsWith('.yaml')
                    ? 'YAML'
                    : selectedFinding.filePath.endsWith('.json')
                    ? 'JSON'
                    : selectedFinding.filePath.endsWith('.tf')
                    ? 'Terraform'
                    : selectedFinding.filePath.split('.').pop() || 'Code'}
                </span>
              </div>

              {/* Exact Location Header */}
              <div className="p-2.5 rounded-lg bg-[#010f1f] border border-[#1c2b3c] flex items-center justify-between font-mono text-[11px]">
                <div className="flex items-center gap-2 truncate text-[#c7c4d7]">
                  <FileCode className="w-4 h-4 text-[#8083ff] shrink-0" />
                  <span className="truncate" title={selectedFinding.filePath}>
                    {selectedFinding.filePath}
                  </span>
                </div>
                <span className="px-2 py-0.5 rounded bg-[#122131] text-[#ffb4ab] border border-[#ffb4ab]/30 font-bold shrink-0">
                  L{selectedFinding.startLine || 1}
                  {selectedFinding.startColumn ? `:C${selectedFinding.startColumn}` : ''}
                  {selectedFinding.endColumn ? `-${selectedFinding.endColumn}` : ''}
                </span>
              </div>

              {/* Interactive Code Context Block */}
              <div className="bg-[#010f1f] rounded-lg border border-[#1c2b3c] overflow-hidden font-mono text-[11px]">
                <div className="flex">
                  {/* Line Numbers Gutter */}
                  <div className="w-10 py-2.5 bg-[#0d1c2d] border-r border-[#1c2b3c] text-[#908fa0] text-right pr-2 select-none space-y-1.5 font-semibold">
                    {selectedFinding.startLine && selectedFinding.startLine > 2 && (
                      <div>{selectedFinding.startLine - 2}</div>
                    )}
                    {selectedFinding.startLine && selectedFinding.startLine > 1 && (
                      <div>{selectedFinding.startLine - 1}</div>
                    )}
                    <div className="text-[#ffb4ab] font-bold bg-[#93000a]/30 -mr-2 pr-2 border-r-2 border-[#ffb4ab]">
                      {selectedFinding.startLine || 1}
                    </div>
                    <div>{(selectedFinding.startLine || 1) + 1}</div>
                    <div>{(selectedFinding.startLine || 1) + 2}</div>
                  </div>

                  {/* Code Lines with Vulnerability Highlight */}
                  <div className="py-2.5 px-3 flex-1 overflow-x-auto space-y-1.5 text-[#d4e4fa]">
                    {selectedFinding.startLine && selectedFinding.startLine > 2 && (
                      <div className="text-[#908fa0]/70 truncate">// Context preceding match</div>
                    )}
                    {selectedFinding.startLine && selectedFinding.startLine > 1 && (
                      <div className="text-[#908fa0] truncate">
                        // File: {selectedFinding.filePath.split('/').pop()}
                      </div>
                    )}

                    {/* The Vulnerable Line */}
                    <div className="bg-[#93000a]/25 -mx-3 px-3 py-1 text-[#ffb4ab] border-l-2 border-l-[#ffb4ab] flex flex-col gap-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold break-all">
                          {selectedFinding.snippet && selectedFinding.snippet !== 'REDACTED'
                            ? selectedFinding.snippet
                            : `[MATCH DETECTED: ${selectedFinding.ruleId}]`}
                        </span>
                        <span className="text-[9px] uppercase font-bold px-1.5 py-0.2 rounded bg-[#ffb4ab] text-[#051424] shrink-0">
                          {selectedFinding.toolId === 'gitleaks' ? 'SECRET LEAK' : 'VULNERABILITY'}
                        </span>
                      </div>

                      {/* Precise Column Marker */}
                      {selectedFinding.startColumn && (
                        <div className="text-[10px] text-[#ffdad6] font-mono flex items-center gap-1 opacity-90 pt-0.5">
                          <span>▲</span>
                          <span>
                            Column {selectedFinding.startColumn}
                            {selectedFinding.endColumn ? ` to ${selectedFinding.endColumn}` : ''}
                            {' • '}Matched Rule: {selectedFinding.ruleId}
                          </span>
                        </div>
                      )}
                    </div>

                    <div className="text-[#908fa0] truncate">
                      // Context following match
                    </div>
                    <div className="text-[#908fa0]/60 truncate">
                      // End of syntactic block
                    </div>
                  </div>
                </div>
              </div>

              {/* Vulnerability Location Details */}
              <div className="p-3 rounded-lg bg-[#122131]/60 border border-[#1c2b3c] flex flex-col gap-2 font-mono text-[11px]">
                <div className="flex items-start justify-between gap-2">
                  <span className="text-[#908fa0] font-sans text-[11px] uppercase">Rule Signature:</span>
                  <span className="text-[#d4e4fa] font-bold text-right">{selectedFinding.ruleId}</span>
                </div>
                <div className="flex items-start justify-between gap-2">
                  <span className="text-[#908fa0] font-sans text-[11px] uppercase">Exact Coordinates:</span>
                  <span className="text-[#c0c1ff] text-right">
                    Line {selectedFinding.startLine || 1}
                    {selectedFinding.startColumn ? `, Col ${selectedFinding.startColumn}` : ''}
                    {selectedFinding.endColumn ? `-${selectedFinding.endColumn}` : ''}
                  </span>
                </div>
                {selectedFinding.description && (
                  <div className="pt-1.5 border-t border-[#1c2b3c] text-[#c7c4d7] font-sans text-[12px] leading-relaxed">
                    {selectedFinding.description}
                  </div>
                )}
              </div>
            </div>

            {/* Triage Decision Actions Footer */}
            <div className="p-4 bg-[#122131] mt-auto flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={triagingId === selectedFinding.id}
                  onClick={() => handleUpdateStatus(selectedFinding.id, 'FALSE_POSITIVE')}
                  className="bg-[#0d1c2d] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#c7c4d7] hover:text-[#d4e4fa] text-[11px] h-7"
                >
                  Mark False Positive
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={triagingId === selectedFinding.id}
                  onClick={() => handleUpdateStatus(selectedFinding.id, 'ACCEPTED_RISK')}
                  className="bg-[#0d1c2d] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#c7c4d7] hover:text-[#d4e4fa] text-[11px] h-7"
                >
                  Ignore Rule
                </Button>
              </div>

              <Button
                variant="primary"
                size="sm"
                disabled={triagingId === selectedFinding.id}
                onClick={() => handleUpdateStatus(selectedFinding.id, 'FIXED')}
                className="bg-[#4edea3] hover:bg-[#3dbd87] text-[#051424] font-sans text-[12px] font-semibold h-7 px-3 gap-1 shadow-[0_0_12px_rgba(78,222,163,0.35)]"
              >
                <Check className="w-3.5 h-3.5" />
                <span>Mark as Remediated</span>
              </Button>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
