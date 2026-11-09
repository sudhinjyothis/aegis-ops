'use client';

import React, { useState } from 'react';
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
  Filter,
  ArrowRight,
  ShieldAlert,
  Zap,
  MoreVertical,
  ChevronDown,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

export interface ProjectWithDetails {
  id: string;
  name: string;
  repoUrl: string;
  defaultBranch: string;
  description?: string | null;
  createdAt: string | Date;
  language?: string;
  policyProfile?: string;
  grade?: string;
  integrations?: Array<{
    toolId: string;
    enabled: boolean;
  }>;
  scanJobs?: Array<{
    id: string;
    status: string;
    findingsCount?: number;
    createdAt?: string;
  }>;
  findings?: Array<{
    id: string;
    severity: string;
    status: string;
  }>;
}

// Curated demo repositories from 04-repo-catalog.html
const REFERENCE_PROJECTS: ProjectWithDetails[] = [
  {
    id: 'demo',
    name: 'acme-corp/payment-gateway-api',
    repoUrl: 'https://github.com/acme-corp/payment-gateway-api',
    defaultBranch: 'main',
    language: 'Go 1.22',
    policyProfile: 'Strict DevSecOps',
    grade: 'A',
    description: 'High-throughput payment processing engine with PCI-DSS compliance hooks.',
    createdAt: new Date().toISOString(),
    integrations: [
      { toolId: 'gitleaks', enabled: true },
      { toolId: 'trivy', enabled: true },
      { toolId: 'opengrep', enabled: true },
      { toolId: 'checkov', enabled: true },
      { toolId: 'grype', enabled: true },
    ],
    findings: [],
  },
  {
    id: 'demo-auth',
    name: 'acme-corp/auth-service',
    repoUrl: 'https://github.com/acme-corp/auth-service',
    defaultBranch: 'main',
    language: 'TypeScript 5.4',
    policyProfile: 'Core Auth Gate',
    grade: 'D',
    description: 'OAuth2 and OpenID Connect identity provider for enterprise tenants.',
    createdAt: new Date().toISOString(),
    integrations: [
      { toolId: 'gitleaks', enabled: true },
      { toolId: 'trivy', enabled: true },
      { toolId: 'opengrep', enabled: true },
      { toolId: 'checkov', enabled: false },
      { toolId: 'grype', enabled: true },
    ],
    findings: [
      { id: 'f-1', severity: 'CRITICAL', status: 'OPEN' },
      { id: 'f-2', severity: 'CRITICAL', status: 'OPEN' },
      { id: 'f-3', severity: 'HIGH', status: 'OPEN' },
      { id: 'f-4', severity: 'HIGH', status: 'OPEN' },
      { id: 'f-5', severity: 'HIGH', status: 'OPEN' },
    ],
  },
  {
    id: 'demo-infra',
    name: 'acme-corp/cloud-infrastructure',
    repoUrl: 'https://github.com/acme-corp/cloud-infrastructure',
    defaultBranch: 'main',
    language: 'Terraform 1.7',
    policyProfile: 'CIS Benchmark v1.4',
    grade: 'B',
    description: 'Terraform modules and Kubernetes helm charts for multi-region AWS deployments.',
    createdAt: new Date().toISOString(),
    integrations: [
      { toolId: 'gitleaks', enabled: true },
      { toolId: 'trivy', enabled: false },
      { toolId: 'opengrep', enabled: false },
      { toolId: 'checkov', enabled: true },
      { toolId: 'grype', enabled: false },
    ],
    findings: [
      { id: 'f-6', severity: 'HIGH', status: 'OPEN' },
      { id: 'f-7', severity: 'MEDIUM', status: 'OPEN' },
    ],
  },
  {
    id: 'demo-fe',
    name: 'acme-corp/customer-portal',
    repoUrl: 'https://github.com/acme-corp/customer-portal',
    defaultBranch: 'staging',
    language: 'Next.js 14',
    policyProfile: 'OWASP Top 10 Web',
    grade: 'A',
    description: 'Customer facing web dashboard built with React and Tailwind CSS.',
    createdAt: new Date().toISOString(),
    integrations: [
      { toolId: 'gitleaks', enabled: true },
      { toolId: 'trivy', enabled: true },
      { toolId: 'opengrep', enabled: true },
      { toolId: 'checkov', enabled: false },
      { toolId: 'grype', enabled: false },
    ],
    findings: [],
  },
];

export function ProjectListClient({
  initialProjects = [],
}: {
  initialProjects?: ProjectWithDetails[];
}) {
  const router = useRouter();

  // Merge database projects with reference projects if DB has few/no repos
  const projects =
    initialProjects && initialProjects.length > 0
      ? initialProjects.map((p) => ({
          ...p,
          grade: p.findings && p.findings.some((f) => f.severity === 'CRITICAL') ? 'D' : 'A',
          language: 'TypeScript / Go',
          policyProfile: 'Default Policy',
        }))
      : REFERENCE_PROJECTS;

  const [searchQuery, setSearchQuery] = useState('');
  const [gradeFilter, setGradeFilter] = useState('ALL');
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [scanningId, setScanningId] = useState<string | null>(null);

  // Form states
  const [name, setName] = useState('');
  const [repoUrl, setRepoUrl] = useState('');
  const [defaultBranch, setDefaultBranch] = useState('main');
  const [description, setDescription] = useState('');

  const filteredProjects = projects.filter((proj) => {
    const matchesSearch =
      proj.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (proj.language && proj.language.toLowerCase().includes(searchQuery.toLowerCase())) ||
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
        alert('Scan job queued into PostgreSQL (pg-boss)!');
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
    <div className="w-full flex flex-col text-[#d4e4fa] pb-12">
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
                {projects.length} Enrolled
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
              <span>Import GitHub Repository</span>
            </Button>
          </div>
        </div>

        {/* Quick Stats Telemetry Strip */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <div className="p-4 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
              Fleet Coverage
            </span>
            <div className="flex items-baseline gap-1.5">
              <span className="font-sans text-[22px] font-bold text-[#d4e4fa]">18</span>
              <span className="font-mono text-[11px] text-[#908fa0]">/ 24 Repos</span>
            </div>
            <span className="font-mono text-[11px] text-[#4edea3] flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]"></span> 75% Enrolled
            </span>
          </div>

          <div className="p-4 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
              Fleet Security Posture
            </span>
            <div className="flex items-baseline gap-1.5">
              <span className="font-sans text-[22px] font-bold text-[#4edea3]">84%</span>
              <span className="font-mono text-[11px] text-[#908fa0]">Tier A/B</span>
            </div>
            <span className="font-mono text-[11px] text-[#908fa0] flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]"></span> 15 Passing Policies
            </span>
          </div>

          <div className="p-4 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
              Active CI/CD Gates
            </span>
            <div className="flex items-baseline gap-1.5">
              <span className="font-sans text-[22px] font-bold text-[#c0c1ff]">54</span>
              <span className="font-mono text-[11px] text-[#908fa0]">/ 72 Engines</span>
            </div>
            <span className="font-mono text-[11px] text-[#908fa0] flex items-center gap-1">
              <span className="w-1.5 h-1.5 rounded-full bg-[#c0c1ff]"></span> 6 Global Scanners
            </span>
          </div>

          <div className="p-4 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col gap-1">
            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
              Avg PR Scan Latency
            </span>
            <div className="flex items-baseline gap-1.5">
              <span className="font-sans text-[22px] font-bold text-[#d4e4fa]">4.8s</span>
              <span className="font-mono text-[11px] text-[#4edea3]">(-1.2s vs baseline)</span>
            </div>
            <span className="font-mono text-[11px] text-[#908fa0] flex items-center gap-1">
              <Zap className="w-3.5 h-3.5 text-[#4edea3]" /> Async Distributed Runner
            </span>
          </div>
        </div>

        {/* Filter & Query Control Toolbar */}
        <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3 p-2 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c]">
          <div className="flex items-center gap-2 flex-1">
            <div className="relative flex items-center flex-1">
              <Search className="w-4 h-4 text-[#908fa0] absolute left-3 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter repositories by name, language, or team..."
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
              {['ALL', 'A', 'B', 'D'].map((grade) => (
                <button
                  key={grade}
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

            {/* Quick Link to Demo Settings */}
            <Link
              href="/projects/demo"
              className="h-8 px-3 rounded bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#c0c1ff] font-mono text-[11px] flex items-center gap-1.5 transition-colors"
            >
              <SlidersHorizontal className="w-3.5 h-3.5 text-[#4edea3]" />
              <span>Demo Gating Policy</span>
            </Link>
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
              {filteredProjects.map((proj) => {
                const openCriticals =
                  proj.findings?.filter(
                    (f) => f.severity === 'CRITICAL' && f.status === 'OPEN'
                  ).length || 0;
                const openHighs =
                  proj.findings?.filter(
                    (f) => f.severity === 'HIGH' && f.status === 'OPEN'
                  ).length || 0;
                const isClean = openCriticals === 0 && openHighs === 0;

                // Target settings URL: if demo repository, use /projects/demo; otherwise /projects/${proj.id}
                const settingsUrl = proj.id.startsWith('demo') ? '/projects/demo' : `/projects/${proj.id}`;

                return (
                  <tr
                    key={proj.id}
                    className="hover:bg-[#122131] transition-colors h-14 group"
                  >
                    {/* Repository Details */}
                    <td className="px-4 py-2">
                      <div className="flex items-center gap-3">
                        <div className="w-8 h-8 rounded bg-[#1c2b3c] border border-[#273647] flex items-center justify-center text-[#908fa0]">
                          <Folder className="w-4 h-4 text-[#c0c1ff]" />
                        </div>
                        <div className="flex flex-col">
                          <div className="flex items-center gap-1.5">
                            <Link
                              href={settingsUrl}
                              className="font-sans text-[14px] font-semibold text-[#d4e4fa] hover:text-[#c0c1ff] transition-colors"
                            >
                              {proj.name}
                            </Link>
                            <span className="px-1.5 py-0.5 rounded bg-[#1c2b3c] font-mono text-[10px] text-[#908fa0]">
                              {proj.defaultBranch}
                            </span>
                          </div>
                          <div className="flex items-center gap-2 font-mono text-[11px] text-[#908fa0]">
                            <span className="flex items-center gap-1">
                              <span className="w-1.5 h-1.5 rounded-full bg-[#8083ff]" />
                              {proj.language || 'Multi-stack'}
                            </span>
                            <span>•</span>
                            <span>{proj.policyProfile || 'Strict DevSecOps'}</span>
                          </div>
                        </div>
                      </div>
                    </td>

                    {/* Active Scanners */}
                    <td className="px-4 py-2">
                      <div className="flex items-center gap-1">
                        {['GL', 'TR', 'OG', 'CK', 'GR'].map((scannerCode, idx) => {
                          const isActive =
                            proj.integrations && proj.integrations[idx]
                              ? proj.integrations[idx].enabled
                              : idx < 3;
                          return (
                            <span
                              key={scannerCode}
                              className={`px-1.5 py-0.5 rounded font-mono text-[10px] flex items-center gap-1 border ${
                                isActive
                                  ? 'bg-[#00885d]/20 text-[#4edea3] border-[#4edea3]/30'
                                  : 'bg-[#1c2b3c] text-[#908fa0] border-[#273647]'
                              }`}
                            >
                              <span
                                className={`w-1.5 h-1.5 rounded-full ${
                                  isActive ? 'bg-[#4edea3]' : 'bg-[#908fa0]'
                                }`}
                              />
                              {scannerCode}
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
                            : 'bg-[#93000a]/40 text-[#ffb4ab] border border-[#ffb4ab]/40'
                        }`}
                      >
                        {proj.grade || 'A'}
                      </span>
                    </td>

                    {/* Open Vulnerabilities */}
                    <td className="px-4 py-2">
                      {isClean ? (
                        <span className="px-2 py-0.5 rounded-full bg-[#00885d]/20 text-[#4edea3] font-mono text-[11px] flex items-center gap-1 w-max border border-[#4edea3]/30">
                          <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]"></span>
                          0 Blocker — Clean
                        </span>
                      ) : (
                        <div className="flex items-center gap-1.5">
                          {openCriticals > 0 && (
                            <span className="px-2 py-0.5 rounded-full bg-[#93000a]/40 text-[#ffb4ab] font-mono text-[11px] flex items-center gap-1 border border-[#ffb4ab]/30">
                              <span className="w-1.5 h-1.5 rounded-full bg-[#ffb4ab] animate-pulse" />
                              {openCriticals} Crit
                            </span>
                          )}
                          {openHighs > 0 && (
                            <span className="px-2 py-0.5 rounded-full bg-[#1c2b3c] text-[#c7c4d7] font-mono text-[11px] border border-[#273647]">
                              {openHighs} High
                            </span>
                          )}
                        </div>
                      )}
                    </td>

                    {/* Last Scanned */}
                    <td className="px-4 py-2 font-mono text-[11px] text-[#908fa0]">
                      <div className="flex flex-col">
                        <span className="text-[#d4e4fa]">12m ago</span>
                        <span className="text-[#908fa0]">PR #104 by @devsec</span>
                      </div>
                    </td>

                    {/* Actions */}
                    <td className="px-4 py-2 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        {/* Play Scan */}
                        <button
                          type="button"
                          onClick={() => handleTriggerScan(proj.id)}
                          disabled={scanningId === proj.id}
                          className="p-1.5 rounded hover:bg-[#1c2b3c] text-[#908fa0] hover:text-[#4edea3] transition-colors"
                          title="Trigger Instant Pipeline Scan"
                        >
                          <Play className="w-4 h-4 fill-current" />
                        </button>

                        {/* Scanner Gates Settings (Links directly to project/demo or project/id) */}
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
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Import GitHub Repository Modal */}
      {isModalOpen && (
        <div className="fixed inset-0 z-50 bg-[#010f1f]/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl max-w-md w-full p-6 shadow-2xl relative">
            <div className="flex items-center justify-between pb-3 border-b border-[#1c2b3c]">
              <h3 className="font-sans text-[16px] font-bold text-[#d4e4fa]">
                Import GitHub Repository
              </h3>
              <button
                type="button"
                onClick={() => setIsModalOpen(false)}
                className="text-[#908fa0] hover:text-[#d4e4fa]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleCreateProject} className="space-y-4 mt-4">
              <div>
                <label className="block font-mono text-[11px] text-[#908fa0] uppercase mb-1">
                  Repository Name (e.g. acme/payment-gateway-api)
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
          </div>
        </div>
      )}
    </div>
  );
}
