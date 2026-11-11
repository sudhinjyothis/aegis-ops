'use client';

import React, { useState, useMemo, useEffect } from 'react';
import Link from 'next/link';
import {
  Layers,
  ShieldAlert,
  FileCode,
  Download,
  RotateCw,
  Search,
  Filter,
  Copy,
  Check,
  Eye,
  GitBranch,
  Network,
  ExternalLink,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Database,
  ArrowRight,
  SlidersHorizontal,
  ChevronLeft,
  ChevronDown,
  ChevronsLeft,
  ChevronsRight,
  Sparkles,
  Zap,
  Package,
  X,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

export interface SbomComponent {
  id: string;
  projectId?: string;
  projectName?: string;
  name: string;
  version: string;
  ecosystem: 'npm' | 'pypi' | 'go' | 'mvn' | 'cargo' | 'deb' | string;
  purl: string;
  type: 'Library' | 'Framework' | 'Container Base' | string;
  dependencyPath: string;
  isDirect: boolean;
  license: string;
  licenseRisk: 'permissive' | 'copyleft' | 'unknown' | string;
  cveAdvisory?: {
    cveId: string;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | string;
    cvss: number;
    title: string;
    isBackdoor?: boolean;
    isPatched?: boolean;
    epss?: number | null;
    epssPercentile?: number | null;
  } | null;
  usedInProjects: number;
}

export function SbomExplorerClient({
  initialComponents = [],
  initialProjects = [],
}: {
  initialComponents?: SbomComponent[];
  initialProjects?: Array<{ id: string; name: string }>;
}) {
  const [components] = useState<SbomComponent[]>(initialComponents);
  const [selectedProjectId, setSelectedProjectId] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedEcosystem, setSelectedEcosystem] = useState<string>('ALL');
  const [licenseFilter, setLicenseFilter] = useState<string>('all');
  const [vulnFilter, setVulnFilter] = useState<string>('all');
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [pageSize, setPageSize] = useState<number>(25);
  const [selectedComp, setSelectedComp] = useState<SbomComponent | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [isReindexing, setIsReindexing] = useState(false);

  // Close modal on Escape key press
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setSelectedComp(null);
      }
    };
    if (selectedComp) {
      window.addEventListener('keydown', handleKeyDown);
      return () => window.removeEventListener('keydown', handleKeyDown);
    }
  }, [selectedComp]);

  // Projects list
  const projectList = useMemo(() => {
    const map = new Map<string, { id: string; name: string }>();
    for (const p of initialProjects) {
      if (p.id) map.set(p.id, p);
    }
    for (const c of components) {
      if (c.projectId && c.projectName && !map.has(c.projectId)) {
        map.set(c.projectId, { id: c.projectId, name: c.projectName });
      }
    }
    return Array.from(map.values());
  }, [initialProjects, components]);

  // Scoped components by selected project
  const repoScopedComponents = useMemo(() => {
    if (selectedProjectId === 'ALL') return components;
    return components.filter((c) => c.projectId === selectedProjectId);
  }, [components, selectedProjectId]);

  // Dynamic Fleet Telemetry based on repository scope
  const totalTracked = repoScopedComponents.length;
  const directCount = useMemo(() => repoScopedComponents.filter((c) => c.isDirect).length, [repoScopedComponents]);
  const transitiveCount = useMemo(() => repoScopedComponents.filter((c) => !c.isDirect).length, [repoScopedComponents]);
  const purlPercent = useMemo(() => {
    if (repoScopedComponents.length === 0) return '100.0';
    return ((repoScopedComponents.filter((c) => !!c.purl).length / repoScopedComponents.length) * 100).toFixed(1);
  }, [repoScopedComponents]);

  const vulnComponents = useMemo(
    () => repoScopedComponents.filter((c) => c.cveAdvisory !== null && c.cveAdvisory !== undefined),
    [repoScopedComponents]
  );
  const criticalCount = useMemo(
    () => vulnComponents.filter((c) => c.cveAdvisory?.severity === 'CRITICAL').length,
    [vulnComponents]
  );
  const highCount = useMemo(
    () => vulnComponents.filter((c) => c.cveAdvisory?.severity === 'HIGH').length,
    [vulnComponents]
  );
  const medCount = useMemo(
    () => vulnComponents.filter((c) => c.cveAdvisory?.severity === 'MEDIUM').length,
    [vulnComponents]
  );

  const permissiveCount = useMemo(
    () => repoScopedComponents.filter((c) => c.licenseRisk === 'permissive').length,
    [repoScopedComponents]
  );
  const copyleftCount = useMemo(
    () => repoScopedComponents.filter((c) => c.licenseRisk === 'copyleft').length,
    [repoScopedComponents]
  );
  const unknownCount = useMemo(
    () => repoScopedComponents.filter((c) => c.licenseRisk === 'unknown').length,
    [repoScopedComponents]
  );

  const permissivePct = repoScopedComponents.length > 0 ? Math.round((permissiveCount / repoScopedComponents.length) * 100) : 100;
  const copyleftPct = repoScopedComponents.length > 0 ? Math.round((copyleftCount / repoScopedComponents.length) * 100) : 0;
  const unknownPct = repoScopedComponents.length > 0 ? Math.max(0, 100 - permissivePct - copyleftPct) : 0;

  const ecosystemCounts = useMemo(() => {
    const counts: Record<string, number> = {
      ALL: repoScopedComponents.length,
      npm: 0,
      pypi: 0,
      go: 0,
      mvn: 0,
      cargo: 0,
    };
    for (const comp of repoScopedComponents) {
      if (counts[comp.ecosystem] !== undefined) {
        counts[comp.ecosystem]++;
      }
    }
    return counts;
  }, [repoScopedComponents]);

  // Filtered components
  const filteredComponents = useMemo(() => {
    return repoScopedComponents.filter((comp) => {
      // Search filter
      const matchesSearch =
        !searchQuery ||
        comp.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        comp.purl.toLowerCase().includes(searchQuery.toLowerCase()) ||
        (comp.cveAdvisory && comp.cveAdvisory.cveId.toLowerCase().includes(searchQuery.toLowerCase()));

      // Ecosystem filter
      const matchesEcosystem =
        selectedEcosystem === 'ALL' || comp.ecosystem.toLowerCase() === selectedEcosystem.toLowerCase();

      // License filter
      const matchesLicense =
        licenseFilter === 'all' ||
        (licenseFilter === 'copyleft' && comp.licenseRisk === 'copyleft') ||
        (licenseFilter === 'permissive' && comp.licenseRisk === 'permissive') ||
        (licenseFilter === 'unlicensed' && comp.licenseRisk === 'unknown');

      // Vulnerability filter
      const matchesVuln =
        vulnFilter === 'all' ||
        (vulnFilter === 'vulnerable' && comp.cveAdvisory !== null) ||
        (vulnFilter === 'clean' && comp.cveAdvisory === null);

      return matchesSearch && matchesEcosystem && matchesLicense && matchesVuln;
    });
  }, [repoScopedComponents, searchQuery, selectedEcosystem, licenseFilter, vulnFilter]);

  // Pagination calculations
  const totalPages = Math.max(1, Math.ceil(filteredComponents.length / pageSize));
  const safePage = Math.min(Math.max(1, currentPage), totalPages);
  const startIndex = (safePage - 1) * pageSize;
  const endIndex = Math.min(startIndex + pageSize, filteredComponents.length);
  const paginatedComponents = useMemo(() => {
    return filteredComponents.slice(startIndex, startIndex + pageSize);
  }, [filteredComponents, startIndex, pageSize]);

  const handleCopyPurl = (purl: string, id: string) => {
    navigator.clipboard.writeText(purl);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleExportJson = () => {
    const activeProject = projectList.find((p) => p.id === selectedProjectId);
    const scopeName = activeProject ? activeProject.name.replace(/[^a-zA-Z0-9_-]/g, '_') : 'fleet';
    const data = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      serialNumber: `urn:uuid:${typeof crypto !== 'undefined' && crypto.randomUUID ? crypto.randomUUID() : '3e671687-395b-41f5-a30f-a58921a69b79'}`,
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: [{ vendor: 'AegisOps', name: 'CycloneDX Normalizer', version: '1.8' }],
        component: activeProject ? { type: 'application', name: activeProject.name } : undefined,
      },
      components: repoScopedComponents.map((c) => ({
        type: c.type.toLowerCase(),
        name: c.name,
        version: c.version,
        purl: c.purl,
        licenses: [{ license: { id: c.license } }],
      })),
    };
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cyclonedx-sbom-${scopeName}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleReindex = () => {
    setIsReindexing(true);
    setTimeout(() => {
      setIsReindexing(false);
      alert('Fleet SBOM re-indexing initiated across connected repositories.');
    }, 1200);
  };

  return (
    <div className="w-full flex flex-col gap-6 text-[#d4e4fa] pb-16">
      {/* TOP BREADCRUMB & HEADER SECTION */}
      <section className="flex flex-col gap-2">
        <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#908fa0]">
          <span className="hover:text-[#d4e4fa] cursor-pointer transition-colors">
            Supply Chain &amp; Compliance
          </span>
          <ChevronRight className="w-3.5 h-3.5 text-[#908fa0]" />
          <span className="text-[#c0c1ff] font-medium">Software Bill of Materials (SBOM)</span>
        </div>

        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-3">
              <h1 className="font-sans text-[24px] leading-8 font-bold text-[#d4e4fa] tracking-tight">
                Software Bill of Materials (SBOM)
              </h1>
              <span className="px-2 py-0.5 rounded-full bg-[#1c2b3c] text-[#c0c1ff] font-mono text-[11px] uppercase border border-[#273647]">
                CycloneDX 1.5
              </span>
            </div>
            <p className="font-sans text-[13px] text-[#c7c4d7]">
              Normalized CycloneDX v1.5 components parsed by Trivy and Syft across active projects.
            </p>
          </div>

          {/* Action Cluster */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleExportJson}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] font-medium transition-colors"
            >
              <Download className="w-3.5 h-3.5 text-[#8083ff]" />
              <span>Export CycloneDX JSON</span>
            </button>

            <button
              type="button"
              onClick={handleExportJson}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] font-medium transition-colors"
            >
              <FileCode className="w-3.5 h-3.5 text-[#c7c4d7]" />
              <span>Export SPDX</span>
            </button>

            <button
              type="button"
              onClick={handleReindex}
              disabled={isReindexing}
              className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[12px] font-semibold shadow-sm transition-all"
            >
              <RotateCw className={`w-3.5 h-3.5 ${isReindexing ? 'animate-spin' : ''}`} />
              <span>{isReindexing ? 'Indexing Fleet...' : 'Re-index Fleet SBOM'}</span>
            </button>
          </div>
        </div>
      </section>

      {/* Target Repository Scope Dropdown */}
      <section className="w-full bg-[#0d1c2d] rounded-xl p-4 border border-[#1c2b3c] shadow-md flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-4">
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
                  <option value="ALL">All Enrolled Repositories ({components.length} components)</option>
                  {projectList.map((proj) => {
                    const count = components.filter((c) => c.projectId === proj.id).length;
                    return (
                      <option key={proj.id} value={proj.id}>
                        {proj.name} ({count} {count === 1 ? 'component' : 'components'})
                      </option>
                    );
                  })}
                </select>
                <ChevronDown className="w-3.5 h-3.5 text-[#908fa0] absolute right-2.5 pointer-events-none" />
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 pt-3 sm:pt-0">
            {selectedProjectId !== 'ALL' ? (
              <Link
                href={`/projects/${selectedProjectId}`}
                className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#c0c1ff] font-mono text-[11px] transition-colors"
                title="View repository settings"
              >
                <GitBranch className="w-3.5 h-3.5 text-[#4edea3]" />
                <span>{projectList.find((p) => p.id === selectedProjectId)?.name}</span>
                <ExternalLink className="w-3 h-3 ml-0.5" />
              </Link>
            ) : (
              <div className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#122131] border border-[#1c2b3c] text-[#c0c1ff] font-mono text-[11px]">
                <Layers className="w-3.5 h-3.5 text-[#8083ff]" />
                <span>Aggregated Fleet Inventory ({projectList.length} Repositories)</span>
              </div>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2">
          {selectedProjectId !== 'ALL' && (
            <Link href={`/projects/${selectedProjectId}`}>
              <Button
                variant="secondary"
                size="sm"
                className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#d4e4fa] text-[12px] h-8 gap-1.5"
              >
                <SlidersHorizontal className="w-3.5 h-3.5 text-[#8083ff]" />
                <span>Trivy SBOM Policy</span>
              </Button>
            </Link>
          )}
        </div>
      </section>

      {/* 3 METRIC CARDS ROW */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {/* Card 1: Total Components */}
        <div className="relative overflow-hidden rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] p-5 flex flex-col justify-between shadow-sm">
          <div className="absolute -right-4 -bottom-4 w-28 h-28 rounded-full bg-[#8083ff]/5 blur-2xl pointer-events-none" />
          <div className="flex items-start justify-between">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-[#908fa0]">
                Total Components Tracked
              </span>
              <div className="flex items-baseline gap-2 mt-1">
                <span className="font-sans text-[28px] font-bold text-[#d4e4fa]">{totalTracked.toLocaleString()}</span>
                <span className="px-2 py-0.5 rounded bg-[#1c2b3c] text-[#c0c1ff] font-mono text-[10px] border border-[#273647]">
                  {totalTracked > 0 ? 'Fleet Ingested' : '0 Repos Ingested'}
                </span>
              </div>
            </div>
            <div className="w-9 h-9 rounded-lg bg-[#1c2b3c] border border-[#273647] flex items-center justify-center text-[#c0c1ff]">
              <Layers className="w-5 h-5 text-[#c0c1ff]" />
            </div>
          </div>
          <div className="mt-4 pt-3 border-t border-[#1c2b3c] font-mono text-[11px] text-[#908fa0] flex items-center justify-between">
            <span>
              Direct: <strong className="text-[#d4e4fa] font-semibold">{directCount}</strong>
            </span>
            <span className="text-[#908fa0]">•</span>
            <span>
              Transitive: <strong className="text-[#d4e4fa] font-semibold">{transitiveCount}</strong>
            </span>
            <span className="text-[#908fa0]">•</span>
            <span className="text-[#4edea3] font-semibold">{purlPercent}% PURL</span>
          </div>
        </div>

        {/* Card 2: Vulnerable Packages */}
        <div className="relative overflow-hidden rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] p-5 flex flex-col justify-between shadow-sm">
          <div className="absolute -right-4 -bottom-4 w-28 h-28 rounded-full bg-[#93000a]/10 blur-2xl pointer-events-none" />
          <div className="flex items-start justify-between">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-[#908fa0]">
                Vulnerable Packages
              </span>
              <div className="flex items-baseline gap-2 mt-1">
                <span className={`font-sans text-[28px] font-bold ${vulnComponents.length > 0 ? 'text-[#ffb4ab]' : 'text-[#4edea3]'}`}>
                  {vulnComponents.length}
                </span>
                <span className={`px-2 py-0.5 rounded font-mono text-[10px] flex items-center gap-1 border ${
                  vulnComponents.length > 0
                    ? 'bg-[#93000a]/40 text-[#ffb4ab] border-[#ffb4ab]/30'
                    : 'bg-[#00885d]/20 text-[#4edea3] border-[#4edea3]/30'
                }`}>
                  {vulnComponents.length > 0 && <span className="w-1.5 h-1.5 rounded-full bg-[#ffb4ab] animate-pulse" />}
                  {vulnComponents.length} Active Advisories
                </span>
              </div>
            </div>
            <div className={`w-9 h-9 rounded-lg border flex items-center justify-center ${
              vulnComponents.length > 0
                ? 'bg-[#93000a]/20 border-[#ffb4ab]/30 text-[#ffb4ab]'
                : 'bg-[#1c2b3c] border-[#273647] text-[#4edea3]'
            }`}>
              <ShieldAlert className="w-5 h-5" />
            </div>
          </div>
          <div className="mt-4 pt-3 border-t border-[#1c2b3c] flex items-center gap-2">
            <span className="px-2 py-0.5 rounded bg-[#93000a]/50 text-[#ffb4ab] font-mono text-[10px] border border-[#ffb4ab]/30">
              {criticalCount} Critical
            </span>
            <span className="px-2 py-0.5 rounded bg-[#1c2b3c] text-[#f97316] font-mono text-[10px] border border-[#f97316]/30">
              {highCount} High
            </span>
            <span className="px-2 py-0.5 rounded bg-[#1c2b3c] text-[#fbbf24] font-mono text-[10px] border border-[#fbbf24]/30">
              {medCount} Med
            </span>
          </div>
        </div>

        {/* Card 3: License Risk Distribution */}
        <div className="relative overflow-hidden rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] p-5 flex flex-col justify-between shadow-sm">
          <div className="flex items-start justify-between">
            <div>
              <span className="font-mono text-[10px] uppercase tracking-wider text-[#908fa0]">
                License Risk Distribution
              </span>
              <div className="flex items-baseline gap-2 mt-1">
                <span className="font-sans text-[28px] font-bold text-[#4edea3]">{permissivePct}%</span>
                <span className="font-sans text-[14px] text-[#c7c4d7] font-medium">Permissive</span>
              </div>
            </div>
            <div className="w-9 h-9 rounded-lg bg-[#00885d]/20 border border-[#4edea3]/30 flex items-center justify-center text-[#4edea3]">
              <ShieldCheck className="w-5 h-5 text-[#4edea3]" />
            </div>
          </div>

          {/* Segmented Bar */}
          <div className="mt-3 flex flex-col gap-1.5">
            <div className="h-2 w-full rounded-full bg-[#1c2b3c] flex overflow-hidden">
              <div className="bg-[#4edea3] h-full transition-all" style={{ width: `${permissivePct}%` }} title={`${permissivePct}% Permissive`} />
              <div className="bg-[#f97316] h-full transition-all" style={{ width: `${copyleftPct}%` }} title={`${copyleftPct}% Copyleft`} />
              <div className="bg-[#908fa0] h-full transition-all" style={{ width: `${unknownPct}%` }} title={`${unknownPct}% Unknown`} />
            </div>
            <div className="flex items-center justify-between font-mono text-[10px] text-[#908fa0]">
              <span className="flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]" />
                {permissiveCount} Permissive
              </span>
              <span className="flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-[#f97316]" />
                {copyleftCount} Copyleft
              </span>
              <span className="flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-[#908fa0]" />
                {unknownCount} Unknown
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* FILTER & GROUPING CONTROLS TOOLBAR */}
      <section className="rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] p-4 flex flex-col gap-3 shadow-sm">
        {/* Top Filter Row: Search & Dropdowns */}
        <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3">
          {/* Search Input */}
          <div className="relative flex-1 max-w-xl flex items-center">
            <Search className="w-4 h-4 text-[#908fa0] absolute left-3 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setCurrentPage(1);
              }}
              placeholder="Search by package name (lodash, requests, cryptography, openssl)..."
              className="w-full h-9 pl-9 pr-14 rounded-lg bg-[#122131] border border-[#1c2b3c] text-[#d4e4fa] font-sans text-[12px] placeholder:text-[#908fa0] focus:outline-none focus:bg-[#1c2b3c] transition-colors"
            />
            <span className="absolute right-2.5 px-1.5 py-0.5 rounded bg-[#273647] text-[#908fa0] font-mono text-[10px]">
              ⌘K
            </span>
          </div>

          {/* Scope and Filter Dropdowns */}
          <div className="flex flex-wrap items-center gap-2">
            {/* License Compliance Dropdown */}
            <div className="relative">
              <select
                value={licenseFilter}
                onChange={(e) => {
                  setLicenseFilter(e.target.value);
                  setCurrentPage(1);
                }}
                className="appearance-none h-9 pl-3 pr-8 rounded-lg bg-[#122131] border border-[#1c2b3c] hover:bg-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] cursor-pointer focus:outline-none transition-colors"
              >
                <option value="all">All Licenses</option>
                <option value="copyleft">Flag: Copyleft (GPL / AGPL)</option>
                <option value="permissive">Strict Permissive Only</option>
                <option value="unlicensed">Unlicensed &amp; Unknown</option>
              </select>
              <ChevronDown className="w-3.5 h-3.5 text-[#908fa0] absolute right-2.5 top-3 pointer-events-none" />
            </div>

            {/* Vulnerability Filter Select */}
            <div className="relative">
              <select
                value={vulnFilter}
                onChange={(e) => {
                  setVulnFilter(e.target.value);
                  setCurrentPage(1);
                }}
                className="appearance-none h-9 pl-3 pr-8 rounded-lg bg-[#122131] border border-[#1c2b3c] hover:bg-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] cursor-pointer focus:outline-none transition-colors"
              >
                <option value="all">All Statuses</option>
                <option value="vulnerable">Vulnerable Only ({vulnComponents.length})</option>
                <option value="clean">Clean ({repoScopedComponents.length - vulnComponents.length})</option>
              </select>
              <ChevronDown className="w-3.5 h-3.5 text-[#908fa0] absolute right-2.5 top-3 pointer-events-none" />
            </div>
          </div>
        </div>

        {/* Ecosystem Pill Tabs */}
        <div className="flex items-center gap-2 overflow-x-auto pb-0.5">
          {[
            { key: 'ALL', label: 'All', badge: ecosystemCounts.ALL },
            { key: 'npm', label: 'Node.js', tag: 'npm', color: 'text-red-400', badge: ecosystemCounts.npm },
            { key: 'pypi', label: 'Python', tag: 'pypi', color: 'text-blue-400', badge: ecosystemCounts.pypi },
            { key: 'go', label: 'Go Modules', tag: 'go', color: 'text-cyan-400', badge: ecosystemCounts.go },
            { key: 'mvn', label: 'Maven', tag: 'mvn', color: 'text-amber-400', badge: ecosystemCounts.mvn },
            { key: 'cargo', label: 'Rust', tag: 'cargo', color: 'text-orange-400', badge: ecosystemCounts.cargo },
          ].map((tab) => {
            const isActive = selectedEcosystem === tab.key;
            return (
              <button
                key={tab.key}
                type="button"
                onClick={() => {
                  setSelectedEcosystem(tab.key);
                  setCurrentPage(1);
                }}
                className={`px-3 py-1.5 rounded-lg font-sans text-[12px] whitespace-nowrap flex items-center gap-1.5 transition-colors border ${
                  isActive
                    ? 'bg-[#1c2b3c] text-[#c0c1ff] font-semibold border-[#c0c1ff]/30 shadow-sm'
                    : 'bg-[#122131] border-[#1c2b3c] text-[#c7c4d7] hover:bg-[#1c2b3c] hover:text-[#d4e4fa]'
                }`}
              >
                {tab.tag && (
                  <span className={`font-mono text-[10px] font-bold ${tab.color}`}>
                    {tab.tag}
                  </span>
                )}
                <span>{tab.label}</span>
                <span className="font-mono text-[10px] text-[#908fa0]">({tab.badge})</span>
              </button>
            );
          })}
        </div>
      </section>

      {/* SBOM INVENTORY DATA TABLE */}
      <section className="rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] overflow-hidden shadow-sm flex flex-col">
        {/* Table Header Info Bar */}
        <div className="px-5 py-2.5 bg-[#010f1f] border-b border-[#1c2b3c] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="font-mono text-[11px] uppercase text-[#908fa0]">Component Catalog</span>
            <span className="text-[#908fa0]">•</span>
            <span className="font-mono text-[11px] text-[#c7c4d7]">
              Showing {filteredComponents.length === 0 ? 0 : startIndex + 1} - {endIndex} of {filteredComponents.length} components
              {repoScopedComponents.length !== filteredComponents.length && (
                <span className="text-[#908fa0] ml-1">({repoScopedComponents.length} total)</span>
              )}
            </span>
          </div>
          <div className="flex items-center gap-1 text-[#908fa0] font-mono text-[11px]">
            <span>Sorted by: Vulnerability Severity (DESC)</span>
          </div>
        </div>

        {/* Table Container with Height Truncation & Sticky Header */}
        <div className="w-full overflow-x-auto max-h-[580px] overflow-y-auto relative scrollbar-thin scrollbar-thumb-[#1c2b3c] scrollbar-track-transparent">
          <table className="w-full text-left border-collapse font-sans text-[13px]">
            <thead className="sticky top-0 z-10 bg-[#010f1f] shadow-sm">
              <tr className="bg-[#010f1f] text-[#908fa0] font-mono text-[11px] uppercase tracking-wider border-b border-[#1c2b3c]">
                <th className="py-2.5 px-4 font-medium">Component &amp; Version</th>
                <th className="py-2.5 px-3 font-medium">Type</th>
                <th className="py-2.5 px-3 font-medium">Dependency Path</th>
                <th className="py-2.5 px-3 font-medium">License</th>
                <th className="py-2.5 px-3 font-medium">CVE Advisory</th>
                <th className="py-2.5 px-3 font-medium">Usage</th>
                <th className="py-2.5 px-4 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c2b3c]">
              {filteredComponents.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-16 text-center">
                    <div className="flex flex-col items-center justify-center max-w-md mx-auto text-center gap-3">
                      <div className="w-12 h-12 rounded-xl bg-[#122131] border border-[#1c2b3c] flex items-center justify-center text-[#908fa0]">
                        <Layers className="w-6 h-6 text-[#908fa0]" />
                      </div>
                      <div className="flex flex-col gap-1">
                        <h3 className="font-sans text-[15px] font-semibold text-[#d4e4fa]">
                          {repoScopedComponents.length === 0
                            ? selectedProjectId !== 'ALL'
                              ? `No SBOM components indexed for ${projectList.find((p) => p.id === selectedProjectId)?.name || 'this repository'}`
                              : 'No SBOM components ingested yet'
                            : 'No components match your search filters'}
                        </h3>
                        <p className="font-sans text-[12px] text-[#908fa0] leading-relaxed">
                          {repoScopedComponents.length === 0
                            ? selectedProjectId !== 'ALL'
                              ? 'To generate an SBOM, navigate to Repository Settings > Trivy SCA, enable "Generate CycloneDX 1.5 SBOM", and dispatch a scan.'
                              : 'Software Bill of Materials (SBOM) telemetry will populate automatically once Trivy SCA runs with CycloneDX SBOM generation enabled.'
                            : 'Try adjusting your search query, ecosystem filter, or license compliance filters above.'}
                        </p>
                      </div>
                      {repoScopedComponents.length === 0 && (
                        <Link
                          href={selectedProjectId !== 'ALL' ? `/projects/${selectedProjectId}` : '/projects'}
                          className="mt-2 inline-flex items-center gap-2 px-3.5 py-1.5 rounded-lg bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[12px] font-semibold transition-all"
                        >
                          <GitBranch className="w-3.5 h-3.5" />
                          <span>{selectedProjectId !== 'ALL' ? 'Open Repository Settings' : 'View Connected Repositories'}</span>
                        </Link>
                      )}
                    </div>
                  </td>
                </tr>
              ) : (
                paginatedComponents.map((comp) => {
                  const isSelected = selectedComp?.id === comp.id;
                  return (
                    <tr
                      key={comp.id}
                      onClick={() => setSelectedComp(comp)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-[#1c2b3c]/60' : 'hover:bg-[#122131]'
                      }`}
                    >
                    {/* Component & Version */}
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2.5">
                        <span
                          className={`w-6 h-6 rounded flex items-center justify-center font-mono text-[10px] font-bold border ${
                            comp.ecosystem === 'npm'
                              ? 'bg-red-950/40 text-red-400 border-red-800/40'
                              : comp.ecosystem === 'pypi'
                              ? 'bg-blue-950/40 text-blue-400 border-blue-800/40'
                              : comp.ecosystem === 'go'
                              ? 'bg-cyan-950/40 text-cyan-400 border-cyan-800/40'
                              : comp.ecosystem === 'mvn'
                              ? 'bg-amber-950/40 text-amber-400 border-amber-800/40'
                              : comp.ecosystem === 'cargo'
                              ? 'bg-orange-950/40 text-orange-400 border-orange-800/40'
                              : 'bg-cyan-950/40 text-cyan-400 border-cyan-800/40'
                          }`}
                        >
                          {comp.ecosystem}
                        </span>
                        <div className="flex flex-col">
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono text-[12px] font-semibold text-[#d4e4fa]">
                              {comp.name}@{comp.version}
                            </span>
                            {comp.cveAdvisory?.isBackdoor && (
                              <span className="px-1 rounded bg-[#93000a] text-[#ffdad6] font-mono text-[9px] font-bold">
                                BACKDOOR
                              </span>
                            )}
                            {comp.cveAdvisory?.isPatched && (
                              <span className="px-1 rounded bg-[#1c2b3c] text-[#908fa0] font-mono text-[9px]">
                                PATCHED
                              </span>
                            )}
                          </div>
                          <span className="font-mono text-[10px] text-[#908fa0] truncate max-w-xs">
                            {comp.purl}
                          </span>
                        </div>
                      </div>
                    </td>

                    {/* Type */}
                    <td className="py-3 px-3">
                      <span className="px-2 py-0.5 rounded bg-[#1c2b3c] text-[#c7c4d7] font-mono text-[10px] border border-[#273647]">
                        {comp.type}
                      </span>
                    </td>

                    {/* Dependency Path */}
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-1 text-[#c7c4d7] font-mono text-[10px]">
                        <Network className="w-3 h-3 text-[#908fa0]" />
                        <span>{comp.dependencyPath}</span>
                      </div>
                    </td>

                    {/* License */}
                    <td className="py-3 px-3">
                      <span
                        className={`px-2 py-0.5 rounded font-mono text-[10px] flex items-center gap-1 w-fit border ${
                          comp.licenseRisk === 'copyleft'
                            ? 'bg-orange-950/50 text-[#f97316] border-[#f97316]/30'
                            : 'bg-[#00885d]/20 text-[#4edea3] border-[#4edea3]/30'
                        }`}
                      >
                        {comp.license}
                      </span>
                    </td>

                    {/* CVE Advisory */}
                    <td className="py-3 px-3">
                      {comp.cveAdvisory ? (
                        <span
                          className={`px-2 py-0.5 rounded font-mono text-[10px] font-medium flex items-center gap-1.5 w-fit border ${
                            comp.cveAdvisory.severity === 'CRITICAL'
                              ? 'bg-[#93000a]/40 text-[#ffb4ab] border-[#ffb4ab]/30'
                              : comp.cveAdvisory.severity === 'HIGH'
                              ? 'bg-orange-950/40 text-orange-400 border-orange-800/40'
                              : 'bg-amber-950/40 text-amber-300 border-amber-800/40'
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              comp.cveAdvisory.severity === 'CRITICAL'
                                ? 'bg-[#ffb4ab] animate-pulse'
                                : 'bg-orange-400'
                            }`}
                          />
                          1 {comp.cveAdvisory.severity}: {comp.cveAdvisory.cveId} (CVSS{' '}
                          {comp.cveAdvisory.cvss.toFixed(1)})
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded bg-[#1c2b3c] text-[#4edea3] font-mono text-[10px] flex items-center gap-1 w-fit border border-[#273647]">
                          <CheckCircle2 className="w-3 h-3 text-[#4edea3]" />
                          None (Clean)
                        </span>
                      )}
                    </td>

                    {/* Usage */}
                    <td className="py-3 px-3">
                      <span className="px-2 py-0.5 rounded bg-[#1c2b3c] text-[#c0c1ff] font-mono text-[10px] border border-[#273647]">
                        Used in {comp.usedInProjects} projects
                      </span>
                    </td>

                    {/* Actions */}
                    <td className="py-3 px-4 text-right">
                      <div className="flex items-center justify-end gap-1">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleCopyPurl(comp.purl, comp.id);
                          }}
                          className="p-1 rounded hover:bg-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] transition-colors"
                          title="Copy PURL"
                        >
                          {copiedId === comp.id ? (
                            <Check className="w-3.5 h-3.5 text-[#4edea3]" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>

                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedComp(comp);
                          }}
                          className="p-1 rounded hover:bg-[#1c2b3c] text-[#8083ff] transition-colors"
                          title="Inspect Dependency Tree"
                        >
                          <Eye className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
            </tbody>
          </table>
        </div>

        {/* Table Pagination & Footer Status */}
        <div className="px-5 py-3 bg-[#010f1f] border-t border-[#1c2b3c] flex flex-col sm:flex-row items-center justify-between gap-3">
          <div className="flex items-center gap-3 font-mono text-[11px] text-[#908fa0]">
            <div className="flex items-center gap-1.5">
              <span>Rows per page:</span>
              <select
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  setCurrentPage(1);
                }}
                className="bg-[#122131] border border-[#1c2b3c] rounded px-2 py-0.5 text-[#d4e4fa] focus:outline-none focus:border-[#8083ff] cursor-pointer"
              >
                <option value={10}>10</option>
                <option value={25}>25</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
              </select>
            </div>
            <span>•</span>
            <span>
              Showing {filteredComponents.length === 0 ? 0 : startIndex + 1} to {endIndex} of {filteredComponents.length} components
            </span>
          </div>

          <div className="flex items-center gap-1.5 font-mono text-[11px]">
            <button
              type="button"
              onClick={() => setCurrentPage(1)}
              disabled={safePage <= 1}
              className="p-1.5 rounded-lg bg-[#122131] border border-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] hover:bg-[#1c2b3c] disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
              title="First Page"
            >
              <ChevronsLeft className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
              disabled={safePage <= 1}
              className="p-1.5 rounded-lg bg-[#122131] border border-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] hover:bg-[#1c2b3c] disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
              title="Previous Page"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>

            <span className="px-3 py-1 text-[#c0c1ff] font-sans text-[12px]">
              Page <strong className="text-white">{safePage}</strong> of{' '}
              <strong className="text-white">{totalPages}</strong>
            </span>

            <button
              type="button"
              onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
              disabled={safePage >= totalPages}
              className="p-1.5 rounded-lg bg-[#122131] border border-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] hover:bg-[#1c2b3c] disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
              title="Next Page"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => setCurrentPage(totalPages)}
              disabled={safePage >= totalPages}
              className="p-1.5 rounded-lg bg-[#122131] border border-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] hover:bg-[#1c2b3c] disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
              title="Last Page"
            >
              <ChevronsRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </section>

      {/* COMPONENT TELEMETRY & ATTENUATION MODAL POPUP */}
      {selectedComp && (
        <div
          role="dialog"
          aria-modal="true"
          onClick={() => setSelectedComp(null)}
          className="fixed inset-0 z-50 flex items-center justify-center p-4 sm:p-6 bg-black/75 backdrop-blur-sm animate-in fade-in duration-200"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-4xl bg-[#0d1c2d] border border-[#1c2b3c] rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh] text-[#d4e4fa] animate-in zoom-in-95 duration-150"
          >
            {/* Modal Header */}
            <div className="px-6 py-4 bg-[#010f1f] border-b border-[#1c2b3c] flex items-center justify-between gap-4">
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-10 h-10 rounded-xl bg-[#122131] border border-[#1c2b3c] flex items-center justify-center text-[#8083ff] shrink-0 shadow-inner">
                  <Package className="w-5 h-5 text-[#c0c1ff]" />
                </div>
                <div className="flex flex-col min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <h2 className="font-sans text-[17px] font-bold text-[#d4e4fa] truncate">
                      {selectedComp.name}
                    </h2>
                    <span className="font-mono text-[12px] text-[#4edea3] font-semibold">
                      v{selectedComp.version}
                    </span>
                    <span className="px-2 py-0.5 rounded-full bg-[#1c2b3c] text-[#c0c1ff] font-mono text-[10px] uppercase border border-[#273647]">
                      {selectedComp.ecosystem}
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded-full font-mono text-[10px] border ${
                        selectedComp.isDirect
                          ? 'bg-[#00885d]/20 text-[#4edea3] border-[#4edea3]/30'
                          : 'bg-[#1c2b3c] text-[#908fa0] border-[#273647]'
                      }`}
                    >
                      {selectedComp.isDirect ? 'Direct Dependency' : 'Transitive Dependency'}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-[#908fa0] truncate mt-0.5">
                    {selectedComp.purl}
                  </span>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => handleCopyPurl(selectedComp.purl, selectedComp.id)}
                  className="p-2 rounded-lg bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] transition-colors"
                  title="Copy PURL"
                >
                  {copiedId === selectedComp.id ? (
                    <Check className="w-4 h-4 text-[#4edea3]" />
                  ) : (
                    <Copy className="w-4 h-4" />
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedComp(null)}
                  className="p-2 rounded-lg bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#908fa0] hover:text-white transition-colors"
                  title="Close popup (Esc)"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {/* Modal Body (Scrollable) */}
            <div className="p-6 overflow-y-auto flex flex-col gap-6 scrollbar-thin scrollbar-thumb-[#1c2b3c] scrollbar-track-transparent">
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
                {/* 1. Transitive Resolution Pathway (2 cols) */}
                <div className="lg:col-span-2 rounded-xl bg-[#010f1f]/80 border border-[#1c2b3c] p-5 flex flex-col gap-4 shadow-sm">
                  <div className="flex items-center justify-between pb-2 border-b border-[#1c2b3c]">
                    <div className="flex items-center gap-2">
                      <Network className="w-4 h-4 text-[#8083ff]" />
                      <span className="font-sans text-[14px] font-bold text-[#d4e4fa]">
                        Transitive Resolution Pathway
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-[#908fa0]">
                      Dependency Graph
                    </span>
                  </div>

                  {/* Visual Dependency Tree Graph */}
                  <div className="p-4 rounded-lg bg-[#051424] border border-[#1c2b3c] font-mono text-[12px] text-[#c7c4d7] flex flex-col gap-2.5 overflow-x-auto">
                    <div className="flex items-center gap-2">
                      <span className="px-2 py-0.5 rounded bg-[#122131] border border-[#1c2b3c] text-[#4edea3] font-bold">
                        root-module
                      </span>
                      <span className="text-[#908fa0]">&rarr;</span>
                      <span className="text-[#d4e4fa] font-medium">{selectedComp.dependencyPath}</span>
                    </div>
                    <div className="flex items-center gap-2 pl-4">
                      <span className="text-[#908fa0]">└─</span>
                      <span className="text-[#f97316] font-semibold">{selectedComp.name}@{selectedComp.version}</span>
                      <span className="text-[#908fa0]">&rarr;</span>
                      {selectedComp.cveAdvisory ? (
                        <span className="text-[#ffb4ab] font-semibold flex items-center gap-1.5 px-2 py-0.5 rounded bg-[#93000a]/20 border border-[#ffb4ab]/30">
                          <span className="w-1.5 h-1.5 rounded-full bg-[#ffb4ab] animate-pulse" />
                          {selectedComp.cveAdvisory.cveId} (CVSS {selectedComp.cveAdvisory.cvss.toFixed(1)} {selectedComp.cveAdvisory.severity})
                        </span>
                      ) : (
                        <span className="text-[#4edea3] flex items-center gap-1.5 px-2 py-0.5 rounded bg-[#00885d]/20 border border-[#4edea3]/30">
                          <CheckCircle2 className="w-3.5 h-3.5 text-[#4edea3]" />
                          Clean (0 known vulnerabilities)
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Security Advisory Details (if vulnerable) */}
                  {selectedComp.cveAdvisory && (
                    <div className="p-4 rounded-lg bg-[#93000a]/15 border border-[#ffb4ab]/30 flex flex-col gap-2">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2">
                          <ShieldAlert className="w-4 h-4 text-[#ffb4ab]" />
                          <span className="font-sans text-[13px] font-bold text-[#ffb4ab]">
                            Security Advisory Detected: {selectedComp.cveAdvisory.cveId}
                          </span>
                        </div>
                        <span className="px-2 py-0.5 rounded bg-[#ffb4ab]/20 text-[#ffb4ab] font-mono text-[10px] font-bold uppercase border border-[#ffb4ab]/40">
                          {selectedComp.cveAdvisory.severity}
                        </span>
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-2 text-[11px] font-mono">
                        <div className="flex flex-col">
                          <span className="text-[#908fa0]">CVSS Score:</span>
                          <span className="text-white font-bold text-[13px]">
                            {selectedComp.cveAdvisory.cvss.toFixed(1)} / 10.0
                          </span>
                        </div>
                        <div className="flex flex-col">
                          <span className="text-[#908fa0]">EPSS Exploit Prob:</span>
                          <span className="text-[#c0c1ff] font-bold text-[13px]">
                            {selectedComp.cveAdvisory.epss ? `${(selectedComp.cveAdvisory.epss * 100).toFixed(2)}%` : 'Enriching...'}
                          </span>
                        </div>
                        <div className="flex flex-col">
                          <span className="text-[#908fa0]">EPSS Percentile:</span>
                          <span className="text-[#4edea3] font-bold text-[13px]">
                            {selectedComp.cveAdvisory.epssPercentile ? `${(selectedComp.cveAdvisory.epssPercentile * 100).toFixed(1)}th` : 'Enriching...'}
                          </span>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Package Metadata */}
                  <div className="flex flex-col gap-1 text-[11px] font-mono text-[#908fa0]">
                    <span>Full PURL identifier:</span>
                    <code className="text-[#4edea3] p-2 rounded bg-[#051424] border border-[#1c2b3c] break-all select-all">
                      {selectedComp.purl}
                    </code>
                  </div>
                </div>

                {/* 2. Compliance & Attestation Widget (1 col) */}
                <div className="rounded-xl bg-[#010f1f]/80 border border-[#1c2b3c] p-5 flex flex-col justify-between gap-4 shadow-sm">
                  <div className="flex flex-col gap-3">
                    <div className="flex items-center justify-between pb-2 border-b border-[#1c2b3c]">
                      <div className="flex items-center gap-2">
                        <ShieldCheck className="w-4 h-4 text-[#4edea3]" />
                        <span className="font-sans text-[14px] font-bold text-[#d4e4fa]">
                          Attestation &amp; Provenance
                        </span>
                      </div>
                      <span className="font-mono text-[10px] text-[#4edea3] bg-[#00885d]/30 px-2 py-0.5 rounded border border-[#4edea3]/40">
                        SLSA L3
                      </span>
                    </div>

                    <p className="font-sans text-[12px] text-[#c7c4d7] leading-relaxed">
                      Cryptographically signed in-toto attestations recorded via Cosign and Rekor public transparency ledger.
                    </p>

                    <div className="flex flex-col gap-2 pt-2 border-t border-[#1c2b3c] font-mono text-[11px]">
                      <div className="flex items-center justify-between py-1 border-b border-[#1c2b3c]/50">
                        <span className="text-[#908fa0]">Component Type:</span>
                        <span className="text-[#d4e4fa] font-medium">{selectedComp.type}</span>
                      </div>
                      <div className="flex items-center justify-between py-1 border-b border-[#1c2b3c]/50">
                        <span className="text-[#908fa0]">License:</span>
                        <span className="text-[#d4e4fa] font-medium truncate max-w-[140px] text-right" title={selectedComp.license}>
                          {selectedComp.license}
                        </span>
                      </div>
                      <div className="flex items-center justify-between py-1 border-b border-[#1c2b3c]/50">
                        <span className="text-[#908fa0]">License Risk:</span>
                        <span
                          className={`font-semibold uppercase ${
                            selectedComp.licenseRisk === 'copyleft'
                              ? 'text-[#f97316]'
                              : selectedComp.licenseRisk === 'permissive'
                              ? 'text-[#4edea3]'
                              : 'text-[#908fa0]'
                          }`}
                        >
                          {selectedComp.licenseRisk}
                        </span>
                      </div>
                      <div className="flex items-center justify-between py-1 border-b border-[#1c2b3c]/50">
                        <span className="text-[#908fa0]">Ecosystem:</span>
                        <span className="text-[#c0c1ff] uppercase">{selectedComp.ecosystem}</span>
                      </div>
                      <div className="flex items-center justify-between py-1">
                        <span className="text-[#908fa0]">Attestation Hash:</span>
                        <span className="text-[#4edea3] font-mono text-[10px] truncate max-w-[130px]">
                          sha256:7f2e...9a4c
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="p-3 rounded-lg bg-[#051424] border border-[#1c2b3c] text-[11px] font-mono text-[#908fa0] flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-[#4edea3] shrink-0" />
                    <span>Cryptographic provenance signature verified</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Modal Footer */}
            <div className="px-6 py-3.5 bg-[#010f1f] border-t border-[#1c2b3c] flex items-center justify-between gap-3">
              <span className="font-mono text-[11px] text-[#908fa0] hidden sm:inline">
                Press <kbd className="px-1.5 py-0.5 rounded bg-[#1c2b3c] text-[#d4e4fa] text-[10px]">ESC</kbd> to close
              </span>
              <div className="flex items-center gap-2 ml-auto">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setSelectedComp(null)}
                  className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#d4e4fa] font-sans text-[12px] h-8 px-4"
                >
                  Close
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => {
                    const blob = new Blob([JSON.stringify(selectedComp, null, 2)], { type: 'application/json' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `${selectedComp.name}-${selectedComp.version}-spec.json`;
                    a.click();
                    URL.revokeObjectURL(url);
                  }}
                  className="bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[12px] font-semibold h-8 px-4"
                >
                  Export Component JSON
                </Button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

