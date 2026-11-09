'use client';

import React, { useState, useMemo } from 'react';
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
  Sparkles,
  Zap,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

export interface SbomComponent {
  id: string;
  name: string;
  version: string;
  ecosystem: 'npm' | 'pypi' | 'go' | 'mvn' | 'cargo' | 'deb';
  purl: string;
  type: 'Library' | 'Framework' | 'Container Base';
  dependencyPath: string;
  isDirect: boolean;
  license: string;
  licenseRisk: 'permissive' | 'copyleft' | 'unknown';
  cveAdvisory?: {
    cveId: string;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
    cvss: number;
    title: string;
    isBackdoor?: boolean;
    isPatched?: boolean;
  } | null;
  usedInProjects: number;
}

const REFERENCE_SBOM: SbomComponent[] = [
  {
    id: 'comp-1',
    name: 'xz-utils',
    version: '5.6.1',
    ecosystem: 'deb',
    purl: 'pkg:deb/debian/xz-utils@5.6.1?arch=amd64',
    type: 'Container Base',
    dependencyPath: 'Transitive via debian:bookworm',
    isDirect: false,
    license: 'GPL-2.0+',
    licenseRisk: 'copyleft',
    cveAdvisory: {
      cveId: 'CVE-2024-3094',
      severity: 'CRITICAL',
      cvss: 10.0,
      title: 'Backdoor in upstream xz/liblzma leading to SSH authentication bypass',
      isBackdoor: true,
    },
    usedInProjects: 4,
  },
  {
    id: 'comp-2',
    name: 'axios',
    version: '1.6.0',
    ecosystem: 'npm',
    purl: 'pkg:npm/axios@1.6.0',
    type: 'Library',
    dependencyPath: 'Direct Dependency',
    isDirect: true,
    license: 'MIT',
    licenseRisk: 'permissive',
    cveAdvisory: {
      cveId: 'CVE-2023-45857',
      severity: 'HIGH',
      cvss: 7.5,
      title: 'Cross-Site Request Forgery (CSRF) via absolute URL redirection',
    },
    usedInProjects: 14,
  },
  {
    id: 'comp-3',
    name: 'log4j-core',
    version: '2.17.1',
    ecosystem: 'mvn',
    purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1',
    type: 'Framework',
    dependencyPath: 'Transitive via spring-boot-starter',
    isDirect: false,
    license: 'Apache-2.0',
    licenseRisk: 'permissive',
    cveAdvisory: {
      cveId: 'CVE-2022-23305',
      severity: 'MEDIUM',
      cvss: 5.3,
      title: 'SQL injection flaw in JDBCAppender configuration',
      isPatched: true,
    },
    usedInProjects: 3,
  },
  {
    id: 'comp-4',
    name: 'cryptography',
    version: '41.0.3',
    ecosystem: 'pypi',
    purl: 'pkg:pypi/cryptography@41.0.3',
    type: 'Library',
    dependencyPath: 'Transitive via auth0-python',
    isDirect: false,
    license: 'Apache-2.0 / BSD',
    licenseRisk: 'permissive',
    cveAdvisory: null,
    usedInProjects: 8,
  },
  {
    id: 'comp-5',
    name: 'golang.org/x/net',
    version: 'v0.17.0',
    ecosystem: 'go',
    purl: 'pkg:golang/golang.org/x/net@v0.17.0',
    type: 'Library',
    dependencyPath: 'Direct Dependency',
    isDirect: true,
    license: 'BSD-3-Clause',
    licenseRisk: 'permissive',
    cveAdvisory: {
      cveId: 'CVE-2023-39325',
      severity: 'HIGH',
      cvss: 7.5,
      title: 'HTTP/2 Rapid Reset stream denial of service attack',
    },
    usedInProjects: 6,
  },
  {
    id: 'comp-6',
    name: 'tokio',
    version: '1.32.0',
    ecosystem: 'cargo',
    purl: 'pkg:cargo/tokio@1.32.0',
    type: 'Framework',
    dependencyPath: 'Direct Dependency',
    isDirect: true,
    license: 'MIT',
    licenseRisk: 'permissive',
    cveAdvisory: null,
    usedInProjects: 2,
  },
  {
    id: 'comp-7',
    name: 'requests',
    version: '2.31.0',
    ecosystem: 'pypi',
    purl: 'pkg:pypi/requests@2.31.0',
    type: 'Library',
    dependencyPath: 'Transitive via celery',
    isDirect: false,
    license: 'Apache-2.0',
    licenseRisk: 'permissive',
    cveAdvisory: null,
    usedInProjects: 11,
  },
  {
    id: 'comp-8',
    name: 'express',
    version: '4.18.2',
    ecosystem: 'npm',
    purl: 'pkg:npm/express@4.18.2',
    type: 'Framework',
    dependencyPath: 'Direct Dependency',
    isDirect: true,
    license: 'MIT',
    licenseRisk: 'permissive',
    cveAdvisory: {
      cveId: 'CVE-2024-29041',
      severity: 'MEDIUM',
      cvss: 6.1,
      title: 'Open redirect in res.location and res.redirect URL sanitization',
    },
    usedInProjects: 12,
  },
];

export function SbomExplorerClient() {
  const [components] = useState<SbomComponent[]>(REFERENCE_SBOM);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedEcosystem, setSelectedEcosystem] = useState<string>('ALL');
  const [licenseFilter, setLicenseFilter] = useState<string>('all');
  const [vulnFilter, setVulnFilter] = useState<string>('all');
  const [selectedComp, setSelectedComp] = useState<SbomComponent>(REFERENCE_SBOM[0]);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [isReindexing, setIsReindexing] = useState(false);

  // Filtered components
  const filteredComponents = useMemo(() => {
    return components.filter((comp) => {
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
  }, [components, searchQuery, selectedEcosystem, licenseFilter, vulnFilter]);

  const handleCopyPurl = (purl: string, id: string) => {
    navigator.clipboard.writeText(purl);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleExportJson = () => {
    const data = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79',
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: [{ vendor: 'AegisOps', name: 'CycloneDX Normalizer', version: '1.8' }],
      },
      components: components.map((c) => ({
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
    a.download = 'cyclonedx-sbom-fleet.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleReindex = () => {
    setIsReindexing(true);
    setTimeout(() => {
      setIsReindexing(false);
      alert('Fleet SBOM re-indexing initiated across 18 connected repositories.');
    }, 1200);
  };

  const ecosystemCounts = useMemo(() => {
    const counts: Record<string, number> = {
      ALL: 1420,
      npm: 584,
      pypi: 342,
      go: 218,
      mvn: 164,
      cargo: 112,
    };
    return counts;
  }, []);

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
                <span className="font-sans text-[28px] font-bold text-[#d4e4fa]">1,420</span>
                <span className="px-2 py-0.5 rounded bg-[#1c2b3c] text-[#c0c1ff] font-mono text-[10px] border border-[#273647]">
                  18 Enrolled Repos
                </span>
              </div>
            </div>
            <div className="w-9 h-9 rounded-lg bg-[#1c2b3c] border border-[#273647] flex items-center justify-center text-[#c0c1ff]">
              <Layers className="w-5 h-5 text-[#c0c1ff]" />
            </div>
          </div>
          <div className="mt-4 pt-3 border-t border-[#1c2b3c] font-mono text-[11px] text-[#908fa0] flex items-center justify-between">
            <span>
              Direct: <strong className="text-[#d4e4fa] font-semibold">312</strong>
            </span>
            <span className="text-[#908fa0]">•</span>
            <span>
              Transitive: <strong className="text-[#d4e4fa] font-semibold">1,108</strong>
            </span>
            <span className="text-[#908fa0]">•</span>
            <span className="text-[#4edea3] font-semibold">99.4% PURL</span>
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
                <span className="font-sans text-[28px] font-bold text-[#ffb4ab]">34</span>
                <span className="px-2 py-0.5 rounded bg-[#93000a]/40 text-[#ffb4ab] font-mono text-[10px] flex items-center gap-1 border border-[#ffb4ab]/30">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#ffb4ab] animate-pulse" />
                  Active Advisories
                </span>
              </div>
            </div>
            <div className="w-9 h-9 rounded-lg bg-[#93000a]/20 border border-[#ffb4ab]/30 flex items-center justify-center text-[#ffb4ab]">
              <ShieldAlert className="w-5 h-5 text-[#ffb4ab]" />
            </div>
          </div>
          <div className="mt-4 pt-3 border-t border-[#1c2b3c] flex items-center gap-2">
            <span className="px-2 py-0.5 rounded bg-[#93000a]/50 text-[#ffb4ab] font-mono text-[10px] border border-[#ffb4ab]/30">
              6 Critical
            </span>
            <span className="px-2 py-0.5 rounded bg-[#1c2b3c] text-[#f97316] font-mono text-[10px] border border-[#f97316]/30">
              14 High
            </span>
            <span className="px-2 py-0.5 rounded bg-[#1c2b3c] text-[#fbbf24] font-mono text-[10px] border border-[#fbbf24]/30">
              14 Med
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
                <span className="font-sans text-[28px] font-bold text-[#4edea3]">85%</span>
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
              <div className="bg-[#4edea3] h-full" style={{ width: '85%' }} title="85% Permissive" />
              <div className="bg-[#f97316] h-full" style={{ width: '12%' }} title="12% Copyleft" />
              <div className="bg-[#908fa0] h-full" style={{ width: '3%' }} title="3% Unknown" />
            </div>
            <div className="flex items-center justify-between font-mono text-[10px] text-[#908fa0]">
              <span className="flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]" />
                1,207 Permissive
              </span>
              <span className="flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-[#f97316]" />
                170 Copyleft
              </span>
              <span className="flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-[#908fa0]" />
                43 Unknown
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
              onChange={(e) => setSearchQuery(e.target.value)}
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
                onChange={(e) => setLicenseFilter(e.target.value)}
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
                onChange={(e) => setVulnFilter(e.target.value)}
                className="appearance-none h-9 pl-3 pr-8 rounded-lg bg-[#122131] border border-[#1c2b3c] hover:bg-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] cursor-pointer focus:outline-none transition-colors"
              >
                <option value="all">All Statuses</option>
                <option value="vulnerable">Vulnerable Only (34)</option>
                <option value="clean">Clean (1,386)</option>
              </select>
              <ChevronDown className="w-3.5 h-3.5 text-[#908fa0] absolute right-2.5 top-3 pointer-events-none" />
            </div>
          </div>
        </div>

        {/* Ecosystem Pill Tabs */}
        <div className="flex items-center gap-2 overflow-x-auto pb-0.5">
          {[
            { key: 'ALL', label: 'All', badge: '1,420' },
            { key: 'npm', label: 'Node.js', tag: 'npm', color: 'text-red-400', badge: '584' },
            { key: 'pypi', label: 'Python', tag: 'pypi', color: 'text-blue-400', badge: '342' },
            { key: 'go', label: 'Go Modules', tag: 'go', color: 'text-cyan-400', badge: '218' },
            { key: 'mvn', label: 'Maven', tag: 'mvn', color: 'text-amber-400', badge: '164' },
            { key: 'cargo', label: 'Rust', tag: 'cargo', color: 'text-orange-400', badge: '112' },
          ].map((tab) => {
            const isActive = selectedEcosystem === tab.key;
            return (
              <button
                key={tab.key}
                type="button"
                onClick={() => setSelectedEcosystem(tab.key)}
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
              Showing {filteredComponents.length} of {components.length} components
            </span>
          </div>
          <div className="flex items-center gap-1 text-[#908fa0] font-mono text-[11px]">
            <span>Sorted by: Vulnerability Severity (DESC)</span>
          </div>
        </div>

        {/* Table Container */}
        <div className="w-full overflow-x-auto">
          <table className="w-full text-left border-collapse font-sans text-[13px]">
            <thead>
              <tr className="bg-[#010f1f]/60 text-[#908fa0] font-mono text-[11px] uppercase tracking-wider border-b border-[#1c2b3c]">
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
              {filteredComponents.map((comp) => {
                const isSelected = selectedComp.id === comp.id;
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
              })}
            </tbody>
          </table>
        </div>

        {/* Table Pagination & Footer Status */}
        <div className="px-5 py-3 bg-[#010f1f] border-t border-[#1c2b3c] flex flex-col sm:flex-row items-center justify-between gap-3">
          <div className="flex items-center gap-3 font-mono text-[11px] text-[#908fa0]">
            <span>
              Rows per page: <strong className="text-[#d4e4fa]">25</strong>
            </span>
            <span>•</span>
            <span>Page 1 of 57</span>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              disabled
              className="p-1.5 rounded-lg bg-[#122131] border border-[#1c2b3c] text-[#908fa0] disabled:opacity-40"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="px-2.5 py-1 rounded-lg bg-[#8083ff] text-[#0d0096] font-mono text-[11px] font-bold">
              1
            </span>
            <button className="px-2.5 py-1 rounded-lg bg-[#122131] border border-[#1c2b3c] hover:bg-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px]">
              2
            </button>
            <button className="px-2.5 py-1 rounded-lg bg-[#122131] border border-[#1c2b3c] hover:bg-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px]">
              3
            </button>
            <span className="text-[#908fa0] px-1 font-mono text-[11px]">...</span>
            <button className="px-2.5 py-1 rounded-lg bg-[#122131] border border-[#1c2b3c] hover:bg-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px]">
              57
            </button>
            <button className="p-1.5 rounded-lg bg-[#122131] border border-[#1c2b3c] hover:bg-[#1c2b3c] text-[#d4e4fa]">
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </section>

      {/* QUICK INSPECTION TELEMETRY DRAWER */}
      <section className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        {/* Dependency Graph Pathway (2 cols) */}
        <div className="xl:col-span-2 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] p-5 flex flex-col gap-4 shadow-sm">
          <div className="flex items-center justify-between pb-2 border-b border-[#1c2b3c]">
            <div className="flex items-center gap-2">
              <Network className="w-4 h-4 text-[#8083ff]" />
              <span className="font-sans text-[14px] font-bold text-[#d4e4fa]">
                Transitive Resolution Pathway
              </span>
            </div>
            <span className="font-mono text-[11px] text-[#908fa0]">
              Selected: <strong className="text-[#c0c1ff]">{selectedComp.name}@{selectedComp.version}</strong>
            </span>
          </div>

          {/* Visual Dependency Tree Graph */}
          <div className="p-4 rounded-lg bg-[#010f1f] border border-[#1c2b3c] font-mono text-[11px] text-[#c7c4d7] flex flex-col gap-2 overflow-x-auto">
            <div className="flex items-center gap-2">
              <span className="text-[#4edea3]">api-gateway:latest</span>
              <span className="text-[#908fa0]">&rarr;</span>
              <span className="text-[#d4e4fa] font-medium">Dockerfile.prod</span>
            </div>
            <div className="flex items-center gap-2 pl-4">
              <span className="text-[#908fa0]">└─</span>
              <span className="text-[#c7c4d7]">base: debian:bookworm-slim</span>
              <span className="text-[#908fa0]">&rarr;</span>
              <span className="text-[#908fa0] text-[10px]">(glibc 2.36)</span>
            </div>
            <div className="flex items-center gap-2 pl-8">
              <span className="text-[#908fa0]">└─</span>
              <span className="text-[#f97316]">{selectedComp.name}@{selectedComp.version}</span>
              <span className="text-[#908fa0]">&rarr;</span>
              {selectedComp.cveAdvisory ? (
                <span className="text-[#ffb4ab] font-semibold flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#ffb4ab] animate-pulse" />
                  {selectedComp.cveAdvisory.cveId} (CVSS {selectedComp.cveAdvisory.cvss.toFixed(1)})
                </span>
              ) : (
                <span className="text-[#4edea3] flex items-center gap-1">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Clean (0 known vulnerabilities)
                </span>
              )}
            </div>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-[12px] font-sans text-[#c7c4d7] pt-1">
            <span>
              Remediation candidate available: Upgrade base layer to{' '}
              <code className="text-[#4edea3] font-mono px-1.5 py-0.5 rounded bg-[#1c2b3c]">
                debian:bookworm-20240408-slim
              </code>
            </span>
            <Button
              variant="primary"
              size="sm"
              onClick={() => alert(`Auto-Fix PR queued for ${selectedComp.name}!`)}
              className="bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[11px] font-semibold h-8 px-3"
            >
              Open Auto-Fix PR
            </Button>
          </div>
        </div>

        {/* Compliance & Attestation Widget */}
        <div className="rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] p-5 flex flex-col justify-between shadow-sm">
          <div className="flex flex-col gap-2">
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
              Cryptographically signed in-toto attestations recorded via Cosign and Rekor public ledger.
            </p>
          </div>

          <div className="flex flex-col gap-2 mt-4 pt-3 border-t border-[#1c2b3c] font-mono text-[11px]">
            <div className="flex items-center justify-between">
              <span className="text-[#908fa0]">Signer Key:</span>
              <span className="text-[#d4e4fa] truncate max-w-[160px]">cosign@aegisops.internal</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#908fa0]">Rekor Entry ID:</span>
              <span className="text-[#c0c1ff] truncate max-w-[160px]">242f5e...8a91b2</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[#908fa0]">Timestamp:</span>
              <span className="text-[#d4e4fa]">2024-05-18 14:28:02 UTC</span>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}

