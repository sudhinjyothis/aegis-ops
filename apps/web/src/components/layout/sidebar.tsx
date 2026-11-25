'use client';

import React, { useState, useEffect } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  Shield,
  LayoutDashboard,
  FolderGit2,
  ShieldAlert,
  SlidersHorizontal,
  Radar,
  Network,
  Settings,
  GitBranch,
  ChevronRight,
  Sparkles,
  Server,
  Activity,
  Cpu,
  HardDrive,
  Clock,
  CheckCircle2,
  AlertTriangle,
  X,
  RefreshCw,
  Flame,
  FileText,
} from 'lucide-react';

interface NavItem {
  name: string;
  href: string;
  icon: React.ComponentType<{ className?: string }>;
  badge?: string;
  badgeColor?: string;
  dot?: boolean;
}

const navigation: NavItem[] = [
  { name: 'Dashboard', href: '/', icon: LayoutDashboard },
  { name: 'Repositories', href: '/projects', icon: FolderGit2 },
  { name: 'Findings', href: '/findings', icon: ShieldAlert },
  { name: 'Scan Jobs', href: '/jobs', icon: Radar },
  { name: 'SBOM Explorer', href: '/sbom', icon: Network },
  { name: 'DAST Scanner', href: '/dast', icon: Flame, badge: 'Beta', badgeColor: 'bg-[#8083ff]/15 text-[#c0c1ff] border border-[#c0c1ff]/20' },
  { name: 'Reports', href: '/reports', icon: FileText },
  { name: 'Platform Settings', href: '/scanners', icon: Settings },
];

export interface RunnerTelemetry {
  isOnline: boolean;
  status: 'online' | 'offline' | 'error';
  version?: string;
  nodeVersion?: string;
  platform?: string;
  arch?: string;
  uptimeSeconds?: number;
  appMemoryMb?: number;
  appHeapMb?: number;
  scanners?: Record<string, boolean>;
  scannerVersions?: Record<string, string | null>;
  queueName?: string;
  lastHeartbeat?: string | null;
  heartbeatAgeSeconds?: number | null;
  message?: string;
}

export function Sidebar() {
  const pathname = usePathname();
  const [telemetry, setTelemetry] = useState<RunnerTelemetry | null>(null);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const fetchRunnerTelemetry = async () => {
    try {
      const res = await fetch('/api/system/runner', { cache: 'no-store' });
      if (res.ok) {
        const data = await res.json();
        setTelemetry(data);
      }
    } catch (err) {
      console.warn('Failed to fetch runner telemetry:', err);
    }
  };

  useEffect(() => {
    fetchRunnerTelemetry();
    const interval = setInterval(fetchRunnerTelemetry, 15000); // 15-second heartbeat poll
    return () => clearInterval(interval);
  }, []);

  const handleManualRefresh = async () => {
    setRefreshing(true);
    await fetchRunnerTelemetry();
    setTimeout(() => setRefreshing(false), 500);
  };

  const isOnline = telemetry?.isOnline ?? false;
  const version = telemetry?.version ?? 'v0.1.0';
  const readyScannersCount = telemetry?.scanners
    ? Object.values(telemetry.scanners).filter(Boolean).length
    : 0;
  const totalScannersCount = 5;

  const formatUptime = (seconds?: number) => {
    if (!seconds) return 'N/A';
    const h = Math.floor(seconds / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    return `${h}h ${m}m`;
  };

  return (
    <>
      <aside className="w-64 bg-[#0d1c2d] border-r border-[#1c2b3c] flex flex-col justify-between shrink-0 h-screen sticky top-0 shadow-[0_1px_8px_rgba(0,0,0,0.4)] select-none z-50">
        <div className="flex flex-col">
          {/* Brand Header */}
          <div className="h-16 px-5 flex items-center justify-between bg-[#010f1f] border-b border-[#1c2b3c]">
            <Link href="/" className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-lg bg-[#1c2b3c] border border-[#c0c1ff]/30 flex items-center justify-center">
                <Shield className="w-4 h-4 text-[#c0c1ff]" />
              </div>
              <span className="font-sans text-[16px] text-[#d4e4fa] tracking-tight font-bold">
                AegisOps
              </span>
            </Link>
            <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-[#273647] text-[#c7c4d7] font-semibold border border-[#1c2b3c]">
              OSS
            </span>
          </div>

          {/* Active Repository Context Quick-Switch / Settings Link */}
          <div className="px-3 pt-3">
            <Link
              href="/projects"
              title="Browse and enroll repositories"
              className="p-2 rounded-lg bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] flex items-center justify-between transition-colors group cursor-pointer"
            >
              <div className="flex items-center gap-2 overflow-hidden">
                <GitBranch className="w-4 h-4 text-[#8083ff] shrink-0" />
                <div className="flex flex-col truncate">
                  <span className="font-sans text-[12px] text-[#d4e4fa] font-medium truncate group-hover:text-[#c0c1ff] transition-colors">
                    Enrolled Repositories
                  </span>
                  <span className="font-mono text-[10px] text-[#908fa0]">
                    Fleet Overview
                  </span>
                </div>
              </div>
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#1c2b3c] text-[#908fa0] group-hover:text-[#d4e4fa] border border-[#273647]">
                View
              </span>
            </Link>
          </div>

          {/* Section Heading */}
          <div className="px-5 pt-4 pb-1.5">
            <span className="font-mono text-[10px] uppercase tracking-wider text-[#908fa0]">
              Platform Control
            </span>
          </div>

          {/* Nav Links */}
          <nav className="flex flex-col px-3 gap-1">
            {navigation.map((item) => {
              const isActive =
                item.href === '/'
                  ? pathname === '/'
                  : pathname.startsWith(item.href.split('?')[0]);
              const Icon = item.icon;

              return (
                <Link
                  key={item.name}
                  href={item.href}
                  className={`flex items-center justify-between px-3 py-2 rounded-lg transition-colors text-[13px] font-sans ${
                    isActive
                      ? 'bg-[#1c2b3c] text-[#c0c1ff] font-semibold shadow-sm border border-[#c0c1ff]/20'
                      : 'text-[#c7c4d7] hover:bg-[#1c2b3c] hover:text-[#d4e4fa]'
                  }`}
                >
                  <div className="flex items-center gap-2.5">
                    <Icon className={`w-4 h-4 ${isActive ? 'text-[#c0c1ff]' : 'text-[#908fa0]'}`} />
                    <span>{item.name}</span>
                  </div>

                  {item.badge && (
                    <span
                      className={`font-mono text-[10px] px-1.5 py-0.5 rounded ${
                        item.badgeColor || 'bg-[#1c2b3c] text-[#908fa0]'
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}

                  {item.dot && (
                    <span className="w-2 h-2 rounded-full bg-[#4edea3] animate-pulse" />
                  )}
                </Link>
              );
            })}
          </nav>
        </div>

        {/* Live Runner Status Footer (Clickable to open Telemetry Health Check) */}
        <div
          onClick={() => setIsModalOpen(true)}
          role="button"
          tabIndex={0}
          title="Click to view runner telemetry and scanner health check"
          className="p-3 m-3 rounded-lg bg-[#010f1f] hover:bg-[#051424] border border-[#1c2b3c] hover:border-[#8083ff]/40 transition-all cursor-pointer group"
        >
          <div className="flex items-center justify-between mb-1">
            <div className="flex items-center gap-1.5">
              <span className="relative flex h-2 w-2">
                {isOnline && (
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#4edea3] opacity-75" />
                )}
                <span
                  className={`relative inline-flex rounded-full h-2 w-2 ${
                    isOnline
                      ? 'bg-[#4edea3] shadow-[0_0_8px_rgba(78,222,163,0.8)]'
                      : 'bg-[#ffb4ab]'
                  }`}
                />
              </span>
              <span
                className={`font-mono text-[10px] uppercase font-semibold tracking-wide ${
                  isOnline ? 'text-[#4edea3]' : 'text-[#ffb4ab]'
                }`}
              >
                {isOnline ? 'Runner Active' : 'Runner Offline'}
              </span>
            </div>
            {isOnline && telemetry?.heartbeatAgeSeconds !== null && telemetry?.heartbeatAgeSeconds !== undefined && (
              <span className="font-mono text-[10px] text-[#908fa0]">
                {telemetry.heartbeatAgeSeconds}s ago
              </span>
            )}
          </div>
          <div className="font-sans text-[12px] text-[#d4e4fa] font-medium truncate flex items-center justify-between">
            <span>{isOnline ? 'Security Runner: Online' : 'Security Runner: Offline'}</span>
            <span className="text-[10px] font-mono text-[#8083ff] opacity-0 group-hover:opacity-100 transition-opacity">
              Health &rarr;
            </span>
          </div>
          <div className="font-mono text-[10px] text-[#908fa0] mt-0.5 flex items-center justify-between">
            <span>
              {isOnline
                ? `${readyScannersCount} of ${totalScannersCount} Engines Ready`
                : 'Awaiting Check-in'}
            </span>
            <span>{version}</span>
          </div>
        </div>
      </aside>

      {/* Runner Telemetry & Health Check Modal */}
      {isModalOpen && (
        <div className="fixed inset-0 z-50 bg-[#010f1f]/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl max-w-lg w-full p-6 shadow-2xl relative flex flex-col">
            {/* Modal Header */}
            <div className="flex items-center justify-between pb-3 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-[#1c2b3c] border border-[#273647] flex items-center justify-center text-[#8083ff]">
                  <Activity className="w-4 h-4" />
                </div>
                <div className="flex flex-col">
                  <h3 className="font-sans text-[15px] font-bold text-[#d4e4fa]">
                    Runner Telemetry &amp; Health Check
                  </h3>
                  <span className="font-mono text-[11px] text-[#908fa0]">
                    Application runtime metrics &amp; scanner engine availability
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setIsModalOpen(false)}
                className="text-[#908fa0] hover:text-[#d4e4fa]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="py-4 space-y-4">
              {/* Overall Status Banner */}
              <div
                className={`p-3 rounded-lg border flex items-center justify-between ${
                  isOnline
                    ? 'bg-[#00885d]/15 border-[#4edea3]/30 text-[#4edea3]'
                    : 'bg-[#93000a]/20 border-[#ffb4ab]/30 text-[#ffb4ab]'
                }`}
              >
                <div className="flex items-center gap-2">
                  <span className="relative flex h-2.5 w-2.5">
                    {isOnline && (
                      <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#4edea3] opacity-75" />
                    )}
                    <span
                      className={`relative inline-flex rounded-full h-2.5 w-2.5 ${
                        isOnline ? 'bg-[#4edea3]' : 'bg-[#ffb4ab]'
                      }`}
                    />
                  </span>
                  <span className="font-sans text-[13px] font-semibold">
                    {isOnline
                      ? 'Runner Daemon Healthy & Listening'
                      : 'Runner Offline or Heartbeat Expired'}
                  </span>
                </div>
                <span className="font-mono text-[11px]">
                  {telemetry?.heartbeatAgeSeconds !== null &&
                  telemetry?.heartbeatAgeSeconds !== undefined
                    ? `Heartbeat: ${telemetry.heartbeatAgeSeconds}s ago`
                    : 'No heartbeat'}
                </span>
              </div>

              {/* Application Runtime Metrics */}
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c] flex flex-col gap-1">
                  <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider flex items-center gap-1">
                    <Activity className="w-3 h-3 text-[#8083ff]" /> Queue Listener
                  </span>
                  <span className="font-mono text-[12px] text-[#d4e4fa] font-bold truncate">
                    {telemetry?.queueName || 'aegisops-scan-jobs'}
                  </span>
                  <span className="font-mono text-[10px] text-[#4edea3]">
                    {isOnline ? 'Active (PostgreSQL pg-boss)' : 'Disconnected'}
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c] flex flex-col gap-1">
                  <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider flex items-center gap-1">
                    <Server className="w-3 h-3 text-[#4edea3]" /> Runtime Engine
                  </span>
                  <span className="font-mono text-[12px] text-[#d4e4fa] font-bold">
                    {telemetry?.nodeVersion || 'Node.js'}
                  </span>
                  <span className="font-mono text-[10px] text-[#908fa0] capitalize">
                    {telemetry?.platform || 'linux'} ({telemetry?.arch || 'x64'})
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c] flex flex-col gap-1">
                  <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider flex items-center gap-1">
                    <HardDrive className="w-3 h-3 text-[#c0c1ff]" /> Process Memory
                  </span>
                  <span className="font-mono text-[12px] text-[#d4e4fa] font-bold">
                    {telemetry?.appMemoryMb ? `${telemetry.appMemoryMb} MB RSS` : 'Active'}
                  </span>
                  <span className="font-mono text-[10px] text-[#908fa0]">
                    {telemetry?.appHeapMb ? `${telemetry.appHeapMb} MB Heap Used` : 'Allocated'}
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c] flex flex-col gap-1">
                  <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider flex items-center gap-1">
                    <Clock className="w-3 h-3 text-[#ffa726]" /> Process Uptime
                  </span>
                  <span className="font-mono text-[12px] text-[#d4e4fa] font-bold">
                    {formatUptime(telemetry?.uptimeSeconds)}
                  </span>
                  <span className="font-mono text-[10px] text-[#908fa0]">
                    Daemon Lifecycle
                  </span>
                </div>
              </div>

              {/* Scanner Engine Binary Verification */}
              <div className="p-3.5 rounded-lg bg-[#010f1f] border border-[#1c2b3c] space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider block">
                    Security Scanner Engine Binaries
                  </span>
                  <span className="font-mono text-[10px] text-[#8083ff]">
                    {readyScannersCount} / {totalScannersCount} Installed
                  </span>
                </div>
                <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                  {[
                    { key: 'gitleaks', name: 'Gitleaks (Secrets)' },
                    { key: 'trivy', name: 'Trivy (SCA/SBOM)' },
                    { key: 'opengrep', name: 'Opengrep (SAST)' },
                    { key: 'checkov', name: 'Checkov (IaC)' },
                    { key: 'nuclei', name: 'Nuclei (DAST)' },
                  ].map((engine) => {
                    const isAvail = telemetry?.scanners
                      ? Boolean(telemetry.scanners[engine.key])
                      : false;

                    return (
                      <div
                        key={engine.key}
                        className="flex items-center justify-between p-2 rounded bg-[#0d1c2d] border border-[#1c2b3c]"
                      >
                        <span className="text-[#d4e4fa] text-[11px] truncate">
                          {engine.name}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${
                            isAvail
                              ? 'bg-[#00885d]/30 text-[#4edea3] border border-[#4edea3]/30'
                              : 'bg-[#1c2b3c] text-[#908fa0] border border-[#273647]'
                          }`}
                        >
                          {isAvail ? 'READY' : 'NOT CONFIGURED'}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>

            {/* Modal Footer */}
            <div className="flex items-center justify-between pt-3 border-t border-[#1c2b3c]">
              <span className="font-mono text-[10px] text-[#908fa0]">
                AegisOps Security Engine {version}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleManualRefresh}
                  disabled={refreshing}
                  className="px-3 py-1.5 rounded-lg bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#c7c4d7] hover:text-[#d4e4fa] font-mono text-[11px] flex items-center gap-1.5 transition-colors"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
                  <span>Refresh</span>
                </button>
                <button
                  type="button"
                  onClick={() => setIsModalOpen(false)}
                  className="px-4 py-1.5 rounded-lg bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[12px] font-semibold transition-colors"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
