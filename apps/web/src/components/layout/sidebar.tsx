'use client';

import React from 'react';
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
} from 'lucide-react';

const navigation = [
  { name: 'Dashboard', href: '/', icon: LayoutDashboard },
  { name: 'Repositories', href: '/projects', icon: FolderGit2, badge: '24' },
  { name: 'Findings', href: '/findings', icon: ShieldAlert, badge: '2 Critical', badgeColor: 'bg-[#93000a] text-[#ffdad6]' },
  { name: 'Repo Settings', href: '/projects/demo', icon: SlidersHorizontal, badge: '6 active', badgeColor: 'bg-[#00885d]/30 text-[#4edea3]' },
  { name: 'Scan Jobs', href: '/jobs', icon: Radar, dot: true },
  { name: 'SBOM Explorer', href: '/sbom', icon: Network },
  { name: 'Platform Settings', href: '/scanners', icon: Settings },
];

export function Sidebar() {
  const pathname = usePathname();

  return (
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
            href="/projects/demo"
            title="Configure scanner integrations & gating rules"
            className="p-2 rounded-lg bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] flex items-center justify-between transition-colors group cursor-pointer"
          >
            <div className="flex items-center gap-2 overflow-hidden">
              <GitBranch className="w-4 h-4 text-[#4edea3] shrink-0" />
              <div className="flex flex-col truncate">
                <span className="font-sans text-[12px] text-[#d4e4fa] font-medium truncate group-hover:text-[#c0c1ff] transition-colors">
                  org/payment-gateway
                </span>
                <span className="font-mono text-[10px] text-[#4edea3] flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3] inline-block animate-pulse" />
                  main
                </span>
              </div>
            </div>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#1c2b3c] text-[#908fa0] group-hover:text-[#d4e4fa] border border-[#273647]">
              Settings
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

      {/* EC2 Runner Status Footer */}
      <div className="p-3 m-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c]">
        <div className="flex items-center justify-between mb-1">
          <div className="flex items-center gap-1.5">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#4edea3] opacity-75" />
              <span className="relative inline-flex rounded-full h-2 w-2 bg-[#4edea3] shadow-[0_0_8px_rgba(78,222,163,0.8)]" />
            </span>
            <span className="font-mono text-[10px] text-[#4edea3] uppercase font-semibold">
              Runner Active
            </span>
          </div>
          <span className="font-mono text-[10px] text-[#908fa0]">ap-southeast-2</span>
        </div>
        <div className="font-sans text-[12px] text-[#d4e4fa] font-medium truncate">
          EC2 Worker: Online
        </div>
        <div className="font-mono text-[10px] text-[#908fa0] mt-0.5">
          2 vCPU / 2GB • v2.14.0
        </div>
      </div>
    </aside>
  );
}
