'use client';

import React from 'react';
import {
  Search,
  Building2,
  ChevronDown,
  Bell,
  Zap,
  User,
  ShieldAlert,
} from 'lucide-react';
import { Input } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import Link from 'next/link';

interface HeaderProps {
  title?: string;
  subtitle?: string;
  criticalCount?: number;
  actions?: React.ReactNode;
}

export function Header({
  title,
  subtitle,
  criticalCount = 3,
  actions,
}: HeaderProps) {
  return (
    <header className="h-16 border-b border-[#1c2b3c] bg-[#010f1f]/90 backdrop-blur-xl px-6 flex items-center justify-between sticky top-0 z-30 shadow-[0_1px_8px_rgba(0,0,0,0.3)]">
      {/* Left: Org Selector & Search */}
      <div className="flex items-center gap-4">
        {/* Tenant / Organization Selector */}
        <button
          type="button"
          className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0d1c2d] hover:bg-[#1c2b3c] text-[#d4e4fa] border border-[#1c2b3c] transition-colors"
        >
          <Building2 className="w-4 h-4 text-[#c0c1ff]" />
          <span className="font-sans text-[13px] font-semibold">Acme Corp Security</span>
          <ChevronDown className="w-3.5 h-3.5 text-[#908fa0]" />
        </button>

        {/* Global Search Bar */}
        <div className="relative w-72 lg:w-96">
          <Input
            placeholder="Search CVE, repository, or rule..."
            shortcut="⌘K"
            icon={<Search className="w-4 h-4 text-[#908fa0]" />}
            className="bg-[#0d1c2d] border-[#1c2b3c] text-[#d4e4fa] placeholder-[#908fa0] focus:bg-[#122131]"
          />
        </div>
      </div>

      {/* Right: Quick Telemetry, Actions & Profile */}
      <div className="flex items-center gap-4">
        {/* Quick Critical Counter */}
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#0d1c2d] border border-[#1c2b3c] font-mono text-[11px] text-[#ffb4ab]">
            <ShieldAlert className="w-3.5 h-3.5 text-[#ffb4ab]" />
            <span className="font-semibold">{criticalCount} Critical</span>
          </div>

          {/* Notifications */}
          <button
            type="button"
            aria-label="Notifications"
            className="relative p-1.5 rounded-lg hover:bg-[#1c2b3c] text-[#c7c4d7] hover:text-[#d4e4fa] transition-colors"
          >
            <Bell className="w-4 h-4" />
            <span className="absolute top-1 right-1 w-2 h-2 rounded-full bg-[#ffb4ab] ring-2 ring-[#010f1f]" />
          </button>
        </div>

        {/* Trigger Global Scan CTA */}
        <Link href="/projects">
          <Button
            variant="primary"
            className="bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[13px] font-semibold h-8 px-3 gap-1.5 shadow-[0_0_12px_rgba(128,131,255,0.35)] transition-all"
          >
            <Zap className="w-3.5 h-3.5 fill-current" />
            <span>Trigger Global Scan</span>
          </Button>
        </Link>

        {/* User Profile Avatar */}
        <div className="w-7 h-7 rounded-full bg-[#c0c1ff] flex items-center justify-center text-[#1000a9] font-sans font-bold text-xs select-none">
          <User className="w-4 h-4" />
        </div>

        {actions}
      </div>
    </header>
  );
}
