'use client';

import React, { useState, useEffect } from 'react';
import {
  Search,
  Building2,
  ChevronDown,
  Bell,
  Zap,
  User,
  ShieldAlert,
  LogOut,
  ShieldCheck,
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
  criticalCount = 0,
  actions,
}: HeaderProps) {
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [currentUser, setCurrentUser] = useState<{
    username: string;
    role: string;
    name?: string | null;
  } | null>(null);

  useEffect(() => {
    fetch('/api/auth/me')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data && data.user) {
          setCurrentUser(data.user);
        }
      })
      .catch(() => {});
  }, []);

  const handleLogout = async () => {
    try {
      await fetch('/api/auth/logout', { method: 'POST' });
    } finally {
      window.location.replace('/login');
    }
  };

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
          <span className="font-sans text-[13px] font-semibold">AegisOps Security</span>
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

        {/* User Profile Avatar with Dropdown */}
        <div className="relative">
          <button
            type="button"
            onClick={() => setUserMenuOpen(!userMenuOpen)}
            className="flex items-center gap-2 p-1 rounded-lg hover:bg-[#1c2b3c] transition-colors focus:outline-none"
          >
            <div className="w-7 h-7 rounded-full bg-[#c0c1ff] flex items-center justify-center text-[#1000a9] font-sans font-bold text-xs select-none">
              {currentUser?.username ? currentUser.username[0].toUpperCase() : <User className="w-4 h-4" />}
            </div>
            <div className="hidden md:flex flex-col text-left">
              <span className="font-mono text-xs font-semibold text-[#d4e4fa]">
                {currentUser?.username || 'admin'}
              </span>
              <span className="font-mono text-[10px] text-[#4edea3]">
                {currentUser?.role || 'admin'}
              </span>
            </div>
            <ChevronDown className="w-3.5 h-3.5 text-[#908fa0]" />
          </button>

          {/* Dropdown Menu */}
          {userMenuOpen && (
            <div className="absolute right-0 mt-2 w-56 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] shadow-2xl py-2 z-50">
              <div className="px-3 py-2 border-b border-[#1c2b3c]">
                <div className="font-sans text-xs font-semibold text-[#d4e4fa] flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-[#4edea3]" />
                  <span>{currentUser?.name || 'AegisOps Super Admin'}</span>
                </div>
                <div className="font-mono text-[11px] text-[#908fa0]">
                  @{currentUser?.username || 'admin'}
                </div>
              </div>

              <div className="py-1">
                <Link
                  href="/change-password"
                  onClick={() => setUserMenuOpen(false)}
                  className="flex items-center gap-2 px-3 py-2 text-xs text-[#c7c4d7] hover:bg-[#1c2b3c] hover:text-[#d4e4fa] transition-colors"
                >
                  <ShieldAlert className="w-3.5 h-3.5 text-[#8083ff]" />
                  <span>Change Password</span>
                </Link>

                <button
                  type="button"
                  onClick={handleLogout}
                  className="w-full flex items-center gap-2 px-3 py-2 text-xs text-[#ffb4ab] hover:bg-[#93000a]/20 hover:text-[#ffdad6] transition-colors text-left"
                >
                  <LogOut className="w-3.5 h-3.5 text-[#ffb4ab]" />
                  <span>Sign Out</span>
                </button>
              </div>
            </div>
          )}
        </div>

        {actions}
      </div>
    </header>
  );
}
