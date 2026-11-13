'use client';

import React, { useEffect } from 'react';
import { usePathname } from 'next/navigation';
import { Sidebar } from './sidebar';

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const isAuthPage = pathname === '/login' || pathname === '/change-password';
  const isStandalonePage =
    isAuthPage ||
    pathname?.startsWith('/reports/findings/pdf') ||
    pathname?.startsWith('/reports/sbom/pdf');

  useEffect(() => {
    // 1. Detect browser Back-Forward cache (bfcache) restoration
    const handlePageShow = (event: PageTransitionEvent) => {
      if (event.persisted) {
        window.location.reload();
      }
    };
    window.addEventListener('pageshow', handlePageShow);

    // 2. Client-side revalidation guard for protected dashboard pages
    if (!isAuthPage) {
      fetch('/api/auth/me', { cache: 'no-store' })
        .then((res) => {
          if (!res.ok) {
            window.location.replace('/login');
          }
        })
        .catch(() => {
          window.location.replace('/login');
        });
    }

    return () => {
      window.removeEventListener('pageshow', handlePageShow);
    };
  }, [pathname, isAuthPage]);

  if (isStandalonePage) {
    return (
      <main className="min-h-screen w-full bg-[#051424] text-[#d4e4fa]">
        {children}
      </main>
    );
  }

  return (
    <div className="flex min-h-screen w-full">
      <Sidebar />
      <main className="flex-1 flex flex-col min-w-0 overflow-y-auto bg-[#0B0F19]">
        {children}
      </main>
    </div>
  );
}
