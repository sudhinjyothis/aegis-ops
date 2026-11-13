'use client';

import React from 'react';
import Link from 'next/link';
import { Printer, Download, ArrowLeft, ShieldCheck, ShieldAlert } from 'lucide-react';
import { Button } from '@/components/ui/button';

interface PdfPrintToolbarProps {
  projectName: string;
  verdict: 'PASSED' | 'BLOCKED';
  optedInModules: string[];
  findingsCount: number;
  csvExportUrl: string;
}

export function PdfPrintToolbar({
  projectName,
  verdict,
  optedInModules,
  findingsCount,
  csvExportUrl,
}: PdfPrintToolbarProps) {
  const handlePrint = () => {
    window.print();
  };

  return (
    <div className="no-print sticky top-0 z-50 w-full bg-[#0d1c2d]/95 backdrop-blur border-b border-[#1c2b3c] px-6 py-3 shadow-lg">
      <div className="max-w-[1100px] mx-auto flex flex-wrap items-center justify-between gap-4">
        {/* Left: Back & Project Info */}
        <div className="flex items-center gap-3">
          <Link href="/reports">
            <Button
              variant="secondary"
              size="sm"
              className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#d4e4fa] text-[12px] h-8 gap-1.5"
            >
              <ArrowLeft className="w-3.5 h-3.5 text-[#908fa0]" />
              <span>Back to Reports</span>
            </Button>
          </Link>

          <div className="h-4 w-[1px] bg-[#1c2b3c]" />

          <div className="flex items-center gap-2">
            <span className="text-white text-xs font-semibold">{projectName}</span>
            <span className="text-[#908fa0] text-[11px] font-mono">({findingsCount} findings)</span>
          </div>

          <div
            className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono font-bold border ${
              verdict === 'PASSED'
                ? 'bg-[#00885d]/20 text-[#4edea3] border-[#4edea3]/30'
                : 'bg-[#93000a]/30 text-[#ffb4ab] border-[#ffb4ab]/30'
            }`}
          >
            {verdict === 'PASSED' ? (
              <ShieldCheck className="w-3.5 h-3.5 text-[#4edea3]" />
            ) : (
              <ShieldAlert className="w-3.5 h-3.5 text-[#ffb4ab]" />
            )}
            <span>Gate: {verdict}</span>
          </div>
        </div>

        {/* Right: Actions */}
        <div className="flex items-center gap-2.5">
          <a href={csvExportUrl} download>
            <Button
              variant="secondary"
              size="sm"
              className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#d4e4fa] text-[12px] h-8 gap-1.5"
            >
              <Download className="w-3.5 h-3.5 text-[#908fa0]" />
              <span>Export CSV</span>
            </Button>
          </a>

          <Button
            onClick={handlePrint}
            size="sm"
            className="bg-[#8083ff] hover:bg-[#6c70ff] text-[#051424] font-semibold text-[12px] h-8 px-4 gap-1.5 shadow-[0_0_12px_rgba(128,131,255,0.4)]"
          >
            <Printer className="w-3.5 h-3.5 fill-current" />
            <span>Save as PDF / Print</span>
          </Button>
        </div>
      </div>
    </div>
  );
}

