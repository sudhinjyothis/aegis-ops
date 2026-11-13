'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { Download, ArrowLeft, ShieldCheck, ShieldAlert, FileDown, Printer, Loader2 } from 'lucide-react';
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
  const [isGeneratingPdf, setIsGeneratingPdf] = useState(false);

  const handleDownloadPdf = async () => {
    setIsGeneratingPdf(true);
    const originalScrollY = window.scrollY;

    try {
      const { default: html2canvas } = await import('html2canvas');
      const { default: jsPDF } = await import('jspdf');

      // Scroll to top to ensure clean coordinate mapping
      window.scrollTo(0, 0);

      // Query all distinct report pages
      const pageElements = Array.from(
        document.querySelectorAll<HTMLElement>('.pdf-page')
      );

      const pdf = new jsPDF({
        orientation: 'portrait',
        unit: 'mm',
        format: 'a4',
        compress: true,
      });
      const pdfWidth = 210;
      const pdfHeight = 297;

      if (pageElements.length > 0) {
        // Render each page individually to stay well within canvas memory boundaries
        for (let i = 0; i < pageElements.length; i++) {
          const pageEl = pageElements[i];
          if (i > 0) {
            pdf.addPage('a4', 'portrait');
          }

          const canvas = await html2canvas(pageEl, {
            scale: 2,
            useCORS: true,
            logging: false,
            backgroundColor: '#ffffff',
          });

          const imgData = canvas.toDataURL('image/jpeg', 0.95);
          pdf.addImage(imgData, 'JPEG', 0, 0, pdfWidth, pdfHeight, undefined, 'FAST');
        }
      } else {
        // Fallback for single printable container
        const reportElement = document.getElementById('report-printable-area');
        if (!reportElement) {
          window.print();
          return;
        }

        const canvas = await html2canvas(reportElement, {
          scale: 1.5,
          useCORS: true,
          logging: false,
          backgroundColor: '#ffffff',
        });

        const imgData = canvas.toDataURL('image/jpeg', 0.95);
        pdf.addImage(imgData, 'JPEG', 0, 0, pdfWidth, pdfHeight, undefined, 'FAST');
      }

      const cleanProject = projectName.replace(/[^a-zA-Z0-9_-]/g, '_');
      const dateStr = new Date().toISOString().slice(0, 10);
      const filename = `aegisops-security-assessment-${cleanProject}-${dateStr}.pdf`;

      pdf.save(filename);
    } catch (err) {
      console.error('Direct PDF download error:', err);
      // Fallback to browser print if canvas fails
      window.print();
    } finally {
      window.scrollTo(0, originalScrollY);
      setIsGeneratingPdf(false);
    }
  };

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
            variant="secondary"
            size="sm"
            className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#908fa0] hover:text-[#d4e4fa] text-[12px] h-8 px-3 gap-1.5"
            title="Open browser print dialog"
          >
            <Printer className="w-3.5 h-3.5" />
            <span>Print Dialog</span>
          </Button>

          {/* Primary 1-Click PDF Download Button */}
          <Button
            onClick={handleDownloadPdf}
            disabled={isGeneratingPdf}
            size="sm"
            className="bg-[#8083ff] hover:bg-[#6c70ff] text-[#051424] font-bold text-[12px] h-8 px-4 gap-1.5 shadow-[0_0_12px_rgba(128,131,255,0.4)] disabled:opacity-70 transition-all cursor-pointer"
          >
            {isGeneratingPdf ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span>Generating PDF...</span>
              </>
            ) : (
              <>
                <FileDown className="w-3.5 h-3.5 fill-current" />
                <span>Download PDF Report</span>
              </>
            )}
          </Button>
        </div>
      </div>
    </div>
  );
}
