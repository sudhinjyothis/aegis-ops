'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { Download, ArrowLeft, Network, FileDown, Printer, Loader2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';

interface SbomPdfToolbarProps {
  projectName: string;
  totalComponents: number;
  permissiveCount: number;
  copyleftCount: number;
  csvExportUrl: string;
}

export function SbomPdfToolbar({
  projectName,
  totalComponents,
  permissiveCount,
  copyleftCount,
  csvExportUrl,
}: SbomPdfToolbarProps) {
  const [isGeneratingPdf, setIsGeneratingPdf] = useState(false);

  const handleDownloadPdf = async () => {
    setIsGeneratingPdf(true);
    const originalScrollY = window.scrollY;

    try {
      const { default: html2canvas } = await import('html2canvas');
      const { default: jsPDF } = await import('jspdf');

      window.scrollTo(0, 0);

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
      const filename = `aegisops-sbom-${cleanProject}-${dateStr}.pdf`;

      pdf.save(filename);
    } catch (err) {
      console.error('Direct SBOM PDF download error:', err);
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
            <span className="text-[#908fa0] text-[11px] font-mono">({totalComponents} components)</span>
          </div>

          <div
            className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono font-bold border ${
              copyleftCount > 0
                ? 'bg-[#ca8a04]/20 text-[#facc15] border-[#facc15]/30'
                : 'bg-[#00885d]/20 text-[#4edea3] border-[#4edea3]/30'
            }`}
          >
            {copyleftCount > 0 ? (
              <ShieldAlert className="w-3.5 h-3.5 text-[#facc15]" />
            ) : (
              <ShieldCheck className="w-3.5 h-3.5 text-[#4edea3]" />
            )}
            <span>
              {copyleftCount > 0 ? `${copyleftCount} Copyleft Review` : 'Permissive Open Source'}
            </span>
          </div>
        </div>

        {/* Right: Actions */}
        <div className="flex items-center gap-2.5">
          {/* Download CSV */}
          <a href={csvExportUrl} download>
            <Button
              variant="secondary"
              size="sm"
              className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#d4e4fa] text-[12px] h-8 gap-1.5"
            >
              <FileDown className="w-3.5 h-3.5 text-[#8083ff]" />
              <span>Export CSV</span>
            </Button>
          </a>

          {/* Browser Print */}
          <Button
            variant="secondary"
            size="sm"
            onClick={handlePrint}
            className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#d4e4fa] text-[12px] h-8 gap-1.5"
          >
            <Printer className="w-3.5 h-3.5 text-[#908fa0]" />
            <span>Print</span>
          </Button>

          {/* Direct PDF Download */}
          <Button
            size="sm"
            onClick={handleDownloadPdf}
            disabled={isGeneratingPdf}
            className="bg-[#8083ff] hover:bg-[#6c70ff] text-[#051424] font-bold text-[12px] h-8 gap-1.5 shadow-[0_0_12px_rgba(128,131,255,0.4)]"
          >
            {isGeneratingPdf ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                <span>Generating PDF...</span>
              </>
            ) : (
              <>
                <Download className="w-3.5 h-3.5" />
                <span>Download PDF</span>
              </>
            )}
          </Button>
        </div>
      </div>
    </div>
  );
}

