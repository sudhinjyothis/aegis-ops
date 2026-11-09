import * as React from 'react';
import { cn } from '@/lib/utils';
import { ShieldAlert, Copy, Check } from 'lucide-react';

export interface CodeLine {
  lineNumber: number;
  content: string;
  type?: 'normal' | 'vulnerability' | 'addition' | 'deletion';
  message?: string;
}

export interface CodeDiffViewerProps extends React.HTMLAttributes<HTMLDivElement> {
  filePath?: string;
  lines: CodeLine[];
  startLine?: number;
  highlightLine?: number;
}

export function CodeDiffViewer({
  className,
  filePath,
  lines,
  startLine,
  highlightLine,
  ...props
}: CodeDiffViewerProps) {
  const [copied, setCopied] = React.useState(false);

  const copyToClipboard = () => {
    const raw = lines.map((l) => l.content).join('\n');
    navigator.clipboard.writeText(raw);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div
      className={cn(
        'rounded-lg border border-[#1E293B] bg-[#0B0F19] text-[#F8FAFC] font-mono text-[12px] overflow-hidden flex flex-col',
        className
      )}
      {...props}
    >
      {/* File Header Bar */}
      {filePath && (
        <div className="flex items-center justify-between px-3 py-1.5 bg-[#111827] border-b border-[#1E293B] text-[11px] text-[#94A3B8]">
          <div className="flex items-center gap-2 truncate">
            <span className="text-[#6366F1] font-semibold">SRC</span>
            <span className="text-[#F8FAFC] truncate">{filePath}</span>
            {highlightLine && (
              <span className="text-[#EF4444] font-medium bg-[#450A0A] px-1.5 py-0.2 rounded border border-[#EF4444]/30">
                Line {highlightLine}
              </span>
            )}
          </div>
          <button
            onClick={copyToClipboard}
            className="flex items-center gap-1 text-[#94A3B8] hover:text-[#F8FAFC] p-1 rounded hover:bg-[#1E293B] transition-colors"
            title="Copy snippet"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-[#10B981]" /> : <Copy className="w-3.5 h-3.5" />}
          </button>
        </div>
      )}

      {/* Code Lines with 48px Gutter */}
      <div className="overflow-x-auto divide-y divide-transparent">
        {lines.map((line, idx) => {
          const isVulnerability = line.type === 'vulnerability' || line.lineNumber === highlightLine;
          const isAddition = line.type === 'addition';
          const isDeletion = line.type === 'deletion';

          return (
            <div
              key={idx}
              className={cn(
                'flex items-stretch min-h-[22px] leading-[20px] transition-colors',
                isVulnerability && 'bg-[#EF4444]/15 border-l-[3px] border-[#EF4444]',
                isAddition && 'bg-[#10B981]/10 border-l-[2px] border-[#10B981]',
                isDeletion && 'bg-[#EF4444]/10 border-l-[2px] border-[#EF4444]/60 line-through opacity-70'
              )}
            >
              {/* Line Number Gutter (48px fixed) */}
              <div className="w-12 shrink-0 select-none bg-[#111827] border-r border-[#1E293B] text-right pr-2 text-[#64748B] flex items-center justify-end font-mono text-[11px]">
                {line.lineNumber}
              </div>

              {/* Code Content */}
              <div className="flex-1 px-3 py-0.5 whitespace-pre font-mono text-[12px] text-[#F8FAFC] overflow-x-visible">
                {line.content || ' '}
              </div>

              {/* Threat Tag */}
              {isVulnerability && line.message && (
                <div className="shrink-0 flex items-center gap-1 pr-3 text-[11px] text-[#EF4444] font-medium">
                  <ShieldAlert className="w-3 h-3" />
                  <span>{line.message}</span>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

