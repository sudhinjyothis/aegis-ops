'use client';

import React, { useState, useEffect, useRef, useMemo } from 'react';
import Link from 'next/link';
import {
  Terminal,
  Play,
  RotateCw,
  XCircle,
  CheckCircle2,
  AlertTriangle,
  Clock,
  Cpu,
  Search,
  Copy,
  Check,
  Download,
  ExternalLink,
  GitBranch,
  Layers,
  ShieldAlert,
  Zap,
  ArrowLeft,
  Maximize2,
  WrapText,
  StopCircle,
  FileCode,
  Share2,
  Activity,
  HardDrive,
  Radio,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

export interface LogLine {
  id: number;
  timestamp: string;
  level: 'INFO' | 'GIT' | 'PIPELINE' | 'GITLEAKS' | 'TRIVY' | 'STREAM' | 'FAIL';
  text: string;
  isError?: boolean;
  highlightMeta?: string;
}

const INITIAL_LOGS: LogLine[] = [
  {
    id: 1,
    timestamp: '2025-05-18T14:22:01.104Z',
    level: 'INFO',
    text: 'Initializing AegisOps scanner runner container v1.8.4 on worker-node-us-east-1a...',
  },
  {
    id: 2,
    timestamp: '2025-05-18T14:22:01.320Z',
    level: 'INFO',
    text: 'Runner workspace allocated: /tmp/scans/job-98241 (cgroup limit: 4096MB memory, 2000m cpu)',
  },
  {
    id: 3,
    timestamp: '2025-05-18T14:22:01.890Z',
    level: 'GIT',
    text: 'Cloning https://github.com/acme-corp/payment-gateway-api.git (commit: 4a9b1c8, ref: refs/pull/42/merge)...',
  },
  {
    id: 4,
    timestamp: '2025-05-18T14:22:02.692Z',
    level: 'GIT',
    text: 'Cloned in 802ms. HEAD at 4a9b1c8 "feat: add stripe checkout webhook handler"',
  },
  {
    id: 5,
    timestamp: '2025-05-18T14:22:02.710Z',
    level: 'PIPELINE',
    text: 'Starting Stage 1: Gitleaks Secret Detection (v8.18.2)...',
  },
  {
    id: 6,
    timestamp: '2025-05-18T14:22:03.112Z',
    level: 'GITLEAKS',
    text: 'Executing command: `gitleaks detect --source=. --report-format=sarif --report-path=/tmp/scans/job-98241/gitleaks-result.sarif --verbose`',
  },
  {
    id: 7,
    timestamp: '2025-05-18T14:22:03.921Z',
    level: 'GITLEAKS',
    text: 'Scanning 142 commits... [CRITICAL] 2 leaks detected!',
    isError: true,
  },
  {
    id: 8,
    timestamp: '2025-05-18T14:22:03.945Z',
    level: 'FAIL',
    text: 'Rule: AWS_ACCESS_KEY_ID_EXPOSED | File: config/credentials.py:42 | Secret entropy: 4.82',
    isError: true,
    highlightMeta: 'AWS_ACCESS_KEY_ID_EXPOSED',
  },
  {
    id: 9,
    timestamp: '2025-05-18T14:22:03.960Z',
    level: 'FAIL',
    text: 'Rule: STRIPE_SECRET_KEY_EXPOSED | File: services/billing.py:18 | Match: sk_live_***',
    isError: true,
    highlightMeta: 'STRIPE_SECRET_KEY_EXPOSED',
  },
  {
    id: 10,
    timestamp: '2025-05-18T14:22:03.980Z',
    level: 'GITLEAKS',
    text: 'Wrote 2 findings to /tmp/scans/job-98241/gitleaks-result.sarif (14,336 bytes). Exit code 1 (Tripwire triggered).',
  },
  {
    id: 11,
    timestamp: '2025-05-18T14:22:04.015Z',
    level: 'PIPELINE',
    text: 'Starting Stage 2: Trivy SCA & Dependency Scanner (v0.51.0)...',
  },
  {
    id: 12,
    timestamp: '2025-05-18T14:22:04.180Z',
    level: 'TRIVY',
    text: 'Downloading vulnerability database update from ghcr.io/aquasecurity/trivy-db:2... [OK]',
  },
  {
    id: 13,
    timestamp: '2025-05-18T14:22:08.410Z',
    level: 'TRIVY',
    text: 'DB checksum verified: sha256:7f91a0b3... Loaded 284,912 advisory definitions.',
  },
  {
    id: 14,
    timestamp: '2025-05-18T14:22:09.102Z',
    level: 'TRIVY',
    text: 'Scanning package-lock.json for known CVEs...',
  },
  {
    id: 15,
    timestamp: '2025-05-18T14:22:15.540Z',
    level: 'TRIVY',
    text: 'Evaluating dependency tree: 428 packages (312 evaluated, 116 remaining)...',
  },
  {
    id: 16,
    timestamp: '2025-05-18T14:22:20.110Z',
    level: 'STREAM',
    text: 'Checking golang.org/x/net@v0.16.0 against CVE-2023-44487 (HTTP/2 Rapid Reset)...',
  },
  {
    id: 17,
    timestamp: '2025-05-18T14:22:22.045Z',
    level: 'STREAM',
    text: 'Querying FIRST.org EPSS API (Batch 1/3)... Current EPSS: 0.942 (Percentile 99.2%)',
  },
  {
    id: 18,
    timestamp: '2025-05-18T14:22:22.950Z',
    level: 'TRIVY',
    text: '>> Processing direct dependency express@4.18.2...',
  },
  {
    id: 19,
    timestamp: '2025-05-18T14:22:23.100Z',
    level: 'TRIVY',
    text: 'Computing transitive dependency graph for @azure/core-http...',
  },
];

export function ScanJobConsole() {
  const [elapsed, setElapsed] = useState(45);
  const [autoScroll, setAutoScroll] = useState(true);
  const [wordWrap, setWordWrap] = useState(false);
  const [searchFilter, setSearchFilter] = useState('');
  const [copied, setCopied] = useState(false);
  const [status, setStatus] = useState<'RUNNING' | 'HALTED' | 'COMPLETED'>('RUNNING');
  const [logs, setLogs] = useState<LogLine[]>(INITIAL_LOGS);
  const terminalEndRef = useRef<HTMLDivElement>(null);

  // Timer simulation
  useEffect(() => {
    if (status !== 'RUNNING') return;
    const interval = setInterval(() => {
      setElapsed((prev) => prev + 1);
    }, 1000);
    return () => clearInterval(interval);
  }, [status]);

  // Autoscroll
  useEffect(() => {
    if (autoScroll && terminalEndRef.current) {
      terminalEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [logs, autoScroll]);

  const formattedElapsed = useMemo(() => {
    const mins = String(Math.floor(elapsed / 60)).padStart(2, '0');
    const secs = String(elapsed % 60).padStart(2, '0');
    return `00:${mins}:${secs}`;
  }, [elapsed]);

  const filteredLogs = useMemo(() => {
    if (!searchFilter.trim()) return logs;
    const query = searchFilter.toLowerCase();
    return logs.filter(
      (log) =>
        log.text.toLowerCase().includes(query) ||
        log.level.toLowerCase().includes(query) ||
        log.timestamp.includes(query)
    );
  }, [logs, searchFilter]);

  const handleCopyLogs = () => {
    const raw = logs.map((l) => `[${l.timestamp}] [${l.level}] ${l.text}`).join('\n');
    navigator.clipboard.writeText(raw);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleHalt = () => {
    setStatus('HALTED');
    setLogs((prev) => [
      ...prev,
      {
        id: prev.length + 1,
        timestamp: new Date().toISOString(),
        level: 'FAIL',
        text: 'User invoked manual halt signal (SIGINT). Stopping scanner containers immediately.',
        isError: true,
      },
    ]);
  };

  const handleRerun = () => {
    setStatus('RUNNING');
    setElapsed(0);
    setLogs(INITIAL_LOGS);
  };

  const handleDownloadLog = () => {
    const raw = logs.map((l) => `[${l.timestamp}] [${l.level}] ${l.text}`).join('\n');
    const blob = new Blob([raw], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `scan-98241-diagnostic.log`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="w-full flex flex-col gap-6 select-none text-[#d4e4fa] pb-16">
      {/* Top Navigation & Context Breadcrumb Bar */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 font-mono text-[12px]">
          <Link
            href="/jobs"
            className="text-[#908fa0] hover:text-[#d4e4fa] transition-colors flex items-center gap-1"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Scan Jobs</span>
          </Link>
          <span className="text-[#908fa0]">/</span>
          <span className="text-[#d4e4fa] font-semibold flex items-center gap-2">
            <span className="font-mono text-[#c0c1ff]">#SCAN-98241</span>
            <span className="text-[10px] px-2 py-0.5 rounded bg-[#1c2b3c] text-[#c7c4d7] uppercase font-mono border border-[#273647]">
              Pull Request Gate
            </span>
          </span>
        </div>

        {/* Cluster Telemetry Quick Ping */}
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2 px-3 py-1 rounded bg-[#0d1c2d] border border-[#1c2b3c] text-[#c7c4d7] font-mono text-[11px]">
            <span className="inline-block w-1.5 h-1.5 rounded-full bg-[#4edea3] animate-pulse" />
            <span className="text-[#d4e4fa]">EC2 Worker Pool 1</span>
            <span className="text-[#908fa0]">|</span>
            <span className="text-[#908fa0]">i-0f92b7c4a (ap-southeast-2)</span>
          </div>

          <div className="flex items-center gap-1 font-mono text-[11px] text-[#908fa0]">
            <Terminal className="w-3.5 h-3.5" />
            <span>Docker v24.0.7</span>
          </div>
        </div>
      </div>

      {/* Primary Job Header Telemetry Deck */}
      <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl p-5 flex flex-col xl:flex-row xl:items-center justify-between gap-6 relative overflow-hidden shadow-md">
        {/* Subtle Ambient Glow */}
        <div className="absolute -right-20 -top-20 w-80 h-80 rounded-full bg-[#8083ff]/5 blur-3xl pointer-events-none" />
        <div className="absolute left-1/3 -bottom-24 w-60 h-60 rounded-full bg-[#4edea3]/5 blur-2xl pointer-events-none" />

        {/* Left Header Meta */}
        <div className="flex flex-col gap-2 relative z-10">
          <div className="flex items-center gap-4 flex-wrap">
            <div className="flex items-center gap-2">
              <span className="font-mono text-[13px] font-bold text-[#c0c1ff] bg-[#1c2b3c] px-3 py-1 rounded shadow-sm border border-[#273647] flex items-center gap-1.5">
                <FileCode className="w-4 h-4 text-[#8083ff]" />
                #SCAN-98241
              </span>

              {/* Status Badge */}
              <div
                className={`flex items-center gap-1.5 px-3 py-1 rounded-full font-mono text-[11px] font-bold tracking-wider ${
                  status === 'RUNNING'
                    ? 'bg-[#8083ff]/20 text-[#c0c1ff] border border-[#8083ff]/40 shadow-[0_0_12px_rgba(128,131,255,0.3)]'
                    : status === 'HALTED'
                    ? 'bg-[#93000a]/40 text-[#ffb4ab] border border-[#ffb4ab]/40'
                    : 'bg-[#00885d]/30 text-[#4edea3] border border-[#4edea3]/40'
                }`}
              >
                <span className="relative flex h-2 w-2">
                  <span
                    className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                      status === 'RUNNING'
                        ? 'bg-[#8083ff]'
                        : status === 'HALTED'
                        ? 'bg-[#ffb4ab]'
                        : 'bg-[#4edea3]'
                    }`}
                  />
                  <span
                    className={`relative inline-flex rounded-full h-2 w-2 ${
                      status === 'RUNNING'
                        ? 'bg-[#8083ff]'
                        : status === 'HALTED'
                        ? 'bg-[#ffb4ab]'
                        : 'bg-[#4edea3]'
                    }`}
                  />
                </span>
                <span>{status}</span>
              </div>
            </div>

            <div className="flex items-center gap-1.5 text-[#c7c4d7] font-mono text-[12px]">
              <Clock className="w-3.5 h-3.5 text-[#908fa0]" />
              <span className="text-[#d4e4fa] font-bold">{`Elapsed: ${formattedElapsed}`}</span>
              <span className="text-[#908fa0] text-[11px]">{`(${elapsed}s total)`}</span>
            </div>
          </div>

          {/* Trigger Context Details */}
          <div className="flex items-center gap-3 flex-wrap font-sans text-[12px] text-[#c7c4d7]">
            <div className="flex items-center gap-1.5 bg-[#122131] px-2.5 py-1 rounded border border-[#1c2b3c]">
              <GitBranch className="w-3.5 h-3.5 text-[#4edea3]" />
              <span className="text-[#d4e4fa] font-medium">Triggered via GitHub Webhook:</span>
              <span className="text-[#c0c1ff] font-medium hover:underline cursor-pointer">
                PR #42
              </span>
              <span className="text-[#908fa0]">(&quot;feat: add stripe checkout&quot;)</span>
            </div>

            <div className="flex items-center gap-2 text-[#908fa0] font-mono text-[11px]">
              <span>by</span>
              <div className="flex items-center gap-1 text-[#d4e4fa]">
                <span className="w-4 h-4 rounded-full bg-[#1c2b3c] text-[10px] flex items-center justify-center font-bold">
                  @
                </span>
                <span>developer</span>
              </div>
              <span>•</span>
              <div className="flex items-center gap-1 text-[#d4e4fa]">
                <span className="text-[#908fa0]">main</span>
                <span className="text-[#908fa0]">&larr;</span>
                <span className="text-[#4edea3]">feat/stripe-checkout</span>
              </div>
              <span>•</span>
              <div className="flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-[#1c2b3c] text-[#d4e4fa]">
                <span className="text-[#908fa0]">sha:</span>
                <span className="text-[#c0c1ff]">4a9b1c8</span>
              </div>
            </div>
          </div>
        </div>

        {/* Header Actions Deck */}
        <div className="flex items-center gap-2.5 relative z-10 shrink-0">
          <Button
            variant="secondary"
            size="sm"
            onClick={handleRerun}
            className="bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#d4e4fa] text-[12px] h-8 gap-1.5"
          >
            <RotateCw className="w-3.5 h-3.5 text-[#908fa0]" />
            <span>Re-run Job</span>
          </Button>

          {status === 'RUNNING' && (
            <Button
              variant="destructive"
              size="sm"
              onClick={handleHalt}
              className="bg-[#93000a]/50 hover:bg-[#93000a] text-[#ffdad6] text-[12px] h-8 gap-1.5 border border-[#ffb4ab]/30"
            >
              <StopCircle className="w-3.5 h-3.5" />
              <span>Cancel Scan Job</span>
            </Button>
          )}

          <a
            href="https://github.com/acme-corp/payment-gateway-api/pull/42"
            target="_blank"
            rel="noreferrer"
            className="h-8 px-3 rounded bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#c7c4d7] hover:text-[#d4e4fa] font-mono text-[11px] flex items-center gap-1.5 transition-colors"
          >
            <ExternalLink className="w-3.5 h-3.5" />
            <span>PR Checks</span>
          </a>
        </div>
      </div>

      {/* Primary Split-View Telemetry Matrix */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* LEFT PANEL: Pipeline Stages, Metrics & Artifacts (4 cols / ~35%) */}
        <div className="lg:col-span-4 flex flex-col gap-5">
          {/* Stage Execution Timeline Card */}
          <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl p-5 flex flex-col gap-4 shadow-sm">
            <div className="flex items-center justify-between pb-1 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-2">
                <Layers className="w-4 h-4 text-[#8083ff]" />
                <span className="font-sans text-[14px] font-bold text-[#d4e4fa]">
                  Pipeline Stages
                </span>
              </div>
              <span className="font-mono text-[11px] text-[#908fa0]">2/5 Completed</span>
            </div>

            {/* Vertical Connected Stepper */}
            <div className="relative flex flex-col pl-2 pt-1">
              <div className="absolute left-5 top-3 bottom-6 w-0.5 bg-[#1c2b3c]" />

              {/* STAGE 1: Git Clone */}
              <div className="relative flex items-start gap-3 pb-4">
                <div className="relative z-10 w-6 h-6 rounded-full bg-[#122131] border border-[#4edea3]/40 flex items-center justify-center shrink-0 text-[#4edea3]">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                </div>
                <div className="flex flex-col flex-grow bg-[#122131] p-2.5 rounded-lg border border-[#1c2b3c]">
                  <div className="flex items-center justify-between">
                    <span className="font-sans text-[13px] font-semibold text-[#d4e4fa]">
                      1. Git Clone
                    </span>
                    <span className="font-mono text-[11px] text-[#4edea3]">0.8s</span>
                  </div>
                  <div className="flex flex-col gap-0.5 mt-1 font-mono text-[10px] text-[#908fa0]">
                    <span className="truncate">acme-corp/payment-gateway-api</span>
                    <div className="flex items-center gap-2">
                      <span>depth: 50</span>
                      <span>•</span>
                      <span className="text-[#c0c1ff]">SHA 4a9b1c8</span>
                    </div>
                  </div>
                </div>
              </div>

              {/* STAGE 2: Gitleaks Execution */}
              <div className="relative flex items-start gap-3 pb-4">
                <div className="relative z-10 w-6 h-6 rounded-full bg-[#93000a]/40 border border-[#ffb4ab]/40 flex items-center justify-center shrink-0 text-[#ffb4ab]">
                  <AlertTriangle className="w-3.5 h-3.5" />
                </div>
                <div className="flex flex-col flex-grow bg-[#122131] p-2.5 rounded-lg border border-[#1c2b3c]">
                  <div className="flex items-center justify-between">
                    <span className="font-sans text-[13px] font-semibold text-[#d4e4fa]">
                      2. Gitleaks Secret Audit
                    </span>
                    <span className="font-mono text-[11px] text-[#908fa0]">1.2s</span>
                  </div>
                  <div className="flex items-center gap-1.5 mt-1.5 flex-wrap">
                    <span className="px-2 py-0.5 rounded-full bg-[#93000a]/50 text-[#ffb4ab] font-mono text-[10px] font-semibold flex items-center gap-1 border border-[#ffb4ab]/30">
                      <span className="w-1.5 h-1.5 rounded-full bg-[#ffb4ab]" />
                      2 Secrets Found
                    </span>
                    <span className="font-mono text-[10px] text-[#908fa0]">142 rules evaluated</span>
                  </div>
                  <div className="flex items-center gap-1.5 mt-1.5 font-mono text-[10px] text-[#ffb4ab]">
                    <span className="px-1.5 py-0.5 rounded bg-[#1c2b3c] border border-[#ffb4ab]/30">
                      AWS_KEY
                    </span>
                    <span className="px-1.5 py-0.5 rounded bg-[#1c2b3c] border border-[#ffb4ab]/30">
                      STRIPE_SECRET
                    </span>
                  </div>
                </div>
              </div>

              {/* STAGE 3: Trivy SCA (RUNNING) */}
              <div className="relative flex items-start gap-3 pb-4">
                <div className="relative z-10 w-6 h-6 rounded-full bg-[#8083ff]/20 border border-[#8083ff]/40 flex items-center justify-center shrink-0 text-[#c0c1ff] shadow-[0_0_10px_rgba(192,193,255,0.4)]">
                  <RotateCw className="w-3.5 h-3.5 animate-spin" />
                </div>
                <div className="flex flex-col flex-grow bg-[#122131] p-2.5 rounded-lg border border-[#8083ff]/30 shadow-sm">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-1.5">
                      <span className="font-sans text-[13px] font-semibold text-[#d4e4fa]">
                        3. Trivy SCA Scanner
                      </span>
                      <span className="px-1.5 py-0.2 rounded bg-[#8083ff]/20 text-[#c0c1ff] font-mono text-[9px] font-bold">
                        RUNNING
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-[#c0c1ff]">18s</span>
                  </div>
                  <p className="font-sans text-[11px] text-[#c7c4d7] mt-1">
                    Scanning package lockfiles &amp; direct dependencies for known CVEs.
                  </p>
                  {/* Progress Bar */}
                  <div className="flex flex-col gap-1 mt-2">
                    <div className="flex justify-between font-mono text-[10px] text-[#908fa0]">
                      <span>Packages Evaluated</span>
                      <span className="text-[#d4e4fa]">312 / 428 (73%)</span>
                    </div>
                    <div className="w-full bg-[#1c2b3c] h-1.5 rounded-full overflow-hidden">
                      <div
                        className="bg-[#8083ff] h-full rounded-full transition-all duration-300 shadow-[0_0_8px_rgba(192,193,255,0.6)]"
                        style={{ width: '73%' }}
                      />
                    </div>
                  </div>
                </div>
              </div>

              {/* STAGE 4: Opengrep SAST (QUEUED) */}
              <div className="relative flex items-start gap-3 pb-4">
                <div className="relative z-10 w-6 h-6 rounded-full bg-[#1c2b3c] border border-[#273647] flex items-center justify-center shrink-0 text-[#908fa0]">
                  <Clock className="w-3.5 h-3.5" />
                </div>
                <div className="flex flex-col flex-grow bg-[#122131]/60 p-2.5 rounded-lg border border-[#1c2b3c] opacity-75">
                  <div className="flex items-center justify-between">
                    <span className="font-sans text-[13px] font-medium text-[#c7c4d7]">
                      4. Opengrep SAST
                    </span>
                    <span className="font-mono text-[10px] text-[#908fa0]">QUEUED</span>
                  </div>
                  <span className="font-mono text-[10px] text-[#908fa0] mt-0.5">
                    Ruleset: p/owasp-top-10 (AST Analysis)
                  </span>
                </div>
              </div>

              {/* STAGE 5: SARIF Ingestion (QUEUED) */}
              <div className="relative flex items-start gap-3">
                <div className="relative z-10 w-6 h-6 rounded-full bg-[#1c2b3c] border border-[#273647] flex items-center justify-center shrink-0 text-[#908fa0]">
                  <FileCode className="w-3.5 h-3.5" />
                </div>
                <div className="flex flex-col flex-grow bg-[#122131]/60 p-2.5 rounded-lg border border-[#1c2b3c] opacity-75">
                  <div className="flex items-center justify-between">
                    <span className="font-sans text-[13px] font-medium text-[#c7c4d7]">
                      5. SARIF Ingestion &amp; PR Report
                    </span>
                    <span className="font-mono text-[10px] text-[#908fa0]">QUEUED</span>
                  </div>
                  <span className="font-mono text-[10px] text-[#908fa0] mt-0.5">
                    GitHub Checks API sync &amp; Triage log
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Real-Time Runner Telemetry Metrics Box */}
          <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl p-5 flex flex-col gap-4 shadow-sm">
            <div className="flex items-center justify-between pb-1 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-2">
                <Cpu className="w-4 h-4 text-[#4edea3]" />
                <span className="font-sans text-[14px] font-bold text-[#d4e4fa]">
                  Compute &amp; Node Telemetry
                </span>
              </div>
              <span className="font-mono text-[11px] text-[#4edea3]">Live 1s interval</span>
            </div>

            <div className="grid grid-cols-2 gap-3">
              {/* Memory Metric Card */}
              <div className="bg-[#122131] p-3 rounded-lg border border-[#1c2b3c] flex flex-col gap-1">
                <div className="flex items-center justify-between text-[#908fa0] font-mono text-[10px]">
                  <span>Memory Usage</span>
                  <span className="text-[#d4e4fa]">35%</span>
                </div>
                <div className="font-mono text-[16px] text-[#d4e4fa] font-bold">
                  1.4 <span className="text-[#908fa0] font-normal text-[11px]">/ 4.0 GB</span>
                </div>
                <div className="w-full bg-[#1c2b3c] h-1 rounded-full overflow-hidden mt-1">
                  <div className="bg-[#4edea3] h-full rounded-full" style={{ width: '35%' }} />
                </div>
              </div>

              {/* CPU Metric Card */}
              <div className="bg-[#122131] p-3 rounded-lg border border-[#1c2b3c] flex flex-col gap-1">
                <div className="flex items-center justify-between text-[#908fa0] font-mono text-[10px]">
                  <span>CPU Load</span>
                  <span className="text-[#c0c1ff]">78%</span>
                </div>
                <div className="font-mono text-[16px] text-[#d4e4fa] font-bold">
                  1.56 <span className="text-[#908fa0] font-normal text-[11px]">/ 2.00 vCPU</span>
                </div>
                <div className="w-full bg-[#1c2b3c] h-1 rounded-full overflow-hidden mt-1">
                  <div className="bg-[#8083ff] h-full rounded-full" style={{ width: '78%' }} />
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between pt-1 font-mono text-[10px] text-[#908fa0]">
              <div className="flex items-center gap-1">
                <Zap className="w-3 h-3 text-[#4edea3]" />
                <span>Network I/O: 42.1 MB in / 1.8 MB out</span>
              </div>
              <span>cgroup: v2</span>
            </div>
          </div>

          {/* Generated Artifacts & Reports Card */}
          <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl p-5 flex flex-col gap-3.5 shadow-sm">
            <div className="flex items-center justify-between pb-1 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-2">
                <FileCode className="w-4 h-4 text-[#8083ff]" />
                <span className="font-sans text-[14px] font-bold text-[#d4e4fa]">
                  Artifacts &amp; SARIF Output
                </span>
              </div>
              <span className="font-mono text-[11px] text-[#908fa0]">2 Registered</span>
            </div>

            <div className="flex flex-col gap-2">
              {/* Artifact 1: SARIF File */}
              <div className="p-2.5 rounded-lg bg-[#122131] border border-[#1c2b3c] flex items-center justify-between hover:bg-[#1c2b3c] transition-colors">
                <div className="flex items-center gap-2.5 min-w-0">
                  <FileCode className="w-5 h-5 text-[#8083ff] shrink-0" />
                  <div className="flex flex-col min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-[11px] text-[#d4e4fa] font-medium truncate">
                        gitleaks-result.sarif
                      </span>
                      <span className="px-1.5 py-0.2 rounded bg-[#00885d]/30 text-[#4edea3] font-mono text-[9px]">
                        Valid OAS
                      </span>
                    </div>
                    <span className="font-mono text-[10px] text-[#908fa0]">
                      14.3 KB • Generated 40s ago
                    </span>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleDownloadLog}
                  className="p-1 rounded bg-[#1c2b3c] hover:bg-[#273647] text-[#d4e4fa] transition-colors"
                  title="Download SARIF"
                >
                  <Download className="w-3.5 h-3.5" />
                </button>
              </div>

              {/* Artifact 2: CycloneDX SBOM */}
              <div className="p-2.5 rounded-lg bg-[#122131] border border-[#1c2b3c] flex items-center justify-between">
                <div className="flex items-center gap-2.5 min-w-0">
                  <RotateCw className="w-5 h-5 text-[#908fa0] shrink-0 animate-spin" />
                  <div className="flex flex-col min-w-0">
                    <span className="font-mono text-[11px] text-[#d4e4fa] font-medium truncate">
                      cyclonedx-bom.json
                    </span>
                    <span className="font-mono text-[10px] text-[#8083ff]">
                      Generating SBOM... (62%)
                    </span>
                  </div>
                </div>
                <span className="font-mono text-[10px] text-[#908fa0]">~85 KB</span>
              </div>
            </div>

            <div className="p-2 rounded bg-[#010f1f] text-[#908fa0] font-mono text-[10px] flex items-center gap-1.5 border border-[#1c2b3c]">
              <Share2 className="w-3.5 h-3.5 text-[#4edea3] shrink-0" />
              <span className="truncate">Destination: PR #42 Checks tab &amp; AegisOps Drawer</span>
            </div>
          </div>
        </div>

        {/* RIGHT PANEL: High-Density Container Terminal Console (8 cols / ~65%) */}
        <div className="lg:col-span-8 flex flex-col rounded-xl overflow-hidden bg-[#010f1f] border border-[#1c2b3c] shadow-2xl">
          {/* Terminal Window Header */}
          <div className="bg-[#0d1c2d] px-4 py-2.5 flex items-center justify-between border-b border-[#1c2b3c] select-none">
            {/* Left: Window Dots & Runner ID */}
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-[#ef4444]/80 inline-block" />
                <span className="w-2.5 h-2.5 rounded-full bg-[#f59e0b]/80 inline-block" />
                <span className="w-2.5 h-2.5 rounded-full bg-[#10b981]/80 inline-block" />
              </div>
              <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#c7c4d7]">
                <Terminal className="w-3.5 h-3.5 text-[#908fa0]" />
                <span className="text-[#d4e4fa] font-medium">aegisops-runner-worker-1:</span>
                <span className="text-[#908fa0]">/tmp/scans/job-98241/container.log</span>
              </div>
            </div>

            {/* Right: Terminal Controls Bar */}
            <div className="flex items-center gap-2">
              {/* Search Log Input */}
              <div className="relative flex items-center">
                <Search className="w-3.5 h-3.5 text-[#908fa0] absolute left-2 pointer-events-none" />
                <input
                  type="text"
                  value={searchFilter}
                  onChange={(e) => setSearchFilter(e.target.value)}
                  placeholder="Filter logs / regex..."
                  className="h-7 w-36 pl-7 pr-2 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#d4e4fa] placeholder-[#908fa0] font-mono text-[10px] focus:outline-none focus:w-48 focus:border-[#8083ff] transition-all"
                />
              </div>

              {/* Auto Scroll Toggle */}
              <button
                type="button"
                onClick={() => setAutoScroll((prev) => !prev)}
                className={`h-7 px-2 rounded border font-mono text-[10px] flex items-center gap-1 transition-colors ${
                  autoScroll
                    ? 'bg-[#122131] border-[#4edea3]/40 text-[#4edea3]'
                    : 'bg-[#122131] border-[#1c2b3c] text-[#908fa0]'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    autoScroll ? 'bg-[#4edea3] animate-pulse' : 'bg-[#908fa0]'
                  }`}
                />
                <span>Auto-scroll: {autoScroll ? 'ON' : 'OFF'}</span>
              </button>

              {/* Wrap Lines Toggle */}
              <button
                type="button"
                onClick={() => setWordWrap((prev) => !prev)}
                className={`h-7 px-2 rounded border font-mono text-[10px] flex items-center gap-1 transition-colors ${
                  wordWrap
                    ? 'bg-[#122131] border-[#8083ff]/40 text-[#c0c1ff]'
                    : 'bg-[#122131] border-[#1c2b3c] text-[#908fa0]'
                }`}
              >
                <WrapText className="w-3 h-3" />
                <span>Wrap</span>
              </button>

              {/* Copy Log Button */}
              <button
                type="button"
                onClick={handleCopyLogs}
                className="h-7 px-2 rounded bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#c7c4d7] hover:text-[#d4e4fa] font-mono text-[10px] flex items-center gap-1 transition-colors"
              >
                {copied ? (
                  <>
                    <Check className="w-3 h-3 text-[#4edea3]" />
                    <span className="text-[#4edea3]">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Terminal Streaming Viewport */}
          <div
            className={`p-4 font-mono text-[11px] overflow-y-auto max-h-[620px] min-h-[560px] bg-[#030a13] flex flex-col gap-1 text-[#d4e4fa] leading-relaxed ${
              wordWrap ? 'whitespace-pre-wrap' : 'whitespace-pre overflow-x-auto'
            }`}
          >
            {filteredLogs.map((log) => {
              const lineNum = String(log.id).padStart(2, '0');
              const isHighlightError = log.level === 'FAIL' || log.isError;

              return (
                <div
                  key={log.id}
                  className={`flex items-start gap-3 px-1.5 py-0.5 rounded transition-colors group ${
                    isHighlightError
                      ? 'bg-[#93000a]/25 border-l-2 border-[#ffb4ab]'
                      : 'hover:bg-[#122131]/50'
                  }`}
                >
                  <span
                    className={`select-none w-7 text-right font-mono text-[10px] shrink-0 ${
                      isHighlightError ? 'text-[#ffb4ab] font-bold' : 'text-[#908fa0]/60'
                    }`}
                  >
                    {lineNum}
                  </span>

                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-[#908fa0] text-[10px]">[{log.timestamp}]</span>

                    {/* Level Pill */}
                    <span
                      className={`font-mono text-[10px] font-semibold px-1 rounded ${
                        log.level === 'FAIL'
                          ? 'bg-[#ffb4ab] text-[#051424] font-bold'
                          : log.level === 'GIT'
                          ? 'text-[#4edea3]'
                          : log.level === 'STREAM'
                          ? 'text-[#c0c1ff]'
                          : log.level === 'GITLEAKS'
                          ? 'text-[#f97316]'
                          : log.level === 'TRIVY'
                          ? 'text-[#8083ff]'
                          : 'text-[#908fa0]'
                      }`}
                    >
                      [{log.level}]
                    </span>

                    <span
                      className={`${
                        isHighlightError ? 'text-[#ffb4ab] font-medium' : 'text-[#d4e4fa]'
                      }`}
                    >
                      {log.text}
                    </span>
                  </div>
                </div>
              );
            })}

            {/* Active Blinking Cursor */}
            {status === 'RUNNING' && (
              <div className="flex items-center gap-3 px-1.5 py-0.5 mt-1">
                <span className="w-7 text-right text-[#8083ff] font-mono text-[10px]">
                  {String(filteredLogs.length + 1).padStart(2, '0')}
                </span>
                <span className="inline-block w-2.5 h-4 bg-[#8083ff] animate-pulse align-middle" />
              </div>
            )}

            <div ref={terminalEndRef} />
          </div>

          {/* Bottom Status & Quick Action Bar */}
          <div className="bg-[#0d1c2d] px-4 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-t border-[#1c2b3c]">
            {/* Live Connection Indicator */}
            <div className="flex items-center gap-2 font-mono text-[11px] text-[#908fa0]">
              <span className="relative flex h-2 w-2">
                <span
                  className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
                    status === 'RUNNING' ? 'bg-[#4edea3]' : 'bg-[#908fa0]'
                  }`}
                />
                <span
                  className={`relative inline-flex rounded-full h-2 w-2 ${
                    status === 'RUNNING' ? 'bg-[#4edea3]' : 'bg-[#908fa0]'
                  }`}
                />
              </span>
              <span className="text-[#d4e4fa] font-medium">
                {status === 'RUNNING' ? 'Live Stream Connected' : 'Stream Closed'}
              </span>
              <span>•</span>
              <span className="text-[#908fa0] truncate max-w-xs">
                wss://runner-01.aegisops.internal/ws/logs/98241
              </span>
              <span>•</span>
              <span className="text-[#c0c1ff]">{filteredLogs.length} lines</span>
            </div>

            {/* Terminal Bottom Action Buttons */}
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleDownloadLog}
                className="h-7 px-3 rounded bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] flex items-center gap-1.5 transition-colors"
              >
                <Download className="w-3.5 h-3.5 text-[#908fa0]" />
                <span>Download Diagnostic Log</span>
              </button>

              {status === 'RUNNING' && (
                <button
                  type="button"
                  onClick={handleHalt}
                  className="h-7 px-3 rounded bg-[#93000a]/40 hover:bg-[#93000a] text-[#ffdad6] font-mono text-[11px] flex items-center gap-1.5 transition-colors border border-[#ffb4ab]/30"
                >
                  <StopCircle className="w-3.5 h-3.5" />
                  <span>Halt Container</span>
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

