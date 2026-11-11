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
  AlertCircle,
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
  Radar,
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


export function ScanJobConsole({ job }: { job?: any }) {
  if (!job) {
    return (
      <div className="w-full flex flex-col items-center justify-center py-24 bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl text-center p-8 shadow-xl">
        <Radar className="w-12 h-12 text-[#8083ff] mb-3 animate-pulse" />
        <h2 className="font-sans text-[18px] font-bold text-[#d4e4fa]">
          No Scan Jobs Recorded Yet
        </h2>
        <p className="font-mono text-[12px] text-[#908fa0] max-w-md mt-1 mb-4 leading-relaxed">
          No security scan jobs have been dispatched yet. Enroll a repository and trigger a scan to inspect live container execution, terminal stream logs, and SARIF normalization.
        </p>
        <Link
          href="/projects"
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[12px] font-bold transition-all shadow-md"
        >
          <Zap className="w-4 h-4 fill-current" />
          <span>Go to Connected Repositories</span>
        </Link>
      </div>
    );
  }

  const generatedLogs: LogLine[] = useMemo(() => {
    if (!job) return [];
    const jobLogs: LogLine[] = [
      {
        id: 1,
        timestamp: job.startedAt ? new Date(job.startedAt).toISOString() : new Date().toISOString(),
        level: 'INFO',
        text: `Initializing AegisOps unprivileged runner container for job #${job.id}...`,
      },
      {
        id: 2,
        timestamp: job.startedAt ? new Date(job.startedAt).toISOString() : new Date().toISOString(),
        level: 'GIT',
        text: `Target: ${job.project?.name || 'monitored-repo'} (Branch: ${job.branch || 'main'}, Commit: ${job.commitSha?.slice(0, 7) || 'HEAD'})`,
      },
      {
        id: 3,
        timestamp: job.startedAt ? new Date(job.startedAt).toISOString() : new Date().toISOString(),
        level: 'PIPELINE',
        text: `Executing Scanner Engine: [${job.toolId?.toUpperCase()}] in isolated workspace /tmp/aegisops-scans/job-${job.id}`,
      },
    ];

    if (job.status === 'running') {
      jobLogs.push({
        id: 4,
        timestamp: new Date().toISOString(),
        level: 'STREAM',
        text: `Scanner worker actively executing ${job.toolId}...`,
      });
    } else if (job.status === 'completed') {
      jobLogs.push(
        {
          id: 4,
          timestamp: job.completedAt ? new Date(job.completedAt).toISOString() : new Date().toISOString(),
          level: 'INFO',
          text: `Scan execution completed in ${job.durationMs || 0}ms. Found ${job.findingsCount || 0} finding(s).`,
        },
        {
          id: 5,
          timestamp: job.completedAt ? new Date(job.completedAt).toISOString() : new Date().toISOString(),
          level: 'PIPELINE',
          text: `Normalized findings into OASIS SARIF v2.1.0 and deduplicated into PostgreSQL.`,
        }
      );
    } else if (job.status === 'failed') {
      jobLogs.push({
        id: 4,
        timestamp: job.completedAt ? new Date(job.completedAt).toISOString() : new Date().toISOString(),
        level: 'FAIL',
        text: `Execution failed: ${job.errorMessage || 'Scan worker error'}`,
        isError: true,
      });
    }

    return jobLogs;
  }, [job]);

  const [elapsed, setElapsed] = useState(job.durationMs ? Math.round(job.durationMs / 1000) : 0);
  const [autoScroll, setAutoScroll] = useState(true);
  const [wordWrap, setWordWrap] = useState(false);
  const [searchFilter, setSearchFilter] = useState('');
  const [copied, setCopied] = useState(false);
  const [status, setStatus] = useState<'RUNNING' | 'HALTED' | 'COMPLETED'>(
    job.status === 'running' ? 'RUNNING' : 'COMPLETED'
  );
  const [logs, setLogs] = useState<LogLine[]>(generatedLogs);
  const terminalEndRef = useRef<HTMLDivElement>(null);

  const scanIdDisplay = job?.id ? `#SCAN-${job.id.slice(0, 8)}` : '#SCAN-LIVE';
  const repoNameDisplay = job?.project?.name || 'monitored-repo';
  const branchDisplay = job?.branch || 'main';
  const triggerDisplay = job?.trigger ? job.trigger.replace('_', ' ').toUpperCase() : 'MANUAL SCAN';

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
    setLogs(generatedLogs);
  };

  const handleDownloadLog = () => {
    const raw = logs.map((l) => `[${l.timestamp}] [${l.level}] ${l.text}`).join('\n');
    const blob = new Blob([raw], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${scanIdDisplay.replace('#', '')}-diagnostic.log`;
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
            <span className="font-mono text-[#c0c1ff]">{scanIdDisplay}</span>
            <span className="text-[10px] px-2 py-0.5 rounded bg-[#1c2b3c] text-[#c7c4d7] uppercase font-mono border border-[#273647]">
              {triggerDisplay}
            </span>
          </span>
        </div>

        {/* Cluster Telemetry Quick Ping */}
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2 px-3 py-1 rounded bg-[#0d1c2d] border border-[#1c2b3c] text-[#c7c4d7] font-mono text-[11px]">
            <span className="inline-block w-1.5 h-1.5 rounded-full bg-[#4edea3] animate-pulse" />
            <span className="text-[#d4e4fa]">Security Runner Node</span>
            <span className="text-[#908fa0]">|</span>
            <span className="text-[#908fa0]">Queue: aegisops-scan-jobs</span>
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
                {scanIdDisplay}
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
              <span className="text-[#d4e4fa] font-medium">{repoNameDisplay}</span>
              <span className="text-[#908fa0]">({branchDisplay})</span>
            </div>

            <div className="flex items-center gap-2 text-[#908fa0] font-mono text-[11px]">
              <span>Trigger: <strong className="text-[#c0c1ff]">{triggerDisplay}</strong></span>
              {job?.commitSha && (
                <>
                  <span>•</span>
                  <div className="flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-[#1c2b3c] text-[#d4e4fa]">
                    <span className="text-[#908fa0]">sha:</span>
                    <span className="text-[#c0c1ff]">{job.commitSha.slice(0, 7)}</span>
                  </div>
                </>
              )}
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

          {job.project?.repoUrl && (
            <a
              href={job.project.repoUrl}
              target="_blank"
              rel="noreferrer"
              className="h-8 px-3 rounded bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#c7c4d7] hover:text-[#d4e4fa] font-mono text-[11px] flex items-center gap-1.5 transition-colors"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              <span>Repository</span>
            </a>
          )}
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
              <span className="font-mono text-[11px] text-[#908fa0]">
                {job.status === 'completed' ? 'All Completed' : job.status === 'failed' ? 'Failed' : 'In Progress'}
              </span>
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
                    <span className="font-mono text-[11px] text-[#4edea3]">
                      {job.durationMs ? `${(job.durationMs / 1000).toFixed(1)}s` : 'OK'}
                    </span>
                  </div>
                  <div className="flex flex-col gap-0.5 mt-1 font-mono text-[10px] text-[#908fa0]">
                    <span className="truncate">{repoNameDisplay}</span>
                    <div className="flex items-center gap-2">
                      <span>branch: {branchDisplay}</span>
                      <span>•</span>
                      <span className="text-[#c0c1ff]">SHA {job.commitSha ? job.commitSha.slice(0, 7) : 'HEAD'}</span>
                    </div>
                  </div>
                </div>
              </div>

              {/* STAGE 2: Scanner Execution */}
              <div className="relative flex items-start gap-3 pb-4">
                <div
                  className={`relative z-10 w-6 h-6 rounded-full flex items-center justify-center shrink-0 border ${
                    job.status === 'completed'
                      ? (job.findingsCount ?? 0) > 0
                        ? 'bg-[#93000a]/40 border-[#ffb4ab]/40 text-[#ffb4ab]'
                        : 'bg-[#122131] border-[#4edea3]/40 text-[#4edea3]'
                      : job.status === 'running'
                      ? 'bg-[#8083ff]/20 border-[#8083ff]/40 text-[#c0c1ff]'
                      : job.status === 'failed'
                      ? 'bg-[#93000a]/40 border-[#ffb4ab]/40 text-[#ffb4ab]'
                      : 'bg-[#1c2b3c] border-[#273647] text-[#908fa0]'
                  }`}
                >
                  {job.status === 'completed' ? (
                    (job.findingsCount ?? 0) > 0 ? (
                      <AlertTriangle className="w-3.5 h-3.5" />
                    ) : (
                      <CheckCircle2 className="w-3.5 h-3.5" />
                    )
                  ) : job.status === 'running' ? (
                    <RotateCw className="w-3.5 h-3.5 animate-spin" />
                  ) : job.status === 'failed' ? (
                    <AlertCircle className="w-3.5 h-3.5" />
                  ) : (
                    <Clock className="w-3.5 h-3.5" />
                  )}
                </div>
                <div className="flex flex-col flex-grow bg-[#122131] p-2.5 rounded-lg border border-[#1c2b3c]">
                  <div className="flex items-center justify-between">
                    <span className="font-sans text-[13px] font-semibold text-[#d4e4fa]">
                      2. {(job.toolId || 'Gitleaks').toUpperCase()} Scanner
                    </span>
                    <span className="font-mono text-[11px] text-[#908fa0]">
                      {job.status === 'completed' ? 'Done' : job.status.toUpperCase()}
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5 mt-1.5 flex-wrap">
                    <span
                      className={`px-2 py-0.5 rounded-full font-mono text-[10px] font-semibold flex items-center gap-1 border ${
                        (job.findingsCount ?? 0) > 0
                          ? 'bg-[#93000a]/50 text-[#ffb4ab] border-[#ffb4ab]/30'
                          : 'bg-[#00885d]/30 text-[#4edea3] border-[#4edea3]/30'
                      }`}
                    >
                      <span className="w-1.5 h-1.5 rounded-full bg-current" />
                      {job.findingsCount ?? 0} Finding{(job.findingsCount ?? 0) === 1 ? '' : 's'}
                    </span>
                    <span className="font-mono text-[10px] text-[#908fa0]">Rootless Container</span>
                  </div>
                </div>
              </div>

              {/* STAGE 3: SARIF Ingestion & Deduplication */}
              <div className="relative flex items-start gap-3">
                <div
                  className={`relative z-10 w-6 h-6 rounded-full flex items-center justify-center shrink-0 border ${
                    job.status === 'completed'
                      ? 'bg-[#122131] border-[#4edea3]/40 text-[#4edea3]'
                      : job.status === 'running'
                      ? 'bg-[#8083ff]/20 border-[#8083ff]/40 text-[#c0c1ff]'
                      : job.status === 'failed'
                      ? 'bg-[#93000a]/40 border-[#ffb4ab]/40 text-[#ffb4ab]'
                      : 'bg-[#1c2b3c] border-[#273647] text-[#908fa0]'
                  }`}
                >
                  {job.status === 'completed' ? (
                    <FileCode className="w-3.5 h-3.5" />
                  ) : job.status === 'running' ? (
                    <RotateCw className="w-3.5 h-3.5 animate-spin" />
                  ) : job.status === 'failed' ? (
                    <AlertCircle className="w-3.5 h-3.5" />
                  ) : (
                    <Clock className="w-3.5 h-3.5" />
                  )}
                </div>
                <div className="flex flex-col flex-grow bg-[#122131] p-2.5 rounded-lg border border-[#1c2b3c]">
                  <div className="flex items-center justify-between">
                    <span className="font-sans text-[13px] font-medium text-[#d4e4fa]">
                      3. SARIF Ingestion &amp; DB Dedup
                    </span>
                    <span className="font-mono text-[10px] text-[#908fa0]">
                      {job.status === 'completed' ? 'STORED' : job.status === 'running' ? 'PROCESSING' : 'PENDING'}
                    </span>
                  </div>
                  <span className="font-mono text-[10px] text-[#908fa0] mt-0.5">
                    OASIS SARIF v2.1.0 fingerprint index
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Real Runner Telemetry Box */}
          <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl p-5 flex flex-col gap-4 shadow-sm">
            <div className="flex items-center justify-between pb-1 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-2">
                <Cpu className="w-4 h-4 text-[#4edea3]" />
                <span className="font-sans text-[14px] font-bold text-[#d4e4fa]">
                  Runner Security &amp; Sandbox
                </span>
              </div>
              <span className="font-mono text-[11px] text-[#4edea3]">Zero-Privilege</span>
            </div>

            <div className="flex flex-col gap-2 font-mono text-[11px]">
              <div className="flex items-center justify-between p-2 rounded bg-[#122131] border border-[#1c2b3c]">
                <span className="text-[#908fa0]">Execution Mode:</span>
                <span className="text-[#4edea3] font-semibold">Non-Root Docker CLI</span>
              </div>
              <div className="flex items-center justify-between p-2 rounded bg-[#122131] border border-[#1c2b3c]">
                <span className="text-[#908fa0]">Docker Socket:</span>
                <span className="text-[#d4e4fa]">Isolated / No DinD</span>
              </div>
              <div className="flex items-center justify-between p-2 rounded bg-[#122131] border border-[#1c2b3c]">
                <span className="text-[#908fa0]">Workspace:</span>
                <span className="text-[#c0c1ff] truncate max-w-[180px]">/tmp/aegisops-scans</span>
              </div>
            </div>

            <div className="flex items-center justify-between pt-1 font-mono text-[10px] text-[#908fa0]">
              <div className="flex items-center gap-1">
                <Zap className="w-3 h-3 text-[#4edea3]" />
                <span>Runner Engine: Sandbox Isolated</span>
              </div>
              <span>Standalone Daemon</span>
            </div>
          </div>

          {/* Generated Artifacts & Reports Card */}
          <div className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl p-5 flex flex-col gap-3.5 shadow-sm">
            <div className="flex items-center justify-between pb-1 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-2">
                <FileCode className="w-4 h-4 text-[#8083ff]" />
                <span className="font-sans text-[14px] font-bold text-[#d4e4fa]">
                  Artifacts &amp; Output
                </span>
              </div>
              <span className="font-mono text-[11px] text-[#908fa0]">
                {job.status === 'completed' ? '1 Available' : '0 Available'}
              </span>
            </div>

            {job.status === 'completed' ? (
              <div className="flex flex-col gap-2">
                <div className="p-2.5 rounded-lg bg-[#122131] border border-[#1c2b3c] flex items-center justify-between hover:bg-[#1c2b3c] transition-colors">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <FileCode className="w-5 h-5 text-[#8083ff] shrink-0" />
                    <div className="flex flex-col min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono text-[11px] text-[#d4e4fa] font-medium truncate">
                          {job.toolId || 'scan'}-result.sarif
                        </span>
                        <span className="px-1.5 py-0.2 rounded bg-[#00885d]/30 text-[#4edea3] font-mono text-[9px]">
                          OASIS SARIF 2.1
                        </span>
                      </div>
                      <span className="font-mono text-[10px] text-[#908fa0]">
                        {job.findingsCount ?? 0} Finding{(job.findingsCount ?? 0) === 1 ? '' : 's'} Indexed
                      </span>
                    </div>
                  </div>
                  <Link
                    href="/findings"
                    className="p-1 rounded bg-[#1c2b3c] hover:bg-[#273647] text-[#8083ff] hover:text-[#c0c1ff] transition-colors"
                    title="View in Findings Triage"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                  </Link>
                </div>
              </div>
            ) : (
              <div className="p-4 rounded-lg bg-[#122131]/60 border border-[#1c2b3c] text-center font-mono text-[11px] text-[#908fa0]">
                Artifacts will be published once scanner execution completes.
              </div>
            )}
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
                <span className="text-[#908fa0]">
                  /tmp/aegisops-scans/job-{job?.id ? job.id.slice(0, 8) : 'active'}/scanner.log
                </span>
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
                Job #{job?.id ? job.id.slice(0, 8) : 'active'}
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

