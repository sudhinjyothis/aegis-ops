'use client';

import React, { useState, useMemo } from 'react';
import Link from 'next/link';
import {
  Key,
  Layers,
  Terminal,
  CloudLightning,
  Box,
  Flame,
  CheckCircle2,
  AlertCircle,
  Copy,
  Check,
  ChevronDown,
  Info,
  Clock,
  ShieldCheck,
  Zap,
  ArrowRight,
  ArrowLeft,
  GitBranch,
  Save,
  RotateCcw,
  Plus,
  X,
  Edit2,
  FileCode,
  ShieldAlert,
  Lock,
  Globe,
  Eye,
  EyeOff,
  Trash2,
  Sliders,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ProjectScanButton } from './project-scan-button';

export interface ProjectSettingsProps {
  project: {
    id: string;
    name: string;
    repoUrl?: string;
    defaultBranch?: string;
    description?: string | null;
  };
  initialIntegrations?: Array<{
    id: string;
    toolId: string;
    enabled: boolean;
    config?: Record<string, any> | null;
  }>;
}

export function ProjectSettingsClient({ project, initialIntegrations = [] }: ProjectSettingsProps) {
  // Map incoming initial integrations
  const trivyIntegration = useMemo(
    () => initialIntegrations.find((item) => item.toolId === 'trivy'),
    [initialIntegrations]
  );
  const trivyConfig = useMemo(
    () => ((trivyIntegration?.config || {}) as Record<string, any>),
    [trivyIntegration]
  );

  const containerIntegration = useMemo(
    () => initialIntegrations.find((item) => item.toolId === 'container' || item.toolId === 'grype'),
    [initialIntegrations]
  );
  const containerConfig = useMemo(
    () => ((containerIntegration?.config || {}) as Record<string, any>),
    [containerIntegration]
  );

  const zapIntegration = useMemo(
    () => initialIntegrations.find((item) => item.toolId === 'zap'),
    [initialIntegrations]
  );
  const zapConfig = useMemo(
    () => ((zapIntegration?.config || {}) as Record<string, any>),
    [zapIntegration]
  );

  const initialMap = useMemo(() => {
    const map: Record<string, boolean> = {
      gitleaks: true,
      trivy: true,
      opengrep: false,
      checkov: false,
      container: false,
      zap: false,
    };
    initialIntegrations.forEach((item) => {
      if (item.toolId === 'grype') {
        map.container = item.enabled;
      } else {
        map[item.toolId] = item.enabled;
      }
    });
    return map;
  }, [initialIntegrations]);

  // Scanner state configurations
  const [scanners, setScanners] = useState({
    gitleaks: {
      enabled: initialMap.gitleaks ?? true,
      severityGate: 'any',
      exclusions: ['tests/**', '*.sample.env'],
      newExclusion: '',
    },
    trivy: {
      enabled: initialMap.trivy ?? true,
      autoEnrichEpss: trivyConfig.autoEnrichEpss !== undefined ? Boolean(trivyConfig.autoEnrichEpss) : true,
      generateSbom: trivyConfig.generateSbom !== undefined ? Boolean(trivyConfig.generateSbom) : false,
      threshold: trivyConfig.threshold || 'high_critical',
    },
    opengrep: {
      enabled: initialMap.opengrep ?? false,
      ruleset: 'owasp_top_10',
    },
    checkov: {
      enabled: initialMap.checkov ?? false,
      frameworks: {
        terraform: true,
        k8s: true,
        dockerfile: false,
        helm: false,
      },
      baseline: 'CIS Benchmark v1.4',
    },
    container: {
      enabled: initialMap.container ?? false,
      source: (containerConfig.source as 'auto' | 'dockerfile' | 'registry') || 'auto',
      dockerfilePath: (containerConfig.dockerfilePath as string) || 'Dockerfile',
      buildContext: (containerConfig.buildContext as string) || '.',
      imageRepo: (containerConfig.imageRepo as string) || (containerConfig.imageTag as string) || '',
      skipBuildIfRepoSet: containerConfig.skipBuildIfRepoSet !== undefined ? Boolean(containerConfig.skipBuildIfRepoSet) : true,
    },
    zap: {
      enabled: initialMap.zap ?? false,
      targetUrl: (zapConfig.targetUrl as string) || '',
      zapScanMode: (zapConfig.zapScanMode as 'baseline' | 'traditional-active' | 'api') || 'traditional-active',
      openApiUrl: (zapConfig.openApiUrl as string) || '',
      maxSpiderDurationMins: Number(zapConfig.maxSpiderDurationMins || 3),
      maxActiveScanDurationMins: Number(zapConfig.maxActiveScanDurationMins || 10),
      excludeRegex: (zapConfig.excludeRegex as string) || '.*logout.*|.*signout.*',
      authType: (zapConfig.authType as 'none' | 'bearertoken' | 'cookie' | 'header') || 'none',
      hasStoredAuth: Boolean(zapConfig.hasStoredAuth),
      token: '',
      cookie: '',
      headerName: '',
      headerValue: '',
    },
  });

  const [hasChanges, setHasChanges] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [copiedYaml, setCopiedYaml] = useState(false);

  const activeCount = useMemo(() => {
    let count = 0;
    if (scanners.gitleaks.enabled) count++;
    if (scanners.trivy.enabled) count++;
    if (scanners.opengrep.enabled) count++;
    if (scanners.checkov.enabled) count++;
    if (scanners.container.enabled) count++;
    if (scanners.zap.enabled) count++;
    return count;
  }, [scanners]);

  const yamlPreview = useMemo(() => {
    const list = [
      `gitleaks[${scanners.gitleaks.enabled ? 'on' : 'off'}]`,
      `trivy[${scanners.trivy.enabled ? 'on' : 'off'}]`,
      `opengrep[${scanners.opengrep.enabled ? 'on' : 'off'}]`,
      `checkov[${scanners.checkov.enabled ? 'on' : 'off'}]`,
      `container[${scanners.container.enabled ? 'on' : 'off'}]`,
      `zap[${scanners.zap.enabled ? 'on' : 'off'}]`,
    ];
    return `version: "1.8" | scanners: ${list.join(', ')}`;
  }, [scanners]);

  // Coverage percentage
  const coveragePercent = useMemo(() => {
    let pct = 0;
    if (scanners.gitleaks.enabled) pct += 30;
    if (scanners.trivy.enabled) pct += 30;
    if (scanners.container.enabled) pct += 15;
    if (scanners.opengrep.enabled) pct += 10;
    if (scanners.checkov.enabled) pct += 5;
    if (scanners.zap.enabled) pct += 10;
    return Math.min(100, pct);
  }, [scanners]);

  const toggleScanner = (toolKey: 'gitleaks' | 'trivy' | 'opengrep' | 'checkov' | 'container' | 'zap') => {
    setScanners((prev) => ({
      ...prev,
      [toolKey]: {
        ...prev[toolKey],
        enabled: !prev[toolKey].enabled,
      },
    }));
    setHasChanges(true);
  };

  const handleAddExclusion = (e: React.KeyboardEvent | React.MouseEvent) => {
    if (scanners.gitleaks.newExclusion.trim()) {
      setScanners((prev) => ({
        ...prev,
        gitleaks: {
          ...prev.gitleaks,
          exclusions: [...prev.gitleaks.exclusions, prev.gitleaks.newExclusion.trim()],
          newExclusion: '',
        },
      }));
      setHasChanges(true);
    }
  };

  const handleRemoveExclusion = (index: number) => {
    setScanners((prev) => ({
      ...prev,
      gitleaks: {
        ...prev.gitleaks,
        exclusions: prev.gitleaks.exclusions.filter((_, i) => i !== index),
      },
    }));
    setHasChanges(true);
  };

  const handleCopyYaml = () => {
    navigator.clipboard.writeText(yamlPreview);
    setCopiedYaml(true);
    setTimeout(() => setCopiedYaml(false), 2000);
  };

  const handleDiscard = () => {
    setScanners({
      gitleaks: {
        enabled: initialMap.gitleaks ?? true,
        severityGate: 'any',
        exclusions: ['tests/**', '*.sample.env'],
        newExclusion: '',
      },
      trivy: {
        enabled: initialMap.trivy ?? true,
        autoEnrichEpss: trivyConfig.autoEnrichEpss !== undefined ? Boolean(trivyConfig.autoEnrichEpss) : true,
        generateSbom: trivyConfig.generateSbom !== undefined ? Boolean(trivyConfig.generateSbom) : false,
        threshold: trivyConfig.threshold || 'high_critical',
      },
      opengrep: {
        enabled: initialMap.opengrep ?? false,
        ruleset: 'owasp_top_10',
      },
      checkov: {
        enabled: initialMap.checkov ?? false,
        frameworks: {
          terraform: true,
          k8s: true,
          dockerfile: false,
          helm: false,
        },
        baseline: 'CIS Benchmark v1.4',
      },
      container: {
        enabled: initialMap.container ?? false,
        source: (containerConfig.source as 'auto' | 'dockerfile' | 'registry') || 'auto',
        dockerfilePath: (containerConfig.dockerfilePath as string) || 'Dockerfile',
        buildContext: (containerConfig.buildContext as string) || '.',
        imageRepo: (containerConfig.imageRepo as string) || (containerConfig.imageTag as string) || '',
        skipBuildIfRepoSet: containerConfig.skipBuildIfRepoSet !== undefined ? Boolean(containerConfig.skipBuildIfRepoSet) : true,
      },
      zap: {
        enabled: initialMap.zap ?? false,
        targetUrl: (zapConfig.targetUrl as string) || '',
        zapScanMode: (zapConfig.zapScanMode as 'baseline' | 'traditional-active' | 'api') || 'traditional-active',
        openApiUrl: (zapConfig.openApiUrl as string) || '',
        maxSpiderDurationMins: Number(zapConfig.maxSpiderDurationMins || 3),
        maxActiveScanDurationMins: Number(zapConfig.maxActiveScanDurationMins || 10),
        excludeRegex: (zapConfig.excludeRegex as string) || '.*logout.*|.*signout.*',
        authType: (zapConfig.authType as 'none' | 'bearertoken' | 'cookie' | 'header') || 'none',
        hasStoredAuth: Boolean(zapConfig.hasStoredAuth),
        token: '',
        cookie: '',
        headerName: '',
        headerValue: '',
      },
    });
    setHasChanges(false);
  };

  const handleSave = async () => {
    setIsSaving(true);
    try {
      const toolKeys = ['gitleaks', 'trivy', 'opengrep', 'checkov', 'container', 'zap'] as const;
      await Promise.all(
        toolKeys.map((tool) => {
          let payloadConfig: Record<string, any> = (scanners as any)[tool];
          if (tool === 'zap') {
            const z = scanners.zap;
            const hasNewSecret =
              (z.authType === 'bearertoken' && z.token.trim().length > 0) ||
              (z.authType === 'cookie' && z.cookie.trim().length > 0) ||
              (z.authType === 'header' && z.headerName.trim().length > 0);
            payloadConfig = {
              targetUrl: z.targetUrl.trim(),
              zapScanMode: z.zapScanMode,
              openApiUrl: z.openApiUrl.trim(),
              maxSpiderDurationMins: Number(z.maxSpiderDurationMins || 3),
              maxActiveScanDurationMins: Number(z.maxActiveScanDurationMins || 10),
              excludeRegex: z.excludeRegex.trim() || '.*logout.*|.*signout.*',
              authType: z.authType,
              keepExistingAuth: z.authType !== 'none' && !hasNewSecret && z.hasStoredAuth,
              token: z.authType === 'bearertoken' ? z.token.trim() : undefined,
              cookie: z.authType === 'cookie' ? z.cookie.trim() : undefined,
              headers:
                z.authType === 'header' && z.headerName.trim()
                  ? [{ key: z.headerName.trim(), value: z.headerValue }]
                  : undefined,
            };
          }
          return fetch(`/api/projects/${project.id}/integrations`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              toolId: tool,
              enabled: (scanners as any)[tool].enabled,
              config: payloadConfig,
            }),
          }).catch((err) => console.warn('Patch failed', err));
        })
      );

      if (
        scanners.zap.authType !== 'none' &&
        (scanners.zap.token.trim() || scanners.zap.cookie.trim() || scanners.zap.headerName.trim())
      ) {
        setScanners((prev) => ({
          ...prev,
          zap: {
            ...prev.zap,
            hasStoredAuth: true,
            token: '',
            cookie: '',
            headerName: '',
            headerValue: '',
          },
        }));
      } else if (scanners.zap.authType === 'none') {
        setScanners((prev) => ({
          ...prev,
          zap: { ...prev.zap, hasStoredAuth: false },
        }));
      }

      setHasChanges(false);
      setToastMessage(`Integration Policy applied to ${project.name}`);
      setTimeout(() => setToastMessage(null), 3500);
    } catch (err: any) {
      alert('Error updating policy: ' + err.message);
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="w-full flex flex-col pb-28 text-[#d4e4fa]">
      {/* Toast Notification */}
      {toastMessage && (
        <div className="fixed top-20 right-6 z-50 bg-[#273647] border border-[#4edea3]/40 px-4 py-2.5 rounded-lg shadow-2xl flex items-center gap-2.5 text-[#d4e4fa] font-mono text-[13px] animate-in fade-in slide-in-from-top-4 duration-300">
          <CheckCircle2 className="w-4 h-4 text-[#4edea3]" />
          <span>{toastMessage}</span>
        </div>
      )}

      {/* Top Navigation & Action Bar */}
      <div className="flex items-center justify-between gap-4 mb-4 pb-3 border-b border-[#1c2b3c] flex-wrap">
        <Link
          href="/projects"
          className="inline-flex items-center gap-2 px-3 py-1.5 bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] hover:border-[#273647] text-[#c7c4d7] hover:text-[#d4e4fa] rounded-lg text-xs font-mono transition-colors shadow-sm"
        >
          <ArrowLeft className="w-3.5 h-3.5 text-[#8083ff]" />
          <span>Back to Repositories</span>
        </Link>

        <div className="flex items-center gap-3">
          <ProjectScanButton projectId={project.id} />
        </div>
      </div>

      {/* Sub-Header & Metadata Telemetry Bar */}
      <div className="flex flex-col gap-2 mb-6">
        {/* Breadcrumb */}
        <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#908fa0]">
          <Link href="/projects" className="hover:text-[#d4e4fa] transition-colors">
            Repositories
          </Link>
          <span>/</span>
          <span className="hover:text-[#d4e4fa] transition-colors">{project.name}</span>
          <span>/</span>
          <span className="text-[#c0c1ff] font-medium">Scanner Integrations &amp; Gating Rules</span>
        </div>

        {/* Title & Status Pills */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex flex-col gap-1">
            <h1 className="font-sans text-[24px] leading-8 font-bold text-[#d4e4fa] tracking-tight flex items-center gap-3">
              <span>Scanner Integrations &amp; Gating Rules</span>
              <span className="font-mono text-[11px] font-medium px-2 py-0.5 rounded-full bg-[#1c2b3c] text-[#c7c4d7]">
                Policy Engine v1.8
              </span>
            </h1>
            <p className="font-sans text-[13px] text-[#c7c4d7]">
              Configure which open-source scanning engines execute on commit and pull request webhooks for{' '}
              <span className="font-mono text-[12px] text-[#d4e4fa] bg-[#1c2b3c] px-1.5 py-0.5 rounded">
                {project.name}
              </span>
              .
            </p>
          </div>

          <div className="flex items-center gap-3 flex-wrap">
            {/* Active Gates Counter */}
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#1c2b3c] border border-[#273647]">
              <div className="relative flex items-center justify-center">
                <span className="w-2 h-2 rounded-full bg-[#4edea3]"></span>
                <span className="w-2 h-2 rounded-full bg-[#4edea3] animate-ping absolute opacity-75"></span>
              </div>
              <span className="font-mono text-[11px] text-[#d4e4fa]">
                Active Gates:{' '}
                <strong className="text-[#4edea3] font-bold">
                  {activeCount} of 6 Enabled
                </strong>
              </span>
            </div>

            {/* Sync Mode */}
            <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] text-[#c7c4d7] font-mono text-[11px]">
              <GitBranch className="w-3.5 h-3.5 text-[#4edea3]" />
              <span>
                Sync Mode: <span className="text-[#d4e4fa]">Webhook (push, pull_request)</span>
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* 2x3 Bento Grid of Scanners */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {/* CARD 1: GITLEAKS */}
        <div
          className={`rounded-lg bg-[#0d1c2d] border transition-all duration-200 flex flex-col justify-between ${
            scanners.gitleaks.enabled
              ? 'border-[#8083ff]/40 shadow-[0_0_16px_rgba(128,131,255,0.12)]'
              : 'border-[#1c2b3c] opacity-80 hover:opacity-100'
          }`}
        >
          <div>
            {/* Header */}
            <div className="p-4 flex items-start justify-between bg-[#122131]/60 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-lg bg-[#8083ff]/20 flex items-center justify-center text-[#c0c1ff]">
                  <Key className="w-5 h-5 text-[#c0c1ff]" />
                </div>
                <div className="flex flex-col">
                  <div className="flex items-center gap-1.5">
                    <span className="font-sans text-[15px] font-bold text-[#d4e4fa]">Gitleaks</span>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#273647] text-[#908fa0]">
                      v8.18.2
                    </span>
                  </div>
                  {scanners.gitleaks.enabled ? (
                    <span className="font-mono text-[11px] text-[#4edea3] font-semibold flex items-center gap-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]"></span>ACTIVE GATE
                    </span>
                  ) : (
                    <span className="font-mono text-[11px] text-[#908fa0]">DISABLED</span>
                  )}
                </div>
              </div>

              {/* Toggle switch */}
              <button
                type="button"
                onClick={() => toggleScanner('gitleaks')}
                className={`w-10 h-5 rounded-full transition-colors relative p-0.5 ${
                  scanners.gitleaks.enabled ? 'bg-[#8083ff] shadow-[0_0_8px_rgba(99,102,241,0.5)]' : 'bg-[#273647]'
                }`}
              >
                <div
                  className={`w-4 h-4 rounded-full bg-white transition-transform ${
                    scanners.gitleaks.enabled ? 'translate-x-5 bg-[#0d0096]' : 'translate-x-0 bg-[#908fa0]'
                  }`}
                />
              </button>
            </div>

            {/* Body */}
            <div className="p-4 flex flex-col gap-3.5">
              <p className="font-sans text-[12px] text-[#c7c4d7] leading-relaxed">
                Scans commit history for API keys, private tokens, and high-entropy secrets using deterministic regex profiles.
              </p>

              {/* Gate Rule Dropdown */}
              <div className="flex flex-col gap-1">
                <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                  Severity Failure Gate
                </label>
                <div className="relative">
                  <select
                    value={scanners.gitleaks.severityGate}
                    onChange={(e) => {
                      setScanners((prev) => ({
                        ...prev,
                        gitleaks: { ...prev.gitleaks, severityGate: e.target.value },
                      }));
                      setHasChanges(true);
                    }}
                    className="w-full bg-[#010f1f] text-[#d4e4fa] border border-[#1c2b3c] font-mono text-[11px] px-3 py-1.5 rounded focus:outline-none appearance-none cursor-pointer"
                  >
                    <option value="any">Fail PR on: Any secret found</option>
                    <option value="high_entropy">Fail PR on: High entropy only (&gt; 4.5)</option>
                    <option value="notify">Notify only (Non-blocking telemetry)</option>
                  </select>
                  <ChevronDown className="w-3.5 h-3.5 text-[#908fa0] absolute right-2.5 top-2.5 pointer-events-none" />
                </div>
              </div>

              {/* Path Exclusion Globs */}
              <div className="flex flex-col gap-1">
                <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                  Path Exclusion Glob
                </label>
                <div className="flex flex-wrap gap-1.5 p-1.5 bg-[#010f1f] border border-[#1c2b3c] rounded min-h-[34px] items-center">
                  {scanners.gitleaks.exclusions.map((glob, i) => (
                    <span
                      key={i}
                      className="inline-flex items-center gap-1 font-mono text-[10px] px-2 py-0.5 rounded bg-[#1c2b3c] text-[#d4e4fa]"
                    >
                      {glob}
                      <button
                        type="button"
                        onClick={() => handleRemoveExclusion(i)}
                        className="text-[#908fa0] hover:text-[#ffb4ab] transition-colors"
                      >
                        <X className="w-2.5 h-2.5" />
                      </button>
                    </span>
                  ))}
                  <div className="inline-flex items-center gap-1">
                    <input
                      type="text"
                      placeholder="Add pattern..."
                      value={scanners.gitleaks.newExclusion}
                      onChange={(e) =>
                        setScanners((prev) => ({
                          ...prev,
                          gitleaks: { ...prev.gitleaks, newExclusion: e.target.value },
                        }))
                      }
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          handleAddExclusion(e);
                        }
                      }}
                      className="bg-transparent font-mono text-[10px] text-[#d4e4fa] focus:outline-none w-20 placeholder:text-[#908fa0]"
                    />
                    {scanners.gitleaks.newExclusion && (
                      <button
                        type="button"
                        onClick={handleAddExclusion}
                        className="text-[#c0c1ff] hover:text-white"
                      >
                        <Plus className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Footer */}
          <div className="px-4 py-2 bg-[#010f1f] border-t border-[#1c2b3c] flex items-center justify-between font-mono text-[11px] text-[#908fa0]">
            <span className="flex items-center gap-1 text-[#4edea3]">
              <Zap className="w-3 h-3 text-[#4edea3]" /> Execution SLA: ~1.2s avg
            </span>
            <span className="text-[#c7c4d7]">142 rules active</span>
          </div>
        </div>

        {/* CARD 2: TRIVY FS */}
        <div
          className={`rounded-lg bg-[#0d1c2d] border transition-all duration-200 flex flex-col justify-between ${
            scanners.trivy.enabled
              ? 'border-[#8083ff]/40 shadow-[0_0_16px_rgba(128,131,255,0.12)]'
              : 'border-[#1c2b3c] opacity-80 hover:opacity-100'
          }`}
        >
          <div>
            {/* Header */}
            <div className="p-4 flex items-start justify-between bg-[#122131]/60 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-lg bg-[#00885d]/30 flex items-center justify-center text-[#4edea3]">
                  <Layers className="w-5 h-5 text-[#4edea3]" />
                </div>
                <div className="flex flex-col">
                  <div className="flex items-center gap-1.5">
                    <span className="font-sans text-[15px] font-bold text-[#d4e4fa]">Trivy FS</span>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#273647] text-[#908fa0]">
                      v0.51.0
                    </span>
                  </div>
                  {scanners.trivy.enabled ? (
                    <span className="font-mono text-[11px] text-[#4edea3] font-semibold flex items-center gap-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]"></span>ACTIVE GATE
                    </span>
                  ) : (
                    <span className="font-mono text-[11px] text-[#908fa0]">DISABLED</span>
                  )}
                </div>
              </div>

              {/* Toggle switch */}
              <button
                type="button"
                onClick={() => toggleScanner('trivy')}
                className={`w-10 h-5 rounded-full transition-colors relative p-0.5 ${
                  scanners.trivy.enabled ? 'bg-[#8083ff] shadow-[0_0_8px_rgba(99,102,241,0.5)]' : 'bg-[#273647]'
                }`}
              >
                <div
                  className={`w-4 h-4 rounded-full bg-white transition-transform ${
                    scanners.trivy.enabled ? 'translate-x-5 bg-[#0d0096]' : 'translate-x-0 bg-[#908fa0]'
                  }`}
                />
              </button>
            </div>

            {/* Body */}
            <div className="p-4 flex flex-col gap-3.5">
              <p className="font-sans text-[12px] text-[#c7c4d7] leading-relaxed">
                Detects known CVEs in application lockfiles, manifests, and direct/transitive dependencies with feed correlation.
              </p>

              {/* Checkboxes */}
              <div className="flex flex-col gap-2">
                <label className="flex items-center gap-2 cursor-pointer text-[#d4e4fa] font-sans text-[12px] select-none">
                  <input
                    type="checkbox"
                    checked={scanners.trivy.autoEnrichEpss}
                    onChange={(e) => {
                      setScanners((prev) => ({
                        ...prev,
                        trivy: { ...prev.trivy, autoEnrichEpss: e.target.checked },
                      }));
                      setHasChanges(true);
                    }}
                    className="w-3.5 h-3.5 rounded bg-[#010f1f] border border-[#1c2b3c] accent-[#8083ff]"
                  />
                  <span>Auto-enrich with FIRST.org EPSS and CISA KEV feeds</span>
                </label>

                <label className="flex items-center gap-2 cursor-pointer text-[#d4e4fa] font-sans text-[12px] select-none">
                  <input
                    type="checkbox"
                    checked={scanners.trivy.generateSbom}
                    onChange={(e) => {
                      setScanners((prev) => ({
                        ...prev,
                        trivy: { ...prev.trivy, generateSbom: e.target.checked },
                      }));
                      setHasChanges(true);
                    }}
                    className="w-3.5 h-3.5 rounded bg-[#010f1f] border border-[#1c2b3c] accent-[#8083ff]"
                  />
                  <span>Generate CycloneDX 1.5 SBOM</span>
                </label>
              </div>

              {/* Threshold Dropdown */}
              <div className="flex flex-col gap-1">
                <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                  Vulnerability Threshold
                </label>
                <div className="relative">
                  <select
                    value={scanners.trivy.threshold}
                    onChange={(e) => {
                      setScanners((prev) => ({
                        ...prev,
                        trivy: { ...prev.trivy, threshold: e.target.value },
                      }));
                      setHasChanges(true);
                    }}
                    className="w-full bg-[#010f1f] text-[#d4e4fa] border border-[#1c2b3c] font-mono text-[11px] px-3 py-1.5 rounded focus:outline-none appearance-none cursor-pointer"
                  >
                    <option value="high_critical">Fail on: High or Critical</option>
                    <option value="critical_only">Fail on: Critical Only</option>
                    <option value="cvss_7">Fail on: Any CVSS &gt;= 7.0</option>
                  </select>
                  <ChevronDown className="w-3.5 h-3.5 text-[#908fa0] absolute right-2.5 top-2.5 pointer-events-none" />
                </div>
              </div>
            </div>
          </div>

          {/* Footer */}
          <div className="px-4 py-2 bg-[#010f1f] border-t border-[#1c2b3c] flex items-center justify-between font-mono text-[11px] text-[#908fa0]">
            <span className="flex items-center gap-1 text-[#4edea3]">
              <Layers className="w-3 h-3 text-[#4edea3]" /> Coverage: 428 pkgs evaluated
            </span>
            <span className="text-[#c7c4d7]">SCA Database: Live</span>
          </div>
        </div>

        {/* CARD 3: OPENGREP */}
        <div
          className={`rounded-lg bg-[#0d1c2d] border transition-all duration-200 flex flex-col justify-between ${
            scanners.opengrep.enabled
              ? 'border-[#8083ff]/40 shadow-[0_0_16px_rgba(128,131,255,0.12)]'
              : 'border-[#1c2b3c] opacity-80 hover:opacity-100'
          }`}
        >
          <div>
            {/* Header */}
            <div className="p-4 flex items-start justify-between bg-[#122131]/60 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-lg bg-[#273647] flex items-center justify-center text-[#908fa0]">
                  <Terminal className="w-5 h-5 text-[#908fa0]" />
                </div>
                <div className="flex flex-col">
                  <div className="flex items-center gap-1.5">
                    <span className="font-sans text-[15px] font-bold text-[#d4e4fa]">Opengrep</span>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#273647] text-[#908fa0]">
                      v1.4.0
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-[#908fa0] font-medium">
                    {scanners.opengrep.enabled ? 'ACTIVE GATE' : 'Phase 2 Module — Disabled'}
                  </span>
                </div>
              </div>

              {/* Toggle switch */}
              <button
                type="button"
                onClick={() => toggleScanner('opengrep')}
                className={`w-10 h-5 rounded-full transition-colors relative p-0.5 ${
                  scanners.opengrep.enabled ? 'bg-[#8083ff] shadow-[0_0_8px_rgba(99,102,241,0.5)]' : 'bg-[#273647]'
                }`}
              >
                <div
                  className={`w-4 h-4 rounded-full bg-white transition-transform ${
                    scanners.opengrep.enabled ? 'translate-x-5 bg-[#0d0096]' : 'translate-x-0 bg-[#908fa0]'
                  }`}
                />
              </button>
            </div>

            {/* Body */}
            <div className="p-4 flex flex-col gap-3.5">
              <p className="font-sans text-[12px] text-[#c7c4d7] leading-relaxed">
                Fast semantic AST pattern matching and taint tracking across TypeScript, Go, and Python syntax nodes.
              </p>

              {/* Semantic Ruleset Radios */}
              <div className="flex flex-col gap-1">
                <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                  Semantic Ruleset
                </label>
                <div className="space-y-1.5 bg-[#010f1f] border border-[#1c2b3c] p-2.5 rounded font-sans text-[12px]">
                  <label className="flex items-center gap-2 cursor-pointer text-[#d4e4fa]">
                    <input
                      type="radio"
                      name="opengrep-ruleset"
                      value="owasp_top_10"
                      checked={scanners.opengrep.ruleset === 'owasp_top_10'}
                      onChange={(e) => {
                        setScanners((prev) => ({
                          ...prev,
                          opengrep: { ...prev.opengrep, ruleset: e.target.value },
                        }));
                        setHasChanges(true);
                      }}
                      className="accent-[#8083ff]"
                    />
                    <span>Default OWASP Top 10</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer text-[#c7c4d7] hover:text-[#d4e4fa]">
                    <input
                      type="radio"
                      name="opengrep-ruleset"
                      value="cwe_25"
                      checked={scanners.opengrep.ruleset === 'cwe_25'}
                      onChange={(e) => {
                        setScanners((prev) => ({
                          ...prev,
                          opengrep: { ...prev.opengrep, ruleset: e.target.value },
                        }));
                        setHasChanges(true);
                      }}
                      className="accent-[#8083ff]"
                    />
                    <span>Strict Security (CWE Top 25)</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer text-[#c7c4d7] hover:text-[#d4e4fa]">
                    <input
                      type="radio"
                      name="opengrep-ruleset"
                      value="custom_yaml"
                      checked={scanners.opengrep.ruleset === 'custom_yaml'}
                      onChange={(e) => {
                        setScanners((prev) => ({
                          ...prev,
                          opengrep: { ...prev.opengrep, ruleset: e.target.value },
                        }));
                        setHasChanges(true);
                      }}
                      className="accent-[#8083ff]"
                    />
                    <span>Custom YAML Ruleset</span>
                  </label>
                </div>
              </div>

              {/* Disabled Warning Banner */}
              {!scanners.opengrep.enabled && (
                <div className="p-2.5 rounded bg-[#1c2b3c]/60 border border-[#1c2b3c] flex items-start gap-2">
                  <Info className="w-3.5 h-3.5 text-[#908fa0] shrink-0 mt-0.5" />
                  <span className="font-sans text-[11px] text-[#c7c4d7]">
                    Enable toggle above to enforce static syntax triage on PR gates.
                  </span>
                </div>
              )}
            </div>
          </div>

          {/* Footer */}
          <div className="px-4 py-2 bg-[#010f1f] border-t border-[#1c2b3c] flex items-center justify-between font-mono text-[11px] text-[#908fa0]">
            <span className="flex items-center gap-1 text-[#c7c4d7]">
              <FileCode className="w-3 h-3 text-[#c0c1ff]" /> SAST Semantic Engine
            </span>
            <span className="text-[#908fa0]">Standalone CLI</span>
          </div>
        </div>

        {/* CARD 4: CHECKOV */}
        <div
          className={`rounded-lg bg-[#0d1c2d] border transition-all duration-200 flex flex-col justify-between ${
            scanners.checkov.enabled
              ? 'border-[#8083ff]/40 shadow-[0_0_16px_rgba(128,131,255,0.12)]'
              : 'border-[#1c2b3c] opacity-80 hover:opacity-100'
          }`}
        >
          <div>
            {/* Header */}
            <div className="p-4 flex items-start justify-between bg-[#122131]/60 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-lg bg-[#273647] flex items-center justify-center text-[#908fa0]">
                  <CloudLightning className="w-5 h-5 text-[#908fa0]" />
                </div>
                <div className="flex flex-col">
                  <div className="flex items-center gap-1.5">
                    <span className="font-sans text-[15px] font-bold text-[#d4e4fa]">Checkov</span>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#273647] text-[#908fa0]">
                      v3.2.0
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-[#908fa0] font-medium">
                    {scanners.checkov.enabled ? 'ACTIVE GATE' : 'DISABLED'}
                  </span>
                </div>
              </div>

              {/* Toggle switch */}
              <button
                type="button"
                onClick={() => toggleScanner('checkov')}
                className={`w-10 h-5 rounded-full transition-colors relative p-0.5 ${
                  scanners.checkov.enabled ? 'bg-[#8083ff] shadow-[0_0_8px_rgba(99,102,241,0.5)]' : 'bg-[#273647]'
                }`}
              >
                <div
                  className={`w-4 h-4 rounded-full bg-white transition-transform ${
                    scanners.checkov.enabled ? 'translate-x-5 bg-[#0d0096]' : 'translate-x-0 bg-[#908fa0]'
                  }`}
                />
              </button>
            </div>

            {/* Body */}
            <div className="p-4 flex flex-col gap-3.5">
              <p className="font-sans text-[12px] text-[#c7c4d7] leading-relaxed">
                Prevent cloud misconfigurations and compliance drift across infrastructure-as-code files and manifests.
              </p>

              {/* Framework Checklist */}
              <div className="flex flex-col gap-1">
                <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                  Target IaC Frameworks
                </label>
                <div className="grid grid-cols-2 gap-2 bg-[#010f1f] border border-[#1c2b3c] p-2.5 rounded font-sans text-[12px]">
                  <label className="flex items-center gap-2 cursor-pointer text-[#d4e4fa]">
                    <input
                      type="checkbox"
                      checked={scanners.checkov.frameworks.terraform}
                      onChange={(e) => {
                        setScanners((prev) => ({
                          ...prev,
                          checkov: {
                            ...prev.checkov,
                            frameworks: { ...prev.checkov.frameworks, terraform: e.target.checked },
                          },
                        }));
                        setHasChanges(true);
                      }}
                      className="accent-[#8083ff]"
                    />
                    <span>Terraform (*.tf)</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer text-[#d4e4fa]">
                    <input
                      type="checkbox"
                      checked={scanners.checkov.frameworks.k8s}
                      onChange={(e) => {
                        setScanners((prev) => ({
                          ...prev,
                          checkov: {
                            ...prev.checkov,
                            frameworks: { ...prev.checkov.frameworks, k8s: e.target.checked },
                          },
                        }));
                        setHasChanges(true);
                      }}
                      className="accent-[#8083ff]"
                    />
                    <span>K8s Manifests</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer text-[#c7c4d7]">
                    <input
                      type="checkbox"
                      checked={scanners.checkov.frameworks.dockerfile}
                      onChange={(e) => {
                        setScanners((prev) => ({
                          ...prev,
                          checkov: {
                            ...prev.checkov,
                            frameworks: { ...prev.checkov.frameworks, dockerfile: e.target.checked },
                          },
                        }));
                        setHasChanges(true);
                      }}
                      className="accent-[#8083ff]"
                    />
                    <span>Dockerfile</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer text-[#c7c4d7]">
                    <input
                      type="checkbox"
                      checked={scanners.checkov.frameworks.helm}
                      onChange={(e) => {
                        setScanners((prev) => ({
                          ...prev,
                          checkov: {
                            ...prev.checkov,
                            frameworks: { ...prev.checkov.frameworks, helm: e.target.checked },
                          },
                        }));
                        setHasChanges(true);
                      }}
                      className="accent-[#8083ff]"
                    />
                    <span>Helm Charts</span>
                  </label>
                </div>
              </div>

              {/* Compliance Baseline */}
              <div className="flex items-center justify-between p-2 rounded bg-[#1c2b3c]/60 border border-[#1c2b3c]">
                <span className="font-mono text-[11px] text-[#908fa0]">Compliance Baseline:</span>
                <span className="font-mono text-[11px] text-[#d4e4fa] font-semibold">CIS Benchmark v1.4</span>
              </div>
            </div>
          </div>

          {/* Footer */}
          <div className="px-4 py-2 bg-[#010f1f] border-t border-[#1c2b3c] flex items-center justify-between font-mono text-[11px] text-[#908fa0]">
            <span className="flex items-center gap-1 text-[#c7c4d7]">
              <ShieldAlert className="w-3 h-3 text-[#4edea3]" /> IaC &amp; Posture Guard
            </span>
            <span className="text-[#908fa0]">Bridgecrew Engine</span>
          </div>
        </div>

        {/* CARD 5: TRIVY CONTAINER & IMAGE SCANNER */}
        <div
          className={`rounded-lg bg-[#0d1c2d] border transition-all duration-200 flex flex-col justify-between ${
            scanners.container.enabled
              ? 'border-[#8083ff]/40 shadow-[0_0_16px_rgba(128,131,255,0.12)]'
              : 'border-[#1c2b3c] opacity-80 hover:opacity-100'
          }`}
        >
          <div>
            {/* Header */}
            <div className="p-4 flex items-start justify-between bg-[#122131]/60 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-lg bg-[#273647] flex items-center justify-center text-[#908fa0]">
                  <Box className="w-5 h-5 text-[#8083ff]" />
                </div>
                <div className="flex flex-col">
                  <div className="flex items-center gap-1.5">
                    <span className="font-sans text-[15px] font-bold text-[#d4e4fa]">Trivy Container Image</span>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#273647] text-[#908fa0]">
                      v0.58
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-[#908fa0] font-medium">
                    {scanners.container.enabled ? 'ACTIVE GATE' : 'DISABLED'}
                  </span>
                </div>
              </div>

              {/* Toggle switch */}
              <button
                type="button"
                onClick={() => toggleScanner('container')}
                className={`w-10 h-5 rounded-full transition-colors relative p-0.5 ${
                  scanners.container.enabled ? 'bg-[#8083ff] shadow-[0_0_8px_rgba(99,102,241,0.5)]' : 'bg-[#273647]'
                }`}
              >
                <div
                  className={`w-4 h-4 rounded-full bg-white transition-transform ${
                    scanners.container.enabled ? 'translate-x-5 bg-[#0d0096]' : 'translate-x-0 bg-[#908fa0]'
                  }`}
                />
              </button>
            </div>

            {/* Body */}
            <div className="p-4 flex flex-col gap-3.5">
              <p className="font-sans text-[12px] text-[#c7c4d7] leading-relaxed">
                Scan container images for OS vulnerabilities, binary CVEs, and layer configurations. Supports local Dockerfile builds or remote registry images.
              </p>

              {/* Mode Selector Tabs */}
              <div className="flex rounded-lg bg-[#010f1f] p-1 border border-[#1c2b3c]">
                <button
                  type="button"
                  onClick={() => {
                    setScanners((prev) => ({
                      ...prev,
                      container: { ...prev.container, source: 'dockerfile' },
                    }));
                    setHasChanges(true);
                  }}
                  className={`flex-1 py-1 px-2 rounded font-sans text-[11px] font-medium transition-colors ${
                    scanners.container.source !== 'registry'
                      ? 'bg-[#122131] text-[#8083ff] shadow-sm'
                      : 'text-[#908fa0] hover:text-[#d4e4fa]'
                  }`}
                >
                  Repo Dockerfile
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setScanners((prev) => ({
                      ...prev,
                      container: { ...prev.container, source: 'registry' },
                    }));
                    setHasChanges(true);
                  }}
                  className={`flex-1 py-1 px-2 rounded font-sans text-[11px] font-medium transition-colors ${
                    scanners.container.source === 'registry'
                      ? 'bg-[#122131] text-[#8083ff] shadow-sm'
                      : 'text-[#908fa0] hover:text-[#d4e4fa]'
                  }`}
                >
                  Remote Registry Image
                </button>
              </div>

              {/* Conditional Inputs */}
              {scanners.container.source !== 'registry' ? (
                <>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="flex flex-col gap-1">
                      <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                        Dockerfile Path
                      </label>
                      <input
                        type="text"
                        value={scanners.container.dockerfilePath}
                        onChange={(e) => {
                          setScanners((prev) => ({
                            ...prev,
                            container: { ...prev.container, dockerfilePath: e.target.value },
                          }));
                          setHasChanges(true);
                        }}
                        placeholder="Dockerfile"
                        className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                      />
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                        Build Context
                      </label>
                      <input
                        type="text"
                        value={scanners.container.buildContext}
                        onChange={(e) => {
                          setScanners((prev) => ({
                            ...prev,
                            container: { ...prev.container, buildContext: e.target.value },
                          }));
                          setHasChanges(true);
                        }}
                        placeholder="."
                        className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                      />
                    </div>
                  </div>

                  <div className="flex flex-col gap-1">
                    <div className="flex items-center justify-between">
                      <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                        Registry Override (Optional)
                      </label>
                      <span className="font-mono text-[9px] text-[#4edea3]">Skips build if set</span>
                    </div>
                    <input
                      type="text"
                      value={scanners.container.imageRepo}
                      onChange={(e) => {
                        setScanners((prev) => ({
                          ...prev,
                          container: { ...prev.container, imageRepo: e.target.value },
                        }));
                        setHasChanges(true);
                      }}
                      placeholder="e.g. docker.io/myorg/myapp:latest"
                      className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                    />
                  </div>
                </>
              ) : (
                <div className="flex flex-col gap-1">
                  <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                    Container Image Tag / URI
                  </label>
                  <input
                    type="text"
                    value={scanners.container.imageRepo}
                    onChange={(e) => {
                      setScanners((prev) => ({
                        ...prev,
                        container: { ...prev.container, imageRepo: e.target.value },
                      }));
                      setHasChanges(true);
                    }}
                    placeholder="e.g. docker.io/library/nginx:alpine or ghcr.io/org/app:v1"
                    className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                  />
                </div>
              )}

              {/* Execution Mode Plan Indicator */}
              <div className="p-2.5 rounded bg-[#1c2b3c]/50 border border-[#1c2b3c] flex items-center justify-between">
                <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">Pipeline Action:</span>
                {scanners.container.imageRepo.trim() ? (
                  <span className="font-mono text-[11px] text-[#4edea3] font-medium flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-[#4edea3]" /> Skip build &amp; scan remote image
                  </span>
                ) : (
                  <span className="font-mono text-[11px] text-[#8083ff] font-medium flex items-center gap-1.5">
                    <Zap className="w-3.5 h-3.5 text-[#8083ff]" /> Build Dockerfile &amp; scan local image
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* Footer */}
          <div className="px-4 py-2 bg-[#010f1f] border-t border-[#1c2b3c] flex items-center justify-between font-mono text-[11px] text-[#908fa0]">
            <span className="flex items-center gap-1 text-[#c7c4d7]">
              <Box className="w-3 h-3 text-[#8083ff]" /> Container &amp; OCI Security
            </span>
            <span className="text-[#908fa0]">Trivy Engine</span>
          </div>
        </div>

        {/* CARD 6: OWASP ZAP (DAST) */}
        <div
          className={`flex flex-col justify-between rounded-lg bg-[#0d1c2d] border transition-colors ${
            scanners.zap.enabled
              ? 'border-[#1c2b3c] hover:border-[#8083ff]/40'
              : 'border-[#1c2b3c]/60 opacity-75'
          }`}
        >
          <div className="p-5 flex flex-col gap-4">
            {/* Top Row */}
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-lg bg-[#122131] border border-[#1c2b3c] flex items-center justify-center shrink-0">
                  <Flame className="w-5 h-5 text-[#ffb4ab]" />
                </div>
                <div className="flex flex-col">
                  <div className="flex items-center gap-2">
                    <span className="font-sans text-[15px] font-bold text-[#d4e4fa]">OWASP ZAP (DAST)</span>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#1c2b3c] text-[#908fa0]">
                      v2.x
                    </span>
                  </div>
                  {scanners.zap.enabled ? (
                    <span className="font-mono text-[10px] text-[#4edea3] uppercase tracking-wider mt-0.5">
                      ACTIVE
                    </span>
                  ) : (
                    <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider mt-0.5">
                      DISABLED
                    </span>
                  )}
                </div>
              </div>

              <button
                type="button"
                onClick={() => toggleScanner('zap')}
                className={`w-10 h-5 rounded-full transition-colors relative flex items-center p-0.5 cursor-pointer ${
                  scanners.zap.enabled ? 'bg-[#8083ff] shadow-[0_0_8px_rgba(99,102,241,0.5)]' : 'bg-[#273647]'
                }`}
              >
                <span
                  className={`w-4 h-4 rounded-full transition-transform ${
                    scanners.zap.enabled ? 'translate-x-5 bg-[#0d0096]' : 'translate-x-0 bg-[#908fa0]'
                  }`}
                />
              </button>
            </div>

            {/* Settings Body */}
            <div className="flex flex-col gap-3">
              <div className="flex flex-col gap-1">
                <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                  Target Base URL
                </label>
                <input
                  type="url"
                  value={scanners.zap.targetUrl}
                  onChange={(e) => {
                    setScanners((prev) => ({
                      ...prev,
                      zap: { ...prev.zap, targetUrl: e.target.value },
                    }));
                    setHasChanges(true);
                  }}
                  placeholder="https://staging.example.com"
                  className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                />
              </div>

              <div className="flex flex-col gap-1">
                <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                  Scan Mode
                </label>
                <select
                  value={scanners.zap.zapScanMode}
                  onChange={(e) => {
                    setScanners((prev) => ({
                      ...prev,
                      zap: { ...prev.zap, zapScanMode: e.target.value as 'baseline' | 'traditional-active' | 'api' },
                    }));
                    setHasChanges(true);
                  }}
                  className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-sans text-[12px] focus:outline-none focus:border-[#8083ff]"
                >
                  <option value="baseline">Baseline Passive Scan</option>
                  <option value="traditional-active">Traditional Spider + Active Scan</option>
                  <option value="api">OpenAPI / Swagger Scan</option>
                </select>
              </div>

              {scanners.zap.zapScanMode === 'api' && (
                <div className="flex flex-col gap-1">
                  <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                    OpenAPI Spec URL
                  </label>
                  <input
                    type="url"
                    value={scanners.zap.openApiUrl}
                    onChange={(e) => {
                      setScanners((prev) => ({
                        ...prev,
                        zap: { ...prev.zap, openApiUrl: e.target.value },
                      }));
                      setHasChanges(true);
                    }}
                    placeholder="https://staging.example.com/openapi.json"
                    className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                  />
                </div>
              )}

              <div className="grid grid-cols-2 gap-2">
                <div className="flex flex-col gap-1">
                  <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                    Max Spider (mins)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={30}
                    value={scanners.zap.maxSpiderDurationMins}
                    onChange={(e) => {
                      setScanners((prev) => ({
                        ...prev,
                        zap: { ...prev.zap, maxSpiderDurationMins: Number(e.target.value || 3) },
                      }));
                      setHasChanges(true);
                    }}
                    className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                    Max Active (mins)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={60}
                    value={scanners.zap.maxActiveScanDurationMins}
                    onChange={(e) => {
                      setScanners((prev) => ({
                        ...prev,
                        zap: { ...prev.zap, maxActiveScanDurationMins: Number(e.target.value || 10) },
                      }));
                      setHasChanges(true);
                    }}
                    className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                  />
                </div>
              </div>

              <div className="flex flex-col gap-1">
                <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                  Excluded Path Regex
                </label>
                <input
                  type="text"
                  value={scanners.zap.excludeRegex}
                  onChange={(e) => {
                    setScanners((prev) => ({
                      ...prev,
                      zap: { ...prev.zap, excludeRegex: e.target.value },
                    }));
                    setHasChanges(true);
                  }}
                  placeholder=".*logout.*|.*signout.*"
                  className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                />
              </div>

              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between">
                  <label className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                    Authentication Config
                  </label>
                  {scanners.zap.hasStoredAuth && scanners.zap.authType !== 'none' && (
                    <span className="font-mono text-[9px] px-1.5 py-0.5 rounded bg-[#00885d]/20 text-[#4edea3] border border-[#4edea3]/30 flex items-center gap-1">
                      <Lock className="w-2.5 h-2.5" /> Auth Configured (Encrypted)
                    </span>
                  )}
                </div>
                <select
                  value={scanners.zap.authType}
                  onChange={(e) => {
                    setScanners((prev) => ({
                      ...prev,
                      zap: { ...prev.zap, authType: e.target.value as 'none' | 'bearertoken' | 'cookie' | 'header' },
                    }));
                    setHasChanges(true);
                  }}
                  className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-sans text-[12px] focus:outline-none focus:border-[#8083ff]"
                >
                  <option value="none">None</option>
                  <option value="bearertoken">Bearer Token</option>
                  <option value="cookie">Session Cookie</option>
                  <option value="header">Custom Header</option>
                </select>

                {scanners.zap.authType === 'bearertoken' && (
                  <input
                    type="password"
                    value={scanners.zap.token}
                    onChange={(e) => {
                      setScanners((prev) => ({
                        ...prev,
                        zap: { ...prev.zap, token: e.target.value },
                      }));
                      setHasChanges(true);
                    }}
                    placeholder={scanners.zap.hasStoredAuth ? '•••••••• (leave blank to keep)' : 'Paste Bearer JWT / token'}
                    className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                  />
                )}

                {scanners.zap.authType === 'cookie' && (
                  <input
                    type="password"
                    value={scanners.zap.cookie}
                    onChange={(e) => {
                      setScanners((prev) => ({
                        ...prev,
                        zap: { ...prev.zap, cookie: e.target.value },
                      }));
                      setHasChanges(true);
                    }}
                    placeholder={scanners.zap.hasStoredAuth ? '•••••••• (leave blank to keep)' : 'SESSIONID=abc123; csrftoken=xyz'}
                    className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                  />
                )}

                {scanners.zap.authType === 'header' && (
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="text"
                      value={scanners.zap.headerName}
                      onChange={(e) => {
                        setScanners((prev) => ({
                          ...prev,
                          zap: { ...prev.zap, headerName: e.target.value },
                        }));
                        setHasChanges(true);
                      }}
                      placeholder="X-API-Key"
                      className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                    />
                    <input
                      type="password"
                      value={scanners.zap.headerValue}
                      onChange={(e) => {
                        setScanners((prev) => ({
                          ...prev,
                          zap: { ...prev.zap, headerValue: e.target.value },
                        }));
                        setHasChanges(true);
                      }}
                      placeholder={scanners.zap.hasStoredAuth ? '••••••••' : 'Secret value'}
                      className="bg-[#010f1f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                    />
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Footer */}
          <div className="px-4 py-2 bg-[#010f1f] border-t border-[#1c2b3c] flex items-center justify-between font-mono text-[11px] text-[#908fa0]">
            <span className="flex items-center gap-1 text-[#c7c4d7]">
              <Globe className="w-3 h-3 text-[#ffb4ab]" /> Protocol &amp; API DAST
            </span>
            <span className="text-[#908fa0]">OWASP ZAP Engine</span>
          </div>
        </div>
      </div>

      {/* Real-Time Metrics & Policy Rules Matrix (Secondary Viewport Area) */}
      <div className="mt-6 grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Rule Impact Simulator (2 cols) */}
        <div className="lg:col-span-2 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-[#8083ff]" />
                <h3 className="font-sans text-[15px] font-bold text-[#d4e4fa]">
                  Policy Gating Simulation
                </h3>
              </div>
              <span className="font-mono text-[11px] text-[#4edea3] bg-[#00885d]/20 border border-[#4edea3]/30 px-2 py-0.5 rounded">
                Pass Probability: 94.2%
              </span>
            </div>

            <p className="font-sans text-[12px] text-[#c7c4d7] mb-4">
              Evaluation trace based on the last 50 PR commits against current enabled scanners.
            </p>

            {/* 3 Step Cards */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="p-3.5 rounded bg-[#122131] border border-[#1c2b3c] flex flex-col gap-1">
                <span className="font-mono text-[10px] text-[#908fa0] uppercase">Secret Leaks Gate</span>
                <span className="font-sans text-[20px] font-bold text-[#d4e4fa]">0 Blocks</span>
                <span className="font-mono text-[11px] text-[#4edea3] flex items-center gap-1">
                  <CheckCircle2 className="w-3 h-3" /> Pass on latest main
                </span>
              </div>

              <div className="p-3.5 rounded bg-[#122131] border border-[#1c2b3c] flex flex-col gap-1">
                <span className="font-mono text-[10px] text-[#908fa0] uppercase">SCA Vulnerabilities</span>
                <span className="font-sans text-[20px] font-bold text-[#d4e4fa]">1 Warning</span>
                <span className="font-mono text-[11px] text-[#c7c4d7] flex items-center gap-1">
                  <Info className="w-3 h-3 text-[#c0c1ff]" /> Moderate CVE-2024-21413
                </span>
              </div>

              <div className="p-3.5 rounded bg-[#122131] border border-[#1c2b3c] flex flex-col gap-1">
                <span className="font-mono text-[10px] text-[#908fa0] uppercase">Overall PR Overhead</span>
                <span className="font-sans text-[20px] font-bold text-[#d4e4fa]">~2.8s</span>
                <span className="font-mono text-[11px] text-[#4edea3] flex items-center gap-1">
                  <Zap className="w-3 h-3 text-[#4edea3]" /> Under 10s CI Budget
                </span>
              </div>
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-[#1c2b3c] flex items-center justify-between text-[#908fa0] font-mono text-[11px]">
            <span>
              Gating Policy: <span className="text-[#d4e4fa]">strict-devsecops-v2</span>
            </span>
            <button
              type="button"
              className="text-[#c0c1ff] hover:text-white flex items-center gap-1 transition-colors"
            >
              <span>Inspect historical gating logs</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Security Coverage Donut Telemetry */}
        <div className="rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-2">
              <h3 className="font-sans text-[15px] font-bold text-[#d4e4fa]">Coverage Distribution</h3>
              <span className="font-mono text-[11px] text-[#908fa0]">Aegis AST v1</span>
            </div>

            {/* SVG Donut */}
            <div className="flex items-center justify-center my-3">
              <div className="relative w-32 h-32 flex items-center justify-center">
                <svg className="w-full h-full -rotate-90" viewBox="0 0 36 36">
                  {/* Background Track */}
                  <circle
                    cx="18"
                    cy="18"
                    r="15.9155"
                    className="text-[#1c2b3c]"
                    strokeWidth="4.5"
                    stroke="currentColor"
                    fill="none"
                  />
                  {/* Secrets (35%) */}
                  <circle
                    cx="18"
                    cy="18"
                    r="15.9155"
                    className="text-[#8083ff]"
                    strokeWidth="4.5"
                    strokeDasharray="35 65"
                    strokeDashoffset="0"
                    stroke="currentColor"
                    fill="none"
                  />
                  {/* SCA (40%) */}
                  <circle
                    cx="18"
                    cy="18"
                    r="15.9155"
                    className="text-[#4edea3]"
                    strokeWidth="4.5"
                    strokeDasharray="40 60"
                    strokeDashoffset="-35"
                    stroke="currentColor"
                    fill="none"
                  />
                </svg>
                <div className="absolute flex flex-col items-center justify-center">
                  <span className="font-sans text-[20px] font-bold text-[#d4e4fa]">
                    {coveragePercent}%
                  </span>
                  <span className="font-mono text-[9px] text-[#908fa0] uppercase tracking-wider">
                    Protected
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Legend */}
          <div className="space-y-1.5 font-mono text-[11px]">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-[#c7c4d7]">
                <span className="w-2 h-2 rounded-full bg-[#8083ff] inline-block"></span>
                Secrets (Gitleaks)
              </span>
              <span className="text-[#d4e4fa]">35%</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-[#c7c4d7]">
                <span className="w-2 h-2 rounded-full bg-[#4edea3] inline-block"></span>
                SCA &amp; Deps (Trivy)
              </span>
              <span className="text-[#d4e4fa]">40%</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-[#908fa0]">
                <span className="w-2 h-2 rounded-full bg-[#273647] inline-block"></span>
                SAST / IaC / Container
              </span>
              <span className="text-[#908fa0]">25%</span>
            </div>
          </div>
        </div>
      </div>

      {/* Bottom Sticky Configuration Bar (Docked to Viewport) */}
      <div className="fixed bottom-0 left-64 right-0 h-16 bg-[#010f1f]/95 backdrop-blur-xl z-40 px-6 flex items-center justify-between border-t border-[#1c2b3c] shadow-[0_-8px_24px_rgba(0,0,0,0.7)]">
        {/* Left YAML Live Preview */}
        <div className="flex items-center gap-3 max-w-xl truncate">
          <span className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider hidden xl:inline">
            Sync Manifest:
          </span>
          <div
            onClick={handleCopyYaml}
            title="Click to copy generated policy string"
            className="flex items-center gap-2 bg-[#122131] hover:bg-[#1c2b3c] px-3 py-1.5 rounded-lg border border-[#1c2b3c] overflow-hidden group cursor-pointer transition-colors"
          >
            <FileCode className="w-4 h-4 text-[#8083ff] shrink-0" />
            <code className="font-mono text-[11px] text-[#d4e4fa] truncate">
              {yamlPreview}
            </code>
            {copiedYaml ? (
              <Check className="w-3.5 h-3.5 text-[#4edea3] shrink-0" />
            ) : (
              <Copy className="w-3.5 h-3.5 text-[#908fa0] group-hover:text-[#d4e4fa] shrink-0 transition-colors" />
            )}
          </div>
        </div>

        {/* Center Status */}
        <div className="hidden md:flex items-center gap-2 font-mono text-[12px] text-[#c7c4d7]">
          <span className="w-2 h-2 rounded-full bg-[#4edea3] animate-pulse"></span>
          <span>
            {activeCount} scanners enabled • CI webhook trigger on push
          </span>
        </div>

        {/* Right Action Buttons */}
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            disabled={!hasChanges}
            onClick={handleDiscard}
            className={`h-9 px-4 rounded bg-[#122131] border border-[#1c2b3c] text-[12px] font-sans font-medium transition-colors ${
              hasChanges
                ? 'text-[#c7c4d7] hover:text-[#d4e4fa] hover:bg-[#1c2b3c]'
                : 'text-[#908fa0]/50 cursor-not-allowed'
            }`}
          >
            Discard Changes
          </button>

          <Button
            type="button"
            variant="primary"
            disabled={isSaving}
            onClick={handleSave}
            className="h-9 px-5 bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[12px] font-semibold flex items-center gap-1.5 shadow-[0_0_14px_rgba(128,131,255,0.45)] transition-all cursor-pointer"
          >
            <Check className="w-4 h-4" />
            <span>{isSaving ? 'Applying Policy...' : 'Save Integration Policy'}</span>
          </Button>
        </div>
      </div>
    </div>
  );
}

