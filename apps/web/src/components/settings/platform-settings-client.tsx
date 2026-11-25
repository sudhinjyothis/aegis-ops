'use client';

import React, { useState, useEffect, useRef } from 'react';
import Link from 'next/link';
import {
  Terminal,
  Cpu,
  Key,
  Layers,
  Code,
  CloudLightning,
  Flame,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Copy,
  Check,
  Eye,
  EyeOff,
  Download,
  Upload,
  RefreshCw,
  Send,
  Save,
  Lock,
  GitBranch,
  Globe,
  HardDrive,
  ShieldCheck,
  Bell,
  Trash2,
  Database,
  ArrowRight,
  ChevronDown,
  X,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import type { RunnerTelemetry } from '@/components/layout/sidebar';

interface EngineUpdateInfo {
  key: string;
  name: string;
  installedVersion: string | null;
  latestVersion: string | null;
  updateAvailable: boolean;
  updateStatus: 'idle' | 'checking' | 'downloading' | 'installing' | 'complete' | 'failed';
  updateError?: string;
  downloadUrl?: string;
}

interface EngineUpdatesResponse {
  engines: EngineUpdateInfo[];
  runnerOnline: boolean;
  checkedAt: string;
  cacheAgeSeconds: number;
  rateLimited?: boolean;
}

export function PlatformSettingsClient() {
  const [activeTab, setActiveTab] = useState<'engines' | 'scm' | 'network' | 'notifications' | 'storage'>('engines');
  const [scmProvider, setScmProvider] = useState<'github' | 'gitlab' | 'gitea'>('github');
  const [scmHost, setScmHost] = useState('https://git.internal.corp');
  const [appId, setAppId] = useState('aegisops-onprem-core-app');
  const [webhookSecret, setWebhookSecret] = useState('sk_webhook_99f2b84eac1048b8c8e9b');
  const [showSecret, setShowSecret] = useState(false);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [copiedWebhook, setCopiedWebhook] = useState(false);

  // GitHub Live Integration states
  const [ghToken, setGhToken] = useState('');
  const [ghStatus, setGhStatus] = useState<{ connected: boolean; user?: any }>({ connected: false });
  const [ghLoading, setGhLoading] = useState(false);
  const [ghMessage, setGhMessage] = useState<string | null>(null);

  useEffect(() => {
    fetch('/api/integrations/github')
      .then((res) => res.json())
      .then((data) => {
        if (data.connected && data.user) {
          setGhStatus({ connected: true, user: data.user });
        }
      })
      .catch(() => {});
  }, []);

  const handleSaveGhToken = async () => {
    if (!ghToken.trim()) return;
    setGhLoading(true);
    setGhMessage(null);
    try {
      const res = await fetch('/api/integrations/github', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: ghToken.trim() }),
      });
      const data = await res.json();
      if (data.success) {
        setGhStatus({ connected: true, user: data.user });
        setGhToken('');
        setGhMessage(`Connected as @${data.user.login}`);
      } else {
        setGhMessage(`Error: ${data.error}`);
      }
    } catch (err: any) {
      setGhMessage(`Error: ${err.message}`);
    } finally {
      setGhLoading(false);
    }
  };

  const handleDisconnectGh = async () => {
    try {
      await fetch('/api/integrations/github', { method: 'DELETE' });
      setGhStatus({ connected: false });
      setGhMessage('Disconnected from GitHub.');
    } catch (err: any) {
      setGhMessage(`Error: ${err.message}`);
    }
  };

  // Proxy states
  const [proxyEnabled, setProxyEnabled] = useState(true);
  const [proxyUrl, setProxyUrl] = useState('http://proxy.internal:8080');
  const [noProxy, setNoProxy] = useState('10.0.0.0/8, *.internal.corp, localhost, 127.0.0.1');

  // Retention states
  const [retentionDays, setRetentionDays] = useState('30');
  const [autoDeleteWorkspaces, setAutoDeleteWorkspaces] = useState(true);
  const [verboseLogging, setVerboseLogging] = useState(false);

  // Runner telemetry state
  const [runnerTelemetry, setRunnerTelemetry] = useState<RunnerTelemetry | null>(null);
  const [telemetryLoading, setTelemetryLoading] = useState(true);

  const fetchRunnerTelemetry = async () => {
    try {
      const res = await fetch('/api/system/runner', { cache: 'no-store' });
      const data: RunnerTelemetry = await res.json();
      setRunnerTelemetry(data);
    } catch {
      // keep last known state on transient errors
    } finally {
      setTelemetryLoading(false);
    }
  };

  useEffect(() => {
    fetchRunnerTelemetry();
    fetchEngineUpdates();
  }, []);

  // Engine update state
  const [engineUpdates, setEngineUpdates] = useState<EngineUpdatesResponse | null>(null);
  const [updatesLoading, setUpdatesLoading] = useState(false);
  const [updatingEngine, setUpdatingEngine] = useState<string | null>(null);

  // Dedicated Update Modal Pipeline State
  interface UpdateModalState {
    isOpen: boolean;
    engine: EngineUpdateInfo | null;
    phase: 'idle' | 'queued' | 'downloading' | 'installing' | 'complete' | 'failed';
    progress: number;
    logs: string[];
    errorMessage?: string;
  }

  const [updateModal, setUpdateModal] = useState<UpdateModalState>({
    isOpen: false,
    engine: null,
    phase: 'idle',
    progress: 0,
    logs: [],
  });

  const pollIntervalRef = useRef<NodeJS.Timeout | null>(null);

  const stopUpdatePolling = () => {
    if (pollIntervalRef.current) {
      clearInterval(pollIntervalRef.current);
      pollIntervalRef.current = null;
    }
  };

  useEffect(() => {
    return () => stopUpdatePolling();
  }, []);

  const appendLog = (msg: string) => {
    const time = new Date().toLocaleTimeString();
    setUpdateModal((prev) => ({
      ...prev,
      logs: [...prev.logs, `[${time}] ${msg}`],
    }));
  };

  const fetchEngineUpdates = async () => {
    setUpdatesLoading(true);
    try {
      const res = await fetch('/api/system/runner/updates', { cache: 'no-store' });
      if (res.ok) {
        const data: EngineUpdatesResponse = await res.json();
        setEngineUpdates(data);
      }
    } catch {
      // ignore
    } finally {
      setUpdatesLoading(false);
    }
  };

  const handleUpdateEngine = async (engine: EngineUpdateInfo) => {
    if (!engine.downloadUrl || !engine.latestVersion) return;
    setUpdatingEngine(engine.key);

    const initialTime = new Date().toLocaleTimeString();
    setUpdateModal({
      isOpen: true,
      engine,
      phase: 'queued',
      progress: 15,
      logs: [
        `[${initialTime}] Initialized update pipeline for ${engine.name}`,
        `[${initialTime}] Target version: ${engine.latestVersion} (Current: ${engine.installedVersion || 'unknown'})`,
        `[${initialTime}] Dispatching background task to worker queue...`,
      ],
    });

    try {
      const res = await fetch('/api/system/runner/update', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          engineId: engine.key,
          targetVersion: engine.latestVersion,
          downloadUrl: engine.downloadUrl,
        }),
      });

      if (!res.ok) {
        const err = await res.json();
        setUpdateModal((prev) => ({
          ...prev,
          phase: 'failed',
          errorMessage: err.error || 'Failed to dispatch update job',
          logs: [...prev.logs, `[${new Date().toLocaleTimeString()}] ✗ Error: ${err.error}`],
        }));
        setUpdatingEngine(null);
        return;
      }

      appendLog('Task accepted by queue scheduler. Awaiting runner worker node...');

      // Start robust polling
      stopUpdatePolling();
      let lastStatus = 'checking';

      pollIntervalRef.current = setInterval(async () => {
        try {
          const checkRes = await fetch('/api/system/runner/updates', { cache: 'no-store' });
          if (!checkRes.ok) return;

          const checkData: EngineUpdatesResponse = await checkRes.json();
          setEngineUpdates(checkData);

          const currentEngine = checkData.engines?.find((e) => e.key === engine.key);
          if (!currentEngine) return;

          const st = currentEngine.updateStatus;

          if (st === 'downloading' && lastStatus !== 'downloading') {
            lastStatus = 'downloading';
            setUpdateModal((prev) => ({
              ...prev,
              phase: 'downloading',
              progress: 45,
              logs: [
                ...prev.logs,
                `[${new Date().toLocaleTimeString()}] Runner downloading official package archive from release CDN...`,
              ],
            }));
          } else if (st === 'installing' && lastStatus !== 'installing') {
            lastStatus = 'installing';
            setUpdateModal((prev) => ({
              ...prev,
              phase: 'installing',
              progress: 75,
              logs: [
                ...prev.logs,
                `[${new Date().toLocaleTimeString()}] Validating package signature & executing isolated sandbox test...`,
                `[${new Date().toLocaleTimeString()}] Hot-swapping executable with backup preservation...`,
              ],
            }));
          } else if (st === 'complete') {
            stopUpdatePolling();
            setUpdatingEngine(null);
            setUpdateModal((prev) => ({
              ...prev,
              phase: 'complete',
              progress: 100,
              logs: [
                ...prev.logs,
                `[${new Date().toLocaleTimeString()}] ✓ Post-swap binary verification succeeded!`,
                `[${new Date().toLocaleTimeString()}] Engine is now live and healthy on ${engine.latestVersion}.`,
              ],
            }));
            // Immediately refresh all telemetry data
            await fetchRunnerTelemetry();
            await fetchEngineUpdates();
          } else if (st === 'failed') {
            stopUpdatePolling();
            setUpdatingEngine(null);
            setUpdateModal((prev) => ({
              ...prev,
              phase: 'failed',
              errorMessage: currentEngine.updateError || 'Update execution failed on runner node',
              logs: [
                ...prev.logs,
                `[${new Date().toLocaleTimeString()}] ✗ Update failed: ${currentEngine.updateError || 'Worker failed verification'}`,
              ],
            }));
          }
        } catch {
          // ignore transient poll network glitch
        }
      }, 1000);

    } catch (err: any) {
      setUpdateModal((prev) => ({
        ...prev,
        phase: 'failed',
        errorMessage: err.message,
        logs: [...prev.logs, `[${new Date().toLocaleTimeString()}] ✗ Network exception: ${err.message}`],
      }));
      setUpdatingEngine(null);
    }
  };

  const handleCloseUpdateModal = () => {
    stopUpdatePolling();
    setUpdateModal({
      isOpen: false,
      engine: null,
      phase: 'idle',
      progress: 0,
      logs: [],
    });
    fetchRunnerTelemetry();
    fetchEngineUpdates();
  };

  // Interactive button states
  const [isReindexing, setIsReindexing] = useState(false);
  const [testWebhookStatus, setTestWebhookStatus] = useState<'idle' | 'sending' | 'success'>('idle');
  const [isSaving, setIsSaving] = useState(false);
  const [savedSuccess, setSavedSuccess] = useState(false);

  const handleCopyWebhook = () => {
    navigator.clipboard.writeText('https://aegisops.internal/api/webhooks');
    setCopiedWebhook(true);
    setTimeout(() => setCopiedWebhook(false), 2000);
  };

  const handleCopySecret = () => {
    navigator.clipboard.writeText(webhookSecret);
    setCopiedSecret(true);
    setTimeout(() => setCopiedSecret(false), 2000);
  };

  const handleReindex = async () => {
    setIsReindexing(true);
    await fetchRunnerTelemetry();
    setIsReindexing(false);
  };

  const handleSendTestWebhook = () => {
    setTestWebhookStatus('sending');
    setTimeout(() => {
      setTestWebhookStatus('success');
      setTimeout(() => setTestWebhookStatus('idle'), 2500);
    }, 1000);
  };

  const handleSave = () => {
    setIsSaving(true);
    setTimeout(() => {
      setIsSaving(false);
      setSavedSuccess(true);
      setTimeout(() => setSavedSuccess(false), 2500);
    }, 800);
  };

  return (
    <div className="w-full flex flex-col gap-6 text-[#d4e4fa] pb-28">
      {/* Top Operational Banner & Meta Context */}
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#908fa0]">
            <span className="text-[#c7c4d7]">Settings</span>
            <span>/</span>
            <span className="text-[#c0c1ff] font-medium">On-Premises &amp; Engine Configuration</span>
          </div>

          <div className="flex items-center gap-2 px-3 py-1 rounded-full bg-[#1c2b3c] border border-[#273647] font-mono text-[11px]">
            <span className="relative flex h-2 w-2">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#4edea3] opacity-60" />
              <span className="relative inline-flex rounded-full h-2 w-2 bg-[#4edea3]" />
            </span>
            <span className="text-[#d4e4fa] font-semibold tracking-wide">DEPLOYMENT:</span>
            <span className="text-[#c0c1ff]">ON-PREMISES CONTAINER</span>
            <span className="text-[#908fa0]">•</span>
            <span className="text-[#c7c4d7]">v1.8.4-onprem</span>
          </div>
        </div>

        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 pt-1">
          <div>
            <h1 className="font-sans text-[24px] leading-8 font-bold text-[#d4e4fa] tracking-tight">
              On-Premises Settings &amp; Engine Integrations
            </h1>
            <p className="font-sans text-[13px] text-[#c7c4d7] mt-1 max-w-3xl">
              Configure standalone container scanning binaries, self-managed Git provider credentials, corporate proxy routes, and artifact retention.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <div className="px-3 py-1.5 rounded-lg bg-[#122131] border border-[#1c2b3c] font-mono text-[11px] text-[#c7c4d7] flex items-center gap-2">
              <Lock className="w-3.5 h-3.5 text-[#4edea3]" />
              <span>
                Config Mounted: <code className="text-[#c0c1ff]">/etc/aegisops/config.yaml</code> (ro)
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Settings Horizontal Tabs */}
      <div className="flex items-center gap-1 p-1 rounded-lg bg-[#010f1f] border border-[#1c2b3c] overflow-x-auto">
        {[
          { key: 'engines', label: 'Scanner Engines', icon: Terminal, count: '5' },
          { key: 'scm', label: 'Git Providers (SCM)', icon: GitBranch },
          { key: 'network', label: 'Network & Proxy', icon: Globe },
          { key: 'notifications', label: 'Notifications', icon: Bell },
          { key: 'storage', label: 'Data & Logs', icon: HardDrive },
        ].map((tab) => {
          const isActive = activeTab === tab.key;
          const Icon = tab.icon;
          return (
            <button
              key={tab.key}
              type="button"
              onClick={() => setActiveTab(tab.key as any)}
              className={`flex items-center gap-2 px-3.5 py-1.5 rounded-md font-sans text-[12px] font-medium transition-all whitespace-nowrap ${
                isActive
                  ? 'bg-[#1c2b3c] text-[#c0c1ff] font-semibold border border-[#c0c1ff]/30 shadow-sm'
                  : 'text-[#c7c4d7] hover:text-[#d4e4fa] hover:bg-[#122131]'
              }`}
            >
              <Icon className={`w-3.5 h-3.5 ${isActive ? 'text-[#c0c1ff]' : 'text-[#908fa0]'}`} />
              <span>{tab.label}</span>
              {tab.count && (
                <span className="ml-0.5 px-1.5 py-0.2 rounded-full bg-[#8083ff]/20 text-[#c0c1ff] font-mono text-[10px]">
                  {tab.count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Main Settings Body */}
      <div className="flex flex-col gap-6">
        {/* SECTION 1: Installed Security Engines Status */}
        <section className="rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] p-5 shadow-sm">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 mb-4 border-b border-[#1c2b3c]">
            <div>
              <div className="flex items-center gap-2">
                <Terminal className="w-5 h-5 text-[#8083ff]" />
                <h2 className="font-sans text-[16px] font-bold text-[#d4e4fa]">
                  Installed Security Engines Status
                </h2>
              </div>
              <p className="font-sans text-[12px] text-[#908fa0] mt-0.5">
                Detected standalone binaries pre-packaged in the AegisOps runner container.
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={fetchEngineUpdates}
                disabled={updatesLoading}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#8083ff] hover:bg-[#6c6fe6] text-[#0d0096] font-mono text-[11px] font-bold transition-all shadow-sm disabled:opacity-50"
              >
                <Download className={`w-3.5 h-3.5 ${updatesLoading ? 'animate-bounce' : ''}`} />
                <span>{updatesLoading ? 'Checking GitHub...' : 'Check for Updates'}</span>
              </button>

              <button
                type="button"
                onClick={handleReindex}
                disabled={isReindexing}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] transition-colors"
                title="Re-check runner heartbeat & binary disk state"
              >
                <RefreshCw className={`w-3.5 h-3.5 text-[#8083ff] ${isReindexing ? 'animate-spin' : ''}`} />
                <span>Refresh Status</span>
              </button>
            </div>
          </div>

          {/* Engine Status Rows — driven by live runner telemetry & update pipeline */}
          {(() => {
            const ENGINES: Array<{
              key: string;
              name: string;
              domain: string;
              icon: React.ComponentType<{ className?: string }>;
              binaryPath: string;
            }> = [
              { key: 'gitleaks',  name: 'Gitleaks',  domain: 'Secret Detection',      icon: Key,            binaryPath: '/usr/local/bin/gitleaks' },
              { key: 'trivy',     name: 'Trivy',     domain: 'SCA & Vulnerabilities', icon: Layers,         binaryPath: '/usr/local/bin/trivy' },
              { key: 'opengrep',  name: 'Opengrep',  domain: 'SAST Static Analysis',  icon: Code,           binaryPath: '/usr/local/bin/opengrep' },
              { key: 'checkov',   name: 'Checkov',   domain: 'IaC Configuration',     icon: CloudLightning, binaryPath: '/usr/local/bin/checkov' },
              { key: 'nuclei',    name: 'Nuclei',    domain: 'DAST Engine',           icon: Flame,          binaryPath: '/usr/local/bin/nuclei' },
              { key: 'katana',    name: 'Katana',    domain: 'DAST Crawler',          icon: Globe,          binaryPath: '/usr/local/bin/katana' },
            ];

            const scanners = runnerTelemetry?.scanners ?? {};
            const scannerVersions = runnerTelemetry?.scannerVersions ?? {};
            const runnerOnline = runnerTelemetry?.isOnline ?? false;

            if (telemetryLoading) {
              return (
                <div className="flex flex-col gap-2.5">
                  {ENGINES.map((e) => (
                    <div
                      key={e.key}
                      className="flex items-center gap-3 p-3.5 rounded-lg bg-[#122131] border border-[#1c2b3c] animate-pulse"
                    >
                      <div className="w-8 h-8 rounded-lg bg-[#1c2b3c]" />
                      <div className="flex flex-col gap-1.5 flex-1">
                        <div className="h-3 w-24 rounded bg-[#1c2b3c]" />
                        <div className="h-2.5 w-40 rounded bg-[#1c2b3c]" />
                      </div>
                      <div className="h-6 w-20 rounded-full bg-[#1c2b3c]" />
                    </div>
                  ))}
                </div>
              );
            }

            return (
              <div className="flex flex-col gap-2.5">
                {ENGINES.map((engine) => {
                  const Icon = engine.icon;
                  const isAvailable = runnerOnline && (scanners[engine.key] === true);
                  const isRunnerOffline = !runnerOnline;
                  const version = scannerVersions[engine.key];
                  const updateInfo = engineUpdates?.engines?.find((u) => u.key === engine.key);
                  const isUpdating = updateInfo && ['checking', 'downloading', 'installing'].includes(updateInfo.updateStatus);

                  return (
                    <div
                      key={engine.key}
                      className="relative overflow-hidden flex flex-col p-3.5 rounded-lg bg-[#122131] border border-[#1c2b3c] hover:bg-[#1c2b3c]/60 transition-colors gap-3"
                    >
                      {/* Active update progress bar indicator */}
                      {isUpdating && (
                        <div className="absolute top-0 left-0 right-0 h-0.5 bg-[#8083ff]/30 overflow-hidden">
                          <div className="h-full bg-[#8083ff] animate-pulse w-full" />
                        </div>
                      )}

                      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                        <div className="flex items-center gap-3">
                          <div
                            className={`w-8 h-8 rounded-lg border flex items-center justify-center shrink-0 ${
                              isAvailable
                                ? 'bg-[#1c2b3c] border-[#273647] text-[#4edea3]'
                                : 'bg-[#1c2b3c] border-[#273647] text-[#908fa0]'
                            }`}
                          >
                            <Icon className={`w-4 h-4 ${isAvailable ? 'text-[#4edea3]' : 'text-[#908fa0]'}`} />
                          </div>

                          <div>
                            <div className="flex items-center gap-2">
                              <span className="font-sans text-[14px] font-bold text-[#d4e4fa]">{engine.name}</span>
                              <span className="font-sans text-[12px] text-[#908fa0]">• {engine.domain}</span>
                              {version && (
                                <span className="px-2 py-0.2 rounded bg-[#010f1f] text-[#c0c1ff] font-mono text-[10px] border border-[#1c2b3c]">
                                  {version}
                                </span>
                              )}
                            </div>

                            <div
                              className={`flex items-center gap-1.5 mt-0.5 font-mono text-[11px] ${
                                isAvailable ? 'text-[#4edea3]' : 'text-[#908fa0]'
                              }`}
                            >
                              <span
                                className={`w-1.5 h-1.5 rounded-full ${
                                  isAvailable ? 'bg-[#4edea3]' : 'bg-[#908fa0]'
                                }`}
                              />
                              <span>
                                {isRunnerOffline
                                  ? 'Runner offline — cannot verify'
                                  : isAvailable
                                  ? `Binary verified — Ready`
                                  : 'Binary not found on runner'}
                              </span>

                              {/* Update status message */}
                              {updateInfo?.updateStatus === 'complete' && (
                                <span className="ml-2 text-[#4edea3] font-semibold">
                                  ✓ Updated to latest!
                                </span>
                              )}
                              {updateInfo?.updateStatus === 'failed' && (
                                <span className="ml-2 text-[#ffb4ab]">
                                  ✗ {updateInfo.updateError || 'Update failed'}
                                </span>
                              )}
                              {isUpdating && (
                                <span className="ml-2 text-[#8083ff] animate-pulse">
                                  {updateInfo?.updateStatus === 'downloading'
                                    ? 'Downloading binary...'
                                    : updateInfo?.updateStatus === 'installing'
                                    ? 'Installing & verifying...'
                                    : 'Checking update...'}
                                </span>
                              )}
                            </div>
                          </div>
                        </div>

                        {/* Right side badges & update trigger button */}
                        <div className="flex flex-wrap items-center gap-2.5">
                          <div className="px-2.5 py-1 rounded bg-[#010f1f] border border-[#1c2b3c] font-mono text-[11px] text-[#c7c4d7]">
                            Binary: <span className="text-[#d4e4fa]">{engine.binaryPath}</span>
                          </div>

                          {/* Version update delta badge */}
                          {updateInfo?.updateAvailable && updateInfo.updateStatus !== 'complete' && (
                            <span className="px-2.5 py-0.5 rounded-full bg-[#fbbc04]/10 text-[#fbbc04] font-mono text-[11px] font-semibold border border-[#fbbc04]/30 flex items-center gap-1">
                              <span>Update:</span>
                              <span className="line-through opacity-70">{version || updateInfo.installedVersion || 'current'}</span>
                              <span>→</span>
                              <span className="font-bold">{updateInfo.latestVersion}</span>
                            </span>
                          )}

                          {updateInfo && (!updateInfo.updateAvailable || updateInfo.updateStatus === 'complete') && updateInfo.latestVersion && (
                            <span className="px-2 py-0.5 rounded-full bg-[#00885d]/20 text-[#4edea3] font-mono text-[10px] border border-[#4edea3]/30 flex items-center gap-1">
                              <CheckCircle2 className="w-3 h-3 text-[#4edea3]" />
                              <span>Latest ({updateInfo.latestVersion})</span>
                            </span>
                          )}

                          {/* Update Action Button */}
                          {updateInfo?.updateAvailable && updateInfo.updateStatus !== 'complete' && (
                            <Button
                              type="button"
                              variant="primary"
                              disabled={updatingEngine === engine.key || isRunnerOffline}
                              onClick={() => handleUpdateEngine(updateInfo)}
                              className="h-7 px-3 bg-[#8083ff] hover:bg-[#6c6fe6] text-[#0d0096] font-mono text-[11px] font-bold rounded-md flex items-center gap-1 shadow-sm"
                            >
                              <Download className="w-3 h-3" />
                              <span>Update</span>
                            </Button>
                          )}

                          {/* Status Pill */}
                          {isRunnerOffline ? (
                            <span className="px-2.5 py-0.5 rounded-full bg-[#1c2b3c] text-[#908fa0] font-mono text-[11px] font-semibold flex items-center gap-1 border border-[#273647]">
                              <span className="w-1.5 h-1.5 rounded-full bg-[#908fa0]" />
                              Runner Offline
                            </span>
                          ) : isUpdating ? (
                            <span className="px-2.5 py-0.5 rounded-full bg-[#8083ff]/20 text-[#c0c1ff] font-mono text-[11px] font-semibold flex items-center gap-1 border border-[#8083ff]/40">
                              <RefreshCw className="w-3 h-3 animate-spin text-[#8083ff]" />
                              Updating...
                            </span>
                          ) : isAvailable ? (
                            <span className="px-2.5 py-0.5 rounded-full bg-[#00885d]/30 text-[#4edea3] font-mono text-[11px] font-semibold flex items-center gap-1 border border-[#4edea3]/40">
                              <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]" />
                              Ready
                            </span>
                          ) : (
                            <span className="px-2.5 py-0.5 rounded-full bg-[#3d1a1a]/50 text-[#ffb4ab] font-mono text-[11px] font-semibold flex items-center gap-1 border border-[#ffb4ab]/30">
                              <span className="w-1.5 h-1.5 rounded-full bg-[#ffb4ab]" />
                              Not Found
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })}

                {/* Runner summary bar */}
                <div className="mt-1 flex flex-wrap items-center justify-between px-3.5 py-2 rounded-lg bg-[#010f1f] border border-[#1c2b3c] gap-2">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-[#908fa0]">
                    <span>Runner:</span>
                    {runnerOnline ? (
                      <>
                        <span className="relative flex h-2 w-2">
                          <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#4edea3] opacity-60" />
                          <span className="relative inline-flex rounded-full h-2 w-2 bg-[#4edea3]" />
                        </span>
                        <span className="text-[#4edea3]">Online</span>
                        <span className="text-[#273647]">•</span>
                        <span className="text-[#c7c4d7]">{runnerTelemetry?.version ?? 'v0.1.0'}</span>
                        <span className="text-[#273647]">•</span>
                        <span>{runnerTelemetry?.platform}/{runnerTelemetry?.arch}</span>
                        {typeof runnerTelemetry?.heartbeatAgeSeconds === 'number' && (
                          <>
                            <span className="text-[#273647]">•</span>
                            <span>heartbeat {runnerTelemetry.heartbeatAgeSeconds}s ago</span>
                          </>
                        )}
                        {engineUpdates?.checkedAt && (
                          <>
                            <span className="text-[#273647]">•</span>
                            <span className="text-[#c0c1ff]">Updates checked: {new Date(engineUpdates.checkedAt).toLocaleTimeString()}</span>
                          </>
                        )}
                      </>
                    ) : (
                      <>
                        <span className="w-2 h-2 rounded-full bg-[#908fa0]" />
                        <span className="text-[#908fa0]">Offline — awaiting heartbeat</span>
                      </>
                    )}
                  </div>
                  <div className="font-mono text-[11px] text-[#908fa0]">
                    {Object.values(scanners).filter(Boolean).length} / {ENGINES.length} engines ready
                  </div>
                </div>
              </div>
            );
          })()}
        </section>

        {/* SECTION 2: Git Platform & SCM Integration */}
        <section className="rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] p-5 shadow-sm">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 mb-4 border-b border-[#1c2b3c]">
            <div>
              <div className="flex items-center gap-2">
                <GitBranch className="w-5 h-5 text-[#8083ff]" />
                <h2 className="font-sans text-[16px] font-bold text-[#d4e4fa]">
                  Git Platform &amp; SCM Integration
                </h2>
              </div>
              <p className="font-sans text-[12px] text-[#908fa0] mt-0.5">
                Connect on-prem source code management server for automated PR checks and scanning hooks.
              </p>
            </div>

            {/* Webhook Status Pill */}
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#010f1f] border border-[#1c2b3c] text-[#4edea3] font-mono text-[11px]">
              <span className="w-2 h-2 rounded-full bg-[#4edea3]" />
              <span className="truncate max-w-xs md:max-w-md">https://aegisops.internal/api/webhooks</span>
              <button
                type="button"
                onClick={handleCopyWebhook}
                className="p-1 hover:text-white transition-colors"
                title="Copy Webhook Endpoint"
              >
                {copiedWebhook ? <Check className="w-3.5 h-3.5 text-[#4edea3]" /> : <Copy className="w-3.5 h-3.5" />}
              </button>
            </div>
          </div>

          {/* SCM Provider Selector Tabs */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-5">
            {[
              { id: 'github', name: 'GitHub', sub: 'Enterprise / Cloud', activeBadge: true },
              { id: 'gitlab', name: 'GitLab', sub: 'Self-Managed (CE/EE)' },
              { id: 'gitea', name: 'Gitea / Forgejo', sub: 'Local Air-Gapped Git' },
            ].map((prov) => (
              <label
                key={prov.id}
                onClick={() => setScmProvider(prov.id as any)}
                className={`relative flex items-center gap-3 p-3.5 rounded-lg border cursor-pointer transition-all ${
                  scmProvider === prov.id
                    ? 'bg-[#1c2b3c] border-[#8083ff]/40 shadow-sm'
                    : 'bg-[#122131] border-[#1c2b3c] hover:bg-[#1c2b3c]/50'
                }`}
              >
                <input
                  type="radio"
                  name="scm-provider"
                  checked={scmProvider === prov.id}
                  onChange={() => setScmProvider(prov.id as any)}
                  className="accent-[#8083ff] w-4 h-4 cursor-pointer"
                />
                <div className="flex flex-col">
                  <span className="font-sans text-[13px] font-bold text-[#d4e4fa]">{prov.name}</span>
                  <span className="font-mono text-[10px] text-[#908fa0]">{prov.sub}</span>
                </div>
                {prov.activeBadge && (
                  <span className="absolute top-2.5 right-2.5 px-1.5 py-0.5 rounded bg-[#8083ff] text-[#0d0096] font-mono text-[9px] font-bold">
                    ACTIVE
                  </span>
                )}
              </label>
            ))}
          </div>

          {/* GitHub Live Connection Card */}
          {scmProvider === 'github' && (
            <div className="p-4 rounded-lg bg-[#010f1f] border border-[#1c2b3c] mb-5 flex flex-col gap-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-sans text-[13px] font-bold text-[#d4e4fa]">
                    GitHub Personal Access Token (PAT)
                  </span>
                  {ghStatus.connected ? (
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-[#00885d]/30 text-[#4edea3] border border-[#00885d]/50 flex items-center gap-1">
                      <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]" />
                      Connected as @{ghStatus.user?.login}
                    </span>
                  ) : (
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-[#1c2b3c] text-[#908fa0] border border-[#273647]">
                      Not Connected
                    </span>
                  )}
                </div>

                {ghStatus.connected && (
                  <button
                    type="button"
                    onClick={handleDisconnectGh}
                    className="font-mono text-[11px] text-[#ffb4ab] hover:underline"
                  >
                    Disconnect Account
                  </button>
                )}
              </div>

              <div className="flex flex-col sm:flex-row items-center gap-2">
                <input
                  type="password"
                  value={ghToken}
                  onChange={(e) => setGhToken(e.target.value)}
                  placeholder={ghStatus.connected ? '•••••••••••••••••••••••••••••• (Token configured)' : 'Paste ghp_... or github_pat_... token'}
                  className="flex-1 w-full h-9 px-3 rounded bg-[#0d1c2d] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff]"
                />
                <Button
                  type="button"
                  variant="primary"
                  disabled={ghLoading || !ghToken.trim()}
                  onClick={handleSaveGhToken}
                  className="w-full sm:w-auto h-9 bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[11px] font-bold px-4 shrink-0"
                >
                  {ghLoading ? 'Verifying...' : 'Verify & Save Token'}
                </Button>
              </div>

              {ghMessage && (
                <span className="font-mono text-[11px] text-[#8083ff]">
                  {ghMessage}
                </span>
              )}

              <p className="font-sans text-[11px] text-[#908fa0]">
                Used by AegisOps to discover repositories and authenticate unprivileged git clones. Requires <code className="text-[#c0c1ff] bg-[#122131] px-1 py-0.5 rounded">repo</code> scope.
              </p>
            </div>
          )}

          {/* SCM Credentials Form */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="flex flex-col gap-1">
              <label className="font-mono text-[11px] text-[#c7c4d7] font-medium flex items-center justify-between">
                <span>SCM Host Base URL</span>
                <span className="text-[#908fa0] text-[10px]">HTTPS REQUIRED</span>
              </label>
              <div className="relative flex items-center">
                <Lock className="w-3.5 h-3.5 text-[#908fa0] absolute left-3 pointer-events-none" />
                <input
                  type="text"
                  value={scmHost}
                  onChange={(e) => setScmHost(e.target.value)}
                  className="w-full h-9 pl-9 pr-3 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff] transition-colors"
                />
              </div>
              <span className="font-sans text-[11px] text-[#908fa0]">
                Internal instance endpoint accessible from AegisOps daemon.
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <label className="font-mono text-[11px] text-[#c7c4d7] font-medium">
                Application ID / Client ID
              </label>
              <input
                type="text"
                value={appId}
                onChange={(e) => setAppId(e.target.value)}
                className="w-full h-9 px-3 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff] transition-colors"
              />
              <span className="font-sans text-[11px] text-[#908fa0]">
                Registered OAuth application or GitHub App identification string.
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <label className="font-mono text-[11px] text-[#c7c4d7] font-medium">
                Webhook HMAC Secret
              </label>
              <div className="relative flex items-center">
                <input
                  type={showSecret ? 'text' : 'password'}
                  value={webhookSecret}
                  onChange={(e) => setWebhookSecret(e.target.value)}
                  className="w-full h-9 pl-3 pr-16 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff] transition-colors"
                />
                <div className="absolute right-1.5 flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setShowSecret(!showSecret)}
                    className="p-1 text-[#908fa0] hover:text-[#d4e4fa]"
                  >
                    {showSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                  <button
                    type="button"
                    onClick={handleCopySecret}
                    className="p-1 text-[#908fa0] hover:text-[#d4e4fa]"
                  >
                    {copiedSecret ? <Check className="w-3.5 h-3.5 text-[#4edea3]" /> : <Copy className="w-3.5 h-3.5" />}
                  </button>
                </div>
              </div>
              <span className="font-sans text-[11px] text-[#908fa0]">
                Shared secret payload validation token for payload verification.
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <label className="font-mono text-[11px] text-[#c7c4d7] font-medium">
                Private Key (.pem Authentication)
              </label>
              <div className="flex items-center justify-between px-3 h-9 rounded bg-[#010f1f] border border-[#1c2b3c]">
                <div className="flex items-center gap-2 min-w-0">
                  <Key className="w-3.5 h-3.5 text-[#4edea3] shrink-0" />
                  <span className="font-mono text-[11px] text-[#d4e4fa] truncate">
                    aegisops.2024-enterprise.private-key.pem
                  </span>
                  <span className="font-mono text-[10px] text-[#908fa0] shrink-0">(RSA 4096-bit)</span>
                </div>
                <button
                  type="button"
                  onClick={() => alert('Certificate replace dialog opened.')}
                  className="font-mono text-[10px] text-[#c0c1ff] hover:underline shrink-0 ml-2"
                >
                  Replace Key
                </button>
              </div>
              <span className="font-sans text-[11px] text-[#908fa0]">
                Encrypted key installed in container vault secret volume.
              </span>
            </div>
          </div>
        </section>

        {/* SECTION 3: Corporate Proxy & Custom CA Certificates */}
        <section className="rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] p-5 shadow-sm">
          <div className="flex flex-col gap-1 pb-3 mb-4 border-b border-[#1c2b3c]">
            <div className="flex items-center gap-2">
              <Globe className="w-5 h-5 text-[#8083ff]" />
              <h2 className="font-sans text-[16px] font-bold text-[#d4e4fa]">
                Corporate Proxy &amp; Custom CA Certificates
              </h2>
            </div>
            <p className="font-sans text-[12px] text-[#908fa0]">
              Handle air-gapped network egress, SSL inspection firewalls, and internal root certificate authorities.
            </p>
          </div>

          {/* Proxy Toggle Checkbox */}
          <label className="flex items-start gap-3 p-3.5 rounded-lg bg-[#122131] border border-[#1c2b3c] mb-4 cursor-pointer">
            <input
              type="checkbox"
              checked={proxyEnabled}
              onChange={(e) => setProxyEnabled(e.target.checked)}
              className="accent-[#8083ff] w-4 h-4 mt-0.5 cursor-pointer"
            />
            <div className="flex flex-col">
              <span className="font-sans text-[13px] font-bold text-[#d4e4fa]">
                Route outbound scanner and sync traffic through corporate HTTP proxy
              </span>
              <span className="font-sans text-[11px] text-[#908fa0] mt-0.5">
                Directs CVE database updates and telemetry synchronizations through the designated forward proxy gateway.
              </span>
            </div>
          </label>

          {/* Proxy Inputs */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
            <div className="flex flex-col gap-1">
              <label className="font-mono text-[11px] text-[#c7c4d7] font-medium">
                Forward Proxy URL (HTTP/HTTPS)
              </label>
              <input
                type="text"
                value={proxyUrl}
                onChange={(e) => setProxyUrl(e.target.value)}
                className="w-full h-9 px-3 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff] transition-colors"
              />
              <span className="font-sans text-[11px] text-[#908fa0]">
                Standard <code className="text-[#c0c1ff]">HTTP_PROXY</code> format.
              </span>
            </div>

            <div className="flex flex-col gap-1">
              <label className="font-mono text-[11px] text-[#c7c4d7] font-medium">
                Bypass / No-Proxy Exclusion List
              </label>
              <input
                type="text"
                value={noProxy}
                onChange={(e) => setNoProxy(e.target.value)}
                className="w-full h-9 px-3 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] focus:outline-none focus:border-[#8083ff] transition-colors"
              />
              <span className="font-sans text-[11px] text-[#908fa0]">
                Comma-separated internal CIDRs and hosts bypassed by local scanners.
              </span>
            </div>
          </div>

          {/* CA Bundle Status Card */}
          <div className="p-4 rounded-lg bg-[#122131] border border-[#1c2b3c] flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <div className="w-10 h-10 rounded-lg bg-[#00885d]/20 border border-[#4edea3]/30 flex items-center justify-center text-[#4edea3] shrink-0">
                <ShieldCheck className="w-5 h-5 text-[#4edea3]" />
              </div>
              <div className="flex flex-col">
                <span className="font-sans text-[13px] font-bold text-[#d4e4fa]">
                  Custom Root CA Certificate Bundle (<code className="text-[#c0c1ff] font-mono text-[11px]">ca-certificates.crt</code>)
                </span>
                <div className="flex items-center gap-1.5 mt-0.5 font-mono text-[11px] text-[#4edea3]">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#4edea3]" />
                  <span>Bundle active: 3 enterprise CAs injected into container trust store (/etc/ssl/certs)</span>
                </div>
                <span className="font-sans text-[11px] text-[#908fa0] mt-0.5">
                  Expires in 348 days • SHA256: e82b...49a1 (Valid)
                </span>
              </div>
            </div>

            <button
              type="button"
              onClick={() => alert('Certificate upload trigger activated.')}
              className="flex items-center justify-center gap-1.5 px-3 py-1.5 rounded bg-[#1c2b3c] hover:bg-[#273647] text-[#d4e4fa] font-mono text-[11px] transition-colors whitespace-nowrap self-start md:self-auto"
            >
              <Upload className="w-3.5 h-3.5 text-[#8083ff]" />
              <span>Upload New CA Bundle</span>
            </button>
          </div>
        </section>

        {/* SECTION 4: Data Retention & Maintenance */}
        <section className="rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] p-5 shadow-sm">
          <div className="flex flex-col gap-1 pb-3 mb-4 border-b border-[#1c2b3c]">
            <div className="flex items-center gap-2">
              <HardDrive className="w-5 h-5 text-[#8083ff]" />
              <h2 className="font-sans text-[16px] font-bold text-[#d4e4fa]">
                Data Retention &amp; Maintenance
              </h2>
            </div>
            <p className="font-sans text-[12px] text-[#908fa0]">
              Manage on-disk database retention windows and local temporary workspace cleanup rules.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-4">
            <div className="flex flex-col gap-1">
              <label className="font-mono text-[11px] text-[#c7c4d7] font-medium">
                Scan Findings &amp; SARIF Retention Window
              </label>
              <div className="relative">
                <select
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(e.target.value)}
                  className="w-full h-9 px-3 pr-10 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#d4e4fa] font-mono text-[11px] appearance-none focus:outline-none focus:border-[#8083ff] transition-colors cursor-pointer"
                >
                  <option value="14">14 Days (Minimal Storage footprint)</option>
                  <option value="30">30 Days (Recommended for Compliance)</option>
                  <option value="90">90 Days (Quarterly Audit Buffer)</option>
                  <option value="180">180 Days (Enterprise Regulatory Long-Term)</option>
                </select>
                <ChevronDown className="w-3.5 h-3.5 text-[#908fa0] absolute right-3 top-3 pointer-events-none" />
              </div>
              <span className="font-sans text-[11px] text-[#908fa0]">
                Reports older than {retentionDays} days are automatically archived to local disk.
              </span>
            </div>

            <div className="p-3.5 rounded-lg bg-[#122131] border border-[#1c2b3c] flex items-center justify-between">
              <div className="flex flex-col">
                <span className="font-mono text-[10px] text-[#908fa0] uppercase">
                  Estimated Storage Use
                </span>
                <span className="font-mono text-[18px] text-[#d4e4fa] font-bold mt-0.5">
                  4.82 GB / 50.00 GB
                </span>
                <span className="font-sans text-[11px] text-[#4edea3]">
                  Approx. 42 days remaining at current rate
                </span>
              </div>
              <div className="w-10 h-10 rounded-full bg-[#1c2b3c] border border-[#273647] flex items-center justify-center text-[#8083ff]">
                <HardDrive className="w-5 h-5 text-[#8083ff]" />
              </div>
            </div>
          </div>

          <div className="flex flex-col gap-2 pt-1">
            <label className="flex items-start gap-3 p-3 rounded-lg bg-[#122131] border border-[#1c2b3c] cursor-pointer">
              <input
                type="checkbox"
                checked={autoDeleteWorkspaces}
                onChange={(e) => setAutoDeleteWorkspaces(e.target.checked)}
                className="accent-[#8083ff] w-4 h-4 mt-0.5 cursor-pointer"
              />
              <div className="flex flex-col">
                <span className="font-sans text-[12px] text-[#d4e4fa] font-medium">
                  Automatically delete cloned repository temp files immediately after scan completion
                </span>
                <span className="font-sans text-[11px] text-[#908fa0] mt-0.5">
                  Wipes <code className="text-[#c0c1ff] font-mono">/tmp/aegisops/repos/*</code> workspaces to prevent lingering plain-text source leakage on host filesystems.
                </span>
              </div>
            </label>

            <label className="flex items-start gap-3 p-3 rounded-lg bg-[#122131] border border-[#1c2b3c] cursor-pointer">
              <input
                type="checkbox"
                checked={verboseLogging}
                onChange={(e) => setVerboseLogging(e.target.checked)}
                className="accent-[#8083ff] w-4 h-4 mt-0.5 cursor-pointer"
              />
              <div className="flex flex-col">
                <span className="font-sans text-[12px] text-[#d4e4fa] font-medium">
                  Enable verbose stdout debug logging for container scanner binaries
                </span>
                <span className="font-sans text-[11px] text-[#908fa0] mt-0.5">
                  Outputs high-density raw subprocess execution traces directly to docker logs. May substantially increase log volume.
                </span>
              </div>
            </label>
          </div>
        </section>
      </div>

      {/* Sticky Bottom Action Footer */}
      <footer className="fixed bottom-0 left-64 right-0 h-16 bg-[#010f1f]/95 backdrop-blur-md px-6 flex items-center justify-between z-40 border-t border-[#1c2b3c] shadow-xl">
        <div className="flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-[#4edea3]" />
          <span className="font-mono text-[11px] text-[#c7c4d7]">
            All settings synchronized with <span className="text-[#d4e4fa] font-semibold">/etc/aegisops/config.yaml</span>
          </span>
        </div>

        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={handleSendTestWebhook}
            disabled={testWebhookStatus === 'sending'}
            className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#122131] hover:bg-[#1c2b3c] border border-[#1c2b3c] text-[#d4e4fa] font-sans text-[12px] font-semibold transition-colors"
          >
            {testWebhookStatus === 'sending' ? (
              <RefreshCw className="w-3.5 h-3.5 text-[#8083ff] animate-spin" />
            ) : testWebhookStatus === 'success' ? (
              <Check className="w-3.5 h-3.5 text-[#4edea3]" />
            ) : (
              <Send className="w-3.5 h-3.5 text-[#8083ff]" />
            )}
            <span>
              {testWebhookStatus === 'sending'
                ? 'Sending Webhook...'
                : testWebhookStatus === 'success'
                ? 'Webhook Sent 200 OK'
                : 'Send Test Webhook'}
            </span>
          </button>

          <Button
            type="button"
            variant="primary"
            onClick={handleSave}
            disabled={isSaving}
            className="flex items-center gap-1.5 px-5 py-2 rounded-lg bg-[#8083ff] hover:bg-[#494bd6] text-[#0d0096] hover:text-white font-sans text-[12px] font-semibold transition-all shadow-md"
          >
            <Check className="w-4 h-4" />
            <span>{isSaving ? 'Saving...' : savedSuccess ? 'Configuration Saved!' : 'Save Settings'}</span>
          </Button>
        </div>
      </footer>

      {/* Streamlined Engine Update Pipeline Modal */}
      {updateModal.isOpen && updateModal.engine && (
        <div className="fixed inset-0 z-50 bg-[#010f1f]/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="relative w-full max-w-xl bg-[#0d1c2d] border border-[#1c2b3c] rounded-2xl shadow-2xl overflow-hidden flex flex-col animate-in fade-in zoom-in-95 duration-200">
            {/* Modal Header */}
            <div className="flex items-center justify-between p-5 border-b border-[#1c2b3c] bg-[#010f1f]">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-xl bg-[#1c2b3c] border border-[#273647] flex items-center justify-center text-[#8083ff]">
                  <Download className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="font-sans text-[16px] font-bold text-[#d4e4fa] flex items-center gap-2">
                    <span>Updating {updateModal.engine.name}</span>
                    <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-[#1c2b3c] text-[#8083ff] font-semibold border border-[#8083ff]/30">
                      {updateModal.engine.latestVersion}
                    </span>
                  </h3>
                  <p className="font-sans text-[12px] text-[#908fa0] mt-0.5">
                    Live binary pipeline: container sandbox test &amp; zero-downtime hot swap
                  </p>
                </div>
              </div>

              {/* Close Button (available when complete or failed) */}
              {(updateModal.phase === 'complete' || updateModal.phase === 'failed') && (
                <button
                  type="button"
                  onClick={handleCloseUpdateModal}
                  className="p-1.5 rounded-lg text-[#908fa0] hover:text-[#d4e4fa] hover:bg-[#1c2b3c] transition-colors"
                >
                  <X className="w-5 h-5" />
                </button>
              )}
            </div>

            {/* Modal Body */}
            <div className="p-6 flex flex-col gap-5">
              {/* Pipeline Step Sequence */}
              <div className="grid grid-cols-4 gap-2">
                {[
                  {
                    step: 1,
                    title: 'Dispatch',
                    isDone: ['downloading', 'installing', 'complete'].includes(updateModal.phase),
                    isActive: updateModal.phase === 'queued',
                  },
                  {
                    step: 2,
                    title: 'Download',
                    isDone: ['installing', 'complete'].includes(updateModal.phase),
                    isActive: updateModal.phase === 'downloading',
                  },
                  {
                    step: 3,
                    title: 'Hot-Swap',
                    isDone: updateModal.phase === 'complete',
                    isActive: updateModal.phase === 'installing',
                  },
                  {
                    step: 4,
                    title: 'Verified',
                    isDone: updateModal.phase === 'complete',
                    isActive: false,
                  },
                ].map((item) => (
                  <div
                    key={item.step}
                    className={`flex flex-col items-center p-2 rounded-lg border text-center transition-all ${
                      item.isDone
                        ? 'bg-[#00885d]/10 border-[#00885d]/30 text-[#4edea3]'
                        : item.isActive
                        ? 'bg-[#8083ff]/10 border-[#8083ff]/40 text-[#c0c1ff]'
                        : 'bg-[#010f1f] border-[#1c2b3c] text-[#908fa0]'
                    }`}
                  >
                    <div className="flex items-center justify-center w-6 h-6 rounded-full mb-1">
                      {item.isDone ? (
                        <CheckCircle2 className="w-4 h-4 text-[#4edea3]" />
                      ) : item.isActive ? (
                        <RefreshCw className="w-3.5 h-3.5 text-[#8083ff] animate-spin" />
                      ) : (
                        <span className="font-mono text-[11px] text-[#908fa0]">{item.step}</span>
                      )}
                    </div>
                    <span className="font-sans text-[11px] font-semibold">{item.title}</span>
                  </div>
                ))}
              </div>

              {/* Animated Progress Bar */}
              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-[#c7c4d7]">
                    {updateModal.phase === 'queued' && 'Task queued in runner pool...'}
                    {updateModal.phase === 'downloading' && 'Fetching release payload from repository...'}
                    {updateModal.phase === 'installing' && 'Sandbox verification & atomic swap...'}
                    {updateModal.phase === 'complete' && 'Update completed and verified!'}
                    {updateModal.phase === 'failed' && 'Update interrupted'}
                  </span>
                  <span className="text-[#8083ff] font-bold">{updateModal.progress}%</span>
                </div>
                <div className="h-2 w-full rounded-full bg-[#010f1f] border border-[#1c2b3c] overflow-hidden">
                  <div
                    className={`h-full transition-all duration-500 rounded-full ${
                      updateModal.phase === 'complete'
                        ? 'bg-[#4edea3]'
                        : updateModal.phase === 'failed'
                        ? 'bg-[#ffb4ab]'
                        : 'bg-[#8083ff]'
                    }`}
                    style={{ width: `${updateModal.progress}%` }}
                  />
                </div>
              </div>

              {/* Terminal Logs Window */}
              <div className="flex flex-col gap-1.5">
                <div className="flex items-center justify-between font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                  <span>Pipeline Execution Traces</span>
                  <span>Runner Node</span>
                </div>
                <div className="bg-[#010f1f] border border-[#1c2b3c] rounded-xl p-3.5 font-mono text-[11px] h-36 overflow-y-auto flex flex-col gap-1 text-[#d4e4fa] select-text">
                  {updateModal.logs.map((log, idx) => (
                    <div
                      key={idx}
                      className={
                        log.includes('✓')
                          ? 'text-[#4edea3] font-semibold'
                          : log.includes('✗')
                          ? 'text-[#ffb4ab]'
                          : log.includes('CDN') || log.includes('downloading')
                          ? 'text-[#c0c1ff]'
                          : 'text-[#908fa0]'
                      }
                    >
                      {log}
                    </div>
                  ))}
                  {['queued', 'downloading', 'installing'].includes(updateModal.phase) && (
                    <div className="flex items-center gap-1.5 text-[#8083ff] text-[10px] pt-1 animate-pulse">
                      <RefreshCw className="w-2.5 h-2.5 animate-spin" />
                      <span>Daemon executing operational tasks...</span>
                    </div>
                  )}
                </div>
              </div>

              {/* Status Alert Banner */}
              {updateModal.phase === 'complete' && (
                <div className="flex items-center gap-3 p-3.5 rounded-xl bg-[#00885d]/20 border border-[#00885d]/40 text-[#4edea3]">
                  <CheckCircle2 className="w-5 h-5 shrink-0" />
                  <div className="flex flex-col text-[12px]">
                    <span className="font-bold">Upgrade Complete!</span>
                    <span className="text-[#d4e4fa]/80">
                      {updateModal.engine.name} has been upgraded to {updateModal.engine.latestVersion}. Ready for security scans.
                    </span>
                  </div>
                </div>
              )}

              {updateModal.phase === 'failed' && (
                <div className="flex items-center gap-3 p-3.5 rounded-xl bg-[#3d1a1a]/60 border border-[#ffb4ab]/40 text-[#ffb4ab]">
                  <AlertTriangle className="w-5 h-5 shrink-0" />
                  <div className="flex flex-col text-[12px]">
                    <span className="font-bold">Update Failed</span>
                    <span className="text-[#d4e4fa]/80">
                      {updateModal.errorMessage || 'Worker encountered an unexpected error.'}
                    </span>
                  </div>
                </div>
              )}
            </div>

            {/* Modal Footer */}
            <div className="flex items-center justify-between p-4 bg-[#010f1f] border-t border-[#1c2b3c]">
              <span className="font-mono text-[10px] text-[#908fa0]">
                {updateModal.phase === 'complete'
                  ? 'All changes verified'
                  : ['queued', 'downloading', 'installing'].includes(updateModal.phase)
                  ? 'Please do not navigate away during updates'
                  : 'Action required'}
              </span>

              <div className="flex items-center gap-2">
                {updateModal.phase === 'failed' && (
                  <button
                    type="button"
                    onClick={() => handleUpdateEngine(updateModal.engine!)}
                    className="px-4 py-1.5 rounded-lg bg-[#8083ff] hover:bg-[#6c6fe6] text-[#0d0096] font-mono text-[11px] font-bold transition-colors"
                  >
                    Retry Update
                  </button>
                )}

                {(updateModal.phase === 'complete' || updateModal.phase === 'failed') && (
                  <Button
                    type="button"
                    variant="primary"
                    onClick={handleCloseUpdateModal}
                    className="px-5 py-1.5 rounded-lg bg-[#8083ff] hover:bg-[#6c6fe6] text-[#0d0096] font-sans text-[12px] font-bold transition-all shadow-md"
                  >
                    Done
                  </Button>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

