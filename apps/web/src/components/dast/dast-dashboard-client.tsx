'use client';

import React, { useState, useMemo, useEffect, useRef } from 'react';
import Link from 'next/link';
import {
  Flame,
  Globe,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  Clock,
  ExternalLink,
  Trash2,
  Edit2,
  Search,
  Filter,
  X,
  Copy,
  Check,
  Activity,
  Layers,
  Terminal,
  Zap,
  ChevronRight,
  Server,
  Lock,
  Key,
  Eye,
  EyeOff,
  Sliders,
  FileCode,
  Link2,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

export interface DastTargetItem {
  id: string;
  name: string;
  targetUrl: string;
  environment: 'production' | 'staging' | 'development' | 'internal';
  profile: 'web_app' | 'api' | 'full' | 'cve' | 'misconfig' | 'quick' | 'owasp';
  scanProfile?: 'fast' | 'full-crawl';
  rateLimit: number;
  allowedDomains?: string | null;
  crawlDepth?: number;
  excludeRegex?: string;
  authType?: 'none' | 'bearertoken' | 'cookie' | 'header' | 'basicauth' | 'dynamic';
  hasStoredAuth?: boolean;
  authHeader?: string | null;
  cookie?: string | null;
  customHeaders?: Record<string, string> | null;
  status: 'idle' | 'scanning' | 'passed' | 'vulnerable' | 'failed';
  lastScanAt?: string | null;
  lastFindingsCount: number;
  createdAt: string;
  project?: {
    id: string;
    name: string;
  } | null;
}

export function formatProfileName(profile: string): string {
  switch (profile) {
    case 'web_app':
      return 'Web App (OWASP)';
    case 'api':
      return 'API Security';
    case 'full':
      return 'Full Web & API';
    case 'cve':
      return 'Critical CVEs';
    case 'misconfig':
      return 'Misconfiguration';
    case 'quick':
      return 'Quick Probe';
    case 'owasp':
      return 'OWASP Web & API';
    default:
      return profile ? profile.toUpperCase() : 'WEB APP';
  }
}

export interface DastScanItem {
  id: string;
  targetId: string;
  projectId?: string | null;
  targetUrl: string;
  profile: string;
  scanProfile?: string | null;
  authType?: string | null;
  rateLimit: number;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  startedAt?: string | null;
  completedAt?: string | null;
  durationMs?: number | null;
  findingsCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  rawFindings?: Array<any> | null;
  crawledUrls?: string[] | null;
  errorMessage?: string | null;
  createdAt: string;
  target?: {
    id: string;
    name: string;
    environment: string;
  } | null;
  project?: {
    id: string;
    name: string;
  } | null;
}

export interface DastDashboardProps {
  initialTargets: DastTargetItem[];
  initialScans: DastScanItem[];
  projects: Array<{ id: string; name: string }>;
}

export function DastDashboardClient({
  initialTargets,
  initialScans,
  projects,
}: DastDashboardProps) {
  const [targets, setTargets] = useState<DastTargetItem[]>(initialTargets);
  const [scans, setScans] = useState<DastScanItem[]>(initialScans);
  const [activeTab, setActiveTab] = useState<'targets' | 'scans' | 'findings'>('targets');
  const [searchQuery, setSearchQuery] = useState('');
  const [envFilter, setEnvFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');

  // Modal State
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [isSavingTarget, setIsSavingTarget] = useState(false);
  const [editingTargetId, setEditingTargetId] = useState<string | null>(null);
  const [showSecret, setShowSecret] = useState(false);
  const [keepExistingAuth, setKeepExistingAuth] = useState(false);

  const initialFormState = {
    name: '',
    targetUrl: '',
    environment: 'staging' as 'production' | 'staging' | 'development' | 'internal',
    profile: 'web_app' as 'web_app' | 'api' | 'full' | 'cve' | 'misconfig' | 'quick' | 'owasp',
    scanProfile: 'fast' as 'fast' | 'full-crawl',
    rateLimit: 100,
    crawlDepth: 3,
    excludeRegex: 'logout|signout|destroy',
    allowedDomains: '',
    authType: 'none' as 'none' | 'bearertoken' | 'cookie' | 'header' | 'basicauth' | 'dynamic',
    token: '',
    cookiesList: [{ key: '', value: '' }] as Array<{ key: string; value: string }>,
    headersList: [{ key: '', value: '' }] as Array<{ key: string; value: string }>,
    username: '',
    password: '',
    dynamicTemplateYaml: '',
    variablesList: [{ key: '', value: '' }] as Array<{ key: string; value: string }>,
    authHeader: '',
    cookie: '',
    customHeadersList: [] as Array<{ key: string; value: string }>,
    projectId: '',
    hasStoredAuth: false,
  };

  const [targetForm, setTargetForm] = useState(initialFormState);

  // Selected scan for inspection modal
  const [selectedScan, setSelectedScan] = useState<DastScanItem | null>(null);
  const [reportModalTab, setReportModalTab] = useState<'findings' | 'crawled'>('findings');
  const [crawledSearch, setCrawledSearch] = useState('');
  const [selectedFinding, setSelectedFinding] = useState<any | null>(null);
  const [copiedText, setCopiedText] = useState<string | null>(null);
  const [triggeringTargetId, setTriggeringTargetId] = useState<string | null>(null);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  // Live Logs Modal State
  const [logScanId, setLogScanId] = useState<string | null>(null);
  const [logScanData, setLogScanData] = useState<DastScanItem | null>(null);
  const [logContent, setLogContent] = useState<string>('');
  const [isLoadingLogs, setIsLoadingLogs] = useState<boolean>(false);
  const [autoScrollLogs, setAutoScrollLogs] = useState<boolean>(true);
  const terminalBottomRef = useRef<HTMLDivElement | null>(null);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3500);
  };

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedText(id);
    setTimeout(() => setCopiedText(null), 2000);
  };

  // Poll logs for the open terminal
  useEffect(() => {
    if (!logScanId) return;

    let isMounted = true;
    const fetchLogs = async () => {
      try {
        const res = await fetch(`/api/dast/scans/${logScanId}/logs`);
        if (!res.ok) return;
        const data = await res.json();
        if (isMounted && data.data) {
          setLogContent(data.data.logs || 'No output recorded yet. Initializing scanner engine...');
          if (data.data.status && logScanData && logScanData.status !== data.data.status) {
            setLogScanData((prev) =>
              prev ? { ...prev, status: data.data.status, findingsCount: data.data.findingsCount } : prev
            );
            setScans((prev) =>
              prev.map((s) =>
                s.id === logScanId
                  ? { ...s, status: data.data.status, findingsCount: data.data.findingsCount }
                  : s
              )
            );
          }
        }
      } catch (err) {
        console.error('Error polling DAST scan logs:', err);
      } finally {
        if (isMounted) setIsLoadingLogs(false);
      }
    };

    setIsLoadingLogs(true);
    fetchLogs();

    const interval = setInterval(() => {
      fetchLogs();
    }, 2500);

    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, [logScanId]);

  useEffect(() => {
    if (autoScrollLogs && terminalBottomRef.current) {
      terminalBottomRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [logContent, autoScrollLogs]);

  // Metrics summary
  const metrics = useMemo(() => {
    const totalTargets = targets.length;
    const scanningTargets = targets.filter((t) => t.status === 'scanning').length;
    const vulnerableTargets = targets.filter((t) => t.status === 'vulnerable').length;
    const passedTargets = targets.filter((t) => t.status === 'passed').length;

    let totalCritical = 0;
    let totalHigh = 0;
    let totalMedium = 0;
    let totalLow = 0;

    scans.forEach((s) => {
      totalCritical += s.criticalCount || 0;
      totalHigh += s.highCount || 0;
      totalMedium += s.mediumCount || 0;
      totalLow += s.lowCount || 0;
    });

    return {
      totalTargets,
      scanningTargets,
      vulnerableTargets,
      passedTargets,
      totalCritical,
      totalHigh,
      totalMedium,
      totalLow,
      totalVulnerabilities: totalCritical + totalHigh + totalMedium + totalLow,
    };
  }, [targets, scans]);

  // Filtered targets
  const filteredTargets = useMemo(() => {
    return targets.filter((t) => {
      const matchSearch =
        !searchQuery ||
        t.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        t.targetUrl.toLowerCase().includes(searchQuery.toLowerCase()) ||
        t.project?.name.toLowerCase().includes(searchQuery.toLowerCase());

      const matchEnv = envFilter === 'all' || t.environment === envFilter;
      const matchStatus = statusFilter === 'all' || t.status === statusFilter;

      return matchSearch && matchEnv && matchStatus;
    });
  }, [targets, searchQuery, envFilter, statusFilter]);

  // Aggregated findings from all completed scans
  const aggregatedFindings = useMemo(() => {
    const findingsList: Array<any> = [];
    scans.forEach((scan) => {
      if (Array.isArray(scan.rawFindings)) {
        scan.rawFindings.forEach((f) => {
          findingsList.push({
            ...f,
            scanId: scan.id,
            targetUrl: scan.targetUrl,
            targetName: scan.target?.name || 'Endpoint',
            scanDate: scan.createdAt,
          });
        });
      }
    });
    return findingsList;
  }, [scans]);

  // Trigger DAST scan
  const handleTriggerScan = async (targetId: string) => {
    setTriggeringTargetId(targetId);
    try {
      const res = await fetch(`/api/dast/targets/${targetId}/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to dispatch DAST scan');

      // Update target locally
      setTargets((prev) =>
        prev.map((t) => (t.id === targetId ? { ...t, status: 'scanning' } : t))
      );

      // Prepend new scan
      if (data.data) {
        setScans((prev) => [data.data, ...prev]);
      }

      showToast('DAST scan queued successfully. OWASP ZAP runner dispatched.');
    } catch (err: any) {
      alert(`Error triggering DAST scan: ${err.message}`);
    } finally {
      setTriggeringTargetId(null);
    }
  };

  // Open Add Modal
  const handleOpenAddModal = () => {
    setEditingTargetId(null);
    setKeepExistingAuth(false);
    setShowSecret(false);
    setTargetForm(initialFormState);
    setIsAddModalOpen(true);
  };

  // Open Edit Modal
  const handleOpenEditModal = (target: DastTargetItem) => {
    setEditingTargetId(target.id);
    setKeepExistingAuth(Boolean(target.hasStoredAuth));
    setShowSecret(false);

    let initialCookiesList = [{ key: '', value: '' }];
    if (target.cookie) {
      const parsedCookies = target.cookie.split(';').map((c) => {
        const [k, ...v] = c.trim().split('=');
        return { key: k.trim(), value: v.join('=').trim() };
      }).filter((c) => c.key);
      if (parsedCookies.length > 0) initialCookiesList = parsedCookies;
    }

    let initialHeadersList = [{ key: '', value: '' }];
    let initialCustomHeadersList: Array<{ key: string; value: string }> = [];
    if (target.customHeaders && Object.keys(target.customHeaders).length > 0) {
      initialCustomHeadersList = Object.entries(target.customHeaders).map(([key, value]) => ({ key, value }));
      initialHeadersList = Object.entries(target.customHeaders).map(([key, value]) => ({ key, value }));
    }

    setTargetForm({
      name: target.name,
      targetUrl: target.targetUrl,
      environment: target.environment,
      profile: target.profile,
      scanProfile: target.scanProfile || 'fast',
      rateLimit: target.rateLimit || 100,
      crawlDepth: target.crawlDepth || 3,
      excludeRegex: target.excludeRegex || 'logout|signout|destroy',
      allowedDomains: target.allowedDomains || '',
      authType: target.authType || (target.authHeader ? 'bearertoken' : target.cookie ? 'cookie' : 'none'),
      token: target.authHeader?.replace(/^Bearer\s+/i, '') || '',
      cookiesList: initialCookiesList,
      headersList: initialHeadersList,
      username: '',
      password: '',
      dynamicTemplateYaml: '',
      variablesList: [{ key: '', value: '' }],
      authHeader: target.authHeader || '',
      cookie: target.cookie || '',
      customHeadersList: initialCustomHeadersList,
      projectId: target.project?.id || '',
      hasStoredAuth: Boolean(target.hasStoredAuth),
    });
    setIsAddModalOpen(true);
  };

  // Save Target (Create or Update)
  const handleSaveTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetForm.name.trim() || !targetForm.targetUrl.trim()) return;

    setIsSavingTarget(true);
    try {
      const customHeaders: Record<string, string> = {};
      targetForm.customHeadersList.forEach((item) => {
        if (item.key.trim() && item.value.trim()) {
          customHeaders[item.key.trim()] = item.value.trim();
        }
      });

      // Prepare auth payload data
      let cookiesData: any = undefined;
      if (targetForm.authType === 'cookie') {
        const validCookies = targetForm.cookiesList.filter((c) => c.key.trim() && c.value.trim());
        if (validCookies.length > 0) {
          cookiesData = validCookies;
        }
      }

      let headersData: any = undefined;
      if (targetForm.authType === 'header') {
        const validHeaders = targetForm.headersList.filter((h) => h.key.trim() && h.value.trim());
        if (validHeaders.length > 0) {
          headersData = validHeaders;
        }
      }

      let variablesData: Record<string, string> | undefined = undefined;
      if (targetForm.authType === 'dynamic') {
        const vars: Record<string, string> = {};
        targetForm.variablesList.forEach((v) => {
          if (v.key.trim()) vars[v.key.trim()] = v.value.trim();
        });
        if (Object.keys(vars).length > 0) variablesData = vars;
      }

      const payload: any = {
        name: targetForm.name,
        targetUrl: targetForm.targetUrl,
        environment: targetForm.environment,
        profile: targetForm.profile,
        scanProfile: targetForm.scanProfile,
        rateLimit: targetForm.rateLimit,
        allowedDomains: targetForm.allowedDomains,
        crawlDepth: targetForm.crawlDepth,
        excludeRegex: targetForm.excludeRegex,
        authType: targetForm.authType,
        customHeaders: Object.keys(customHeaders).length > 0 ? customHeaders : undefined,
        projectId: targetForm.projectId || undefined,
        keepExistingAuth,
      };

      if (!keepExistingAuth && targetForm.authType !== 'none') {
        if (targetForm.authType === 'bearertoken') {
          payload.token = targetForm.token;
          payload.authHeader = `Bearer ${targetForm.token}`;
        } else if (targetForm.authType === 'cookie') {
          payload.cookies = cookiesData;
          payload.cookie = cookiesData?.map((c: any) => `${c.key}=${c.value}`).join('; ');
        } else if (targetForm.authType === 'header') {
          payload.headers = headersData;
        } else if (targetForm.authType === 'basicauth') {
          payload.username = targetForm.username;
          payload.password = targetForm.password;
        } else if (targetForm.authType === 'dynamic') {
          payload.dynamicTemplateYaml = targetForm.dynamicTemplateYaml;
          payload.variables = variablesData;
        }
      }

      let res: Response;
      if (editingTargetId) {
        res = await fetch(`/api/dast/targets/${editingTargetId}`, {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
      } else {
        res = await fetch('/api/dast/targets', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
      }

      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to save target');

      if (editingTargetId) {
        setTargets((prev) => prev.map((t) => (t.id === editingTargetId ? { ...t, ...data.data } : t)));
        showToast(`Target "${data.data.name}" updated successfully.`);
      } else {
        setTargets((prev) => [data.data, ...prev]);
        showToast(`Target "${data.data.name}" added to DAST inventory.`);
      }

      setIsAddModalOpen(false);
      setEditingTargetId(null);
      setTargetForm(initialFormState);
    } catch (err: any) {
      alert(`Error saving target: ${err.message}`);
    } finally {
      setIsSavingTarget(false);
    }
  };

  // Delete Target
  const handleDeleteTarget = async (id: string, name: string) => {
    if (!confirm(`Are you sure you want to remove target "${name}"?`)) return;

    try {
      const res = await fetch(`/api/dast/targets/${id}`, { method: 'DELETE' });
      if (!res.ok) throw new Error('Failed to delete target');

      setTargets((prev) => prev.filter((t) => t.id !== id));
      setScans((prev) => prev.filter((s) => s.targetId !== id));
      showToast(`Target "${name}" removed.`);
    } catch (err: any) {
      alert(`Error deleting target: ${err.message}`);
    }
  };

  return (
    <div className="w-full flex flex-col gap-6 text-[#d4e4fa] pb-24">
      {/* Toast Notification */}
      {toastMessage && (
        <div className="fixed top-20 right-6 z-50 bg-[#122131] border border-[#4edea3]/40 px-4 py-2.5 rounded-lg shadow-2xl flex items-center gap-2.5 text-[#d4e4fa] font-mono text-[13px] animate-in fade-in slide-in-from-top-4 duration-300">
          <CheckCircle2 className="w-4 h-4 text-[#4edea3]" />
          <span>{toastMessage}</span>
        </div>
      )}

      {/* Top Banner / Hero Bar */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 p-5 rounded-xl bg-gradient-to-r from-[#0d1c2d] via-[#122131] to-[#0d1c2d] border border-[#1c2b3c] shadow-lg">
        <div className="flex items-center gap-3.5">
          <div className="w-12 h-12 rounded-xl bg-[#ffb4ab]/10 border border-[#ffb4ab]/30 flex items-center justify-center text-[#ffb4ab] shadow-[0_0_16px_rgba(255,180,171,0.15)]">
            <Flame className="w-6 h-6" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-bold font-sans tracking-tight text-white">
                DAST Vulnerability Scanner
              </h1>
              <span className="font-mono text-[10px] px-2 py-0.5 rounded-full bg-[#8083ff]/15 text-[#8083ff] border border-[#8083ff]/30 font-semibold">
                OWASP ZAP Engine
              </span>
            </div>
            <p className="text-xs text-[#908fa0] mt-0.5">
              Active dynamic scanning, OWASP Top 10 Web Application &amp; API auditing, and live attack surface testing.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 w-full md:w-auto justify-end">
          <Button
            variant="primary"
            onClick={handleOpenAddModal}
            className="bg-[#8083ff] hover:bg-[#6c6fe6] text-[#0d0096] hover:text-white font-medium text-xs h-9 px-3.5 flex items-center gap-1.5 shadow-[0_0_14px_rgba(128,131,255,0.35)] transition-all cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>New DAST Target</span>
          </Button>
        </div>
      </div>

      {/* Telemetry Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Card 1: Total Targets */}
        <div className="p-4 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col justify-between">
          <div className="flex items-center justify-between text-[#908fa0]">
            <span className="font-mono text-[11px] uppercase tracking-wider">Targets Monitored</span>
            <Globe className="w-4 h-4 text-[#8083ff]" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-bold font-sans text-white">{metrics.totalTargets}</span>
            <span className="text-xs text-[#908fa0]">endpoints</span>
          </div>
          <div className="mt-2 text-[11px] font-mono text-[#4edea3] flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-[#4edea3]" />
            <span>{metrics.passedTargets} verified clean</span>
          </div>
        </div>

        {/* Card 2: Active Scans */}
        <div className="p-4 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col justify-between">
          <div className="flex items-center justify-between text-[#908fa0]">
            <span className="font-mono text-[11px] uppercase tracking-wider">Active Scans</span>
            <Activity className="w-4 h-4 text-[#4edea3]" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-bold font-sans text-white">{metrics.scanningTargets}</span>
            <span className="text-xs text-[#908fa0]">running</span>
          </div>
          <div className="mt-2 text-[11px] font-mono text-[#c0c1ff] flex items-center gap-1.5">
            {metrics.scanningTargets > 0 ? (
              <span className="w-2 h-2 rounded-full bg-[#4edea3] animate-pulse"></span>
            ) : (
              <span className="w-2 h-2 rounded-full bg-[#908fa0]"></span>
            )}
            <span>{metrics.scanningTargets > 0 ? 'Live crawl in progress' : 'Worker queue ready'}</span>
          </div>
        </div>

        {/* Card 3: Vulnerabilities */}
        <div className="p-4 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col justify-between">
          <div className="flex items-center justify-between text-[#908fa0]">
            <span className="font-mono text-[11px] uppercase tracking-wider">DAST Findings</span>
            <ShieldAlert className="w-4 h-4 text-[#ffb4ab]" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-bold font-sans text-[#ffb4ab]">
              {metrics.totalVulnerabilities}
            </span>
            <span className="text-xs text-[#908fa0]">detected</span>
          </div>
          <div className="mt-2 text-[11px] font-mono text-[#ffb4ab] flex items-center gap-1.5">
            <span className="px-1.5 py-0.5 rounded bg-[#93000a]/30 border border-[#ffb4ab]/30">
              {metrics.totalCritical} Critical
            </span>
            <span className="px-1.5 py-0.5 rounded bg-[#ffb4ab]/10 border border-[#ffb4ab]/20">
              {metrics.totalHigh} High
            </span>
          </div>
        </div>

        {/* Card 4: Engine Architecture */}
        <div className="p-4 rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col justify-between">
          <div className="flex items-center justify-between text-[#908fa0]">
            <span className="font-mono text-[11px] uppercase tracking-wider">Engine Protocol</span>
            <Zap className="w-4 h-4 text-[#8083ff]" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-lg font-bold font-mono text-white">ProjectDiscovery</span>
          </div>
          <div className="mt-2 text-[11px] font-mono text-[#c7c4d7] flex items-center justify-between">
            <span>Rate Gate: Adaptive</span>
            <span className="text-[#4edea3]">OAST Headless</span>
          </div>
        </div>
      </div>

      {/* Navigation Tabs & Filter Bar */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-[#1c2b3c] pb-3">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setActiveTab('targets')}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-mono font-medium transition-colors flex items-center gap-2 ${
              activeTab === 'targets'
                ? 'bg-[#122131] text-[#8083ff] border border-[#1c2b3c] shadow-sm'
                : 'text-[#908fa0] hover:text-[#d4e4fa]'
            }`}
          >
            <Globe className="w-3.5 h-3.5" />
            <span>Target Endpoints ({targets.length})</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('scans')}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-mono font-medium transition-colors flex items-center gap-2 ${
              activeTab === 'scans'
                ? 'bg-[#122131] text-[#8083ff] border border-[#1c2b3c] shadow-sm'
                : 'text-[#908fa0] hover:text-[#d4e4fa]'
            }`}
          >
            <Activity className="w-3.5 h-3.5" />
            <span>Scan Executions ({scans.length})</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('findings')}
            className={`px-3.5 py-1.5 rounded-lg text-xs font-mono font-medium transition-colors flex items-center gap-2 ${
              activeTab === 'findings'
                ? 'bg-[#122131] text-[#8083ff] border border-[#1c2b3c] shadow-sm'
                : 'text-[#908fa0] hover:text-[#d4e4fa]'
            }`}
          >
            <Flame className="w-3.5 h-3.5" />
            <span>Vulnerability Inspector ({aggregatedFindings.length})</span>
          </button>
        </div>

        {/* Search & Environment Filters */}
        <div className="flex items-center gap-2.5 w-full sm:w-auto">
          <div className="relative flex-1 sm:w-64">
            <Search className="w-3.5 h-3.5 text-[#908fa0] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search targets, URLs..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-[#0d1c2d] border border-[#1c2b3c] rounded-lg pl-8 pr-3 py-1.5 text-xs text-[#d4e4fa] font-mono placeholder:text-[#908fa0]/60 focus:outline-none focus:border-[#8083ff]"
            />
          </div>

          <select
            value={envFilter}
            onChange={(e) => setEnvFilter(e.target.value)}
            className="bg-[#0d1c2d] border border-[#1c2b3c] rounded-lg px-2.5 py-1.5 text-xs text-[#c7c4d7] font-mono focus:outline-none"
          >
            <option value="all">All Envs</option>
            <option value="production">Production</option>
            <option value="staging">Staging</option>
            <option value="development">Development</option>
            <option value="internal">Internal</option>
          </select>
        </div>
      </div>

      {/* TAB 1: TARGET ENDPOINTS INVENTORY */}
      {activeTab === 'targets' && (
        <div className="flex flex-col gap-4">
          {filteredTargets.length === 0 ? (
            <div className="p-12 text-center rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col items-center justify-center gap-3">
              <Globe className="w-10 h-10 text-[#908fa0]/40" />
              <h3 className="text-sm font-semibold text-white">No DAST targets configured</h3>
              <p className="text-xs text-[#908fa0] max-w-sm">
                Add an API endpoint, staging domain, or live application URL to begin dynamic security scanning.
              </p>
              <Button
                variant="primary"
                onClick={handleOpenAddModal}
                className="mt-2 bg-[#8083ff] text-[#0d0096] text-xs h-8 px-3"
              >
                <Plus className="w-3.5 h-3.5 mr-1" />
                <span>Add First Target</span>
              </Button>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {filteredTargets.map((target) => (
                <div
                  key={target.id}
                  className="rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] hover:border-[#273647] p-4 flex flex-col justify-between transition-all group"
                >
                  <div>
                    {/* Header */}
                    <div className="flex items-start justify-between gap-2 mb-2.5">
                      <div className="flex flex-col">
                        <span className="font-sans font-bold text-[14px] text-white group-hover:text-[#8083ff] transition-colors">
                          {target.name}
                        </span>
                        {target.project && (
                          <span className="font-mono text-[10px] text-[#908fa0]">
                            Repo: {target.project.name}
                          </span>
                        )}
                      </div>
                      <span
                        className={`font-mono text-[10px] uppercase px-2 py-0.5 rounded font-semibold ${
                          target.environment === 'production'
                            ? 'bg-[#93000a]/20 text-[#ffb4ab] border border-[#ffb4ab]/30'
                            : target.environment === 'staging'
                            ? 'bg-[#8083ff]/15 text-[#8083ff] border border-[#8083ff]/30'
                            : 'bg-[#273647] text-[#c7c4d7]'
                        }`}
                      >
                        {target.environment}
                      </span>
                    </div>

                    {/* URL Link */}
                    <div className="flex items-center gap-1.5 p-2 rounded bg-[#010f1f] border border-[#1c2b3c] mb-3">
                      <Globe className="w-3.5 h-3.5 text-[#8083ff] shrink-0" />
                      <a
                        href={target.targetUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="font-mono text-[11px] text-[#c0c1ff] hover:underline truncate flex-1"
                      >
                        {target.targetUrl}
                      </a>
                      <ExternalLink className="w-3 h-3 text-[#908fa0] shrink-0" />
                    </div>

                    {/* Execution Profile & Auth Vault Badges */}
                    <div className="flex items-center gap-1.5 flex-wrap mb-2.5">
                      <span className="font-mono text-[9px] px-1.5 py-0.5 rounded bg-[#122131] text-[#8083ff] border border-[#8083ff]/30 font-semibold flex items-center gap-1">
                        <Zap className="w-2.5 h-2.5" />
                        {target.scanProfile === 'full-crawl' ? `ZAP Active Scan (Spider: ${target.crawlDepth || 3}m)` : 'ZAP Baseline Scan'}
                      </span>

                      {target.authType && target.authType !== 'none' ? (
                        <span className="font-mono text-[9px] px-1.5 py-0.5 rounded bg-[#00885d]/15 text-[#4edea3] border border-[#4edea3]/30 font-semibold flex items-center gap-1">
                          <Lock className="w-2.5 h-2.5" />
                          Auth: {target.authType.toUpperCase()} (Encrypted)
                        </span>
                      ) : target.hasStoredAuth ? (
                        <span className="font-mono text-[9px] px-1.5 py-0.5 rounded bg-[#00885d]/15 text-[#4edea3] border border-[#4edea3]/30 font-semibold flex items-center gap-1">
                          <Lock className="w-2.5 h-2.5" />
                          Auth Configured (Encrypted)
                        </span>
                      ) : target.authHeader ? (
                        <span className="font-mono text-[9px] px-1.5 py-0.5 rounded bg-[#8083ff]/15 text-[#8083ff] border border-[#8083ff]/30 font-semibold">
                          Bearer Token
                        </span>
                      ) : target.cookie ? (
                        <span className="font-mono text-[9px] px-1.5 py-0.5 rounded bg-[#4edea3]/10 text-[#4edea3] border border-[#4edea3]/30 flex items-center gap-1 font-semibold">
                          <Check className="w-2.5 h-2.5" /> Cookie Auth
                        </span>
                      ) : (
                        <span className="font-mono text-[9px] px-1.5 py-0.5 rounded bg-[#273647]/50 text-[#908fa0]">
                          Unauthenticated
                        </span>
                      )}

                      {target.allowedDomains && (
                        <span className="font-mono text-[9px] px-1.5 py-0.5 rounded bg-[#010f1f] text-[#c7c4d7] border border-[#1c2b3c] truncate max-w-[160px]" title={`Allowed Domains: ${target.allowedDomains}`}>
                          Scope: {target.allowedDomains}
                        </span>
                      )}

                      {target.customHeaders && Object.keys(target.customHeaders).length > 0 && (
                        <span className="font-mono text-[9px] px-1.5 py-0.5 rounded bg-[#273647] text-[#c7c4d7]">
                          {Object.keys(target.customHeaders).length} Header{Object.keys(target.customHeaders).length > 1 ? 's' : ''}
                        </span>
                      )}
                    </div>

                    {/* Profile & Speed Badges */}
                    <div className="grid grid-cols-2 gap-2 mb-3 font-mono text-[11px]">
                      <div className="p-1.5 rounded bg-[#122131] border border-[#1c2b3c] flex flex-col">
                        <span className="text-[9px] text-[#908fa0] uppercase">Profile</span>
                        <span className="font-semibold text-[#d4e4fa]">{formatProfileName(target.profile)}</span>
                      </div>
                      <div className="p-1.5 rounded bg-[#122131] border border-[#1c2b3c] flex flex-col">
                        <span className="text-[9px] text-[#908fa0] uppercase">Rate Gate</span>
                        <span className="font-semibold text-[#d4e4fa]">{target.rateLimit} req/s</span>
                      </div>
                    </div>
                  </div>

                  {/* Footer & Action Bar */}
                  <div className="pt-3 border-t border-[#1c2b3c] flex items-center justify-between">
                    <div className="flex items-center gap-1.5 font-mono text-[11px]">
                      {target.status === 'scanning' ? (
                        <span className="text-[#8083ff] flex items-center gap-1 animate-pulse">
                          <RefreshCw className="w-3 h-3 animate-spin" /> Scanning
                        </span>
                      ) : target.status === 'vulnerable' ? (
                        <span className="text-[#ffb4ab] flex items-center gap-1">
                          <AlertTriangle className="w-3 h-3 text-[#ffb4ab]" />
                          {target.lastFindingsCount} Vulnerabilities
                        </span>
                      ) : target.status === 'passed' ? (
                        <span className="text-[#4edea3] flex items-center gap-1">
                          <CheckCircle2 className="w-3 h-3 text-[#4edea3]" /> Clean
                        </span>
                      ) : (
                        <span className="text-[#908fa0]">Idle / Untested</span>
                      )}
                    </div>

                    <div className="flex items-center gap-1">
                      <Button
                        variant="primary"
                        disabled={target.status === 'scanning' || triggeringTargetId === target.id}
                        onClick={() => handleTriggerScan(target.id)}
                        className="h-7 px-2.5 bg-[#8083ff] hover:bg-[#6c6fe6] text-[#0d0096] hover:text-white font-mono text-[11px] font-semibold flex items-center gap-1 shadow-sm transition-all cursor-pointer"
                      >
                        <Play className="w-3 h-3" />
                        <span>Scan</span>
                      </Button>
                      <button
                        type="button"
                        onClick={() => handleOpenEditModal(target)}
                        className="p-1.5 rounded hover:bg-[#273647] text-[#908fa0] hover:text-[#8083ff] transition-colors"
                        title="Edit target configuration & credentials"
                      >
                        <Edit2 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteTarget(target.id, target.name)}
                        className="p-1.5 rounded hover:bg-[#273647] text-[#908fa0] hover:text-[#ffb4ab] transition-colors"
                        title="Delete target"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: SCAN EXECUTIONS & HISTORY */}
      {activeTab === 'scans' && (
        <div className="rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead className="bg-[#122131]/60 text-[#908fa0] border-b border-[#1c2b3c] text-[11px]">
                <tr>
                  <th className="py-2.5 px-4 font-semibold">Target &amp; URL</th>
                  <th className="py-2.5 px-4 font-semibold">Status</th>
                  <th className="py-2.5 px-4 font-semibold">Profile</th>
                  <th className="py-2.5 px-4 font-semibold">Duration</th>
                  <th className="py-2.5 px-4 font-semibold">Vulnerabilities</th>
                  <th className="py-2.5 px-4 font-semibold">Timestamp</th>
                  <th className="py-2.5 px-4 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c2b3c]">
                {scans.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-[#908fa0]">
                      No DAST scans recorded yet. Trigger a scan from the Target Endpoints tab.
                    </td>
                  </tr>
                ) : (
                  scans.map((scan) => (
                    <tr key={scan.id} className="hover:bg-[#122131]/40 transition-colors">
                      <td className="py-3 px-4">
                        <div className="flex flex-col">
                          <span className="font-sans font-bold text-[13px] text-white">
                            {scan.target?.name || 'Standalone Target'}
                          </span>
                          <span className="text-[10px] text-[#908fa0] truncate max-w-xs">
                            {scan.targetUrl}
                          </span>
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        {scan.status === 'running' ? (
                          <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-[#8083ff]/20 text-[#8083ff] text-[10px]">
                            <RefreshCw className="w-2.5 h-2.5 animate-spin" /> In Progress
                          </span>
                        ) : scan.status === 'completed' ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[#00885d]/20 text-[#4edea3] text-[10px]">
                            <CheckCircle2 className="w-2.5 h-2.5" /> Completed
                          </span>
                        ) : scan.status === 'queued' ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[#273647] text-[#c7c4d7] text-[10px]">
                            <Clock className="w-2.5 h-2.5" /> Queued
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[#93000a]/20 text-[#ffb4ab] text-[10px]">
                            <AlertTriangle className="w-2.5 h-2.5" /> Failed
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-[#c7c4d7]">
                        <div className="flex flex-col gap-0.5">
                          <span>{formatProfileName(scan.profile)}</span>
                          <div className="flex items-center gap-1 font-mono text-[9px] text-[#908fa0] flex-wrap">
                            {scan.scanProfile === 'full-crawl' ? (
                              <span className="text-[#8083ff] font-semibold">ZAP Active</span>
                            ) : (
                              <span>Fast Scan</span>
                            )}
                            {scan.authType && scan.authType !== 'none' && (
                              <span className="text-[#4edea3] flex items-center gap-0.5">
                                • <Lock className="w-2.5 h-2.5 inline" /> {scan.authType}
                              </span>
                            )}
                            {Array.isArray(scan.crawledUrls) && scan.crawledUrls.length > 0 && (
                              <span className="text-[#60a5fa] flex items-center gap-0.5 bg-[#60a5fa]/10 px-1 rounded border border-[#60a5fa]/30 font-semibold">
                                • <Link2 className="w-2.5 h-2.5 inline" /> {scan.crawledUrls.length} links
                              </span>
                            )}
                          </div>
                        </div>
                      </td>
                      <td className="py-3 px-4 text-[#908fa0]">
                        {scan.durationMs ? `${(scan.durationMs / 1000).toFixed(1)}s` : '—'}
                      </td>
                      <td className="py-3 px-4">
                        {scan.findingsCount > 0 ? (
                          <div className="flex items-center gap-1.5">
                            {scan.criticalCount > 0 && (
                              <span className="px-1.5 py-0.5 rounded bg-[#93000a]/40 text-[#ffb4ab] text-[10px] font-bold">
                                {scan.criticalCount}C
                              </span>
                            )}
                            {scan.highCount > 0 && (
                              <span className="px-1.5 py-0.5 rounded bg-[#ffb4ab]/15 text-[#ffb4ab] text-[10px] font-bold">
                                {scan.highCount}H
                              </span>
                            )}
                            {scan.mediumCount > 0 && (
                              <span className="px-1.5 py-0.5 rounded bg-[#ffd279]/15 text-[#ffd279] text-[10px]">
                                {scan.mediumCount}M
                              </span>
                            )}
                            {scan.lowCount > 0 && (
                              <span className="px-1.5 py-0.5 rounded bg-[#273647] text-[#c7c4d7] text-[10px]">
                                {scan.lowCount}L
                              </span>
                            )}
                          </div>
                        ) : scan.status === 'completed' ? (
                          <span className="text-[#4edea3]">0 Vulnerabilities</span>
                        ) : (
                          <span className="text-[#908fa0]">—</span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-[#908fa0]">
                        {new Date(scan.createdAt).toLocaleString(undefined, {
                          month: 'short',
                          day: 'numeric',
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          <Button
                            variant="outline"
                            onClick={() => {
                              setLogScanId(scan.id);
                              setLogScanData(scan);
                            }}
                            className="h-7 px-2.5 text-[11px] bg-[#010f1f] hover:bg-[#122131] border-[#1c2b3c] text-[#d4e4fa] flex items-center gap-1.5 cursor-pointer"
                            title="View real-time engine telemetry & logs"
                          >
                            <Terminal className="w-3 h-3 text-[#8083ff]" />
                            <span>Logs</span>
                          </Button>
                          <Button
                            variant="outline"
                            disabled={(!scan.rawFindings || scan.rawFindings.length === 0) && (!scan.crawledUrls || scan.crawledUrls.length === 0)}
                            onClick={() => {
                              setSelectedScan(scan);
                              setReportModalTab((scan.rawFindings && scan.rawFindings.length > 0) ? 'findings' : 'crawled');
                              setCrawledSearch('');
                            }}
                            className="h-7 px-2.5 text-[11px] bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#c0c1ff] cursor-pointer"
                          >
                            View Report ({scan.findingsCount} findings{scan.crawledUrls && scan.crawledUrls.length > 0 ? ` • ${scan.crawledUrls.length} links` : ''})
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: DAST VULNERABILITY INSPECTOR */}
      {activeTab === 'findings' && (
        <div className="flex flex-col gap-3">
          {aggregatedFindings.length === 0 ? (
            <div className="p-12 text-center rounded-xl bg-[#0d1c2d] border border-[#1c2b3c] flex flex-col items-center justify-center gap-2">
              <ShieldCheck className="w-10 h-10 text-[#4edea3]/40" />
              <h3 className="text-sm font-semibold text-white">No active DAST findings</h3>
              <p className="text-xs text-[#908fa0] max-w-sm">
                Target endpoints audited clean or no scans have been performed yet.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-2.5">
              {aggregatedFindings.map((finding, idx) => (
                <div
                  key={idx}
                  onClick={() => setSelectedFinding(finding)}
                  className="p-3.5 rounded-lg bg-[#0d1c2d] border border-[#1c2b3c] hover:border-[#8083ff]/40 transition-colors flex items-center justify-between gap-4 cursor-pointer"
                >
                  <div className="flex items-center gap-3">
                    <span
                      className={`font-mono text-[10px] font-bold px-2 py-0.5 rounded uppercase ${
                        finding.severity === 'CRITICAL'
                          ? 'bg-[#93000a]/40 text-[#ffb4ab] border border-[#ffb4ab]/40'
                          : finding.severity === 'HIGH'
                          ? 'bg-[#ffb4ab]/20 text-[#ffb4ab] border border-[#ffb4ab]/30'
                          : finding.severity === 'MEDIUM'
                          ? 'bg-[#ffd279]/20 text-[#ffd279] border border-[#ffd279]/30'
                          : 'bg-[#273647] text-[#c7c4d7]'
                      }`}
                    >
                      {finding.severity || 'INFO'}
                    </span>
                    <div className="flex flex-col">
                      <div className="flex items-center gap-2">
                        <span className="font-sans font-bold text-sm text-white">
                          {finding.title || finding.ruleName}
                        </span>
                        {finding.cveId && (
                          <span className="font-mono text-[10px] px-1.5 py-0.2 rounded bg-[#273647] text-[#c0c1ff]">
                            {finding.cveId}
                          </span>
                        )}
                      </div>
                      <span className="font-mono text-[11px] text-[#908fa0] truncate max-w-xl">
                        Target: {finding.targetUrl} {finding.filePath ? `• Path: ${finding.filePath}` : ''}
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-3">
                    <span className="font-mono text-[10px] text-[#908fa0] hidden sm:inline">
                      {new Date(finding.scanDate).toLocaleDateString()}
                    </span>
                    <ChevronRight className="w-4 h-4 text-[#8083ff]" />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* MODAL: ADD / EDIT DAST TARGET */}
      {isAddModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-in fade-in duration-200">
          <div className="w-full max-w-2xl max-h-[90vh] rounded-2xl bg-[#0d1c2d] border border-[#1c2b3c] shadow-2xl p-6 flex flex-col gap-4 text-[#d4e4fa] overflow-hidden">
            {/* Modal Header */}
            <div className="flex items-center justify-between pb-3 border-b border-[#1c2b3c]">
              <div className="flex items-center gap-2">
                <Flame className="w-5 h-5 text-[#ffb4ab]" />
                <h3 className="font-sans font-bold text-base text-white">
                  {editingTargetId ? 'Edit DAST Target & Auth Vault' : 'Configure New DAST Target'}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setIsAddModalOpen(false)}
                className="p-1 rounded-md text-[#908fa0] hover:text-white hover:bg-[#1c2b3c] transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Scrollable Form Body */}
            <form onSubmit={handleSaveTarget} className="overflow-y-auto pr-1.5 flex flex-col gap-4 max-h-[calc(90vh-130px)]">
              {/* Target Basic Information */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                <div className="flex flex-col gap-1">
                  <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                    Target Name
                  </label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. Staging Web App, Juice Shop Live"
                    value={targetForm.name}
                    onChange={(e) => setTargetForm((p) => ({ ...p, name: e.target.value }))}
                    className="bg-[#010f1f] border border-[#1c2b3c] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                  />
                </div>

                <div className="flex flex-col gap-1">
                  <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                    Environment
                  </label>
                  <select
                    value={targetForm.environment}
                    onChange={(e) => setTargetForm((p) => ({ ...p, environment: e.target.value as any }))}
                    className="bg-[#010f1f] border border-[#1c2b3c] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none"
                  >
                    <option value="staging">Staging</option>
                    <option value="production">Production</option>
                    <option value="development">Development</option>
                    <option value="internal">Internal</option>
                  </select>
                </div>
              </div>

              <div className="flex flex-col gap-1">
                <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                  Target Endpoint URL
                </label>
                <input
                  type="text"
                  required
                  placeholder="https://staging.example.com or http://localhost:3000"
                  value={targetForm.targetUrl}
                  onChange={(e) => setTargetForm((p) => ({ ...p, targetUrl: e.target.value }))}
                  className="bg-[#010f1f] border border-[#1c2b3c] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                <div className="flex flex-col gap-1">
                  <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                    Scan Profile
                  </label>
                  <select
                    value={targetForm.profile}
                    onChange={(e) => setTargetForm((p) => ({ ...p, profile: e.target.value as any }))}
                    className="bg-[#010f1f] border border-[#1c2b3c] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none"
                  >
                    <option value="web_app">OWASP Top 10 Web App (XSS, SQLi, SSRF, LFI, Traversal, Auth Bypass)</option>
                    <option value="api">OWASP API Security Top 10 (REST, GraphQL, JWT, BOLA, OpenAPI)</option>
                    <option value="full">Full Web App &amp; API (Comprehensive Dynamic Audit)</option>
                    <option value="cve">Critical Known CVEs &amp; Remote Code Execution (RCE)</option>
                    <option value="misconfig">Misconfigurations, SSL/TLS, Exposure &amp; Headers</option>
                    <option value="quick">Quick Attack Surface Probe</option>
                  </select>
                </div>

                <div className="flex flex-col gap-1">
                  <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                    Associated Repository (Optional)
                  </label>
                  <select
                    value={targetForm.projectId}
                    onChange={(e) => setTargetForm((p) => ({ ...p, projectId: e.target.value }))}
                    className="bg-[#010f1f] border border-[#1c2b3c] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none"
                  >
                    <option value="">None (Independent Web Endpoint)</option>
                    {projects.map((proj) => (
                      <option key={proj.id} value={proj.id}>
                        {proj.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {/* Rate Limit */}
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-[#908fa0] uppercase tracking-wider">Rate Limit</span>
                  <span className="text-[#8083ff] font-bold">{targetForm.rateLimit} req/sec</span>
                </div>
                <input
                  type="range"
                  min="10"
                  max="300"
                  value={targetForm.rateLimit}
                  onChange={(e) => setTargetForm((p) => ({ ...p, rateLimit: Number(e.target.value) }))}
                  className="w-full h-1.5 bg-[#1c2b3c] rounded-lg appearance-none cursor-pointer accent-[#8083ff]"
                />
              </div>

              {/* SECTION: SCANNER EXECUTION & KATANA CRAWLER MODE */}
              <div className="p-3.5 rounded-xl bg-[#010f1f] border border-[#1c2b3c] flex flex-col gap-3">
                <div className="flex items-center gap-2">
                  <Sliders className="w-4 h-4 text-[#8083ff]" />
                  <span className="font-sans font-bold text-xs text-white">
                    Scanner Execution &amp; Crawler Mode
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <button
                    type="button"
                    onClick={() => setTargetForm((p) => ({ ...p, scanProfile: 'fast' }))}
                    className={`p-3 rounded-lg border text-left flex flex-col gap-1 transition-all cursor-pointer ${
                      targetForm.scanProfile === 'fast'
                        ? 'bg-[#122131] border-[#8083ff] shadow-[0_0_12px_rgba(128,131,255,0.2)]'
                        : 'bg-[#09131f] border-[#1c2b3c] hover:border-[#273647]'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-xs text-white">Fast Tech-Matched Scan</span>
                      {targetForm.scanProfile === 'fast' && (
                        <span className="w-2 h-2 rounded-full bg-[#8083ff]" />
                      )}
                    </div>
                    <p className="text-[11px] text-[#908fa0] font-sans">
                      Targeted technology detection &amp; critical/high vulnerability templates (<code className="text-[#c0c1ff]">nuclei -as</code>).
                    </p>
                  </button>

                  <button
                    type="button"
                    onClick={() => setTargetForm((p) => ({ ...p, scanProfile: 'full-crawl' }))}
                    className={`p-3 rounded-lg border text-left flex flex-col gap-1 transition-all cursor-pointer ${
                      targetForm.scanProfile === 'full-crawl'
                        ? 'bg-[#122131] border-[#8083ff] shadow-[0_0_12px_rgba(128,131,255,0.2)]'
                        : 'bg-[#09131f] border-[#1c2b3c] hover:border-[#273647]'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-xs text-[#8083ff]">Authenticated Crawl + DAST</span>
                      {targetForm.scanProfile === 'full-crawl' && (
                        <span className="w-2 h-2 rounded-full bg-[#8083ff]" />
                      )}
                    </div>
                    <p className="text-[11px] text-[#908fa0] font-sans">
                      ProjectDiscovery <strong className="text-[#d4e4fa]">Katana</strong> crawler spider + deep Nuclei DAST dynamic fuzzing.
                    </p>
                  </button>
                </div>

                {targetForm.scanProfile === 'full-crawl' && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2 border-t border-[#1c2b3c]/60 animate-in fade-in duration-200">
                    <div className="flex flex-col gap-1">
                      <div className="flex items-center justify-between font-mono text-[11px]">
                        <span className="text-[#908fa0] uppercase tracking-wider">Max Crawl Depth</span>
                        <span className="text-[#8083ff] font-bold">{targetForm.crawlDepth}</span>
                      </div>
                      <input
                        type="range"
                        min="1"
                        max="5"
                        value={targetForm.crawlDepth}
                        onChange={(e) => setTargetForm((p) => ({ ...p, crawlDepth: Number(e.target.value) }))}
                        className="w-full h-1.5 bg-[#1c2b3c] rounded-lg appearance-none cursor-pointer accent-[#8083ff]"
                      />
                      <span className="text-[10px] text-[#908fa0] font-sans">
                        Katana spider recursion depth (1–5).
                      </span>
                    </div>

                    <div className="flex flex-col gap-1">
                      <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                        Excluded Path Regex
                      </label>
                      <input
                        type="text"
                        placeholder="logout|signout|destroy"
                        value={targetForm.excludeRegex}
                        onChange={(e) => setTargetForm((p) => ({ ...p, excludeRegex: e.target.value }))}
                        className="bg-[#09131f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                      />
                      <span className="text-[10px] text-[#908fa0] font-sans">
                        Protects active sessions from termination during crawl.
                      </span>
                    </div>
                  </div>
                )}
              </div>

              {/* SECTION: CREDENTIAL VAULT & SCOPED AUTHENTICATION */}
              <div className="p-3.5 rounded-xl bg-[#010f1f] border border-[#1c2b3c] flex flex-col gap-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Lock className="w-4 h-4 text-[#4edea3]" />
                    <span className="font-sans font-bold text-xs text-white">
                      Authentication Vault &amp; Domain Scoping
                    </span>
                  </div>
                  <span className="font-mono text-[9px] px-2 py-0.5 rounded bg-[#00885d]/20 text-[#4edea3] border border-[#4edea3]/30 font-semibold">
                    AES-256-GCM Encrypted
                  </span>
                </div>

                <p className="text-[11px] text-[#908fa0] font-sans leading-relaxed">
                  Credentials are encrypted at rest. Scanner creates an isolated ephemeral secret file (<code className="text-[#c0c1ff]">-secret-file</code>) scoped strictly to authorized domains and wipes it immediately after execution.
                </p>

                {/* Allowed Domains */}
                <div className="flex flex-col gap-1">
                  <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                    Allowed Domains / Scope (Credential Scoping)
                  </label>
                  <input
                    type="text"
                    placeholder="staging.example.com, localhost, api.example.com"
                    value={targetForm.allowedDomains}
                    onChange={(e) => setTargetForm((p) => ({ ...p, allowedDomains: e.target.value }))}
                    className="bg-[#09131f] border border-[#1c2b3c] rounded px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                  />
                  <span className="text-[10px] text-[#908fa0] font-sans">
                    Comma-separated domain list or regex. Credentials will never be transmitted outside these domains.
                  </span>
                </div>

                {/* Auth Type Selector */}
                <div className="flex flex-col gap-1">
                  <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                    Authentication Method
                  </label>
                  <select
                    value={targetForm.authType}
                    onChange={(e) => {
                      setTargetForm((p) => ({ ...p, authType: e.target.value as any }));
                      setKeepExistingAuth(false);
                    }}
                    className="bg-[#09131f] border border-[#1c2b3c] rounded px-3 py-2 text-xs font-mono text-white focus:outline-none"
                  >
                    <option value="none">None (Unauthenticated Public Scan)</option>
                    <option value="bearertoken">Bearer Token (Authorization Header)</option>
                    <option value="cookie">Session Cookies (Key-Value Cookie List)</option>
                    <option value="header">Custom HTTP Headers (e.g. X-API-Key, Authorization)</option>
                    <option value="basicauth">HTTP Basic Authentication (Username + Password)</option>
                    <option value="dynamic">Dynamic Login Flow (Nuclei YAML Automation)</option>
                  </select>
                </div>

                {/* Stored Auth State (when editing) */}
                {editingTargetId && targetForm.hasStoredAuth && targetForm.authType !== 'none' && (
                  <div className="p-2.5 rounded-lg bg-[#122131] border border-[#4edea3]/30 flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-[#4edea3]" />
                      <span className="font-mono text-xs text-[#d4e4fa]">
                        Credentials safely stored in encrypted vault.
                      </span>
                    </div>
                    <label className="flex items-center gap-1.5 cursor-pointer font-mono text-[11px] text-[#c0c1ff]">
                      <input
                        type="checkbox"
                        checked={keepExistingAuth}
                        onChange={(e) => setKeepExistingAuth(e.target.checked)}
                        className="rounded border-[#1c2b3c] text-[#8083ff] focus:ring-0"
                      />
                      <span>Keep stored secrets</span>
                    </label>
                  </div>
                )}

                {/* Dynamic Credential Inputs (when not keeping existing auth) */}
                {targetForm.authType !== 'none' && !keepExistingAuth && (
                  <div className="flex flex-col gap-3 pt-2 border-t border-[#1c2b3c]/60 animate-in fade-in duration-200">
                    {/* Bearer Token */}
                    {targetForm.authType === 'bearertoken' && (
                      <div className="flex flex-col gap-1">
                        <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                          Bearer Token Secret
                        </label>
                        <div className="relative">
                          <input
                            type={showSecret ? 'text' : 'password'}
                            placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
                            value={targetForm.token}
                            onChange={(e) => setTargetForm((p) => ({ ...p, token: e.target.value }))}
                            className="w-full bg-[#09131f] border border-[#1c2b3c] rounded px-3 py-2 pr-10 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                          />
                          <button
                            type="button"
                            onClick={() => setShowSecret(!showSecret)}
                            className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#908fa0] hover:text-white"
                          >
                            {showSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                          </button>
                        </div>
                      </div>
                    )}

                    {/* Cookies */}
                    {targetForm.authType === 'cookie' && (
                      <div className="flex flex-col gap-2">
                        <div className="flex items-center justify-between">
                          <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                            Session Cookies
                          </label>
                          <button
                            type="button"
                            onClick={() =>
                              setTargetForm((p) => ({
                                ...p,
                                cookiesList: [...p.cookiesList, { key: '', value: '' }],
                              }))
                            }
                            className="text-[10px] font-mono text-[#8083ff] hover:text-white flex items-center gap-1"
                          >
                            <Plus className="w-3 h-3" /> Add Cookie
                          </button>
                        </div>

                        {targetForm.cookiesList.map((c, idx) => (
                          <div key={idx} className="flex items-center gap-2">
                            <input
                              type="text"
                              placeholder="Cookie Name (e.g. session_id)"
                              value={c.key}
                              onChange={(e) => {
                                const val = e.target.value;
                                setTargetForm((p) => {
                                  const list = [...p.cookiesList];
                                  list[idx].key = val;
                                  return { ...p, cookiesList: list };
                                });
                              }}
                              className="w-1/3 bg-[#09131f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                            />
                            <div className="relative flex-1">
                              <input
                                type={showSecret ? 'text' : 'password'}
                                placeholder="Cookie Value"
                                value={c.value}
                                onChange={(e) => {
                                  const val = e.target.value;
                                  setTargetForm((p) => {
                                    const list = [...p.cookiesList];
                                    list[idx].value = val;
                                    return { ...p, cookiesList: list };
                                  });
                                }}
                                className="w-full bg-[#09131f] border border-[#1c2b3c] rounded px-2.5 py-1.5 pr-8 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                              />
                            </div>
                            <button
                              type="button"
                              onClick={() => {
                                setTargetForm((p) => ({
                                  ...p,
                                  cookiesList: p.cookiesList.filter((_, i) => i !== idx),
                                }));
                              }}
                              className="p-1.5 rounded text-[#908fa0] hover:text-[#ffb4ab]"
                            >
                              <X className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Headers */}
                    {targetForm.authType === 'header' && (
                      <div className="flex flex-col gap-2">
                        <div className="flex items-center justify-between">
                          <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                            HTTP Headers
                          </label>
                          <button
                            type="button"
                            onClick={() =>
                              setTargetForm((p) => ({
                                ...p,
                                headersList: [...p.headersList, { key: '', value: '' }],
                              }))
                            }
                            className="text-[10px] font-mono text-[#8083ff] hover:text-white flex items-center gap-1"
                          >
                            <Plus className="w-3 h-3" /> Add Header
                          </button>
                        </div>

                        {targetForm.headersList.map((h, idx) => (
                          <div key={idx} className="flex items-center gap-2">
                            <input
                              type="text"
                              placeholder="Header Name (e.g. X-API-Key)"
                              value={h.key}
                              onChange={(e) => {
                                const val = e.target.value;
                                setTargetForm((p) => {
                                  const list = [...p.headersList];
                                  list[idx].key = val;
                                  return { ...p, headersList: list };
                                });
                              }}
                              className="w-1/3 bg-[#09131f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                            />
                            <div className="relative flex-1">
                              <input
                                type={showSecret ? 'text' : 'password'}
                                placeholder="Header Value"
                                value={h.value}
                                onChange={(e) => {
                                  const val = e.target.value;
                                  setTargetForm((p) => {
                                    const list = [...p.headersList];
                                    list[idx].value = val;
                                    return { ...p, headersList: list };
                                  });
                                }}
                                className="w-full bg-[#09131f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                              />
                            </div>
                            <button
                              type="button"
                              onClick={() => {
                                setTargetForm((p) => ({
                                  ...p,
                                  headersList: p.headersList.filter((_, i) => i !== idx),
                                }));
                              }}
                              className="p-1.5 rounded text-[#908fa0] hover:text-[#ffb4ab]"
                            >
                              <X className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Basic Auth */}
                    {targetForm.authType === 'basicauth' && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div className="flex flex-col gap-1">
                          <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                            Basic Auth Username
                          </label>
                          <input
                            type="text"
                            placeholder="admin"
                            value={targetForm.username}
                            onChange={(e) => setTargetForm((p) => ({ ...p, username: e.target.value }))}
                            className="bg-[#09131f] border border-[#1c2b3c] rounded px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                          />
                        </div>
                        <div className="flex flex-col gap-1">
                          <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider">
                            Basic Auth Password
                          </label>
                          <div className="relative">
                            <input
                              type={showSecret ? 'text' : 'password'}
                              placeholder="••••••••••••"
                              value={targetForm.password}
                              onChange={(e) => setTargetForm((p) => ({ ...p, password: e.target.value }))}
                              className="w-full bg-[#09131f] border border-[#1c2b3c] rounded px-3 py-2 pr-10 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                            />
                            <button
                              type="button"
                              onClick={() => setShowSecret(!showSecret)}
                              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#908fa0] hover:text-white"
                            >
                              {showSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                            </button>
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Dynamic Login Flow YAML */}
                    {targetForm.authType === 'dynamic' && (
                      <div className="flex flex-col gap-2.5">
                        <div className="flex items-center justify-between">
                          <label className="font-mono text-[11px] text-[#908fa0] uppercase tracking-wider flex items-center gap-1.5">
                            <FileCode className="w-3.5 h-3.5 text-[#8083ff]" />
                            <span>Nuclei Dynamic Login Template YAML</span>
                          </label>
                        </div>
                        <textarea
                          rows={6}
                          placeholder={`id: login-flow\ninfo:\n  name: Dynamic App Login\nhttp:\n  - raw:\n      - |\n        POST /api/login HTTP/1.1\n        Host: {{Hostname}}\n        Content-Type: application/json\n\n        {"username":"{{username}}","password":"{{password}}"}\n    extractors:\n      - type: json\n        name: token\n        part: body\n        json:\n          - '.token'`}
                          value={targetForm.dynamicTemplateYaml}
                          onChange={(e) => setTargetForm((p) => ({ ...p, dynamicTemplateYaml: e.target.value }))}
                          className="bg-[#09131f] border border-[#1c2b3c] rounded px-3 py-2 text-xs font-mono text-[#c0c1ff] focus:outline-none focus:border-[#8083ff] leading-relaxed"
                        />

                        {/* Variables list */}
                        <div className="flex flex-col gap-1.5 pt-1">
                          <div className="flex items-center justify-between">
                            <span className="font-mono text-[10px] text-[#908fa0] uppercase tracking-wider">
                              Template Variables (e.g. username, password)
                            </span>
                            <button
                              type="button"
                              onClick={() =>
                                setTargetForm((p) => ({
                                  ...p,
                                  variablesList: [...p.variablesList, { key: '', value: '' }],
                                }))
                              }
                              className="text-[10px] font-mono text-[#8083ff] hover:text-white flex items-center gap-1"
                            >
                              <Plus className="w-3 h-3" /> Add Variable
                            </button>
                          </div>

                          {targetForm.variablesList.map((v, idx) => (
                            <div key={idx} className="flex items-center gap-2">
                              <input
                                type="text"
                                placeholder="Variable (e.g. username)"
                                value={v.key}
                                onChange={(e) => {
                                  const val = e.target.value;
                                  setTargetForm((p) => {
                                    const list = [...p.variablesList];
                                    list[idx].key = val;
                                    return { ...p, variablesList: list };
                                  });
                                }}
                                className="w-1/3 bg-[#09131f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                              />
                              <input
                                type={showSecret ? 'text' : 'password'}
                                placeholder="Value"
                                value={v.value}
                                onChange={(e) => {
                                  const val = e.target.value;
                                  setTargetForm((p) => {
                                    const list = [...p.variablesList];
                                    list[idx].value = val;
                                    return { ...p, variablesList: list };
                                  });
                                }}
                                className="flex-1 bg-[#09131f] border border-[#1c2b3c] rounded px-2.5 py-1.5 text-xs font-mono text-white focus:outline-none focus:border-[#8083ff]"
                              />
                              <button
                                type="button"
                                onClick={() => {
                                  setTargetForm((p) => ({
                                    ...p,
                                    variablesList: p.variablesList.filter((_, i) => i !== idx),
                                  }));
                                }}
                                className="p-1.5 rounded text-[#908fa0] hover:text-[#ffb4ab]"
                              >
                                <X className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Modal Action Buttons */}
              <div className="pt-3 border-t border-[#1c2b3c] flex items-center justify-end gap-2 sticky bottom-0 bg-[#0d1c2d]">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setIsAddModalOpen(false)}
                  className="h-8 px-3 text-xs bg-[#122131] border-[#1c2b3c] text-[#c7c4d7]"
                >
                  Cancel
                </Button>
                <Button
                  type="submit"
                  disabled={isSavingTarget}
                  className="h-8 px-4 text-xs bg-[#8083ff] text-[#0d0096] hover:bg-[#6c6fe6] hover:text-white font-semibold cursor-pointer"
                >
                  {isSavingTarget
                    ? 'Saving...'
                    : editingTargetId
                    ? 'Update Target & Credentials'
                    : 'Create DAST Target'}
                </Button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL: SCAN REPORT VIEWER */}
      {selectedScan && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-in fade-in duration-200">
          <div className="w-full max-w-3xl max-h-[85vh] rounded-2xl bg-[#0d1c2d] border border-[#1c2b3c] shadow-2xl p-6 flex flex-col gap-4 text-[#d4e4fa] overflow-hidden">
            <div className="flex items-start justify-between pb-3 border-b border-[#1c2b3c]">
              <div className="flex flex-col">
                <div className="flex items-center gap-2">
                  <Flame className="w-5 h-5 text-[#ffb4ab]" />
                  <h3 className="font-sans font-bold text-base text-white">
                    Scan Report: {selectedScan.target?.name || selectedScan.targetUrl}
                  </h3>
                </div>
                <span className="font-mono text-[11px] text-[#908fa0] mt-0.5">
                  Executed {new Date(selectedScan.createdAt).toLocaleString()} • Duration: {(selectedScan.durationMs || 0) / 1000}s
                </span>
              </div>
              <button
                type="button"
                onClick={() => setSelectedScan(null)}
                className="p-1 rounded-md text-[#908fa0] hover:text-white hover:bg-[#1c2b3c] transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Sub-tab navigation */}
            <div className="flex items-center gap-2 border-b border-[#1c2b3c] pb-2 font-mono text-xs">
              <button
                type="button"
                onClick={() => setReportModalTab('findings')}
                className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer ${
                  reportModalTab === 'findings'
                    ? 'bg-[#122131] text-[#8083ff] border border-[#8083ff]/30 font-semibold'
                    : 'text-[#908fa0] hover:text-white'
                }`}
              >
                <Flame className="w-3.5 h-3.5" />
                <span>Vulnerabilities ({selectedScan.findingsCount})</span>
              </button>
              <button
                type="button"
                onClick={() => setReportModalTab('crawled')}
                className={`px-3 py-1.5 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer ${
                  reportModalTab === 'crawled'
                    ? 'bg-[#122131] text-[#60a5fa] border border-[#60a5fa]/30 font-semibold'
                    : 'text-[#908fa0] hover:text-white'
                }`}
              >
                <Link2 className="w-3.5 h-3.5" />
                <span>Crawled Links ({Array.isArray(selectedScan.crawledUrls) ? selectedScan.crawledUrls.length : 0})</span>
              </button>
            </div>

            {reportModalTab === 'findings' && (
              <div className="flex-1 overflow-y-auto pr-1 flex flex-col gap-3">
                {Array.isArray(selectedScan.rawFindings) && selectedScan.rawFindings.length > 0 ? (
                  selectedScan.rawFindings.map((finding: any, i: number) => (
                    <div key={i} className="p-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c] flex flex-col gap-2">
                      <div className="flex items-center justify-between">
                        <span className="font-sans font-bold text-sm text-white">
                          {finding.title || finding.ruleName}
                        </span>
                        <span
                          className={`font-mono text-[10px] px-2 py-0.5 rounded font-bold uppercase ${
                            finding.severity === 'CRITICAL'
                              ? 'bg-[#93000a] text-[#ffb4ab]'
                              : finding.severity === 'HIGH'
                              ? 'bg-[#ffb4ab]/30 text-[#ffb4ab]'
                              : 'bg-[#ffd279]/30 text-[#ffd279]'
                          }`}
                        >
                          {finding.severity || 'INFO'}
                        </span>
                      </div>

                      <p className="text-xs text-[#c7c4d7] leading-relaxed">
                        {finding.description}
                      </p>

                      <div className="flex items-center justify-between text-[11px] font-mono text-[#908fa0] pt-2 border-t border-[#1c2b3c]/60">
                        <span>Path: {finding.filePath || selectedScan.targetUrl}</span>
                        {finding.cveId && <span className="text-[#8083ff]">{finding.cveId}</span>}
                      </div>
                    </div>
                  ))
                ) : (
                  <div className="p-8 text-center text-[#908fa0] flex flex-col items-center gap-2">
                    <ShieldCheck className="w-8 h-8 text-[#4edea3]/40" />
                    <span>No vulnerabilities detected in this scan.</span>
                    {Array.isArray(selectedScan.crawledUrls) && selectedScan.crawledUrls.length > 0 && (
                      <button
                        type="button"
                        onClick={() => setReportModalTab('crawled')}
                        className="mt-1 text-xs text-[#60a5fa] hover:underline flex items-center gap-1 font-mono cursor-pointer"
                      >
                        <Link2 className="w-3 h-3" /> View {selectedScan.crawledUrls.length} crawled links &rarr;
                      </button>
                    )}
                  </div>
                )}
              </div>
            )}

            {reportModalTab === 'crawled' && (
              <div className="flex-1 overflow-y-auto pr-1 flex flex-col gap-3">
                {/* Search & Actions Bar */}
                <div className="flex items-center justify-between gap-3">
                  <div className="relative flex-1">
                    <Search className="w-3.5 h-3.5 text-[#908fa0] absolute left-2.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      placeholder="Filter crawled URLs..."
                      value={crawledSearch}
                      onChange={(e) => setCrawledSearch(e.target.value)}
                      className="w-full bg-[#010f1f] border border-[#1c2b3c] rounded-lg pl-8 pr-3 py-1.5 text-xs text-[#d4e4fa] font-mono focus:outline-none focus:border-[#60a5fa]"
                    />
                  </div>

                  {Array.isArray(selectedScan.crawledUrls) && selectedScan.crawledUrls.length > 0 && (
                    <Button
                      variant="outline"
                      onClick={() =>
                        copyToClipboard(
                          (selectedScan.crawledUrls || []).join('\n'),
                          'all-crawled-links'
                        )
                      }
                      className="h-8 px-2.5 text-xs bg-[#122131] hover:bg-[#1c2b3c] border-[#1c2b3c] text-[#c0c1ff] flex items-center gap-1.5 shrink-0 cursor-pointer"
                    >
                      {copiedText === 'all-crawled-links' ? (
                        <Check className="w-3.5 h-3.5 text-[#4edea3]" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                      <span>{copiedText === 'all-crawled-links' ? 'Copied All' : 'Copy All Links'}</span>
                    </Button>
                  )}
                </div>

                {/* List of crawled links */}
                {Array.isArray(selectedScan.crawledUrls) && selectedScan.crawledUrls.length > 0 ? (
                  (() => {
                    const filteredLinks = (selectedScan.crawledUrls || []).filter((u) =>
                      !crawledSearch || u.toLowerCase().includes(crawledSearch.toLowerCase())
                    );
                    return filteredLinks.length === 0 ? (
                      <div className="p-8 text-center text-[#908fa0] text-xs font-mono">
                        No links matched &ldquo;{crawledSearch}&rdquo;
                      </div>
                    ) : (
                      <div className="flex flex-col gap-1.5">
                        <div className="text-[11px] font-mono text-[#908fa0] flex items-center justify-between px-1">
                          <span>Showing {filteredLinks.length} of {selectedScan.crawledUrls.length} crawled links</span>
                          <span className="text-[#4edea3]">Discovered by OWASP ZAP</span>
                        </div>
                        {filteredLinks.map((url, idx) => (
                          <div
                            key={idx}
                            className="p-2.5 rounded-lg bg-[#010f1f] border border-[#1c2b3c] hover:border-[#60a5fa]/40 flex items-center justify-between gap-3 group transition-colors"
                          >
                            <div className="flex items-center gap-2.5 min-w-0 flex-1">
                              <span className="font-mono text-[10px] text-[#908fa0] w-6 shrink-0 text-right">
                                {idx + 1}.
                              </span>
                              <Link2 className="w-3.5 h-3.5 text-[#60a5fa] shrink-0" />
                              <a
                                href={url}
                                target="_blank"
                                rel="noreferrer"
                                className="font-mono text-xs text-[#d4e4fa] hover:text-[#60a5fa] truncate hover:underline"
                                title={url}
                              >
                                {url}
                              </a>
                            </div>

                            <div className="flex items-center gap-1 shrink-0">
                              <button
                                type="button"
                                onClick={() => copyToClipboard(url, `link-${idx}`)}
                                className="p-1 rounded text-[#908fa0] hover:text-white transition-colors cursor-pointer"
                                title="Copy URL"
                              >
                                {copiedText === `link-${idx}` ? (
                                  <Check className="w-3.5 h-3.5 text-[#4edea3]" />
                                ) : (
                                  <Copy className="w-3.5 h-3.5" />
                                )}
                              </button>
                              <a
                                href={url}
                                target="_blank"
                                rel="noreferrer"
                                className="p-1 rounded text-[#908fa0] hover:text-[#60a5fa] transition-colors"
                                title="Open URL in new tab"
                              >
                                <ExternalLink className="w-3.5 h-3.5" />
                              </a>
                            </div>
                          </div>
                        ))}
                      </div>
                    );
                  })()
                ) : (
                  <div className="p-10 text-center text-[#908fa0] flex flex-col items-center gap-2">
                    <Globe className="w-8 h-8 text-[#908fa0]/40" />
                    <span className="text-xs">No crawled link records stored for this scan execution.</span>
                    <span className="text-[11px] text-[#908fa0]/70">
                      Configure target with &ldquo;Authenticated Crawl + DAST Fuzzing&rdquo; mode to enable the Katana crawler.
                    </span>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* MODAL: SINGLE FINDING INSPECTION */}
      {selectedFinding && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-in fade-in duration-200">
          <div className="w-full max-w-2xl rounded-2xl bg-[#0d1c2d] border border-[#1c2b3c] shadow-2xl p-6 flex flex-col gap-4 text-[#d4e4fa]">
            <div className="flex items-start justify-between pb-3 border-b border-[#1c2b3c]">
              <div className="flex flex-col">
                <span className="font-mono text-[11px] text-[#ffb4ab] uppercase font-bold">
                  {selectedFinding.severity} DAST Finding
                </span>
                <h3 className="font-sans font-bold text-base text-white mt-0.5">
                  {selectedFinding.title || selectedFinding.ruleName}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedFinding(null)}
                className="p-1 rounded-md text-[#908fa0] hover:text-white hover:bg-[#1c2b3c] transition-colors"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex flex-col gap-3 font-mono text-xs">
              <div className="p-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c] flex flex-col gap-1">
                <span className="text-[10px] text-[#908fa0] uppercase tracking-wider">Affected Target</span>
                <span className="text-[#d4e4fa]">{selectedFinding.targetUrl}</span>
              </div>

              <div className="p-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c] flex flex-col gap-1">
                <span className="text-[10px] text-[#908fa0] uppercase tracking-wider">Description</span>
                <p className="font-sans text-xs text-[#c7c4d7] leading-relaxed">
                  {selectedFinding.description}
                </p>
              </div>

              <div className="p-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c] flex flex-col gap-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] text-[#908fa0] uppercase tracking-wider">Reproduction curl</span>
                  <button
                    type="button"
                    onClick={() =>
                      copyToClipboard(
                        `curl -v -X GET "${selectedFinding.targetUrl}${selectedFinding.filePath || ''}"`,
                        'curl-snippet'
                      )
                    }
                    className="text-[#8083ff] hover:text-white flex items-center gap-1 transition-colors text-[10px]"
                  >
                    {copiedText === 'curl-snippet' ? <Check className="w-3 h-3 text-[#4edea3]" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedText === 'curl-snippet' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <code className="text-[#c0c1ff] text-[11px] overflow-x-auto whitespace-pre">
                  curl -v -X GET &quot;{selectedFinding.targetUrl}{selectedFinding.filePath || ''}&quot;
                </code>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: LIVE DAST SCAN TERMINAL & LOGS */}
      {logScanId && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
          <div className="w-full max-w-4xl rounded-2xl bg-[#090d16] border border-[#1c2b3c] shadow-2xl flex flex-col overflow-hidden max-h-[85vh]">
            {/* Header */}
            <div className="px-5 py-3.5 bg-[#0e1726] border-b border-[#1c2b3c] flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="flex items-center gap-1.5">
                  <div className="w-3 h-3 rounded-full bg-[#ff5f56]" />
                  <div className="w-3 h-3 rounded-full bg-[#ffbd2e]" />
                  <div className="w-3 h-3 rounded-full bg-[#27c93f]" />
                </div>
                <div className="h-4 w-[1px] bg-[#273647]" />
                <div className="flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-[#8083ff]" />
                  <span className="font-mono font-bold text-xs text-white">
                    DAST Scanner Engine Telemetry
                  </span>
                  {logScanData && (
                    <span className="font-mono text-[10px] text-[#908fa0] px-2 py-0.5 rounded bg-[#122131] border border-[#1c2b3c]">
                      {logScanData.targetUrl}
                    </span>
                  )}
                </div>
              </div>

              <div className="flex items-center gap-2.5">
                {/* Live status badge */}
                {logScanData?.status === 'running' ? (
                  <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-[#8083ff]/20 text-[#8083ff] font-mono text-[10px]">
                    <RefreshCw className="w-2.5 h-2.5 animate-spin" /> Live Streaming
                  </span>
                ) : logScanData?.status === 'completed' ? (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[#00885d]/20 text-[#4edea3] font-mono text-[10px]">
                    <CheckCircle2 className="w-2.5 h-2.5" /> Finished ({logScanData.findingsCount} findings)
                  </span>
                ) : logScanData?.status === 'failed' ? (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[#93000a]/20 text-[#ffb4ab] font-mono text-[10px]">
                    <AlertTriangle className="w-2.5 h-2.5" /> Aborted / Failed
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[#273647] text-[#c7c4d7] font-mono text-[10px]">
                    <Clock className="w-2.5 h-2.5" /> Dispatched
                  </span>
                )}

                {/* Auto-scroll toggle */}
                <label className="flex items-center gap-1.5 cursor-pointer text-[10px] font-mono text-[#908fa0] hover:text-[#d4e4fa] select-none">
                  <input
                    type="checkbox"
                    checked={autoScrollLogs}
                    onChange={(e) => setAutoScrollLogs(e.target.checked)}
                    className="rounded border-[#1c2b3c] text-[#8083ff] focus:ring-0 bg-[#0d1c2d] cursor-pointer"
                  />
                  <span>Auto-scroll</span>
                </label>

                {/* Copy logs */}
                <button
                  type="button"
                  onClick={() => copyToClipboard(logContent, 'all-logs')}
                  className="p-1.5 rounded hover:bg-[#1c2b3c] text-[#908fa0] hover:text-white transition-colors"
                  title="Copy terminal logs"
                >
                  {copiedText === 'all-logs' ? (
                    <Check className="w-3.5 h-3.5 text-[#4edea3]" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                </button>

                {/* Close */}
                <button
                  type="button"
                  onClick={() => {
                    setLogScanId(null);
                    setLogScanData(null);
                    setLogContent('');
                  }}
                  className="p-1.5 rounded hover:bg-[#1c2b3c] text-[#908fa0] hover:text-white transition-colors"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {/* Terminal Console View */}
            <div className="flex-1 p-4 bg-[#050912] font-mono text-[11px] leading-relaxed overflow-y-auto max-h-[68vh] select-text">
              {isLoadingLogs && !logContent ? (
                <div className="flex items-center gap-2 text-[#908fa0] py-8 justify-center">
                  <RefreshCw className="w-4 h-4 animate-spin text-[#8083ff]" />
                  <span>Connecting to runner logstream...</span>
                </div>
              ) : !logContent ? (
                <div className="text-[#908fa0] py-8 text-center italic">
                  Awaiting engine execution logs... Scanner initializing container resources.
                </div>
              ) : (
                <div className="space-y-0.5 whitespace-pre-wrap font-mono">
                  {logContent.split('\n').map((line, idx) => {
                    let color = 'text-[#c7c4d7]';
                    if (line.includes('[INF]') || line.includes('[info]')) {
                      color = 'text-[#60a5fa]';
                    } else if (line.includes('[critical]')) {
                      color = 'text-[#ef4444] font-bold';
                    } else if (line.includes('[high]')) {
                      color = 'text-[#f97316] font-bold';
                    } else if (line.includes('[medium]')) {
                      color = 'text-[#fbbf24]';
                    } else if (line.includes('[low]')) {
                      color = 'text-[#2dd4bf]';
                    } else if (line.includes('[ERR]') || line.includes('ERR') || line.includes('Failed')) {
                      color = 'text-[#f87171]';
                    } else if (line.startsWith('[') && line.includes(']')) {
                      color = 'text-[#a78bfa]';
                    }

                    return (
                      <div key={idx} className={color}>
                        {line}
                      </div>
                    );
                  })}
                  <div ref={terminalBottomRef} />
                </div>
              )}
            </div>

            {/* Footer telemetry */}
            <div className="px-4 py-2 bg-[#090d16] border-t border-[#1c2b3c] flex items-center justify-between text-[10px] font-mono text-[#908fa0]">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-[#4edea3] animate-pulse" />
                <span>Engine: Nuclei v3.3.7 • Sarif v2.1.0 • Rate: {logScanData?.rateLimit || 100} req/s</span>
              </div>
              <div className="flex items-center gap-3">
                <span>Lines: {logContent ? logContent.split('\n').length : 0}</span>
                <span>Buffer: {Math.round(logContent.length / 1024)} KB</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

