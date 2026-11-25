'use client';

import React, { useState } from 'react';
import { Badge } from '@/components/ui/badge';
import { Check, Cpu, Info, ShieldCheck, AlertCircle, Save } from 'lucide-react';

interface IntegrationItem {
  id: string;
  toolId: string;
  enabled: boolean;
  config: Record<string, any>;
}

interface ScannerTogglesProps {
  projectId: string;
  initialIntegrations: IntegrationItem[];
}

const TOOL_METADATA: Record<
  string,
  {
    name: string;
    category: string;
    milestone: string;
    isActive: boolean;
    description: string;
    commandPreview: string;
  }
> = {
  gitleaks: {
    name: 'Gitleaks',
    category: 'Secret Detection',
    milestone: 'Milestone 1 (Active)',
    isActive: true,
    description: 'Scans commit history and working tree for hardcoded API keys, tokens, and secrets.',
    commandPreview: '/usr/local/bin/gitleaks detect --source <repo> --report-format sarif',
  },
  trivy: {
    name: 'Trivy',
    category: 'SCA & SBOM',
    milestone: 'Milestone 2 (Stub)',
    isActive: false,
    description: 'Software Composition Analysis for package dependencies and OS vulnerabilities with EPSS scoring.',
    commandPreview: '/usr/local/bin/trivy fs --format sarif <repo>',
  },
  opengrep: {
    name: 'Opengrep',
    category: 'SAST (Static Analysis)',
    milestone: 'Milestone 3 (Stub)',
    isActive: false,
    description: 'Static application security testing for vulnerability patterns and insecure code idioms.',
    commandPreview: '/usr/local/bin/opengrep scan --sarif <repo>',
  },
  checkov: {
    name: 'Checkov',
    category: 'IaC Security',
    milestone: 'Milestone 4 (Stub)',
    isActive: false,
    description: 'Scans Terraform, CloudFormation, Kubernetes, and Dockerfiles for infrastructure misconfigurations.',
    commandPreview: '/usr/local/bin/checkov -d <repo> --output sarif',
  },
  zap: {
    name: 'OWASP ZAP',
    category: 'DAST (Dynamic Testing)',
    milestone: 'Milestone 5 (Active)',
    isActive: true,
    description: 'Lightweight protocol & API dynamic security testing powered by OWASP ZAP Automation Framework.',
    commandPreview: 'ZAP Automation Framework -> /tmp/scans/<jobId>/zap-results.sarif',
  },
};

export function ScannerToggles({ projectId, initialIntegrations }: ScannerTogglesProps) {
  const [integrations, setIntegrations] = useState<IntegrationItem[]>(initialIntegrations);
  const [savingTool, setSavingTool] = useState<string | null>(null);
  const [successTool, setSuccessTool] = useState<string | null>(null);

  const handleToggle = async (toolId: string, currentEnabled: boolean) => {
    setSavingTool(toolId);
    const newEnabled = !currentEnabled;

    try {
      const res = await fetch(`/api/projects/${projectId}/integrations`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          toolId,
          enabled: newEnabled,
        }),
      });

      const data = await res.json();
      if (data.success) {
        setIntegrations((prev) =>
          prev.map((item) => (item.toolId === toolId ? { ...item, enabled: newEnabled } : item))
        );
        setSuccessTool(toolId);
        setTimeout(() => setSuccessTool(null), 2500);
      } else {
        alert(data.error || 'Failed to update scanner integration');
      }
    } catch (err: any) {
      alert(err.message);
    } finally {
      setSavingTool(null);
    }
  };

  return (
    <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6 space-y-6">
      <div>
        <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
          <Cpu className="w-4 h-4 text-emerald-400" />
          Scanner Integrations & Opt-in Policy
        </h2>
        <p className="text-xs text-slate-400 mt-1">
          Every scanner is disabled by default. Toggle individual scanners to include them in manual and webhook scan runs.
        </p>
      </div>

      <div className="space-y-4">
        {integrations.map((item) => {
          const meta = TOOL_METADATA[item.toolId] || {
            name: item.toolId,
            category: 'Security Scanner',
            milestone: 'Custom',
            isActive: false,
            description: '',
            commandPreview: '',
          };

          return (
            <div
              key={item.id}
              className={`p-4 rounded-xl border transition flex flex-col md:flex-row items-start md:items-center justify-between gap-4 ${
                item.enabled
                  ? 'bg-slate-950 border-emerald-500/40'
                  : 'bg-slate-950/40 border-slate-800/80 opacity-85'
              }`}
            >
              {/* Tool info */}
              <div className="space-y-1 max-w-xl">
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-sm text-slate-100">{meta.name}</span>
                  <span className="text-[11px] font-mono text-slate-400">({meta.category})</span>
                  <Badge variant={meta.isActive ? 'active' : 'stub'}>{meta.milestone}</Badge>
                </div>

                <p className="text-xs text-slate-400">{meta.description}</p>

                <div className="pt-1">
                  <code className="text-[11px] font-mono text-slate-500 bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                    {meta.commandPreview}
                  </code>
                </div>
              </div>

              {/* Action Toggle Switch */}
              <div className="flex items-center gap-3 shrink-0">
                {successTool === item.toolId && (
                  <span className="text-xs text-emerald-400 flex items-center gap-1 font-mono">
                    <Check className="w-3.5 h-3.5" /> Saved
                  </span>
                )}

                <button
                  onClick={() => handleToggle(item.toolId, item.enabled)}
                  disabled={savingTool === item.toolId}
                  className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors focus:outline-none ${
                    item.enabled ? 'bg-emerald-600' : 'bg-slate-700'
                  }`}
                >
                  <span
                    className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                      item.enabled ? 'translate-x-6' : 'translate-x-1'
                    }`}
                  />
                </button>

                <span className="text-xs font-mono w-14 text-slate-300">
                  {item.enabled ? (
                    <span className="text-emerald-400 font-semibold">ENABLED</span>
                  ) : (
                    <span className="text-slate-500">DISABLED</span>
                  )}
                </span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
