'use client';

import React, { useState } from 'react';
import { useRouter } from 'next/navigation';
import { Play, RefreshCw } from 'lucide-react';

export function ProjectScanButton({ projectId }: { projectId: string }) {
  const router = useRouter();
  const [loading, setLoading] = useState(false);

  const handleScan = async () => {
    setLoading(true);
    try {
      const res = await fetch(`/api/projects/${projectId}/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });
      const data = await res.json();
      if (data.success) {
        alert('Scan job queued! Check worker logs or refresh in a few seconds.');
        router.refresh();
      } else {
        alert(data.error || 'Failed to trigger scan');
      }
    } catch (err: any) {
      alert(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <button
      type="button"
      onClick={handleScan}
      disabled={loading}
      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 bg-[#8083ff] hover:bg-[#494bd6] disabled:opacity-50 text-[#0d0096] hover:text-white rounded-lg text-xs font-sans font-semibold transition-all shadow-[0_0_12px_rgba(128,131,255,0.35)] cursor-pointer"
      title="Queue instant scanner pipeline execution"
    >
      {loading ? (
        <RefreshCw className="w-3.5 h-3.5 animate-spin" />
      ) : (
        <Play className="w-3.5 h-3.5 fill-current" />
      )}
      <span>{loading ? 'Queuing Scan...' : 'Trigger Scan Now'}</span>
    </button>
  );
}
