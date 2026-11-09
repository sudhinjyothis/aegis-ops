'use client';

import React, { useState } from 'react';
import { useRouter } from 'next/navigation';
import { Play } from 'lucide-react';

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
      onClick={handleScan}
      disabled={loading}
      className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-xs font-medium transition shadow-sm"
    >
      <Play className="w-3.5 h-3.5" />
      {loading ? 'Queuing Scan...' : 'Trigger Scan Now'}
    </button>
  );
}
