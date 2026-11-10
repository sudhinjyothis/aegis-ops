'use client';

import React, { useState } from 'react';
import { useRouter } from 'next/navigation';
import { ShieldAlert, Key, Lock, CheckCircle2, AlertCircle, ArrowRight } from 'lucide-react';

export default function ChangePasswordPage() {
  const router = useRouter();

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPasswords, setShowPasswords] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);

  // Validation rules
  const isMinLength = newPassword.length >= 8;
  const isNotSameAsCurrent = newPassword.length > 0 && newPassword !== currentPassword;
  const isMatching = newPassword.length > 0 && newPassword === confirmPassword;
  const canSubmit = isMinLength && isNotSameAsCurrent && isMatching && !loading;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;

    setLoading(true);
    setError(null);

    try {
      const res = await fetch('/api/auth/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          currentPassword,
          newPassword,
          confirmPassword,
        }),
      });

      const data = await res.json();

      if (!res.ok) {
        throw new Error(data.error || 'Failed to update password.');
      }

      setSuccess(true);
      setTimeout(() => {
        router.push('/');
        router.refresh();
      }, 1200);
    } catch (err: any) {
      setError(err?.message || 'Error updating password. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-full flex items-center justify-center p-4 sm:p-6 bg-[#051424] relative overflow-hidden select-none">
      {/* Ambient Atmospheric Blur Orbs */}
      <div className="absolute -top-24 -left-24 w-80 h-80 bg-[#ffb4ab]/10 rounded-full blur-3xl pointer-events-none -z-10" />
      <div className="absolute -bottom-24 -right-24 w-96 h-96 bg-[#8083ff]/15 rounded-full blur-3xl pointer-events-none -z-10" />

      <div className="relative w-full max-w-[520px]">
        {/* Main Card */}
        <div className="relative bg-[#0d1c2d] border border-[#ffb4ab]/30 rounded-xl shadow-[0_20px_50px_rgba(0,0,0,0.6)] p-6 sm:p-8 backdrop-blur-xl">
          {/* Header */}
          <div className="flex flex-col items-center text-center mb-6">
            <div className="relative flex items-center justify-center w-12 h-12 rounded-xl bg-[#93000a]/20 border border-[#ffb4ab]/40 text-[#ffb4ab] shadow-lg mb-3">
              <ShieldAlert className="w-6 h-6 text-[#ffb4ab]" />
            </div>

            <h1 className="font-sans text-2xl font-bold tracking-tight text-[#d4e4fa]">
              Password Change Required
            </h1>
            <span className="font-mono text-[11px] text-[#ffb4ab] uppercase tracking-widest mt-1 font-semibold">
              Security Compliance Policy Enforced
            </span>
            <p className="font-sans text-[13px] text-[#908fa0] max-w-sm mt-2">
              You are logged in with the default installation credentials. To ensure zero-trust compliance, you must configure a new super admin password before continuing.
            </p>
          </div>

          {/* Success Callout */}
          {success && (
            <div className="mb-5 p-3 rounded-lg bg-[#00885d]/20 border border-[#4edea3]/40 text-[#4edea3] text-xs flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 text-[#4edea3]" />
              <span>Password successfully updated! Redirecting to dashboard...</span>
            </div>
          )}

          {/* Error Banner */}
          {error && (
            <div className="mb-5 p-3 rounded-lg bg-[#93000a]/20 border border-[#ffb4ab]/40 text-[#ffb4ab] text-xs flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 text-[#ffb4ab]" />
              <span>{error}</span>
            </div>
          )}

          {/* Form */}
          <form onSubmit={handleSubmit} className="space-y-4">
            {/* Current Password Field */}
            <div className="space-y-1.5">
              <label
                htmlFor="currentPassword"
                className="block font-mono text-[11px] uppercase tracking-wider text-[#d4e4fa] font-medium"
              >
                Current Default Password
              </label>
              <div className="relative flex items-center">
                <Key className="w-4 h-4 absolute left-3 text-[#908fa0]" />
                <input
                  id="currentPassword"
                  type={showPasswords ? 'text' : 'password'}
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  placeholder="Enter current password"
                  className="w-full pl-9 pr-16 py-2 bg-[#010f1f] text-[#d4e4fa] placeholder-[#908fa0] rounded-lg font-mono text-xs border border-[#1c2b3c] focus:outline-none focus:ring-1 focus:ring-[#c0c1ff] transition-all"
                  required
                />
              </div>
            </div>

            {/* New Password Field */}
            <div className="space-y-1.5">
              <label
                htmlFor="newPassword"
                className="block font-mono text-[11px] uppercase tracking-wider text-[#d4e4fa] font-medium"
              >
                New Administrator Password
              </label>
              <div className="relative flex items-center">
                <Lock className="w-4 h-4 absolute left-3 text-[#908fa0]" />
                <input
                  id="newPassword"
                  type={showPasswords ? 'text' : 'password'}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Minimum 8 characters"
                  className="w-full pl-9 pr-16 py-2 bg-[#010f1f] text-[#d4e4fa] placeholder-[#908fa0] rounded-lg font-mono text-xs border border-[#1c2b3c] focus:outline-none focus:ring-1 focus:ring-[#c0c1ff] transition-all"
                  required
                  autoFocus
                />
              </div>
            </div>

            {/* Confirm New Password Field */}
            <div className="space-y-1.5">
              <label
                htmlFor="confirmPassword"
                className="block font-mono text-[11px] uppercase tracking-wider text-[#d4e4fa] font-medium"
              >
                Confirm New Password
              </label>
              <div className="relative flex items-center">
                <Lock className="w-4 h-4 absolute left-3 text-[#908fa0]" />
                <input
                  id="confirmPassword"
                  type={showPasswords ? 'text' : 'password'}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter new password"
                  className="w-full pl-9 pr-16 py-2 bg-[#010f1f] text-[#d4e4fa] placeholder-[#908fa0] rounded-lg font-mono text-xs border border-[#1c2b3c] focus:outline-none focus:ring-1 focus:ring-[#c0c1ff] transition-all"
                  required
                />
              </div>
            </div>

            {/* Password Policy Requirements Checklist */}
            <div className="p-3 rounded-lg bg-[#010f1f] border border-[#1c2b3c] space-y-1.5 text-xs font-mono">
              <div className="text-[11px] text-[#908fa0] uppercase tracking-wider font-semibold mb-1">
                Password Policy Requirements
              </div>
              <div
                className={`flex items-center gap-2 ${
                  isMinLength ? 'text-[#4edea3]' : 'text-[#908fa0]'
                }`}
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>At least 8 characters in length</span>
              </div>
              <div
                className={`flex items-center gap-2 ${
                  isNotSameAsCurrent ? 'text-[#4edea3]' : 'text-[#908fa0]'
                }`}
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>Different from current default password</span>
              </div>
              <div
                className={`flex items-center gap-2 ${
                  isMatching ? 'text-[#4edea3]' : 'text-[#908fa0]'
                }`}
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>Passwords match</span>
              </div>
            </div>

            {/* Toggle Visibility */}
            <div className="flex items-center justify-between pt-1">
              <label className="flex items-center gap-2 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={showPasswords}
                  onChange={(e) => setShowPasswords(e.target.checked)}
                  className="w-4 h-4 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#8083ff] accent-[#8083ff] cursor-pointer"
                />
                <span className="font-sans text-xs text-[#c3c6d4]">
                  Show password text
                </span>
              </label>
            </div>

            {/* Submit CTA */}
            <button
              type="submit"
              disabled={!canSubmit}
              className="w-full flex items-center justify-center gap-2 py-2.5 px-4 bg-[#8083ff] hover:bg-[#494bd6] disabled:opacity-40 disabled:cursor-not-allowed text-[#0d0096] hover:text-white font-sans text-sm font-semibold rounded-lg shadow-[0_0_16px_rgba(128,131,255,0.4)] transition-all duration-150 mt-4 cursor-pointer"
            >
              {loading ? (
                <div className="flex items-center gap-2">
                  <span className="w-4 h-4 border-2 border-current border-t-transparent rounded-full animate-spin" />
                  <span>Updating Password...</span>
                </div>
              ) : (
                <>
                  <span>Save Password & Access Dashboard</span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>
          </form>
        </div>

        {/* Footer Meta */}
        <div className="mt-4 text-center">
          <span className="font-mono text-[11px] text-[#908fa0]">
            Air-Gapped Identity Security • AegisOps Platform
          </span>
        </div>
      </div>
    </div>
  );
}

