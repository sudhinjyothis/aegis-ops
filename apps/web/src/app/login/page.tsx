'use client';

import React, { useState, Suspense } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { Shield, Terminal, Key, AlertCircle } from 'lucide-react';

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const from = searchParams.get('from') || '/';

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password) {
      setError('Please enter both username and password.');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: username.trim(),
          password,
          rememberMe,
        }),
      });

      const data = await res.json();

      if (!res.ok) {
        throw new Error(data.error || 'Authentication failed. Please verify credentials.');
      }

      if (data.mustChangePassword) {
        // Enforce mandatory password change
        router.push('/change-password');
      } else {
        router.push(from);
      }
      router.refresh();
    } catch (err: any) {
      setError(err?.message || 'Authentication error. Please check your credentials.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen w-full flex items-center justify-center p-4 sm:p-6 bg-[#051424] relative overflow-hidden select-none">
      {/* Ambient Atmospheric Blur Orbs */}
      <div className="absolute -top-24 -left-24 w-80 h-80 bg-[#8083ff]/15 rounded-full blur-3xl pointer-events-none -z-10" />
      <div className="absolute -bottom-24 -right-24 w-96 h-96 bg-[#00885d]/15 rounded-full blur-3xl pointer-events-none -z-10" />

      <div className="relative w-full max-w-[500px]">
        {/* Login Card */}
        <div className="relative bg-[#0d1c2d] border border-[#1c2b3c] rounded-xl shadow-[0_20px_50px_rgba(0,0,0,0.6)] p-6 sm:p-8 backdrop-blur-xl">
          {/* Header */}
          <div className="flex flex-col items-center text-center mb-6">
            <div className="relative flex items-center justify-center w-12 h-12 rounded-xl bg-[#1c2b3c] border border-[#c0c1ff]/30 text-[#c0c1ff] shadow-lg mb-3">
              <Shield className="w-6 h-6 text-[#c0c1ff]" />
              <span className="absolute top-1 right-1 w-2.5 h-2.5 rounded-full bg-[#4edea3] shadow-[0_0_8px_rgba(78,222,163,0.8)]" />
            </div>

            <h1 className="font-sans text-2xl font-bold tracking-tight text-[#d4e4fa]">
              AegisOps
            </h1>
            <span className="font-mono text-[11px] text-[#c0c1ff] uppercase tracking-widest mt-1 font-semibold">
              Enterprise Security Gatekeeper
            </span>
            <p className="font-sans text-[13px] text-[#908fa0] max-w-sm mt-2">
              Sign in to access vulnerability triaging, SBOM registries, and automated CI/CD gating.
            </p>
          </div>

          {/* Error Banner */}
          {error && (
            <div className="mb-5 p-3 rounded-lg bg-[#93000a]/20 border border-[#ffb4ab]/40 text-[#ffb4ab] text-xs flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 text-[#ffb4ab]" />
              <span>{error}</span>
            </div>
          )}

          {/* Form */}
          <form onSubmit={handleSubmit} className="space-y-4">
            {/* Username Field */}
            <div className="space-y-1.5">
              <label
                htmlFor="username"
                className="block font-mono text-[11px] uppercase tracking-wider text-[#d4e4fa] font-medium"
              >
                Username
              </label>
              <div className="relative flex items-center">
                <Terminal className="w-4 h-4 absolute left-3 text-[#908fa0]" />
                <input
                  id="username"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Enter your username"
                  className="w-full pl-9 pr-3 py-2 bg-[#010f1f] text-[#d4e4fa] placeholder-[#908fa0] rounded-lg font-mono text-xs border border-[#1c2b3c] focus:outline-none focus:ring-1 focus:ring-[#c0c1ff] focus:border-[#c0c1ff] transition-all"
                  autoComplete="username"
                  required
                />
              </div>
            </div>

            {/* Password Field */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label
                  htmlFor="password"
                  className="font-mono text-[11px] uppercase tracking-wider text-[#d4e4fa] font-medium"
                >
                  Password
                </label>
                <span className="font-mono text-[11px] text-[#8083ff] hover:text-[#c0c1ff] cursor-pointer">
                  Air-Gapped Local DB
                </span>
              </div>
              <div className="relative flex items-center">
                <Key className="w-4 h-4 absolute left-3 text-[#908fa0]" />
                <input
                  id="password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="w-full pl-9 pr-16 py-2 bg-[#010f1f] text-[#d4e4fa] placeholder-[#908fa0] rounded-lg font-mono text-xs border border-[#1c2b3c] focus:outline-none focus:ring-1 focus:ring-[#c0c1ff] focus:border-[#c0c1ff] transition-all"
                  autoComplete="current-password"
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-2 px-2 py-1 bg-[#122131] hover:bg-[#1c2b3c] text-[#c7c4d7] hover:text-[#d4e4fa] rounded font-mono text-[11px] border border-[#1c2b3c] transition-colors"
                >
                  {showPassword ? 'Hide' : 'Show'}
                </button>
              </div>
            </div>

            {/* Remember Me */}
            <div className="flex items-center justify-between pt-1">
              <label className="flex items-center gap-2 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                  className="w-4 h-4 rounded bg-[#010f1f] border border-[#1c2b3c] text-[#8083ff] accent-[#8083ff] cursor-pointer"
                />
                <span className="font-sans text-xs text-[#c3c6d4]">
                  Remember device 30 days (MFA cached)
                </span>
              </label>
            </div>

            {/* Submit CTA */}
            <button
              type="submit"
              disabled={loading}
              className="w-full flex items-center justify-center gap-2 py-2.5 px-4 bg-[#8083ff] hover:bg-[#494bd6] disabled:opacity-50 text-[#0d0096] hover:text-white font-sans text-sm font-semibold rounded-lg shadow-[0_0_16px_rgba(128,131,255,0.4)] transition-all duration-150 mt-4 cursor-pointer"
            >
              {loading ? (
                <div className="flex items-center gap-2">
                  <span className="w-4 h-4 border-2 border-current border-t-transparent rounded-full animate-spin" />
                  <span>Authenticating...</span>
                </div>
              ) : (
                <span>Sign In</span>
              )}
            </button>
          </form>
        </div>

        {/* Footer Meta */}
        <div className="mt-4 text-center">
          <span className="font-mono text-[11px] text-[#908fa0]">
            AegisOps v2.14.0 • Zero-Trust Air-Gapped Authentication
          </span>
        </div>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={
      <div className="min-h-screen w-full flex items-center justify-center bg-[#051424]">
        <div className="w-8 h-8 border-2 border-[#8083ff] border-t-transparent rounded-full animate-spin" />
      </div>
    }>
      <LoginForm />
    </Suspense>
  );
}

