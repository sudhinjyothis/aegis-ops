import type { Config } from 'tailwindcss';

const config: Config = {
  content: [
    './src/pages/**/*.{js,ts,jsx,tsx,mdx}',
    './src/components/**/*.{js,ts,jsx,tsx,mdx}',
    './src/app/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  darkMode: 'class',
  theme: {
    extend: {
      fontFamily: {
        sans: ['var(--font-sans)', 'Inter', '-apple-system', 'BlinkMacSystemFont', 'sans-serif'],
        mono: ['var(--font-mono)', 'JetBrains Mono', 'monospace'],
      },
      colors: {
        // Obsidian Telemetry Core Canvas & Surfaces
        canvas: '#0B0F19',
        background: '#0B0F19',
        surface: {
          DEFAULT: '#111827',
          0: '#0B0F19',      // Root Canvas
          1: '#111827',      // Level 1: Cards, table grids, inspector panes
          2: '#1E293B',      // Level 2: Elevated, dropdowns, popovers, hover states
          3: '#334155',      // Level 3: Active overlays, pressed targets, tab strips
          border: '#1E293B', // Structural 1px micro-border
          borderStrong: '#334155',
          borderModal: '#475569',
        },
        card: {
          DEFAULT: '#111827',
          foreground: '#F8FAFC',
        },
        popover: {
          DEFAULT: '#1E293B',
          foreground: '#F8FAFC',
        },
        // Brand & Primary CTA
        primary: {
          DEFAULT: '#6366F1', // Electric Indigo
          hover: '#4F46E5',   // Deepened Indigo
          active: '#4338CA',
          foreground: '#F8FAFC',
          ring: 'rgba(99, 102, 241, 0.35)',
        },
        secondary: {
          DEFAULT: '#1E293B',
          foreground: '#94A3B8',
          hover: '#334155',
        },
        // Typography Contrast Hierarchy
        foreground: {
          DEFAULT: '#F8FAFC', // Primary Text
          secondary: '#94A3B8', // Supporting metadata, breadcrumbs
          muted: '#64748B',     // Timestamps, line numbers
        },
        muted: {
          DEFAULT: '#1E293B',
          foreground: '#64748B',
        },
        accent: {
          DEFAULT: '#334155',
          foreground: '#F8FAFC',
        },
        // Telemetry & Severity Semantics
        severity: {
          critical: {
            text: '#EF4444',
            bg: '#450A0A',
            border: 'rgba(239, 68, 68, 0.4)',
            glow: 'rgba(239, 68, 68, 0.8)',
          },
          high: {
            text: '#F97316',
            bg: '#431407',
            border: 'rgba(249, 115, 22, 0.4)',
            glow: 'rgba(249, 115, 22, 0.8)',
          },
          medium: {
            text: '#F59E0B',
            bg: '#451A03',
            border: 'rgba(245, 158, 11, 0.4)',
            glow: 'rgba(245, 158, 11, 0.8)',
          },
          low: {
            text: '#10B981',
            bg: '#064E3B',
            border: 'rgba(16, 185, 129, 0.4)',
            glow: 'rgba(16, 185, 129, 0.8)',
          },
          info: {
            text: '#94A3B8',
            bg: '#1E293B',
            border: '#334155',
            glow: 'rgba(148, 163, 184, 0.5)',
          },
        },
      },
      borderRadius: {
        sm: '0.125rem',  // 2px
        DEFAULT: '0.25rem', // 4px (Base UI, buttons, inputs)
        md: '0.375rem',  // 6px
        lg: '0.5rem',    // 8px (Cards, code blocks)
        xl: '0.75rem',   // 12px (Modal frames, palettes)
        full: '9999px',  // Pill badges
      },
      boxShadow: {
        'glow-critical': '0 0 8px rgba(239, 68, 68, 0.8)',
        'glow-primary': '0 0 10px rgba(99, 102, 241, 0.5)',
        'glow-emerald': '0 0 8px rgba(16, 185, 129, 0.6)',
        'elevation-2': '0 8px 24px -4px rgba(0, 0, 0, 0.6)',
        'elevation-3': '0 20px 48px -8px rgba(0, 0, 0, 0.85), 0 0 0 1px rgba(255, 255, 255, 0.05)',
      },
    },
  },
  plugins: [],
};

export default config;
