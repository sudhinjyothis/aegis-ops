import * as React from 'react';
import { cn } from '@/lib/utils';

export type BadgeVariant =
  | 'CRITICAL'
  | 'HIGH'
  | 'MEDIUM'
  | 'LOW'
  | 'INFO'
  | 'OPEN'
  | 'FIXED'
  | 'FALSE_POSITIVE'
  | 'ACCEPTED_RISK'
  | 'active'
  | 'stub'
  | 'running'
  | 'default';

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant | string;
  dot?: boolean;
}

export function Badge({ className, variant = 'default', dot = true, children, ...props }: BadgeProps) {
  const normalizedVariant = (variant || 'default').toUpperCase();

  const getStyles = () => {
    switch (normalizedVariant) {
      case 'CRITICAL':
      case 'OPEN':
        return {
          container: 'bg-[#450A0A] text-[#EF4444] border-[#EF4444]/40',
          dot: 'bg-[#EF4444] shadow-[0_0_8px_rgba(239,68,68,0.8)]',
        };
      case 'HIGH':
        return {
          container: 'bg-[#431407] text-[#F97316] border-[#F97316]/40',
          dot: 'bg-[#F97316] shadow-[0_0_8px_rgba(249,115,22,0.8)]',
        };
      case 'MEDIUM':
        return {
          container: 'bg-[#451A03] text-[#F59E0B] border-[#F59E0B]/40',
          dot: 'bg-[#F59E0B] shadow-[0_0_8px_rgba(245,158,11,0.8)]',
        };
      case 'LOW':
      case 'FIXED':
      case 'ACTIVE':
        return {
          container: 'bg-[#064E3B] text-[#10B981] border-[#10B981]/40',
          dot: 'bg-[#10B981] shadow-[0_0_8px_rgba(16,185,129,0.8)]',
        };
      case 'RUNNING':
        return {
          container: 'bg-[#1E1B4B] text-[#818CF8] border-[#6366F1]/50 animate-pulse',
          dot: 'bg-[#6366F1] shadow-[0_0_8px_rgba(99,102,241,0.9)] animate-ping',
        };
      case 'FALSE_POSITIVE':
        return {
          container: 'bg-[#2E1065] text-[#C084FC] border-[#A855F7]/40',
          dot: 'bg-[#A855F7] shadow-[0_0_8px_rgba(168,85,247,0.7)]',
        };
      case 'ACCEPTED_RISK':
        return {
          container: 'bg-[#312E81] text-[#A5B4FC] border-[#6366F1]/40',
          dot: 'bg-[#6366F1] shadow-[0_0_8px_rgba(99,102,241,0.7)]',
        };
      case 'STUB':
        return {
          container: 'bg-[#1E293B] text-[#64748B] border-[#334155]',
          dot: 'bg-[#64748B]',
        };
      case 'INFO':
      default:
        return {
          container: 'bg-[#1E293B] text-[#94A3B8] border-[#334155]',
          dot: 'bg-[#94A3B8] shadow-[0_0_6px_rgba(148,163,184,0.5)]',
        };
    }
  };

  const style = getStyles();

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full border text-[11px] font-mono font-medium tracking-[0.02em] uppercase select-none transition-all',
        style.container,
        className
      )}
      {...props}
    >
      {dot && <span className={cn('w-1.5 h-1.5 rounded-full shrink-0', style.dot)} />}
      <span>{children}</span>
    </span>
  );
}
