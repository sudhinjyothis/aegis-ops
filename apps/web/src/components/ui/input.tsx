import * as React from 'react';
import { cn } from '@/lib/utils';

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  shortcut?: string;
  icon?: React.ReactNode;
}

export const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ className, type = 'text', shortcut, icon, ...props }, ref) => {
    return (
      <div className="relative flex items-center w-full">
        {icon && (
          <div className="absolute left-2.5 top-1/2 -translate-y-1/2 text-[#64748B] pointer-events-none flex items-center">
            {icon}
          </div>
        )}
        <input
          type={type}
          ref={ref}
          className={cn(
            'w-full h-8 px-2.5 py-1.5 text-[13px] font-sans bg-[#0B0F19] text-[#F8FAFC] placeholder-[#64748B] border border-[#1E293B] rounded transition-all focus:outline-none focus:border-[#6366F1] focus:ring-2 focus:ring-[#6366F1]/25 disabled:opacity-50 disabled:cursor-not-allowed',
            icon && 'pl-8',
            shortcut && 'pr-10',
            className
          )}
          {...props}
        />
        {shortcut && (
          <span className="absolute right-2 top-1/2 -translate-y-1/2 px-1.5 py-0.5 text-[10px] font-mono font-medium text-[#94A3B8] bg-[#1E293B] border border-[#334155] rounded select-none pointer-events-none">
            {shortcut}
          </span>
        )}
      </div>
    );
  }
);
Input.displayName = 'Input';

