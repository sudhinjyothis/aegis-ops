import * as React from 'react';
import { cn } from '@/lib/utils';
import { Loader2 } from 'lucide-react';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'ghost' | 'destructive' | 'outline' | 'link';
  size?: 'sm' | 'default' | 'lg' | 'icon';
  isLoading?: boolean;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant = 'primary', size = 'default', isLoading = false, children, disabled, ...props }, ref) => {
    const baseStyles =
      'inline-flex items-center justify-center font-sans font-semibold rounded text-[13px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/40 disabled:opacity-50 disabled:pointer-events-none select-none tracking-tight';

    const variants = {
      primary:
        'bg-[#6366F1] hover:bg-[#4F46E5] active:bg-[#4338CA] text-[#F8FAFC] shadow-sm',
      secondary:
        'bg-transparent hover:bg-[#1E293B] border border-[#334155] hover:border-[#475569] text-[#F8FAFC]',
      ghost:
        'bg-transparent hover:bg-[#1E293B] text-[#94A3B8] hover:text-[#F8FAFC]',
      destructive:
        'bg-[#450A0A] hover:bg-[#EF4444] text-[#EF4444] hover:text-white border border-[#EF4444]/60 transition-colors',
      outline:
        'bg-transparent hover:bg-[#111827] border border-[#1E293B] hover:border-[#334155] text-[#94A3B8] hover:text-[#F8FAFC]',
      link:
        'bg-transparent text-[#6366F1] hover:underline underline-offset-4 p-0 h-auto',
    };

    const sizes = {
      default: 'h-8 px-3 py-1.5',
      sm: 'h-7 px-2.5 py-1 text-xs',
      lg: 'h-9 px-4 py-2 text-sm',
      icon: 'h-8 w-8 p-0',
    };

    return (
      <button
        ref={ref}
        disabled={disabled || isLoading}
        className={cn(baseStyles, variants[variant], sizes[size], className)}
        {...props}
      >
        {isLoading && <Loader2 className="w-3.5 h-3.5 mr-1.5 animate-spin text-current" />}
        {children}
      </button>
    );
  }
);
Button.displayName = 'Button';

