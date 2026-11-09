import * as React from 'react';
import { cn } from '@/lib/utils';

export interface CardProps extends React.HTMLAttributes<HTMLDivElement> {
  glow?: 'critical' | 'primary' | 'emerald' | 'none';
}

export const Card = React.forwardRef<HTMLDivElement, CardProps>(
  ({ className, glow = 'none', ...props }, ref) => {
    const glowClasses = {
      none: '',
      critical: 'shadow-glow-critical border-severity-critical-border',
      primary: 'shadow-glow-primary border-primary/40',
      emerald: 'shadow-glow-emerald border-severity-low-border',
    };

    return (
      <div
        ref={ref}
        className={cn(
          'rounded-lg bg-[#111827] border border-[#1E293B] text-[#F8FAFC] shadow-none overflow-hidden transition-all',
          glowClasses[glow],
          className
        )}
        {...props}
      />
    );
  }
);
Card.displayName = 'Card';

export const CardHeader = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>(
  ({ className, ...props }, ref) => (
    <div
      ref={ref}
      className={cn('flex items-center justify-between px-3.5 py-2.5 border-b border-[#1E293B]', className)}
      {...props}
    />
  )
);
CardHeader.displayName = 'CardHeader';

export const CardTitle = React.forwardRef<HTMLHeadingElement, React.HTMLAttributes<HTMLHeadingElement>>(
  ({ className, ...props }, ref) => (
    <h3
      ref={ref}
      className={cn('text-[14px] font-sans font-semibold text-[#F8FAFC] tracking-tight leading-none', className)}
      {...props}
    />
  )
);
CardTitle.displayName = 'CardTitle';

export const CardDescription = React.forwardRef<HTMLParagraphElement, React.HTMLAttributes<HTMLParagraphElement>>(
  ({ className, ...props }, ref) => (
    <p
      ref={ref}
      className={cn('text-[12px] font-sans text-[#94A3B8] tracking-tight mt-1', className)}
      {...props}
    />
  )
);
CardDescription.displayName = 'CardDescription';

export const CardContent = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>(
  ({ className, ...props }, ref) => (
    <div ref={ref} className={cn('p-4', className)} {...props} />
  )
);
CardContent.displayName = 'CardContent';

export const CardFooter = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>(
  ({ className, ...props }, ref) => (
    <div
      ref={ref}
      className={cn('flex items-center px-3.5 py-2.5 border-t border-[#1E293B] bg-[#0B0F19]/40', className)}
      {...props}
    />
  )
);
CardFooter.displayName = 'CardFooter';

