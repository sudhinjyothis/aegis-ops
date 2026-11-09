import * as React from 'react';
import { cn } from '@/lib/utils';
import { Check } from 'lucide-react';

export interface CheckboxProps
  extends Omit<React.InputHTMLAttributes<HTMLInputElement>, 'onChange'> {
  checked?: boolean;
  onCheckedChange?: (checked: boolean) => void;
  label?: string;
}

export const Checkbox = React.forwardRef<HTMLInputElement, CheckboxProps>(
  ({ className, checked = false, onCheckedChange, label, disabled, ...props }, ref) => {
    return (
      <label className={cn('inline-flex items-center gap-2 select-none cursor-pointer', disabled && 'opacity-50 cursor-not-allowed', className)}>
        <div className="relative flex items-center justify-center">
          <input
            type="checkbox"
            ref={ref}
            checked={checked}
            disabled={disabled}
            onChange={(e) => onCheckedChange?.(e.target.checked)}
            className="sr-only"
            {...props}
          />
          <div
            className={cn(
              'w-3.5 h-3.5 rounded-[3px] border transition-colors flex items-center justify-center',
              checked
                ? 'bg-[#6366F1] border-[#6366F1] text-white shadow-sm'
                : 'bg-[#0B0F19] border-[#334155] hover:border-[#6366F1]'
            )}
          >
            {checked && <Check className="w-2.5 h-2.5 stroke-[3]" />}
          </div>
        </div>
        {label && <span className="text-[13px] font-sans text-[#F8FAFC]">{label}</span>}
      </label>
    );
  }
);
Checkbox.displayName = 'Checkbox';

