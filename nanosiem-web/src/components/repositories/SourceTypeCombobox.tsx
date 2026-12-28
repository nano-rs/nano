// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-505 — searchable combobox for picking a destination source type, with
// a "suggested" badge for the recommended target. Reused by the per-rule
// preview pane and the bulk-import drawer.

import { ChevronsUpDown } from 'lucide-react';
import { Combobox } from '@/components/ui/combobox';
import { cn } from '@/lib/utils';

interface Props {
  value: string;
  onSelect: (value: string) => void;
  sourceTypes: string[];
  placeholder?: string;
  suggestedType?: string;
  allowSkip?: boolean;
  className?: string;
  size?: 'sm' | 'md';
  /**
   * When true, the trigger renders in a warning style + a "custom" badge to
   * call out that the user has overridden a default. Caller decides — usually
   * `value && value !== upstreamDefault`.
   */
  overridden?: boolean;
}

export function SourceTypeCombobox({
  value,
  onSelect,
  sourceTypes,
  placeholder = 'Select source type…',
  suggestedType,
  allowSkip,
  className,
  size = 'md',
  overridden,
}: Props) {
  const display = value === '__skip__' ? 'Skip (keep original)' : value;
  const heightCls = size === 'sm' ? 'h-7 text-[12px]' : 'h-8 text-[12.5px]';

  return (
    <Combobox
      value={value}
      onSelect={onSelect}
      label="Source types"
      searchPlaceholder="Search source types..."
      empty="No source types found."
      contentClassName="w-[260px]"
      groups={[
        {
          options: [
            ...(allowSkip
              ? [
                  {
                    value: '__skip__',
                    label: <span className="text-muted-foreground">Skip (keep original)</span>,
                  },
                ]
              : []),
            ...sourceTypes.map((s) => ({
              value: s,
              label: (
                <>
                  <span className="truncate font-mono">{s}</span>
                  {suggestedType === s && (
                    <span className="ml-auto text-[11px] text-success">Suggested</span>
                  )}
                </>
              ),
            })),
          ],
        },
      ]}
      trigger={() => (
        <button
          type="button"
          className={cn(
            'inline-flex items-center justify-between gap-1.5 rounded-md border px-2.5 font-mono transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
            heightCls,
            overridden
              ? 'border-warning/50 bg-warning/10 text-warning hover:bg-warning/15'
              : 'border-input-border bg-background text-foreground hover:bg-card/60',
            !value && 'text-muted-foreground font-sans',
            className,
          )}
        >
          <span className="truncate flex items-center gap-1.5">
            {value ? display : placeholder}
            {overridden && (
              <span className="shrink-0 font-sans text-[11px] font-medium text-warning">
                (custom)
              </span>
            )}
          </span>
          <ChevronsUpDown className="w-3.5 h-3.5 shrink-0 opacity-60" strokeWidth={1.5} aria-hidden="true" />
        </button>
      )}
    />
  );
}
