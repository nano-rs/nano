// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-5839: searchable timezone picker for a log source.
 *
 * The setting applies only to timestamps that carry no offset of their own;
 * the parser reads such a clock in this zone and stores true UTC. Options:
 * UTC (default), every fixed offset the server accepts, and every IANA zone
 * the browser knows (grouped by region, with its current offset).
 *
 * Built on the shared `Combobox`, like `SourceTypeCombobox`.
 */
import { useMemo } from 'react';
import { ChevronDown, Clock } from 'lucide-react';
import { Combobox } from '@/components/ui/combobox';
import { cn } from '@/lib/utils';
import {
  DEFAULT_SOURCE_TIMEZONE,
  SOURCE_TIMEZONE_HELP,
  currentOffset,
  filterTimezoneGroups,
  timezoneDisplay,
  timezoneGroups,
} from '@/lib/source-timezones';

export function TimezonePicker({
  value,
  onChange,
  placement = 'down',
  disabled = false,
}: {
  value: string;
  onChange: (v: string) => void;
  /** Preferred side; Radix flips it when there is no room. */
  placement?: 'up' | 'down';
  disabled?: boolean;
}) {
  const current = value && value.trim() ? value : DEFAULT_SOURCE_TIMEZONE;

  const hint = currentOffset(current);
  // Asked for on first open, then kept: it reads the offset of every zone.
  const all = useMemo(() => {
    let groups: ReturnType<typeof timezoneGroups> | undefined;
    return () => (groups ??= timezoneGroups());
  }, []);

  return (
    <Combobox
      value={current}
      onSelect={onChange}
      label="Timezones"
      searchPlaceholder="Search zones or offsets (New_York, -05:00)"
      empty="No matches"
      side={placement === 'up' ? 'top' : 'bottom'}
      align="end"
      contentClassName="w-[min(320px,calc(100vw-32px))]"
      groups={(q) =>
        filterTimezoneGroups(all(), q).map((g) => ({
          heading: g.region,
          options: g.items.map((it) => ({
            value: it.id,
            label: (
              <>
                <span className="flex-1 truncate font-mono text-[11.5px]">{it.label}</span>
                <span className="font-mono text-[11px] text-muted-foreground">{it.hint}</span>
              </>
            ),
          })),
        }))
      }
      footer={
        <div className="border-t border-border px-2.5 py-1.5 text-[11px] text-muted-foreground leading-relaxed">
          {SOURCE_TIMEZONE_HELP}
        </div>
      }
      trigger={(open) => (
        <button
          type="button"
          disabled={disabled}
          aria-label={`Timezone: ${timezoneDisplay(current)}`}
          className="h-8 px-2.5 rounded-md border border-border bg-card hover:bg-foreground/[0.04] inline-flex items-center gap-1.5 text-[11.5px] text-foreground/80 disabled:opacity-50"
        >
          <Clock className="w-3 h-3 text-muted-foreground" strokeWidth={1.5} />
          <span className="font-mono">{timezoneDisplay(current)}</span>
          {current !== DEFAULT_SOURCE_TIMEZONE && hint && (
            <span className="font-mono text-[11px] text-muted-foreground">{hint}</span>
          )}
          <ChevronDown
            className={cn('w-3 h-3 text-muted-foreground ml-0.5 transition-transform', open && 'rotate-180')}
            strokeWidth={1.5}
          />
        </button>
      )}
    />
  );
}
