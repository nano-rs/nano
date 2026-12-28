// SPDX-License-Identifier: AGPL-3.0-or-later

export interface RulesBulkBarProps {
  count: number;
  disabled?: boolean;
  onSetLive?: () => void;
  onPause?: () => void;
  onDelete?: () => void;
  onClear: () => void;
}

/**
 * NAN-6163 — Calm inline selection bar displayed above the rule groups when
 * one or more rules are ticked.
 */
export function RulesBulkBar({
  count,
  disabled = false,
  onSetLive,
  onPause,
  onDelete,
  onClear,
}: RulesBulkBarProps) {
  return (
    <div
      role="toolbar"
      aria-label="Bulk rule actions"
      className="mt-3 min-h-9 px-3 py-1 rounded-md bg-secondary border border-border flex flex-wrap items-center gap-x-4 gap-y-1.5"
    >
      <span className="flex-1 text-[13px] font-medium text-foreground tabular-nums">
        {count} selected
      </span>
      {onSetLive && (
        <button
          type="button"
          disabled={disabled}
          onClick={onSetLive}
          className="min-h-[24px] text-[13px] text-primary hover:underline underline-offset-2 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
        >
          Set live
        </button>
      )}
      {onPause && (
        <button
          type="button"
          disabled={disabled}
          onClick={onPause}
          className="min-h-[24px] text-[13px] text-primary hover:underline underline-offset-2 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
        >
          Pause
        </button>
      )}
      {onDelete && (
        <button
          type="button"
          disabled={disabled}
          onClick={onDelete}
          className="min-h-[24px] text-[13px] text-destructive hover:underline underline-offset-2 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
        >
          Delete
        </button>
      )}
      <button
        type="button"
        onClick={onClear}
        className="min-h-[24px] text-[13px] text-primary hover:underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
      >
        Clear selection
      </button>
    </div>
  );
}
