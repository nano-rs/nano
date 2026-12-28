// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6165: calibrated visual primitives for /rules/repositories.
// Calm semantic dot statuses, sentence-case severity labels, soft category tabs,
// and an accessible native checkbox anchored to its row.

import { useEffect, useRef } from 'react';
import { cn } from '@/lib/utils';
import type { CategoryCount, RepoRuleStatus, RepoSeverity } from './helpers';

interface StatusMeta {
  dotClass: string;
  textClass: string;
  label: string;
}

const STATUS_META: Record<RepoRuleStatus, StatusMeta> = {
  AVAILABLE: {
    dotClass: 'bg-muted-foreground/60',
    textClass: 'text-muted-foreground',
    label: 'Available',
  },
  NEW: {
    dotClass: 'bg-primary',
    textClass: 'text-primary',
    label: 'New',
  },
  IMPORTED: {
    dotClass: 'bg-success',
    textClass: 'text-foreground',
    label: 'Imported',
  },
  UPDATED: {
    dotClass: 'bg-warning',
    textClass: 'text-warning',
    label: 'Updated',
  },
  DRIFT: {
    dotClass: 'bg-destructive',
    textClass: 'text-destructive',
    label: 'Drift',
  },
  DELETED: {
    dotClass: 'bg-muted-foreground/50',
    textClass: 'text-muted-foreground',
    label: 'Deleted',
  },
};

export function StatusChip({
  status,
  mini,
  className,
}: {
  status: RepoRuleStatus;
  mini?: boolean;
  className?: string;
}) {
  const meta = STATUS_META[status];
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 whitespace-nowrap',
        mini ? 'text-[11.5px] leading-4' : 'text-[12.5px] leading-4',
        meta.textClass,
        className,
      )}
    >
      <span
        aria-hidden="true"
        className={cn('w-1.5 h-1.5 rounded-full shrink-0', meta.dotClass)}
      />
      <span>{meta.label}</span>
    </span>
  );
}

const SEVERITY_META: Record<
  RepoSeverity | 'informational' | 'info',
  { label: string; textClass: string }
> = {
  critical: { label: 'Critical', textClass: 'text-destructive' },
  high: { label: 'High', textClass: 'text-warning' },
  medium: { label: 'Medium', textClass: 'text-fg-2' },
  low: { label: 'Low', textClass: 'text-muted-foreground' },
  informational: { label: 'Info', textClass: 'text-muted-foreground' },
  info: { label: 'Info', textClass: 'text-muted-foreground' },
  unknown: { label: 'Info', textClass: 'text-muted-foreground' },
};

export function SeverityDot({
  sev,
  className,
}: {
  sev: RepoSeverity | 'informational' | 'info';
  className?: string;
}) {
  const meta = SEVERITY_META[sev] ?? SEVERITY_META.unknown;
  return (
    <span className={cn('text-[12.5px] leading-4 whitespace-nowrap', meta.textClass, className)}>
      {meta.label}
    </span>
  );
}

export function FilterPills({
  categories,
  activeId,
  onActivate,
}: {
  categories: CategoryCount[];
  activeId: CategoryCount['id'];
  onActivate: (id: CategoryCount['id']) => void;
}) {
  return (
    <div
      role="tablist"
      aria-label="Rule status categories"
      className="flex items-center gap-1 flex-wrap"
    >
      {categories.map((c) => {
        const active = activeId === c.id;
        return (
          <button
            key={c.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onActivate(c.id)}
            className={cn(
              'h-8 px-2.5 rounded-md text-[13px] transition-colors inline-flex items-center gap-1.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
              active
                ? 'bg-muted font-medium text-foreground'
                : 'text-muted-foreground hover:bg-muted/50 hover:text-foreground',
            )}
          >
            <span>{c.label}</span>
            <span className="font-mono text-[11.5px] tabular-nums text-muted-foreground">
              {c.count.toLocaleString()}
            </span>
          </button>
        );
      })}
    </div>
  );
}

interface ChkProps {
  checked?: boolean;
  indeterminate?: boolean;
  disabled?: boolean;
  onChange?: () => void;
  ariaLabel?: string;
}

export function Chk({ checked, indeterminate, disabled, onChange, ariaLabel }: ChkProps) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = !!indeterminate;
  }, [indeterminate]);
  return (
    <label
      className={cn(
        'relative inline-flex items-center justify-center',
        disabled ? 'cursor-not-allowed opacity-50' : 'cursor-pointer',
      )}
    >
      {/* eslint-disable-next-line no-restricted-syntax -- visually hidden (sr-only) native input keeps native keyboard/form semantics; the styled sibling <span> draws the checkbox, incl. indeterminate */}
      <input
        ref={ref}
        type="checkbox"
        checked={checked || false}
        onChange={onChange || (() => {})}
        disabled={disabled}
        aria-label={ariaLabel}
        className="sr-only peer"
      />
      <span
        className={cn(
          'w-[15px] h-[15px] rounded-[3.5px] border flex items-center justify-center transition-colors shrink-0 peer-focus-visible:ring-2 peer-focus-visible:ring-ring peer-focus-visible:ring-offset-1',
          checked || indeterminate
            ? 'bg-primary border-primary text-primary-foreground'
            : 'border-input-border hover:border-foreground/50 bg-background',
        )}
      >
        {indeterminate ? (
          <svg
            viewBox="0 0 14 14"
            className="w-[10px] h-[10px]"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.5"
            strokeLinecap="round"
            aria-hidden="true"
          >
            <path d="M3 7h8" />
          </svg>
        ) : checked ? (
          <svg
            viewBox="0 0 14 14"
            className="w-[10px] h-[10px]"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M3 7.5l3 3 5.5-6" />
          </svg>
        ) : null}
      </span>
    </label>
  );
}
