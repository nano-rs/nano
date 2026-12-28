// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-526: small visual primitives for the Parser Repositories page.

import { useEffect, useRef } from 'react';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { cn } from '@/lib/utils';
import type { RepoParserStatus, RepoTransport } from './helpers';

// ------------------------------------------------------------------
// Status, category and transport: plain text, tone only for exceptions
// ------------------------------------------------------------------

const STATUS_META: Record<RepoParserStatus, { tone: StatusTone; label: string }> = {
  AVAILABLE: { tone: 'neutral', label: 'Available' },
  UPDATED: { tone: 'warning', label: 'Updated' },
  IMPORTED: { tone: 'success', label: 'Imported' },
  DRIFT: { tone: 'danger', label: 'Drift' },
  DELETED: { tone: 'neutral', label: 'Deleted' },
};

export function StatusChip({ status }: { status: RepoParserStatus }) {
  const m = STATUS_META[status];
  return (
    <StatusText tone={m.tone} className="text-[11.5px]">
      {m.label}
    </StatusText>
  );
}

export function CategoryChip({ cat }: { cat: string | null | undefined }) {
  if (!cat) return null;
  return <span className="text-[11.5px] capitalize text-muted-foreground">{cat}</span>;
}

const TRANSPORT_LABEL: Record<RepoTransport, string> = {
  http: 'HTTP',
  vector: 'Vector',
  s3: 'S3',
  pubsub: 'Pub/Sub',
  syslog: 'Syslog',
  kafka: 'Kafka',
  splunk_hec: 'Splunk HEC',
};

export function TransportChip({ t }: { t: RepoTransport | null | undefined }) {
  if (!t) return null;
  return <span className="text-[11.5px] text-muted-foreground">{TRANSPORT_LABEL[t] ?? String(t)}</span>;
}

// ------------------------------------------------------------------
// Checkbox
// ------------------------------------------------------------------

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
          'w-[14px] h-[14px] rounded-[3px] border flex items-center justify-center transition-colors shrink-0',
          checked || indeterminate
            ? 'bg-primary border-primary'
            : 'border-muted-foreground/50 hover:border-foreground/70 bg-card',
        )}
      >
        {indeterminate ? (
          <svg
            viewBox="0 0 14 14"
            className="w-[10px] h-[10px]"
            fill="none"
            stroke="var(--color-brand-ink)"
            strokeWidth="2.5"
            strokeLinecap="round"
          >
            <path d="M3 7h8" />
          </svg>
        ) : checked ? (
          <svg
            viewBox="0 0 14 14"
            className="w-[10px] h-[10px]"
            fill="none"
            stroke="var(--color-brand-ink)"
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M3 7.5l3 3 5.5-6" />
          </svg>
        ) : null}
      </span>
    </label>
  );
}
