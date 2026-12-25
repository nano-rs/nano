// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * StatusText & SeverityBadge — calm semantic status and severity indicators.
 *
 * Restraint rules (CLAUDE.md):
 *   - Plain sentence-case text over theme semantic tokens (`--success`,
 *     `--warning`, `--destructive`, `--primary`, `--muted-foreground`).
 *   - Static indicator dots only — never `animate-ping` or decorative pulse.
 *   - No boxed pills for normal/default states.
 *   - SeverityBadge keeps `info` and `low` as plain muted text, `medium` as
 *     subtle text, and applies `--warning` / `--destructive` emphasis only to
 *     `high` and `critical`. Never relies on color alone.
 */

import * as React from 'react';
import { cn } from '@/lib/utils';

export type StatusTone = 'neutral' | 'success' | 'warning' | 'danger' | 'info';

const TONE_TEXT: Record<StatusTone, string> = {
  neutral: 'text-muted-foreground',
  success: 'text-success',
  warning: 'text-warning',
  danger: 'text-destructive',
  info: 'text-primary',
};

const TONE_DOT: Record<StatusTone, string> = {
  neutral: 'bg-muted-foreground',
  success: 'bg-success',
  warning: 'bg-warning',
  danger: 'bg-destructive',
  info: 'bg-primary',
};

export interface StatusTextProps extends React.HTMLAttributes<HTMLSpanElement> {
  tone?: StatusTone;
  /** Show a static 6px indicator dot beside the label. Defaults to `true`. */
  dot?: boolean;
  children: React.ReactNode;
}

export function StatusText({
  tone = 'neutral',
  dot = true,
  children,
  className,
  ...props
}: StatusTextProps) {
  return (
    <span
      data-slot="status-text"
      data-tone={tone}
      className={cn(
        'inline-flex items-center gap-1.5 whitespace-nowrap text-[11px] font-medium leading-4',
        TONE_TEXT[tone],
        className,
      )}
      {...props}
    >
      {dot && (
        <span
          aria-hidden="true"
          data-slot="status-dot"
          className={cn('h-1.5 w-1.5 shrink-0 rounded-full', TONE_DOT[tone])}
        />
      )}
      <span>{children}</span>
    </span>
  );
}

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

const SEVERITY_LABEL: Record<SeverityLevel, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

const SEVERITY_BASE_CLS: Record<SeverityLevel, string> = {
  info: 'font-normal text-muted-foreground',
  low: 'font-normal text-muted-foreground',
  medium: 'font-medium text-fg-2',
  high: 'font-medium text-warning',
  critical: 'font-semibold text-destructive',
};

const SEVERITY_PROMINENT_CLS: Partial<Record<SeverityLevel, string>> = {
  high: 'rounded-sm border border-warning/30 bg-warning/10 px-1.5 py-0.5',
  critical: 'rounded-sm border border-destructive/30 bg-destructive/10 px-1.5 py-0.5',
};

function resolveSeverity(raw: string | null | undefined): {
  level: SeverityLevel;
  fallbackLabel: string;
} {
  const key = (raw ?? '').trim().toLowerCase();
  switch (key) {
    case 'critical':
    case 'crit':
      return { level: 'critical', fallbackLabel: SEVERITY_LABEL.critical };
    case 'high':
      return { level: 'high', fallbackLabel: SEVERITY_LABEL.high };
    case 'medium':
    case 'med':
    case 'moderate':
    case 'warn':
    case 'warning':
      return { level: 'medium', fallbackLabel: SEVERITY_LABEL.medium };
    case 'low':
      return { level: 'low', fallbackLabel: SEVERITY_LABEL.low };
    case 'info':
    case 'informational':
    case '':
      return { level: 'info', fallbackLabel: SEVERITY_LABEL.info };
    default: {
      const sentence = key.charAt(0).toUpperCase() + key.slice(1);
      return { level: 'info', fallbackLabel: sentence };
    }
  }
}

export interface SeverityBadgeProps
  extends React.HTMLAttributes<HTMLSpanElement> {
  severity: SeverityLevel | string | null | undefined;
  /** Override the default sentence-case label (e.g. "Informational"). */
  label?: React.ReactNode;
  /**
   * When true, renders a flat 1px tinted border container on `high` and
   * `critical` severities (for detail headers). `info`, `low`, and `medium`
   * always remain unboxed text. Defaults to `false`.
   */
  prominent?: boolean;
}

export function SeverityBadge({
  severity,
  label,
  prominent = false,
  className,
  ...props
}: SeverityBadgeProps) {
  const { level, fallbackLabel } = resolveSeverity(severity);
  const displayLabel = label ?? fallbackLabel;

  const dotClass =
    level === 'critical'
      ? 'bg-destructive'
      : level === 'high'
        ? 'bg-warning'
        : null;

  return (
    <span
      data-slot="severity-badge"
      data-severity={level}
      className={cn(
        'inline-flex items-center gap-1.5 whitespace-nowrap text-[11px] leading-4',
        SEVERITY_BASE_CLS[level],
        prominent && SEVERITY_PROMINENT_CLS[level],
        className,
      )}
      {...props}
    >
      {dotClass && (
        <span
          aria-hidden="true"
          data-slot="severity-dot"
          className={cn('h-1.5 w-1.5 shrink-0 rounded-full', dotClass)}
        />
      )}
      <span>{displayLabel}</span>
    </span>
  );
}
