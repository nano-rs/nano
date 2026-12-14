// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Alert Summary Component
 *
 * Alert counts by severity as clickable badges on the dashboard. Each badge
 * opens the alert queue filtered to that severity (`/alerts?severity=…`);
 * the total opens the whole queue. Informational shows only when non-zero.
 */

import { Link } from 'react-router-dom';
import { CircleAlert } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useAlertCounts } from '@/hooks/use-api';
import { cn } from '@/lib/utils';

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

const SEVERITY_CONFIG: Record<Severity, { label: string; text: string; border: string }> = {
  critical: { label: 'Critical', text: 'text-destructive', border: 'border-destructive/40' },
  high: { label: 'High', text: 'text-accent-orange', border: 'border-accent-orange/40' },
  medium: { label: 'Medium', text: 'text-accent-yellow', border: 'border-accent-yellow/40' },
  low: { label: 'Low', text: 'text-accent-blue', border: 'border-accent-blue/40' },
  informational: { label: 'Info', text: 'text-muted-foreground', border: 'border-border' },
};

/** The severities a summary shows: the four triage levels always,
 *  informational only when there is some. */
function summarySeverities(bySeverity: Record<string, number> | undefined): Severity[] {
  const base: Severity[] = ['critical', 'high', 'medium', 'low'];
  return (bySeverity?.informational ?? 0) > 0 ? [...base, 'informational'] : base;
}

const BADGE =
  'relative flex min-w-[70px] flex-col items-center justify-center rounded-md border px-3 py-2 transition-colors hover:bg-[var(--card-2)]';

export function AlertSummary() {
  // NAN-1541: security dashboard summary — detections and risk notables.
  const { data: alertCounts, loading, error } = useAlertCounts(['detection', 'risk_notable']);

  if (loading) {
    return (
      <div className="flex items-center justify-center py-6">
        <LoadingIcon className="w-5 h-5 text-muted-foreground" />
      </div>
    );
  }

  if (error || !alertCounts) {
    return (
      <div className="flex items-center justify-center gap-2 py-6 text-muted-foreground">
        <CircleAlert className="w-4 h-4" strokeWidth={1.5} />
        <span className="text-[12px]">Unable to load alert counts</span>
      </div>
    );
  }

  const total = alertCounts.total || 0;

  return (
    <div className="flex flex-wrap items-center justify-center gap-2">
      {summarySeverities(alertCounts.by_severity).map((severity) => {
        const count = alertCounts.by_severity?.[severity] ?? 0;
        const config = SEVERITY_CONFIG[severity];
        const hasAlerts = count > 0;
        return (
          <Link
            key={severity}
            to={`/alerts?severity=${severity}`}
            data-testid={`alert-summary-${severity}`}
            aria-label={`${count} ${config.label.toLowerCase()} alert${count === 1 ? '' : 's'}`}
            className={cn(BADGE, hasAlerts ? cn('bg-card', config.border) : 'bg-card/50 border-border/50')}
          >
            <span
              className={cn(
                'font-mono text-[18px] font-semibold tabular-nums',
                hasAlerts ? config.text : 'text-muted-foreground',
              )}
            >
              {count.toLocaleString()}
            </span>
            <span className="text-[11px] text-muted-foreground">{config.label}</span>
            {severity === 'critical' && hasAlerts && (
              <span className="absolute -right-1 -top-1 flex h-2.5 w-2.5">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-destructive opacity-75" />
                <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-destructive" />
              </span>
            )}
          </Link>
        );
      })}

      <Link
        to="/alerts"
        data-testid="alert-summary-total"
        className={cn(BADGE, total > 0 ? 'bg-card border-border' : 'bg-card/50 border-border/50')}
      >
        <span
          className={cn(
            'font-mono text-[18px] font-semibold tabular-nums',
            total > 0 ? 'text-foreground' : 'text-muted-foreground',
          )}
        >
          {total.toLocaleString()}
        </span>
        <span className="text-[11px] text-muted-foreground">Total</span>
      </Link>
    </div>
  );
}
