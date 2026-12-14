// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Unassigned Alerts Component
 *
 * New alerts nobody owns yet, severity first, for SOC triage. Each row opens
 * the alert; "View all" opens the new-alert queue.
 */

import { useState, useEffect, useCallback } from 'react';
import { Link } from 'react-router-dom';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Bell, AlertTriangle, CircleAlert } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { api, Alert } from '@/lib/api';
import { cn } from '@/lib/utils';

const SEVERITY_STYLE: Record<string, { label: string; color: string }> = {
  critical: { label: 'crit', color: 'text-destructive' },
  high: { label: 'high', color: 'text-accent-orange' },
  medium: { label: 'med', color: 'text-accent-yellow' },
  low: { label: 'low', color: 'text-accent-blue' },
  informational: { label: 'info', color: 'text-muted-foreground' },
};

/** How many new alerts to scan for unassigned ones (severity-first). */
const SCAN_LIMIT = 100;
const SHOWN = 8;

function formatCompactTime(date: Date): string {
  const diffMs = Date.now() - date.getTime();
  const diffMins = Math.max(0, Math.floor(diffMs / 60000));
  const diffHours = Math.floor(diffMs / 3600000);
  const diffDays = Math.floor(diffMs / 86400000);
  if (diffMins < 60) return `${diffMins}m`;
  if (diffHours < 24) return `${diffHours}h`;
  if (diffDays < 30) return `${diffDays}d`;
  return `${Math.floor(diffDays / 30)}mo`;
}

/** `1 event`, `2 events`. */
function eventCountLabel(n: number): string {
  return `${n.toLocaleString()} ${n === 1 ? 'event' : 'events'}`;
}

export function UnassignedAlerts() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchAlerts = useCallback(async () => {
    try {
      // New alerts, severity first (server-sorted). NAN-1541: the security
      // triage widget shows detections and risk notables, no monitors.
      const result = await api.listAlerts({
        status: 'new',
        limit: SCAN_LIMIT,
        kinds: ['detection', 'risk_notable'],
        sort: 'severity',
      });
      setAlerts(result.filter((a) => !a.assigned_to));
      setError(null);
    } catch (err) {
      console.error('Failed to fetch alerts:', err);
      setError(err instanceof Error ? err.message : 'Unknown error');
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 30000); // Refresh every 30s for alerts
    return () => clearInterval(interval);
  }, [fetchAlerts]);

  return (
    <Card className="bg-card border border-border rounded-md h-full">
      <CardHeader className="pb-1 pt-4 px-4">
        <div className="flex items-center justify-between">
          <CardTitle className="text-foreground flex items-center gap-2 text-[13px] font-medium">
            <Bell className="w-4 h-4 text-accent-yellow" strokeWidth={1.5} />
            Unassigned Alerts
          </CardTitle>
          {alerts.length > 0 && (
            <Badge variant="secondary" className="font-mono text-[10px] px-1.5 py-0 h-5 tabular-nums">
              {alerts.length >= SCAN_LIMIT ? `${SCAN_LIMIT}+` : alerts.length}
            </Badge>
          )}
        </div>
      </CardHeader>
      <CardContent className="px-2 pb-2">
        {isLoading ? (
          <div className="flex items-center justify-center py-6">
            <LoadingIcon className="w-4 h-4 text-muted-foreground" />
          </div>
        ) : error && alerts.length === 0 ? (
          <div role="alert" data-testid="unassigned-alerts-error" className="text-center py-6">
            <CircleAlert className="w-5 h-5 text-destructive mx-auto mb-1.5" strokeWidth={1.5} />
            <p className="text-[12px] text-foreground">Could not load alerts</p>
            <p className="text-[10.5px] text-muted-foreground mt-0.5 font-mono">{error}</p>
          </div>
        ) : alerts.length === 0 ? (
          <div className="text-center py-6">
            <Bell className="w-6 h-6 text-muted-foreground mx-auto mb-1.5" strokeWidth={1.5} />
            <p className="text-[12px] text-muted-foreground">No unassigned alerts</p>
            <p className="text-[10.5px] text-muted-foreground mt-0.5">Every new alert has an owner</p>
          </div>
        ) : (
          <div className="space-y-0.5">
            {alerts.slice(0, SHOWN).map((alert) => {
              const sev = SEVERITY_STYLE[alert.severity] || SEVERITY_STYLE.medium;
              const time = formatCompactTime(new Date(alert.created_at));
              const eventCount = alert.matched_event_count ?? alert.matched_events?.length ?? 0;
              return (
                <Link
                  key={alert.id}
                  to={`/alerts/${alert.id}`}
                  data-testid="unassigned-alert-row"
                  className="w-full flex items-center gap-2 px-2 h-7 rounded-sm hover:bg-muted/50 transition-colors group text-left"
                >
                  {alert.severity === 'critical' && (
                    <AlertTriangle className="w-3 h-3 text-destructive shrink-0" strokeWidth={1.5} />
                  )}
                  <span className={cn('font-mono text-[10px] font-medium shrink-0 w-7', sev.color)}>
                    {sev.label}
                  </span>
                  <span className="font-mono text-[11.5px] text-foreground truncate flex-1 group-hover:text-primary">
                    {alert.rule_name || 'Unknown Rule'}
                  </span>
                  <span className="font-mono text-[10px] text-muted-foreground shrink-0 tabular-nums">
                    {eventCountLabel(eventCount)}
                  </span>
                  <span className="font-mono text-[10px] text-muted-foreground w-7 text-right shrink-0 tabular-nums">
                    {time}
                  </span>
                </Link>
              );
            })}
            {alerts.length > SHOWN && (
              <Link
                to="/alerts?status=new"
                className="block text-center text-[10.5px] text-primary hover:underline pt-1"
              >
                +{alerts.length - SHOWN}
                {alerts.length >= SCAN_LIMIT ? '+' : ''} more
              </Link>
            )}
          </div>
        )}
        {!error && alerts.length > 0 && (
          <Link
            to="/alerts?status=new"
            data-testid="unassigned-alerts-view-all"
            className="block text-center text-[10.5px] text-primary hover:underline mt-2 pt-2 border-t border-border/50"
          >
            View all alerts →
          </Link>
        )}
      </CardContent>
    </Card>
  );
}
