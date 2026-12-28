// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Right-edge drawer listing the last 50 audit-log entries. Click any row to
 * jump to the related section. Mirrors `design-ref/shadcn/settings-shell.jsx`
 * `AuditDrawer`.
 */

import { useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { ChevronRight } from 'lucide-react';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { cn } from '@/lib/utils';
import { useRecentAuditChanges } from '@/hooks/use-api';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities, type Capabilities } from '@/hooks/use-capabilities';
import { SHELL_READ_PERMISSIONS } from '@/lib/shell-permissions';
import {
  AUTH_DENIED_AUDIT_HREF,
  auditActorLabel,
  isAuthDeniedSummaryEntry,
} from '@/lib/audit-feed';
import { formatUTC } from '@/lib/date-utils';
import type { AuditLogEntry } from '@/lib/api/types';

interface RecentChangesDrawerProps {
  open: boolean;
  onClose: () => void;
}

type Tone = 'good' | 'warn' | 'danger' | 'neutral';

function toneFor(entry: AuditLogEntry): Tone {
  if (entry.success === false) return 'danger';
  const action = (entry.action || '').toLowerCase();
  if (action.includes('delete') || action.includes('revoke') || action.includes('disable')) return 'warn';
  if (action.includes('create') || action.includes('add') || action.includes('grant')) return 'good';
  return 'neutral';
}

interface AuditEntryTarget {
  href: string;
  permissions?: string | string[];
  capability?: keyof Capabilities;
}

/**
 * Map an audit entry's resource_type → settings route + access gate.
 * Conservative: when we don't know, or the viewer lacks permission/capability
 * for the destination, leave the row non-clickable rather than routing to
 * Access Denied.
 */
function targetForEntry(entry: AuditLogEntry): AuditEntryTarget | null {
  if (isAuthDeniedSummaryEntry(entry)) {
    return { href: AUTH_DENIED_AUDIT_HREF, permissions: 'audit:view' };
  }
  const rt = (entry.resource_type || '').toLowerCase();
  switch (rt) {
    case 'user': return { href: '/settings/access-control?tab=users', permissions: 'users:view' };
    case 'group': return { href: '/settings/access-control?tab=groups', permissions: 'groups:view' };
    case 'role': return { href: '/settings/access-control?tab=roles', permissions: 'roles:view' };
    case 'apikey':
    case 'api_key': return { href: '/settings/access-control?tab=api-keys', permissions: 'apikeys:view' };
    case 'session': return { href: '/settings/access-control?tab=sessions', permissions: 'sessions:admin' };
    case 'webhook': return { href: '/settings/notifications', permissions: 'settings:webhooks' };
    case 'oidc':
    case 'oidc_provider':
    case 'sso': return { href: '/settings/oidc', permissions: 'settings:system', capability: 'sso' };
    case 'risk_settings':
    case 'risk': return { href: '/settings/risk', permissions: 'risk:configure', capability: 'risk' };
    case 'prevalence_settings':
    case 'prevalence': return { href: '/settings/prevalence', permissions: 'prevalence:configure' };
    case 'retention':
    case 'storage': return { href: '/settings/storage', permissions: 'settings:retention' };
    case 'search_settings':
    case 'search': return { href: '/settings/search', permissions: 'settings:system' };
    case 'case_settings':
    case 'case': return { href: '/settings/cases', permissions: 'settings:system', capability: 'cases' };
    case 'queue': return { href: '/settings/cases/queues', permissions: 'settings:system', capability: 'cases' };
    case 'enrichment':
    case 'enrichment_agent': return { href: '/marketplace', permissions: 'enrichments:view' };
    case 'audit_log': return { href: '/settings/audit', permissions: 'audit:view' };
    default: return null;
  }
}

function relativeAge(ts: string): string {
  const then = new Date(ts).getTime();
  if (Number.isNaN(then)) return '';
  const diff = Date.now() - then;
  if (diff < 60_000) return `${Math.max(1, Math.round(diff / 1000))}s`;
  if (diff < 3_600_000) return `${Math.round(diff / 60_000)}m`;
  if (diff < 86_400_000) return `${Math.round(diff / 3_600_000)}h`;
  return `${Math.round(diff / 86_400_000)}d`;
}

export function RecentChangesDrawer({ open, onClose }: RecentChangesDrawerProps) {
  const navigate = useNavigate();
  const query = useMemo(() => ({ limit: 50 }), []);
  // Fetch only while open, and only for roles that can read audit (NAN-5325).
  const { hasPermission, hasAnyPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const canReadAudit = hasPermission(SHELL_READ_PERMISSIONS.audit);
  const { data, loading, error } = useRecentAuditChanges(query, { skip: !open || !canReadAudit });
  const entries = data?.logs ?? [];

  const resolveClickableTarget = (entry: AuditLogEntry): string | null => {
    const target = targetForEntry(entry);
    if (!target) return null;
    if (target.capability && !capabilities[target.capability]) return null;
    if (target.permissions) {
      const ok = Array.isArray(target.permissions)
        ? hasAnyPermission(target.permissions)
        : hasPermission(target.permissions);
      if (!ok) return null;
    }
    return target.href;
  };

  return (
    <DetailSheet
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
      size="sm"
      title="Recent configuration changes"
      meta="Last 50"
      metaFont="sans"
      data-testid="recent-changes-drawer"
      bodyClassName="p-0"
      footer={
        <button
          type="button"
          onClick={() => { navigate('/settings/audit'); onClose(); }}
          className="mr-auto flex items-center gap-1 text-[12px] text-muted-foreground hover:text-foreground"
        >
          View full audit log <ChevronRight className="h-3 w-3" strokeWidth={1.5} />
        </button>
      }
    >
          {loading && entries.length === 0 && (
            <div className="px-6 py-6 text-center text-[11.5px] text-muted-foreground">Loading…</div>
          )}
          {error && (
            <div role="alert" className="px-6 py-6 text-center text-[11.5px] text-destructive">
              Couldn't load audit log.{' '}
              {error instanceof Error
                ? error.message
                : typeof error === 'object' && error !== null && 'message' in error
                  ? String((error as { message: unknown }).message)
                  : String(error)}
            </div>
          )}
          {!loading && !error && entries.length === 0 && (
            <div className="px-6 py-6 text-center text-[11.5px] text-muted-foreground">
              No recent changes.
            </div>
          )}
          {entries.map(ev => {
            const isBlockedSummary = isAuthDeniedSummaryEntry(ev);
            const target = resolveClickableTarget(ev);
            const tone = toneFor(ev);
            const detail = ev.message
              || (ev.resource_name ? `${ev.action || 'changed'}: ${ev.resource_name}` : ev.action || '');
            return (
              <button
                key={ev.id}
                disabled={!target}
                onClick={() => { if (target) { navigate(target); onClose(); } }}
                data-testid={isBlockedSummary ? 'drawer-blocked-summary' : undefined}
                className={cn(
                  'w-full text-left px-6 py-2.5 border-b border-border/60 transition-colors',
                  target ? 'hover:bg-card/50 cursor-pointer' : 'cursor-default opacity-90',
                )}
              >
                <div className="flex items-center gap-2">
                  <span className={cn(
                    'w-1.5 h-1.5 rounded-full shrink-0',
                    tone === 'good' && 'bg-success',
                    tone === 'warn' && 'bg-warning',
                    tone === 'danger' && 'bg-destructive',
                    tone === 'neutral' && 'bg-muted-foreground',
                  )} />
                  <span
                    className="font-mono text-[11px] text-muted-foreground/80 tabular-nums shrink-0"
                    title={formatUTC(ev.timestamp)}
                  >
                    {relativeAge(ev.timestamp)}
                  </span>
                  {isBlockedSummary ? (
                    <>
                      <span className="text-[11px] font-medium text-foreground truncate">
                        {detail}
                      </span>
                      <span className="ml-auto text-[11px] text-muted-foreground shrink-0">
                        Audit log
                      </span>
                    </>
                  ) : (
                    <>
                      <span className="font-mono text-[11px] text-foreground/80 truncate">
                        {ev.api_key_name || ev.api_key_id ? auditActorLabel(ev) : ev.user_name || (ev.user_id ? ev.user_id.replace(/^user_/, '').slice(0, 8) : 'system')}
                      </span>
                      <span className="text-[11px] text-muted-foreground shrink-0">
                        {ev.action || ''}
                      </span>
                      {ev.resource_type && (
                        <span className="ml-auto text-[11px] text-foreground shrink-0">
                          {ev.resource_type.replace(/_/g, ' ')}
                        </span>
                      )}
                    </>
                  )}
                </div>
                {!isBlockedSummary && (
                  <div className="text-[11px] text-muted-foreground mt-1 leading-snug truncate">{detail}</div>
                )}
              </button>
            );
          })}
    </DetailSheet>
  );
}
