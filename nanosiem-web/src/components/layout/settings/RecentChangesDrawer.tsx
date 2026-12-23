// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Right-edge drawer listing the last 50 audit-log entries. Click any row to
 * jump to the related section. Mirrors `design-ref/shadcn/settings-shell.jsx`
 * `AuditDrawer`.
 */

import { useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { Clock, X, ChevronRight } from 'lucide-react';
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

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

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

  if (!open) return null;

  return (
    <>
      {/* Scrim — sits over the body grid cell only, not the rail */}
      <div className="absolute inset-0 z-40 bg-black/30" onClick={onClose} />

      {/* Drawer */}
      <aside
        className="absolute top-[42px] right-0 bottom-[22px] w-full max-w-[380px] z-50 border-l border-border flex flex-col"
        style={{ background: 'var(--panel)' }}
        aria-label="Recent configuration changes"
      >
        <div className="h-10 px-3 flex items-center gap-2 border-b border-border shrink-0">
          <Clock className="w-[13px] h-[13px] text-muted-foreground" />
          <span className="text-[12px] font-medium text-foreground">Recent configuration changes</span>
          <span className="ml-auto text-[10.5px] text-muted-foreground">last 50</span>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            title="Close"
            className="ml-1 w-5 h-5 rounded flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-foreground/5"
          >
            <X className="w-[12px] h-[12px]" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto scrollbar-thin">
          {loading && entries.length === 0 && (
            <div className="px-3 py-6 text-center text-[11.5px] text-muted-foreground">Loading…</div>
          )}
          {error && (
            <div role="alert" className="px-3 py-6 text-center text-[11.5px] text-destructive">
              Couldn't load audit log.{' '}
              {error instanceof Error
                ? error.message
                : typeof error === 'object' && error !== null && 'message' in error
                  ? String((error as { message: unknown }).message)
                  : String(error)}
            </div>
          )}
          {!loading && !error && entries.length === 0 && (
            <div className="px-3 py-6 text-center text-[11.5px] text-muted-foreground">
              No recent changes.
            </div>
          )}
          {entries.map(ev => {
            const isBlockedSummary = isAuthDeniedSummaryEntry(ev);
            const target = resolveClickableTarget(ev);
            const tone = toneFor(ev);
            const detail = ev.message
              || (ev.resource_name ? `${ev.action || 'changed'} · ${ev.resource_name}` : ev.action || '');
            return (
              <button
                key={ev.id}
                disabled={!target}
                onClick={() => { if (target) { navigate(target); onClose(); } }}
                data-testid={isBlockedSummary ? 'drawer-blocked-summary' : undefined}
                className={cn(
                  'w-full text-left px-3 py-2.5 border-b border-border transition-colors',
                  target ? 'hover:bg-foreground/[0.03] cursor-pointer' : 'cursor-default opacity-90',
                )}
              >
                <div className="flex items-center gap-2">
                  <span className={cn(
                    'w-1.5 h-1.5 rounded-full shrink-0',
                    tone === 'good' && 'bg-emerald-600 dark:bg-emerald-500',
                    tone === 'warn' && 'bg-amber-600 dark:bg-amber-500',
                    tone === 'danger' && 'bg-red-600 dark:bg-red-500',
                    tone === 'neutral' && 'bg-muted-foreground',
                  )} />
                  <span
                    className="font-mono text-[10px] text-muted-foreground/80 tabular-nums shrink-0"
                    title={formatUTC(ev.timestamp)}
                  >
                    {relativeAge(ev.timestamp)}
                  </span>
                  {isBlockedSummary ? (
                    <>
                      <span className="text-[11px] font-medium text-foreground truncate">
                        {detail}
                      </span>
                      <span className="ml-auto text-[10.5px] text-muted-foreground uppercase tracking-wider shrink-0">
                        Audit log
                      </span>
                    </>
                  ) : (
                    <>
                      <span className="font-mono text-[10.5px] text-foreground/80 truncate">
                        {ev.api_key_name || ev.api_key_id ? auditActorLabel(ev) : ev.user_name || (ev.user_id ? ev.user_id.replace(/^user_/, '').slice(0, 8) : 'system')}
                      </span>
                      <span className="text-[10.5px] text-muted-foreground shrink-0">
                        {ev.action || ''}
                      </span>
                      {ev.resource_type && (
                        <span className="ml-auto text-[10.5px] text-foreground uppercase tracking-wider shrink-0">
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
        </div>

        <div className="shrink-0 h-8 px-3 border-t border-border flex items-center">
          <button
            onClick={() => { navigate('/settings/audit'); onClose(); }}
            className="text-[11px] text-muted-foreground hover:text-foreground flex items-center gap-1"
          >
            View full audit log <ChevronRight className="w-[10px] h-[10px]" />
          </button>
        </div>
      </aside>
    </>
  );
}
