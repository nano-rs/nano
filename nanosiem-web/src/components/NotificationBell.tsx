// SPDX-License-Identifier: AGPL-3.0-or-later

import { useState, useCallback } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { formatDistanceToNow } from 'date-fns';
import { toast } from 'sonner';
import {
  Activity,
  Bell,
  BookOpen,
  CheckCheck,
  MessageSquare,
  UserPlus,
  AlertTriangle,
  Info,
  ServerCrash,
  Database,
  Share2,
  CircleCheck,
  Clock,
  Search,
  XCircle,
  RefreshCw,
  FileText,
  ShieldAlert,
  HardDrive,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  canViewNotifications,
  notificationCountQueryOptions,
  notificationListQueryOptions,
} from '@/components/notification-query-policy';
import { SETTINGS_LANDING_PERMISSIONS } from '@/components/layout/settings/sections';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities, type Capabilities } from '@/hooks/use-capabilities';
import { formatUTC } from '@/lib/date-utils';
import { cn } from '@/lib/utils';
import { api, Notification, NotificationType } from '@/lib/api';

export const NOTIFICATION_ICONS: Record<NotificationType, typeof Bell> = {
  case_mention: MessageSquare,
  case_assigned: UserPlus,
  case_status_change: AlertTriangle,
  case_shared: Share2,
  case_escalated: ShieldAlert,
  alert_assigned: AlertTriangle,
  ai_provider_down: ServerCrash,
  data_feed_stale: Database,
  disk_pressure_warning: HardDrive,
  disk_pressure_partition_dropped: HardDrive,
  search_access_removed: Info,
  case_access_removed: Info,
  system: Info,
  tuning_triggered: PivtIcon,
  tuning_validation_complete: CircleCheck,
  tuning_staging_deployed: Clock,
  tuning_promoted: CircleCheck,
  tuning_reverted: AlertTriangle,
  search_completed: Search,
  search_failed: XCircle,
  stuck_query_detected: Clock,
  baseline_episode_escalated: Activity,
  notebook_mention: BookOpen,
  // NAN-1793: a scheduled report finished — link points at the /reports list.
  report_ready: FileText,
  model_deprecated: RefreshCw,
  // NAN-3230: internal-domain suffixes changed (detection-blinding lever).
  internal_domains_changed: ShieldAlert,
};

// Tone bucket per notification kind. Drives the icon-tile colour so the
// row's purpose reads at a glance without leaning on the title text.
type Tone = 'attention' | 'warn' | 'danger' | 'good' | 'neutral';
export const NOTIFICATION_TONE: Partial<Record<NotificationType, Tone>> = {
  case_status_change: 'warn',
  case_escalated: 'danger',
  alert_assigned: 'danger',
  ai_provider_down: 'danger',
  data_feed_stale: 'warn',
  disk_pressure_warning: 'warn',
  disk_pressure_partition_dropped: 'danger',
  tuning_validation_complete: 'good',
  tuning_promoted: 'good',
  tuning_reverted: 'warn',
  search_completed: 'good',
  search_failed: 'danger',
  stuck_query_detected: 'warn',
  baseline_episode_escalated: 'danger',
  search_access_removed: 'warn',
  case_access_removed: 'warn',
  report_ready: 'good',
  model_deprecated: 'warn',
  internal_domains_changed: 'warn',
};

const TONE_TILE: Record<Tone, string> = {
  attention: 'bg-primary/15 text-primary',
  warn: 'bg-warning/15 text-warning',
  danger: 'bg-destructive/15 text-destructive',
  good: 'bg-success/15 text-success',
  neutral: 'bg-foreground/8 text-muted-foreground',
};

const AUTO_UPDATE_GOOD_KINDS = new Set([
  'proposal_auto_promoted_clean',
  'proposal_auto_promoted_beneficial',
  'proposal_pivt_auto_migrated',
  'proposal_promoted_after_review',
  'etch_quarantine_auto_forged',
  'content_channel_auto_synced',
  'agent_detection_created',
]);

const AUTO_UPDATE_WARN_KINDS = new Set([
  'proposal_auto_promoted_with_impact',
  'proposal_pending_review',
  'proposal_rejected',
  'proposal_rolled_back',
  'proposal_rollback_incomplete',
  'agent_detection_auto_paused',
]);

/**
 * Resolve the icon and visual tone for a notification row, giving `system`
 * auto-update events (Etch auto-heal/forge, content-channel rule/parser syncs,
 * autonomous hunt detections) dedicated refresh/warning styling via `metadata.kind`.
 */
export function resolveNotificationVisual(
  notification: Pick<Notification, 'notification_type' | 'metadata'>,
): { Icon: typeof Bell; tone: Tone } {
  if (notification.notification_type === 'system') {
    const kind =
      typeof notification.metadata?.kind === 'string' ? notification.metadata.kind : '';
    if (AUTO_UPDATE_GOOD_KINDS.has(kind)) {
      return { Icon: RefreshCw, tone: 'good' };
    }
    if (AUTO_UPDATE_WARN_KINDS.has(kind)) {
      return { Icon: AlertTriangle, tone: 'warn' };
    }
  }
  return {
    Icon: NOTIFICATION_ICONS[notification.notification_type] || Bell,
    tone: NOTIFICATION_TONE[notification.notification_type] ?? 'attention',
  };
}

interface LinkGate {
  prefix: string;
  permissions?: string | readonly string[];
  capability?: keyof Capabilities;
}

// Ordered most-specific prefix first so sub-routes match before parents.
const NOTIFICATION_LINK_GATES: LinkGate[] = [
  { prefix: '/rules/tuning', permissions: 'detections:view', capability: 'aiTuning' },
  { prefix: '/rules/ioc-lists', permissions: 'enrichments:view', capability: 'iocLists' },
  { prefix: '/rules/lookup-tables', permissions: 'lookup:view' },
  { prefix: '/rules/repositories', permissions: 'rule_repositories:view' },
  { prefix: '/rules', permissions: 'detections:view' },
  { prefix: '/settings/storage', permissions: 'settings:retention' },
  { prefix: '/settings/ai', permissions: ['settings:ai', 'settings:ai_providers', 'settings:agent_models'], capability: 'melod' },
  { prefix: '/settings/notifications', permissions: 'settings:webhooks' },
  { prefix: '/settings/webhooks', permissions: 'settings:webhooks' },
  { prefix: '/settings/access-control', permissions: ['users:view', 'groups:view', 'roles:view', 'apikeys:view', 'sessions:admin'] },
  { prefix: '/settings/audit', permissions: 'audit:view' },
  { prefix: '/settings/cases', permissions: 'settings:system', capability: 'cases' },
  { prefix: '/settings/soar', permissions: ['settings:system', 'soar:view'], capability: 'soar' },
  { prefix: '/settings/hunts', permissions: 'hunts:view', capability: 'hunts' },
  { prefix: '/settings/risk', permissions: 'risk:configure', capability: 'risk' },
  { prefix: '/settings/prevalence', permissions: 'prevalence:configure' },
  { prefix: '/settings/source-scopes', permissions: 'source_scopes:view' },
  { prefix: '/settings/compliance', permissions: 'compliance:export', capability: 'complianceExport' },
  { prefix: '/settings/gdpr', permissions: 'gdpr:anonymize' },
  { prefix: '/settings/search', permissions: 'settings:system' },
  { prefix: '/settings/etch', permissions: ['settings:view', 'settings:system', 'parsers:view'] },
  { prefix: '/settings/user' },
  { prefix: '/settings', permissions: SETTINGS_LANDING_PERMISSIONS },
  { prefix: '/inbox', permissions: 'cases:view', capability: 'cases' },
  { prefix: '/cases', permissions: 'cases:view', capability: 'cases' },
  { prefix: '/alerts', permissions: 'alerts:view' },
  { prefix: '/search', permissions: 'search:view' },
  { prefix: '/reports', permissions: 'search:view' },
  { prefix: '/dashboards', permissions: 'dashboards:view' },
  { prefix: '/observability', permissions: 'search:execute' },
  { prefix: '/trace', permissions: 'search:execute' },
  { prefix: '/notebooks', permissions: 'notebooks:view', capability: 'notebooks' },
  { prefix: '/hunts', permissions: 'hunts:view', capability: 'hunts' },
  { prefix: '/playbooks', permissions: 'soar:view', capability: 'soar' },
  { prefix: '/automation/playbooks', permissions: 'soar:view', capability: 'soar' },
  { prefix: '/automation/settings', permissions: ['settings:system', 'soar:view'], capability: 'soar' },
  { prefix: '/automation', permissions: 'soar:view', capability: 'soar' },
  { prefix: '/risk', permissions: 'risk:view', capability: 'risk' },
  { prefix: '/baselines', permissions: 'prevalence:view' },
  { prefix: '/prevalence', permissions: 'prevalence:view' },
  { prefix: '/platform/health', permissions: 'settings:system' },
  { prefix: '/ingestion/log-sources/repositories', permissions: 'parsers:view' },
  { prefix: '/ingestion/pipelines', permissions: 'log_sources:view' },
  { prefix: '/ingestion/log-sources', permissions: ['log_sources:view', 'source_configs:view', 'credentials:view', 'parsers:view'] },
  { prefix: '/marketplace', permissions: 'enrichments:view' },
  { prefix: '/enrichments', permissions: 'enrichments:view' },
];

const ETCH_REVISIONS_NOTIFICATION_KINDS = new Set([
  'etch_quarantine_auto_forged',
  'proposal_auto_promoted_clean',
  'proposal_auto_promoted_beneficial',
]);

/**
 * Resolve the target link for a notification, retroactively upgrading legacy
 * Etch notifications stored in PostgreSQL with `link === '/settings/etch'`
 * using structured `notification.metadata` (`NAN-6185`).
 */
export function resolveNotificationLink(
  notification: Pick<Notification, 'link' | 'metadata'>,
): string | null {
  const rawLink = notification.link?.trim() || null;
  const meta = notification.metadata;
  if (rawLink === '/settings/etch' && meta && typeof meta === 'object') {
    const kind = typeof meta.kind === 'string' ? meta.kind : '';
    const parserName =
      typeof meta.parser_name === 'string' ? meta.parser_name.trim() : '';
    const rawRev = meta.revision;
    const rev =
      typeof rawRev === 'number' && Number.isInteger(rawRev) && rawRev > 0
        ? rawRev
        : null;

    if (ETCH_REVISIONS_NOTIFICATION_KINDS.has(kind) && parserName) {
      const qs = new URLSearchParams({ etch_parser: parserName });
      if (rev !== null) qs.set('revision', String(rev));
      return `/ingestion/log-sources?${qs.toString()}`;
    }

    const proposalId =
      typeof meta.proposal_id === 'string' ? meta.proposal_id.trim() : '';
    if (proposalId) {
      return `/settings/etch?proposal=${encodeURIComponent(proposalId)}`;
    }
  }
  return rawLink;
}

/**
 * Validate a notification link before navigating:
 * 1. Must be an internal relative path (starts with `/` and not `//`, no scheme).
 * 2. Viewer must hold the target surface's capability and permission(s) so
 *    revoked or open-core users aren't dumped onto Access Denied or a stub.
 */
export function resolveSafeNotificationLink(
  link: string | null | undefined,
  hasPermission: (p: string) => boolean,
  hasAnyPermission: (ps: string[]) => boolean,
  capabilities: Partial<Capabilities> | null | undefined,
): string | null {
  if (!link) return null;
  const trimmed = link.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('\\') || /[\r\n]/.test(trimmed)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed, 'https://nano.local');
  } catch {
    return null;
  }
  if (parsed.origin !== 'https://nano.local') return null;
  const pathname = parsed.pathname;
  const gate = NOTIFICATION_LINK_GATES.find(
    (g) => pathname === g.prefix || pathname.startsWith(`${g.prefix}/`),
  );
  if (gate) {
    if (gate.capability && !capabilities?.[gate.capability]) return null;
    if (gate.permissions) {
      const ok = Array.isArray(gate.permissions)
        ? hasAnyPermission([...gate.permissions])
        : hasPermission(gate.permissions as string);
      if (!ok) return null;
    }
  }
  return `${pathname}${parsed.search}${parsed.hash}`;
}

export function NotificationBell() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { hasPermission, hasAnyPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const [open, setOpen] = useState(false);
  const canView = canViewNotifications(hasPermission);

  const { data: countData } = useQuery(
    notificationCountQueryOptions(canView, () => api.getUnreadNotificationCount()),
  );

  const {
    data: notificationsData,
    isLoading,
    isError,
    error,
    refetch,
    isFetching,
  } = useQuery(
    notificationListQueryOptions(canView && open, () => api.getNotifications(20)),
  );

  const markReadMutation = useMutation({
    mutationFn: (id: string) => api.markNotificationRead(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notifications'] });
      queryClient.invalidateQueries({ queryKey: ['notifications-count'] });
    },
    onError: () => {
      toast.error('Failed to mark notification as read');
    },
  });

  const markAllReadMutation = useMutation({
    mutationFn: () => api.markAllNotificationsRead(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notifications'] });
      queryClient.invalidateQueries({ queryKey: ['notifications-count'] });
    },
    onError: () => {
      toast.error('Failed to mark all notifications as read');
    },
  });

  const handleNotificationClick = useCallback(
    (notification: Notification) => {
      if (!notification.read_at) {
        markReadMutation.mutate(notification.id);
      }
      const safeLink = resolveSafeNotificationLink(
        resolveNotificationLink(notification),
        hasPermission,
        hasAnyPermission,
        capabilities,
      );
      if (safeLink) {
        setOpen(false);
        navigate(safeLink);
      }
    },
    [markReadMutation, navigate, hasPermission, hasAnyPermission, capabilities],
  );

  const unreadCount = countData?.count ?? 0;
  const notifications = notificationsData?.notifications ?? [];

  if (!canView) {
    return null;
  }

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          className={cn(
            'relative w-7 h-7 rounded-md flex items-center justify-center transition-colors',
            'text-muted-foreground hover:text-foreground hover:bg-foreground/5',
            unreadCount > 0 && 'text-foreground',
          )}
          aria-label={
            unreadCount > 0 ? `${unreadCount} unread notifications` : 'Notifications'
          }
          type="button"
          data-testid="notification-bell"
        >
          <Bell className="w-[14px] h-[14px]" />
          {unreadCount > 0 && (
            // NAN-917 F-23: show the count instead of a featureless dot.
            // The popover header already uses this exact treatment.
            <span className="absolute -top-1 -right-1 min-w-[16px] h-[14px] px-[3px] inline-flex items-center justify-center rounded-sm bg-primary text-primary-foreground text-[11px] font-mono tabular-nums leading-none">
              {unreadCount > 99 ? '99+' : unreadCount}
            </span>
          )}
        </button>
      </PopoverTrigger>
      <PopoverContent
        align="end"
        sideOffset={8}
        className="w-[360px] max-w-[calc(100vw-1rem)] p-0 rounded-md border-border"
      >
        {/* Header */}
        <div className="px-3 py-2.5 border-b border-border flex items-center gap-2">
          <div className="flex flex-col min-w-0">
            <span className="text-[12.5px] font-medium text-foreground leading-tight">
              Notifications
              {unreadCount > 0 && (
                <span className="ml-1.5 inline-flex items-center justify-center min-w-[18px] h-[16px] px-1 rounded-sm bg-primary/15 text-primary text-[11px] font-mono tabular-nums">
                  {unreadCount > 99 ? '99+' : unreadCount}
                </span>
              )}
            </span>
          </div>
          <span className="flex-1" />
          {unreadCount > 0 && (
            <button
              type="button"
              className="h-7 px-2 inline-flex items-center gap-1.5 rounded-md text-[11.5px] text-muted-foreground hover:text-foreground hover:bg-foreground/5 transition-colors disabled:opacity-50"
              onClick={() => markAllReadMutation.mutate()}
              disabled={markAllReadMutation.isPending}
            >
              {markAllReadMutation.isPending ? (
                <LoadingIcon variant="join" className="w-3 h-3" />
              ) : (
                <CheckCheck className="w-3 h-3" />
              )}
              Mark all read
            </button>
          )}
        </div>

        {/* Body */}
        <ScrollArea className="h-[320px]">
          {isLoading ? (
            <div className="flex items-center justify-center py-12">
              <LoadingIcon variant="join" className="w-4 h-4 text-muted-foreground" />
            </div>
          ) : isError ? (
            <div role="alert" className="flex flex-col items-center justify-center py-10 px-4 text-center gap-2">
              <AlertTriangle className="w-5 h-5 text-destructive" />
              <p className="text-[12px] font-medium text-foreground">
                Failed to load notifications
              </p>
              <p className="text-[11px] font-mono text-muted-foreground break-words">
                {error instanceof Error ? error.message : 'Unable to reach notification service.'}
              </p>
              <button
                type="button"
                onClick={() => void refetch()}
                disabled={isFetching}
                className="mt-1 h-7 px-2.5 inline-flex items-center gap-1.5 rounded-md border border-border bg-card text-[11.5px] text-foreground hover:bg-foreground/5 transition-colors disabled:opacity-50"
              >
                <RefreshCw className={cn('w-3 h-3', isFetching && 'animate-spin')} />
                Retry
              </button>
            </div>
          ) : notifications.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-12 gap-2">
              <Bell className="w-5 h-5 text-muted-foreground/40" />
              <p className="text-[12px] text-muted-foreground">
                No notifications
              </p>
            </div>
          ) : (
            <div>
              {notifications.map((notification) => {
                const { Icon, tone } = resolveNotificationVisual(notification);
                const isUnread = !notification.read_at;

                return (
                  <button
                    key={notification.id}
                    onClick={() => handleNotificationClick(notification)}
                    className={cn(
                      'w-full text-left px-3 py-2.5 border-b border-border/60 last:border-b-0 transition-colors',
                      'hover:bg-card/50',
                      isUnread && 'bg-primary/[0.04]',
                    )}
                  >
                    <div className="flex gap-2.5">
                      <div
                        className={cn(
                          'shrink-0 w-7 h-7 rounded-md flex items-center justify-center',
                          isUnread ? TONE_TILE[tone] : TONE_TILE.neutral,
                        )}
                      >
                        <Icon className="w-3.5 h-3.5" />
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="flex items-start gap-2">
                          <p
                            className={cn(
                              'text-[12px] leading-snug line-clamp-2 break-words flex-1',
                              isUnread ? 'text-foreground font-medium' : 'text-foreground/80',
                            )}
                          >
                            {notification.title}
                          </p>
                          {isUnread && (
                            <span className="shrink-0 mt-1 w-1.5 h-1.5 rounded-full bg-primary" />
                          )}
                        </div>
                        {notification.message && (
                          <p className="text-[11px] text-muted-foreground line-clamp-2 break-words mt-0.5 leading-snug">
                            {notification.message}
                          </p>
                        )}
                        <p
                          className="text-[11px] font-mono text-muted-foreground/70 mt-1 tabular-nums"
                          title={formatUTC(notification.created_at)}
                        >
                          {formatDistanceToNow(new Date(notification.created_at), {
                            addSuffix: true,
                          })}
                        </p>
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </ScrollArea>
      </PopoverContent>
    </Popover>
  );
}

export default NotificationBell;
