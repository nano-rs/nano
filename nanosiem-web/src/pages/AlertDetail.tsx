// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6164 — redesigned Alert Detail page (/alerts/:id).
//
// Event-first headline + breadcrumb, consistent alert severity & inline owner
// assignment, primary case CTA ("Open CASE-#" or enterprise-gated "Add to case"),
// clean 3-column OCSF Facts grid with a single calm neutral Baseline slot,
// closed-by-default sample Events with inline field inspection + Raw JSON toggle,
// inline line-numbered "Why it fired" rule logic, and concise chronological Activity.
// Preserves MonitorAlertHero for observability monitor alerts.

import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  Activity as ActivityIcon,
  AlertTriangle,
  ChevronRight,
  ExternalLink,
  MoreHorizontal,
  Zap,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { usePivtPage } from '@/contexts/pivt-page';
import {
  alertActions,
  alertSummary,
  projectEvent,
  searchPivotAction,
} from './alerts/alertsPivt';
import { fromApiAlert, useAlert, useDetection } from '@/hooks/use-api';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import { useRecordActivity } from '@/hooks/useRecentActivity';
import { useSchemaEntityMap } from '@/hooks/useSchemaEntityMap';
import { useIsOcsfOptional } from '@/hooks/useSchemaFieldMap';
import { useAlertAssignees } from '@/hooks/use-alert-assignees';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import type { BaselineEpisodeSummary, EntityBaselineSummary } from '@/lib/api/baselines';
import { cn } from '@/lib/utils';
import {
  alertAssigneeLabel,
  assigneePickerPlaceholder,
  pickableAssignee,
} from '@/lib/alert-assignee';
import { riskNotableEntity } from '@/lib/risk-notable';
import { matchSearchUrl } from '@/components/matches/search-window';
import { retroMatchOf, retroSearchUrl, type RetroMatch } from '@/components/search/retro/links';

import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { FieldName } from '@/components/ui/field-label';
import { Term } from '@/components/ui/term';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';

import { MonitorAlertHero } from '@/components/alerts/MonitorAlertHero';
import { parseMonitorAlert } from '@/components/alerts/monitorAlert';
import { AlertTriageBar } from '@/components/alerts/AlertTriageBar';
import { AssociateCaseButton } from '@/components/alerts/AssociateCaseButton';
import { RuleLogicBlock } from '@/components/alerts/RuleLogicBlock';
import { lateEventNote, topEntities as rankEntities } from '@/components/alerts/alertHeroModel';
import {
  deriveAlertHeadline,
  extractAlertFacts,
  extractEventSummary,
  flattenEventFields,
  formatAlertOwner,
  severityLabel,
  severityTextClass,
} from '@/components/alerts/alertHeadline';
import { RiskNotableBreakdown } from '@/enterprise/components/risk/RiskNotableBreakdown';
import { copyText } from '@/lib/clipboard';

type Disposition = 'true_positive' | 'false_positive' | 'benign';

export type RuleState = 'loading' | 'ready' | 'deleted' | 'unavailable';

const ACTIVE_BASELINE_STATUSES = new Set(['open', 'triaging', 'annotated', 'escalated']);

const DISPOSITION_LABELS: Record<string, string> = {
  true_positive: 'True positive',
  false_positive: 'False positive',
  benign: 'Benign',
};

function fmtHeaderTimestamp(d: Date, now: Date = new Date()): string {
  const hhmm = `${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')} UTC`;
  const dayKey = d.toISOString().slice(0, 10);
  const todayKey = now.toISOString().slice(0, 10);
  const yesterday = new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  if (dayKey === todayKey) return `Today, ${hhmm}`;
  if (dayKey === yesterday) return `Yesterday, ${hhmm}`;
  return `${dayKey}, ${hhmm}`;
}

function fmtActivityTime(d: Date, referenceDate: Date): string {
  const hhmm = `${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')}`;
  if (d.toISOString().slice(0, 10) === referenceDate.toISOString().slice(0, 10)) {
    return hhmm;
  }
  return `${d.toISOString().slice(0, 10)} ${hhmm}`;
}

function fmtFullUtc(d: Date): string {
  return `${d.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

function statusDisplay(status: string): string {
  if (status === 'new' || status === 'open') return 'New';
  if (status === 'acknowledged') return 'Acknowledged';
  if (status === 'closed') return 'Closed';
  return status;
}

/** Lightweight hook fetching single-entity baseline summary for the calm Baseline facts slot. */
function useAlertBaselineSummary(subject: string | null, enabled: boolean) {
  const [baseline, setBaseline] = useState<EntityBaselineSummary | null>(null);
  const [episodes, setEpisodes] = useState<BaselineEpisodeSummary[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!enabled || !subject) {
      setBaseline(null);
      setEpisodes([]);
      setLoading(false);
      return;
    }
    let cancelled = false;
    const controller = new AbortController();
    setLoading(true);

    const baselineReq =
      typeof api.baselines?.getEntityBaseline === 'function'
        ? api.baselines
            .getEntityBaseline(subject, 6, controller.signal)
            .then((resp) => {
              if (!cancelled) setBaseline(resp);
            })
            .catch(() => {
              if (!cancelled && !controller.signal.aborted) setBaseline(null);
            })
        : Promise.resolve();

    const episodesReq =
      typeof api.baselines?.listEpisodes === 'function'
        ? api.baselines
            .listEpisodes(
              { subject, subject_exact: true, limit: 10, window_hours: 168 },
              controller.signal,
            )
            .then((resp) => {
              if (!cancelled) setEpisodes(resp?.items ?? []);
            })
            .catch(() => {
              if (!cancelled && !controller.signal.aborted) setEpisodes([]);
            })
        : Promise.resolve();

    void Promise.all([baselineReq, episodesReq]).finally(() => {
      if (!cancelled) setLoading(false);
    });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [enabled, subject]);

  return { baseline, episodes, loading };
}

export function AlertDetail() {
  const { capabilities } = useCapabilities();
  const { hasPermission } = useAuth();
  const { toast } = useToast();
  const { id } = useParams();
  const navigate = useNavigate();

  const { data: apiAlert, loading, error, refetch: refetchAlert } = useAlert(id);
  const alert = useMemo(() => (apiAlert ? fromApiAlert(apiAlert) : null), [apiAlert]);

  const monitor = useMemo(() => (apiAlert ? parseMonitorAlert(apiAlert) : null), [apiAlert]);
  const isMonitor = monitor != null;
  const riskNotable = useMemo(() => riskNotableEntity(apiAlert), [apiAlert]);

  const headline = useMemo(() => {
    if (!apiAlert) return null;
    if (monitor) return monitor.title;
    return deriveAlertHeadline(apiAlert);
  }, [apiAlert, monitor]);

  const { data: apiRule, loading: ruleLoading } = useDetection(alert?.ruleId);
  const { resolveEntityType } = useSchemaEntityMap();

  const ruleState: RuleState = !alert?.ruleId
    ? 'deleted'
    : ruleLoading
      ? 'loading'
      : apiRule
        ? 'ready'
        : 'unavailable';
  const ruleQuery = alert?.ruleQuery ?? apiRule?.query ?? null;
  const ruleDataset = apiRule?.dataset ?? null;

  useDocumentTitle(headline ? `Alert: ${headline}` : 'Alert', [alert?.id]);
  useBreadcrumbTitle(headline ?? null);

  const { recordView } = useRecordActivity();

  const matchedEvents = useMemo(
    () => apiAlert?.matched_events ?? [],
    [apiAlert?.matched_events],
  );

  // Linked case metadata (enterprise-gated): use case_id / case_number on the alert
  // and resolve case_number via getCase when absent.
  const [resolvedCase, setResolvedCase] = useState<{ id: string; caseNumber: number } | null>(null);
  const linkedCaseId = capabilities.cases ? (apiAlert?.case_id ?? resolvedCase?.id ?? null) : null;
  const linkedCaseNumber = capabilities.cases
    ? (apiAlert?.case_number ?? (resolvedCase && resolvedCase.id === linkedCaseId ? resolvedCase.caseNumber : null))
    : null;

  useEffect(() => {
    setResolvedCase(null);
  }, [id]);

  const canViewCases = capabilities.cases && hasPermission('cases:view');

  useEffect(() => {
    if (
      !canViewCases ||
      !apiAlert?.case_id ||
      apiAlert.case_number != null
    ) {
      return;
    }
    let cancelled = false;
    api
      .getCase(apiAlert.case_id)
      .then((res) => {
        if (!cancelled && res?.case?.case_number != null) {
          setResolvedCase({ id: res.case.id, caseNumber: res.case.case_number });
        }
      })
      .catch(() => {
        // Non-fatal: button falls back to "Open case".
      });
    return () => {
      cancelled = true;
    };
  }, [apiAlert?.case_id, apiAlert?.case_number, canViewCases]);

  // Primary entity for baseline lookup.
  const primaryBaselineEntity = useMemo(() => {
    if (isMonitor) return null;
    const ranked = rankEntities(matchedEvents, resolveEntityType, 4);
    const preferred =
      ranked.find((e) => e.type === 'user' || e.type === 'host' || e.type === 'role' || e.type === 'service') ??
      ranked[0];
    if (preferred) return (preferred.raw || preferred.label || '').trim() || null;
    if (riskNotable?.entity) return riskNotable.entity.trim() || null;
    return null;
  }, [isMonitor, matchedEvents, resolveEntityType, riskNotable]);

  const baselinesAllowed =
    Boolean(capabilities.continuousBaselines) &&
    hasPermission('prevalence:view') &&
    !isMonitor &&
    Boolean(primaryBaselineEntity);

  const baselineState = useAlertBaselineSummary(primaryBaselineEntity, baselinesAllowed);

  // Triage actions state.
  const canAck = hasPermission('alerts:acknowledge');
  const canClose = hasPermission('alerts:close');
  const canAssign = hasPermission('alerts:assign') || hasPermission('alerts:acknowledge');
  const [actionBusy, setActionBusy] = useState(false);
  const [closeOpen, setCloseOpen] = useState(false);
  const [closeDisposition, setCloseDisposition] = useState<Disposition>('true_positive');
  const [assignOpen, setAssignOpen] = useState(false);
  const [assignTo, setAssignTo] = useState('');
  const assignees = useAlertAssignees(assignOpen);
  const pickedAssignee = pickableAssignee(assignees.users, assignTo);

  // Sample events accordion state (ALL closed by default!).
  const [expandedEvents, setExpandedEvents] = useState<Set<number>>(new Set());
  const [rawJsonEvents, setRawJsonEvents] = useState<Set<number>>(new Set());

  useEffect(() => {
    setExpandedEvents(new Set());
    setRawJsonEvents(new Set());
  }, [alert?.id]);

  // Track recent view once per alert.
  useEffect(() => {
    if (alert && id) {
      recordView('alert', id, headline || 'Alert', {
        rule_name: alert.ruleName,
        severity: alert.severity,
        status: alert.status,
      });
    }
  }, [alert?.id, id, recordView, alert, headline]);

  const handleAcknowledge = useCallback(async () => {
    if (!alert) return;
    setActionBusy(true);
    try {
      await api.acknowledgeAlert(alert.id);
      toast({ title: 'Alert acknowledged' });
      refetchAlert();
    } catch (err) {
      toast({
        title: 'Could not acknowledge alert',
        description: err instanceof Error ? err.message : undefined,
        variant: 'destructive',
      });
    } finally {
      setActionBusy(false);
    }
  }, [alert, refetchAlert, toast]);

  const handleClose = useCallback(async () => {
    if (!alert) return;
    setActionBusy(true);
    setCloseOpen(false);
    try {
      await api.closeAlert(alert.id, { disposition: closeDisposition });
      toast({ title: 'Alert closed' });
      refetchAlert();
    } catch (err) {
      toast({
        title: 'Could not close alert',
        description: err instanceof Error ? err.message : undefined,
        variant: 'destructive',
      });
    } finally {
      setActionBusy(false);
    }
  }, [alert, closeDisposition, refetchAlert, toast]);

  const handleAssign = useCallback(async () => {
    if (!alert || !pickedAssignee) {
      setAssignOpen(false);
      return;
    }
    const target = assignees.users.find((u) => u.id === pickedAssignee);
    const label = target?.display_name ?? 'the analyst';
    setActionBusy(true);
    setAssignOpen(false);
    try {
      await api.assignAlert(alert.id, pickedAssignee);
      toast({ title: `Assigned to ${label}` });
      refetchAlert();
    } catch (err) {
      toast({
        title: 'Could not assign alert',
        description: err instanceof Error ? err.message : undefined,
        variant: 'destructive',
      });
    } finally {
      setActionBusy(false);
    }
  }, [alert, assignees.users, pickedAssignee, refetchAlert, toast]);

  const copyId = useCallback(
    async (label: string, value: string) => {
      if (await copyText(value)) {
        toast({ title: `${label} copied`, description: value });
      } else {
        toast({ title: 'Copy failed', description: 'Clipboard unavailable.', variant: 'destructive' });
      }
    },
    [toast],
  );

  // pivt page context & actions.
  const pivtActions = useMemo(
    () => [
      ...alertActions(
        {
          visible: () => (apiAlert ? [apiAlert] : []),
          fixed: () => apiAlert ?? null,
          onChanged: refetchAlert,
        },
        { triageAllowed: canAck || canClose || isMonitor, status: apiAlert?.status },
      ),
      searchPivotAction(navigate, { dataset: ruleDataset }),
    ],
    [apiAlert, refetchAlert, navigate, canAck, canClose, isMonitor, ruleDataset],
  );

  usePivtPage({
    icon: 'AlertTriangle',
    getContext: () =>
      apiAlert
        ? {
            pageKey: 'alert',
            title: `Alert: ${headline || apiAlert.rule_name || apiAlert.id}`,
            entity: { kind: 'alert', id: apiAlert.id, name: apiAlert.rule_name },
            facts: [
              { label: 'severity', value: apiAlert.severity },
              {
                label: 'status',
                value:
                  apiAlert.status + (apiAlert.disposition ? ` (${apiAlert.disposition})` : ''),
              },
              { label: 'assignee', value: alertAssigneeLabel(apiAlert) ?? 'unassigned' },
              {
                label: 'events',
                value: String(apiAlert.matched_event_count ?? matchedEvents.length),
              },
            ],
            data: {
              alert: alertSummary(apiAlert),
              rule_query: apiAlert.rule_query ?? apiRule?.query ?? null,
              matched_events: matchedEvents
                .slice(0, 2)
                .map((e) => projectEvent(e as Record<string, unknown>)),
            },
          }
        : { pageKey: 'alert', title: 'Alert', facts: [{ label: 'alert', value: id ?? '' }] },
    actions: apiAlert ? pivtActions : [],
    suggestions: apiAlert
      ? ['Why did this alert fire?', 'Is this likely a false positive?']
      : undefined,
  });

  const facts = useMemo(() => extractAlertFacts(matchedEvents, 5), [matchedEvents]);

  if (loading) {
    return (
      <div className="p-12 flex items-center justify-center">
        <LoadingIcon variant="join" className="w-6 h-6 text-muted-foreground" />
      </div>
    );
  }

  if (error || !alert || !apiAlert) {
    return (
      <div className="w-full px-1 sm:px-6 pt-5 pb-6">
        <div className="max-w-[520px] rounded-md border border-destructive/30 bg-destructive/[0.05] p-5 flex flex-col gap-2">
          <div className="flex items-center gap-2 text-destructive">
            <AlertTriangle className="w-4 h-4" strokeWidth={1.5} />
            <span className="text-[13px] font-medium">Alert not found</span>
          </div>
          <p className="text-[12px] text-muted-foreground">
            {error?.message || 'This alert may have been archived or the ID is invalid.'}
          </p>
          <div className="pt-1">
            <Button variant="outline" size="sm" onClick={() => navigate('/alerts')}>
              Back to alerts
            </Button>
          </div>
        </div>
      </div>
    );
  }

  // Observability monitor alerts keep the dedicated MonitorAlertHero surface.
  if (monitor) {
    return (
      <div className="w-full px-1 sm:px-6 pt-5 pb-6 space-y-6">
        <MonitorAlertHero
          alert={{
            id: alert.id,
            severity: alert.severity,
            status: alert.status as 'open' | 'acknowledged' | 'closed',
            disposition: alert.disposition,
            timestamp: alert.timestamp,
            acknowledgedAt: alert.acknowledgedAt,
            acknowledgedBy: alert.acknowledgedBy,
            closedAt: alert.closedAt,
            closedBy: alert.closedBy,
            triageVerdict: alert.triageVerdict,
          }}
          monitor={monitor}
        />
        <div className="flex flex-wrap items-center gap-2">
          <AlertTriageBar
            alertId={alert.id}
            ruleName={monitor.title}
            status={alert.status as 'open' | 'acknowledged' | 'closed'}
            currentAssignee={alert.assignee ?? null}
            onActionComplete={refetchAlert}
            bypassCasesSuppression
          />
          {capabilities.cases && linkedCaseId ? (
            <Button asChild size="sm" className="mt-2 h-7 text-[11.5px]">
              <Link to={`/cases/${linkedCaseId}`}>
                Open {linkedCaseNumber != null ? `CASE-${linkedCaseNumber}` : 'case'}
              </Link>
            </Button>
          ) : (
            <AssociateCaseButton alertId={alert.id} onAssociated={refetchAlert} />
          )}
        </div>
        <MonitorBreachSection events={matchedEvents} />
      </div>
    );
  }

  const owner = formatAlertOwner(apiAlert);
  const openInSearchUrl = ruleQuery
    ? matchSearchUrl(
        ruleQuery,
        { events: matchedEvents, detectedAt: alert.timestamp },
        apiRule?.lookback_minutes,
        ruleDataset,
      )
    : null;
  const caseButtonLabel =
    linkedCaseNumber != null ? `Open CASE-${linkedCaseNumber}` : 'Open case';
  const caseShortLabel = linkedCaseNumber != null ? `CASE-${linkedCaseNumber}` : 'case';
  const lateNote = lateEventNote(matchedEvents);
  const retro = matchedEvents[0] ? retroMatchOf(matchedEvents[0]) : null;
  const entityBaselineUrl = primaryBaselineEntity
    ? `/baselines?tab=baselines&subject=${encodeURIComponent(primaryBaselineEntity)}`
    : '/baselines';

  // Build chronological Activity list.
  const activityEntries: Array<{ key: string; at: Date; sortOrder: number; content: ReactNode }> = [
    {
      key: 'raised',
      at: alert.timestamp,
      sortOrder: 0,
      content: 'Alert raised',
    },
  ];
  if (capabilities.cases && linkedCaseId) {
    activityEntries.push({
      key: 'case',
      at: alert.assignedAt ?? alert.acknowledgedAt ?? alert.timestamp,
      sortOrder: 1,
      content: (
        <>
          Added to{' '}
          <Link to={`/cases/${linkedCaseId}`} className="font-mono text-primary hover:underline">
            {caseShortLabel}
          </Link>
        </>
      ),
    });
  }
  if (alert.assignee) {
    activityEntries.push({
      key: 'assigned',
      at: alert.assignedAt ?? alert.timestamp,
      sortOrder: 2,
      content: alert.assignedBy
        ? `Assigned to ${alert.assignee} by ${alert.assignedBy}`
        : `Assigned to ${alert.assignee}`,
    });
  }
  if (alert.acknowledgedAt) {
    activityEntries.push({
      key: 'acknowledged',
      at: alert.acknowledgedAt,
      sortOrder: 3,
      content: alert.acknowledgedBy
        ? `Acknowledged by ${alert.acknowledgedBy}`
        : 'Acknowledged',
    });
  }
  if (alert.closedAt) {
    const disp = alert.disposition ? ` (${DISPOSITION_LABELS[alert.disposition] ?? alert.disposition})` : '';
    activityEntries.push({
      key: 'closed',
      at: alert.closedAt,
      sortOrder: 4,
      content: alert.closedBy
        ? `Closed by ${alert.closedBy}${disp}`
        : `Closed${disp}`,
    });
  }
  activityEntries.sort((a, b) => {
    const diff = a.at.getTime() - b.at.getTime();
    return diff !== 0 ? diff : a.sortOrder - b.sortOrder;
  });

  // Calm Baseline summary inside the Facts grid.
  const renderBaselineCell = () => {
    if (baselinesAllowed && baselineState.loading && !baselineState.baseline) {
      return <span className="text-[12.5px] text-muted-foreground">Checking baseline...</span>;
    }
    const b = baselineState.baseline;
    const hasBaselineData = Boolean(b && (b.active_days > 0 || b.total_events > 0));
    const activeEpisodes = baselineState.episodes.filter((ep) =>
      ACTIVE_BASELINE_STATUSES.has(ep.status),
    );

    if (baselinesAllowed && hasBaselineData && b) {
      const summaryText =
        activeEpisodes.length > 0
          ? `${activeEpisodes.length} active deviation episode${activeEpisodes.length === 1 ? '' : 's'} across ${b.active_days}d of activity.`
          : `Seen over ${b.active_days}d (${b.total_events.toLocaleString()} events), no active deviation episodes.`;
      return (
        <span className="font-sans text-[12.5px] leading-5 text-muted-foreground">
          {summaryText}{' '}
          <Link to={entityBaselineUrl} className="text-primary hover:underline">
            View baseline
          </Link>
        </span>
      );
    }

    return (
      <span className="font-sans text-[12.5px] leading-5 text-muted-foreground">
        None yet for this entity, so we can&apos;t say if it&apos;s unusual.
        {baselinesAllowed && (
          <>
            {' '}
            <Link to={entityBaselineUrl} className="text-primary hover:underline">
              View baseline
            </Link>
          </>
        )}
      </span>
    );
  };

  const toggleEventExpanded = (index: number) => {
    setExpandedEvents((prev) => {
      const next = new Set(prev);
      if (next.has(index)) next.delete(index);
      else next.add(index);
      return next;
    });
  };

  const toggleEventRawJson = (index: number) => {
    setRawJsonEvents((prev) => {
      const next = new Set(prev);
      if (next.has(index)) next.delete(index);
      else next.add(index);
      return next;
    });
  };

  return (
    <div className="w-full px-1 sm:px-6 pt-5 pb-6">
      {/* Header + Actions */}
      <div className="flex flex-wrap items-start gap-3 sm:gap-5">
        <h1 className="flex-1 min-w-[240px] text-[20px] leading-[26px] font-semibold tracking-tight text-foreground break-words">
          {headline}
        </h1>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {openInSearchUrl && (
            <Button variant="outline" asChild className="h-8 px-3 text-[13px]">
              <Link to={openInSearchUrl} data-testid="alert-open-in-search">
                Open in search
              </Link>
            </Button>
          )}

          {apiAlert.status === 'new' && canAck && (
            <Button
              variant="outline"
              onClick={() => void handleAcknowledge()}
              disabled={actionBusy}
              className="h-8 px-3 text-[13px]"
            >
              Acknowledge
            </Button>
          )}

          {apiAlert.status !== 'closed' && canClose && (
            <Button
              variant="outline"
              onClick={() => setCloseOpen(true)}
              disabled={actionBusy}
              className="h-8 px-3 text-[13px]"
            >
              Close alert
            </Button>
          )}

          {apiAlert.status === 'closed' && canClose && (
            <Button
              variant="outline"
              disabled
              title="Reopening closed alerts is not supported yet"
              className="h-8 px-3 text-[13px]"
            >
              Reopen
            </Button>
          )}

          {capabilities.cases && linkedCaseId ? (
            <Button asChild className="h-8 px-3 text-[13px]">
              <Link to={`/cases/${linkedCaseId}`} data-testid="open-linked-case">
                {caseButtonLabel}
              </Link>
            </Button>
          ) : (
            <AssociateCaseButton
              alertId={alert.id}
              variant="default"
              label="Add to case"
              onAssociated={(caseInfo) => {
                if (caseInfo) setResolvedCase(caseInfo);
                refetchAlert();
              }}
            />
          )}

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="outline"
                size="icon"
                aria-label="More actions"
                className="h-8 w-8"
              >
                <MoreHorizontal className="h-4 w-4" strokeWidth={1.5} />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem
                density="compact"
                onSelect={() => void copyId('Alert ID', alert.id)}
              >
                Copy alert ID
              </DropdownMenuItem>
              {alert.ruleId && (
                <DropdownMenuItem
                  density="compact"
                  onSelect={() => void copyId('Rule ID', alert.ruleId!)}
                >
                  Copy rule ID
                </DropdownMenuItem>
              )}
              {canAssign && apiAlert.status !== 'closed' && (
                <DropdownMenuItem
                  density="compact"
                  onSelect={() => {
                    setAssignTo(apiAlert.assigned_to ?? '');
                    setAssignOpen(true);
                  }}
                >
                  Assign owner
                </DropdownMenuItem>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Meta Row: consistent alert.severity, status, owner (inline picker), timestamp */}
      <div
        data-testid="alert-meta-row"
        className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px]"
      >
        <span data-testid="alert-severity" className={severityTextClass(apiAlert.severity)}>
          {severityLabel(apiAlert.severity)}
        </span>
        <span data-testid="alert-status" className="text-foreground">
          {statusDisplay(apiAlert.status)}
        </span>
        {canAssign && apiAlert.status !== 'closed' ? (
          <button
            type="button"
            data-testid="alert-owner-trigger"
            onClick={() => {
              setAssignTo(apiAlert.assigned_to ?? '');
              setAssignOpen(true);
            }}
            className={cn(
              'hover:text-primary transition-colors underline-offset-4 hover:underline',
              owner.isAssigned ? 'text-foreground' : 'text-muted-foreground',
            )}
          >
            {owner.detailLabel}
          </button>
        ) : (
          <span
            data-testid="alert-owner"
            className={owner.isAssigned ? 'text-foreground' : 'text-muted-foreground'}
          >
            {owner.detailLabel}
          </span>
        )}
        <span
          title={fmtFullUtc(alert.timestamp)}
          className="text-muted-foreground tabular-nums"
        >
          {fmtHeaderTimestamp(alert.timestamp)}
        </span>
      </div>

      {lateNote && (
        <p data-testid="alert-late-event" className="mt-2 text-[12.5px] text-muted-foreground">
          {lateNote}
        </p>
      )}

      {/* Facts First (3-column clean key/value grid + calm Baseline slot) */}
      <section aria-label="Facts" data-testid="alert-facts-grid" className="mt-6 border-t border-border">
        <dl className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-x-10">
          {facts.map((fact) => (
            <div
              key={`${fact.label}:${fact.field ?? fact.value}`}
              className="flex gap-3 py-2.5 border-b border-border/60 min-w-0"
            >
              <dt className="w-[88px] shrink-0 text-[12px] text-muted-foreground">
                {fact.label}
              </dt>
              <dd className="min-w-0 flex-1 font-mono text-[12.5px] leading-5 text-foreground break-words whitespace-pre-line">
                {fact.value}
              </dd>
            </div>
          ))}

          {/* Single calm Baseline slot */}
          <div
            data-testid="alert-baseline-slot"
            className="flex gap-3 py-2.5 border-b border-border/60 min-w-0"
          >
            <dt className="w-[88px] shrink-0 text-[12px] text-muted-foreground">
              Baseline
            </dt>
            <dd className="min-w-0 flex-1">{renderBaselineCell()}</dd>
          </div>
        </dl>
      </section>

      {/* Enterprise Risk Notable score breakdown when applicable */}
      {capabilities.risk && riskNotable && (
        <div className="mt-5">
          <RiskNotableBreakdown
            entity={riskNotable.entity}
            entityType={riskNotable.entity_type}
            at={alert.timestamp.toISOString()}
          />
        </div>
      )}

      {/* Events Section (closed by default) */}
      <section className="mt-7">
        <div className="border-b border-border pb-2 flex flex-wrap items-baseline gap-3">
          <h2 className="text-[13.5px] font-semibold text-foreground">Events</h2>
          <span data-testid="alert-events-summary" className="text-[12px] text-muted-foreground">
            {matchedEvents.length > 0
              ? `${alert.matchedEventCount.toLocaleString()} matched, ${matchedEvents.length.toLocaleString()} kept as a sample`
              : `${alert.matchedEventCount.toLocaleString()} matched`}
          </span>
        </div>

        {retro && (
          <div className="mt-2.5">
            <RetroMatchStrip match={retro} />
          </div>
        )}

        {matchedEvents.length === 0 ? (
          <p className="py-4 text-[12.5px] text-muted-foreground">
            No sample events were kept for this alert.
          </p>
        ) : (
          <div>
            {matchedEvents.map((ev, idx) => {
              const isOpen = expandedEvents.has(idx);
              const showRaw = rawJsonEvents.has(idx);
              const summary = extractEventSummary(ev, alert.timestamp);
              const flatFields = isOpen ? flattenEventFields(ev) : [];

              return (
                <div
                  key={idx}
                  data-testid="alert-event-row"
                  className="border-b border-border/60"
                >
                  <button
                    type="button"
                    aria-expanded={isOpen}
                    onClick={() => toggleEventExpanded(idx)}
                    className="w-full min-h-[44px] py-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-left hover:bg-muted/30 transition-colors"
                  >
                    <ChevronRight
                      aria-hidden="true"
                      strokeWidth={1.5}
                      className={cn(
                        'h-3.5 w-3.5 shrink-0 text-muted-foreground transition-transform',
                        isOpen && 'rotate-90',
                      )}
                    />
                    <span className="font-mono text-[12px] tabular-nums text-muted-foreground">
                      {summary.time}
                    </span>
                    <span className="font-mono text-[12px] text-foreground">
                      {summary.action}
                    </span>
                    {summary.context && (
                      <span className="text-[12.5px] text-muted-foreground">
                        {summary.context}
                      </span>
                    )}
                  </button>

                  {isOpen && (
                    <div
                      data-testid="alert-event-expanded"
                      className="pb-4 pl-6 pt-1 space-y-1 font-mono text-[12px] leading-[22px]"
                    >
                      {flatFields.map(([key, val]) => (
                        <div key={key} className="flex gap-4 min-w-0">
                          <span className="w-[168px] shrink-0 text-muted-foreground truncate" title={key}>
                            {key}
                          </span>
                          <span className="min-w-0 flex-1 text-foreground break-words">
                            {val}
                          </span>
                        </div>
                      ))}

                      <div className="pt-1.5 font-sans">
                        <button
                          type="button"
                          onClick={() => toggleEventRawJson(idx)}
                          className="text-[12.5px] text-primary hover:underline"
                        >
                          {showRaw ? 'Hide raw JSON' : 'Raw JSON'}
                        </button>
                      </div>

                      {showRaw && (
                        <pre
                          data-testid="alert-event-raw-json"
                          className="mt-2 rounded-md border border-border bg-card p-3 overflow-x-auto font-mono text-[11.5px] leading-5 text-foreground"
                        >
                          {JSON.stringify(ev, null, 2)}
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Why it fired */}
      {(alert.ruleId || ruleQuery) && (
        <section className="mt-7" data-testid="alert-why-it-fired">
          <div className="border-b border-border pb-2 flex flex-wrap items-baseline gap-3">
            <h2 className="text-[13.5px] font-semibold text-foreground">Why it fired</h2>
            {alert.ruleId ? (
              <Link
                to={`/rules/${alert.ruleId}/matches`}
                className="text-[12.5px] text-primary hover:underline"
              >
                {apiRule?.name || alert.ruleName}
              </Link>
            ) : (
              <span className="text-[12.5px] text-muted-foreground">{alert.ruleName}</span>
            )}
          </div>

          <div className="pt-3">
            {ruleQuery ? (
              <RuleLogicBlock code={ruleQuery} />
            ) : ruleState === 'loading' ? (
              <p className="text-[12.5px] text-muted-foreground">Loading rule logic...</p>
            ) : (
              <p className="text-[12.5px] text-muted-foreground">
                The source rule is no longer available.
              </p>
            )}
          </div>
        </section>
      )}

      {/* Activity */}
      <section className="mt-7" data-testid="alert-activity">
        <div className="border-b border-border pb-2">
          <h2 className="text-[13.5px] font-semibold text-foreground">Activity</h2>
        </div>
        <ol className="pt-2.5 space-y-0.5">
          {activityEntries.map((entry) => (
            <li
              key={entry.key}
              className="flex items-baseline gap-5 leading-6 text-[12.5px]"
            >
              <span
                title={fmtFullUtc(entry.at)}
                className="font-mono text-[12px] tabular-nums text-muted-foreground shrink-0"
              >
                {fmtActivityTime(entry.at, alert.timestamp)}
              </span>
              <span className="text-muted-foreground">{entry.content}</span>
            </li>
          ))}
        </ol>
      </section>

      {/* Close Alert Dialog */}
      <Dialog open={closeOpen} onOpenChange={setCloseOpen}>
        <DialogContent className="sm:max-w-[420px]">
          <DialogHeader>
            <DialogTitle className="text-[14px]">Close alert</DialogTitle>
            <DialogDescription className="text-[12px]">
              Pick a disposition. The alert lifecycle records who closed it and how.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="detail-close-disposition" className="text-[12px]">
              <Term id="disposition">Disposition</Term>
            </Label>
            <Select
              value={closeDisposition}
              onValueChange={(v) => setCloseDisposition(v as Disposition)}
            >
              <SelectTrigger id="detail-close-disposition" className="h-8 text-[12px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="true_positive">True positive</SelectItem>
                <SelectItem value="false_positive">False positive</SelectItem>
                <SelectItem value="benign">Benign</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setCloseOpen(false)}>
              Cancel
            </Button>
            <Button size="sm" onClick={() => void handleClose()} disabled={actionBusy}>
              Close alert
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Inline Owner Assign Dialog */}
      <Dialog open={assignOpen} onOpenChange={setAssignOpen}>
        <DialogContent className="sm:max-w-[400px]">
          <DialogHeader>
            <DialogTitle className="text-[14px]">Assign owner</DialogTitle>
            <DialogDescription className="text-[12px]">
              Pick the analyst who owns this alert.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="detail-assign-to" className="text-[12px]">
              Owner
            </Label>
            <Select
              value={pickedAssignee}
              onValueChange={setAssignTo}
              disabled={assignees.loading || assignees.users.length === 0}
            >
              <SelectTrigger id="detail-assign-to" className="h-8 text-[12px]">
                <SelectValue
                  placeholder={assigneePickerPlaceholder({
                    loading: assignees.loading,
                    error: assignees.error != null,
                    count: assignees.users.length,
                  })}
                />
              </SelectTrigger>
              <SelectContent>
                {assignees.users.map((u) => (
                  <SelectItem key={u.id} value={u.id}>
                    {u.display_name}
                    <span className="ml-2 font-mono text-[11px] text-muted-foreground">
                      {u.username}
                    </span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {assignees.error && (
              <div
                role="alert"
                data-testid="assign-users-error"
                className="flex items-center gap-2 text-[11.5px] text-destructive"
              >
                <span>Could not load users: {assignees.error}</span>
                <button
                  type="button"
                  onClick={assignees.retry}
                  className="underline underline-offset-2 hover:text-foreground"
                >
                  Retry
                </button>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setAssignOpen(false)}>
              Cancel
            </Button>
            <Button
              size="sm"
              onClick={() => void handleAssign()}
              disabled={actionBusy || !pickedAssignee}
            >
              Assign
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function RetroMatchStrip({ match }: { match: RetroMatch }) {
  return (
    <div
      className="rounded-md border border-border bg-card h-8 px-3 flex items-center gap-2 text-[12px]"
      data-testid="retro-match-strip"
    >
      <span className="font-mono text-[11px] px-1 rounded border border-border text-muted-foreground">
        retro
      </span>
      <span className="font-mono text-foreground truncate">{match.indicator}</span>
      {match.feed && (
        <span className="font-mono text-[11px] text-muted-foreground truncate">{match.feed}</span>
      )}
      <span className="flex-1" />
      <Link
        to={retroSearchUrl(match.indicator, {
          firstSeen: match.firstSeen,
          lastSeen: match.lastSeen,
        })}
        className="text-[12px] text-primary hover:underline inline-flex items-center gap-1"
      >
        Open in retro view
        <ExternalLink className="w-3 h-3" strokeWidth={1.5} />
      </Link>
    </div>
  );
}

function fmtBreachValue(v: unknown): string {
  if (v == null) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return JSON.stringify(v);
}

function MonitorBreachSection({ events }: { events: Record<string, unknown>[] }) {
  const isOcsf = useIsOcsfOptional();
  if (events.length === 0) {
    return (
      <div className="rounded-md border border-border bg-card p-8 text-center">
        <Zap className="w-8 h-8 mx-auto text-muted-foreground/50 mb-2" strokeWidth={1.5} />
        <p className="text-[13px] text-muted-foreground">No breach payload available.</p>
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-4">
      {events.map((payload, i) => (
        <div key={i} className="rounded-md border border-border bg-card overflow-hidden">
          <div className="px-3.5 py-2.5 border-b border-border flex items-center gap-2">
            <ActivityIcon className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
            <span className="text-[12px] font-medium text-foreground">
              Breach payload{events.length > 1 ? ` ${i + 1}` : ''}
            </span>
          </div>
          <div className="p-3.5 grid grid-cols-1 md:grid-cols-2 gap-x-10 font-mono text-[12px]">
            {Object.entries(payload).map(([k, v]) => (
              <div
                key={k}
                className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-0.5 py-1.5 border-b border-border/40 min-w-0"
              >
                <FieldName
                  name={k}
                  isOcsf={isOcsf}
                  className="text-muted-foreground max-w-full"
                  nameClassName="[overflow-wrap:anywhere]"
                />
                <span className="text-foreground text-right flex-1 min-w-[140px] max-w-full [overflow-wrap:anywhere]">
                  {fmtBreachValue(v)}
                </span>
              </div>
            ))}
          </div>
          <details className="border-t border-border">
            <summary className="px-3.5 py-2 cursor-pointer text-[12px] text-muted-foreground hover:text-foreground select-none">
              Raw JSON
            </summary>
            <pre className="px-3.5 pb-3.5 pt-1 overflow-auto font-mono text-[11px] leading-5 text-foreground/90">
              {JSON.stringify(payload, null, 2)}
            </pre>
          </details>
        </div>
      ))}
    </div>
  );
}

export default AlertDetail;
