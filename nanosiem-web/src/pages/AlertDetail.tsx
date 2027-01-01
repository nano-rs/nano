// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6473 — reworked Alert Detail page (/alerts/:id).
//
// Meaningful headline (including hunt-finding context), prominent "Show full
// hunt escalation" CTA alongside "Open CASE-#", inline copyable Alert ID &
// triage/MITRE/source metadata, pixel-aligned 2-column Summary/Facts card with
// per-value copy & search pivots, aligned Baseline context slot, horizontally
// scrollable Events table with cell copy & inline field/JSON inspection,
// copyable "Why it fired" rule logic, and chronological Activity.
// Preserves MonitorAlertHero for observability monitor alerts.

import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  Activity as ActivityIcon,
  AlertTriangle,
  Crosshair,
  ExternalLink,
  MoreHorizontal,
  Search as SearchIcon,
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
import { useIsOcsfOptional, useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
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
import {
  buildFieldFilter,
  buildMultiFieldFilter,
  type SchemaProfileId,
} from '@/lib/schema-fields';
import { matchSearchUrl } from '@/components/matches/search-window';
import { retroMatchOf, retroSearchUrl, type RetroMatch } from '@/components/search/retro/links';
import { buildDeviationSearchUrl, formatEpisodeTitle, formatSurpriseBits } from '@/components/baselines/helpers';

import { Badge } from '@/components/ui/badge';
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
import { AlertEventsTable } from '@/components/alerts/AlertEventsTable';
import { CopyInlineButton } from '@/components/alerts/CopyInlineButton';
import {
  entitySearchQuery,
  eventWindow,
  fmtUtc,
  lateEventNote,
  topEntities as rankEntities,
} from '@/components/alerts/alertHeroModel';
import {
  deriveAlertHeadline,
  extractAlertFacts,
  formatAlertOwner,
  isExactIpLiteral,
  isHuntFindingAlert,
  resolveHuntLeadId,
  severityLabel,
  severityTextClass,
  type AlertFactEntityType,
} from '@/components/alerts/alertHeadline';
import { RiskNotableBreakdown } from '@/enterprise/components/risk/RiskNotableBreakdown';
import { copyText } from '@/lib/clipboard';

type Disposition = 'true_positive' | 'false_positive' | 'benign';

export type RuleState = 'loading' | 'ready' | 'deleted' | 'unavailable';

interface HuntLeadContext {
  id: string;
  huntTitle?: string;
  entityValue?: string;
  entityType?: string;
  mitreTechnique?: string;
  leadClass?: string;
}

interface SummaryFactItem {
  key: string;
  label: string;
  value: string;
  copyValue?: string;
  multiline?: boolean;
  mono?: boolean;
  linkTo?: string;
  searchUrl?: string | null;
}

const ACTIVE_BASELINE_STATUSES = new Set(['open', 'triaging', 'annotated', 'escalated']);
const MAX_INLINE_BASELINE_EPISODES = 3;

const DISPOSITION_LABELS: Record<string, string> = {
  true_positive: 'True positive',
  false_positive: 'False positive',
  benign: 'Benign',
};

const TRIAGE_VERDICT_LABELS: Record<string, { label: string; tone: 'destructive' | 'warning' | 'success' | 'neutral' }> = {
  true_positive: { label: 'True positive', tone: 'destructive' },
  likely_true_positive: { label: 'Likely true positive', tone: 'warning' },
  needs_investigation: { label: 'Needs investigation', tone: 'warning' },
  likely_false_positive: { label: 'Likely false positive', tone: 'neutral' },
  false_positive: { label: 'False positive', tone: 'success' },
  benign: { label: 'Benign', tone: 'success' },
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

function formatTriageConfidence(confidence: number | undefined | null): string | null {
  if (typeof confidence !== 'number' || !Number.isFinite(confidence)) return null;
  const pct = confidence <= 1 ? Math.round(confidence * 100) : Math.round(confidence);
  return `${Math.min(100, Math.max(0, pct))}%`;
}

function formatTriageSummary(verdict: string, confidence?: number | null): {
  text: string;
  tone: 'destructive' | 'warning' | 'success' | 'neutral';
} {
  const meta = TRIAGE_VERDICT_LABELS[verdict.toLowerCase()] ?? {
    label: verdict.replace(/_/g, ' '),
    tone: 'neutral' as const,
  };
  const pct = formatTriageConfidence(confidence);
  return {
    text: pct ? `${meta.label} (${pct})` : meta.label,
    tone: meta.tone,
  };
}

function mapHuntEntityType(
  rawType: string | undefined,
  entityValue: string,
): AlertFactEntityType | undefined {
  switch ((rawType ?? '').trim().toLowerCase()) {
    case 'user':
    case 'account':
    case 'username':
    case 'identity':
      return 'user';
    case 'email':
      return 'email';
    case 'host':
    case 'hostname':
    case 'device':
    case 'asset':
      return 'host';
    case 'ip':
    case 'ipv4':
    case 'ipv6':
    case 'ip_address':
    case 'src_ip':
    case 'dest_ip':
      return 'ip';
    case 'domain':
      return 'domain';
    case 'url':
      return 'url';
    case 'process':
    case 'process_name':
      return 'process';
    case 'file':
    case 'file_path':
      return 'file';
    case 'hash':
    case 'file_hash':
    case 'process_hash':
      return 'hash';
    case 'cloud_account':
    case 'cloud_account_id':
      return 'cloud_account';
    default:
      return isExactIpLiteral(entityValue) ? 'ip' : undefined;
  }
}

function buildFactSearchUrl(
  value: string,
  entityType: AlertFactEntityType | undefined,
  schemaProfile: SchemaProfileId,
  matchedEvents: readonly Record<string, unknown>[],
  detectedAt: Date,
  dataset: string | null,
): string | null {
  if (!entityType) return null;
  const clean = value.trim();
  if (!clean) return null;

  let query: string | null = null;
  if (entityType === 'user' || entityType === 'role' || entityType === 'host' || entityType === 'ip') {
    // Strip trailing :port on IPv4/host:port or [IPv6]:port without truncating bare IPv6 literals.
    const bracketedV6 = /^\[([^\]]+)\]:\d+$/.exec(clean);
    const singleColonPort = /^([^:]+):\d+$/.exec(clean);
    const hostOrIp =
      (entityType === 'ip' || entityType === 'host') && bracketedV6
        ? bracketedV6[1]
        : (entityType === 'ip' || entityType === 'host') && singleColonPort
          ? singleColonPort[1]
          : clean;
    query = entitySearchQuery(
      { id: hostOrIp, label: hostOrIp, raw: hostOrIp, type: entityType },
      schemaProfile,
    );
  } else if (entityType === 'email') {
    query = buildMultiFieldFilter(schemaProfile, ['email', 'user'], clean);
  } else if (entityType === 'process') {
    query = buildFieldFilter(schemaProfile, 'processName', clean);
  } else if (entityType === 'domain') {
    query = buildMultiFieldFilter(schemaProfile, ['dnsQuery', 'domain'], clean);
  } else if (entityType === 'file') {
    query = buildMultiFieldFilter(schemaProfile, ['filePath', 'fileName'], clean);
  } else if (entityType === 'hash') {
    query = buildMultiFieldFilter(schemaProfile, ['fileHash', 'processHash'], clean);
  } else if (entityType === 'url') {
    query = buildFieldFilter(schemaProfile, 'url', clean);
  } else if (entityType === 'cloud_account') {
    query = buildFieldFilter(schemaProfile, 'cloudAccountId', clean);
  }

  if (!query) return null;
  return matchSearchUrl(query, { events: [...matchedEvents], detectedAt }, undefined, dataset);
}

function extractUniqueSources(
  alertSourceTypes: readonly string[] | undefined,
  events: readonly Record<string, unknown>[],
): string[] {
  const seen = new Set<string>();
  const add = (v: unknown) => {
    if (typeof v !== 'string') return;
    const trimmed = v.trim();
    if (!trimmed || trimmed === '-' || trimmed.startsWith('_')) return;
    seen.add(trimmed);
  };
  if (Array.isArray(alertSourceTypes)) {
    for (const s of alertSourceTypes) add(s);
  }
  for (const ev of events) {
    if (!ev || typeof ev !== 'object') continue;
    add(ev['metadata.log_source']);
    const meta = ev.metadata;
    if (meta && typeof meta === 'object' && !Array.isArray(meta)) {
      add((meta as Record<string, unknown>).log_source);
    }
    add(ev.source_type);
  }
  return [...seen];
}

function extractFallbackEntityFromEvents(events: readonly Record<string, unknown>[]): string | null {
  for (const ev of events) {
    if (!ev || typeof ev !== 'object') continue;
    for (const key of ['entity_value', 'entity', '_match_entity', '_hunt_entity'] as const) {
      const val = ev[key];
      if (typeof val === 'string' && val.trim()) return val.trim();
    }
  }
  // Hunt evidence stubs sometimes carry a bare IP address as `message` (e.g. "10.10.1.20").
  for (const ev of events) {
    if (!ev || typeof ev !== 'object') continue;
    const msg = ev.message;
    if (typeof msg === 'string' && isExactIpLiteral(msg)) {
      return msg.trim();
    }
  }
  return null;
}

/** Lightweight hook fetching single-entity baseline summary for the aligned Baseline slot. */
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

interface HuntLeadWireResponse {
  lead?: {
    id?: string;
    hunt_title?: string | null;
    entity_value?: string | null;
    entity_type?: string | null;
    mitre_technique?: string | null;
    class?: string | null;
  } | null;
}

interface HuntLeadClientShape {
  lead?: (id: string) => Promise<HuntLeadWireResponse | null>;
}

/**
 * Best-effort enterprise hunt lead lookup for hunt-finding alerts.
 * Uses a narrow structural type so open-core builds (where `HuntsApi.lead` stubs
 * to 0-arg `Promise<never>`) type-check cleanly while `enabled` stays false.
 */
function useHuntLeadContext(leadId: string | null, enabled: boolean): HuntLeadContext | null {
  const [leadCtx, setLeadCtx] = useState<HuntLeadContext | null>(null);

  useEffect(() => {
    setLeadCtx(null);
    const huntsClient = (api as unknown as { hunts?: HuntLeadClientShape }).hunts;
    if (!enabled || !leadId || typeof huntsClient?.lead !== 'function') {
      return;
    }
    let cancelled = false;
    huntsClient
      .lead(leadId)
      .then((detail) => {
        if (cancelled || !detail?.lead) return;
        const lead = detail.lead;
        setLeadCtx({
          id: lead.id || leadId,
          huntTitle: typeof lead.hunt_title === 'string' && lead.hunt_title.trim() ? lead.hunt_title.trim() : undefined,
          entityValue: typeof lead.entity_value === 'string' && lead.entity_value.trim() ? lead.entity_value.trim() : undefined,
          entityType: typeof lead.entity_type === 'string' && lead.entity_type.trim() ? lead.entity_type.trim() : undefined,
          mitreTechnique:
            typeof lead.mitre_technique === 'string' && lead.mitre_technique.trim()
              ? lead.mitre_technique.trim()
              : undefined,
          leadClass: typeof lead.class === 'string' && lead.class.trim() ? lead.class.trim() : undefined,
        });
      })
      .catch(() => {
        if (!cancelled) setLeadCtx(null);
      });

    return () => {
      cancelled = true;
    };
  }, [enabled, leadId]);

  return leadCtx && leadCtx.id === leadId ? leadCtx : null;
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

  const isHuntFinding = useMemo(() => isHuntFindingAlert(apiAlert), [apiAlert]);
  const huntLeadId = useMemo(() => resolveHuntLeadId(apiAlert), [apiAlert]);
  const canViewHunts = Boolean(capabilities.hunts) && hasPermission('hunts:view');
  const huntLead = useHuntLeadContext(huntLeadId, canViewHunts && !isMonitor && Boolean(huntLeadId));

  const headline = useMemo(() => {
    if (!apiAlert) return null;
    if (monitor) return monitor.title;
    return deriveAlertHeadline({
      ...apiAlert,
      hunt_title: huntLead?.huntTitle,
      entity_value: huntLead?.entityValue,
    });
  }, [apiAlert, monitor, huntLead?.huntTitle, huntLead?.entityValue]);

  const { data: apiRule, loading: ruleLoading } = useDetection(alert?.ruleId);
  const { resolveEntityType } = useSchemaEntityMap();
  const { profile: schemaProfile } = useSchemaFieldMap();

  const ruleState: RuleState = !alert?.ruleId
    ? 'deleted'
    : ruleLoading
      ? 'loading'
      : apiRule
        ? 'ready'
        : 'unavailable';
  const ruleQuery = alert?.ruleQuery ?? apiRule?.query ?? null;
  const ruleDataset = apiRule?.dataset ?? null;

  useDocumentTitle(headline ? `Alert: ${headline}` : 'Alert', [alert?.id, headline]);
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
    if (!canViewCases || !apiAlert?.case_id || apiAlert.case_number != null) {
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

  // Primary entity for baseline lookup (covers standard detections, risk notables,
  // and hunt-finding alerts whose evidence rows may only carry entity_value or stub IPs).
  const primaryBaselineEntity = useMemo(() => {
    if (isMonitor) return null;
    const ranked = rankEntities(matchedEvents, resolveEntityType, 4);
    const preferred =
      ranked.find((e) => e.type === 'user' || e.type === 'host' || e.type === 'role' || e.type === 'service') ??
      ranked[0];
    if (preferred) return (preferred.raw || preferred.label || '').trim() || null;
    if (riskNotable?.entity) return riskNotable.entity.trim() || null;
    if (huntLead?.entityValue) return huntLead.entityValue;
    const topLevelEntity = (apiAlert as { entity_value?: unknown } | null | undefined)?.entity_value;
    if (typeof topLevelEntity === 'string' && topLevelEntity.trim()) return topLevelEntity.trim();
    return extractFallbackEntityFromEvents(matchedEvents);
  }, [apiAlert, huntLead?.entityValue, isMonitor, matchedEvents, resolveEntityType, riskNotable]);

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

  const extractedFacts = useMemo(() => extractAlertFacts(matchedEvents, 8), [matchedEvents]);
  const alertSources = useMemo(
    () => extractUniqueSources(apiAlert?.source_types, matchedEvents),
    [apiAlert?.source_types, matchedEvents],
  );
  const mitreTags = useMemo(() => {
    const seen = new Set<string>();
    const push = (v: unknown) => {
      if (typeof v !== 'string') return;
      const t = v.trim();
      if (t) seen.add(t);
    };
    for (const tech of apiRule?.mitre_techniques ?? []) push(tech);
    for (const tactic of apiRule?.mitre_tactics ?? []) push(tactic);
    if (huntLead?.mitreTechnique) push(huntLead.mitreTechnique);
    return [...seen];
  }, [apiRule?.mitre_techniques, apiRule?.mitre_tactics, huntLead?.mitreTechnique]);

  const summaryFacts = useMemo<SummaryFactItem[]>(() => {
    if (!alert || !apiAlert) return [];
    const items: SummaryFactItem[] = [];
    const seenLabels = new Set<string>();
    const seenValues = new Set<string>();

    const pushItem = (item: SummaryFactItem) => {
      const labelKey = item.label.toLowerCase();
      if (seenLabels.has(labelKey)) return;
      seenLabels.add(labelKey);
      if (item.copyValue) seenValues.add(item.copyValue.toLowerCase());
      items.push(item);
    };

    // 1. Extracted OCSF / telemetry facts first (Account, Role, Host, From, Target, Process, Command, ...).
    for (const fact of extractedFacts) {
      pushItem({
        key: `ev:${fact.label}:${fact.field ?? fact.value}`,
        label: fact.label,
        value: fact.value,
        copyValue: fact.value,
        multiline: fact.multiline,
        mono: true,
        searchUrl: buildFactSearchUrl(
          fact.value,
          fact.entityType,
          schemaProfile,
          matchedEvents,
          alert.timestamp,
          ruleDataset,
        ),
      });
    }

    // 2. Hunt entity if not already covered by an extracted fact.
    if (huntLead?.entityValue && !seenValues.has(huntLead.entityValue.toLowerCase())) {
      const mappedType = mapHuntEntityType(huntLead.entityType, huntLead.entityValue);
      pushItem({
        key: `hunt-entity:${huntLead.entityValue}`,
        label: 'Entity',
        value: huntLead.entityValue,
        copyValue: huntLead.entityValue,
        mono: true,
        searchUrl: buildFactSearchUrl(
          huntLead.entityValue,
          mappedType,
          schemaProfile,
          matchedEvents,
          alert.timestamp,
          ruleDataset,
        ),
      });
    }

    // 3. Origin / Rule context.
    if (isHuntFinding) {
      const originValue = huntLead?.huntTitle || 'Hunt finding';
      pushItem({
        key: 'origin:hunt',
        label: 'Origin',
        value: originValue,
        copyValue: originValue,
        mono: false,
        linkTo: canViewHunts && huntLeadId ? `/hunts/leads/${encodeURIComponent(huntLeadId)}` : undefined,
      });
      if (huntLeadId) {
        pushItem({
          key: `hunt-lead-id:${huntLeadId}`,
          label: 'Finding ID',
          value: huntLeadId,
          copyValue: huntLeadId,
          mono: true,
        });
      }
    } else if (alert.ruleId || apiAlert.rule_name) {
      const ruleDisplay = apiRule?.name || apiAlert.rule_name || alert.ruleName;
      pushItem({
        key: `origin:rule:${alert.ruleId ?? ruleDisplay}`,
        label: 'Rule',
        value: ruleDisplay,
        copyValue: ruleDisplay,
        mono: true,
        linkTo: alert.ruleId ? `/rules/${alert.ruleId}/matches` : undefined,
      });
    }

    // 4. Log sources (kept solely in Facts so it is copyable and never duplicated as header chips).
    if (alertSources.length > 0 && !seenLabels.has('source')) {
      const joined = alertSources.join(', ');
      pushItem({
        key: `sources:${joined}`,
        label: alertSources.length > 1 ? 'Sources' : 'Source',
        value: joined,
        copyValue: joined,
        mono: true,
      });
    }

    // 5. Matched events count & time span.
    const win = eventWindow(matchedEvents);
    const countLabel = `${alert.matchedEventCount.toLocaleString()} ${alert.matchedEventCount === 1 ? 'event' : 'events'}`;
    const spanText = win
      ? win.durationMs > 0
        ? `${countLabel} (${fmtUtc(win.first)} to ${fmtUtc(win.last)})`
        : `${countLabel} (${fmtUtc(win.first)})`
      : countLabel;
    pushItem({
      key: 'meta:matched-events',
      label: 'Matched',
      value: spanText,
      mono: true,
    });

    return items;
  }, [
    alert,
    alertSources,
    apiAlert,
    apiRule?.name,
    canViewHunts,
    extractedFacts,
    huntLead?.entityType,
    huntLead?.entityValue,
    huntLead?.huntTitle,
    huntLeadId,
    isHuntFinding,
    matchedEvents,
    ruleDataset,
    schemaProfile,
  ]);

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
  const deviationsSearchUrl = primaryBaselineEntity
    ? buildDeviationSearchUrl({ primarySubject: primaryBaselineEntity, families: [] })
    : null;
  const triageMeta = apiAlert.triage_verdict
    ? formatTriageSummary(apiAlert.triage_verdict, apiAlert.triage_confidence)
    : null;
  const showRuleSubtitle =
    Boolean(apiAlert.rule_name?.trim()) &&
    apiAlert.rule_name!.trim().toLowerCase() !== (headline ?? '').trim().toLowerCase() &&
    !(isHuntFinding && apiAlert.rule_name!.trim().toLowerCase() === 'hunt finding');

  // Build chronological Activity list.
  const activityEntries: Array<{ key: string; at: Date; sortOrder: number; content: ReactNode }> = [
    {
      key: 'raised',
      at: alert.timestamp,
      sortOrder: 0,
      content:
        isHuntFinding && canViewHunts && huntLeadId ? (
          <>
            Alert raised from{' '}
            <Link
              to={`/hunts/leads/${encodeURIComponent(huntLeadId)}`}
              className="font-mono text-primary hover:underline"
            >
              hunt escalation
            </Link>
          </>
        ) : (
          'Alert raised'
        ),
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

  // Aligned Baseline summary cell inside the Facts card.
  const renderBaselineCell = () => {
    if (baselinesAllowed && baselineState.loading && !baselineState.baseline) {
      return <span>Checking baseline...</span>;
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
        <div className="space-y-2">
          <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
            {primaryBaselineEntity && (
              <span className="inline-flex items-baseline gap-1 font-mono text-[11.5px] text-foreground">
                {primaryBaselineEntity}
                <CopyInlineButton
                  value={primaryBaselineEntity}
                  label="baseline entity"
                  revealClassName="group-hover/baseline:opacity-100 group-focus-within/baseline:opacity-100"
                />
              </span>
            )}
            <span>{summaryText}</span>
            <Link to={entityBaselineUrl} className="text-primary hover:underline">
              View baseline
            </Link>
            {deviationsSearchUrl && (
              <Link
                to={deviationsSearchUrl}
                className="text-muted-foreground hover:text-foreground hover:underline"
              >
                Search deviations
              </Link>
            )}
          </div>

          {activeEpisodes.length > 0 && (
            <div
              data-testid="alert-baseline-episodes"
              className="rounded-sm border border-border/70 bg-background/50 divide-y divide-border/50"
            >
              {activeEpisodes.slice(0, MAX_INLINE_BASELINE_EPISODES).map((ep) => (
                <Link
                  key={ep.id}
                  to={`/baselines?episode=${encodeURIComponent(ep.id)}`}
                  className="flex items-center gap-2.5 px-2.5 py-1.5 text-[11.5px] hover:bg-card/60 transition-colors"
                >
                  <span className="min-w-0 flex-1 truncate text-foreground">
                    {formatEpisodeTitle(ep.title)}
                  </span>
                  {typeof ep.maxSurpriseBits === 'number' && (
                    <span className="shrink-0 font-mono text-[10.5px] tabular-nums text-foreground">
                      {formatSurpriseBits(ep.maxSurpriseBits)}
                    </span>
                  )}
                  {typeof ep.deviationCount === 'number' && (
                    <span className="shrink-0 font-mono text-[10.5px] tabular-nums text-muted-foreground">
                      {ep.deviationCount} sig
                    </span>
                  )}
                </Link>
              ))}
            </div>
          )}
        </div>
      );
    }

    return (
      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
        {primaryBaselineEntity && (
          <span className="inline-flex items-baseline gap-1 font-mono text-[11.5px] text-foreground">
            {primaryBaselineEntity}
            <CopyInlineButton
              value={primaryBaselineEntity}
              label="baseline entity"
              revealClassName="group-hover/baseline:opacity-100 group-focus-within/baseline:opacity-100"
            />
          </span>
        )}
        <span>None yet for this entity, so we can&apos;t say if it&apos;s unusual.</span>
        {baselinesAllowed && (
          <Link to={entityBaselineUrl} className="text-primary hover:underline">
            View baseline
          </Link>
        )}
      </div>
    );
  };

  return (
    <div className="w-full px-1 sm:px-6 pt-5 pb-6">
      {/* Header + Actions */}
      <div className="flex flex-wrap items-start gap-3 sm:gap-5">
        <div className="flex-1 min-w-[240px] space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-[20px] leading-[26px] font-semibold tracking-tight text-foreground break-words">
              {headline}
            </h1>
            {isHuntFinding && (
              <Badge
                variant="outline"
                data-testid="alert-source-badge"
                className="font-mono text-[10.5px] border-primary/35 bg-primary/10 text-primary"
              >
                Hunt finding
              </Badge>
            )}
            {!isHuntFinding && riskNotable && (
              <Badge
                variant="outline"
                data-testid="alert-source-badge"
                className="font-mono text-[10.5px] text-muted-foreground"
              >
                Risk notable
              </Badge>
            )}
          </div>

          {showRuleSubtitle && (
            <div className="text-[11.5px] font-mono text-muted-foreground truncate">
              {alert.ruleId ? (
                <Link to={`/rules/${alert.ruleId}/matches`} className="hover:text-primary hover:underline">
                  {apiAlert.rule_name}
                </Link>
              ) : (
                <span>{apiAlert.rule_name}</span>
              )}
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 max-w-full">
          {canViewHunts && huntLeadId && (
            <Button
              variant={capabilities.cases && linkedCaseId ? 'outline' : 'default'}
              asChild
              className={cn(
                'h-8 px-3 text-[12.5px]',
                capabilities.cases &&
                  linkedCaseId &&
                  'border-primary/40 bg-primary/10 text-primary hover:bg-primary/15 hover:text-primary',
              )}
            >
              <Link
                to={`/hunts/leads/${encodeURIComponent(huntLeadId)}`}
                data-testid="show-hunt-escalation"
              >
                <Crosshair className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                Show full hunt escalation
              </Link>
            </Button>
          )}

          {openInSearchUrl && (
            <Button variant="outline" asChild className="h-8 px-3 text-[12.5px]">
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
              className="h-8 px-3 text-[12.5px]"
            >
              Acknowledge
            </Button>
          )}

          {apiAlert.status !== 'closed' && canClose && (
            <Button
              variant="outline"
              onClick={() => setCloseOpen(true)}
              disabled={actionBusy}
              className="h-8 px-3 text-[12.5px]"
            >
              Close alert
            </Button>
          )}

          {apiAlert.status === 'closed' && canClose && (
            <Button
              variant="outline"
              disabled
              title="Reopening closed alerts is not supported yet"
              className="h-8 px-3 text-[12.5px]"
            >
              Reopen
            </Button>
          )}

          {capabilities.cases && linkedCaseId ? (
            <Button asChild className="h-8 px-3 text-[12.5px]">
              <Link to={`/cases/${linkedCaseId}`} data-testid="open-linked-case">
                {caseButtonLabel}
              </Link>
            </Button>
          ) : (
            <AssociateCaseButton
              alertId={alert.id}
              variant={canViewHunts && huntLeadId ? 'outline' : 'default'}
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
              {huntLeadId && (
                <DropdownMenuItem
                  density="compact"
                  onSelect={() => void copyId('Hunt finding ID', huntLeadId)}
                >
                  Copy hunt finding ID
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

      {/* Meta Row: severity, status, disposition, AI triage, owner, timestamp, copyable Alert ID */}
      <div
        data-testid="alert-meta-row"
        className="mt-2.5 flex flex-wrap items-center gap-x-3.5 gap-y-1.5 text-[12px]"
      >
        <span data-testid="alert-severity" className={severityTextClass(apiAlert.severity)}>
          {severityLabel(apiAlert.severity)}
        </span>

        <span data-testid="alert-status" className="text-foreground">
          {statusDisplay(apiAlert.status)}
        </span>

        {alert.disposition && (
          <Badge
            variant="secondary"
            data-testid="alert-disposition"
            className="text-[11px] font-normal"
          >
            {DISPOSITION_LABELS[alert.disposition] ?? alert.disposition}
          </Badge>
        )}

        {triageMeta && (
          <Badge
            variant={
              triageMeta.tone === 'destructive'
                ? 'destructive'
                : triageMeta.tone === 'warning'
                  ? 'warning'
                  : triageMeta.tone === 'success'
                    ? 'success'
                    : 'outline'
            }
            data-testid="alert-triage-verdict"
            className="text-[11px]"
          >
            AI: {triageMeta.text}
          </Badge>
        )}

        {canAssign && apiAlert.status !== 'closed' ? (
          <Button
            type="button"
            variant="link"
            size="inline"
            data-testid="alert-owner-trigger"
            onClick={() => {
              setAssignTo(apiAlert.assigned_to ?? '');
              setAssignOpen(true);
            }}
            className={cn(
              'text-[12px] hover:text-primary',
              owner.isAssigned ? 'text-foreground' : 'text-muted-foreground',
            )}
          >
            {owner.detailLabel}
          </Button>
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
          className="font-mono text-[11.5px] text-muted-foreground tabular-nums"
        >
          {fmtHeaderTimestamp(alert.timestamp)}
        </span>

        <span
          data-testid="alert-id-chip"
          className="inline-flex items-center gap-1 rounded border border-border/80 bg-card/60 pl-2 pr-0.5 py-0.5 font-mono text-[10.5px] text-muted-foreground"
        >
          <span className="select-text text-foreground/85">{alert.id}</span>
          <CopyInlineButton
            value={alert.id}
            label="Alert ID"
            alwaysVisible
            data-testid="copy-alert-id-inline"
          />
        </span>
      </div>

      {/* MITRE ATT&CK tags when present (kept solely here, not duplicated in Facts) */}
      {mitreTags.length > 0 && (
        <div
          data-testid="alert-tags-row"
          className="mt-2 flex flex-wrap items-center gap-1.5"
        >
          {mitreTags.map((tag) => (
            <Badge
              key={`mitre:${tag}`}
              variant="secondary"
              className="font-mono text-[10.5px]"
            >
              {tag}
            </Badge>
          ))}
        </div>
      )}

      {lateNote && (
        <p data-testid="alert-late-event" className="mt-2 text-[12px] text-muted-foreground">
          {lateNote}
        </p>
      )}

      {/* Structured Summary / Facts Card + Pixel-Aligned Baseline Row */}
      <section
        aria-label="Alert facts"
        data-testid="alert-facts-grid"
        className="mt-5 rounded-md border border-border bg-card/40 overflow-hidden"
      >
        <dl className="grid grid-cols-1 lg:grid-cols-2">
          {summaryFacts.map((fact, idx) => {
            const isTrailingOdd =
              summaryFacts.length % 2 === 1 && idx === summaryFacts.length - 1;
            return (
              <div
                key={fact.key}
                className={cn(
                  'group/fact grid grid-cols-[108px_minmax(0,1fr)] items-baseline gap-x-4 px-3.5 py-2 border-b border-border/60 min-w-0',
                  isTrailingOdd
                    ? 'lg:col-span-2'
                    : 'lg:odd:border-r lg:odd:border-border/60',
                )}
              >
              <dt
                className="text-[11.5px] leading-5 font-medium text-muted-foreground truncate"
                title={fact.label}
              >
                {fact.label}
              </dt>
              <dd className="min-w-0 flex items-baseline justify-between gap-2 text-[12px] leading-5 text-foreground">
                <span
                  className={cn(
                    'min-w-0 flex-1 break-words select-text',
                    fact.mono && 'font-mono text-[12px]',
                    fact.multiline && 'whitespace-pre-line',
                  )}
                >
                  {fact.linkTo ? (
                    <Link to={fact.linkTo} className="text-primary hover:underline">
                      {fact.value}
                    </Link>
                  ) : (
                    fact.value
                  )}
                </span>

                {(fact.copyValue || fact.searchUrl) && (
                  <span className="inline-flex shrink-0 items-center gap-0.5 self-start">
                    {fact.searchUrl && (
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        asChild
                        className="min-h-6 min-w-6 h-6 w-6 rounded-sm text-muted-foreground hover:text-primary opacity-0 group-hover/fact:opacity-100 group-focus-within/fact:opacity-100 focus-visible:opacity-100 [@media(hover:none)]:opacity-100 transition-opacity"
                      >
                        <Link
                          to={fact.searchUrl}
                          aria-label={`Search ${fact.label} in logs`}
                          title={`Search ${fact.label} in logs`}
                        >
                          <SearchIcon className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                        </Link>
                      </Button>
                    )}
                    {fact.copyValue && (
                      <CopyInlineButton
                        value={fact.copyValue}
                        label={fact.label}
                        revealClassName="group-hover/fact:opacity-100 group-focus-within/fact:opacity-100"
                      />
                    )}
                  </span>
                )}
              </dd>
            </div>
            );
          })}

          {/* Full-width Baseline row aligned to identical 108px label grid & leading-5 baseline */}
          <div
            data-testid="alert-baseline-slot"
            className="group/baseline lg:col-span-2 grid grid-cols-[108px_minmax(0,1fr)] items-baseline gap-x-4 px-3.5 py-2.5 min-w-0 bg-background/25"
          >
            <dt className="text-[11.5px] leading-5 font-medium text-muted-foreground">
              Baseline
            </dt>
            <dd className="min-w-0 text-[12px] leading-5 text-muted-foreground">
              {renderBaselineCell()}
            </dd>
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

      {/* Horizontally Scrollable Events Table + Copy Buttons + Inline Field/JSON Inspector */}
      <AlertEventsTable
        key={alert.id}
        events={matchedEvents}
        matchedEventCount={alert.matchedEventCount}
        fallbackDate={alert.timestamp}
        retroBanner={retro ? <RetroMatchStrip match={retro} /> : undefined}
      />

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
              <RuleLogicBlock code={ruleQuery} copyable />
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
                <Button
                  type="button"
                  variant="link"
                  size="inline"
                  onClick={assignees.retry}
                  className="text-destructive hover:text-foreground underline underline-offset-2"
                >
                  Retry
                </Button>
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
