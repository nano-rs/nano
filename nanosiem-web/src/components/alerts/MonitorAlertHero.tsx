// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-1547 — alert detail hero for OBSERVABILITY monitor alerts
// (metric_monitor / slo / synthetic). The detection AlertHero is rule-centric
// (latency, entities, MITRE, detection context) and rendered monitor alerts as
// "Unknown Rule" / no value. This hero renders the breach instead, from the
// normalized monitor payload (see monitorAlert.ts). The detection path is left
// untouched — AlertDetail branches on `kind` and picks the right hero.

import type { ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';

import { cn } from '@/lib/utils';
import { SEV_META, normalizeSeverity } from '@/components/matches/helpers';
import {
  MONITOR_KIND_LABEL,
  comparatorSymbol,
  formatMetricValue,
  formatWindow,
  monitorScope,
  type MonitorAlertView,
} from '@/components/alerts/monitorAlert';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { Term } from '@/components/ui/term';
import { EnterpriseTerm } from '@/enterprise/components/glossary/EnterpriseTerm';

interface MonitorHeroAlert {
  id: string;
  severity: string;
  status: 'open' | 'acknowledged' | 'closed';
  disposition?: 'true_positive' | 'false_positive' | 'benign';
  timestamp: Date;
  acknowledgedAt?: Date;
  acknowledgedBy?: string;
  closedAt?: Date;
  closedBy?: string;
  triageVerdict?: string;
}

interface MonitorAlertHeroProps {
  alert: MonitorHeroAlert;
  monitor: MonitorAlertView;
}

const VERDICT_LABEL: Record<string, string> = {
  true_positive: 'True positive',
  likely_true_positive: 'Likely TP',
  false_positive: 'False positive',
  likely_false_positive: 'Likely FP',
  needs_investigation: 'Needs review',
  benign: 'Benign',
};

const VERDICT_TONE: Record<string, string> = {
  true_positive: 'var(--destructive)',
  likely_true_positive: 'var(--destructive)',
  false_positive: 'var(--success)',
  likely_false_positive: 'var(--success)',
  needs_investigation: 'var(--warning)',
  benign: 'var(--muted-foreground)',
};

const DISPOSITION_LABEL: Record<string, string> = {
  true_positive: 'True positive',
  false_positive: 'False positive',
  benign: 'Benign',
};

function fmtTimeShort(d: Date): string {
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function fmtEvaluatedAt(iso?: string): string | null {
  if (!iso) return null;
  const t = new Date(iso);
  if (Number.isNaN(t.getTime())) return null;
  return fmtTimeShort(t);
}

export function MonitorAlertHero({ alert, monitor }: MonitorAlertHeroProps) {
  const navigate = useNavigate();
  const handleBack = () => {
    if (globalThis.window?.history?.length > 1) navigate(-1);
    else navigate('/observability/alerts');
  };

  const sev = SEV_META[normalizeSeverity(alert.severity)];
  const isOpen = alert.status === 'open';
  const isAcked = alert.status === 'acknowledged';
  const isClosed = alert.status === 'closed';
  const statusTone: StatusTone = isOpen ? 'danger' : isAcked ? 'warning' : 'success';
  const statusLabel = isOpen ? 'Open' : isAcked ? 'Acknowledged' : 'Closed';

  const isSynthetic = monitor.kind === 'synthetic';
  const evaluatedAt = fmtEvaluatedAt(monitor.evaluatedAt);

  // The breach subtitle reads as a sentence, e.g.
  // "avg(http.server.active_requests) = 32.24, breached > 20 over 15m".
  const breachSummary = isSynthetic
    ? `Expected HTTP ${monitor.expectedStatus ?? '-'}, observed ${
        monitor.observedStatus && monitor.observedStatus > 0
          ? monitor.observedStatus
          : 'no response'
      }`
    : `${monitorScope(monitor)} = ${formatMetricValue(monitor.value)}, breached ${comparatorSymbol(
        monitor.comparator,
      )} ${formatMetricValue(monitor.threshold)} over ${formatWindow(monitor.windowSecs)}`;

  return (
    <div className="flex flex-col gap-4">
      {/* Title */}
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <button
            type="button"
            onClick={handleBack}
            className="flex h-7 items-center gap-1 rounded px-1.5 text-[11.5px] text-muted-foreground hover:bg-muted/50 hover:text-foreground"
          >
            <ArrowLeft className="h-3 w-3" strokeWidth={1.5} />
            Back
          </button>
          <StatusText tone={statusTone}>{statusLabel}</StatusText>
          <span className="flex items-center gap-1.5 text-[11.5px] text-foreground">
            <span className="h-1.5 w-1.5 rounded-full" style={{ background: sev.color }} />
            {sev.label} severity
          </span>
          <span className="text-[11.5px] text-muted-foreground">{MONITOR_KIND_LABEL[monitor.kind]}</span>
        </div>

        <h1 className="mt-1.5 truncate text-[20px] font-semibold leading-[28px] text-foreground">
          {monitor.title}
        </h1>
        <p className="mt-1 text-[12.5px] leading-[1.55] text-muted-foreground">{breachSummary}</p>

        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11.5px] text-muted-foreground">
          <span>
            Alert <span className="font-mono text-foreground">{alert.id}</span>
          </span>
          {monitor.sourceId && (
            <span>
              Source ID <span className="font-mono text-foreground">{monitor.sourceId}</span>
            </span>
          )}
          <span>
            Triggered <span className="font-mono text-foreground">{fmtTimeShort(alert.timestamp)}</span>
          </span>
        </div>
      </div>

      {/* Breach, triage, scope and evaluation, side by side with no boxes */}
      <div className="grid grid-cols-4 gap-x-8 gap-y-4 border-t border-border pt-4 @max-[1100px]:grid-cols-2 @max-[640px]:grid-cols-1">
        <Block title="Breach">
          {isSynthetic ? (
            <>
              <BreachValue unit="observed">
                {monitor.observedStatus && monitor.observedStatus > 0 ? monitor.observedStatus : 'down'}
              </BreachValue>
              <Fact label="Expected" mono>{monitor.expectedStatus ?? '-'}</Fact>
              {monitor.error && (
                <div className="break-words font-mono text-[11px] leading-snug text-destructive">
                  {monitor.error}
                </div>
              )}
            </>
          ) : (
            <>
              <BreachValue unit={monitor.agg ?? 'value'}>{formatMetricValue(monitor.value)}</BreachValue>
              <Fact label="Threshold" mono>
                {comparatorSymbol(monitor.comparator)} {formatMetricValue(monitor.threshold)}
              </Fact>
            </>
          )}
        </Block>

        <Block title="Triage">
          {alert.triageVerdict && (
            <Fact label={<EnterpriseTerm id="ai-verdict">pivt verdict</EnterpriseTerm>}>
              <span style={{ color: VERDICT_TONE[alert.triageVerdict] ?? 'var(--muted-foreground)' }}>
                {VERDICT_LABEL[alert.triageVerdict] ?? alert.triageVerdict}
              </span>
            </Fact>
          )}
          {alert.acknowledgedAt && (
            <Fact label="Acknowledged" mono>
              {alert.acknowledgedAt.toISOString().slice(0, 19).replace('T', ' ')}
            </Fact>
          )}
          {alert.acknowledgedBy && <Fact label="Acknowledged by">{alert.acknowledgedBy}</Fact>}
          {alert.closedAt && (
            <Fact label="Closed" mono>
              {alert.closedAt.toISOString().slice(0, 19).replace('T', ' ')}
            </Fact>
          )}
          {alert.closedBy && <Fact label="Closed by">{alert.closedBy}</Fact>}
          {isClosed && alert.disposition && (
            <Fact label={<Term id="disposition">Disposition</Term>}>
              {DISPOSITION_LABEL[alert.disposition] ?? alert.disposition}
            </Fact>
          )}
          {!alert.acknowledgedAt && !alert.closedAt && (
            <div className="text-[12px] text-muted-foreground">No triage actions yet.</div>
          )}
        </Block>

        <Block title={isSynthetic ? 'Target' : 'Metric'}>
          {isSynthetic ? (
            <div className="break-words font-mono text-[12px] leading-snug text-foreground">
              {monitor.targetUrl ?? '-'}
            </div>
          ) : (
            <>
              <Fact label="Metric" mono>{monitor.metricName ?? '-'}</Fact>
              <Fact label="Aggregation" mono>{monitor.agg ?? '-'}</Fact>
              {monitor.groupBy && <Fact label="Group by" mono>{monitor.groupBy}</Fact>}
              {monitor.seriesKey && <Fact label="Series" mono>{monitor.seriesKey}</Fact>}
            </>
          )}
        </Block>

        <Block title="Evaluation">
          {!isSynthetic && <Fact label="Window" mono>{formatWindow(monitor.windowSecs)}</Fact>}
          {evaluatedAt && <Fact label="Evaluated" mono>{evaluatedAt}</Fact>}
          {isSynthetic && !evaluatedAt && (
            <div className="text-[12px] text-muted-foreground">No evaluation time recorded.</div>
          )}
        </Block>
      </div>
    </div>
  );
}

function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex min-w-0 flex-col gap-1.5">
      <h2 className="text-[12.5px] font-semibold text-foreground">{title}</h2>
      {children}
    </section>
  );
}

function BreachValue({ unit, children }: { unit: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline gap-1.5">
      <span className="text-[18px] font-semibold leading-[24px] tabular-nums text-destructive">{children}</span>
      <span className="text-[11.5px] text-muted-foreground">{unit}</span>
    </div>
  );
}

function Fact({ label, mono, children }: { label: ReactNode; mono?: boolean; children: ReactNode }) {
  return (
    <div className="flex min-w-0 items-baseline gap-2 text-[12px]">
      <span className="shrink-0 text-muted-foreground">{label}</span>
      <span className={cn('min-w-0 break-words text-foreground', mono && 'font-mono text-[11.5px]')}>{children}</span>
    </div>
  );
}

export default MonitorAlertHero;
