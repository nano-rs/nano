// SPDX-License-Identifier: AGPL-3.0-or-later

import type { RefObject } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Code, Pencil, Route as RouteIcon, Rss } from 'lucide-react';
import { DeployGatePanel } from '@/components/add-data/DeployGatePanel';
import type { computeDeployGate, GateAction } from '@/components/add-data/deploy-gate';
import { CodeBlock } from '@/components/ui/code-block';
import { MetaRow } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { Term } from '@/components/ui/term';
import { timezoneDisplay } from '@/lib/source-timezones';
import { cn } from '@/lib/utils';
import { GATE_ACTION_LABEL, type SourceConfigWithEvents } from './add-feed-types';

export interface AddFeedReviewStageProps {
  headingRef: RefObject<HTMLHeadingElement | null>;
  transport: 'push' | 'pull';
  gate: ReturnType<typeof computeDeployGate>;
  onGateAction: (action: GateAction) => void;
  feedId: string;
  name: string;
  sourceConfig?: SourceConfigWithEvents;
  namespaceFull: string;
  timezone: string;
  category: string;
  vendor: string;
  product: string;
  description: string;
  vrl: string;
  acceptWarnings: boolean;
  setAcceptWarnings: (v: boolean) => void;
  showConfigDeployNeeded: boolean;
}

export function AddFeedReviewStage({
  headingRef,
  transport,
  gate,
  onGateAction,
  feedId,
  name,
  sourceConfig,
  namespaceFull,
  timezone,
  category,
  vendor,
  product,
  description,
  vrl,
  acceptWarnings,
  setAcceptWarnings,
  showConfigDeployNeeded,
}: AddFeedReviewStageProps) {
  const vrlLineCount = vrl.trim() ? vrl.split('\n').length : 0;

  return (
    <section
      className="w-full px-4 sm:px-6 lg:px-8 pt-5 pb-8"
      data-testid="wizard-step-review"
    >
      <div className="mb-5">
        <MetaRow className="gap-x-3 text-[11.5px] mb-1">
          <span className="font-mono text-muted-foreground">
            metadata.log_source={feedId || 'Not set'}
          </span>
          <span className="text-muted-foreground">
            {transport === 'push' ? 'Push ingest' : `Pull: ${sourceConfig?.name || 'Not set'}`}
          </span>
          <span className="text-muted-foreground tabular-nums">
            {vrlLineCount} {vrlLineCount === 1 ? 'line' : 'lines'} <Term id="vrl">VRL</Term>
          </span>
        </MetaRow>
        <h1
          ref={headingRef}
          tabIndex={-1}
          className="text-[22px] font-semibold tracking-tight leading-[28px] text-foreground focus:outline-none"
        >
          Review &amp; publish
        </h1>
        <p className="mt-1 text-[13px] text-muted-foreground">
          Verify your log source configuration, parser checks, and readiness before publishing.
        </p>
      </div>

      {showConfigDeployNeeded && sourceConfig && (
        <div
          className="mb-5 rounded-md border border-border bg-card px-4 py-3 text-[12px]"
          role="status"
          data-testid="config-deploy-needed"
        >
          <span className="font-medium text-foreground">One more step: </span>
          <span className="text-muted-foreground">
            deploy <span className="font-mono text-foreground/85">{sourceConfig.name}</span> so it starts sending data
            to this source. We added the rule it needs, but did not deploy it for you, since other people may have
            changes waiting on it.{' '}
          </span>
          <Link
            to={`/ingestion/source-configurations/${encodeURIComponent(sourceConfig.id)}`}
            className="text-primary hover:underline"
          >
            Open the source configuration
          </Link>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(360px,38%)] xl:grid-cols-[minmax(0,1fr)_minmax(420px,36%)] gap-5 items-start">
        <div className="min-w-0 space-y-4">
          <ReviewPanel
            title="Log source"
            icon={Rss}
            meta={feedId || 'Not set'}
            metaMono
            rows={[
              { label: 'Name', value: name || 'Not set' },
              { label: 'Route key', value: feedId ? `metadata.log_source=${feedId}` : 'Not set', mono: true },
              { label: 'Namespace', value: namespaceFull, mono: true },
              { label: 'Timezone', value: timezoneDisplay(timezone) },
              { label: 'Category', value: category || 'Not set' },
              { label: 'Vendor', value: vendor || 'Not set' },
              { label: 'Product', value: product || 'Not set' },
            ]}
            description={description}
          />

          {transport === 'pull' && (
            <ReviewPanel
              title="Routing rule"
              icon={RouteIcon}
              meta={`on ${sourceConfig?.name || 'Not set'}`}
              rows={[
                { label: 'Transport', value: sourceConfig?.name || 'Not set' },
                { label: 'Match field', value: 'metadata.log_source', mono: true },
                { label: 'Match type', value: 'exact', mono: true },
                { label: 'Match value', value: feedId || 'Not set', mono: true },
                { label: 'Target', value: feedId || 'Not set', mono: true },
              ]}
            />
          )}

          <ReviewPanel
            title="VRL parser"
            icon={Code}
            meta={`${feedId || 'parser'}.vrl`}
            metaMono
            countLabel={`${vrlLineCount} ${vrlLineCount === 1 ? 'line' : 'lines'}`}
            code={vrl}
          />
        </div>

        <div className="min-w-0 space-y-4">
          <DeployGatePanel
            gate={gate}
            actionLabels={GATE_ACTION_LABEL}
            acknowledged={acceptWarnings}
            setAcknowledged={setAcceptWarnings}
            onAction={onGateAction}
          />

          <div className="rounded-md border border-border bg-card p-4">
            <SectionLabel as="div" className="mb-2.5">
              After publish
            </SectionLabel>
            <ul className="space-y-2 text-[12px] text-muted-foreground">
              <li className="flex items-start gap-2">
                <ArrowRight className="w-3.5 h-3.5 mt-0.5 shrink-0 text-muted-foreground/70" strokeWidth={1.5} />
                <span>
                  {transport === 'push' ? 'New events are parsed within seconds' : 'Routing rule activates within 2s'}
                </span>
              </li>
              <li className="flex items-start gap-2">
                <ArrowRight className="w-3.5 h-3.5 mt-0.5 shrink-0 text-muted-foreground/70" strokeWidth={1.5} />
                <span>
                  First event appears in{' '}
                  <span className="font-mono text-foreground/85 break-all">
                    metadata.log_source={feedId || 'Not set'}
                  </span>
                </span>
              </li>
              <li className="flex items-start gap-2">
                <ArrowRight className="w-3.5 h-3.5 mt-0.5 shrink-0 text-muted-foreground/70" strokeWidth={1.5} />
                <span>Iterate the parser anytime; versions are tracked</span>
              </li>
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
}

interface ReviewFieldRow {
  label: string;
  value: string;
  mono?: boolean;
}

function ReviewPanel({
  title,
  icon: Icon,
  meta,
  metaMono = false,
  countLabel,
  rows,
  code,
  description,
}: {
  title: string;
  icon: typeof Pencil;
  meta?: string;
  metaMono?: boolean;
  countLabel?: string;
  rows?: ReviewFieldRow[];
  code?: string;
  description?: string;
}) {
  return (
    <div className="rounded-md border border-border bg-card overflow-hidden">
      <div className="px-4 py-2.5 border-b border-border bg-card/40 flex items-center gap-2">
        <Icon className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} />
        <SectionLabel as="div">{title}</SectionLabel>
        {meta && (
          <span className={cn('text-[11.5px] text-muted-foreground truncate', metaMono && 'font-mono')}>
            {meta}
          </span>
        )}
        <div className="flex-1" />
        {countLabel && (
          <span className="text-[11.5px] text-muted-foreground tabular-nums shrink-0">
            {countLabel}
          </span>
        )}
      </div>
      <div className="px-4 py-3.5">
        {rows && (
          <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2.5 text-[12px]">
            {rows.map((row) => (
              <div key={row.label} className="flex items-baseline justify-between gap-3 border-b border-border/50 pb-1.5 min-w-0">
                <dt className="text-muted-foreground shrink-0">{row.label}</dt>
                <dd
                  className={cn(
                    'text-foreground truncate text-right',
                    row.mono && 'font-mono text-[11.5px]',
                    row.value === 'Not set' && 'text-muted-foreground/60',
                  )}
                  title={row.value}
                >
                  {row.value}
                </dd>
              </div>
            ))}
          </dl>
        )}
        {description && (
          <p className="mt-3 pt-2.5 border-t border-border/50 text-[12px] text-muted-foreground leading-relaxed">
            {description}
          </p>
        )}
        {code !== undefined && (
          code.trim() ? (
            <CodeBlock
              language="vrl"
              code={code}
              copyable
              wrap={false}
              maxHeightClassName="max-h-[420px]"
              preClassName="text-[12px] leading-[1.6] bg-background scrollbar-thin"
            />
          ) : (
            <div className="text-[12px] text-muted-foreground">No VRL parser configured yet.</div>
          )
        )}
      </div>
    </div>
  );
}
