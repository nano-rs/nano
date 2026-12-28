// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Check, ChevronDown, Cloud, Database, Globe, Rss } from 'lucide-react';
import { Button } from '@/components/ui/button';
import type { GateAction } from '@/components/add-data/deploy-gate';
import type { AutosaveStatus } from '@/components/add-data/use-add-feed-autosave';
import { PROTOCOL_LABEL, type DirectProtocol } from '@/lib/add-data-sources';
import { STAGE_LABEL } from '@/lib/add-feed-session';
import type { AddFeedSessionSummary } from '@/lib/api/add-feed-sessions';
import type { MelodEditParserResponse, SourceConfiguration } from '@/lib/api';
import { formatRelativeCompact } from '@/lib/date-utils';
import type { RepairPhase, RepairResult } from '@/lib/parser-repair';
import { cn } from '@/lib/utils';
import { extractRawLogSample } from '@/lib/raw-log-sample';

export type WizardStageId = 'source' | 'connect' | 'parse' | 'review';

export const WIZARD_STAGE_ORDER: readonly WizardStageId[] = ['source', 'connect', 'parse', 'review'];

/** Maps AddFeed's 6 internal linear step ids (1, 6, 5, 2, 3, 4) to the 4 WizardShell stages. */
export function stepToStageId(step: number): WizardStageId {
  if (step === 1 || step === 6) return 'source';
  if (step === 5 || step === 2) return 'connect';
  if (step === 3) return 'parse';
  return 'review';
}

export const NAMESPACE_PREFIXES = [
  { id: 'default', label: 'default', desc: 'no isolation', needsSuffix: false, suffixHint: '' },
  { id: 'aws', label: 'aws:', desc: 'AWS account / VPC', needsSuffix: true, suffixHint: '123456789012:vpc-abc' },
  { id: 'gcp', label: 'gcp:', desc: 'GCP project', needsSuffix: true, suffixHint: 'my-project:default' },
  { id: 'azure', label: 'azure:', desc: 'Azure subscription', needsSuffix: true, suffixHint: 'sub-id:rg-name' },
  { id: 'onprem', label: 'onprem:', desc: 'on-premise environment', needsSuffix: true, suffixHint: 'site-nyc:dc-1' },
] as const;

export type NamespacePrefixId = (typeof NAMESPACE_PREFIXES)[number]['id'];

export const CATEGORIES = ['network', 'endpoint', 'cloud', 'application', 'security', 'system'] as const;

export type SourceConfigWithEvents = SourceConfiguration & { events_24h?: number | null };
export type WizardPushProtocol = DirectProtocol | 'syslog' | 'vector_native';

export const WIZARD_PROTOCOL_LABEL: Record<WizardPushProtocol, string> = {
  hec: PROTOCOL_LABEL.hec ?? 'HEC',
  nano_https: PROTOCOL_LABEL.nano_https ?? 'HTTP JSON',
  otlp_http: PROTOCOL_LABEL.otlp_http ?? 'OTLP',
  syslog: 'Syslog',
  vector_native: 'Vector native',
};

export function isTokenPushProtocol(protocol: WizardPushProtocol): protocol is DirectProtocol {
  return protocol === 'hec' || protocol === 'nano_https' || protocol === 'otlp_http';
}

export const PUSH_TRANSPORT_OPTIONS: Array<{ id: WizardPushProtocol; label: string; description: string }> = [
  { id: 'hec', label: 'HEC', description: 'For HEC forwarders and security tools that speak HEC.' },
  { id: 'nano_https', label: 'HTTP JSON', description: 'For apps and scripts sending JSON over HTTP(S).' },
  { id: 'otlp_http', label: 'OTLP', description: 'For OpenTelemetry logs, metrics and traces.' },
  { id: 'syslog', label: 'Syslog (UDP / TCP / TLS)', description: "RFC 3164 / 5424 syslog sent directly to nano's native syslog listener." },
  { id: 'vector_native', label: 'Vector native (mTLS)', description: 'Vector v2 gRPC/protobuf sink over mTLS (:6000 / :16000).' },
];

export const PULL_PROVIDER_OPTIONS: Array<{
  id: 'aws_s3' | 'gcp_pubsub' | 'azure_event_hubs' | 'kafka' | 'aws_sqs' | 'crowdstrike_fdr';
  label: string;
  description: string;
  icon: 'cloud' | 'database';
}> = [
  { id: 'aws_s3', label: 'AWS S3 + SQS', description: 'S3 bucket objects via SQS notifications.', icon: 'cloud' },
  { id: 'gcp_pubsub', label: 'GCP Pub/Sub', description: 'Google Cloud Pub/Sub subscription.', icon: 'cloud' },
  { id: 'azure_event_hubs', label: 'Azure Event Hubs', description: 'Event Hub consumer group + checkpoint.', icon: 'cloud' },
  { id: 'kafka', label: 'Kafka', description: 'Consume one or more Kafka topics.', icon: 'database' },
  { id: 'aws_sqs', label: 'AWS SQS', description: 'Consume an SQS queue directly.', icon: 'cloud' },
  { id: 'crowdstrike_fdr', label: 'CrowdStrike FDR', description: 'Falcon Data Replicator S3 + SQS feed.', icon: 'cloud' },
];

export const SOURCE_ICON_FOR_TYPE = (type: string) => {
  if (type === 'http' || type === 'vector') return Globe;
  if (
    type === 'aws_s3' ||
    type === 'aws_sqs' ||
    type === 'crowdstrike_fdr' ||
    type === 'gcp_pubsub' ||
    type === 'azure_event_hubs'
  ) {
    return Cloud;
  }
  if (type === 'kafka') return Database;
  return Rss;
};

export const SOURCE_TYPE_LABEL: Record<string, string> = {
  http: 'HTTP ingest',
  kafka: 'Kafka',
  aws_s3: 'AWS S3',
  gcp_pubsub: 'GCP Pub/Sub',
  splunk_hec: 'Splunk HEC',
  vector: 'Vector',
  aws_sqs: 'AWS SQS',
  crowdstrike_fdr: 'CrowdStrike FDR',
  azure_event_hubs: 'Azure Event Hubs',
};

/** A pivt chat answer and the parser it was asked about (NAN-6109). */
export type PivtSuggestion = { response: MelodEditParserResponse; baseVrl: string };

/** The check that runs right after a chat suggestion is applied. */
export type ApplyCheck =
  | { status: 'checking' }
  | { status: 'done'; passes: boolean; problems: string[]; passing: number; total: number };

/** The "Fix with pivt" loop (NAN-6109). */
export type RepairState =
  | { status: 'idle' }
  | { status: 'running'; attempt: number; phase: RepairPhase['phase']; beforeVrl: string }
  | { status: 'done'; beforeVrl: string; result: RepairResult };

/** Everything the Parse step needs to show and drive pivt repair. */
export type ParserAssist = {
  suggestion: PivtSuggestion | null;
  applySuggestion: () => void;
  applyCheck: ApplyCheck | null;
  repair: RepairState;
  hasProblems: boolean;
  onRepair: () => void;
  onCancelRepair: () => void;
  onUndoRepair: () => void;
  onEditYourself: () => void;
  canOpenAiSettings: boolean;
  editorFocus: number;
};

export function sanitizeFeedId(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9_-]/g, '_');
}

export function countSamples(text: string): number {
  const trimmed = text.trim();
  if (!trimmed) return 0;
  try {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) return parsed.length;
    return 1;
  } catch {
    return trimmed.split(/\r?\n/).filter((l) => l.trim()).length;
  }
}

export function splitSamples(text: string): string[] {
  const trimmed = text.trim();
  if (!trimmed) return [];
  try {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) return parsed.map((p) => (typeof p === 'string' ? p : JSON.stringify(p)));
    return [typeof parsed === 'string' ? parsed : JSON.stringify(parsed)];
  } catch {
    return trimmed.split(/\r?\n/).filter((l) => l.trim());
  }
}

export function rawParserSample(event: Record<string, unknown>): string {
  return extractRawLogSample(event);
}

const GATE_STEP_NAME: Record<string, string> = {
  '1': 'Details',
  '2': 'Connect',
  '3': 'Sample & parse',
  '4': 'Review',
};

export function linearGateLabel(label: string): string {
  return label.replace(/\bstep (\d)\b/g, (m, d: string) => (GATE_STEP_NAME[d] ? `the ${GATE_STEP_NAME[d]} step` : m));
}

export const GATE_ACTION_LABEL: Partial<Record<GateAction, string>> = {
  step1: 'Go to Details',
  connect: 'Go to Connect',
  step2: 'Go to Sample & parse',
};

export function formatEventsCount(n: number | null | undefined): string | null {
  if (n === null || n === undefined) return null;
  if (n < 1000) return String(n);
  if (n < 1_000_000) return `${(n / 1000).toFixed(1)}K`;
  if (n < 1_000_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  return `${(n / 1_000_000_000).toFixed(1)}B`;
}

export function FieldLabel({
  children,
  required,
  htmlFor,
}: {
  children: ReactNode;
  required?: boolean;
  htmlFor?: string;
}) {
  if (htmlFor) {
    return (
      <label htmlFor={htmlFor} className="block text-[11.5px] font-medium text-foreground/85 mb-1.5">
        {children}
        {required && <span className="text-destructive ml-1" aria-hidden="true">*</span>}
      </label>
    );
  }
  return (
    <div className="text-[11.5px] font-medium text-foreground/85 mb-1.5">
      {children}
      {required && <span className="text-destructive ml-1" aria-hidden="true">*</span>}
    </div>
  );
}

export function FieldHint({ children, className, id }: { children: ReactNode; className?: string; id?: string }) {
  return (
    <div id={id} className={cn('text-[11px] text-muted-foreground leading-relaxed mt-1.5', className)}>
      {children}
    </div>
  );
}

export function NamespaceCombobox({
  prefix,
  setPrefix,
  suffix,
  setSuffix,
}: {
  prefix: NamespacePrefixId;
  setPrefix: (v: NamespacePrefixId) => void;
  suffix: string;
  setSuffix: (v: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const cur = NAMESPACE_PREFIXES.find((p) => p.id === prefix) ?? NAMESPACE_PREFIXES[0];

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  return (
    <div ref={ref} className="relative">
      <div className="h-10 flex items-center rounded-md border border-input bg-background focus-within:border-primary transition-colors">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          className="h-full pl-3 pr-2 flex items-center gap-1.5 text-[12.5px] font-mono text-foreground hover:bg-foreground/[0.04] rounded-l-md border-r border-border"
        >
          {cur.label}
          <ChevronDown
            className={cn('w-3 h-3 text-muted-foreground transition-transform', open && 'rotate-180')}
            strokeWidth={1.5}
          />
        </button>
        {prefix === 'default' ? (
          <span className="flex-1 px-3 text-[12px] text-muted-foreground/60 italic select-none">no isolation</span>
        ) : (
          <input
            value={suffix}
            onChange={(e) => setSuffix(e.target.value)}
            placeholder={cur.suffixHint}
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            className="flex-1 h-full bg-transparent px-3 font-mono text-[12.5px] text-foreground placeholder:text-muted-foreground/60 focus:outline-none"
          />
        )}
      </div>
      {open && (
        <div className="absolute top-full left-0 mt-1 w-[300px] rounded-md border border-border bg-popover shadow-md py-1 z-20">
          {NAMESPACE_PREFIXES.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => {
                setPrefix(p.id);
                setOpen(false);
              }}
              className={cn(
                'w-full flex items-center gap-3 px-3 py-1.5 text-left hover:bg-foreground/[0.04]',
                prefix === p.id && 'bg-primary/[0.08]',
              )}
            >
              <span className="font-mono text-[12px] text-foreground w-[60px]">{p.label}</span>
              <span className="text-[11px] text-muted-foreground flex-1">{p.desc}</span>
              {prefix === p.id && <Check className="w-3 h-3 text-primary" strokeWidth={1.5} />}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

const SAVE_LABEL: Record<Exclude<AutosaveStatus, 'idle'>, string> = {
  saving: 'Saving…',
  saved: 'Saved',
  error: 'Not saved. Retrying when you make a change.',
  conflict: 'Saved. This setup is also open in another tab, and this tab saved last.',
  source_gone: 'Not saved',
};

export function SaveIndicator({ status }: { status: Exclude<AutosaveStatus, 'idle'> }) {
  const warn = status === 'error' || status === 'conflict' || status === 'source_gone';
  return (
    <span
      role="status"
      aria-live="polite"
      data-testid="add-feed-save-status"
      data-status={status}
      className={cn('text-[10.5px] font-mono whitespace-nowrap', warn ? 'text-warning' : 'text-muted-foreground')}
    >
      {SAVE_LABEL[status]}
    </span>
  );
}

export function ResumePrompt({
  session,
  onResume,
  onStartOver,
}: {
  session: AddFeedSessionSummary;
  onResume: () => void;
  onStartOver: () => void;
}) {
  const title = session.log_source_name || session.title;
  return (
    <div
      className="rounded-md border border-primary/30 bg-card p-5"
      role="region"
      aria-label="Saved setup"
      data-testid="add-feed-resume-prompt"
    >
      <div className="text-[15px] font-semibold text-foreground">Pick up where you left off?</div>
      <p className="mt-1.5 text-[13px] text-muted-foreground leading-relaxed">
        You started setting up{' '}
        {title ? <span className="font-mono text-foreground">{title}</span> : 'a new source'} and stopped on{' '}
        <span className="text-foreground">{STAGE_LABEL[session.step] ?? session.step}</span>. Saved{' '}
        <span className="font-mono">{formatRelativeCompact(session.updated_at).replace(/^Just now$/, 'just now')}</span>.
      </p>
      <div className="mt-4 flex items-center gap-2.5">
        <Button size="sm" className="h-8 px-4 text-[12.5px]" onClick={onResume} data-testid="add-feed-resume">
          Resume
        </Button>
        <Button
          size="sm"
          variant="outline"
          className="h-8 px-4 text-[12.5px]"
          onClick={onStartOver}
          data-testid="add-feed-resume-start-over"
        >
          Start over
        </Button>
      </div>
    </div>
  );
}
