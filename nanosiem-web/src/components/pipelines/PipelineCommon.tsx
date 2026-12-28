// SPDX-License-Identifier: AGPL-3.0-or-later

import type { ReactNode } from 'react';
import { AlertCircle, Info } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { CodeBlock } from '@/components/ui/code-block';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { StatusText } from '@/components/ui/status-text';
import { cn } from '@/lib/utils';

export function PipelineNotice({
  title,
  children,
  tone = 'neutral',
}: {
  title: string;
  children?: ReactNode;
  tone?: 'neutral' | 'error' | 'warning';
}) {
  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      className={cn(
        'flex gap-2 rounded-md border px-3 py-2 text-[11.5px]',
        tone === 'error'
          ? 'border-destructive/30 bg-destructive/5'
          : tone === 'warning'
            ? 'border-warning/30 bg-warning/5'
            : 'border-border bg-card'
      )}
    >
      {tone === 'error' ? (
        <AlertCircle
          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-destructive"
          strokeWidth={1.5}
        />
      ) : (
        <Info
          className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground"
          strokeWidth={1.5}
        />
      )}
      <div className="min-w-0">
        <p className="font-medium text-foreground">{title}</p>
        {children && (
          <div className="mt-0.5 text-muted-foreground">{children}</div>
        )}
      </div>
    </div>
  );
}

export function PipelineStateBadge({ state }: { state: string }) {
  const live = state === 'live' || state === 'healthy' || state === 'validated' || state === 'retained';
  const failed = [
    'failed',
    'rejected',
    'invalid',
    'error',
    'delivery_errors',
    'busy',
  ].includes(state);
  const pending = [
    'pending',
    'building',
    'rolling_out',
    'running',
    'capturing',
    'connecting',
  ].includes(state);
  const label = state.replaceAll('_', ' ');
  if (pending)
    return (
      <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-[11px] font-medium leading-4 text-muted-foreground">
        <LoadingIcon variant="parse" className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
        {label}
      </span>
    );
  return (
    <StatusText tone={live ? 'success' : failed ? 'danger' : 'neutral'}>
      {label}
    </StatusText>
  );
}

export function PipelinePageHeader({
  title,
  description,
  meta,
  actions,
  className,
}: {
  title: ReactNode;
  description?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn('shrink-0', className)}>
      <PageHeader
        title={title}
        description={description}
        meta={
          meta ? (
            <MetaRow className="text-[11.5px]">
              {meta}
            </MetaRow>
          ) : undefined
        }
        actions={actions}
      />
    </div>
  );
}

export function JsonInspector({
  value,
  empty = 'Select an event to inspect it.',
}: {
  value: unknown;
  empty?: string;
}) {
  if (value === undefined)
    return <p className="p-3 text-[11.5px] text-muted-foreground">{empty}</p>;
  return (
    <CodeBlock
      language="json"
      value={value}
      copyable
      borderless
      maxHeightClassName="max-h-none"
      preClassName="p-3 leading-5"
    />
  );
}

export function PipelineLoading({
  label = 'Loading pipelines…',
}: {
  label?: string;
}) {
  return (
    <div
      role="status"
      className="flex items-center gap-2 p-4 text-[12px] text-muted-foreground"
    >
      <LoadingIcon variant="parse" className="h-3.5 w-3.5" strokeWidth={1.5} />
      {label}
    </div>
  );
}

export function PipelineField({
  label,
  children,
  hint,
}: {
  label: string;
  children: ReactNode;
  hint?: string;
}) {
  return (
    <label className="block text-[11.5px] font-medium text-muted-foreground">
      <span className="mb-1 block">{label}</span>
      {children}
      {hint && (
        <span className="mt-1 block text-[11px] font-normal">{hint}</span>
      )}
    </label>
  );
}
