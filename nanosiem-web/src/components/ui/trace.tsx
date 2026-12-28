// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Steps: a list of work done, in order (NAN-6263).
 *
 *   <Steps>
 *     <Step title="Looked up the sign-ins" detail="12 events" status="done">
 *       <QueryBlock query="class_uid=3002" />
 *     </Step>
 *     <Step title="Checking past cases" status="running" />
 *   </Steps>
 *
 * The shape follows shadcn's `trace`, drawn with nano's density and borders
 * and Radix Collapsible. Status is always in words for screen readers, never
 * in color alone.
 */

import * as React from 'react';
import { Check, ChevronRight, Circle, TriangleAlert, X } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { cn } from '@/lib/utils';

export type StepStatus = 'pending' | 'running' | 'done' | 'warning' | 'error';

const STATUS_TEXT: Record<StepStatus, string> = {
  pending: 'Not started',
  running: 'In progress',
  done: 'Done',
  warning: 'Needs a look',
  error: 'Failed',
};

function StatusIcon({ status }: { status: StepStatus }) {
  const cls = 'h-3.5 w-3.5';
  switch (status) {
    case 'running':
      return <LoadingIcon className={cls} />;
    case 'done':
      return <Check className={cn(cls, 'text-success')} strokeWidth={1.5} />;
    case 'warning':
      return <TriangleAlert className={cn(cls, 'text-warning')} strokeWidth={1.5} />;
    case 'error':
      return <X className={cn(cls, 'text-destructive')} strokeWidth={1.5} />;
    case 'pending':
      return <Circle className={cls} strokeWidth={1.5} />;
  }
}

export function Steps({ className, ...props }: React.ComponentProps<'ol'>) {
  return (
    <ol
      data-slot="steps"
      // Safari drops list semantics from `list-style: none` without the role.
      role="list"
      className={cn('m-0 flex min-w-0 list-none flex-col p-0', className)}
      {...props}
    />
  );
}

export interface StepProps extends Omit<React.ComponentProps<'li'>, 'title'> {
  title: React.ReactNode;
  /** Short mono fact after the title, such as "12 events". */
  detail?: React.ReactNode;
  status?: StepStatus;
  /** Say the status in words that fit the step, instead of the default. */
  statusLabel?: string;
  /** Replaces the status icon. */
  icon?: React.ReactNode;
  defaultOpen?: boolean;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  /** Content shown when expanded. Without it the step is a plain line. */
  children?: React.ReactNode;
}

export function Step({
  title,
  detail,
  status,
  statusLabel,
  icon,
  defaultOpen,
  open,
  onOpenChange,
  children,
  className,
  ...props
}: StepProps) {
  const expandable = React.Children.toArray(children).length > 0;
  const glyph = icon ?? (status ? <StatusIcon status={status} /> : null);
  const line = (
    <>
      {glyph && (
        <span aria-hidden="true" className="mt-px flex h-4 w-4 shrink-0 items-center justify-center [&_svg]:h-3.5 [&_svg]:w-3.5">
          {glyph}
        </span>
      )}
      {/* Title and detail wrap together, beside the icon. */}
      <span className="flex min-w-0 flex-wrap items-baseline gap-x-2">
        <span className="min-w-0 break-words">{title}</span>
        {status && <span className="sr-only">, {statusLabel ?? STATUS_TEXT[status]}</span>}
        {detail && (
          <span className="min-w-0 break-words font-mono text-[11.5px] tabular-nums text-foreground/80">{detail}</span>
        )}
      </span>
    </>
  );
  const lineClass = cn(
    'flex min-h-7 w-fit max-w-full items-start gap-x-2 py-[5px] text-left text-[12.5px] leading-[18px] text-muted-foreground',
    status === 'error' && 'text-destructive',
    status === 'pending' && 'opacity-70',
  );

  return (
    <li data-slot="step" data-status={status} className={cn('min-w-0', className)} {...props}>
      {expandable ? (
        <Collapsible defaultOpen={defaultOpen} open={open} onOpenChange={onOpenChange}>
          <CollapsibleTrigger
            className={cn(
              lineClass,
              'group/step cursor-pointer rounded-md hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring',
            )}
          >
            <ChevronRight
              aria-hidden="true"
              className="mt-[3px] h-3 w-3 shrink-0 transition-transform group-aria-expanded/step:rotate-90 motion-reduce:transition-none"
              strokeWidth={1.5}
            />
            {line}
          </CollapsibleTrigger>
          <CollapsibleContent className="mb-2 ml-[20px] mt-0.5 min-w-0 text-[12.5px] leading-[19px]">
            {children}
          </CollapsibleContent>
        </Collapsible>
      ) : (
        <div className={lineClass}>{line}</div>
      )}
    </li>
  );
}
