// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Notice: one inline message line with a tone, for warnings, errors and
 * results that belong to the page or form around them.
 *
 * It sets no ARIA role: pass `role="alert"` or `role="status"` when the
 * message appears in response to something.
 */

import * as React from 'react';
import { cn } from '@/lib/utils';

export type NoticeTone = 'neutral' | 'info' | 'success' | 'warning' | 'danger';

const TONE: Record<NoticeTone, { box: string; title: string }> = {
  neutral: { box: 'border-border bg-muted/40', title: 'text-foreground' },
  info: { box: 'border-primary/30 bg-primary/10', title: 'text-primary' },
  success: { box: 'border-success/30 bg-success/10', title: 'text-success' },
  warning: { box: 'border-warning/30 bg-warning/10', title: 'text-warning' },
  danger: { box: 'border-destructive/30 bg-destructive/10', title: 'text-destructive' },
};

export interface NoticeProps extends Omit<React.HTMLAttributes<HTMLDivElement>, 'title'> {
  tone?: NoticeTone;
  title?: React.ReactNode;
  icon?: React.ReactNode;
  /** Right-aligned controls. */
  actions?: React.ReactNode;
}

export function Notice({
  tone = 'neutral',
  title,
  icon,
  actions,
  className,
  children,
  ...props
}: NoticeProps) {
  const t = TONE[tone];
  return (
    <div
      data-slot="notice"
      data-tone={tone}
      className={cn(
        'flex items-start gap-2.5 rounded-md border px-3 py-2 text-[12px] leading-[1.45] text-foreground',
        t.box,
        className,
      )}
      {...props}
    >
      {icon != null && <span className={cn('mt-0.5 shrink-0', t.title)}>{icon}</span>}
      <div className="min-w-0 flex-1">
        {title != null && <div className={cn('font-medium', t.title)}>{title}</div>}
        {children}
      </div>
      {actions != null && <div className="flex shrink-0 items-center gap-1.5">{actions}</div>}
    </div>
  );
}
