// SPDX-License-Identifier: AGPL-3.0-or-later

import * as React from 'react';
import type { LucideIcon } from 'lucide-react';

import { cn } from '@/lib/utils';

/**
 * "Nothing here" (NAN-6271): what is missing, what to do about it, and the
 * buttons for it. A failed load is not empty: use LoadErrorBanner for that.
 */
export function Empty({
  icon: Icon,
  title,
  description,
  children,
  className,
  ...props
}: Omit<React.ComponentProps<'div'>, 'title'> & {
  icon?: LucideIcon;
  title: React.ReactNode;
  description?: React.ReactNode;
  /** Actions, in a row under the text. */
  children?: React.ReactNode;
}) {
  return (
    <div
      data-slot="empty"
      className={cn('flex flex-col items-center justify-center px-4 py-12 text-center', className)}
      {...props}
    >
      {Icon && (
        <Icon className="mb-3 size-8 text-muted-foreground/50" strokeWidth={1.5} aria-hidden="true" />
      )}
      <div className="text-[12.5px] font-medium text-foreground">{title}</div>
      {description && (
        <div className="mt-1 text-[12px] text-muted-foreground">{description}</div>
      )}
      {children && (
        <div className="mt-4 flex flex-wrap items-center justify-center gap-2">{children}</div>
      )}
    </div>
  );
}
