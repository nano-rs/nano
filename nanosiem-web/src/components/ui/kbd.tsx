// SPDX-License-Identifier: AGPL-3.0-or-later

import * as React from 'react';

import { cn } from '@/lib/utils';

/** A key the person can press, shown next to what it does (NAN-6271). */
export function Kbd({ className, ...props }: React.ComponentProps<'kbd'>) {
  return (
    <kbd
      data-slot="kbd"
      className={cn(
        'inline-flex h-4 min-w-4 shrink-0 items-center justify-center rounded-[3px] border border-border bg-foreground/5 px-1 font-mono text-[10px] leading-none text-muted-foreground',
        className
      )}
      {...props}
    />
  );
}
