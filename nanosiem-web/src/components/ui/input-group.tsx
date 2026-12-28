// SPDX-License-Identifier: AGPL-3.0-or-later

import * as React from 'react';
import type { LucideIcon } from 'lucide-react';

import { cn } from '@/lib/utils';

/**
 * An input with an icon at its start (NAN-6271). The input inside keeps its own
 * look and size; the group places the icon and makes room for it. Anything else
 * inside, such as a clear button or a `Kbd`, places itself on the right.
 */
export function InputGroup({
  icon: Icon,
  size = 'default',
  className,
  children,
  ...props
}: React.ComponentProps<'div'> & {
  icon: LucideIcon;
  /** `sm`: a 12px icon, for 24px to 28px inputs. */
  size?: 'default' | 'sm';
}) {
  return (
    <div
      data-slot="input-group"
      className={cn('relative', size === 'sm' ? '[&>input]:pl-7' : '[&>input]:pl-8', className)}
      {...props}
    >
      <Icon
        aria-hidden="true"
        strokeWidth={1.5}
        className={cn(
          'pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground',
          size === 'sm' ? 'size-3' : 'size-3.5'
        )}
      />
      {children}
    </div>
  );
}
