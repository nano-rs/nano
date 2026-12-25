// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * SectionLabel — canonical sentence-case 11px muted section heading.
 *
 * Replaces ad-hoc uppercase tracked eyebrows across pages, panels, and
 * settings groups. Renders as `h2` by default so landmark sections can bind
 * `aria-labelledby` cleanly.
 */

import * as React from 'react';
import { cn } from '@/lib/utils';

export type SectionLabelAs = 'h2' | 'h3' | 'div' | 'label';

export interface SectionLabelProps extends React.HTMLAttributes<HTMLElement> {
  as?: SectionLabelAs;
  /** Bound control id when `as="label"`. */
  htmlFor?: string;
  children: React.ReactNode;
}

export function SectionLabel({
  as = 'h2',
  htmlFor,
  children,
  className,
  ...props
}: SectionLabelProps) {
  const classes = cn(
    'text-[11px] font-medium leading-4 text-muted-foreground',
    className,
  );

  if (as === 'label') {
    return (
      <label
        htmlFor={htmlFor}
        className={classes}
        {...(props as React.LabelHTMLAttributes<HTMLLabelElement>)}
      >
        {children}
      </label>
    );
  }

  const Tag = as;
  return (
    <Tag className={classes} {...props}>
      {children}
    </Tag>
  );
}
