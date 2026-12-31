// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * PageHeader & MetaRow — canonical page chrome (`breadcrumb → title → optional meta`).
 *
 * Matches DetailSheet's restraint: gap-spaced metadata (never `·` separators),
 * sentence-case Geist sans by default (apply `font-mono` only on literal
 * machine values like IDs, IPs, hashes, timestamps, and counts), single 20px
 * page title, and no eyebrow labels or decorative icons.
 */

import * as React from 'react';
import { cn } from '@/lib/utils';

export interface MetaRowProps extends React.HTMLAttributes<HTMLDivElement> {
  /** Optional list of metadata facts; falsy entries (`null`, `undefined`, `false`, `''`) are skipped. */
  items?: React.ReactNode[];
  children?: React.ReactNode;
}

export function MetaRow({ items, children, className, ...props }: MetaRowProps) {
  const visibleItems = items
    ? items.filter((item) => item !== null && item !== undefined && item !== false && item !== '')
    : [];
  const hasChildren = React.Children.toArray(children).some((child) => child !== '');

  if (visibleItems.length === 0 && !hasChildren) {
    return null;
  }

  return (
    <div
      data-slot="meta-row"
      className={cn(
        'flex min-w-0 flex-wrap items-center gap-x-4 gap-y-1 text-[11px] leading-4 text-muted-foreground',
        className,
      )}
      {...props}
    >
      {visibleItems.map((item, index) => (
        <span
          key={React.isValidElement(item) && item.key != null ? item.key : index}
          className="inline-flex items-center whitespace-nowrap"
        >
          {item}
        </span>
      ))}
      {children}
    </div>
  );
}

export interface PageHeaderProps
  extends Omit<React.HTMLAttributes<HTMLElement>, 'title'> {
  /** Optional breadcrumb trail above the title. */
  breadcrumb?: React.ReactNode;
  /** Primary page heading rendered as `<h1>`. */
  title: React.ReactNode;
  /** Optional status or beta badge placed beside the title. */
  badge?: React.ReactNode;
  /** Optional single-line description under the title. */
  description?: React.ReactNode;
  /** Optional actionable metadata row under the title; pass a `<MetaRow>` or raw items. */
  meta?: React.ReactNode;
  /** Right-aligned header actions. */
  actions?: React.ReactNode;
}

export function PageHeader({
  breadcrumb,
  title,
  badge,
  description,
  meta,
  actions,
  className,
  ...props
}: PageHeaderProps) {
  const hasBreadcrumb =
    breadcrumb !== null && breadcrumb !== undefined && breadcrumb !== false;
  const hasDescription =
    description !== null && description !== undefined && description !== false;
  const hasMeta = meta !== null && meta !== undefined && meta !== false;
  const isMetaRowElement =
    hasMeta && React.isValidElement<MetaRowProps>(meta) && meta.type === MetaRow;

  return (
    <header
      data-slot="page-header"
      className={cn(
        'flex flex-wrap items-start justify-between gap-x-4 gap-y-2',
        className,
      )}
      {...props}
    >
      <div className="min-w-0 flex-1 basis-[280px]">
        {hasBreadcrumb && (
          <div
            data-slot="breadcrumb"
            className="mb-1 flex min-w-0 items-center gap-1 text-[11px] leading-4 text-muted-foreground"
          >
            {breadcrumb}
          </div>
        )}
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <h1 className="min-w-0 text-[20px] font-semibold leading-tight tracking-tight text-foreground">
            {title}
          </h1>
          {badge !== null && badge !== undefined && badge !== false && (
            <span className="inline-flex shrink-0 items-center">{badge}</span>
          )}
        </div>
        {hasDescription && (
          <p className="mt-0.5 text-[12px] leading-[1.45] text-muted-foreground">
            {description}
          </p>
        )}
        {hasMeta &&
          (isMetaRowElement ? (
            React.cloneElement(meta, {
              className: cn('mt-1', meta.props.className),
            })
          ) : (
            <MetaRow className="mt-1">{meta}</MetaRow>
          ))}
      </div>
      {actions !== null && actions !== undefined && actions !== false && (
        <div
          data-slot="actions"
          className="flex min-w-0 max-w-full w-full sm:w-auto sm:shrink-0 flex-wrap items-center gap-1.5"
        >
          {actions}
        </div>
      )}
    </header>
  );
}
