// SPDX-License-Identifier: AGPL-3.0-or-later

import { isValidElement, type ComponentType, type ReactNode } from 'react';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { cn } from '@/lib/utils';
import { LogSourcesTabs } from './LogSourcesTabs';

type Tab = Parameters<typeof LogSourcesTabs>[0]['active'];

/**
 * Shared full-width shell for the Log sources family (Log sources, Credentials,
 * Cloud pull, 3rd-Party Feeds). The shell owns the page gutter (px-6 pt-5 pb-6) and the gap
 * between regions, so children add no outer padding. The app header already renders the breadcrumb, so pages in this
 * shell never add their own. Normal document flow inside the app scroller: no
 * centred max-width box and no fill-height inner scroll column (NAN-3250, NAN-3769).
 */
export function LogSourcesPageShell({
  active,
  testId,
  tabs = true,
  className,
  children,
}: {
  active: Tab;
  testId: string;
  tabs?: boolean;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div
      className={cn('flex w-full min-w-0 min-h-full flex-col gap-5 px-6 pt-5 pb-6', className)}
      data-testid={testId}
      data-page-shell="log-sources"
    >
      {tabs && <LogSourcesTabs active={active} />}
      {children}
    </div>
  );
}

/** Canonical PageHeader wrapper for the Log sources family (20px title + 1-line description + optional meta). */
export function LogSourcesPageHeader({
  icon: _icon,
  title,
  description,
  actions,
  meta,
  children,
}: {
  /** @deprecated Decorative header icons are omitted per UI conventions. */
  icon?: ComponentType<{ className?: string; strokeWidth?: number }>;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  meta?: ReactNode;
  children?: ReactNode;
}) {
  void _icon;
  const metaNode =
    meta == null || meta === false
      ? undefined
      : isValidElement(meta) && meta.type === MetaRow
        ? meta
        : <MetaRow className="text-[11.5px] tabular-nums">{meta}</MetaRow>;

  return (
    <div className="shrink-0">
      <PageHeader
        title={title}
        description={description}
        meta={metaNode}
        actions={actions}
      />
      {children}
    </div>
  );
}
