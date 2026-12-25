// SPDX-License-Identifier: AGPL-3.0-or-later

import { isValidElement, type ComponentType, type ReactNode } from 'react';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { cn } from '@/lib/utils';
import { LogSourcesTabs } from './LogSourcesTabs';

type Tab = Parameters<typeof LogSourcesTabs>[0]['active'];

/**
 * Shared full-width shell for the Log sources family (Log sources, Onboarding,
 * Credentials). The app header already renders the breadcrumb, so pages in this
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
      className={cn('flex flex-col min-h-full -m-3 bg-background', className)}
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
        : <MetaRow className="gap-x-4 font-mono text-[10.5px] tabular-nums">{meta}</MetaRow>;

  return (
    <div className="shrink-0 border-b border-border bg-card/40 px-5 py-3.5">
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
