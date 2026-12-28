// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * The house settings-form layout, as components (NAN-5881).
 *
 * Settings > Search, Risk Scoring, Prevalence, SOAR, and Case Management share
 * one flat, single-border structure built on PageHeader, MetaRow, and
 * SectionLabel:
 *
 *   Title (20px)                                      ← SettingsPageHeader
 *   One-line description (12px), or gap-spaced meta (11px)
 *
 *   Section heading (12.5px sentence-case)             ← SettingsGroup
 *   One-line description (12px)
 *   ───────────────────────────────────────────────
 *   Label                                  [control]  ← SettingsRow
 *   hint (11px)
 *   ───────────────────────────────────────────────
 *                         Unsaved  [Save something]   ← SettingsActions
 *
 * Full width of the settings content area, 1px rules, no cards or shadows.
 * Lists inside a group use SettingsListHeader + rows with the same rules.
 */

import { useId, type ReactNode } from 'react';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { cn } from '@/lib/utils';

export function SettingsPageHeader({
  title,
  description,
  meta,
  actions,
}: {
  title: ReactNode;
  /** A plain line under the title, saying what the page covers. */
  description?: ReactNode;
  /** Short actionable facts under the title, spaced by gaps (no dots). */
  meta?: ReactNode[];
  actions?: ReactNode;
}) {
  const items = (meta ?? []).filter(
    (m) => m !== null && m !== undefined && m !== false && m !== '',
  );
  return (
    <PageHeader
      title={title}
      description={description}
      meta={
        items.length > 0 ? (
          <MetaRow items={items} data-testid="settings-meta" />
        ) : undefined
      }
      actions={actions}
    />
  );
}

/**
 * Groups that are separated by a 1px rule (SOAR); plain stacked groups (Search,
 * Rarity Thresholds) just sit in a `space-y-7` page.
 */
export function SettingsDividedGroups({ children }: { children: ReactNode }) {
  return (
    <div className="space-y-7 [&>section:not(:first-child)]:border-t [&>section:not(:first-child)]:border-border [&>section:not(:first-child)]:pt-5">
      {children}
    </div>
  );
}

/** One titled group of settings: a sentence-case section label, an optional description, then rows. */
export function SettingsGroup({
  title,
  count,
  description,
  actions,
  children,
  testId,
  className,
}: {
  title: ReactNode;
  /** Shown beside the title, outside the heading's accessible name. */
  count?: ReactNode;
  description?: ReactNode;
  /** Small controls aligned with the section heading, such as "+ Add". */
  actions?: ReactNode;
  children: ReactNode;
  testId?: string;
  className?: string;
}) {
  const headingId = useId();
  return (
    <section
      aria-labelledby={headingId}
      className={cn('min-w-0', className)}
      data-testid={testId}
    >
      <div className="flex flex-wrap items-start gap-x-3 gap-y-1">
        <div className="min-w-0 flex-1">
          <div className="mb-1 flex items-baseline gap-2">
            <SectionLabel
              as="h2"
              id={headingId}
              className="text-[12.5px] font-semibold leading-5 text-foreground"
            >
              {title}
            </SectionLabel>
            {count != null && (
              <span className="text-[11px] tabular-nums text-muted-foreground">{count}</span>
            )}
          </div>
          {description && (
            <div className="mb-3 text-[12px] leading-[1.45] text-muted-foreground">
              {description}
            </div>
          )}
        </div>
        {actions && (
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            {actions}
          </div>
        )}
      </div>
      {children}
    </section>
  );
}

/**
 * Label and hint on the left, the control on the right; stacks on a phone.
 * Pass `hintId` and put `aria-describedby={hintId}` on the control so screen
 * readers read the hint (and any error in it) with the field.
 */
export function SettingsRow({
  label,
  hint,
  hintId,
  htmlFor,
  children,
  testId,
}: {
  label: ReactNode;
  hint?: ReactNode;
  hintId?: string;
  /** The id of the control, so clicking the label focuses it. */
  htmlFor?: string;
  children?: ReactNode;
  testId?: string;
}) {
  const Label = htmlFor ? 'label' : 'div';
  return (
    <div
      className="flex flex-col gap-2 border-b border-border/60 py-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4"
      data-testid={testId}
    >
      <div className="min-w-0 flex-1">
        <Label
          htmlFor={htmlFor}
          className={cn(
            'text-[12.5px] font-medium text-foreground',
            htmlFor && 'cursor-pointer',
          )}
        >
          {label}
        </Label>
        {hint && (
          <div id={hintId} className="mt-0.5 text-[11.5px] leading-[1.45] text-muted-foreground">
            {hint}
          </div>
        )}
      </div>
      {children !== undefined && (
        <div className="flex min-w-0 flex-wrap items-center gap-2 sm:shrink-0 sm:justify-end">
          {children}
        </div>
      )}
    </div>
  );
}

/** The column header line above a list of rows (Search > Resource budgets). */
export function SettingsListHeader({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        'border-b border-border px-3 py-1.5 text-[11.5px] font-medium text-muted-foreground',
        className,
      )}
    >
      {children}
    </div>
  );
}

/** Save buttons for the group above, right-aligned. */
export function SettingsActions({
  children,
  note,
}: {
  children: ReactNode;
  note?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-end gap-2 pt-3">
      {note && (
        <span className="mr-auto text-[11px] text-muted-foreground sm:mr-0">
          {note}
        </span>
      )}
      {children}
    </div>
  );
}
