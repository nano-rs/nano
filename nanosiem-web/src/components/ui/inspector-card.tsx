// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * MasterDetailLayout & InspectorCard — canonical inline right-hand selection
 * card for browse & triage tables (NAN-6151).
 *
 * Keeps the primary browse/triage table visible beside a calm inline card
 * (`320px`-`340px`, collapsing cleanly below on narrow viewports, zero dimmed
 * backdrop, zero drop shadow) with a 1-click "Inspect full details" trigger
 * into the page's full DetailSheet or detail route.
 *
 * Open-core safe: strictly imports from shared UI primitives and utilities.
 */

import * as React from 'react';
import { X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

export interface UseInspectorKeyboardOptions {
  /** Ordered IDs of currently visible rows. */
  itemIds: readonly string[];
  /** Currently selected row ID, or null when the inspector is closed. */
  selectedId: string | null;
  /** Called when ArrowUp / ArrowDown moves selection to another visible row. */
  onSelect: (id: string) => void;
  /** Called when Escape dismisses the inline inspector. */
  onClose: () => void;
  /** Disable keyboard handling (for example while a modal or DetailSheet is open). */
  enabled?: boolean;
}

function isEditableOrInteractiveTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (target.isContentEditable) return true;
  return Boolean(
    target.closest(
      '[contenteditable="true"], [contenteditable=""], [role="textbox"], [role="combobox"], [role="listbox"], [role="menu"]',
    ),
  );
}

function hasOpenModalOverlay(): boolean {
  if (typeof document === 'undefined') return false;
  return Boolean(document.querySelector('[aria-modal="true"], [data-detail-sheet]'));
}

/**
 * Keyboard navigation for inline table inspectors:
 * - `Escape` closes the inspector.
 * - `ArrowDown` / `ArrowUp` steps cleanly through visible `itemIds`.
 *
 * Safely ignores keypresses inside form inputs, selects, textareas,
 * contentEditable regions, or while a modal/DetailSheet overlay is open.
 */
// eslint-disable-next-line react-refresh/only-export-components -- hook is part of the primitive's API
export function useInspectorKeyboard({
  itemIds,
  selectedId,
  onSelect,
  onClose,
  enabled = true,
}: UseInspectorKeyboardOptions): void {
  React.useEffect(() => {
    if (!enabled || selectedId === null) return;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (
        event.defaultPrevented ||
        event.metaKey ||
        event.ctrlKey ||
        event.altKey ||
        event.shiftKey
      ) {
        return;
      }
      if (isEditableOrInteractiveTarget(event.target)) return;
      if (hasOpenModalOverlay()) return;

      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
        return;
      }

      if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
      if (itemIds.length === 0) return;

      const currentIdx = itemIds.indexOf(selectedId);
      let nextIdx: number;
      if (event.key === 'ArrowDown') {
        nextIdx = currentIdx === -1 ? 0 : Math.min(itemIds.length - 1, currentIdx + 1);
      } else {
        nextIdx = currentIdx === -1 ? itemIds.length - 1 : Math.max(0, currentIdx - 1);
      }

      event.preventDefault();
      const nextId = itemIds[nextIdx];
      if (nextId !== undefined && nextId !== selectedId) {
        onSelect(nextId);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [enabled, itemIds, selectedId, onSelect, onClose]);
}

export interface MasterDetailLayoutProps {
  /** Primary browse/triage table or grouped list. */
  children: React.ReactNode;
  /** Inline right-hand InspectorCard (or null/false when closed). */
  inspector?: React.ReactNode;
  /** Optional keyboard navigation wiring (delegates to `useInspectorKeyboard`). */
  itemIds?: readonly string[];
  selectedId?: string | null;
  onSelectId?: (id: string) => void;
  onCloseInspector?: () => void;
  keyboardEnabled?: boolean;
  className?: string;
  mainClassName?: string;
  'data-testid'?: string;
}

const NOOP = () => {};

/**
 * Responsive master-detail container keeping the browse/triage table visible
 * beside a calm right-hand `InspectorCard` (`lg:flex-row`) and stacking cleanly
 * below on narrow viewports (`flex-col`).
 */
export function MasterDetailLayout({
  children,
  inspector,
  itemIds,
  selectedId = null,
  onSelectId,
  onCloseInspector,
  keyboardEnabled = true,
  className,
  mainClassName,
  'data-testid': testId,
}: MasterDetailLayoutProps) {
  useInspectorKeyboard({
    itemIds: itemIds ?? [],
    selectedId: onSelectId || onCloseInspector ? selectedId : null,
    onSelect: onSelectId ?? NOOP,
    onClose: onCloseInspector ?? NOOP,
    enabled: keyboardEnabled && Boolean(onSelectId || onCloseInspector),
  });

  return (
    <div
      data-master-detail=""
      data-testid={testId}
      className={cn('flex flex-col gap-5 lg:flex-row lg:items-start', className)}
    >
      <div className={cn('min-w-0 flex-1', mainClassName)}>{children}</div>
      {inspector}
    </div>
  );
}

export interface InspectorCardProps {
  /** Primary item title rendered as `<h3>` at 13px semibold. */
  title: React.ReactNode;
  /** Apply Geist Mono to the title strictly for literal machine values (IDs, hostnames, routes, rule names). */
  titleMono?: boolean;
  /** Optional native tooltip for truncated or long titles. */
  titleTooltip?: string;
  /** Optional compact leading icon (14px-16px, strokeWidth 1.5). */
  icon?: React.ReactNode;
  /** Optional status or severity badge rendered beside the title. */
  badge?: React.ReactNode;
  /** Optional concise subtitle or correlation line beneath the header. */
  subtitle?: React.ReactNode;
  /** Called when the close button is clicked. */
  onClose: () => void;
  /** Accessible label for the close button (defaults to "Close inspector"). */
  closeLabel?: string;
  /** Optional `data-testid` for the close button. */
  closeTestId?: string;
  /** Accessible landmark label for `<aside>`. */
  ariaLabel?: string;
  /** Card body (typically `<InspectorFactGrid>` plus optional concise detail block). */
  children?: React.ReactNode;
  /** Optional quick action buttons/links placed in the quiet footer above the full-details trigger. */
  actions?: React.ReactNode;
  /** 1-click trigger that opens the full DetailSheet or navigates to the detail page. */
  onInspectFull?: () => void;
  /** Label for the full-details button (defaults to "Inspect full details"). */
  inspectFullLabel?: string;
  /** Optional `data-testid` for the full-details button. */
  inspectFullTestId?: string;
  /** Custom footer override when a surface manages its own footer button layout. */
  footer?: React.ReactNode;
  className?: string;
  'data-testid'?: string;
}

/**
 * Calm inline right-hand selection card matching nano's Baselines aesthetic:
 * single 1px border, semantic tokens across all 11 themes, zero dimmed
 * backdrop, zero shadows, concise header, 2-column facts body, and quiet footer.
 */
export function InspectorCard({
  title,
  titleMono = false,
  titleTooltip,
  icon,
  badge,
  subtitle,
  onClose,
  closeLabel = 'Close inspector',
  closeTestId,
  ariaLabel,
  children,
  actions,
  onInspectFull,
  inspectFullLabel = 'Inspect full details',
  inspectFullTestId,
  footer,
  className,
  'data-testid': testId,
}: InspectorCardProps) {
  const computedAriaLabel =
    ariaLabel ?? (typeof title === 'string' && title.trim() ? `Inspector for ${title}` : 'Details inspector');
  const hasFooter = footer != null || actions != null || onInspectFull != null;

  return (
    <aside
      aria-label={computedAriaLabel}
      data-inspector-card=""
      data-testid={testId}
      className={cn(
        'w-full shrink-0 rounded-md border border-border bg-card/70 p-4 lg:w-[320px] xl:w-[340px]',
        className,
      )}
    >
      <div className="flex items-start justify-between gap-2 border-b border-border/60 pb-3">
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 items-start gap-2">
            {icon && <span className="mt-0.5 shrink-0 text-muted-foreground">{icon}</span>}
            <h3
              className={cn(
                'min-w-0 flex-1 text-[13px] font-semibold leading-snug text-foreground',
                titleMono ? 'break-all font-mono' : 'break-words',
              )}
              title={titleTooltip}
            >
              {title}
            </h3>
            {badge != null && badge !== false && (
              <span className="inline-flex shrink-0 items-center">{badge}</span>
            )}
          </div>
          {subtitle != null && subtitle !== false && (
            <div className="mt-1 text-[11.5px] leading-snug text-muted-foreground">{subtitle}</div>
          )}
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label={closeLabel}
          data-testid={closeTestId}
          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
        >
          <X className="h-3.5 w-3.5" strokeWidth={1.5} />
        </button>
      </div>

      {children != null && <div className="mt-3">{children}</div>}

      {hasFooter && (
        <div className="mt-4 flex flex-col gap-2 border-t border-border/60 pt-3">
          {footer != null ? (
            <div className="flex flex-wrap items-center gap-2">{footer}</div>
          ) : (
            <>
              {actions != null && <div className="flex flex-wrap items-center gap-1.5">{actions}</div>}
              {onInspectFull != null && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  data-testid={inspectFullTestId}
                  onClick={onInspectFull}
                  className="h-8 w-full text-[12px]"
                >
                  {inspectFullLabel}
                </Button>
              )}
            </>
          )}
        </div>
      )}
    </aside>
  );
}

export interface InspectorFieldProps {
  /** Sentence-case Geist sans label. */
  label: React.ReactNode;
  /** Fact value rendered in `<dd>`. */
  value: React.ReactNode;
  /** Use Geist Mono strictly for literal machine values (IDs, IPs, rule names, timestamps, scores). */
  mono?: boolean;
  /** Apply `tabular-nums` without switching to monospace. */
  tabular?: boolean;
  /** Truncate single-line values with ellipsis. */
  truncate?: boolean;
  /** Break long unspaced tokens (routes, ARNs, slugs). */
  breakAll?: boolean;
  /** Optional hover tooltip on the value cell. */
  title?: string;
  /** Vertical alignment of the label/value row. */
  align?: 'baseline' | 'center' | 'start';
  valueClassName?: string;
  valueTestId?: string;
  /** Omit this field when true. */
  hidden?: boolean;
}

export function InspectorField({
  label,
  value,
  mono = false,
  tabular = false,
  truncate = false,
  breakAll = false,
  title,
  align = 'baseline',
  valueClassName,
  valueTestId,
  hidden = false,
}: InspectorFieldProps) {
  if (hidden) return null;
  return (
    <>
      <dt
        className={cn(
          'text-muted-foreground',
          align === 'start' && 'self-start',
          align === 'center' && 'self-center',
        )}
      >
        {label}
      </dt>
      <dd
        data-testid={valueTestId}
        title={title}
        className={cn(
          'min-w-0 text-foreground',
          mono && 'font-mono text-[11.5px] tabular-nums',
          !mono && tabular && 'tabular-nums',
          truncate && 'truncate',
          breakAll && 'break-all',
          align === 'center' && 'self-center',
          valueClassName,
        )}
      >
        {value}
      </dd>
    </>
  );
}

export interface InspectorFactItem extends InspectorFieldProps {
  key?: string;
}

export interface InspectorFactGridProps {
  /** Declarative list of 6-8 high-signal facts. */
  facts?: readonly InspectorFactItem[];
  /** Composable `<InspectorField>` children. */
  children?: React.ReactNode;
  /** Label column width preset: default `100px` or `wide` (`112px`). */
  labelWidth?: 'default' | 'wide';
  className?: string;
}

/**
 * Calm 2-column key-value facts grid (`<dl>`): sentence-case sans labels on
 * the left, values on the right with opt-in `mono` strictly for machine values.
 */
export function InspectorFactGrid({
  facts,
  children,
  labelWidth = 'default',
  className,
}: InspectorFactGridProps) {
  return (
    <dl
      className={cn(
        'grid items-baseline gap-x-3 gap-y-2 text-[12px]',
        labelWidth === 'wide' ? 'grid-cols-[112px_minmax(0,1fr)]' : 'grid-cols-[100px_minmax(0,1fr)]',
        className,
      )}
    >
      {facts?.map((fact, idx) => (
        <InspectorField
          key={fact.key ?? (typeof fact.label === 'string' ? fact.label : String(idx))}
          label={fact.label}
          value={fact.value}
          mono={fact.mono}
          tabular={fact.tabular}
          truncate={fact.truncate}
          breakAll={fact.breakAll}
          title={fact.title}
          align={fact.align}
          valueClassName={fact.valueClassName}
          valueTestId={fact.valueTestId}
          hidden={fact.hidden}
        />
      ))}
      {children}
    </dl>
  );
}
