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
  if (document.querySelector('[aria-modal="true"], [data-detail-sheet]')) {
    return true;
  }
  const dialogs = document.querySelectorAll(
    '[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"]',
  );
  return Array.from(dialogs).some(
    (el) => !el.closest('[data-radix-popper-content-wrapper]'),
  );
}

function isVerticallyScrollable(el: HTMLElement | null): boolean {
  if (!el || typeof window === 'undefined') return false;
  if (el.scrollHeight <= el.clientHeight + 1) return false;
  const overflowY = window.getComputedStyle(el).overflowY;
  return overflowY === 'auto' || overflowY === 'scroll';
}

function isInsideScrollableRegion(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (
    isVerticallyScrollable(target.closest<HTMLElement>('[data-inspector-body]')) ||
    isVerticallyScrollable(target.closest<HTMLElement>('[data-inspector-card]')) ||
    isVerticallyScrollable(target.closest<HTMLElement>('[data-inspector-scroll-region]'))
  ) {
    return true;
  }
  const drawer = target.closest<HTMLElement>('[data-master-detail-drawer]');
  if (!drawer) return false;
  let cur: HTMLElement | null = target;
  while (cur) {
    if (isVerticallyScrollable(cur)) return true;
    if (cur === drawer) break;
    cur = cur.parentElement;
  }
  return false;
}

/**
 * Keyboard navigation for inline table inspectors:
 * - `Escape` closes the inspector.
 * - `ArrowDown` / `ArrowUp` steps cleanly through visible `itemIds`.
 *
 * Safely ignores keypresses inside form inputs, selects, textareas,
 * contentEditable regions, or while a modal/DetailSheet overlay is open, and
 * lets `ArrowDown` / `ArrowUp` scroll natively when focus is inside a
 * vertically overflowing inspector region.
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
      if (isInsideScrollableRegion(event.target)) return;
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

const NOOP = () => {};

const DEFAULT_INSPECTOR_OFFSET_PX = 112; // 7rem default fallback
const SCROLLPORT_VERTICAL_GUTTER_PX = 32; // sticky top-3 (12px) + bottom breathing room (20px)
const MIN_INSPECTOR_HEIGHT_PX = 160;

const useIsomorphicLayoutEffect =
  typeof window !== 'undefined' ? React.useLayoutEffect : React.useEffect;

interface MasterDetailContextValue {
  selectedId: string | null;
}

const MasterDetailContext = React.createContext<MasterDetailContextValue | null>(null);

function findVerticalScrollContainer(el: HTMLElement | null): HTMLElement | null {
  if (!el || typeof window === 'undefined') return null;
  let current = el.parentElement;
  while (current && current !== document.body && current !== document.documentElement) {
    const overflowY = window.getComputedStyle(current).overflowY;
    if (overflowY === 'auto' || overflowY === 'scroll') {
      return current;
    }
    current = current.parentElement;
  }
  return null;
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
  /** Optional classes applied to the sticky right-hand inspector rail wrapper. */
  inspectorClassName?: string;
  'data-testid'?: string;
}

/**
 * Responsive master-detail container keeping the browse/triage table visible
 * beside a sticky right-hand `InspectorCard` (`lg:flex-row`) and stacking
 * cleanly below on narrow viewports (`flex-col`).
 *
 * The inspector rail pins to the active scroll container (`lg:sticky lg:top-3
 * lg:self-start`) so selecting a row far down a long list opens the inspector
 * immediately in view, and resets internal inspector scroll position whenever
 * `selectedId` changes.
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
  inspectorClassName,
  'data-testid': testId,
}: MasterDetailLayoutProps) {
  const inspectorRailRef = React.useRef<HTMLDivElement>(null);
  const hasInspector =
    inspector !== null && inspector !== undefined && inspector !== false;

  useInspectorKeyboard({
    itemIds: itemIds ?? [],
    selectedId: onSelectId || onCloseInspector ? selectedId : null,
    onSelect: onSelectId ?? NOOP,
    onClose: onCloseInspector ?? NOOP,
    enabled: keyboardEnabled && Boolean(onSelectId || onCloseInspector),
  });

  // Reset inspector scrollTop whenever the selected row changes so the newly
  // inspected item always starts at the top of the card.
  useIsomorphicLayoutEffect(() => {
    const rail = inspectorRailRef.current;
    if (!hasInspector || !rail) return;
    rail.scrollTop = 0;
    rail
      .querySelectorAll<HTMLElement>('[data-inspector-body], [data-inspector-card]')
      .forEach((el) => {
        el.scrollTop = 0;
      });
  }, [selectedId, hasInspector]);

  // Adapt --inspector-offset when extra page banners or a nested scroll
  // container (such as Automation Runs) shrink the scrollport below 100dvh - 7rem.
  useIsomorphicLayoutEffect(() => {
    const rail = inspectorRailRef.current;
    if (!hasInspector || !rail || typeof window === 'undefined') return;

    const scrollContainer = findVerticalScrollContainer(rail);

    const setOffset = (next: string) => {
      if (rail.style.getPropertyValue('--inspector-offset') === next) return;
      if (next) {
        rail.style.setProperty('--inspector-offset', next);
      } else {
        rail.style.removeProperty('--inspector-offset');
      }
    };

    const updateOffset = () => {
      const inheritedOffset = rail.parentElement
        ? window.getComputedStyle(rail.parentElement).getPropertyValue('--inspector-offset').trim()
        : '';
      if (inheritedOffset) {
        setOffset('');
        return;
      }

      const viewportHeight = window.innerHeight;
      const scrollportHeight = scrollContainer?.clientHeight ?? 0;
      if (viewportHeight <= 0 || scrollportHeight <= 0) {
        setOffset('');
        return;
      }

      const firstChild = rail.firstElementChild;
      const childMarginTop =
        firstChild instanceof HTMLElement
          ? Math.max(0, parseFloat(window.getComputedStyle(firstChild).marginTop) || 0)
          : 0;

      const neededOffset = Math.ceil(
        viewportHeight - scrollportHeight + SCROLLPORT_VERTICAL_GUTTER_PX + childMarginTop,
      );
      if (neededOffset > DEFAULT_INSPECTOR_OFFSET_PX) {
        const maxSafeOffset = Math.max(
          DEFAULT_INSPECTOR_OFFSET_PX,
          viewportHeight - MIN_INSPECTOR_HEIGHT_PX,
        );
        setOffset(`${Math.min(neededOffset, maxSafeOffset)}px`);
      } else {
        setOffset('');
      }
    };

    updateOffset();

    const resizeObserver =
      scrollContainer && typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(updateOffset)
        : null;
    if (resizeObserver && scrollContainer) {
      resizeObserver.observe(scrollContainer);
    }
    window.addEventListener('resize', updateOffset);

    return () => {
      resizeObserver?.disconnect();
      window.removeEventListener('resize', updateOffset);
      rail.style.removeProperty('--inspector-offset');
    };
  }, [hasInspector]);

  const contextValue = React.useMemo<MasterDetailContextValue>(
    () => ({ selectedId }),
    [selectedId],
  );

  return (
    <div
      data-master-detail=""
      data-testid={testId}
      className={cn('flex flex-col gap-5 lg:flex-row lg:items-start', className)}
    >
      <div className={cn('min-w-0 flex-1', mainClassName)}>{children}</div>
      {hasInspector && (
        <div
          ref={inspectorRailRef}
          data-master-detail-inspector=""
          className={cn(
            'w-full shrink-0 empty:hidden lg:sticky lg:top-3 lg:w-auto lg:self-start',
            inspectorClassName,
          )}
        >
          <MasterDetailContext.Provider value={contextValue}>
            {inspector}
          </MasterDetailContext.Provider>
        </div>
      )}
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
  /** Optional identity key that resets internal scrollTop to 0 when changed. */
  scrollResetKey?: string | number | null;
  className?: string;
  'data-testid'?: string;
}

/**
 * Calm inline right-hand selection card matching nano's Baselines aesthetic:
 * single 1px border, semantic tokens across all 11 themes, zero dimmed
 * backdrop, zero shadows, concise header, scrollable 2-column facts body, and
 * quiet footer.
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
  scrollResetKey,
  className,
  'data-testid': testId,
}: InspectorCardProps) {
  const asideRef = React.useRef<HTMLElement>(null);
  const bodyRef = React.useRef<HTMLDivElement>(null);
  const masterDetail = React.useContext(MasterDetailContext);

  const computedAriaLabel =
    ariaLabel ?? (typeof title === 'string' && title.trim() ? `Inspector for ${title}` : 'Details inspector');
  const hasBody = children !== null && children !== undefined && children !== false;
  const hasFooter = footer != null || actions != null || onInspectFull != null;

  const primitiveTitle =
    typeof title === 'string' || typeof title === 'number' ? title : null;
  const effectiveResetKey =
    scrollResetKey !== undefined
      ? scrollResetKey
      : masterDetail?.selectedId != null
        ? masterDetail.selectedId
        : (primitiveTitle ?? ariaLabel ?? '');

  useIsomorphicLayoutEffect(() => {
    if (bodyRef.current) bodyRef.current.scrollTop = 0;
    if (asideRef.current) asideRef.current.scrollTop = 0;
  }, [effectiveResetKey]);

  return (
    <aside
      ref={asideRef}
      aria-label={computedAriaLabel}
      data-inspector-card=""
      data-testid={testId}
      className={cn(
        'flex w-full shrink-0 flex-col rounded-md border border-border bg-card/70 scrollbar-thin lg:max-h-[calc(100dvh-var(--inspector-offset,7rem))] lg:w-[320px] lg:overflow-y-auto lg:overscroll-contain xl:w-[340px]',
        className,
      )}
    >
      <div
        data-inspector-header=""
        className={cn(
          'flex shrink-0 items-start justify-between gap-2 px-4 pt-4',
          hasBody ? 'border-b border-border/60 pb-3' : hasFooter ? 'pb-3' : 'pb-4',
        )}
      >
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

      {hasBody && (
        <div
          ref={bodyRef}
          data-inspector-body=""
          tabIndex={0}
          className="min-h-0 flex-auto px-4 pt-3 pb-4 scrollbar-thin focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring lg:overflow-y-auto lg:overscroll-contain"
        >
          {children}
        </div>
      )}

      {hasFooter && (
        <div
          data-inspector-footer=""
          className="flex shrink-0 flex-col gap-2 border-t border-border/60 px-4 pt-3 pb-4"
        >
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
