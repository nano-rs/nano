// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * DetailSheet / FormSheet — the canonical right-side flyout (NAN-3209).
 *
 * Use a sheet to inspect or edit an object in context, for drill-downs, for
 * forms with more than 3 fields, and for wizards acting on the page's
 * selection. Confirmations, destructive actions, short pick-lists and forms
 * with 3 or fewer fields stay centered Dialogs (`ConfirmDialog` / `Dialog`).
 *
 * Chrome (CLAUDE.md UI conventions):
 *   header  breadcrumb (mono 11px) → title (16px) + actions + 28px close → description → meta row
 *   sub     optional `subheader` slot under the header (tabs, filters)
 *   body    scroll region, px-6 py-4
 *   footer  sticky border-t bar, right-aligned
 *   sizes   sm 420 | md 560 | lg 760 | xl 960, clamped to calc(100vw-24px);
 *           bottom sheet below the mobile breakpoint
 *   frame   bg-card, one 1px border, overlay shadow only, light blur-free scrim
 *
 * Focus trap and Esc come from Radix Dialog. `guardDirty` intercepts every
 * close path the user can trigger (Esc, outside click, header X, FormSheet
 * Cancel) and asks before discarding. Programmatic closes (the caller setting
 * `open=false` after a successful save) are never intercepted.
 */

import * as React from 'react';
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { Button } from '@/components/ui/button';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useIsMobile } from '@/hooks/use-mobile';
import { cn } from '@/lib/utils';

export type DetailSheetSize = 'sm' | 'md' | 'lg' | 'xl';

// sm 420 | md 560 | lg 760 | xl 960. Literal class strings so Tailwind's scanner picks them up.
const SIZE_CLS: Record<DetailSheetSize, string> = {
  sm: 'w-[420px] max-w-[calc(100vw-24px)] sm:max-w-[calc(100vw-24px)]',
  md: 'w-[560px] max-w-[calc(100vw-24px)] sm:max-w-[calc(100vw-24px)]',
  lg: 'w-[760px] max-w-[calc(100vw-24px)] sm:max-w-[calc(100vw-24px)]',
  xl: 'w-[960px] max-w-[calc(100vw-24px)] sm:max-w-[calc(100vw-24px)]',
};

interface DetailSheetContextValue {
  /** Close through the dirty guard (use for in-body Cancel / Done buttons). */
  requestClose: () => void;
}

const DetailSheetContext = React.createContext<DetailSheetContextValue | null>(null);

/** Access the enclosing sheet's guarded close. */
// eslint-disable-next-line react-refresh/only-export-components -- hook is part of the primitive's API
export function useDetailSheet(): DetailSheetContextValue {
  const ctx = React.useContext(DetailSheetContext);
  if (!ctx) throw new Error('useDetailSheet must be used inside <DetailSheet>');
  return ctx;
}

export interface DetailSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  size?: DetailSheetSize;
  /** Mono trail above the title, e.g. `['Risk', 'host']`. */
  breadcrumb?: React.ReactNode[];
  /** Rendered as the Radix `SheetTitle` (a11y name). */
  title: React.ReactNode;
  /** Optional leading icon in the title row. */
  icon?: React.ReactNode;
  /** Short prose under the title; also the a11y description. */
  description?: React.ReactNode;
  /** Mono meta row under the title (IDs, counts, timestamps). */
  meta?: React.ReactNode;
  /** Set `sans` when the meta row is words rather than machine values. */
  metaFont?: 'mono' | 'sans';
  /** Fixed row between the header and the scroll body, e.g. tabs. */
  subheader?: React.ReactNode;
  /** Header-right controls, left of the close button. */
  actions?: React.ReactNode;
  /** Sticky footer content (right-aligned). */
  footer?: React.ReactNode;
  /** When true, user-initiated closes ask before discarding. */
  guardDirty?: boolean;
  discardTitle?: string;
  discardDescription?: React.ReactNode;
  /** Classes on the sheet frame. */
  className?: string;
  /** Classes on the scroll body (e.g. `p-0` for full-bleed tables). */
  bodyClassName?: string;
  /**
   * Scrim behind the sheet. `light` (default) dims the page; `none` keeps the
   * page fully visible (e.g. the support flyout, written about the page behind it).
   */
  scrim?: 'light' | 'none';
  /**
   * When false, a click outside the sheet does not close it (Esc and the X
   * still do). Use with `scrim="none"`, where the page looks clickable and a
   * stray click would otherwise discard the form.
   */
  dismissOnOutsideClick?: boolean;
  /**
   * Radix `onOpenAutoFocus`: call `preventDefault()` and focus a field to pick
   * the initial focus (otherwise the first tabbable, the header close button).
   */
  onOpenAutoFocus?: (event: Event) => void;
  /** Force a side; defaults to right (bottom below the mobile breakpoint). */
  side?: 'right' | 'bottom';
  /** Test hook, set on the sheet frame. */
  'data-testid'?: string;
  children?: React.ReactNode;
}

function CloseIcon() {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.5}
      strokeLinecap="round"
      strokeLinejoin="round"
      className="h-4 w-4"
    >
      <path d="M6 6l12 12M18 6L6 18" />
    </svg>
  );
}

export function DetailSheet({
  open,
  onOpenChange,
  size = 'md',
  breadcrumb,
  title,
  icon,
  description,
  meta,
  metaFont = 'mono',
  subheader,
  actions,
  footer,
  guardDirty = false,
  discardTitle = 'Discard unsaved changes?',
  discardDescription = 'Closing this panel will lose the changes you made.',
  className,
  bodyClassName,
  scrim = 'light',
  dismissOnOutsideClick = true,
  onOpenAutoFocus,
  side,
  'data-testid': testId,
  children,
}: DetailSheetProps) {
  const isMobile = useIsMobile();
  const resolvedSide = side ?? (isMobile ? 'bottom' : 'right');
  const [confirmOpen, setConfirmOpen] = React.useState(false);

  const requestClose = React.useCallback(() => {
    if (guardDirty) {
      setConfirmOpen(true);
      return;
    }
    onOpenChange(false);
  }, [guardDirty, onOpenChange]);

  const handleOpenChange = React.useCallback(
    (next: boolean) => {
      if (next) {
        onOpenChange(true);
        return;
      }
      requestClose();
    },
    [onOpenChange, requestClose],
  );

  const ctx = React.useMemo(() => ({ requestClose }), [requestClose]);
  const crumbs = breadcrumb?.filter((c) => c != null && c !== '') ?? [];

  return (
    <>
      <Sheet open={open} onOpenChange={handleOpenChange}>
        <SheetContent
          side={resolvedSide}
          hideClose
          overlayClassName={scrim === 'none' ? 'bg-transparent backdrop-blur-none' : 'bg-black/40 backdrop-blur-none'}
          data-detail-sheet=""
          {...(dismissOnOutsideClick ? {} : { onPointerDownOutside: (e: Event) => e.preventDefault() })}
          onOpenAutoFocus={onOpenAutoFocus}
          data-size={size}
          data-testid={testId}
          className={cn(
            'flex flex-col gap-0 bg-card p-0 text-foreground shadow-xl',
            resolvedSide === 'right'
              ? SIZE_CLS[size]
              : 'max-h-[88vh] w-full rounded-t-md',
            className,
          )}
          // No description → tell Radix there is none instead of warning.
          {...(description == null ? { 'aria-describedby': undefined } : {})}
        >
          <DetailSheetContext.Provider value={ctx}>
            <header className="shrink-0 border-b border-border px-6 pb-4 pt-5">
              {crumbs.length > 0 && (
                <nav
                  aria-label="Breadcrumb"
                  className="mb-1.5 flex min-w-0 items-center gap-1.5 font-mono text-[11px] text-muted-foreground"
                >
                  {crumbs.map((crumb, i) => (
                    <React.Fragment key={i}>
                      {i > 0 && <span aria-hidden="true" className="opacity-60">/</span>}
                      <span className={cn('truncate', i === crumbs.length - 1 && 'text-foreground/80')}>
                        {crumb}
                      </span>
                    </React.Fragment>
                  ))}
                </nav>
              )}
              <div className="flex min-w-0 items-center gap-2">
                {icon && <span className="shrink-0 text-muted-foreground">{icon}</span>}
                <SheetTitle className="min-w-0 flex-1 truncate text-[16px] font-semibold leading-7 tracking-[-0.015em]">
                  {title}
                </SheetTitle>
                {actions && <div className="flex shrink-0 items-center gap-1.5">{actions}</div>}
                <button
                  type="button"
                  onClick={requestClose}
                  aria-label="Close"
                  className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                >
                  <CloseIcon />
                </button>
              </div>
              {description != null && (
                <SheetDescription className="mt-1 text-[12.5px] leading-[1.45] text-muted-foreground">
                  {description}
                </SheetDescription>
              )}
              {meta != null && (
                <div
                  data-slot="meta"
                  className={cn(
                    'mt-1 flex min-w-0 flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-muted-foreground',
                    metaFont === 'mono' && 'font-mono',
                  )}
                >
                  {meta}
                </div>
              )}
            </header>

            {subheader != null && (
              <div data-slot="subheader" className="shrink-0 border-b border-border px-6 py-1.5">
                {subheader}
              </div>
            )}

            <div className={cn('min-h-0 flex-1 overflow-y-auto overscroll-contain px-6 py-4 text-[12.5px]', bodyClassName)}>
              {children}
            </div>

            {footer != null && (
              <footer className="flex flex-wrap shrink-0 items-center justify-end gap-2 border-t border-border px-6 py-3">
                {footer}
              </footer>
            )}
          </DetailSheetContext.Provider>
        </SheetContent>
      </Sheet>
      <ConfirmDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        title={discardTitle}
        description={discardDescription}
        confirmLabel="Discard"
        cancelLabel="Keep editing"
        variant="danger"
        onConfirm={() => {
          setConfirmOpen(false);
          onOpenChange(false);
        }}
      />
    </>
  );
}

export interface FormSheetProps extends Omit<DetailSheetProps, 'footer'> {
  onSubmit: (event: React.FormEvent<HTMLFormElement>) => void;
  submitLabel?: React.ReactNode;
  cancelLabel?: React.ReactNode;
  /** Disables the buttons and shows a spinner on submit. */
  pending?: boolean;
  submitDisabled?: boolean;
  submitVariant?: 'default' | 'destructive';
  /** Extra footer content, left-aligned before Cancel / Submit (e.g. a Delete button). */
  footerStart?: React.ReactNode;
  /** Replaces the Cancel / Submit footer; `null` hides it (e.g. a one-time secret shown after submit). */
  footer?: React.ReactNode;
  /** When false, Enter in a field does not submit; only the button does. */
  submitOnEnter?: boolean;
  submitTestId?: string;
}

/**
 * DetailSheet with a form body and a Cancel / Submit footer. The submit
 * handler receives the native event with `preventDefault()` already called.
 * Cancel goes through the dirty guard.
 */
export function FormSheet({
  onSubmit,
  submitLabel = 'Save',
  cancelLabel = 'Cancel',
  pending = false,
  submitDisabled = false,
  submitVariant = 'default',
  footerStart,
  footer,
  submitOnEnter = true,
  submitTestId,
  children,
  ...sheet
}: FormSheetProps) {
  const formId = React.useId();
  const formRef = React.useRef<HTMLFormElement>(null);
  return (
    <DetailSheet
      {...sheet}
      footer={footer !== undefined ? footer : (
        <>
          {footerStart != null && <div className="mr-auto flex items-center gap-2">{footerStart}</div>}
          <FormSheetCancel label={cancelLabel} disabled={pending} />
          <Button
            type={submitOnEnter ? 'submit' : 'button'}
            form={formId}
            onClick={submitOnEnter ? undefined : () => formRef.current?.requestSubmit()}
            data-testid={submitTestId}
            size="sm"
            variant={submitVariant}
            disabled={pending || submitDisabled}
            className="h-8 text-[12px]"
          >
            {pending && <LoadingIcon className="h-[11px] w-[11px]" />}
            {submitLabel}
          </Button>
        </>
      )}
    >
      <form
        id={formId}
        ref={formRef}
        onKeyDown={(event) => {
          if (!submitOnEnter && event.key === 'Enter' && event.target instanceof HTMLInputElement) {
            event.preventDefault();
          }
        }}
        onSubmit={(event) => {
          event.preventDefault();
          if (pending || submitDisabled) return;
          onSubmit(event);
        }}
        className="contents"
      >
        {children}
      </form>
    </DetailSheet>
  );
}

function FormSheetCancel({ label, disabled }: { label: React.ReactNode; disabled: boolean }) {
  const { requestClose } = useDetailSheet();
  return (
    <Button
      type="button"
      size="sm"
      variant="outline"
      onClick={requestClose}
      disabled={disabled}
      className="h-8 text-[12px]"
    >
      {label}
    </Button>
  );
}
