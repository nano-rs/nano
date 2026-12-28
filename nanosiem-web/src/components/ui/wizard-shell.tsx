// SPDX-License-Identifier: AGPL-3.0-or-later

import {
  useCallback,
  useEffect,
  useRef,
  type KeyboardEvent,
  type MutableRefObject,
  type ReactNode,
  type RefObject,
} from 'react';
import { Check } from 'lucide-react';
import { Button, type ButtonProps } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import './wizard-shell.css';

export type WizardMotionDirection = 'fwd' | 'bak' | '';

export interface WizardStepItem {
  id: string;
  label: string;
  /** Replaces `label` once the step is completed and not active (e.g. "Okta", "Connected"). */
  answeredLabel?: string;
  /** Explicit completion override; defaults to steps before `activeStepId`. */
  completed?: boolean;
  /** Explicit disabled override; defaults to active and uncompleted future steps. */
  disabled?: boolean;
}

export interface WizardShellProps {
  title: string;
  steps: readonly WizardStepItem[];
  activeStepId: string;
  onStepSelect?: (stepId: string) => void;
  /** Optional subtle metadata shown beside the title (e.g. autosave indicator). */
  headerMeta?: ReactNode;
  /** Right-side header controls (e.g. Exit / Cancel / Back to list). */
  headerRight?: ReactNode;
  /** Accessible name for the stepper `<nav>`. Defaults to `<title> steps`. */
  navLabel?: string;
  /** Hide the center stepper (e.g. loading, prompt, or alternate non-stepped mode). */
  hideSteps?: boolean;
  motionDirection?: WizardMotionDirection;
  /** Key used to trigger directional slide transitions; defaults to `activeStepId`. */
  motionKey?: string | number;
  contentScrollRef?: RefObject<HTMLDivElement | null>;
  /** Pinned flush at the bottom of the shell when provided. */
  footer?: ReactNode;
  footerTestId?: string;
  children: ReactNode;
  dataTestId?: string;
  className?: string;
  contentClassName?: string;
}

export function WizardShell({
  title,
  steps,
  activeStepId,
  onStepSelect,
  headerMeta,
  headerRight,
  navLabel,
  hideSteps = false,
  motionDirection = '',
  motionKey,
  contentScrollRef,
  footer,
  footerTestId = 'wizard-sticky-footer',
  children,
  dataTestId,
  className,
  contentClassName,
}: WizardShellProps) {
  const internalScrollRef = useRef<HTMLDivElement | null>(null);
  const effectiveMotionKey = motionKey ?? activeStepId;
  const prevMotionKeyRef = useRef<string | number>(effectiveMotionKey);
  const activeIndex = steps.findIndex((s) => s.id === activeStepId);
  const showSteps = !hideSteps && steps.length > 0;

  const setScrollNode = useCallback(
    (node: HTMLDivElement | null) => {
      internalScrollRef.current = node;
      if (contentScrollRef) {
        (contentScrollRef as MutableRefObject<HTMLDivElement | null>).current = node;
      }
    },
    [contentScrollRef],
  );

  useEffect(() => {
    if (prevMotionKeyRef.current !== effectiveMotionKey) {
      prevMotionKeyRef.current = effectiveMotionKey;
      const scroller = internalScrollRef.current;
      if (scroller) scroller.scrollTop = 0;
    }
  }, [effectiveMotionKey]);

  const handleStepperKeyDown = useCallback((event: KeyboardEvent<HTMLOListElement>) => {
    if (
      event.key !== 'ArrowRight' &&
      event.key !== 'ArrowLeft' &&
      event.key !== 'Home' &&
      event.key !== 'End'
    ) {
      return;
    }
    const buttons = Array.from(
      event.currentTarget.querySelectorAll<HTMLButtonElement>('button:not(:disabled)'),
    );
    if (buttons.length === 0) return;
    const currentIndex = buttons.indexOf(document.activeElement as HTMLButtonElement);
    let nextIndex = 0;
    if (event.key === 'ArrowRight') {
      nextIndex = currentIndex < 0 ? 0 : (currentIndex + 1) % buttons.length;
    } else if (event.key === 'ArrowLeft') {
      nextIndex = currentIndex < 0 ? buttons.length - 1 : (currentIndex - 1 + buttons.length) % buttons.length;
    } else if (event.key === 'End') {
      nextIndex = buttons.length - 1;
    }
    event.preventDefault();
    buttons[nextIndex]?.focus();
  }, []);

  const motionClass =
    motionDirection === 'fwd'
      ? 'wizard-step-fwd'
      : motionDirection === 'bak'
        ? 'wizard-step-bak'
        : '';

  return (
    <div
      className={cn(
        'flex flex-col h-[calc(100%+1.5rem)] -m-3 overflow-hidden bg-background text-foreground',
        className,
      )}
      data-testid={dataTestId}
    >
      <header
        className="shrink-0 min-h-[56px] border-b border-border bg-card/40 px-4 sm:px-6 lg:px-8 py-2 flex items-center justify-between gap-4"
        data-testid="wizard-shell-header"
      >
        <div className="sm:min-w-[110px] flex items-center gap-2.5 min-w-0">
          <div
            className={cn(
              'text-[13px] font-medium text-foreground whitespace-nowrap',
              showSteps && 'hidden sm:block',
            )}
          >
            {title}
          </div>
          {headerMeta}
        </div>

        {showSteps && (
          <nav aria-label={navLabel ?? `${title} steps`} className="min-w-0">
            <ol
              className="flex items-center gap-1 list-none m-0 p-0"
              onKeyDown={handleStepperKeyDown}
            >
              {steps.map((step, idx) => {
                const isCurrent = step.id === activeStepId;
                const isCompleted = step.completed ?? (activeIndex >= 0 && idx < activeIndex);
                const isDisabled =
                  step.disabled !== undefined
                    ? step.disabled
                    : !onStepSelect || isCurrent || !isCompleted;
                const displayLabel =
                  isCompleted && !isCurrent && step.answeredLabel
                    ? step.answeredLabel
                    : step.label;

                return (
                  <li key={step.id}>
                    <button
                      type="button"
                      disabled={isDisabled}
                      aria-current={isCurrent ? 'step' : undefined}
                      data-testid={`wizard-step-btn-${step.id}`}
                      data-step-state={isCurrent ? 'active' : isCompleted ? 'completed' : 'upcoming'}
                      onClick={() => {
                        if (!isDisabled) onStepSelect?.(step.id);
                      }}
                      className={cn(
                        'min-h-[38px] px-2.5 rounded-md inline-flex items-center gap-2 text-[12.5px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                        isCurrent
                          ? 'text-foreground font-medium'
                          : isCompleted && !isDisabled
                            ? 'text-muted-foreground hover:bg-muted/50 hover:text-foreground cursor-pointer'
                            : isCompleted
                              ? 'text-muted-foreground cursor-default'
                              : 'text-muted-foreground/55 cursor-default',
                      )}
                    >
                      <span
                        className={cn(
                          'w-[22px] h-[22px] rounded-full inline-flex items-center justify-center text-[11px] font-semibold tabular-nums shrink-0',
                          isCurrent
                            ? 'bg-primary text-primary-foreground'
                            : isCompleted
                              ? 'bg-muted text-success'
                              : 'bg-muted text-muted-foreground',
                        )}
                        aria-hidden="true"
                      >
                        {isCompleted && !isCurrent ? (
                          <Check className="w-3 h-3" strokeWidth={2.2} />
                        ) : (
                          idx + 1
                        )}
                      </span>
                      <span
                        className={cn(
                          'whitespace-nowrap max-w-[160px] truncate',
                          !isCurrent && 'hidden md:inline',
                        )}
                      >
                        {displayLabel}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ol>
          </nav>
        )}

        <div className="sm:min-w-[110px] flex items-center justify-end gap-2 shrink-0">
          {headerRight}
        </div>
      </header>

      <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
        <div
          ref={setScrollNode}
          className="flex-1 min-h-0 overflow-y-auto flex flex-col scrollbar-thin"
          data-testid="wizard-shell-content"
        >
          <div
            key={effectiveMotionKey}
            className={cn('flex-1 flex flex-col min-h-0', motionClass, contentClassName)}
          >
            {children}
          </div>
        </div>

        {footer && (
          <footer
            data-testid={footerTestId}
            className="shrink-0 z-10 border-t border-border bg-card px-4 sm:px-6 lg:px-8 py-3.5 flex items-center justify-between gap-4"
          >
            {footer}
          </footer>
        )}
      </div>
    </div>
  );
}

export interface WizardFooterBarProps {
  backLabel?: string;
  onBack?: () => void;
  backDisabled?: boolean;
  backTestId?: string;
  extraLeft?: ReactNode;
  note?: ReactNode;
  noteTestId?: string;
  nextLabel?: ReactNode;
  onNext?: () => void;
  nextDisabled?: boolean;
  nextType?: 'button' | 'submit';
  nextForm?: string;
  nextVariant?: ButtonProps['variant'];
  nextTestId?: string;
  nextTitle?: string;
  extraRight?: ReactNode;
}

export function WizardFooterBar({
  backLabel = 'Back',
  onBack,
  backDisabled = false,
  backTestId = 'wizard-back-btn',
  extraLeft,
  note,
  noteTestId = 'wizard-footer-note',
  nextLabel,
  onNext,
  nextDisabled = false,
  nextType = 'button',
  nextForm,
  nextVariant = 'default',
  nextTestId = 'wizard-next-btn',
  nextTitle,
  extraRight,
}: WizardFooterBarProps) {
  return (
    <>
      <div className="flex items-center gap-3 min-w-0">
        {onBack && (
          <Button
            type="button"
            variant="outline"
            onClick={onBack}
            disabled={backDisabled}
            data-testid={backTestId}
            className="min-h-[40px] px-5 text-[13px] font-medium shrink-0"
          >
            {backLabel}
          </Button>
        )}
        {extraLeft}
      </div>

      <div className="flex items-center gap-3 ml-auto shrink-0">
        {note && (
          <span
            data-testid={noteTestId}
            className="hidden sm:inline text-[12.5px] text-muted-foreground"
          >
            {note}
          </span>
        )}
        {extraRight}
        {nextLabel && (
          <Button
            type={nextType}
            form={nextForm}
            variant={nextVariant}
            disabled={nextDisabled}
            onClick={onNext}
            title={nextTitle}
            data-testid={nextTestId}
            className="min-h-[40px] px-6 text-[13px] font-semibold gap-1.5"
          >
            {nextLabel}
          </Button>
        )}
      </div>
    </>
  );
}
