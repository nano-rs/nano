// SPDX-License-Identifier: AGPL-3.0-or-later

import { Check } from 'lucide-react';
import type { VendorKind } from '@/lib/api';
import { WIZARD_STEP_ORDER, type WizardStep } from './types';
import { getVendorUiMeta, pluralize } from './vendor-catalog';
import { cn } from '@/lib/utils';

export type { WizardStep };

export interface WizardHeaderProps {
  step: WizardStep;
  vendor: VendorKind | null;
  mode: 'api' | 'paste';
  selectedRuleCount: number;
  busy: boolean;
  hasMigratedRules: boolean;
  showingOnboarding: boolean;
  showingCoverage?: boolean;
  onJumpToStep: (step: 'vendor' | 'connect' | 'rules' | 'review') => void;
  onGoToTracker: () => void;
  onCloseOnboarding: () => void;
  onOpenCoverage?: () => void;
  onCloseCoverage?: () => void;
}

export function WizardHeader({
  step,
  vendor,
  mode,
  selectedRuleCount,
  busy,
  hasMigratedRules,
  showingOnboarding,
  showingCoverage = false,
  onJumpToStep,
  onGoToTracker,
  onCloseOnboarding,
  onOpenCoverage,
  onCloseCoverage,
}: WizardHeaderProps) {
  const inWizard = !showingOnboarding && !showingCoverage && step !== 'tracker';
  const stepIndex = WIZARD_STEP_ORDER.indexOf(step);
  const vendorName = vendor ? getVendorUiMeta(vendor).shortName : 'Your SIEM';

  const steps: ReadonlyArray<{
    id: 'vendor' | 'connect' | 'rules' | 'review';
    label: string;
  }> = [
    { id: 'vendor', label: stepIndex > 0 ? vendorName : 'Your SIEM' },
    { id: 'connect', label: stepIndex > 1 ? (mode === 'api' ? 'Connected' : 'Uploaded') : 'Connect' },
    { id: 'rules', label: stepIndex > 2 ? pluralize(selectedRuleCount, 'rule') : 'Choose rules' },
    { id: 'review', label: 'Review' },
  ];

  return (
    <header
      className="shrink-0 min-h-[56px] border-b border-border bg-card/40 px-4 sm:px-6 py-2 flex items-center justify-between gap-4"
      data-testid="migration-wizard-header"
    >
      <div
        className={cn(
          'min-w-[110px] text-[13px] font-medium text-foreground whitespace-nowrap',
          inWizard && 'hidden sm:block',
        )}
      >
        SIEM migration
      </div>

      {inWizard && (
        <nav aria-label="Migration steps" className="min-w-0">
          <ol className="flex items-center gap-1 list-none m-0 p-0">
            {steps.map((item, idx) => {
              const isCurrent = idx === stepIndex;
              const isCompleted = idx < stepIndex;
              const isDisabled = idx >= stepIndex || busy;

              return (
                <li key={item.id}>
                  <button
                    type="button"
                    disabled={isDisabled}
                    aria-current={isCurrent ? 'step' : undefined}
                    data-testid={`wizard-step-btn-${item.id}`}
                    onClick={() => {
                      if (!isDisabled) onJumpToStep(item.id);
                    }}
                    className={cn(
                      'min-h-[38px] px-2.5 rounded-md inline-flex items-center gap-2 text-[12.5px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                      isCurrent
                        ? 'text-foreground font-medium'
                        : isCompleted
                          ? 'text-muted-foreground hover:bg-muted/50 hover:text-foreground cursor-pointer'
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
                      {isCompleted ? (
                        <Check className="w-3 h-3" strokeWidth={2.2} />
                      ) : (
                        idx + 1
                      )}
                    </span>
                    <span
                      className={cn(
                        'whitespace-nowrap',
                        !isCurrent && 'hidden md:inline',
                      )}
                    >
                      {item.label}
                    </span>
                  </button>
                </li>
              );
            })}
          </ol>
        </nav>
      )}

      <div className="min-w-[110px] flex items-center justify-end gap-4">
        {showingCoverage ? (
          <button
            type="button"
            onClick={onCloseCoverage}
            data-testid="back-from-coverage-btn"
            className="min-h-[38px] text-[12.5px] font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm whitespace-nowrap"
          >
            {hasMigratedRules ? 'Your migration' : 'Back to wizard'}
          </button>
        ) : showingOnboarding ? (
          <button
            type="button"
            onClick={onCloseOnboarding}
            data-testid="back-from-onboarding-btn"
            className="min-h-[38px] text-[12.5px] font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm whitespace-nowrap"
          >
            {hasMigratedRules ? 'Your migration' : 'Rule migration wizard'}
          </button>
        ) : (
          <>
            {onOpenCoverage && (
              <button
                type="button"
                onClick={onOpenCoverage}
                disabled={busy}
                data-testid="open-coverage-impact-btn"
                className="min-h-[38px] text-[12.5px] font-medium text-muted-foreground hover:text-foreground disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm whitespace-nowrap"
              >
                Coverage impact
              </button>
            )}
            {inWizard && hasMigratedRules && (
              <button
                type="button"
                onClick={onGoToTracker}
                disabled={busy}
                data-testid="your-migration-btn"
                className="min-h-[38px] text-[12.5px] font-medium text-primary hover:underline disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm whitespace-nowrap"
              >
                Your migration
              </button>
            )}
          </>
        )}
      </div>
    </header>
  );
}
