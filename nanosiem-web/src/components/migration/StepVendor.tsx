// SPDX-License-Identifier: AGPL-3.0-or-later

import type { RefObject } from 'react';
import { ArrowRight } from 'lucide-react';
import type { VendorCatalogEntry, VendorKind } from '@/lib/api';
import { VendorLogo } from './VendorLogo';
import { getVendorUiMeta } from './vendor-catalog';
import { cn } from '@/lib/utils';

export interface StepVendorProps {
  vendors: readonly VendorCatalogEntry[];
  selectedVendor: VendorKind | null;
  headingRef: RefObject<HTMLHeadingElement | null>;
  motionClass: string;
  onPickVendor: (vendor: VendorCatalogEntry) => void;
}

export function StepVendor({
  vendors,
  selectedVendor,
  headingRef,
  motionClass,
  onPickVendor,
}: StepVendorProps) {
  return (
    <section
      className={cn(
        'w-full max-w-[1008px] mx-auto px-4 sm:px-6 pt-8 sm:pt-14 pb-12',
        motionClass,
      )}
      data-testid="wizard-step-vendor"
    >
      <h1
        ref={headingRef}
        tabIndex={-1}
        className="text-[26px] sm:text-[32px] font-semibold tracking-tight leading-[1.2] text-foreground text-balance focus:outline-none"
      >
        Where are your rules today?
      </h1>
      <p className="mt-2.5 mb-8 text-[14px] text-muted-foreground">
        Pick your current SIEM. We only read your rules, never your logs.
      </p>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5">
        {vendors.map((entry) => {
          const meta = getVendorUiMeta(entry.vendor);
          const isSelected = selectedVendor === entry.vendor;

          return (
            <button
              key={entry.vendor}
              type="button"
              data-testid={`vendor-tile-${entry.vendor}`}
              onClick={() => onPickVendor(entry)}
              className={cn(
                'group min-h-[92px] rounded-lg border bg-card px-4 py-4 flex items-center justify-between gap-3.5 text-left transition-colors hover:bg-muted/40 hover:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                isSelected ? 'border-primary bg-primary/[0.04]' : 'border-border',
              )}
            >
              <span className="flex items-center gap-3.5 min-w-0">
                <VendorLogo vendor={entry.vendor} size="md" />
                <span className="flex flex-col gap-0.5 min-w-0">
                  <span className="text-[15px] font-medium leading-snug text-foreground truncate">
                    {meta.shortName}
                  </span>
                  <span className="text-[12.5px] text-muted-foreground truncate">
                    {meta.subtitle}
                  </span>
                </span>
              </span>
              <ArrowRight
                className="w-4 h-4 shrink-0 text-muted-foreground transition-transform duration-150 group-hover:translate-x-1 group-hover:text-primary"
                strokeWidth={1.5}
                aria-hidden="true"
              />
            </button>
          );
        })}
      </div>
    </section>
  );
}
