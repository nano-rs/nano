// SPDX-License-Identifier: AGPL-3.0-or-later

import { ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';

export interface LiveCoverageSummary {
  visibleCount: number;
  totalTechniques: number;
  coveredByRulesCount: number;
  migrationTechniqueCount: number;
}

export interface LiveCoverageStripProps {
  summary: LiveCoverageSummary;
  onOpenPlanner: () => void;
  className?: string;
}

export function LiveCoverageStrip({
  summary,
  onOpenPlanner,
  className,
}: LiveCoverageStripProps) {
  return (
    <div
      data-testid="migration-coverage-strip"
      className={
        className ??
        'mb-6 rounded-md border border-border bg-card px-4 py-3 flex flex-wrap items-center justify-between gap-3'
      }
    >
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px] text-muted-foreground">
        <span className="inline-flex items-center gap-1.5 font-medium text-foreground">
          <ShieldCheck
            className="w-4 h-4 text-primary shrink-0"
            strokeWidth={1.5}
            aria-hidden="true"
          />
          <span>Live migration coverage</span>
        </span>
        <span className="tabular-nums" data-testid="migration-coverage-visible">
          <span className="font-mono text-[12px] text-foreground">
            {summary.visibleCount}/{summary.totalTechniques}
          </span>{' '}
          techniques visible
        </span>
        <span className="tabular-nums" data-testid="migration-coverage-rules">
          <span className="font-mono text-[12px] text-foreground">
            {summary.coveredByRulesCount}
          </span>{' '}
          covered by rules
        </span>
        {summary.migrationTechniqueCount > 0 && (
          <span className="tabular-nums text-[12px]">
            <span className="font-mono text-[11.5px] text-primary">
              +{summary.migrationTechniqueCount}
            </span>{' '}
            from migrated rules
          </span>
        )}
      </div>

      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={onOpenPlanner}
        data-testid="open-coverage-planner-btn"
        className="h-8 px-3 text-[12px] font-medium shrink-0"
      >
        Coverage impact
      </Button>
    </div>
  );
}
