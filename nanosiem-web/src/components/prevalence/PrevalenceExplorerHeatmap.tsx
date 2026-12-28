// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo, useState } from 'react';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import type { ArtifactExplorerItem } from '@/lib/api/types';
import { expandPackedDaily } from '@/lib/date-utils';

interface PrevalenceExplorerHeatmapProps {
  artifacts: ArtifactExplorerItem[];
  timeWindow: string;
  onArtifactClick?: (artifact: ArtifactExplorerItem) => void;
}

/**
 * Build 30 date columns for the heatmap — always shows last 30 days.
 * NAN-6140: UTC days throughout; the `iso` key is a UTC date, so the label and
 * the day stepping must be UTC too (local getters put the wrong label on the
 * column for viewers off UTC).
 */
function buildDateColumns(now: Date = new Date()): { iso: string; label: string }[] {
  const days: { iso: string; label: string }[] = [];

  for (let i = 29; i >= 0; i--) {
    const d = new Date(now);
    d.setUTCDate(d.getUTCDate() - i);
    const iso = d.toISOString().slice(0, 10);
    const label = `${d.getUTCMonth() + 1}/${d.getUTCDate()}`;
    days.push({ iso, label });
  }
  return days;
}

/** Cell color for an intensity in [0, 1]; tokens, so it works in every theme. */
// eslint-disable-next-line react-refresh/only-export-components -- the page legend uses the same scale
export function heatmapCellColor(intensity: number, isRare: boolean): string {
  if (intensity <= 0) return 'var(--muted)';
  const strength = Math.round(25 + Math.min(1, intensity) * 75);
  return `color-mix(in srgb, var(${isRare ? '--destructive' : '--primary'}) ${strength}%, transparent)`;
}

/**
 * Artifact Prevalence Explorer Heatmap
 *
 * CSS Grid heatmap showing artifact activity over time.
 * Y-axis: artifact names, X-axis: dates (bottom), cells: square colored blocks.
 * Rare artifacts use the destructive token, common ones the primary token.
 */
export function PrevalenceExplorerHeatmap({
  artifacts,
  onArtifactClick,
}: PrevalenceExplorerHeatmapProps) {
  const [hoveredCell, setHoveredCell] = useState<{ row: number; col: number } | null>(null);

  const { dateColumns, grid, globalMax } = useMemo(() => {
    const cols = buildDateColumns();

    let max = 1;
    const rows = artifacts.map((artifact) => {
      const countMap = new Map<string, number>();
      // daily_counts is now a packed dense array keyed off daily_start.
      for (const dc of expandPackedDaily(artifact.daily_counts, artifact.daily_start)) {
        countMap.set(dc.date, dc.count);
      }
      const cells = cols.map((col) => {
        const value = countMap.get(col.iso) ?? 0;
        if (value > max) max = value;
        return value;
      });
      return { artifact, cells };
    });

    return { dateColumns: cols, grid: rows, globalMax: max };
  }, [artifacts]);

  if (artifacts.length === 0) {
    return (
      <div className="p-8 text-center text-[12.5px] text-muted-foreground">
        No artifacts to display in heatmap
      </div>
    );
  }

  const showEveryNth = dateColumns.length > 14 ? Math.ceil(dateColumns.length / 10) : 1;

  return (
    <TooltipProvider delayDuration={100}>
      <div className="overflow-x-auto">
        <div className="min-w-[600px]">
          {/* Artifact rows */}
          <div className="space-y-[2px]">
            {grid.map((row, rowIdx) => (
              <div
                key={`${row.artifact.artifact_type}:${row.artifact.artifact}`}
                className="flex items-center gap-1 group cursor-pointer hover:bg-card/50 rounded-sm transition-colors"
                onClick={() => onArtifactClick?.(row.artifact)}
              >
                {/* Artifact label */}
                <Tooltip>
                  <TooltipTrigger asChild>
                    <div className="w-[176px] flex-shrink-0 truncate text-[11.5px] font-mono text-muted-foreground group-hover:text-foreground px-2 py-0.5 transition-colors">
                      {row.artifact.artifact}
                    </div>
                  </TooltipTrigger>
                  <TooltipContent side="right" className="bg-card border-border max-w-xs">
                    <p className="font-mono text-[11.5px] break-all">{row.artifact.artifact}</p>
                    <p className="text-muted-foreground text-[11px] mt-1">
                      {row.artifact.host_count} hosts, {row.artifact.total_occurrences} total
                    </p>
                  </TooltipContent>
                </Tooltip>

                {/* Heatmap cells */}
                <div className="flex flex-1 gap-[2px]">
                  {row.cells.map((value, colIdx) => {
                    const intensity = value / globalMax;
                    const isRare = row.artifact.is_rare;
                    const isHovered = hoveredCell?.row === rowIdx && hoveredCell?.col === colIdx;

                    return (
                      <Tooltip key={colIdx}>
                        <TooltipTrigger asChild>
                          <div
                            className="flex-1 rounded-[2px] transition-all"
                            style={{
                              height: '28px',
                              backgroundColor: heatmapCellColor(intensity, isRare),
                              transform: isHovered ? 'scale(1.1)' : undefined,
                              zIndex: isHovered ? 10 : undefined,
                            }}
                            onMouseEnter={() => setHoveredCell({ row: rowIdx, col: colIdx })}
                            onMouseLeave={() => setHoveredCell(null)}
                          />
                        </TooltipTrigger>
                        <TooltipContent
                          side="top"
                          className="bg-card border-border text-[11.5px] px-2 py-1"
                        >
                          <p className="font-mono text-[11px] text-muted-foreground truncate max-w-[200px]">
                            {row.artifact.artifact}
                          </p>
                          <p className="text-muted-foreground">{dateColumns[colIdx].label}</p>
                          <p className="text-foreground font-medium">{value.toLocaleString()} events</p>
                        </TooltipContent>
                      </Tooltip>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>

          {/* Date labels — bottom */}
          <div className="flex items-start mt-1 pl-[180px] gap-[2px]">
            {dateColumns.map((col, i) => (
              <div
                key={col.iso}
                className="flex-1 text-center text-[11px] text-muted-foreground leading-tight"
              >
                {i % showEveryNth === 0 ? col.label : ''}
              </div>
            ))}
          </div>
        </div>
      </div>
    </TooltipProvider>
  );
}
