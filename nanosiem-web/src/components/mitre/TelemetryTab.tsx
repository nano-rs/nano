// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-5850 / NAN-6152: the Sources tab.
// Leads with the interactive CoveragePlanner strictly scoped to the tenant's
// actual onboarded and onboarding feeds, followed by enterprise recon/census
// bindings (when enabled) and live ATT&CK required data component readiness.

import { type ReactNode, useMemo } from 'react';

import { SectionLabel } from '@/components/ui/section-label';
import { Term } from '@/components/ui/term';
import { CoveragePlanner } from './CoveragePlanner';
import {
  type PlannerFeedInput,
  type PlannerFeedRow,
  matchingFeedsForSourceTypes,
} from './coverage-planner-model';
import { TelemetryDot } from './Legend';
import {
  type DataSourceReadiness,
  type TacticCoverage,
  type TechniqueCoverage,
  readinessOf,
} from './types';

export interface ComponentRow {
  id: string;
  name: string;
  readiness: DataSourceReadiness | 'unmapped' | 'missing';
  sourceTypes: string[];
  techniques: number;
}

const READINESS_RANK: Record<ComponentRow['readiness'], number> = {
  active: 0,
  stale: 1,
  unknown: 2,
  missing: 3,
  unmapped: 4,
};

/** Pure: aggregate ATT&CK required data components and their live readiness. */
function summarizeComponents(techniques: readonly TechniqueCoverage[]): ComponentRow[] {
  const comps = new Map<string, ComponentRow>();

  techniques.forEach((t) => {
    (t.data_sources ?? []).forEach((d) => {
      const key = d.id || d.name;
      const readiness: ComponentRow['readiness'] =
        d.mapping_known === false
          ? 'unmapped'
          : readinessOf(d) === 'unknown' && d.configured === false
            ? 'missing'
            : readinessOf(d);
      const row = comps.get(key) ?? {
        id: key,
        name: d.name,
        readiness,
        sourceTypes: [],
        techniques: 0,
      };
      if (READINESS_RANK[readiness] < READINESS_RANK[row.readiness]) row.readiness = readiness;
      (d.source_types ?? []).forEach((s) => {
        if (!row.sourceTypes.includes(s)) row.sourceTypes.push(s);
      });
      row.techniques += 1;
      comps.set(key, row);
    });
  });

  return [...comps.values()]
    .map((row) => ({
      ...row,
      sourceTypes: row.sourceTypes.sort(),
    }))
    .sort(
      (a, b) =>
        READINESS_RANK[a.readiness] - READINESS_RANK[b.readiness] ||
        b.techniques - a.techniques ||
        a.name.localeCompare(b.name),
    );
}

const TH =
  'sticky top-0 bg-background h-7 px-2 text-left font-medium text-[11px] text-muted-foreground border-b border-border whitespace-nowrap';
const TD = 'h-[26px] px-2 border-b border-border whitespace-nowrap';

function readinessText(r: ComponentRow['readiness']): string {
  switch (r) {
    case 'active':
      return 'active';
    case 'stale':
      return 'stale';
    case 'missing':
      return 'not configured';
    case 'unmapped':
      return 'no nano mapping';
    default:
      return 'health unknown';
  }
}

interface TelemetryTabProps {
  tactics?: readonly TacticCoverage[];
  techniques: TechniqueCoverage[];
  feeds: readonly PlannerFeedInput[];
  coveredTechniqueIds?: ReadonlySet<string>;
  canOnboard?: boolean;
  onConnectFeed?: (feed: PlannerFeedRow) => void;
  enterpriseSection?: ReactNode;
}

export function TelemetryTab({
  tactics,
  techniques,
  feeds,
  coveredTechniqueIds,
  canOnboard = false,
  onConnectFeed,
  enterpriseSection,
}: TelemetryTabProps) {
  const components = useMemo(() => summarizeComponents(techniques), [techniques]);

  return (
    <div
      className="flex-1 min-h-0 overflow-auto px-4 sm:px-5 pt-4 pb-8 space-y-8"
      data-testid="coverage-telemetry"
    >
      <CoveragePlanner
        coverageTechniques={techniques}
        coverageTactics={tactics}
        feeds={feeds}
        coveredTechniqueIds={coveredTechniqueIds}
        canOnboard={canOnboard}
        onConnectFeed={onConnectFeed}
      />

      {enterpriseSection}

      <section className="pt-4 border-t border-border">
        <SectionLabel className="mb-2">
          Required <Term id="data-component">data components</Term>{' '}
          <span className="font-mono text-[10.5px]">{components.length}</span>
        </SectionLabel>
        <table
          className="w-full border-collapse text-[11.5px]"
          data-testid="coverage-telemetry-components"
        >
          <thead>
            <tr>
              <th className={TH}>Data component</th>
              <th className={TH}>
                <Term id="telemetry-state">Readiness</Term>
              </th>
              <th className={`${TH} hidden md:table-cell`}>Your feeds</th>
              <th className={TH}>Techniques</th>
            </tr>
          </thead>
          <tbody>
            {components.map((row) => {
              const matched = matchingFeedsForSourceTypes(row.sourceTypes, feeds);
              const matchedText =
                matched.length > 0
                  ? matched
                      .map((f) => (f.origin === 'onboarding' ? `${f.name} (onboarding)` : f.name))
                      .join(', ')
                  : '-';
              return (
                <tr key={row.id} className="hover:bg-card">
                  <td className={TD}>{row.name}</td>
                  <td className={TD}>
                    <span className="inline-flex items-center gap-1.5 font-mono text-[10.5px]">
                      <TelemetryDot state={row.readiness} />
                      {readinessText(row.readiness)}
                    </span>
                  </td>
                  <td
                    className={`${TD} text-[11px] text-muted-foreground max-w-[320px] truncate hidden md:table-cell`}
                    title={matchedText}
                  >
                    {matchedText}
                  </td>
                  <td className={`${TD} font-mono text-[10.5px] tabular-nums`}>{row.techniques}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>
    </div>
  );
}
