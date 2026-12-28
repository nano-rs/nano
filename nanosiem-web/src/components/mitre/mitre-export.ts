// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * MITRE ATT&CK coverage export helpers (NAN-6152):
 * - ATT&CK Navigator v4.5 layer JSON
 * - RFC-4180 CSV with status, rule counts, and required log sources
 * - Print / PDF trigger
 */

import type { TacticCoverage, TechniqueCoverage } from './types';
import {
  type CoverageClass,
  type TechniqueLayers,
  killChainStatusLabel,
  telemetryLabel,
} from './layers';

export interface AttackNavigatorTechniqueEntry {
  techniqueID: string;
  tactic?: string;
  score: number;
  color: string;
  comment: string;
  enabled: boolean;
  showSubtechniques: boolean;
}

export interface AttackNavigatorLayer {
  name: string;
  versions: {
    attack: string;
    navigator: string;
    layer: string;
  };
  domain: 'enterprise-attack';
  description: string;
  sorting: number;
  layout: {
    layout: 'side';
    aggregateFunction: 'average';
    showID: boolean;
    showName: boolean;
    showAggregateScores: boolean;
    countUnscored: boolean;
  };
  hideDisabled: boolean;
  techniques: AttackNavigatorTechniqueEntry[];
  gradient: {
    colors: string[];
    minValue: number;
    maxValue: number;
  };
  legendItems: Array<{ label: string; color: string }>;
}

const NAVIGATOR_STYLE: Record<CoverageClass, { score: number; color: string }> = {
  both: { score: 3, color: '#2dd4bf' },
  detected: { score: 2, color: '#60a5fa' },
  hunted: { score: 1, color: '#a78bfa' },
  huntable: { score: 1, color: '#f59e0b' },
  blind: { score: 0, color: '#4b5563' },
  unmapped: { score: 0, color: '#374151' },
};

function normalizeAttackVersion(raw: string | null | undefined): string {
  if (!raw) return '19.1';
  const cleaned = raw.trim().replace(/^v/i, '');
  return cleaned || '19.1';
}

export interface CoverageExportInput {
  techniques: readonly TechniqueCoverage[];
  factsById: ReadonlyMap<string, TechniqueLayers>;
  tacticsById: ReadonlyMap<string, TacticCoverage>;
  huntLayer: boolean;
  version?: string | null;
}

export function buildAttackNavigatorLayer({
  techniques,
  factsById,
  tacticsById,
  huntLayer,
  version,
}: CoverageExportInput): AttackNavigatorLayer {
  const entries: AttackNavigatorTechniqueEntry[] = [];
  let coveredCount = 0;

  for (const tech of techniques) {
    const facts = factsById.get(tech.technique_id);
    if (!facts) continue;
    if (facts.live > 0) coveredCount += 1;

    const style = NAVIGATOR_STYLE[facts.cls];
    const status = killChainStatusLabel(facts.cls, huntLayer);
    const ruleNames = (tech.rules || []).map((r) => `${r.name} (${r.mode})`).join(', ');
    const commentParts = [
      `Status: ${status}`,
      `Live rules: ${facts.live}`,
      `Telemetry: ${telemetryLabel(facts.t)}`,
    ];
    if (ruleNames) commentParts.push(`Rules: ${ruleNames}`);
    const comment = commentParts.join(' | ');

    const tacticShortNames = tech.tactic_ids
      .map((tid) => tacticsById.get(tid)?.short_name)
      .filter((s): s is string => Boolean(s));

    if (tacticShortNames.length === 0) {
      entries.push({
        techniqueID: tech.technique_id,
        score: style.score,
        color: style.color,
        comment,
        enabled: true,
        showSubtechniques: !tech.is_subtechnique,
      });
    } else {
      for (const shortName of tacticShortNames) {
        entries.push({
          techniqueID: tech.technique_id,
          tactic: shortName,
          score: style.score,
          color: style.color,
          comment,
          enabled: true,
          showSubtechniques: !tech.is_subtechnique,
        });
      }
    }
  }

  const legendItems = huntLayer
    ? [
        { label: 'Rule + hunted', color: NAVIGATOR_STYLE.both.color },
        { label: 'Has a rule', color: NAVIGATOR_STYLE.detected.color },
        { label: 'Hunted', color: NAVIGATOR_STYLE.hunted.color },
        { label: 'Ready to cover', color: NAVIGATOR_STYLE.huntable.color },
        { label: 'No telemetry', color: NAVIGATOR_STYLE.blind.color },
      ]
    : [
        { label: 'Has a rule', color: NAVIGATOR_STYLE.detected.color },
        { label: 'Ready to cover', color: NAVIGATOR_STYLE.huntable.color },
        { label: 'No telemetry', color: NAVIGATOR_STYLE.blind.color },
      ];

  return {
    name: 'nano MITRE ATT&CK coverage',
    versions: {
      attack: normalizeAttackVersion(version),
      navigator: '4.9.5',
      layer: '4.5',
    },
    domain: 'enterprise-attack',
    description: `Exported from nano (${coveredCount} of ${techniques.length} techniques with live rules).`,
    sorting: 0,
    layout: {
      layout: 'side',
      aggregateFunction: 'average',
      showID: true,
      showName: true,
      showAggregateScores: false,
      countUnscored: false,
    },
    hideDisabled: false,
    techniques: entries,
    gradient: {
      colors: ['#4b5563', '#f59e0b', '#60a5fa', '#2dd4bf'],
      minValue: 0,
      maxValue: 3,
    },
    legendItems,
  };
}

/** Escape a CSV field and neutralize spreadsheet formula prefixes. */
function csvCell(value: string | number): string {
  let str = String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildTechniqueCsv({
  techniques,
  factsById,
  tacticsById,
  huntLayer,
}: CoverageExportInput): string {
  const header = [
    'Technique ID',
    'Name',
    'Parent ID',
    'Tactics',
    'Status',
    'Live rules',
    'Staging rules',
    'Telemetry',
    'Log sources',
    'Rules',
  ];
  const lines = [header.map(csvCell).join(',')];

  const sorted = [...techniques].sort((a, b) => a.technique_id.localeCompare(b.technique_id));
  for (const tech of sorted) {
    const facts = factsById.get(tech.technique_id);
    if (!facts) continue;
    const tacticNames = tech.tactic_ids
      .map((tid) => tacticsById.get(tid)?.tactic_name ?? tid)
      .join('; ');
    const sourceTypes = [
      ...new Set(
        (tech.data_sources ?? []).flatMap((d) =>
          d.source_types && d.source_types.length > 0 ? d.source_types : [d.name],
        ),
      ),
    ].join('; ');
    const rules = (tech.rules ?? []).map((r) => `${r.name} [${r.mode}]`).join('; ');

    lines.push(
      [
        tech.technique_id,
        tech.technique_name,
        tech.parent_id ?? '',
        tacticNames,
        killChainStatusLabel(facts.cls, huntLayer),
        facts.live,
        facts.staging,
        telemetryLabel(facts.t),
        sourceTypes,
        rules,
      ]
        .map(csvCell)
        .join(','),
    );
  }

  return `${lines.join('\n')}\n`;
}

export function downloadTextFile(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.rel = 'noopener';
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function printCoverageReport(): void {
  if (typeof window !== 'undefined' && typeof window.print === 'function') {
    window.print();
  }
}
