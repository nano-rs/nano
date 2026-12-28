// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { unifiedCoverageFixture, fixtureHuntLayerMap } from './__fixtures__/unified-coverage';
import { techniqueLayers } from './layers';
import { buildAttackNavigatorLayer, buildTechniqueCsv } from './mitre-export';
import type { TechniqueCoverage } from './types';

function makeInput(huntLayer = true) {
  const { coverage, hunts } = unifiedCoverageFixture;
  const huntMap = fixtureHuntLayerMap(hunts);
  const tacticsById = new Map(coverage.tactics.map((t) => [t.tactic_id, t]));
  const factsById = new Map(
    coverage.techniques.map((t) => [
      t.technique_id,
      techniqueLayers(t, huntLayer ? huntMap.get(t.technique_id) ?? null : null, 30),
    ]),
  );
  return {
    techniques: coverage.techniques,
    factsById,
    tacticsById,
    huntLayer,
    version: 'v19.1',
  };
}

describe('buildAttackNavigatorLayer', () => {
  it('produces a valid ATT&CK Navigator v4.5 enterprise layer with scores and legend items', () => {
    const layer = buildAttackNavigatorLayer(makeInput(true));
    expect(layer.domain).toBe('enterprise-attack');
    expect(layer.versions).toEqual({ attack: '19.1', navigator: '4.9.5', layer: '4.5' });
    expect(layer.legendItems.map((i) => i.label)).toContain('Rule + hunted');

    const ps = layer.techniques.find((t) => t.techniqueID === 'T1059.001');
    expect(ps?.tactic).toBe('execution');
    expect(ps?.score).toBe(3);
    expect(ps?.comment).toContain('Rule + hunted');
  });

  it('omits hunt-only legend items in open-core mode', () => {
    const layer = buildAttackNavigatorLayer(makeInput(false));
    expect(layer.legendItems.map((i) => i.label)).toEqual([
      'Has a rule',
      'Ready to cover',
      'No telemetry',
    ]);
  });
});

describe('buildTechniqueCsv', () => {
  it('exports headers, status, rules, and protects against CSV formula injection', () => {
    const input = makeInput(false);
    const malicious: TechniqueCoverage = {
      ...input.techniques[0],
      technique_id: 'T9999',
      technique_name: '=CMD|calc',
      rules: [
        {
          id: 'r1',
          name: '+formula_rule',
          severity: 'high',
          mode: 'alerting',
        },
      ],
    };
    const facts = new Map(input.factsById);
    facts.set('T9999', techniqueLayers(malicious, null, 30));

    const csv = buildTechniqueCsv({
      ...input,
      techniques: [...input.techniques, malicious],
      factsById: facts,
    });
    const lines = csv.trim().split('\n');
    expect(lines[0]).toBe(
      'Technique ID,Name,Parent ID,Tactics,Status,Live rules,Staging rules,Telemetry,Log sources,Rules',
    );
    const t9999Line = lines.find((l) => l.startsWith('T9999,'));
    expect(t9999Line).toContain("'=CMD|calc");
    expect(t9999Line).toContain("'+formula_rule [alerting]");
  });
});
