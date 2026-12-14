// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { allocateRarityArtifactBudget } from './rarity-budget';

const makeSet = (prefix: string, count: number) =>
  new Set(Array.from({ length: count }, (_, i) => `${prefix}-${i}`));

describe('allocateRarityArtifactBudget', () => {
  it('never lets processes or parentChildProcesses evict ClickHouse-tracked hashes, domains, or ips', () => {
    const res = allocateRarityArtifactBudget(
      {
        hashes: makeSet('h', 50),
        domains: makeSet('d', 300),
        ips: makeSet('ip', 200),
        parentChildProcesses: makeSet('pc', 800),
        processes: makeSet('p', 800),
        srcIps: makeSet('sip', 100),
        webSrcIps: makeSet('wip', 100),
        registeredDomains: makeSet('rd', 100),
      },
      1000,
    );

    // Every Tier-1 ClickHouse-tracked artifact is preserved 100%.
    expect(res.hashes).toHaveLength(50);
    expect(res.domains).toHaveLength(300);
    expect(res.ips).toHaveLength(200);

    // Remaining 450 slots are fairly split across Tier-2 kinds (450 / 5 = 90 each).
    expect(res.parentChildProcesses).toHaveLength(90);
    expect(res.processes).toHaveLength(90);
    expect(res.srcIps).toHaveLength(90);
    expect(res.webSrcIps).toHaveLength(90);
    expect(res.registeredDomains).toHaveLength(90);

    const totalKept =
      res.hashes.length +
      res.domains.length +
      res.ips.length +
      res.parentChildProcesses.length +
      res.processes.length +
      res.srcIps.length +
      res.webSrcIps.length +
      res.registeredDomains.length;
    expect(totalKept).toBe(1000);
    expect(res.droppedCount).toBe(50 + 300 + 200 + 800 + 800 + 100 + 100 + 100 - 1000);
  });

  it('fair-shares Tier-1 budget so a flood of domains cannot starve hashes or ips', () => {
    const res = allocateRarityArtifactBudget(
      {
        hashes: makeSet('h', 10),
        domains: makeSet('d', 1200),
        ips: makeSet('ip', 400),
        parentChildProcesses: makeSet('pc', 50),
        processes: makeSet('p', 50),
        srcIps: new Set(),
        webSrcIps: new Set(),
        registeredDomains: new Set(),
      },
      1000,
    );

    expect(res.hashes).toHaveLength(10);
    expect(res.ips).toHaveLength(400);
    expect(res.domains).toHaveLength(590);
    expect(res.processes).toHaveLength(0);
    expect(res.parentChildProcesses).toHaveLength(0);
    expect(res.droppedCount).toBe(1200 - 590 + 50 + 50);
  });

  it('keeps everything with droppedCount 0 when under the ceiling', () => {
    const res = allocateRarityArtifactBudget(
      {
        hashes: makeSet('h', 5),
        domains: makeSet('d', 10),
        ips: makeSet('ip', 4),
        parentChildProcesses: makeSet('pc', 3),
        processes: makeSet('p', 6),
        srcIps: makeSet('sip', 2),
        webSrcIps: makeSet('wip', 2),
        registeredDomains: makeSet('rd', 8),
      },
      1000,
    );

    expect(res.droppedCount).toBe(0);
    expect(res.hashes).toHaveLength(5);
    expect(res.domains).toHaveLength(10);
    expect(res.ips).toHaveLength(4);
    expect(res.parentChildProcesses).toHaveLength(3);
    expect(res.processes).toHaveLength(6);
    expect(res.srcIps).toHaveLength(2);
    expect(res.webSrcIps).toHaveLength(2);
    expect(res.registeredDomains).toHaveLength(8);
  });
});
