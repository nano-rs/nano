// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Budget `maxArtifacts` across the 8 prevalence artifact buckets for the
 * Search Rarity scatter plot.
 *
 * Legacy ClickHouse-tracked kinds (`hashes`, `domains`, `ips`) receive
 * priority Tier-1 allocation via water-filling fair-share so high-cardinality
 * spool-only kinds (`processes`, `parentChildProcesses`, `srcIps`, `webSrcIps`,
 * `registeredDomains`) can never evict ClickHouse-tracked artifacts and no
 * single legacy kind can starve the others. Any remaining capacity flows to
 * Tier-2 extended spool kinds via the same fair-share allocation.
 */
export interface RarityArtifactSets {
  hashes: Set<string>;
  domains: Set<string>;
  ips: Set<string>;
  parentChildProcesses: Set<string>;
  processes: Set<string>;
  srcIps: Set<string>;
  webSrcIps: Set<string>;
  registeredDomains: Set<string>;
}

export interface RarityBudgetResult {
  hashes: string[];
  domains: string[];
  ips: string[];
  parentChildProcesses: string[];
  processes: string[];
  srcIps: string[];
  webSrcIps: string[];
  registeredDomains: string[];
  droppedCount: number;
}

function allocateFairShareTier(
  lists: string[][],
  budget: number,
): { kept: string[][]; remaining: number; dropped: number } {
  const taken = lists.map(() => 0);
  let remaining = Math.max(0, budget);

  while (remaining > 0) {
    const active: number[] = [];
    for (let i = 0; i < lists.length; i++) {
      if (taken[i] < lists[i].length) active.push(i);
    }
    if (active.length === 0) break;

    const share = Math.floor(remaining / active.length);
    if (share === 0) {
      for (const idx of active) {
        if (remaining === 0) break;
        taken[idx] += 1;
        remaining -= 1;
      }
      break;
    }

    for (const idx of active) {
      const grant = Math.min(share, lists[idx].length - taken[idx]);
      taken[idx] += grant;
      remaining -= grant;
    }
  }

  let dropped = 0;
  const kept = lists.map((list, i) => {
    dropped += list.length - taken[i];
    return list.slice(0, taken[i]);
  });
  return { kept, remaining, dropped };
}

export function allocateRarityArtifactBudget(
  sets: RarityArtifactSets,
  maxArtifacts: number,
): RarityBudgetResult {
  const tier1 = allocateFairShareTier(
    [Array.from(sets.hashes), Array.from(sets.domains), Array.from(sets.ips)],
    maxArtifacts,
  );
  const tier2 = allocateFairShareTier(
    [
      Array.from(sets.parentChildProcesses),
      Array.from(sets.processes),
      Array.from(sets.srcIps),
      Array.from(sets.webSrcIps),
      Array.from(sets.registeredDomains),
    ],
    tier1.remaining,
  );

  return {
    hashes: tier1.kept[0],
    domains: tier1.kept[1],
    ips: tier1.kept[2],
    parentChildProcesses: tier2.kept[0],
    processes: tier2.kept[1],
    srcIps: tier2.kept[2],
    webSrcIps: tier2.kept[3],
    registeredDomains: tier2.kept[4],
    droppedCount: tier1.dropped + tier2.dropped,
  };
}
