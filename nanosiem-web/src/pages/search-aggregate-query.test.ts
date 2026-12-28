// SPDX-License-Identifier: AGPL-3.0-or-later

import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { checkIfAggregateQuery } from './search-aggregate-query';

/**
 * Every filter condition field name accepted by `| prevalence` in
 * `nanosiem-query/src/query/parser/commands_security.rs` (`PREVALENCE_FILTER_FIELD_NAMES`).
 */
const ALL_PREVALENCE_FILTER_ALIASES = [
  // Parent->child process
  'parent_child_process_prevalence',
  'parent_child_process_first_seen',
  'parent_child_prevalence',
  'parent_child_first_seen',
  'prevalence_parent_child',
  // Registered domain (eTLD+1)
  'registered_domain_prevalence',
  'registered_domain_first_seen',
  'prevalence_registered_domain',
  // Process basename
  'process_name_prevalence',
  'process_name_first_seen',
  'prevalence_process_name',
  'process_prevalence',
  'process_first_seen',
  // Web source IP (XFF / src fallback)
  'web_src_ip_prevalence',
  'web_src_ip_first_seen',
  'prevalence_web_src_ip',
  // Hash
  'prevalence_process_hash',
  'prevalence_file_hash',
  'hash_prevalence',
  'hash_first_seen',
  // Domain
  'prevalence_dest_domain',
  'prevalence_domain',
  'domain_prevalence',
  'domain_first_seen',
  // Destination IP
  'dest_ip_prevalence',
  'dest_ip_first_seen',
  'prevalence_dest_ip',
  'dst_ip_prevalence',
  'dst_ip_first_seen',
  'prevalence_dst_ip',
  'ip_prevalence',
  'ip_first_seen',
  // Source IP
  'src_ip_prevalence',
  'src_ip_first_seen',
  'prevalence_src_ip',
] as const;

const repoUrl = (rel: string) => new URL(`../../../${rel}`, import.meta.url);
const HAS_PARSER_SRC = existsSync(repoUrl('nanosiem-query/src/query/parser/commands_security.rs'));
const parserIt = HAS_PARSER_SRC ? it : it.skip;

describe('checkIfAggregateQuery — prevalence filter classification', () => {
  it('classifies all 35 documented parser prevalence filter aliases as non-aggregate queries', () => {
    const ops = ['<', '<=', '>', '>=', '=', '!='];
    for (const alias of ALL_PREVALENCE_FILTER_ALIASES) {
      for (const op of ops) {
        const q = `* | prevalence ${alias} ${op} 5`;
        expect(checkIfAggregateQuery(q), q).toBe(false);
        const tight = `* | prevalence ${alias}${op}5`;
        expect(checkIfAggregateQuery(tight), tight).toBe(false);
      }
      // Case-insensitive query input
      expect(checkIfAggregateQuery(`* | PREVALENCE ${alias.toUpperCase()} <= 2`), alias).toBe(false);
    }
  });

  parserIt('stays in sync with PREVALENCE_FILTER_FIELD_NAMES in commands_security.rs', () => {
    const src = readFileSync(repoUrl('nanosiem-query/src/query/parser/commands_security.rs'), 'utf8');
    const block = src.match(/const PREVALENCE_FILTER_FIELD_NAMES:\s*&\[&str\]\s*=\s*&\[([\s\S]*?)\];/);
    expect(block, 'PREVALENCE_FILTER_FIELD_NAMES block found').toBeTruthy();
    const parserNames = [...block![1].matchAll(/"([a-z0-9_]+)"/g)].map((m) => m[1]);
    expect(parserNames.length).toBeGreaterThanOrEqual(35);
    for (const name of parserNames) {
      expect(checkIfAggregateQuery(`* | prevalence ${name} < 5`), `parser alias ${name}`).toBe(false);
    }
  });

  it('still classifies bare summary | prevalence, downstream | where, and stats as aggregate', () => {
    expect(checkIfAggregateQuery('* | prevalence')).toBe(true);
    expect(checkIfAggregateQuery('* | prevalence | where hash_prevalence < 5')).toBe(true);
    expect(checkIfAggregateQuery('* | prevalence enrich=true')).toBe(false);
    expect(checkIfAggregateQuery('* | prevalence enrich = true')).toBe(false);
    expect(checkIfAggregateQuery('* | stats count by process.name')).toBe(true);
    expect(checkIfAggregateQuery('* | prevalence process_name_prevalence < 3 | stats count')).toBe(true);
    expect(checkIfAggregateQuery('class_uid=1007 process.name="cmd.exe"')).toBe(false);
  });
});
