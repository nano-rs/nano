// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import {
  buildDeviationSearchUrl,
  decodeMethodMask,
  familyLabel,
  humanRelationLabel,
  isLowCoverage,
  normalizeCoverage,
} from './helpers';

describe('baselines helpers', () => {
  describe('normalizeCoverage & isLowCoverage', () => {
    it('maps "ready" and "sufficient" using activeDays threshold (>= 14 established, < 14 warming)', () => {
      expect(normalizeCoverage('ready', 5)).toBe('warming');
      expect(normalizeCoverage('ready', 13)).toBe('warming');
      expect(normalizeCoverage('ready', 14)).toBe('established');
      expect(normalizeCoverage('ready', 20)).toBe('established');
      expect(normalizeCoverage('ready')).toBe('established');

      expect(normalizeCoverage('sufficient', 5)).toBe('warming');
      expect(normalizeCoverage('sufficient', 20)).toBe('established');
      expect(normalizeCoverage('sufficient')).toBe('established');

      expect(isLowCoverage('ready', 5)).toBe(false);
      expect(isLowCoverage('ready', 20)).toBe(false);
    });

    it('preserves canonical coverage tiers and handles blind/no_history/unknown safely', () => {
      expect(normalizeCoverage('none', 0)).toBe('none');
      expect(normalizeCoverage('thin', 2)).toBe('thin');
      expect(normalizeCoverage('warming', 6)).toBe('warming');
      expect(normalizeCoverage('established', 30)).toBe('established');
      expect(normalizeCoverage('no_history')).toBe('none');
      expect(normalizeCoverage('blind')).toBe('none');
      expect(normalizeCoverage(null)).toBe('none');
      expect(normalizeCoverage(undefined)).toBe('none');

      expect(isLowCoverage('none', 0)).toBe(true);
      expect(isLowCoverage('thin', 2)).toBe(true);
      expect(isLowCoverage('warming', 6)).toBe(false);
      expect(isLowCoverage('established', 30)).toBe(false);
    });
  });

  describe('decodeMethodMask', () => {
    it('matches nano-spool behavior_ledger.rs bit assignments 1:1 for all 8 bits', () => {
      expect(decodeMethodMask(1 << 0)).toEqual(['GET']);
      expect(decodeMethodMask(1 << 1)).toEqual(['POST']);
      expect(decodeMethodMask(1 << 2)).toEqual(['PUT']);
      expect(decodeMethodMask(1 << 3)).toEqual(['DELETE']);
      expect(decodeMethodMask(1 << 4)).toEqual(['PATCH']);
      expect(decodeMethodMask(1 << 5)).toEqual(['HEAD']);
      expect(decodeMethodMask(1 << 6)).toEqual(['OPTIONS']);
      expect(decodeMethodMask(1 << 7)).toEqual(['OTHER']);
      expect(decodeMethodMask(0xff)).toEqual([
        'GET',
        'POST',
        'PUT',
        'DELETE',
        'PATCH',
        'HEAD',
        'OPTIONS',
        'OTHER',
      ]);
      expect(decodeMethodMask(0)).toEqual([]);
      expect(decodeMethodMask(-1)).toEqual([]);
      expect(decodeMethodMask(Number.NaN)).toEqual([]);
    });
  });

  describe('buildDeviationSearchUrl', () => {
    it('emits dataset=deviations with dotted deviation.subject filter', () => {
      const url = buildDeviationSearchUrl({
        primarySubject: 'arn:aws:iam::123456789012:role/ci-deployer',
        families: ['cloud_iam'],
      });
      expect(url.startsWith('/search#')).toBe(true);
      const q = new URLSearchParams(url.slice('/search#'.length)).get('q');
      expect(q).toBe('dataset=deviations deviation.subject="arn:aws:iam::123456789012:role/ci-deployer"');
    });
  });

  describe('Enterprise Baseline v2 family & relation labels', () => {
    it('maps all new v2 families and relations to clean human-readable labels', () => {
      expect(familyLabel('file')).toBe('File');
      expect(familyLabel('registry')).toBe('Registry');
      expect(familyLabel('network')).toBe('Network & DNS');

      expect(humanRelationLabel('auth.user_auth_path')).toBe('Abnormal auth path');
      expect(humanRelationLabel('auth.src_ip_saas_fanout')).toBe('Multi-SaaS IP pivot');
      expect(humanRelationLabel('auth.nonstandard_device_name')).toBe('Non-standard host name');
      expect(humanRelationLabel('auth.nonexistent_user_probe')).toBe('Unknown user probe');
      expect(humanRelationLabel('auth.user_spn_fanout')).toBe('Kerberos SPN fan-out');
      expect(humanRelationLabel('auth.privileged_group_change')).toBe('Privileged group change');
      expect(humanRelationLabel('cloud.principal_src_ip')).toBe('Cloud caller IP');
      expect(humanRelationLabel('network.host_internal_lateral')).toBe('Internal lateral / IMDS');
      expect(humanRelationLabel('network.process_destination')).toBe('Process → destination');
      expect(humanRelationLabel('network.host_external_port')).toBe('External port');
      expect(humanRelationLabel('dns.host_nxdomain_novel')).toBe('Obscure NXDOMAIN probe');
      expect(humanRelationLabel('dns.host_rare_query_type')).toBe('Rare DNS record type');
      expect(humanRelationLabel('file.host_sensitive_or_burst')).toBe('Sensitive file / burst');
      expect(humanRelationLabel('registry.host_persistence')).toBe('Persistence key / task');

      expect(familyLabel('custom')).toBe('Custom');
      expect(humanRelationLabel('custom.snowflake_schema_fanout')).toBe('Snowflake schema fanout');
      expect(humanRelationLabel('custom.')).toBe('Custom baseline');
    });
  });
});
