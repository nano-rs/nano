// SPDX-License-Identifier: AGPL-3.0-or-later

import { beforeEach, describe, expect, it } from 'vitest';
import { artifactKindLabel, detectArtifact } from '@/lib/prevalence-detect';
import {
  getQueryAutocompleteSuggestions,
  setAutocompleteDataset,
  setAutocompleteDataSource,
} from '@/lib/query-autocomplete';
import { COMPUTED_FIELDS_SET } from '@/lib/query-tokens';
import { UDM_COLUMNS } from '@/lib/udm-fields';
import type { PrevalenceArtifactType } from '@/lib/api/types';

describe('prevalence-detect (parent->child & all 8 kinds)', () => {
  it('detects parent->child process pairs and normalizes paths/case', () => {
    expect(detectArtifact('winword.exe->powershell.exe')).toEqual({
      value: 'winword.exe->powershell.exe',
      kind: 'parent_child_process',
    });
    expect(detectArtifact('C:\\Windows\\System32\\cmd.exe -> /usr/bin/CURL')).toEqual({
      value: 'cmd.exe->curl',
      kind: 'parent_child_process',
    });
    expect(detectArtifact('not a process -> pair here')).toBeNull();
  });

  it('classifies unambiguous executable basenames and paths as process_name and real ccTLDs as domain/subdomain', () => {
    for (const proc of [
      'powershell.exe',
      'PowerShell.EXE',
      'cmd.exe',
      'svchost.exe',
      'evil.ps1',
      'dropper.dll',
      'driver.sys',
      'setup.bat',
      'launcher.cmd',
      'dropper.vbs',
      'installer.msi',
      'saver.scr',
      'agent.jar',
      'loader.bin',
      'implant.elf',
      'libx.dylib',
      'mobile.apk',
      'installer.dmg',
      'bundle.pkg',
      'agent.deb',
      'agent.rpm',
      'nano.appimage',
    ]) {
      expect(detectArtifact(proc), proc).toEqual({
        value: proc.toLowerCase(),
        kind: 'process_name',
      });
    }

    // Explicit paths containing `/` or `\` classify as process_name (including .sh/.py/.so).
    expect(detectArtifact('/bin/sh')).toEqual({ value: 'sh', kind: 'process_name' });
    expect(detectArtifact('/usr/bin/python3')).toEqual({ value: 'python3', kind: 'process_name' });
    expect(detectArtifact('C:\\Users\\alice\\foo.py')).toEqual({ value: 'foo.py', kind: 'process_name' });
    expect(detectArtifact('cmd.exe -> powershell.exe')).toEqual({
      value: 'cmd.exe->powershell.exe',
      kind: 'parent_child_process',
    });

    // Real domains (including IANA ccTLDs .sh, .py, .so) and subdomains stay classified as domain / subdomain.
    expect(detectArtifact('transfer.sh')).toEqual({ value: 'transfer.sh', kind: 'domain' });
    expect(detectArtifact('example.py')).toEqual({ value: 'example.py', kind: 'domain' });
    expect(detectArtifact('nic.so')).toEqual({ value: 'nic.so', kind: 'domain' });
    expect(detectArtifact('sub.transfer.sh')).toEqual({ value: 'sub.transfer.sh', kind: 'subdomain' });
    expect(detectArtifact('example.com')).toEqual({ value: 'example.com', kind: 'domain' });
    expect(detectArtifact('sub.evil.io')).toEqual({ value: 'sub.evil.io', kind: 'subdomain' });

    // Free-text phrases, URLs, CIDRs, command lines, and degenerate leading-dot extensions fall back to browse mode.
    expect(detectArtifact('run powershell.exe')).toBeNull();
    expect(detectArtifact('.exe')).toBeNull();
    expect(detectArtifact('https://transfer.sh/abc/foo.sh')).toBeNull();
    expect(detectArtifact('10.0.0.0/24')).toBeNull();
    expect(detectArtifact('/bin/sh -c whoami')).toBeNull();
  });

  it('provides human labels for all 12 wire PrevalenceArtifactType variants', () => {
    const allKinds: PrevalenceArtifactType[] = [
      'hash_md5',
      'hash_sha256',
      'hash_unknown',
      'domain',
      'subdomain',
      'registered_domain',
      'ip_address',
      'ip_address_private',
      'src_ip',
      'web_src_ip',
      'process_name',
      'parent_child_process',
    ];
    for (const kind of allKinds) {
      expect(artifactKindLabel(kind).length, kind).toBeGreaterThan(0);
    }
    expect(artifactKindLabel('registered_domain')).toBe('eTLD+1');
    expect(artifactKindLabel('src_ip')).toBe('Src IP');
    expect(artifactKindLabel('web_src_ip')).toBe('Web IP');
    expect(artifactKindLabel('process_name')).toBe('Process');
    expect(artifactKindLabel('parent_child_process')).toBe('Parent→Child');
  });
});

describe('nPL prevalence autocomplete & token registration', () => {
  beforeEach(() => {
    setAutocompleteDataset('logs');
    setAutocompleteDataSource({
      getSourceTypes: async () => [],
      getSchemaFields: async () => ({
        schema: 'ocsf',
        fields: [{ name: 'metadata.log_source', type: 'String', category: 'Metadata' }],
      }),
      getLegacyUdmFields: async () => [],
      getFieldUsage: async () => null,
    });
  });

  it('registers all scalar prevalence_*, *_prevalence, *_first_seen, and metadata fields in tokens & UDM set', () => {
    const expected = [
      'prevalence_file_hash',
      'prevalence_domain',
      'prevalence_registered_domain',
      'prevalence_dst_ip',
      'prevalence_src_ip',
      'prevalence_web_src_ip',
      'prevalence_process_name',
      'prevalence_parent_child',
      'prevalence_min',
      'prevalence_host_count',
      'prevalence_rarity',
      'prevalence_is_exact',
      'hash_prevalence',
      'hash_first_seen',
      'domain_prevalence',
      'domain_first_seen',
      'registered_domain_prevalence',
      'registered_domain_first_seen',
      'ip_prevalence',
      'ip_first_seen',
      'src_ip_prevalence',
      'src_ip_first_seen',
      'web_src_ip_prevalence',
      'web_src_ip_first_seen',
      'process_prevalence',
      'process_first_seen',
      'parent_child_prevalence',
      'parent_child_first_seen',
    ];
    for (const field of expected) {
      expect(COMPUTED_FIELDS_SET.has(field), `COMPUTED_FIELDS missing ${field}`).toBe(true);
      expect(UDM_COLUMNS.has(field), `UDM_COLUMNS missing ${field}`).toBe(true);
    }
  });

  it('suggests new prevalence filter fields inside | prevalence stage and scalar fields in filters', async () => {
    const q1 = '* | prevalence proc';
    const r1 = await getQueryAutocompleteSuggestions(q1, q1.length);
    expect(r1.options.map((o) => o.value)).toEqual(
      expect.arrayContaining(['process_prevalence', 'process_first_seen']),
    );

    const q2 = '* | prevalence parent_';
    const r2 = await getQueryAutocompleteSuggestions(q2, q2.length);
    expect(r2.options.map((o) => o.value)).toEqual(
      expect.arrayContaining(['parent_child_prevalence', 'parent_child_first_seen']),
    );

    const q3 = '* | prevalence web_';
    const r3 = await getQueryAutocompleteSuggestions(q3, q3.length);
    expect(r3.options.map((o) => o.value)).toEqual(
      expect.arrayContaining(['web_src_ip_prevalence', 'web_src_ip_first_seen']),
    );

    const q4 = 'prevalence_';
    const r4 = await getQueryAutocompleteSuggestions(q4, q4.length);
    expect(r4.options.map((o) => o.value)).toEqual(
      expect.arrayContaining([
        'prevalence_registered_domain',
        'prevalence_dst_ip',
        'prevalence_src_ip',
        'prevalence_web_src_ip',
        'prevalence_process_name',
        'prevalence_parent_child',
        'prevalence_min',
        'prevalence_host_count',
        'prevalence_rarity',
        'prevalence_is_exact',
      ]),
    );
  });
});
