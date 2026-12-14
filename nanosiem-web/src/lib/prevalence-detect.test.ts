// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { detectArtifact, detectBulkArtifacts } from '@/lib/prevalence-detect';

describe('prevalence-detect IANA ccTLD vs process classification', () => {
  it('classifies real IANA ccTLD domains (.sh, .py, .so, etc.) as domain/subdomain', () => {
    for (const domain of [
      'transfer.sh',
      'foo.sh',
      'example.py',
      'nic.so',
      'openai.ai',
      'evil.io',
      'example.com',
      'acme.co',
      'host.ms',
      'site.pl',
      'tool.rb',
    ]) {
      expect(detectArtifact(domain), domain).toEqual({
        value: domain,
        kind: 'domain',
      });
    }

    for (const subdomain of ['sub.transfer.sh', 'cdn.example.py', 'dns.nic.so']) {
      expect(detectArtifact(subdomain), subdomain).toEqual({
        value: subdomain,
        kind: 'subdomain',
      });
    }
  });

  it('classifies unambiguous non-TLD executable/package basenames as process_name', () => {
    for (const proc of [
      'cmd.exe',
      'powershell.exe',
      'PowerShell.EXE',
      'evil.ps1',
      'dropper.dll',
      'driver.sys',
      'setup.bat',
      'launch.cmd',
      'drop.vbs',
      'installer.msi',
      'saver.scr',
      'agent.jar',
      'loader.bin',
      'implant.elf',
      'libfoo.dylib',
      'mobile.apk',
      'disk.dmg',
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
  });

  it('classifies explicit Unix/Windows paths and parent -> child arrows cleanly', () => {
    expect(detectArtifact('/bin/sh')).toEqual({ value: 'sh', kind: 'process_name' });
    expect(detectArtifact('/usr/bin/python3')).toEqual({ value: 'python3', kind: 'process_name' });
    expect(detectArtifact('/usr/local/bin/deploy.sh')).toEqual({ value: 'deploy.sh', kind: 'process_name' });
    expect(detectArtifact('/usr/lib/libfoo.so')).toEqual({ value: 'libfoo.so', kind: 'process_name' });
    expect(detectArtifact('./run.sh')).toEqual({ value: 'run.sh', kind: 'process_name' });
    expect(detectArtifact('../agent.py')).toEqual({ value: 'agent.py', kind: 'process_name' });
    expect(detectArtifact('~/bin/tool')).toEqual({ value: 'tool', kind: 'process_name' });
    expect(detectArtifact('C:\\Windows\\System32\\cmd.exe')).toEqual({ value: 'cmd.exe', kind: 'process_name' });
    expect(detectArtifact('C:\\Users\\alice\\foo.py')).toEqual({ value: 'foo.py', kind: 'process_name' });
    expect(detectArtifact('C:\\Program Files\\Python311\\python.exe')).toEqual({
      value: 'python.exe',
      kind: 'process_name',
    });
    expect(detectArtifact('C:/Users/alice/foo.py')).toEqual({ value: 'foo.py', kind: 'process_name' });
    expect(detectArtifact('\\\\fileserver\\share\\dropper.exe')).toEqual({
      value: 'dropper.exe',
      kind: 'process_name',
    });

    expect(detectArtifact('cmd.exe -> powershell.exe')).toEqual({
      value: 'cmd.exe->powershell.exe',
      kind: 'parent_child_process',
    });
    expect(detectArtifact('winword.exe->powershell.exe')).toEqual({
      value: 'winword.exe->powershell.exe',
      kind: 'parent_child_process',
    });
    expect(detectArtifact('C:\\Windows\\System32\\cmd.exe -> /usr/bin/python3')).toEqual({
      value: 'cmd.exe->python3',
      kind: 'parent_child_process',
    });
  });

  it('rejects URLs, CIDRs, command lines with arguments, prose, and degenerate paths', () => {
    for (const nonArtifact of [
      'https://transfer.sh/abc/foo.sh',
      'http://example.com/bin/sh',
      'example.com/path',
      '10.0.0.0/24',
      'and/or',
      '/bin/sh -c whoami',
      '/bin/sh /tmp/evil.sh',
      'C:\\Windows\\System32\\cmd.exe /c',
      'C:\\Windows\\System32\\cmd.exe /c whoami',
      'C:\\Windows\\cmd.exe C:\\temp\\evil.bat',
      'run /bin/sh',
      '/',
      '/bin/',
      '/12345',
      'C:\\',
      '.exe',
      '..exe',
      'not a process -> pair here',
      'a->b->c',
    ]) {
      expect(detectArtifact(nonArtifact), nonArtifact).toBeNull();
    }
  });

  it('handles mixed ccTLD domains and process artifacts in bulk paste', () => {
    const bulk = detectBulkArtifacts('transfer.sh\nexample.py\nnic.so\n/bin/sh\ncmd.exe -> powershell.exe');
    expect(bulk).toEqual([
      { value: 'transfer.sh', kind: 'domain' },
      { value: 'example.py', kind: 'domain' },
      { value: 'nic.so', kind: 'domain' },
      { value: 'sh', kind: 'process_name' },
      { value: 'cmd.exe->powershell.exe', kind: 'parent_child_process' },
    ]);
  });
});
