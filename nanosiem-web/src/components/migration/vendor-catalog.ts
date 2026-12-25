// SPDX-License-Identifier: AGPL-3.0-or-later

import type { PulledRuleItem, SourceOnboardingItem, VendorKind } from '@/lib/api';

export interface VendorUiMeta {
  shortName: string;
  subtitle: string;
  langLabel: string;
  pastePlaceholder: string;
  sampleRules: string;
}

export const VENDOR_UI_META: Readonly<Record<VendorKind, VendorUiMeta>> = {
  splunk: {
    shortName: 'Splunk',
    subtitle: 'SPL searches',
    langLabel: 'SPL',
    pastePlaceholder: 'index=wineventlog sourcetype=WinEventLog:Security EventCode=4625 action=failure\n| stats count by src_ip\n| where count > 5',
    sampleRules: [
      'index=wineventlog sourcetype=WinEventLog:Security EventCode=4625 action=failure | stats count by src_ip | where count > 5',
      'index=sysmon EventCode=1 Image="*\\\\powershell.exe" CommandLine="*-enc*"',
      'index=aws sourcetype=aws:cloudtrail eventName="StopLogging"',
    ].join('\n---\n'),
  },
  sentinel: {
    shortName: 'Microsoft Sentinel',
    subtitle: 'Scheduled KQL rules',
    langLabel: 'KQL',
    pastePlaceholder: 'SecurityEvent\n| where EventID == 4625\n| summarize count() by IpAddress\n| where count_ > 5',
    sampleRules: [
      'SecurityEvent | where EventID == 4625 | summarize count() by IpAddress | where count_ > 5',
      'DeviceProcessEvents | where FileName == "powershell.exe" and ProcessCommandLine contains "-enc"',
    ].join('\n---\n'),
  },
  chronicle: {
    shortName: 'Google SecOps',
    subtitle: 'YARA-L 2.0 rules',
    langLabel: 'YARA-L',
    pastePlaceholder: 'rule suspicious_encoded_powershell {\n  events:\n    $e.metadata.event_type = "PROCESS_LAUNCH"\n    $e.target.process.command_line = /-enc/ nocase\n  condition:\n    $e\n}',
    sampleRules: `rule suspicious_encoded_powershell {
  meta:
    description = "Detects encoded PowerShell command execution"
    severity = "High"
    technique = "T1059.001"
  events:
    $e.metadata.event_type = "PROCESS_LAUNCH"
    $e.target.process.file.full_path = /powershell\\.exe$/ nocase
    re.regex($e.target.process.command_line, \`-enc|-encodedcommand\`)
  condition:
    $e
}`,
  },
  elastic: {
    shortName: 'Elastic Security',
    subtitle: 'KQL rules',
    langLabel: 'Elastic JSON',
    pastePlaceholder: '[{"rule_id":"el-1","name":"Certutil Download","severity":"high","type":"eql","language":"eql","query":"process where process.name == \\"certutil.exe\\""}]',
    sampleRules: JSON.stringify(
      [
        {
          rule_id: 'elastic-certutil-1',
          name: 'Suspicious Certutil Download',
          severity: 'high',
          enabled: true,
          type: 'eql',
          language: 'eql',
          query: 'process where process.name == "certutil.exe" and process.command_line : "*urlcache*"',
        },
        {
          rule_id: 'elastic-bruteforce-2',
          name: 'Windows Authentication Brute Force',
          severity: 'high',
          enabled: true,
          type: 'threshold',
          language: 'kuery',
          query: 'event.code: "4625" and event.outcome: "failure"',
          threshold: { field: ['source.ip'], value: 5 },
        },
      ],
      null,
      2,
    ),
  },
  wazuh: {
    shortName: 'Wazuh',
    subtitle: 'Manager rules',
    langLabel: 'Wazuh XML',
    pastePlaceholder: '<group name="local,sshd,">\n  <rule id="100501" level="10" frequency="5" timeframe="60">\n    <match>Failed password</match>\n    <description>SSH brute force</description>\n  </rule>\n</group>',
    sampleRules: `<group name="local,sshd,">
  <rule id="100501" level="10" frequency="5" timeframe="60">
    <if_sid>5716</if_sid>
    <same_source_ip />
    <match>Failed password</match>
    <description>Multiple SSH authentication failures from same source IP</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
  </rule>
</group>`,
  },
  datadog: {
    shortName: 'Datadog Cloud SIEM',
    subtitle: 'Log detection rules',
    langLabel: 'Datadog JSON',
    pastePlaceholder: '{"data":[{"id":"dd-1","type":"security_rules","attributes":{"name":"IAM Access Key Created","queries":[{"query":"source:cloudtrail @evt.name:CreateAccessKey"}]}}]}',
    sampleRules: JSON.stringify(
      {
        data: [
          {
            id: 'dd-iam-key-1',
            type: 'security_rules',
            attributes: {
              name: 'AWS IAM Access Key Created',
              isEnabled: true,
              queries: [
                {
                  query: 'source:cloudtrail @evt.name:CreateAccessKey',
                  groupByFields: ['@usr.name'],
                },
              ],
              cases: [{ status: 'high', condition: 'a > 0' }],
              tags: ['technique:T1098'],
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  sumo_logic: {
    shortName: 'Sumo Logic',
    subtitle: 'Cloud SIEM match rules',
    langLabel: 'Sumo JSON',
    pastePlaceholder: '{"data":{"objects":[{"id":"MATCH-S001","name":"CloudTrail Logging Stopped","severity":8,"expression":"metadata_vendor = \\"AWS\\" AND action = \\"StopLogging\\""}]}}',
    sampleRules: JSON.stringify(
      {
        data: {
          objects: [
            {
              id: 'MATCH-S001',
              name: 'AWS CloudTrail Logging Stopped',
              enabled: true,
              severity: 8,
              ruleType: 'MATCH',
              expression: 'metadata_vendor = "AWS" AND action = "StopLogging"',
            },
          ],
        },
      },
      null,
      2,
    ),
  },
  qradar: {
    shortName: 'IBM QRadar',
    subtitle: 'Analytics rules',
    langLabel: 'QRadar AQL',
    pastePlaceholder: "SELECT sourceip, COUNT(*) AS fail_count FROM events WHERE eventid = '4625' GROUP BY sourceip HAVING COUNT(*) >= 5 LAST 15 MINUTES",
    sampleRules:
      "SELECT sourceip, COUNT(*) AS fail_count FROM events WHERE eventid = '4625' GROUP BY sourceip HAVING COUNT(*) >= 5 LAST 15 MINUTES",
  },
  sigma: {
    shortName: 'Sigma',
    subtitle: 'YAML files, v1 or v2',
    langLabel: 'Sigma YAML',
    pastePlaceholder: "title: PowerShell Encoded Command\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '\\\\powershell.exe'\n    CommandLine|contains: '-enc'\n  condition: selection",
    sampleRules: `title: Suspicious PowerShell Encoded Command Execution
id: 6d3b2c4e-9f1a-4b2c-8e1a-1234567890ab
status: test
description: Detects PowerShell executing encoded commands
level: high
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
  selection_cmd:
    CommandLine|contains:
      - '-enc'
      - '-EncodedCommand'
  condition: selection_img and selection_cmd`,
  },
};

export function getVendorUiMeta(vendor: VendorKind): VendorUiMeta {
  return VENDOR_UI_META[vendor];
}

export function pluralize(count: number, singular: string, plural?: string): string {
  return `${count} ${count === 1 ? singular : (plural ?? `${singular}s`)}`;
}

/**
 * Client-side format hint before hitting the server. Server-side validation in
 * `nano-migrate/src/pullers.rs` remains the authoritative gate.
 */
export function validatePasteHint(vendor: VendorKind, raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Paste at least one rule to continue.';
  }
  const meta = getVendorUiMeta(vendor);
  switch (vendor) {
    case 'sigma': {
      const hasTitle = /^\s*title\s*:\s*\S+/m.test(trimmed);
      const hasDetection = /^\s*detection\s*:/m.test(trimmed);
      if (!hasTitle || !hasDetection) {
        return "This isn't a Sigma rule yet. Each one needs a title: line and a detection: block.";
      }
      return null;
    }
    case 'splunk': {
      const hasSpl =
        /\|\s*[A-Za-z_]\w*/.test(trimmed) ||
        /[A-Za-z_][\w.:-]*\s*(?:!=|>=|<=|=|>|<|\bIN\s*\()/i.test(trimmed) ||
        /^\s*\[.+\]/m.test(trimmed);
      if (!hasSpl) {
        return `This doesn't look like a ${meta.langLabel} rule. Check that you copied the whole thing.`;
      }
      return null;
    }
    case 'sentinel': {
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) return null;
      const hasKql = /\|\s*[A-Za-z-]+\b|^\s*(?:let|union|search)\b/im.test(trimmed);
      if (!hasKql) {
        return `This doesn't look like a ${meta.langLabel} rule. Check that you copied the whole thing.`;
      }
      return null;
    }
    case 'chronicle': {
      const hasYaral =
        /^\s*rule\s+[A-Za-z0-9_]+\s*\{/m.test(trimmed) &&
        /\bevents\s*:/i.test(trimmed) &&
        /\bcondition\s*:/i.test(trimmed);
      if (!hasYaral) {
        return 'This does not look like a YARA-L 2.0 rule. Include rule <name> { events: ... condition: ... }.';
      }
      return null;
    }
    case 'wazuh': {
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) return null;
      if (!/<rule\s+[^>]+>[\s\S]*<\/rule>/i.test(trimmed)) {
        return 'This does not look like a Wazuh XML rule. Include at least one <rule id="...">...</rule> block.';
      }
      return null;
    }
    case 'elastic':
    case 'datadog':
    case 'sumo_logic': {
      if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) {
        return `This doesn't look like a ${meta.langLabel} export. Paste JSON exported from ${meta.shortName}.`;
      }
      return null;
    }
    case 'qradar': {
      const hasAql = /\bSELECT\b[\s\S]+\bFROM\b|\bWHERE\b|\bwhen\s+\S+/i.test(trimmed);
      if (!hasAql) {
        return 'This does not look like a QRadar AQL query. Include SELECT ... FROM events WHERE ...';
      }
      return null;
    }
  }
}

const KNOWN_SOURCE_LABELS: Readonly<Record<string, string>> = {
  windows_sysmon: 'Windows Sysmon',
  windows_security: 'Windows Security',
  windows_powershell: 'Windows PowerShell',
  aws_cloudtrail: 'AWS CloudTrail',
  okta: 'Okta',
  okta_system_log: 'Okta',
  azure_ad: 'Microsoft Entra ID',
  entra_id: 'Microsoft Entra ID',
  o365: 'Microsoft 365',
  linux_auditd: 'Linux Auditd',
  linux_syslog: 'Linux Syslog',
  sshd: 'Linux SSH',
  crowdstrike_fdr: 'CrowdStrike FDR',
  gcp_audit: 'Google Cloud Audit',
  palo_alto_firewall: 'Palo Alto Firewall',
  dns: 'DNS Logs',
  zeek: 'Zeek Network',
};

export function formatSourceDisplayName(
  sourceKey: string,
  onboardingIndex?: ReadonlyMap<string, SourceOnboardingItem>,
): string {
  const fromCatalog = onboardingIndex?.get(sourceKey.toLowerCase())?.displayName;
  if (fromCatalog) return fromCatalog;
  const known = KNOWN_SOURCE_LABELS[sourceKey.toLowerCase()];
  if (known) return known;
  return sourceKey
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

/**
 * Best-effort log source label for Step 3 ("Reads from" column) before full
 * OCSF conversion runs on Step 4.
 */
export function inferPulledRuleSourceLabel(rule: PulledRuleItem): string {
  const hay = `${rule.name} ${rule.rawRule}`.toLowerCase();
  if (/sysmon|process_creation|deviceprocessevents|eventcode\s*=\s*1\b|powershell\.exe|vssadmin|procdump/.test(hay)) {
    return 'Windows Sysmon';
  }
  if (/wineventlog:security|securityevent|eventcode\s*=\s*46\d\d|eventcode\s*=\s*47\d\d|eventcode\s*=\s*1102|eventid\s*==\s*4625|eventid\s*=\s*'4625'|kerberos/.test(hay)) {
    return 'Windows Security';
  }
  if (/cloudtrail|stoplogging|createaccesskey|consolelogin|deletetrail|aws/.test(hay)) {
    return 'AWS CloudTrail';
  }
  if (/okta|user\.session\.start|user\.mfa/.test(hay)) {
    return 'Okta';
  }
  if (/sshd|failed password|auditd/.test(hay)) {
    return 'Linux Auth';
  }
  if (/entra|signinlogs|azure\s*ad|o365/.test(hay)) {
    return 'Microsoft Entra ID';
  }
  if (/dns|query\.hostname|sysmon.*22/.test(hay)) {
    return 'DNS';
  }
  if (/firewall|palo\s*alto|fortinet|pan-os/.test(hay)) {
    return 'Network Firewall';
  }
  return 'Detected on conversion';
}

export function normalizeSeverityLabel(raw: string | null | undefined): 'Critical' | 'High' | 'Medium' | 'Low' {
  switch ((raw ?? '').trim().toLowerCase()) {
    case 'critical':
      return 'Critical';
    case 'high':
      return 'High';
    case 'low':
    case 'informational':
    case 'info':
      return 'Low';
    default:
      return 'Medium';
  }
}
