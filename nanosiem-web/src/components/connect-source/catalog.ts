// SPDX-License-Identifier: AGPL-3.0-or-later

import type { ConnectorSpecInfo } from '@/lib/api/connector-feeds';
import type { PullProviderId } from '@/components/cloud-pull/CloudPullSetup';
import { ADD_DATA_PATH } from '@/lib/add-data-sources';

export type ConnectCategory = 'all' | 'identity' | 'cloud' | 'endpoint' | 'saas' | 'push';

export type ConnectDeliveryMode = 'pull' | 'push';

export interface ConnectSetupStep {
  title: string;
  detail: string;
}

export interface ConnectCatalogItem {
  id: string;
  name: string;
  vendor: string;
  /** Short vendor name for right-rail heading ("In AWS", "In Okta"). */
  vendorShort: string;
  description: string;
  category: Exclude<ConnectCategory, 'all'>;
  delivery: ConnectDeliveryMode;
  deliveryLabel: string;
  /** Calm 1-line delivery subtitle shown on Screen 2 product tiles. */
  shortDelivery: string;
  /** Calm 1-line prerequisite shown under "Needs:" on Screen 2 product tiles. */
  shortNeeds: string;
  prerequisites: string;
  requiredRole: string;
  /** Concise reason shown on Screen 2 "Good next steps for you" cards. */
  recommendedReason?: string;
  /** Concise link label shown on Screen 2 "Good next steps for you" cards. */
  recommendedCta?: string;
  /** Summary text for Screen 3 "Already set for you" rows. */
  scheduleSummary: string;
  startsFromSummary: string;
  parserSummary: string;
  /** Default OCSF log source slug(s) for dependents-preview. */
  sourceTypes: string[];
  nicknames: string[];
  /** Curated priority order for "Good next steps for you" (lower = higher priority). */
  recommendedRank?: number;
  kind: 'cloud_pull' | 'connector' | 'push_wizard';
  pullProvider?: PullProviderId;
  connectorSlug?: string;
  pushHref?: string;
  setupSteps: ConnectSetupStep[];
}

export const CONNECT_CATEGORIES: Array<{ id: ConnectCategory; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'identity', label: 'Identity' },
  { id: 'cloud', label: 'Cloud and network' },
  { id: 'endpoint', label: 'Endpoint' },
  { id: 'saas', label: 'Code and SaaS' },
  { id: 'push', label: 'Anything else' },
];

const BASE_CLOUD_PULL_ITEMS: ConnectCatalogItem[] = [
  {
    id: 'aws_cloudtrail',
    name: 'AWS CloudTrail',
    vendor: 'Amazon Web Services',
    vendorShort: 'AWS',
    description: 'API calls and console sign-ins, read from S3 as files land.',
    category: 'cloud',
    delivery: 'pull',
    deliveryLabel: 'Pull (S3 + SQS)',
    shortDelivery: 'Read from S3 as files land',
    shortNeeds: 'A cross-account role, no keys',
    prerequisites: 'SQS Queue URL and IAM Role ARN',
    requiredRole: 'IAM role with sqs:ReceiveMessage, sqs:DeleteMessage, and s3:GetObject on the log bucket',
    recommendedReason: 'See IAM changes, console sign-ins, and S3/KMS API calls across your AWS accounts.',
    recommendedCta: 'Connect AWS CloudTrail',
    scheduleSummary: 'As files land',
    startsFromSummary: 'What is in the queue now',
    parserSummary: 'AWS CloudTrail, to OCSF',
    sourceTypes: ['aws_cloudtrail'],
    nicknames: ['aws', 'cloudtrail', 's3', 'sqs', 'guardduty', 'vpc', 'flow logs', 'waf', 'alb', 'elb', 'route53', 'amazon'],
    recommendedRank: 2,
    kind: 'cloud_pull',
    pullProvider: 'aws_s3',
    setupSteps: [
      {
        title: 'Create the role with Terraform or CloudFormation',
        detail: 'Trusts nano to read sqs:ReceiveMessage, sqs:DeleteMessage, and s3:GetObject on your log bucket.',
      },
      {
        title: 'Copy the Role ARN and SQS Queue URL into this form',
        detail: 'Point S3 ObjectCreated notifications from your CloudTrail bucket to the queue.',
      },
      {
        title: 'Test the connection before going live',
        detail: 'nano peeks real S3 objects non-destructively without deleting messages from your queue.',
      },
    ],
  },
  {
    id: 'crowdstrike_fdr',
    name: 'CrowdStrike Falcon',
    vendor: 'CrowdStrike',
    vendorShort: 'CrowdStrike',
    description: 'Endpoint process, network, and detection telemetry from Falcon Data Replicator.',
    category: 'endpoint',
    delivery: 'pull',
    deliveryLabel: 'Pull (Falcon FDR)',
    shortDelivery: 'Read from the FDR feed',
    shortNeeds: 'Your FDR queue details',
    prerequisites: 'FDR SQS Queue URL and Falcon AWS credentials',
    requiredRole: 'Falcon Data Replicator read-only SQS + S3 credentials from Falcon Console',
    recommendedReason: 'Bring endpoint process and sensor telemetry alongside your cloud and identity logs.',
    recommendedCta: 'Connect CrowdStrike',
    scheduleSummary: 'As files land',
    startsFromSummary: 'What is in the queue now',
    parserSummary: 'CrowdStrike Falcon, to OCSF',
    sourceTypes: ['crowdstrike_fdr'],
    nicknames: ['falcon', 'crowdstrike', 'fdr', 'edr', 'endpoint', 'replicator'],
    recommendedRank: 3,
    kind: 'cloud_pull',
    pullProvider: 'crowdstrike_fdr',
    setupSteps: [
      {
        title: 'Open Falcon Data Replicator in Falcon Console',
        detail: 'Go to Support and resources -> Falcon Data Replicator and copy your SQS Queue URL.',
      },
      {
        title: 'Copy your FDR read-only credentials',
        detail: 'Paste the FDR access key ID and secret key (or cross-account role) issued for your feed.',
      },
      {
        title: 'Test the connection before going live',
        detail: 'nano peeks live Falcon events without deleting messages from your queue.',
      },
    ],
  },
  {
    id: 'gcp_pubsub',
    name: 'Google Cloud audit logs',
    vendor: 'Google Cloud',
    vendorShort: 'Google Cloud',
    description: 'Cloud Audit Logs, GKE, VPC Flow Logs, or Cloud Armor routed through a Pub/Sub sink.',
    category: 'cloud',
    delivery: 'pull',
    deliveryLabel: 'Pull (Pub/Sub)',
    shortDelivery: 'Pub/Sub subscription',
    shortNeeds: 'A log sink and a subscription',
    prerequisites: 'GCP Project ID, Subscription name, and Service Account JSON (or host identity)',
    requiredRole: 'roles/pubsub.subscriber on the target Pub/Sub subscription',
    recommendedReason: 'Collect GCP IAM, Admin Activity, and GKE audit trails through a single pull subscription.',
    recommendedCta: 'Connect Google Cloud',
    scheduleSummary: 'Continuous pull',
    startsFromSummary: 'Unacknowledged messages',
    parserSummary: 'GCP Audit Logs, to OCSF',
    sourceTypes: ['gcp_audit', 'gcp_cloud_audit'],
    nicknames: ['gcp', 'google cloud', 'pubsub', 'pub/sub', 'gke', 'cloud logging', 'stackdriver', 'bigquery', 'cloud armor'],
    recommendedRank: 5,
    kind: 'cloud_pull',
    pullProvider: 'gcp_pubsub',
    setupSteps: [
      {
        title: 'Route Cloud Logging to a Pub/Sub topic and pull subscription',
        detail: 'Create a Logging sink targeting a Pub/Sub topic, then create a pull subscription.',
      },
      {
        title: 'Grant Pub/Sub Subscriber permission',
        detail: 'Attach roles/pubsub.subscriber to a service account or nano host GCE/GKE Workload Identity.',
      },
      {
        title: 'Test the connection before going live',
        detail: 'nano peeks a non-destructive sample batch to verify auth before saving.',
      },
    ],
  },
  {
    id: 'azure_event_hubs',
    name: 'Azure Event Hubs',
    vendor: 'Microsoft Azure',
    vendorShort: 'Azure',
    description: 'Entra ID sign-ins, Azure Activity, Defender, or Diagnostic Settings from Event Hubs.',
    category: 'cloud',
    delivery: 'pull',
    deliveryLabel: 'Pull (Event Hubs)',
    shortDelivery: 'Consumer group',
    shortNeeds: 'A connection string or Entra app',
    prerequisites: 'Event Hubs namespace, hub name, and SAS connection string or Entra ID app',
    requiredRole: 'Azure Event Hubs Data Receiver role (or Listen-only SAS policy)',
    recommendedReason: 'Stream Entra ID sign-ins, Azure Activity, and Defender alerts from Event Hubs.',
    recommendedCta: 'Connect Azure Event Hubs',
    scheduleSummary: 'Continuous stream',
    startsFromSummary: 'Latest checkpoint offset',
    parserSummary: 'Azure / Entra ID, to OCSF',
    sourceTypes: ['azure_activity', 'azure_ad', 'entra_id'],
    nicknames: ['azure', 'event hubs', 'eventhub', 'entra', 'o365', 'm365', 'defender', 'sentinel', 'microsoft'],
    recommendedRank: 6,
    kind: 'cloud_pull',
    pullProvider: 'azure_event_hubs',
    setupSteps: [
      {
        title: 'Stream Azure or Entra Diagnostic Settings to an Event Hub',
        detail: 'Create a dedicated consumer group (for example, nano-siem) on your Event Hub.',
      },
      {
        title: 'Create a Listen-only SAS policy or Entra ID app',
        detail: 'Grant only Listen or Azure Event Hubs Data Receiver permissions.',
      },
      {
        title: 'Test the connection before going live',
        detail: 'nano verifies partition access and peeks real messages before saving.',
      },
    ],
  },
  {
    id: 'aws_s3_bucket',
    name: 'AWS S3 bucket (via SQS)',
    vendor: 'Amazon Web Services',
    vendorShort: 'AWS',
    description: 'ALB, WAF, VPC Flow, GuardDuty, CloudFront, or custom S3 log buckets triggered by SQS.',
    category: 'cloud',
    delivery: 'pull',
    deliveryLabel: 'Pull (S3 + SQS)',
    shortDelivery: 'Read objects from S3 as files land',
    shortNeeds: 'A cross-account role, no keys',
    prerequisites: 'SQS Queue URL and IAM Role ARN',
    requiredRole: 'IAM role with sqs:ReceiveMessage, sqs:DeleteMessage, and s3:GetObject on the log bucket',
    scheduleSummary: 'As files land',
    startsFromSummary: 'What is in the queue now',
    parserSummary: 'Auto-matched to OCSF',
    sourceTypes: ['aws_s3', 'aws_vpc_flow', 'aws_waf', 'aws_elb'],
    nicknames: ['aws', 's3', 's3 bucket', 'alb', 'elb', 'waf', 'vpc', 'flow logs', 'cloudfront', 'guardduty', 'route53', 'bucket'],
    kind: 'cloud_pull',
    pullProvider: 'aws_s3',
    setupSteps: [
      {
        title: 'Create the role with Terraform or CloudFormation',
        detail: 'Grants sqs:ReceiveMessage, sqs:DeleteMessage, and s3:GetObject on your log bucket.',
      },
      {
        title: 'Point S3 ObjectCreated notifications to an SQS queue',
        detail: 'Enter the SQS Queue URL and Role ARN into this form.',
      },
      {
        title: 'Test the connection before going live',
        detail: 'nano peeks real S3 objects non-destructively without deleting messages from your queue.',
      },
    ],
  },
  {
    id: 'aws_sqs',
    name: 'AWS SQS queue',
    vendor: 'Amazon Web Services',
    vendorShort: 'AWS',
    description: 'Raw JSON messages directly from SQS (SNS, EventBridge, Security Hub, or custom queues).',
    category: 'push',
    delivery: 'pull',
    deliveryLabel: 'Pull (AWS SQS)',
    shortDelivery: 'Read as messages arrive',
    shortNeeds: 'A cross-account role, no keys',
    prerequisites: 'SQS Queue URL and IAM Role ARN',
    requiredRole: 'IAM role with sqs:ReceiveMessage and sqs:DeleteMessage on the queue',
    scheduleSummary: 'As messages arrive',
    startsFromSummary: 'What is in the queue now',
    parserSummary: 'AWS SQS, to OCSF',
    sourceTypes: ['aws_sqs', 'aws_security_hub'],
    nicknames: ['sqs', 'sns', 'eventbridge', 'security hub', 'aws queue'],
    kind: 'cloud_pull',
    pullProvider: 'aws_sqs',
    setupSteps: [
      {
        title: 'Copy the target SQS Queue URL',
        detail: 'Region and AWS account ID are detected automatically from the queue URL.',
      },
      {
        title: 'Create a read-only IAM role',
        detail: 'Use the Terraform or CloudFormation template to grant sqs:ReceiveMessage and sqs:DeleteMessage.',
      },
      {
        title: 'Test the connection before going live',
        detail: 'nano peeks queue messages without deleting them so you verify delivery first.',
      },
    ],
  },
  {
    id: 'kafka',
    name: 'Kafka',
    vendor: 'Apache / Confluent',
    vendorShort: 'Kafka',
    description: 'Security logs from Kafka topics on Confluent Cloud, AWS MSK, Redpanda, or self-hosted clusters.',
    category: 'push',
    delivery: 'pull',
    deliveryLabel: 'Pull (Kafka)',
    shortDelivery: 'Consumes your topics',
    shortNeeds: 'Brokers and a consumer group',
    prerequisites: 'Bootstrap servers, topic list, and optional SASL/TLS credentials',
    requiredRole: 'Consumer group Read permission on the selected topics',
    scheduleSummary: 'Continuous stream',
    startsFromSummary: 'Latest committed offset',
    parserSummary: 'Auto-matched to OCSF',
    sourceTypes: ['kafka'],
    nicknames: ['kafka', 'confluent', 'redpanda', 'msk', 'broker', 'topic', 'streaming'],
    kind: 'cloud_pull',
    pullProvider: 'kafka',
    setupSteps: [
      {
        title: 'Gather broker bootstrap addresses and topics',
        detail: 'Specify one or more bootstrap host:port endpoints and a dedicated consumer group ID.',
      },
      {
        title: 'Configure SASL or TLS authentication if required',
        detail: 'Supports PLAIN, SCRAM-SHA-256, SCRAM-SHA-512, or network-isolated PLAINTEXT.',
      },
      {
        title: 'Test the connection before going live',
        detail: 'Peek latest messages from your topic before committing consumer offsets.',
      },
    ],
  },
];

interface ConnectorCatalogMeta {
  shortName: string;
  vendor: string;
  vendorShort: string;
  description: string;
  category: Exclude<ConnectCategory, 'all'>;
  shortDelivery: string;
  shortNeeds: string;
  prerequisites: string;
  requiredRole: string;
  recommendedReason?: string;
  recommendedCta?: string;
  scheduleSummary: string;
  startsFromSummary: string;
  parserSummary: string;
  sourceTypes: string[];
  nicknames: string[];
  recommendedRank?: number;
  setupSteps: ConnectSetupStep[];
}

const CONNECTOR_METADATA: Record<string, ConnectorCatalogMeta> = {
  okta_system_log: {
    shortName: 'Okta System Log',
    vendor: 'Okta',
    vendorShort: 'Okta',
    description: 'Sign-ins, MFA, app access and admin changes from the System Log.',
    category: 'identity',
    shortDelivery: 'Pulled every 2 minutes',
    shortNeeds: 'A token with read access to logs',
    prerequisites: 'Okta org domain and Read-only API token',
    requiredRole: 'Okta Read-only Administrator',
    recommendedReason: 'Track sign-ins, MFA challenges, app access, and admin role changes.',
    recommendedCta: 'Connect Okta',
    scheduleSummary: 'Every 2 minutes',
    startsFromSummary: 'The last 7 days',
    parserSummary: 'Okta System Log, to OCSF',
    sourceTypes: ['okta_system_log', 'okta'],
    nicknames: ['okta', 'sso', 'idp', 'mfa', 'identity', 'system log'],
    recommendedRank: 1,
    setupSteps: [
      {
        title: 'Sign in to Okta Admin Console with a Read-only Administrator account',
        detail: 'Use a service account with the Read-only Administrator role so no write permissions are granted.',
      },
      {
        title: 'Open Security -> API -> Tokens and click Create token',
        detail: 'Name it nano-siem and copy the generated token.',
      },
      {
        title: 'Paste your Okta domain and token into this form',
        detail: 'nano pulls live events read-only and checks OCSF fields before saving.',
      },
    ],
  },
  google_workspace: {
    shortName: 'Google Workspace',
    vendor: 'Google',
    vendorShort: 'Google Workspace',
    description: 'Admin, Login, Drive, Token, and SAML audit logs via the Reports API.',
    category: 'identity',
    shortDelivery: 'Pulled every 5 minutes',
    shortNeeds: 'A super admin to approve access',
    prerequisites: 'Service Account JSON and delegated admin email',
    requiredRole: 'Super Admin or custom Reports Admin with scope admin.reports.audit.readonly',
    recommendedReason: 'Monitor Google Workspace logins, Drive sharing, OAuth grants, and admin changes.',
    recommendedCta: 'Connect Google Workspace',
    scheduleSummary: 'Every 5 minutes',
    startsFromSummary: 'Recent audit events',
    parserSummary: 'Google Workspace, to OCSF',
    sourceTypes: ['google_workspace', 'google_workspace_login', 'google_workspace_admin', 'google_workspace_drive'],
    nicknames: ['google', 'gws', 'workspace', 'gsuite', 'gmail', 'drive', 'reports api'],
    recommendedRank: 4,
    setupSteps: [
      {
        title: 'Create a GCP service account with domain-wide delegation',
        detail: 'Enable the Admin SDK API in GCP and generate a JSON key for the service account.',
      },
      {
        title: 'Authorize the read-only Reports scope in Google Admin',
        detail: 'Add https://www.googleapis.com/auth/admin.reports.audit.readonly under Security -> API controls -> Domain-wide delegation.',
      },
      {
        title: 'Enter the delegated admin email and test the connection',
        detail: 'nano exchanges a short-lived JWT and pulls recent audit entries to verify OCSF parsing.',
      },
    ],
  },
  slack: {
    shortName: 'Slack access logs',
    vendor: 'Slack',
    vendorShort: 'Slack',
    description: 'Workspace sign-in and device access logs from the Slack team.accessLogs API.',
    category: 'saas',
    shortDelivery: 'Pulled every 5 minutes',
    shortNeeds: 'A Slack user OAuth token (xoxp-)',
    prerequisites: 'Slack user OAuth token (xoxp-...) with admin scope',
    requiredRole: 'Workspace Admin with Slack admin OAuth scope',
    scheduleSummary: 'Every 5 minutes',
    startsFromSummary: 'Recent access logs',
    parserSummary: 'Slack Access Logs, to OCSF',
    sourceTypes: ['slack_access_logs', 'slack'],
    nicknames: ['slack', 'chat', 'access logs', 'saas'],
    setupSteps: [
      {
        title: 'Create an internal Slack app in your workspace',
        detail: 'Open api.slack.com/apps -> Create New App -> From scratch.',
      },
      {
        title: 'Add the admin user token scope and install',
        detail: 'Under OAuth & Permissions -> User Token Scopes add admin, then copy the xoxp- token.',
      },
      {
        title: 'Test live access logs before going live',
        detail: 'nano calls team.accessLogs read-only and previews OCSF authentication events.',
      },
    ],
  },
  netskope: {
    shortName: 'Netskope',
    vendor: 'Netskope',
    vendorShort: 'Netskope',
    description: 'Alerts, network, page, application, and audit events via Data Export Iterator.',
    category: 'cloud',
    shortDelivery: 'Pulled every 5 minutes',
    shortNeeds: 'A REST API v2 read-only token',
    prerequisites: 'Netskope tenant hostname and REST API v2 token',
    requiredRole: 'REST API v2 token with /api/v2/events/dataexport/events/* Read privilege',
    scheduleSummary: 'Every 5 minutes',
    startsFromSummary: 'Recent events',
    parserSummary: 'Netskope, to OCSF',
    sourceTypes: ['netskope'],
    nicknames: ['netskope', 'casb', 'sse', 'dlp', 'swg', 'proxy'],
    setupSteps: [
      {
        title: 'Open Netskope Settings -> Tools -> REST API v2',
        detail: 'Create a new token scoped only to Read on dataexport event endpoints.',
      },
      {
        title: 'Copy your tenant host and choose event streams',
        detail: 'Enter your tenant hostname (e.g. acme.goskope.com) and select the streams to collect.',
      },
      {
        title: 'Test the connection before going live',
        detail: 'nano checks the iterator endpoint and confirms OCSF normalization.',
      },
    ],
  },
  okta_users: {
    shortName: 'Okta Directory',
    vendor: 'Okta',
    vendorShort: 'Okta',
    description: 'Users, group memberships, and admin roles for identity enrichment and risk context.',
    category: 'identity',
    shortDelivery: 'Synced on schedule',
    shortNeeds: 'A read-only Okta API token',
    prerequisites: 'Okta org domain and Read-only API token',
    requiredRole: 'Okta Read-only Administrator',
    scheduleSummary: 'Scheduled sync',
    startsFromSummary: 'Current directory snapshot',
    parserSummary: 'Okta Directory, to OCSF',
    sourceTypes: ['okta_users'],
    nicknames: ['okta', 'directory', 'users', 'groups', 'identity', 'iam'],
    setupSteps: [
      {
        title: 'Use a Read-only Administrator API token',
        detail: 'Reuse an existing saved Okta credential or paste a dedicated read-only API token.',
      },
      {
        title: 'Enter your Okta org domain',
        detail: 'Specify your tenant domain without https:// (e.g. acme.okta.com).',
      },
      {
        title: 'Test directory access before going live',
        detail: 'nano verifies read access to users and groups before scheduling syncs.',
      },
    ],
  },
  entra_directory: {
    shortName: 'Microsoft Entra ID',
    vendor: 'Microsoft',
    vendorShort: 'Microsoft Entra',
    description: 'Users, groups, and directory roles synced via Microsoft Graph.',
    category: 'identity',
    shortDelivery: 'Synced via Microsoft Graph',
    shortNeeds: 'An app registration in Entra',
    prerequisites: 'Tenant ID, App Client ID, and Client Secret',
    requiredRole: 'Microsoft Graph Application permissions: User.Read.All, Group.Read.All, RoleManagement.Read.Directory',
    scheduleSummary: 'Scheduled sync',
    startsFromSummary: 'Current directory snapshot',
    parserSummary: 'Microsoft Entra ID, to OCSF',
    sourceTypes: ['entra_directory'],
    nicknames: ['entra', 'azure ad', 'aad', 'microsoft', 'graph', 'directory', 'users', 'groups'],
    setupSteps: [
      {
        title: 'Register an application in Microsoft Entra admin center',
        detail: 'Open App registrations -> New registration and note the Tenant ID and Client ID.',
      },
      {
        title: 'Grant read-only Microsoft Graph application permissions',
        detail: 'Add User.Read.All, Group.Read.All, and RoleManagement.Read.Directory, then click Grant admin consent.',
      },
      {
        title: 'Create a client secret and test live access',
        detail: 'Paste the client secret into this form; nano verifies token acquisition and directory reads.',
      },
    ],
  },
};

const PUSH_WIZARD_ITEMS: ConnectCatalogItem[] = [
  {
    id: 'push_http_hec',
    name: 'HTTP or Splunk HEC',
    vendor: 'Push endpoint',
    vendorShort: 'your sender',
    description: 'Send logs from Cloudflare, GitHub webhooks, Cribl, Fluent Bit, Vector, or custom apps via HTTPS token.',
    category: 'push',
    delivery: 'push',
    deliveryLabel: 'Push (HTTP / HEC)',
    shortDelivery: 'Pushed to a nano URL',
    shortNeeds: 'A token, made for you',
    prerequisites: 'A token, made for you',
    requiredRole: 'Sender admin access to configure an HTTPS/HEC destination',
    scheduleSummary: 'Pushed in real time',
    startsFromSummary: 'As events arrive',
    parserSummary: 'Matched or drafted on setup',
    sourceTypes: [],
    nicknames: ['http', 'https', 'hec', 'splunk', 'webhook', 'cloudflare', 'github', 'vercel', 'fluentbit', 'fluentd', 'vector', 'cribl', 'logstash', 'sentry', 'stripe', 'doppler'],
    kind: 'push_wizard',
    pushHref: ADD_DATA_PATH,
    setupSteps: [],
  },
  {
    id: 'push_syslog',
    name: 'Syslog',
    vendor: 'Push endpoint',
    vendorShort: 'your firewall or host',
    description: 'Receive Syslog (RFC 5424/3164) from Palo Alto, Fortinet, Cisco ASA/Meraki, Juniper, Linux, or nginx.',
    category: 'cloud',
    delivery: 'push',
    deliveryLabel: 'Push (Syslog)',
    shortDelivery: 'Pushed over Syslog or TLS',
    shortNeeds: 'A forwarder or appliance',
    prerequisites: 'Forwarder or appliance pointing Syslog/TLS to nano ingest',
    requiredRole: 'Firewall or host logging configuration access',
    scheduleSummary: 'Pushed in real time',
    startsFromSummary: 'As events arrive',
    parserSummary: 'Matched or drafted on setup',
    sourceTypes: [],
    nicknames: ['syslog', 'firewall', 'palo alto', 'panos', 'fortinet', 'fortigate', 'cisco', 'asa', 'meraki', 'juniper', 'pfsense', 'opnsense', 'linux', 'nginx', 'mikrotik', 'cef', 'leef'],
    kind: 'push_wizard',
    pushHref: ADD_DATA_PATH,
    setupSteps: [],
  },
  {
    id: 'push_otlp',
    name: 'OpenTelemetry (OTLP)',
    vendor: 'Push endpoint',
    vendorShort: 'OpenTelemetry',
    description: 'Stream structured logs from OpenTelemetry Collector, Kubernetes clusters, or instrumented services.',
    category: 'push',
    delivery: 'push',
    deliveryLabel: 'Push (OTLP)',
    shortDelivery: 'Streamed over OTLP',
    shortNeeds: 'An OTel exporter config',
    prerequisites: 'OTel Collector exporter pointed at nano OTLP HTTPS endpoint',
    requiredRole: 'Collector config edit access',
    scheduleSummary: 'Streamed in real time',
    startsFromSummary: 'As events arrive',
    parserSummary: 'Matched or drafted on setup',
    sourceTypes: [],
    nicknames: ['otlp', 'otel', 'opentelemetry', 'kubernetes', 'k8s', 'collector'],
    kind: 'push_wizard',
    pushHref: ADD_DATA_PATH,
    setupSteps: [],
  },
  {
    id: 'push_custom_sample',
    name: 'Paste a sample',
    vendor: 'Etch + Add Feed wizard',
    vendorShort: 'nano',
    description: 'Paste raw JSON, syslog, CEF, or CSV lines and nano drafts the OCSF parser.',
    category: 'push',
    delivery: 'push',
    deliveryLabel: 'Push (Custom)',
    shortDelivery: 'nano drafts the parser',
    shortNeeds: '5 to 10 log lines',
    prerequisites: '5 to 10 log lines',
    requiredRole: 'None required to start testing samples',
    scheduleSummary: 'Pushed in real time',
    startsFromSummary: 'As events arrive',
    parserSummary: 'Drafted from your sample',
    sourceTypes: [],
    nicknames: ['custom', 'paste', 'sample', 'json', 'csv', 'raw', 'etch', 'forge', 'vrl', 'parser'],
    kind: 'push_wizard',
    pushHref: ADD_DATA_PATH,
    setupSteps: [],
  },
];

/** Build the unified Connect catalog combining backend connector specs, cloud pull providers, and push routes. */
export function buildConnectCatalog(specs: ConnectorSpecInfo[]): ConnectCatalogItem[] {
  const connectorItems: ConnectCatalogItem[] = specs.map((spec) => {
    const meta = CONNECTOR_METADATA[spec.name];
    if (meta) {
      return {
        id: `connector:${spec.name}`,
        name: meta.shortName,
        vendor: meta.vendor,
        vendorShort: meta.vendorShort,
        description: meta.description,
        category: meta.category,
        delivery: 'pull',
        deliveryLabel: 'Pull (Scheduled API)',
        shortDelivery: meta.shortDelivery,
        shortNeeds: meta.shortNeeds,
        prerequisites: meta.prerequisites,
        requiredRole: meta.requiredRole,
        recommendedReason: meta.recommendedReason,
        recommendedCta: meta.recommendedCta,
        scheduleSummary: meta.scheduleSummary,
        startsFromSummary: meta.startsFromSummary,
        parserSummary: meta.parserSummary,
        sourceTypes: meta.sourceTypes,
        nicknames: [...meta.nicknames, spec.name, spec.display_name.toLowerCase()],
        recommendedRank: meta.recommendedRank,
        kind: 'connector',
        connectorSlug: spec.name,
        setupSteps: meta.setupSteps,
      };
    }
    const credLabels = (spec.credential_field_info ?? []).map((f) => f.label).join(', ');
    const vendorName = spec.credential_provider.replace(/^connector_/, '').replace(/_/g, ' ');
    return {
      id: `connector:${spec.name}`,
      name: spec.display_name,
      vendor: vendorName,
      vendorShort: spec.display_name,
      description: `Scheduled API pull connector (${spec.name}).`,
      category: 'saas',
      delivery: 'pull',
      deliveryLabel: 'Pull (Scheduled API)',
      shortDelivery: 'Pulled on schedule',
      shortNeeds: credLabels || 'A read-only API credential',
      prerequisites: credLabels ? `Requires ${credLabels}` : 'API credential required',
      requiredRole: 'Read-only API credential for this service',
      scheduleSummary: 'On schedule',
      startsFromSummary: 'Recent events',
      parserSummary: `${spec.display_name}, to OCSF`,
      sourceTypes: [spec.source_type || spec.name],
      nicknames: [spec.name, spec.display_name.toLowerCase(), spec.credential_provider.toLowerCase()],
      kind: 'connector',
      connectorSlug: spec.name,
      setupSteps: [
        {
          title: 'Create a read-only API credential',
          detail: credLabels
            ? `Generate ${credLabels} with read-only audit/log scopes in the vendor console.`
            : 'Generate a read-only API credential in the vendor console.',
        },
        {
          title: 'Fill connection settings',
          detail: 'Enter your tenant/org settings and choose which event streams to collect.',
        },
        {
          title: 'Test the connection before going live',
          detail: 'nano verifies authentication and live OCSF parsing before saving.',
        },
      ],
    };
  });

  // Fallback when specs haven't loaded yet so Okta & GWS remain searchable immediately.
  if (connectorItems.length === 0) {
    for (const [slug, meta] of Object.entries(CONNECTOR_METADATA)) {
      connectorItems.push({
        id: `connector:${slug}`,
        name: meta.shortName,
        vendor: meta.vendor,
        vendorShort: meta.vendorShort,
        description: meta.description,
        category: meta.category,
        delivery: 'pull',
        deliveryLabel: 'Pull (Scheduled API)',
        shortDelivery: meta.shortDelivery,
        shortNeeds: meta.shortNeeds,
        prerequisites: meta.prerequisites,
        requiredRole: meta.requiredRole,
        recommendedReason: meta.recommendedReason,
        recommendedCta: meta.recommendedCta,
        scheduleSummary: meta.scheduleSummary,
        startsFromSummary: meta.startsFromSummary,
        parserSummary: meta.parserSummary,
        sourceTypes: meta.sourceTypes,
        nicknames: [...meta.nicknames, slug],
        recommendedRank: meta.recommendedRank,
        kind: 'connector',
        connectorSlug: slug,
        setupSteps: meta.setupSteps,
      });
    }
  }

  // Order nicely: Identity connectors first, then Cloud/Endpoint pull, then Push/Custom.
  const orderWeight = (item: ConnectCatalogItem): number => {
    switch (item.category) {
      case 'identity':
        return 1;
      case 'cloud':
        return 2;
      case 'endpoint':
        return 3;
      case 'saas':
        return 4;
      case 'push':
        return 5;
    }
  };

  return [...connectorItems, ...BASE_CLOUD_PULL_ITEMS, ...PUSH_WIZARD_ITEMS].sort(
    (a, b) => orderWeight(a) - orderWeight(b),
  );
}

/** Rank catalog matches so nickname/vendor/product hits (e.g. "falcon" -> CrowdStrike) float to the top. */
export function filterConnectCatalog(
  items: ConnectCatalogItem[],
  query: string,
  category: ConnectCategory,
): ConnectCatalogItem[] {
  const q = query.trim().toLowerCase();
  const base = category === 'all' ? items : items.filter((item) => item.category === category);
  if (!q) return base;

  const tokens = q.split(/\s+/).filter(Boolean);
  const scored: Array<{ item: ConnectCatalogItem; score: number }> = [];

  for (const item of base) {
    const nameL = item.name.toLowerCase();
    const vendorL = item.vendor.toLowerCase();
    const descL = item.description.toLowerCase();
    const nicks = item.nicknames.map((n) => n.toLowerCase());
    const hay = [nameL, vendorL, descL, item.deliveryLabel.toLowerCase(), item.shortDelivery.toLowerCase(), ...nicks].join(' ');

    if (!tokens.every((t) => hay.includes(t))) continue;

    let score = 1;
    if (nameL.startsWith(q) || nicks.some((n) => n === q)) score += 100;
    else if (nicks.some((n) => n.startsWith(q)) || vendorL.startsWith(q)) score += 60;
    else if (nameL.includes(q)) score += 30;
    else if (nicks.some((n) => n.includes(q))) score += 20;

    scored.push({ item, score });
  }

  return scored
    .sort((a, b) => b.score - a.score || a.item.name.localeCompare(b.item.name))
    .map((s) => s.item);
}

/** Pick up to 3 curated "Good next steps for you" cards, prioritizing high-value sources not yet connected. */
export function pickRecommendedNextSteps(
  items: ConnectCatalogItem[],
  existingSourceTypes: Set<string>,
): ConnectCatalogItem[] {
  const candidates = items
    .filter((i) => i.recommendedRank != null)
    .sort((a, b) => (a.recommendedRank ?? 99) - (b.recommendedRank ?? 99));

  const unconnected = candidates.filter(
    (item) => !item.sourceTypes.some((st) => existingSourceTypes.has(st.toLowerCase())),
  );
  return unconnected.length >= 3 ? unconnected.slice(0, 3) : candidates.slice(0, 3);
}
