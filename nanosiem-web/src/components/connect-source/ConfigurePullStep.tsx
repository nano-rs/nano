// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo, useState } from 'react';
import { Eye, EyeOff } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { CodeBlock } from '@/components/ui/code-block';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Notice } from '@/components/ui/notice';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import {
  AwsExternalIdField,
  defaultAwsExternalId,
} from '@/components/credentials/AwsExternalIdField';
import type { CloudCredential } from '@/lib/api';
import type { ConnectorSpecInfo } from '@/lib/api/connector-feeds';
import { cn } from '@/lib/utils';
import type { ConnectCatalogItem } from './catalog';
import {
  buildAwsCloudFormationSnippet,
  buildAwsTerraformSnippet,
  parseSqsQueueUrl,
} from './aws-snippets';

export type AwsAuthPosture = 'role' | 'host_role' | 'keys' | 'saved';
export type GenericCredPosture = 'inline' | 'saved' | 'ambient';
export type AzureAuthPosture = 'connection_string' | 'entra';

export interface ConnectDraftState {
  feedName: string;
  // AWS S3 + SQS / SQS / CrowdStrike FDR
  sqsQueueUrl: string;
  awsRegion: string;
  awsBucketHint: string;
  awsAuthPosture: AwsAuthPosture;
  awsRoleArn: string;
  awsExternalId: string;
  awsAccessKeyId: string;
  awsSecretAccessKey: string;
  // GCP Pub/Sub
  gcpProject: string;
  gcpSubscription: string;
  gcpCredentialsJson: string;
  // Azure Event Hubs
  azureNamespace: string;
  azureEventHubName: string;
  azureConsumerGroup: string;
  azureCheckpointContainer: string;
  azureCheckpointAccount: string;
  azureCheckpointConnectionString: string;
  azureAuthPosture: AzureAuthPosture;
  azureConnectionString: string;
  azureTenantId: string;
  azureClientId: string;
  azureClientSecret: string;
  // Kafka
  kafkaBootstrapServers: string;
  kafkaTopicsText: string;
  kafkaGroupId: string;
  kafkaSaslMechanism: 'PLAIN' | 'SCRAM-SHA-256' | 'SCRAM-SHA-512' | 'NONE';
  kafkaUsername: string;
  kafkaPassword: string;
  kafkaTls: boolean;
  // Generic saved / inline / ambient selector for non-AWS pull & connectors
  credPosture: GenericCredPosture;
  savedCredentialId: string;
  // Connector spec dynamic config + secret fields
  connectorConfig: Record<string, string | string[]>;
  connectorSecrets: Record<string, string>;
}

export function createInitialDraft(
  item: ConnectCatalogItem,
  spec?: ConnectorSpecInfo,
): ConnectDraftState {
  const connectorConfig: Record<string, string | string[]> = {};
  if (spec) {
    for (const f of spec.config_field_info ?? []) {
      if (f.choices && f.choices.length > 0) {
        connectorConfig[f.key] = f.choices.filter((c) => c.default).map((c) => c.value);
      } else {
        connectorConfig[f.key] = '';
      }
    }
  }
  return {
    feedName: '',
    sqsQueueUrl: '',
    awsRegion: 'us-east-1',
    awsBucketHint: '',
    // CrowdStrike FDR issues S3 access keys; AWS S3/SQS defaults to Cross-account IAM Role.
    awsAuthPosture: item.pullProvider === 'crowdstrike_fdr' ? 'keys' : 'role',
    awsRoleArn: '',
    awsExternalId: defaultAwsExternalId(),
    awsAccessKeyId: '',
    awsSecretAccessKey: '',
    gcpProject: '',
    gcpSubscription: '',
    gcpCredentialsJson: '',
    azureNamespace: '',
    azureEventHubName: '',
    azureConsumerGroup: '$Default',
    azureCheckpointContainer: 'nano-checkpoints',
    azureCheckpointAccount: '',
    azureCheckpointConnectionString: '',
    azureAuthPosture: 'connection_string',
    azureConnectionString: '',
    azureTenantId: '',
    azureClientId: '',
    azureClientSecret: '',
    kafkaBootstrapServers: '',
    kafkaTopicsText: '',
    kafkaGroupId: 'nano-siem',
    kafkaSaslMechanism: 'PLAIN',
    kafkaUsername: '',
    kafkaPassword: '',
    kafkaTls: true,
    credPosture: 'inline',
    savedCredentialId: '',
    connectorConfig,
    connectorSecrets: {},
  };
}

export function suggestFeedName(item: ConnectCatalogItem, draft: ConnectDraftState): string {
  if (draft.feedName.trim()) return draft.feedName.trim();
  if (item.kind === 'cloud_pull') {
    if (item.pullProvider === 'aws_s3' || item.pullProvider === 'aws_sqs' || item.pullProvider === 'crowdstrike_fdr') {
      const parsed = parseSqsQueueUrl(draft.sqsQueueUrl);
      if (parsed.queueName) return `${item.pullProvider === 'crowdstrike_fdr' ? 'falcon' : 'aws'}-${parsed.queueName}`;
    }
    if (item.pullProvider === 'gcp_pubsub' && draft.gcpSubscription.trim()) {
      return `gcp-${draft.gcpSubscription.trim()}`;
    }
    if (item.pullProvider === 'azure_event_hubs' && draft.azureEventHubName.trim()) {
      return `azure-${draft.azureEventHubName.trim()}`;
    }
    if (item.pullProvider === 'kafka') {
      const firstTopic = draft.kafkaTopicsText.split(/[,\n]/).map((s) => s.trim()).find(Boolean);
      if (firstTopic) return `kafka-${firstTopic}`;
    }
  }
  if (item.kind === 'connector') {
    const host =
      typeof draft.connectorConfig.domain === 'string' && draft.connectorConfig.domain.trim()
        ? draft.connectorConfig.domain.trim().split('.')[0]
        : typeof draft.connectorConfig.tenant === 'string' && draft.connectorConfig.tenant.trim()
          ? draft.connectorConfig.tenant.trim().split('.')[0]
          : '';
    if (host) return `${item.name} (${host})`;
  }
  return item.name;
}

const AZURE_CHECKPOINT_CONTAINER_RE = /^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){1,61}[a-z0-9]$/;
const AZURE_CHECKPOINT_ACCOUNT_RE = /^[a-z0-9]{3,24}$/;

export function isValidAzureCheckpointContainer(name: string): boolean {
  const trimmed = name.trim();
  return trimmed.length >= 3 && trimmed.length <= 63 && AZURE_CHECKPOINT_CONTAINER_RE.test(trimmed);
}

export function isValidAzureCheckpointAccount(name: string): boolean {
  const trimmed = name.trim();
  return trimmed === '' || AZURE_CHECKPOINT_ACCOUNT_RE.test(trimmed);
}

export function isDraftReadyToTest(
  item: ConnectCatalogItem,
  draft: ConnectDraftState,
  spec?: ConnectorSpecInfo,
): boolean {
  if (item.kind === 'connector') {
    if (!spec) return false;
    const optionalFields = new Set(spec.optional_config_fields ?? []);
    for (const f of spec.config_field_info ?? []) {
      if (optionalFields.has(f.key)) continue;
      const val = draft.connectorConfig[f.key];
      if (f.choices && f.choices.length > 0) {
        if (!Array.isArray(val) || val.length === 0) return false;
      } else if (typeof val !== 'string' || !val.trim()) {
        return false;
      }
    }
    if (draft.credPosture === 'saved') {
      return Boolean(draft.savedCredentialId);
    }
    for (const f of spec.credential_field_info ?? []) {
      if (!(draft.connectorSecrets[f.key] ?? '').trim()) return false;
    }
    return true;
  }

  switch (item.pullProvider) {
    case 'aws_s3':
    case 'aws_sqs':
    case 'crowdstrike_fdr': {
      if (!draft.sqsQueueUrl.trim()) return false;
      if (draft.awsAuthPosture === 'role') return draft.awsRoleArn.trim() !== '';
      if (draft.awsAuthPosture === 'keys') {
        return draft.awsAccessKeyId.trim() !== '' && draft.awsSecretAccessKey.trim() !== '';
      }
      if (draft.awsAuthPosture === 'saved') return Boolean(draft.savedCredentialId);
      return true; // host_role
    }
    case 'gcp_pubsub': {
      if (!draft.gcpProject.trim() || !draft.gcpSubscription.trim()) return false;
      if (draft.credPosture === 'saved') return Boolean(draft.savedCredentialId);
      if (draft.credPosture === 'inline') return draft.gcpCredentialsJson.trim() !== '';
      return true;
    }
    case 'azure_event_hubs': {
      if (!draft.azureNamespace.trim() || !draft.azureEventHubName.trim()) return false;
      if (!isValidAzureCheckpointContainer(draft.azureCheckpointContainer)) return false;
      if (!isValidAzureCheckpointAccount(draft.azureCheckpointAccount)) return false;
      if (draft.credPosture === 'saved') return Boolean(draft.savedCredentialId);
      if (draft.credPosture === 'inline') {
        if (draft.azureAuthPosture === 'connection_string') {
          return draft.azureConnectionString.trim() !== '';
        }
        return (
          draft.azureTenantId.trim() !== '' &&
          draft.azureClientId.trim() !== '' &&
          draft.azureClientSecret.trim() !== ''
        );
      }
      return true;
    }
    case 'kafka': {
      const hasTopic = draft.kafkaTopicsText.split(/[,\n]/).some((t) => t.trim() !== '');
      if (!draft.kafkaBootstrapServers.trim() || !hasTopic) return false;
      if (draft.credPosture === 'saved') return Boolean(draft.savedCredentialId);
      if (draft.credPosture === 'inline' && draft.kafkaSaslMechanism !== 'NONE') {
        return draft.kafkaUsername.trim() !== '' && draft.kafkaPassword.trim() !== '';
      }
      return true;
    }
    default:
      return false;
  }
}

export interface ConfigurePullStepProps {
  item: ConnectCatalogItem;
  spec?: ConnectorSpecInfo;
  specsLoading?: boolean;
  specsError?: string | null;
  draft: ConnectDraftState;
  savedCredentials: CloudCredential[];
  onChange: (patch: Partial<ConnectDraftState>) => void;
  onBack: () => void;
  onCheckEvents: () => void;
}

export function ConfigurePullStep({
  item,
  spec,
  specsLoading = false,
  specsError = null,
  draft,
  savedCredentials,
  onChange,
  onBack,
  onCheckEvents,
}: ConfigurePullStepProps) {
  const [revealSecrets, setRevealSecrets] = useState<Record<string, boolean>>({});
  const [snippetFormat, setSnippetFormat] = useState<'terraform' | 'cloudformation'>('terraform');
  const [editingName, setEditingName] = useState(false);

  const isAwsPull =
    item.kind === 'cloud_pull' &&
    (item.pullProvider === 'aws_s3' ||
      item.pullProvider === 'aws_sqs' ||
      item.pullProvider === 'crowdstrike_fdr');

  const parsedSqs = useMemo(() => parseSqsQueueUrl(draft.sqsQueueUrl), [draft.sqsQueueUrl]);

  const awsSnippetText = useMemo(() => {
    const input = {
      queueUrl: draft.sqsQueueUrl,
      bucketName: draft.awsBucketHint,
      externalId: draft.awsExternalId,
      includeS3Read: item.pullProvider !== 'aws_sqs',
    };
    return snippetFormat === 'terraform'
      ? buildAwsTerraformSnippet(input)
      : buildAwsCloudFormationSnippet(input);
  }, [draft.sqsQueueUrl, draft.awsBucketHint, draft.awsExternalId, item.pullProvider, snippetFormat]);

  const ready = isDraftReadyToTest(item, draft, spec);
  const resolvedName = suggestFeedName(item, draft);

  return (
    <div className="space-y-8" data-testid="connect-step-configure">
      <div className="grid grid-cols-1 gap-8 lg:grid-cols-[1.15fr_0.85fr] items-start">
        {/* Left column: clean flat form stack matching Screens 3 & 7 (no nested boxes) */}
        <div className="space-y-6 min-w-0">
          {isAwsPull && (
            <AwsPullForm
              item={item}
              draft={draft}
              parsedSqs={parsedSqs}
              savedCredentials={savedCredentials}
              revealSecret={Boolean(revealSecrets.aws)}
              onToggleReveal={() => setRevealSecrets((prev) => ({ ...prev, aws: !prev.aws }))}
              onChange={onChange}
            />
          )}

          {item.kind === 'cloud_pull' && item.pullProvider === 'gcp_pubsub' && (
            <GcpPubSubForm
              draft={draft}
              savedCredentials={savedCredentials}
              onChange={onChange}
            />
          )}

          {item.kind === 'cloud_pull' && item.pullProvider === 'azure_event_hubs' && (
            <AzureEventHubsForm
              draft={draft}
              savedCredentials={savedCredentials}
              revealSecret={Boolean(revealSecrets.azure)}
              onToggleReveal={() => setRevealSecrets((prev) => ({ ...prev, azure: !prev.azure }))}
              onChange={onChange}
            />
          )}

          {item.kind === 'cloud_pull' && item.pullProvider === 'kafka' && (
            <KafkaForm
              draft={draft}
              savedCredentials={savedCredentials}
              revealSecret={Boolean(revealSecrets.kafka)}
              onToggleReveal={() => setRevealSecrets((prev) => ({ ...prev, kafka: !prev.kafka }))}
              onChange={onChange}
            />
          )}

          {item.kind === 'connector' && (
            <ConnectorSpecForm
              spec={spec}
              specsLoading={specsLoading}
              specsError={specsError}
              draft={draft}
              savedCredentials={savedCredentials}
              revealSecrets={revealSecrets}
              onToggleReveal={(key) =>
                setRevealSecrets((prev) => ({ ...prev, [key]: !prev[key] }))
              }
              onChange={onChange}
            />
          )}

          {/* Clean divider-separated "Already set for you" rows matching Screens 3 & 7 */}
          <div className="space-y-1 pt-2">
            <h2 className="text-[14px] font-semibold text-foreground pb-1">
              Already set for you
            </h2>
            <dl className="divide-y divide-border/70 border-b border-border/70 text-[13px]">
              <div className="flex flex-wrap items-center justify-between gap-3 py-2.5">
                <dt className="text-muted-foreground">Source name</dt>
                <dd className="flex items-center gap-4 min-w-0">
                  {editingName ? (
                    <div className="flex items-center gap-2">
                      <Input
                        id="connect-feed-name"
                        aria-label="Source name"
                        value={draft.feedName}
                        onChange={(e) => onChange({ feedName: e.target.value })}
                        placeholder={resolvedName}
                        autoFocus
                        className="h-8 w-52 bg-background font-mono text-[12.5px]"
                      />
                      <button
                        type="button"
                        onClick={() => setEditingName(false)}
                        className="text-[12.5px] font-medium text-primary hover:underline"
                      >
                        Done
                      </button>
                    </div>
                  ) : (
                    <>
                      <span className="font-mono text-[12.5px] text-foreground truncate">
                        {resolvedName}
                      </span>
                      <button
                        type="button"
                        data-testid="connect-defaults-toggle"
                        aria-label="Change source name"
                        onClick={() => setEditingName(true)}
                        className="text-[12.5px] font-medium text-primary hover:underline shrink-0"
                      >
                        Change
                      </button>
                    </>
                  )}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 py-2.5">
                <dt className="text-muted-foreground">Checks for new events</dt>
                <dd className="text-foreground text-right">{item.scheduleSummary}</dd>
              </div>
              <div className="flex items-center justify-between gap-3 py-2.5">
                <dt className="text-muted-foreground">Starts from</dt>
                <dd className="text-foreground text-right">{item.startsFromSummary}</dd>
              </div>
              <div className="flex items-center justify-between gap-3 py-2.5">
                <dt className="text-muted-foreground">Parser</dt>
                <dd className="text-foreground text-right">{item.parserSummary}</dd>
              </div>
            </dl>
          </div>
        </div>

        {/* Right column: ONE clean surface card ("In AWS" / "In Okta" / etc.) — NO mock setup-link */}
        <aside className="rounded-md border border-border bg-card/70 p-6 space-y-5 min-w-0">
          <h2 className="text-[14px] font-semibold text-foreground">
            In {item.vendorShort}
          </h2>

          {isAwsPull && draft.awsAuthPosture === 'role' ? (
            <div className="space-y-4" data-testid="aws-iac-snippets">
              <ol className="list-decimal pl-5 space-y-4 text-[13px] leading-relaxed text-foreground/90">
                <li className="space-y-3 pl-1">
                  <div>
                    Create the role with Terraform or CloudFormation.
                    {draft.awsExternalId.trim()
                      ? ' Your External ID is filled in below.'
                      : ' Add an optional External ID on the left if your policy requires one.'}
                  </div>
                  <div className="space-y-2.5">
                    <div className="flex items-center gap-1.5" role="group" aria-label="Template format">
                      <button
                        type="button"
                        aria-pressed={snippetFormat === 'terraform'}
                        onClick={() => setSnippetFormat('terraform')}
                        className={cn(
                          'h-8 rounded-md border px-3 text-[12px] font-medium transition-colors',
                          snippetFormat === 'terraform'
                            ? 'border-border bg-muted text-foreground'
                            : 'border-border/70 bg-transparent text-muted-foreground hover:text-foreground',
                        )}
                      >
                        Terraform
                      </button>
                      <button
                        type="button"
                        aria-pressed={snippetFormat === 'cloudformation'}
                        onClick={() => setSnippetFormat('cloudformation')}
                        className={cn(
                          'h-8 rounded-md border px-3 text-[12px] font-medium transition-colors',
                          snippetFormat === 'cloudformation'
                            ? 'border-border bg-muted text-foreground'
                            : 'border-border/70 bg-transparent text-muted-foreground hover:text-foreground',
                        )}
                      >
                        CloudFormation
                      </button>
                    </div>
                    <CodeBlock
                      code={awsSnippetText}
                      language={snippetFormat === 'terraform' ? 'text' : 'yaml'}
                      copyable
                      maxHeight={260}
                    />
                  </div>
                </li>
                <li className="pl-1">Copy the Role ARN into this form.</li>
              </ol>

              {item.pullProvider !== 'aws_sqs' && (
                <div className="border-t border-border/70 pt-4 space-y-1.5">
                  <Label htmlFor="connect-aws-bucket" className="text-[12px] text-muted-foreground">
                    S3 bucket name for the template (optional)
                  </Label>
                  <Input
                    id="connect-aws-bucket"
                    value={draft.awsBucketHint}
                    onChange={(e) => onChange({ awsBucketHint: e.target.value })}
                    placeholder="acme-cloudtrail-logs"
                    className="h-9 bg-background font-mono text-[12.5px]"
                  />
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-4">
              <ol className="list-decimal pl-5 space-y-3.5 text-[13px] leading-relaxed text-foreground/90">
                {item.setupSteps.map((step) => (
                  <li key={step.title} className="pl-1 space-y-0.5">
                    <div className="font-medium text-foreground">{step.title}</div>
                    <p className="text-[12.5px] text-muted-foreground leading-relaxed">
                      {step.detail}
                    </p>
                  </li>
                ))}
              </ol>
              <div className="border-t border-border/70 pt-3.5 text-[12.5px] text-muted-foreground leading-relaxed">
                <span className="font-medium text-foreground">Required permission: </span>
                {item.requiredRole}
              </div>
            </div>
          )}
        </aside>
      </div>

      {/* Clean bottom bar matching Screens 3 & 7 */}
      <footer className="flex items-center justify-between gap-3 border-t border-border pt-5">
        <button
          type="button"
          onClick={onBack}
          data-testid="connect-back-to-pick"
          className="h-9 px-1 text-[13px] font-medium text-muted-foreground hover:text-foreground transition-colors"
        >
          Back
        </button>
        <Button
          type="button"
          size="sm"
          className="h-9 px-4 text-[13px] font-medium"
          disabled={!ready}
          onClick={onCheckEvents}
          data-testid="connect-check-events-btn"
        >
          Test connection
        </Button>
      </footer>
    </div>
  );
}

function AwsPullForm({
  draft,
  parsedSqs,
  savedCredentials,
  revealSecret,
  onToggleReveal,
  onChange,
}: {
  item: ConnectCatalogItem;
  draft: ConnectDraftState;
  parsedSqs: ReturnType<typeof parseSqsQueueUrl>;
  savedCredentials: CloudCredential[];
  revealSecret: boolean;
  onToggleReveal: () => void;
  onChange: (patch: Partial<ConnectDraftState>) => void;
}) {
  const postures: Array<{ id: AwsAuthPosture; label: string }> = [
    { id: 'role', label: 'Cross-account role (recommended)' },
    { id: 'keys', label: 'Access keys' },
    { id: 'host_role', label: 'Host IAM role' },
    ...(savedCredentials.length > 0 ? [{ id: 'saved' as const, label: `Saved (${savedCredentials.length})` }] : []),
  ];

  const postureHelper =
    draft.awsAuthPosture === 'role'
      ? 'No secret to store or rotate. You can cut access from AWS at any time.'
      : draft.awsAuthPosture === 'host_role'
        ? 'nano uses its own EC2 instance profile, ECS task role, or EKS IRSA identity. No static keys are stored.'
        : draft.awsAuthPosture === 'keys'
          ? 'Encrypted at rest once live. Use a dedicated IAM user scoped only to read this queue and bucket.'
          : 'Reuse an encrypted AWS credential already stored in nano.';

  return (
    <div className="space-y-6">
      <div className="space-y-1.5">
        <Label htmlFor="connect-aws-queue-url" className="text-[13px] font-medium text-foreground">
          SQS queue URL
        </Label>
        <Input
          id="connect-aws-queue-url"
          value={draft.sqsQueueUrl}
          onChange={(e) => {
            const url = e.target.value;
            const parsed = parseSqsQueueUrl(url);
            onChange({
              sqsQueueUrl: url,
              ...(parsed.region ? { awsRegion: parsed.region } : {}),
            });
          }}
          placeholder="https://sqs.us-east-1.amazonaws.com/123456789012/cloudtrail"
          className="h-10 bg-background font-mono text-[13px]"
          data-testid="connect-aws-queue-url"
        />
        {parsedSqs.region && parsedSqs.accountId ? (
          <p className="text-[12px] text-muted-foreground">
            Region <span className="font-mono text-foreground/90">{parsedSqs.region}</span> and account{' '}
            <span className="font-mono text-foreground/90">{parsedSqs.accountId}</span>, read from the URL.
          </p>
        ) : (
          <div className="pt-1 flex items-center gap-2">
            <Label htmlFor="connect-aws-region" className="text-[12px] text-muted-foreground shrink-0">
              AWS region
            </Label>
            <Input
              id="connect-aws-region"
              value={draft.awsRegion}
              onChange={(e) => onChange({ awsRegion: e.target.value })}
              placeholder="us-east-1"
              className="h-8 w-40 bg-background font-mono text-[12px]"
            />
          </div>
        )}
      </div>

      <div className="space-y-2.5">
        <span className="block text-[13px] font-medium text-foreground">How nano signs in</span>
        <div
          className="flex flex-wrap gap-1 rounded-md bg-muted/60 border border-border/60 p-1"
          role="radiogroup"
          aria-label="AWS authentication posture"
        >
          {postures.map((p) => {
            const active = draft.awsAuthPosture === p.id;
            return (
              <button
                key={p.id}
                type="button"
                role="radio"
                aria-checked={active}
                data-testid={`aws-posture-${p.id}`}
                onClick={() => onChange({ awsAuthPosture: p.id })}
                className={cn(
                  'flex-auto min-h-9 py-1.5 rounded-md px-3.5 text-[12.5px] font-medium whitespace-nowrap transition-colors',
                  active
                    ? 'bg-card text-foreground border border-border/70'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                {p.label}
              </button>
            );
          })}
        </div>
        <p className="text-[12px] text-muted-foreground">{postureHelper}</p>
      </div>

      {draft.awsAuthPosture === 'role' && (
        <div className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="connect-aws-role-arn" className="text-[13px] font-medium text-foreground">
              Role ARN
            </Label>
            <Input
              id="connect-aws-role-arn"
              value={draft.awsRoleArn}
              onChange={(e) => onChange({ awsRoleArn: e.target.value })}
              placeholder="arn:aws:iam::123456789012:role/nano-cloudtrail-read"
              className="h-10 bg-background font-mono text-[13px]"
              data-testid="connect-aws-role-arn"
            />
          </div>
          <AwsExternalIdField
            id="connect-aws-external-id"
            value={draft.awsExternalId}
            onChange={(awsExternalId) => onChange({ awsExternalId })}
            labelClassName="text-[13px] font-medium text-foreground"
          />
        </div>
      )}

      {draft.awsAuthPosture === 'keys' && (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="connect-aws-ak" className="text-[13px] font-medium text-foreground">
              Access Key ID
            </Label>
            <Input
              id="connect-aws-ak"
              value={draft.awsAccessKeyId}
              onChange={(e) => onChange({ awsAccessKeyId: e.target.value })}
              placeholder="AKIA…"
              autoComplete="off"
              className="h-10 bg-background font-mono text-[13px]"
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="connect-aws-sk" className="text-[13px] font-medium text-foreground">
              Secret Access Key
            </Label>
            <div className="relative">
              <Input
                id="connect-aws-sk"
                type={revealSecret ? 'text' : 'password'}
                value={draft.awsSecretAccessKey}
                onChange={(e) => onChange({ awsSecretAccessKey: e.target.value })}
                autoComplete="new-password"
                className="h-10 bg-background pr-9 font-mono text-[13px]"
              />
              <button
                type="button"
                onClick={onToggleReveal}
                aria-label={revealSecret ? 'Hide secret' : 'Show secret'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
              >
                {revealSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>
        </div>
      )}

      {draft.awsAuthPosture === 'saved' && (
        <SavedCredentialSelect
          credentials={savedCredentials}
          value={draft.savedCredentialId}
          onChange={(savedCredentialId) => onChange({ savedCredentialId })}
        />
      )}
    </div>
  );
}

function ConnectorSpecForm({
  spec,
  specsLoading,
  specsError,
  draft,
  savedCredentials,
  revealSecrets,
  onToggleReveal,
  onChange,
}: {
  spec?: ConnectorSpecInfo;
  specsLoading?: boolean;
  specsError?: string | null;
  draft: ConnectDraftState;
  savedCredentials: CloudCredential[];
  revealSecrets: Record<string, boolean>;
  onToggleReveal: (key: string) => void;
  onChange: (patch: Partial<ConnectDraftState>) => void;
}) {
  if (!spec) {
    if (specsError) {
      return (
        <Notice tone="danger" role="alert" data-testid="connect-schema-error">
          Could not load connector schema: {specsError}
        </Notice>
      );
    }
    if (!specsLoading) {
      return (
        <Notice tone="warning" role="status" data-testid="connect-schema-unavailable">
          This connector schema is unavailable on this server. Verify your account permissions or select another product.
        </Notice>
      );
    }
    return (
      <div className="flex items-center gap-2 py-4 text-[13px] text-muted-foreground">
        <LoadingIcon variant="parse" className="h-4 w-4 text-primary shrink-0" />
        Loading connector schema…
      </div>
    );
  }

  const optionalFields = new Set(spec.optional_config_fields ?? []);

  return (
    <div className="space-y-6">
      {(spec.config_field_info ?? []).map((field) => {
        const val = draft.connectorConfig[field.key];
        const isOptional = optionalFields.has(field.key);
        if (field.choices && field.choices.length > 0) {
          const selected = Array.isArray(val) ? val : [];
          return (
            <div key={field.key} className="space-y-2">
              <Label className="text-[13px] font-medium text-foreground">
                {field.label}
                {isOptional ? ' (optional)' : ''}
              </Label>
              <div className="flex flex-wrap gap-2">
                {field.choices.map((ch) => {
                  const checked = selected.includes(ch.value);
                  return (
                    <label
                      key={ch.value}
                      className="inline-flex items-center gap-2 rounded-md border border-border bg-card/50 px-3 py-1.5 text-[12.5px] cursor-pointer hover:bg-card"
                    >
                      <Checkbox
                        checked={checked}
                        onCheckedChange={(next) => {
                          const nextArr =
                            next === true
                              ? [...selected, ch.value]
                              : selected.filter((v) => v !== ch.value);
                          onChange({
                            connectorConfig: { ...draft.connectorConfig, [field.key]: nextArr },
                          });
                        }}
                        className="h-3.5 w-3.5"
                      />
                      <span>{ch.label}</span>
                    </label>
                  );
                })}
              </div>
              {field.help && (
                <p className="text-[12px] text-muted-foreground leading-snug">{field.help}</p>
              )}
            </div>
          );
        }
        return (
          <div key={field.key} className="space-y-1.5">
            <Label htmlFor={`conn-cfg-${field.key}`} className="text-[13px] font-medium text-foreground">
              {field.label}
              {isOptional ? ' (optional)' : ''}
            </Label>
            <Input
              id={`conn-cfg-${field.key}`}
              value={typeof val === 'string' ? val : ''}
              onChange={(e) =>
                onChange({
                  connectorConfig: { ...draft.connectorConfig, [field.key]: e.target.value },
                })
              }
              placeholder={field.placeholder || ''}
              className="h-10 bg-background font-mono text-[13px]"
              data-testid={`connect-field-${field.key}`}
            />
            {field.help && (
              <p className="text-[12px] text-muted-foreground leading-snug">{field.help}</p>
            )}
          </div>
        );
      })}

      {savedCredentials.length > 0 && (
        <div className="space-y-2">
          <span className="block text-[13px] font-medium text-foreground">How nano signs in</span>
          <div className="flex flex-wrap gap-1 rounded-lg bg-muted/60 border border-border/60 p-1">
            <button
              type="button"
              aria-pressed={draft.credPosture === 'inline'}
              onClick={() => onChange({ credPosture: 'inline' })}
              className={cn(
                'flex-1 min-w-[140px] h-9 rounded-md px-3 text-[12.5px] font-medium transition-colors',
                draft.credPosture === 'inline'
                  ? 'bg-card text-foreground border border-border/70'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              New credential
            </button>
            <button
              type="button"
              aria-pressed={draft.credPosture === 'saved'}
              onClick={() => onChange({ credPosture: 'saved' })}
              className={cn(
                'flex-1 min-w-[140px] h-9 rounded-md px-3 text-[12.5px] font-medium transition-colors',
                draft.credPosture === 'saved'
                  ? 'bg-card text-foreground border border-border/70'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Saved ({savedCredentials.length})
            </button>
          </div>
        </div>
      )}

      {draft.credPosture === 'saved' && savedCredentials.length > 0 ? (
        <SavedCredentialSelect
          credentials={savedCredentials}
          value={draft.savedCredentialId}
          onChange={(savedCredentialId) => onChange({ savedCredentialId })}
        />
      ) : (
        <div className="space-y-4">
          {(spec.credential_field_info ?? []).map((field) => {
            const val = draft.connectorSecrets[field.key] ?? '';
            const revealed = Boolean(revealSecrets[field.key]);
            const isMultiline = field.key.includes('json') || field.key.includes('private_key');
            return (
              <div key={field.key} className="space-y-1.5">
                <Label htmlFor={`conn-sec-${field.key}`} className="text-[13px] font-medium text-foreground">
                  {field.label}
                </Label>
                {isMultiline ? (
                  <Textarea
                    id={`conn-sec-${field.key}`}
                    rows={4}
                    value={val}
                    onChange={(e) =>
                      onChange({
                        connectorSecrets: { ...draft.connectorSecrets, [field.key]: e.target.value },
                      })
                    }
                    placeholder={field.placeholder || ''}
                    className="bg-background font-mono text-[12.5px]"
                    data-testid={`connect-secret-${field.key}`}
                  />
                ) : (
                  <div className="relative">
                    <Input
                      id={`conn-sec-${field.key}`}
                      type={!revealed ? 'password' : 'text'}
                      value={val}
                      onChange={(e) =>
                        onChange({
                          connectorSecrets: { ...draft.connectorSecrets, [field.key]: e.target.value },
                        })
                      }
                      placeholder={field.placeholder || ''}
                      autoComplete="new-password"
                      className="h-10 bg-background pr-9 font-mono text-[13px]"
                      data-testid={`connect-secret-${field.key}`}
                    />
                    <button
                      type="button"
                      onClick={() => onToggleReveal(field.key)}
                      aria-label={revealed ? `Hide ${field.label}` : `Show ${field.label}`}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                    >
                      {revealed ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                )}
                {field.help && (
                  <p className="text-[12px] text-muted-foreground leading-snug">{field.help}</p>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function GcpPubSubForm({
  draft,
  savedCredentials,
  onChange,
}: {
  draft: ConnectDraftState;
  savedCredentials: CloudCredential[];
  onChange: (patch: Partial<ConnectDraftState>) => void;
}) {
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="connect-gcp-project" className="text-[13px] font-medium text-foreground">
            GCP project ID
          </Label>
          <Input
            id="connect-gcp-project"
            value={draft.gcpProject}
            onChange={(e) => onChange({ gcpProject: e.target.value })}
            placeholder="my-security-project"
            className="h-10 bg-background font-mono text-[13px]"
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="connect-gcp-sub" className="text-[13px] font-medium text-foreground">
            Subscription name
          </Label>
          <Input
            id="connect-gcp-sub"
            value={draft.gcpSubscription}
            onChange={(e) => onChange({ gcpSubscription: e.target.value })}
            placeholder="audit-logs-nano-sub"
            className="h-10 bg-background font-mono text-[13px]"
          />
        </div>
      </div>

      <GenericAuthPostureBar
        posture={draft.credPosture}
        savedCount={savedCredentials.length}
        inlineLabel="Service account JSON"
        ambientLabel="Host GCE/GKE identity"
        onChange={(credPosture) => onChange({ credPosture })}
      />

      {draft.credPosture === 'inline' && (
        <div className="space-y-1.5">
          <Label htmlFor="connect-gcp-json" className="text-[13px] font-medium text-foreground">
            Service account JSON
          </Label>
          <Textarea
            id="connect-gcp-json"
            rows={5}
            value={draft.gcpCredentialsJson}
            onChange={(e) => onChange({ gcpCredentialsJson: e.target.value })}
            placeholder='{"type": "service_account", "project_id": "...", "client_email": "...", "private_key": "..."}'
            className="bg-background font-mono text-[12px]"
          />
        </div>
      )}
      {draft.credPosture === 'saved' && (
        <SavedCredentialSelect
          credentials={savedCredentials}
          value={draft.savedCredentialId}
          onChange={(savedCredentialId) => onChange({ savedCredentialId })}
        />
      )}
      {draft.credPosture === 'ambient' && (
        <p className="text-[12.5px] text-muted-foreground">
          nano authenticates with GCE/GKE ambient workload identity. No JSON key is stored.
        </p>
      )}
    </div>
  );
}

function AzureEventHubsForm({
  draft,
  savedCredentials,
  revealSecret,
  onToggleReveal,
  onChange,
}: {
  draft: ConnectDraftState;
  savedCredentials: CloudCredential[];
  revealSecret: boolean;
  onToggleReveal: () => void;
  onChange: (patch: Partial<ConnectDraftState>) => void;
}) {
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="space-y-1.5 sm:col-span-2">
          <Label htmlFor="connect-az-ns" className="text-[13px] font-medium text-foreground">
            Namespace
          </Label>
          <Input
            id="connect-az-ns"
            value={draft.azureNamespace}
            onChange={(e) => onChange({ azureNamespace: e.target.value })}
            placeholder="prod-sec-logs.servicebus.windows.net"
            className="h-10 bg-background font-mono text-[13px]"
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="connect-az-hub" className="text-[13px] font-medium text-foreground">
            Event Hub name
          </Label>
          <Input
            id="connect-az-hub"
            value={draft.azureEventHubName}
            onChange={(e) => onChange({ azureEventHubName: e.target.value })}
            placeholder="insights-logs-signinlogs"
            className="h-10 bg-background font-mono text-[13px]"
          />
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="space-y-1.5">
          <Label htmlFor="connect-az-cg" className="text-[13px] font-medium text-foreground">
            Consumer group
          </Label>
          <Input
            id="connect-az-cg"
            value={draft.azureConsumerGroup}
            onChange={(e) => onChange({ azureConsumerGroup: e.target.value })}
            placeholder="$Default"
            className="h-10 bg-background font-mono text-[13px]"
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="connect-az-checkpoint" className="text-[13px] font-medium text-foreground">
            Checkpoint container
          </Label>
          <Input
            id="connect-az-checkpoint"
            value={draft.azureCheckpointContainer}
            onChange={(e) => onChange({ azureCheckpointContainer: e.target.value })}
            placeholder="nano-checkpoints"
            className="h-10 bg-background font-mono text-[13px]"
            data-testid="connect-az-checkpoint"
          />
          {draft.azureCheckpointContainer.trim() !== '' &&
            !isValidAzureCheckpointContainer(draft.azureCheckpointContainer) && (
              <p className="text-[11.5px] text-destructive leading-snug">
                Use 3–63 lowercase letters, digits, or single hyphens.
              </p>
            )}
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="connect-az-checkpoint-account" className="text-[13px] font-medium text-foreground">
            Checkpoint storage account
          </Label>
          <Input
            id="connect-az-checkpoint-account"
            value={draft.azureCheckpointAccount}
            onChange={(e) => onChange({ azureCheckpointAccount: e.target.value })}
            placeholder="nanocheckpoints"
            className="h-10 bg-background font-mono text-[13px]"
            data-testid="connect-az-checkpoint-account"
          />
          {draft.azureCheckpointAccount.trim() !== '' &&
          !isValidAzureCheckpointAccount(draft.azureCheckpointAccount) ? (
            <p className="text-[11.5px] text-destructive leading-snug">
              Use 3–24 lowercase letters or digits.
            </p>
          ) : (
            <p className="text-[11.5px] text-muted-foreground leading-snug">
              Required in Vector/ClickHouse mode unless a storage connection string is set.
            </p>
          )}
        </div>
      </div>

      <GenericAuthPostureBar
        posture={draft.credPosture}
        savedCount={savedCredentials.length}
        inlineLabel="Inline credential"
        ambientLabel="Managed identity"
        onChange={(credPosture) => onChange({ credPosture })}
      />

      {draft.credPosture === 'inline' && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-1 rounded-lg bg-muted/60 border border-border/60 p-1">
            <button
              type="button"
              aria-pressed={draft.azureAuthPosture === 'connection_string'}
              onClick={() => onChange({ azureAuthPosture: 'connection_string' })}
              className={cn(
                'flex-1 min-w-[140px] h-9 rounded-md px-3 text-[12.5px] font-medium transition-colors',
                draft.azureAuthPosture === 'connection_string'
                  ? 'bg-card text-foreground border border-border/70'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              SAS Connection String
            </button>
            <button
              type="button"
              aria-pressed={draft.azureAuthPosture === 'entra'}
              onClick={() => onChange({ azureAuthPosture: 'entra' })}
              className={cn(
                'flex-1 min-w-[140px] h-9 rounded-md px-3 text-[12.5px] font-medium transition-colors',
                draft.azureAuthPosture === 'entra'
                  ? 'bg-card text-foreground border border-border/70'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Entra ID App
            </button>
          </div>
          {draft.azureAuthPosture === 'connection_string' ? (
            <div className="space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="connect-az-cs" className="text-[13px] font-medium text-foreground">
                  Connection String
                </Label>
                <div className="relative">
                  <Input
                    id="connect-az-cs"
                    type={revealSecret ? 'text' : 'password'}
                    value={draft.azureConnectionString}
                    onChange={(e) => onChange({ azureConnectionString: e.target.value })}
                    placeholder="Endpoint=sb://..."
                    autoComplete="new-password"
                    className="h-10 bg-background pr-9 font-mono text-[13px]"
                  />
                  <button
                    type="button"
                    onClick={onToggleReveal}
                    aria-label={revealSecret ? 'Hide secret' : 'Show secret'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  >
                    {revealSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="connect-az-storage-cs" className="text-[13px] font-medium text-foreground">
                  Checkpoint storage connection string (optional)
                </Label>
                <Input
                  id="connect-az-storage-cs"
                  type={revealSecret ? 'text' : 'password'}
                  value={draft.azureCheckpointConnectionString}
                  onChange={(e) => onChange({ azureCheckpointConnectionString: e.target.value })}
                  placeholder="DefaultEndpointsProtocol=https;AccountName=..."
                  autoComplete="new-password"
                  className="h-10 bg-background font-mono text-[13px]"
                  data-testid="connect-az-storage-cs"
                />
              </div>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div className="space-y-1.5">
                <Label htmlFor="connect-az-tenant" className="text-[13px] font-medium text-foreground">
                  Tenant ID
                </Label>
                <Input
                  id="connect-az-tenant"
                  value={draft.azureTenantId}
                  onChange={(e) => onChange({ azureTenantId: e.target.value })}
                  className="h-10 bg-background font-mono text-[13px]"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="connect-az-client" className="text-[13px] font-medium text-foreground">
                  Client ID
                </Label>
                <Input
                  id="connect-az-client"
                  value={draft.azureClientId}
                  onChange={(e) => onChange({ azureClientId: e.target.value })}
                  className="h-10 bg-background font-mono text-[13px]"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="connect-az-secret" className="text-[13px] font-medium text-foreground">
                  Client Secret
                </Label>
                <Input
                  id="connect-az-secret"
                  type={revealSecret ? 'text' : 'password'}
                  value={draft.azureClientSecret}
                  onChange={(e) => onChange({ azureClientSecret: e.target.value })}
                  autoComplete="new-password"
                  className="h-10 bg-background font-mono text-[13px]"
                />
              </div>
            </div>
          )}
        </div>
      )}
      {draft.credPosture === 'saved' && (
        <SavedCredentialSelect
          credentials={savedCredentials}
          value={draft.savedCredentialId}
          onChange={(savedCredentialId) => onChange({ savedCredentialId })}
        />
      )}
      {draft.credPosture === 'ambient' && (
        <p className="text-[12.5px] text-muted-foreground">
          nano authenticates with Azure Managed Identity on the host.
        </p>
      )}
    </div>
  );
}

function KafkaForm({
  draft,
  savedCredentials,
  revealSecret,
  onToggleReveal,
  onChange,
}: {
  draft: ConnectDraftState;
  savedCredentials: CloudCredential[];
  revealSecret: boolean;
  onToggleReveal: () => void;
  onChange: (patch: Partial<ConnectDraftState>) => void;
}) {
  return (
    <div className="space-y-6">
      <div className="space-y-1.5">
        <Label htmlFor="connect-kafka-brokers" className="text-[13px] font-medium text-foreground">
          Bootstrap servers
        </Label>
        <Input
          id="connect-kafka-brokers"
          value={draft.kafkaBootstrapServers}
          onChange={(e) => onChange({ kafkaBootstrapServers: e.target.value })}
          placeholder="pkc-abc123.us-east-1.aws.confluent.cloud:9092"
          className="h-10 bg-background font-mono text-[13px]"
        />
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="connect-kafka-topics" className="text-[13px] font-medium text-foreground">
            Topics (comma-separated)
          </Label>
          <Input
            id="connect-kafka-topics"
            value={draft.kafkaTopicsText}
            onChange={(e) => onChange({ kafkaTopicsText: e.target.value })}
            placeholder="security-logs, auth-events"
            className="h-10 bg-background font-mono text-[13px]"
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="connect-kafka-group" className="text-[13px] font-medium text-foreground">
            Consumer group ID
          </Label>
          <Input
            id="connect-kafka-group"
            value={draft.kafkaGroupId}
            onChange={(e) => onChange({ kafkaGroupId: e.target.value })}
            placeholder="nano-siem"
            className="h-10 bg-background font-mono text-[13px]"
          />
        </div>
      </div>

      <GenericAuthPostureBar
        posture={draft.credPosture}
        savedCount={savedCredentials.length}
        inlineLabel="SASL credentials"
        ambientLabel="No SASL auth"
        onChange={(credPosture) => onChange({ credPosture })}
      />

      {draft.credPosture === 'inline' && (
        <div className="space-y-4">
          <div className="space-y-1.5 max-w-xs">
            <Label className="text-[13px] font-medium text-foreground">SASL mechanism</Label>
            <Select
              value={draft.kafkaSaslMechanism}
              onValueChange={(v) =>
                onChange({
                  kafkaSaslMechanism: v as ConnectDraftState['kafkaSaslMechanism'],
                })
              }
            >
              <SelectTrigger className="h-10 text-[13px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="PLAIN">PLAIN</SelectItem>
                <SelectItem value="SCRAM-SHA-256">SCRAM-SHA-256</SelectItem>
                <SelectItem value="SCRAM-SHA-512">SCRAM-SHA-512</SelectItem>
                <SelectItem value="NONE">None</SelectItem>
              </SelectContent>
            </Select>
          </div>
          {draft.kafkaSaslMechanism !== 'NONE' && (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="connect-kafka-user" className="text-[13px] font-medium text-foreground">
                  Username
                </Label>
                <Input
                  id="connect-kafka-user"
                  value={draft.kafkaUsername}
                  onChange={(e) => onChange({ kafkaUsername: e.target.value })}
                  className="h-10 bg-background font-mono text-[13px]"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="connect-kafka-pass" className="text-[13px] font-medium text-foreground">
                  Password
                </Label>
                <div className="relative">
                  <Input
                    id="connect-kafka-pass"
                    type={revealSecret ? 'text' : 'password'}
                    value={draft.kafkaPassword}
                    onChange={(e) => onChange({ kafkaPassword: e.target.value })}
                    autoComplete="new-password"
                    className="h-10 bg-background pr-9 font-mono text-[13px]"
                  />
                  <button
                    type="button"
                    onClick={onToggleReveal}
                    aria-label={revealSecret ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  >
                    {revealSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {draft.credPosture !== 'saved' && (
        <label className="inline-flex items-center gap-2.5 text-[13px] text-foreground cursor-pointer">
          <Checkbox
            checked={draft.kafkaTls}
            onCheckedChange={(checked) => onChange({ kafkaTls: checked === true })}
            className="h-4 w-4"
            data-testid="connect-kafka-tls"
          />
          <span>Require TLS</span>
        </label>
      )}

      {draft.credPosture === 'saved' && (
        <SavedCredentialSelect
          credentials={savedCredentials}
          value={draft.savedCredentialId}
          onChange={(savedCredentialId) => onChange({ savedCredentialId })}
        />
      )}
    </div>
  );
}

function GenericAuthPostureBar({
  posture,
  savedCount,
  inlineLabel,
  ambientLabel,
  onChange,
}: {
  posture: GenericCredPosture;
  savedCount: number;
  inlineLabel: string;
  ambientLabel: string;
  onChange: (next: GenericCredPosture) => void;
}) {
  return (
    <div className="space-y-2">
      <span className="block text-[13px] font-medium text-foreground">How nano signs in</span>
      <div className="flex flex-wrap gap-1 rounded-lg bg-muted/60 border border-border/60 p-1">
        <button
          type="button"
          aria-pressed={posture === 'inline'}
          onClick={() => onChange('inline')}
          className={cn(
            'flex-1 min-w-[130px] h-9 rounded-md px-3 text-[12.5px] font-medium transition-colors',
            posture === 'inline'
              ? 'bg-card text-foreground border border-border/70'
              : 'text-muted-foreground hover:text-foreground',
          )}
        >
          {inlineLabel}
        </button>
        {savedCount > 0 && (
          <button
            type="button"
            aria-pressed={posture === 'saved'}
            onClick={() => onChange('saved')}
            className={cn(
              'flex-1 min-w-[110px] h-9 rounded-md px-3 text-[12.5px] font-medium transition-colors',
              posture === 'saved'
                ? 'bg-card text-foreground border border-border/70'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            Saved ({savedCount})
          </button>
        )}
        <button
          type="button"
          aria-pressed={posture === 'ambient'}
          onClick={() => onChange('ambient')}
          className={cn(
            'flex-1 min-w-[130px] h-9 rounded-md px-3 text-[12.5px] font-medium transition-colors',
            posture === 'ambient'
              ? 'bg-card text-foreground border border-border/70'
              : 'text-muted-foreground hover:text-foreground',
          )}
        >
          {ambientLabel}
        </button>
      </div>
    </div>
  );
}

function SavedCredentialSelect({
  credentials,
  value,
  onChange,
}: {
  credentials: CloudCredential[];
  value: string;
  onChange: (id: string) => void;
}) {
  return (
    <div className="space-y-1.5">
      <Label className="text-[13px] font-medium text-foreground">Saved credential</Label>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger className="h-10 text-[13px]">
          <SelectValue placeholder="Choose a saved credential…" />
        </SelectTrigger>
        <SelectContent>
          {credentials.map((c) => (
            <SelectItem key={c.id} value={c.id}>
              <span>{c.name}</span>
              {c.region && <span className="ml-2 font-mono text-[11.5px] text-muted-foreground">{c.region}</span>}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}
