// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertCircle,
  CheckCircle2,
  ChevronRight,
  Cloud,
  CloudDownload,
  Copy,
  Database,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Play,
  Rocket,
  Upload,
} from 'lucide-react';

import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from '@/components/ui/collapsible';
import { useAuth } from '@/contexts/AuthContext';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import type {
  CloudCredential,
  CloudCredentialProvider,
  SourceConfiguration,
  TestPullSourceResponse,
} from '@/lib/api';
import { credentialProviderFor } from '@/components/log-sources/CredentialPicker';
import { PullSampleViewer } from '@/components/cloud-pull/PullSampleViewer';
import { cn } from '@/lib/utils';

export type PullProviderId =
  | 'aws_s3'
  | 'gcp_pubsub'
  | 'azure_event_hubs'
  | 'kafka'
  | 'aws_sqs'
  | 'crowdstrike_fdr';

export interface PullProviderMeta {
  id: PullProviderId;
  label: string;
  shortLabel: string;
  description: string;
  icon: 'cloud' | 'database';
}

export const PULL_PROVIDERS: readonly PullProviderMeta[] = [
  {
    id: 'aws_s3',
    label: 'AWS S3 + SQS',
    shortLabel: 'AWS S3',
    description: 'S3 bucket objects via SQS notifications.',
    icon: 'cloud',
  },
  {
    id: 'gcp_pubsub',
    label: 'GCP Pub/Sub',
    shortLabel: 'GCP Pub/Sub',
    description: 'Google Cloud Pub/Sub subscription.',
    icon: 'cloud',
  },
  {
    id: 'azure_event_hubs',
    label: 'Azure Event Hubs',
    shortLabel: 'Event Hubs',
    description: 'Event Hub consumer group over Kafka TLS.',
    icon: 'cloud',
  },
  {
    id: 'kafka',
    label: 'Kafka',
    shortLabel: 'Kafka',
    description: 'Consume one or more Kafka topics.',
    icon: 'database',
  },
  {
    id: 'aws_sqs',
    label: 'AWS SQS',
    shortLabel: 'AWS SQS',
    description: 'Consume an SQS queue directly.',
    icon: 'cloud',
  },
  {
    id: 'crowdstrike_fdr',
    label: 'CrowdStrike FDR',
    shortLabel: 'CrowdStrike FDR',
    description: 'Falcon Data Replicator S3 + SQS feed.',
    icon: 'cloud',
  },
] as const;

const AWS_REGIONS = [
  'us-east-1', 'us-east-2', 'us-west-1', 'us-west-2',
  'eu-west-1', 'eu-west-2', 'eu-west-3', 'eu-central-1', 'eu-north-1',
  'ap-southeast-1', 'ap-southeast-2', 'ap-northeast-1', 'ap-northeast-2', 'ap-south-1',
  'sa-east-1', 'ca-central-1',
];

const PUBSUB_PATH_RE = /^projects\/([^/]+)\/subscriptions\/([^/]+)$/;
const SQS_REGION_RE = /^https?:\/\/sqs\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?\//i;

const FIELD_LABEL = 'text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground';
const HELP_TEXT = 'text-[10.5px] text-muted-foreground leading-relaxed';
const INPUT_MONO = 'h-8 text-[12px] font-mono bg-card';
const INPUT_BASE = 'h-8 text-[12px] bg-card';

function randomUuidV4(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
  }
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function extractRegionFromSqsUrl(url: string): string | null {
  const m = SQS_REGION_RE.exec(url.trim());
  return m ? m[1].toLowerCase() : null;
}

function suggestName(
  provider: PullProviderId,
  conn: Record<string, unknown>,
  defaultName?: string,
): string {
  if (defaultName?.trim()) return defaultName.trim();
  const slugify = (raw: string) =>
    raw
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48);

  if (provider === 'aws_s3' || provider === 'aws_sqs' || provider === 'crowdstrike_fdr') {
    const q = String(conn.sqs_queue_url || conn.queue_url || '').trim();
    const last = q.split('/').filter(Boolean).pop();
    if (last) return slugify(last);
  }
  if (provider === 'gcp_pubsub') {
    const sub = String(conn.subscription || '').trim();
    if (sub) return slugify(sub);
  }
  if (provider === 'azure_event_hubs') {
    const hub = String(conn.event_hub_name || '').trim();
    if (hub) return slugify(hub);
  }
  if (provider === 'kafka') {
    const topics = Array.isArray(conn.topics) ? conn.topics : [];
    if (topics[0]) return slugify(`kafka-${String(topics[0])}`);
  }
  return '';
}

export function pullProviderMeta(type: string): PullProviderMeta | undefined {
  return PULL_PROVIDERS.find((p) => p.id === type);
}

/** Short human-readable target summary for a Cloud Pull table row (queue, subscription, hub, topic). */
export function summarizePullTarget(config: Pick<SourceConfiguration, 'config_type' | 'connection_config'>): string {
  const c = (config.connection_config ?? {}) as Record<string, unknown>;
  switch (config.config_type) {
    case 'aws_s3': {
      const q = String(c.sqs_queue_url || '').trim();
      const queueName = q.split('/').filter(Boolean).pop() || q;
      const region = String(c.region || '').trim();
      if (!queueName) return 'No SQS queue set';
      return region ? `${queueName} · ${region}` : queueName;
    }
    case 'aws_sqs':
    case 'crowdstrike_fdr': {
      const q = String(c.queue_url || c.sqs_queue_url || '').trim();
      const queueName = q.split('/').filter(Boolean).pop() || q;
      const region = String(c.region || '').trim();
      if (!queueName) return 'No queue URL set';
      return region ? `${queueName} · ${region}` : queueName;
    }
    case 'gcp_pubsub': {
      const project = String(c.project || '').trim();
      const sub = String(c.subscription || '').trim();
      if (project && sub) return `${project} / ${sub}`;
      return sub || project || 'No subscription set';
    }
    case 'azure_event_hubs': {
      const ns = String(c.namespace || '').trim();
      const hub = String(c.event_hub_name || '').trim();
      if (ns && hub) return `${ns} / ${hub}`;
      return hub || ns || 'No Event Hub set';
    }
    case 'kafka': {
      const topics = Array.isArray(c.topics)
        ? c.topics.map(String).filter(Boolean).join(', ')
        : String(c.topics || '').trim();
      const brokers = String(c.bootstrap_servers || '').trim();
      if (topics && brokers) return `${topics} @ ${brokers}`;
      return topics || brokers || 'No topic set';
    }
    default:
      return config.config_type;
  }
}

function defaultConnectionConfig(provider: PullProviderId): Record<string, unknown> {
  switch (provider) {
    case 'aws_s3':
      return { region: 'us-east-1' };
    case 'aws_sqs':
      return { region: 'us-east-1' };
    case 'crowdstrike_fdr':
      return { start_from: 'beginning', checksum: 'verify' };
    case 'gcp_pubsub':
      return { ack_deadline_secs: 600 };
    case 'azure_event_hubs':
      return { consumer_group: '$Default', checkpoint_container: 'nano-checkpoints' };
    case 'kafka':
      return { auto_offset_reset: 'latest' };
  }
}

export interface CloudPullSetupResult {
  sourceConfig: SourceConfiguration;
  samples: string[];
  deployWarning?: string;
}

export interface CloudPullSetupProps {
  /** Pre-select a provider (e.g. from Step 3 side-by-side cards or empty-state picker). */
  initialProvider?: PullProviderId;
  /** Lock the provider picker when Step 3 already chose the provider card above (also implied in edit mode). */
  lockProvider?: boolean;
  /** Existing pull source to edit & test inline instead of creating a new one. */
  editingConfig?: SourceConfiguration;
  /** Optional pre-populated test result (e.g. after running a quick inline test from the table). */
  initialTestResult?: TestPullSourceResponse | null;
  /** Default display name (e.g. derived from the feed name in AddFeed). */
  defaultName?: string;
  /** Optional default_source_type to bind when creating the pull source. */
  defaultSourceType?: string;
  /** Compact inline chrome when embedded inside Step 3 vs full modal/sheet. */
  compact?: boolean;
  /** Called once the credential (if inline), source config, and deploy complete. */
  onComplete: (result: CloudPullSetupResult) => void;
  /** Optional cancel callback (renders a Cancel button in the action bar). */
  onCancel?: () => void;
  /** Optional live-samples callback triggered immediately when Test succeeds with samples. */
  onSamplesPulled?: (samples: string[]) => void;
}

type CredSourceMode = 'inline' | 'saved' | 'ambient';
type AwsInlineAuth = 'keys' | 'role';
type AzureInlineAuth = 'connection_string' | 'entra';

function buildInitialConn(
  provider: PullProviderId,
  editingConfig?: SourceConfiguration,
): Record<string, unknown> {
  if (!editingConfig) return defaultConnectionConfig(provider);
  return {
    ...defaultConnectionConfig(provider),
    ...(editingConfig.connection_config ?? {}),
  };
}

function buildInitialKafkaTopics(editingConfig?: SourceConfiguration): string {
  const topics = editingConfig?.connection_config?.topics;
  if (Array.isArray(topics)) return topics.map(String).join(', ');
  if (typeof topics === 'string') return topics;
  return '';
}

export function CloudPullSetup({
  initialProvider = 'aws_s3',
  lockProvider = false,
  editingConfig,
  initialTestResult = null,
  defaultName,
  defaultSourceType,
  compact = false,
  onComplete,
  onCancel,
  onSamplesPulled,
}: CloudPullSetupProps) {
  const { hasPermission } = useAuth();
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const isEditMode = Boolean(editingConfig);
  const providerLocked = lockProvider || isEditMode;
  const startingProvider: PullProviderId =
    (editingConfig?.config_type as PullProviderId | undefined) ?? initialProvider;

  const canViewCreds = hasPermission('credentials:view');
  const canCreateCreds = hasPermission('credentials:create');
  const canEditSource = hasPermission('source_configs:edit');
  const canDeploy = hasPermission('source_configs:deploy');

  const [provider, setProvider] = useState<PullProviderId>(startingProvider);
  const [name, setName] = useState(editingConfig?.name ?? defaultName ?? '');
  const [nameTouched, setNameTouched] = useState(Boolean(editingConfig || defaultName));
  const [conn, setConn] = useState<Record<string, unknown>>(() =>
    buildInitialConn(startingProvider, editingConfig),
  );
  const [kafkaTopicsText, setKafkaTopicsText] = useState(() =>
    buildInitialKafkaTopics(editingConfig),
  );
  const [advancedOpen, setAdvancedOpen] = useState(false);

  // Sync provider when parent changes initialProvider in create mode (e.g. clicking another card in AddFeed).
  useEffect(() => {
    if (editingConfig) return;
    setProvider(initialProvider);
    setConn(defaultConnectionConfig(initialProvider));
    setKafkaTopicsText('');
    setTestResult(null);
    setTestError(null);
    setSaveError(null);
  }, [initialProvider, editingConfig]);

  // Credential list from encrypted vault.
  const credsQuery = useQuery({
    queryKey: ['credentials'],
    queryFn: () => api.listCredentials().then((r) => r.credentials),
    enabled: canViewCreds,
    staleTime: 30_000,
  });

  const credProvider = credentialProviderFor(provider) as CloudCredentialProvider;
  const savedCredsForProvider: CloudCredential[] = useMemo(
    () => (credsQuery.data ?? []).filter((c) => c.provider === credProvider),
    [credsQuery.data, credProvider],
  );

  const [credMode, setCredMode] = useState<CredSourceMode>(() => {
    if (editingConfig) {
      return editingConfig.credential_id ? 'saved' : 'ambient';
    }
    return 'inline';
  });
  const [selectedCredId, setSelectedCredId] = useState<string>(
    () => editingConfig?.credential_id ?? '',
  );
  const [showSecret, setShowSecret] = useState(false);

  // Inline credential fields (kept strictly in local component state, never logged).
  const [awsAuth, setAwsAuth] = useState<AwsInlineAuth>('keys');
  const [awsAccessKeyId, setAwsAccessKeyId] = useState('');
  const [awsSecretAccessKey, setAwsSecretAccessKey] = useState('');
  const [awsAssumeRoleArn, setAwsAssumeRoleArn] = useState('');
  const [awsExternalId] = useState(() => `nano-${randomUuidV4()}`);

  const [gcpServiceAccountJson, setGcpServiceAccountJson] = useState('');
  const gcpFileInputRef = useRef<HTMLInputElement | null>(null);

  const [azureAuth, setAzureAuth] = useState<AzureInlineAuth>('connection_string');
  const [azureConnString, setAzureConnString] = useState('');
  const [azureStorageConnString, setAzureStorageConnString] = useState('');
  const [azureTenantId, setAzureTenantId] = useState('');
  const [azureClientId, setAzureClientId] = useState('');
  const [azureClientSecret, setAzureClientSecret] = useState('');

  const [kafkaMechanism, setKafkaMechanism] = useState<'PLAIN' | 'SCRAM-SHA-256' | 'SCRAM-SHA-512' | 'NONE'>('PLAIN');
  const [kafkaUsername, setKafkaUsername] = useState('');
  const [kafkaPassword, setKafkaPassword] = useState('');
  const [kafkaTls, setKafkaTls] = useState(true);

  // Test & Save state
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<TestPullSourceResponse | null>(initialTestResult);
  const [testError, setTestError] = useState<string | null>(null);
  const [samplesExpanded, setSamplesExpanded] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  // When saved creds load and the user has existing credentials for this provider,
  // auto-select the first one (preserving an existing editingConfig binding).
  useEffect(() => {
    if (savedCredsForProvider.length === 0) return;
    if (editingConfig?.credential_id && selectedCredId === editingConfig.credential_id) return;
    if (!savedCredsForProvider.some((c) => c.id === selectedCredId)) {
      setSelectedCredId(savedCredsForProvider[0].id);
    }
  }, [savedCredsForProvider, selectedCredId, editingConfig?.credential_id]);

  const effectiveConn = useMemo(() => {
    const cleaned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(conn)) {
      if (v !== undefined && v !== '') cleaned[k] = v;
    }
    if (provider === 'kafka') {
      const parsedTopics = kafkaTopicsText
        .split(/[,\n]/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (parsedTopics.length > 0) cleaned.topics = parsedTopics;
    }
    return cleaned;
  }, [conn, kafkaTopicsText, provider]);

  // Auto-suggest source config name as the user fills queue/topic/subscription.
  const effectiveName = useMemo(() => {
    if (nameTouched && name.trim()) return name.trim();
    return suggestName(provider, effectiveConn, defaultName) || `${provider.replace(/_/g, '-')}-pull`;
  }, [defaultName, effectiveConn, name, nameTouched, provider]);

  // Build inline credential payload matching nanosiem-core & nano-connector shapes.
  const buildInlineCredential = (): Record<string, unknown> | undefined => {
    if (credMode !== 'inline') return undefined;
    switch (credProvider) {
      case 'aws_s3': {
        if (awsAuth === 'role') {
          const arn = awsAssumeRoleArn.trim();
          if (!arn) return undefined;
          return { assume_role_arn: arn, external_id: awsExternalId };
        }
        const ak = awsAccessKeyId.trim();
        const sk = awsSecretAccessKey.trim();
        if (!ak && !sk) return undefined;
        const payload: Record<string, unknown> = {
          access_key_id: ak,
          secret_access_key: sk,
        };
        if (awsAssumeRoleArn.trim()) {
          payload.assume_role_arn = awsAssumeRoleArn.trim();
        }
        return payload;
      }
      case 'gcp_pubsub': {
        const raw = gcpServiceAccountJson.trim();
        if (!raw) return undefined;
        return { credentials_json: raw };
      }
      case 'azure_event_hubs': {
        if (azureAuth === 'connection_string') {
          const cs = azureConnString.trim();
          if (!cs) return undefined;
          const payload: Record<string, unknown> = { connection_string: cs };
          if (azureStorageConnString.trim()) {
            payload.storage_connection_string = azureStorageConnString.trim();
          }
          return payload;
        }
        if (!azureTenantId.trim() && !azureClientId.trim() && !azureClientSecret.trim()) {
          return undefined;
        }
        return {
          azure_tenant_id: azureTenantId.trim(),
          azure_client_id: azureClientId.trim(),
          azure_client_secret: azureClientSecret.trim(),
        };
      }
      case 'kafka': {
        if (kafkaMechanism === 'NONE') {
          return kafkaTls ? { tls_enabled: true } : undefined;
        }
        if (!kafkaUsername.trim() && !kafkaPassword.trim()) {
          return kafkaTls ? { tls_enabled: true } : undefined;
        }
        return {
          sasl_mechanism: kafkaMechanism,
          sasl_username: kafkaUsername.trim(),
          sasl_password: kafkaPassword,
          tls_enabled: kafkaTls,
        };
      }
      default:
        return undefined;
    }
  };

  // Validate required connection fields before hitting Test or Save.
  const connectionValidationError = useMemo((): string | null => {
    switch (provider) {
      case 'aws_s3':
        if (!String(effectiveConn.sqs_queue_url || '').trim()) {
          return 'Enter the SQS Queue URL that receives S3 notifications.';
        }
        return null;
      case 'aws_sqs':
      case 'crowdstrike_fdr':
        if (!String(effectiveConn.queue_url || '').trim()) {
          return 'Enter the SQS Queue URL.';
        }
        return null;
      case 'gcp_pubsub':
        if (!String(effectiveConn.project || '').trim() || !String(effectiveConn.subscription || '').trim()) {
          return 'Enter both GCP Project ID and Pub/Sub Subscription name.';
        }
        return null;
      case 'azure_event_hubs':
        if (!String(effectiveConn.event_hub_name || '').trim()) {
          return 'Enter the Event Hub name.';
        }
        if (
          credMode === 'inline' &&
          azureAuth === 'entra' &&
          !String(effectiveConn.namespace || '').trim()
        ) {
          return 'Namespace is required when authenticating with Entra ID.';
        }
        return null;
      case 'kafka':
        if (!String(effectiveConn.bootstrap_servers || '').trim()) {
          return 'Enter at least one Kafka bootstrap broker (host:port).';
        }
        if (!Array.isArray(effectiveConn.topics) || effectiveConn.topics.length === 0) {
          return 'Enter at least one Kafka topic name.';
        }
        return null;
    }
  }, [azureAuth, credMode, effectiveConn, provider]);

  const credentialValidationError = useMemo((): string | null => {
    if (credMode === 'saved' && !selectedCredId) {
      return 'Pick a saved credential, or switch to Enter credentials / Host IAM role.';
    }
    if (credMode === 'inline') {
      if (credProvider === 'aws_s3') {
        if (awsAuth === 'keys') {
          const hasAk = Boolean(awsAccessKeyId.trim());
          const hasSk = Boolean(awsSecretAccessKey.trim());
          if (hasAk !== hasSk) {
            return 'Enter both Access Key ID and Secret Access Key.';
          }
        } else if (!awsAssumeRoleArn.trim()) {
          return 'Enter an AWS IAM Role ARN to assume.';
        }
      }
      if (credProvider === 'gcp_pubsub' && gcpServiceAccountJson.trim()) {
        try {
          const parsed = JSON.parse(gcpServiceAccountJson.trim());
          if (!parsed || typeof parsed !== 'object') {
            return 'GCP service account JSON must be a JSON object.';
          }
        } catch {
          return 'GCP service account JSON is not valid JSON.';
        }
      }
      if (credProvider === 'azure_event_hubs' && azureAuth === 'entra') {
        const count = [azureTenantId, azureClientId, azureClientSecret].filter((v) => v.trim()).length;
        if (count > 0 && count < 3) {
          return 'Entra ID requires Tenant ID, Client ID, and Client Secret together.';
        }
      }
    }
    return null;
  }, [
    awsAccessKeyId,
    awsAssumeRoleArn,
    awsAuth,
    awsSecretAccessKey,
    azureAuth,
    azureClientId,
    azureClientSecret,
    azureTenantId,
    credMode,
    credProvider,
    gcpServiceAccountJson,
    selectedCredId,
  ]);

  const validationError = connectionValidationError ?? credentialValidationError;

  const handleTestPull = async () => {
    if (validationError) {
      setTestError(validationError);
      return;
    }
    setTesting(true);
    setTestError(null);
    setTestResult(null);
    try {
      const inlineCred = buildInlineCredential();
      // When editing an existing pull source with unchanged connection + credential,
      // hit the saved-config test path (`source_config_id`) so the server loads
      // settings directly from PostgreSQL without requiring `credentials:edit`.
      const editingBaseline = editingConfig ? buildInitialConn(provider, editingConfig) : null;
      const connMatchesEditing =
        Boolean(editingConfig) &&
        JSON.stringify(effectiveConn) === JSON.stringify(editingBaseline);
      const credMatchesEditing =
        Boolean(editingConfig) &&
        ((Boolean(editingConfig?.credential_id) &&
          credMode === 'saved' &&
          selectedCredId === editingConfig?.credential_id) ||
          (!editingConfig?.credential_id && credMode === 'ambient'));

      const result =
        editingConfig && connMatchesEditing && credMatchesEditing
          ? await api.testPullSource({
              source_config_id: editingConfig.id,
              max_samples: 8,
            })
          : await api.testPullSource({
              config_type: provider,
              connection_config: effectiveConn,
              credential_id: credMode === 'saved' && selectedCredId ? selectedCredId : undefined,
              inline_credential: credMode === 'inline' ? inlineCred : undefined,
              max_samples: 8,
            });
      setTestResult(result);
      if (result.ok && result.samples.length > 0) {
        setSamplesExpanded(true);
        onSamplesPulled?.(result.samples);
      }
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'Test failed');
    } finally {
      setTesting(false);
    }
  };

  const hasEditChanges = useMemo(() => {
    if (!editingConfig || !editingConfig.deployed) return true;
    if (effectiveName !== editingConfig.name) return true;
    const editingBaseline = buildInitialConn(provider, editingConfig);
    if (JSON.stringify(effectiveConn) !== JSON.stringify(editingBaseline)) return true;
    const credMatchesEditing =
      (Boolean(editingConfig.credential_id) &&
        credMode === 'saved' &&
        selectedCredId === editingConfig.credential_id) ||
      (!editingConfig.credential_id && credMode === 'ambient');
    return !credMatchesEditing;
  }, [editingConfig, effectiveName, provider, effectiveConn, credMode, selectedCredId]);

  const handleSaveAndStart = async () => {
    if (validationError) {
      setSaveError(validationError);
      return;
    }
    if (isEditMode && !canEditSource) {
      setSaveError('You do not have source_configs:edit permission.');
      return;
    }
    setSaving(true);
    setSaveError(null);
    try {
      let resolvedCredentialId: string | undefined =
        credMode === 'saved' && selectedCredId ? selectedCredId : undefined;

      // 1. If the user entered inline credentials, seal them in the encrypted vault first.
      const inlineCred = buildInlineCredential();
      if (credMode === 'inline' && inlineCred) {
        if (!canCreateCreds) {
          throw new Error(
            'You do not have credentials:create permission. Choose a saved credential or Host IAM role.',
          );
        }
        const suffix = Math.random().toString(36).slice(2, 6);
        const credName = `${effectiveName}-creds-${suffix}`;
        const createdCred = await api.createCredential({
          name: credName,
          provider: credProvider,
          credentials: inlineCred as never,
          region:
            typeof effectiveConn.region === 'string' ? effectiveConn.region : undefined,
          description: `Created automatically for pull source "${effectiveName}"`,
        });
        resolvedCredentialId = createdCred.id;
        void queryClient.invalidateQueries({ queryKey: ['credentials'] });
      }

      // 2. Create or update the pull source configuration.
      const savedConfig = editingConfig
        ? await api.updateSourceConfig(editingConfig.id, {
            name: effectiveName,
            connection_config: effectiveConn,
            ...(resolvedCredentialId ? { credential_id: resolvedCredentialId } : {}),
            expected_updated_at: editingConfig.updated_at,
          })
        : await api.createSourceConfig({
            name: effectiveName,
            config_type: provider,
            connection_config: effectiveConn,
            credential_id: resolvedCredentialId,
            default_source_type: defaultSourceType || undefined,
          });

      // 3. Enable newly created pull sources (Postgres defaults `enabled = false`),
      //    then deploy right away so they start pulling immediately and show up
      //    as active in Log Onboarding (`?enabled=true`).
      let deployWarning: string | undefined;
      let finalConfig: SourceConfiguration = savedConfig;
      if (!editingConfig && !savedConfig.enabled && canEditSource) {
        try {
          const toggled = await api.toggleSourceConfig(savedConfig.id, true);
          finalConfig = toggled && toggled.id ? toggled : { ...savedConfig, enabled: true };
        } catch (err) {
          deployWarning =
            err instanceof Error
              ? err.message
              : 'Pull source saved, but could not be enabled.';
        }
      }
      const shouldDeploy = canDeploy && (!editingConfig || finalConfig.enabled || finalConfig.deployed);
      if (shouldDeploy) {
        try {
          const dep = await api.deploySourceConfig(finalConfig.id);
          if (dep && dep.success === false) {
            deployWarning = dep.message || 'Pull source saved, but deploy reported an issue.';
          } else {
            finalConfig = { ...finalConfig, deployed: true };
          }
        } catch (err) {
          deployWarning = err instanceof Error ? err.message : 'Pull source saved, deploy failed.';
        }
      }

      void queryClient.invalidateQueries({ queryKey: ['sourceConfigs'] });
      if (editingConfig) {
        void queryClient.invalidateQueries({ queryKey: ['sourceConfig', editingConfig.id] });
      }

      toast({
        title: deployWarning
          ? 'Pull source saved (deploy warning)'
          : editingConfig
            ? 'Pull source updated'
            : 'Pull source live',
        description:
          deployWarning ??
          (editingConfig
            ? `${finalConfig.name} changes saved${shouldDeploy ? ' and applied' : ''}.`
            : `${finalConfig.name} is saved and pulling${testResult?.samples.length ? ` · ${testResult.samples.length} sample(s) ready` : ''}.`),
        variant: deployWarning ? 'destructive' : 'default',
      });

      onComplete({
        sourceConfig: finalConfig,
        samples: testResult?.samples ?? [],
        deployWarning,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to save pull source';
      setSaveError(msg);
      toast({ title: 'Could not save pull source', description: msg, variant: 'destructive' });
    } finally {
      setSaving(false);
    }
  };

  const handleSelectProvider = (next: PullProviderId) => {
    if (providerLocked || next === provider) return;
    setProvider(next);
    setConn(defaultConnectionConfig(next));
    setKafkaTopicsText('');
    setTestResult(null);
    setTestError(null);
    setSaveError(null);
  };

  const handleGcpFileUpload = (file: File | undefined) => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setGcpServiceAccountJson(reader.result);
      }
    };
    reader.readAsText(file);
  };

  const ambientLabel =
    credProvider === 'aws_s3'
      ? 'Host IAM role'
      : credProvider === 'gcp_pubsub'
        ? 'Host GCE/GKE identity'
        : credProvider === 'azure_event_hubs'
          ? 'Managed identity'
          : 'No auth (PLAINTEXT)';

  return (
    <div
      className={cn(
        'space-y-4',
        compact && 'rounded-md border border-border bg-card/60 p-3.5',
      )}
      data-testid="cloud-pull-setup"
    >
      {/* 1. Provider cards (side-by-side 2-col grid) when not locked by Step 3 or edit mode */}
      {!providerLocked && (
        <div className="space-y-1.5">
          <Label className={FIELD_LABEL}>1. Where are we pulling from?</Label>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2" role="radiogroup" aria-label="Pull provider">
            {PULL_PROVIDERS.map((item) => {
              const active = provider === item.id;
              const Icon = item.icon === 'database' ? Database : Cloud;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  onClick={() => handleSelectProvider(item.id)}
                  data-testid={`setup-provider-${item.id}`}
                  className={cn(
                    'flex items-start gap-2.5 rounded-md border px-3 py-2 text-left transition-colors',
                    active
                      ? 'border-primary bg-primary/[0.07]'
                      : 'border-border bg-card/40 hover:bg-muted/40',
                  )}
                >
                  <Icon
                    className={cn(
                      'w-4 h-4 mt-0.5 shrink-0',
                      active ? 'text-primary' : 'text-muted-foreground',
                    )}
                  />
                  <div className="min-w-0">
                    <div className="text-[12px] font-medium text-foreground">{item.label}</div>
                    <div className="text-[10.5px] text-muted-foreground leading-snug mt-0.5">
                      {item.description}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* 2. Essential connection fields (clean, human-first) */}
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <Label className={FIELD_LABEL}>
            {providerLocked ? 'Connection details' : '2. Connection details'}
          </Label>
          <span className="text-[10.5px] text-muted-foreground font-mono">
            {PULL_PROVIDERS.find((p) => p.id === provider)?.label}
          </span>
        </div>

        {/* AWS S3 + SQS */}
        {provider === 'aws_s3' && (
          <div className="space-y-2.5">
            <div className="space-y-1">
              <Label htmlFor="pull-s3-queue-url" className={FIELD_LABEL}>SQS Queue URL *</Label>
              <Input
                id="pull-s3-queue-url"
                value={String(conn.sqs_queue_url || '')}
                onChange={(e) => {
                  const val = e.target.value;
                  const detected = extractRegionFromSqsUrl(val);
                  setConn((prev) => ({
                    ...prev,
                    sqs_queue_url: val,
                    ...(detected ? { region: detected } : {}),
                  }));
                }}
                placeholder="https://sqs.us-east-1.amazonaws.com/123456789012/s3-notifications"
                className={INPUT_MONO}
              />
              <p className={HELP_TEXT}>
                SQS queue receiving S3 ObjectCreated notifications. Region is auto-detected from the URL.
              </p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label className={FIELD_LABEL}>AWS Region</Label>
                <Select
                  value={String(conn.region || 'us-east-1')}
                  onValueChange={(v) => setConn((prev) => ({ ...prev, region: v }))}
                >
                  <SelectTrigger className={INPUT_MONO}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="max-h-60">
                    {AWS_REGIONS.map((r) => (
                      <SelectItem key={r} value={r} className="text-[12px] font-mono">
                        {r}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="pull-source-name" className={FIELD_LABEL}>Pull source name</Label>
                <Input
                  id="pull-source-name"
                  value={nameTouched ? name : effectiveName}
                  onChange={(e) => {
                    setNameTouched(true);
                    setName(e.target.value);
                  }}
                  placeholder="aws-cloudtrail-s3"
                  className={INPUT_BASE}
                />
              </div>
            </div>
          </div>
        )}

        {/* AWS SQS direct */}
        {provider === 'aws_sqs' && (
          <div className="space-y-2.5">
            <div className="space-y-1">
              <Label htmlFor="pull-sqs-queue-url" className={FIELD_LABEL}>SQS Queue URL *</Label>
              <Input
                id="pull-sqs-queue-url"
                value={String(conn.queue_url || '')}
                onChange={(e) => {
                  const val = e.target.value;
                  const detected = extractRegionFromSqsUrl(val);
                  setConn((prev) => ({
                    ...prev,
                    queue_url: val,
                    ...(detected ? { region: detected } : {}),
                  }));
                }}
                placeholder="https://sqs.us-east-1.amazonaws.com/123456789012/my-logs-queue"
                className={INPUT_MONO}
              />
              <p className={HELP_TEXT}>
                Consumes each SQS message body directly as a log event.
              </p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label className={FIELD_LABEL}>AWS Region</Label>
                <Select
                  value={String(conn.region || 'us-east-1')}
                  onValueChange={(v) => setConn((prev) => ({ ...prev, region: v }))}
                >
                  <SelectTrigger className={INPUT_MONO}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="max-h-60">
                    {AWS_REGIONS.map((r) => (
                      <SelectItem key={r} value={r} className="text-[12px] font-mono">
                        {r}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="pull-source-name" className={FIELD_LABEL}>Pull source name</Label>
                <Input
                  id="pull-source-name"
                  value={nameTouched ? name : effectiveName}
                  onChange={(e) => {
                    setNameTouched(true);
                    setName(e.target.value);
                  }}
                  placeholder="my-sqs-feed"
                  className={INPUT_BASE}
                />
              </div>
            </div>
          </div>
        )}

        {/* CrowdStrike FDR */}
        {provider === 'crowdstrike_fdr' && (
          <div className="space-y-2.5">
            <div className="space-y-1">
              <Label htmlFor="pull-fdr-queue-url" className={FIELD_LABEL}>FDR SQS Queue URL *</Label>
              <Input
                id="pull-fdr-queue-url"
                value={String(conn.queue_url || '')}
                onChange={(e) => {
                  const val = e.target.value;
                  const detected = extractRegionFromSqsUrl(val);
                  setConn((prev) => ({
                    ...prev,
                    queue_url: val,
                    ...(detected ? { region: detected } : {}),
                  }));
                }}
                placeholder="https://sqs.us-west-2.amazonaws.com/123456789012/cs-fdr-queue"
                className={INPUT_MONO}
              />
              <p className={HELP_TEXT}>
                Copy the SQS queue URL from Falcon Console → Support and resources → Falcon Data Replicator.
              </p>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label className={FIELD_LABEL}>Start from</Label>
                <Select
                  value={String(conn.start_from || 'beginning')}
                  onValueChange={(v) => setConn((prev) => ({ ...prev, start_from: v }))}
                >
                  <SelectTrigger className={INPUT_BASE}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="beginning" className="text-[12px]">Everything on queue</SelectItem>
                    <SelectItem value="now" className="text-[12px]">New batches only</SelectItem>
                    <SelectItem value="cursor" className="text-[12px]">Resume from cursor</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="pull-source-name" className={FIELD_LABEL}>Pull source name</Label>
                <Input
                  id="pull-source-name"
                  value={nameTouched ? name : effectiveName}
                  onChange={(e) => {
                    setNameTouched(true);
                    setName(e.target.value);
                  }}
                  placeholder="crowdstrike-fdr"
                  className={INPUT_BASE}
                />
              </div>
            </div>
          </div>
        )}

        {/* GCP Pub/Sub */}
        {provider === 'gcp_pubsub' && (
          <div className="space-y-2.5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label htmlFor="pull-gcp-project" className={FIELD_LABEL}>GCP Project ID *</Label>
                <Input
                  id="pull-gcp-project"
                  value={String(conn.project || '')}
                  onChange={(e) => setConn((prev) => ({ ...prev, project: e.target.value }))}
                  placeholder="my-gcp-project"
                  className={INPUT_MONO}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="pull-gcp-sub" className={FIELD_LABEL}>Subscription *</Label>
                <Input
                  id="pull-gcp-sub"
                  value={String(conn.subscription || '')}
                  onChange={(e) => {
                    const val = e.target.value;
                    const m = PUBSUB_PATH_RE.exec(val.trim());
                    if (m) {
                      setConn((prev) => ({ ...prev, project: m[1], subscription: m[2] }));
                    } else {
                      setConn((prev) => ({ ...prev, subscription: val }));
                    }
                  }}
                  placeholder="audit-logs-sub"
                  className={INPUT_MONO}
                />
              </div>
            </div>
            <p className={HELP_TEXT}>
              Paste either the short subscription name or full <span className="font-mono">projects/…/subscriptions/…</span> path.
            </p>
            <div className="space-y-1">
              <Label htmlFor="pull-source-name" className={FIELD_LABEL}>Pull source name</Label>
              <Input
                id="pull-source-name"
                value={nameTouched ? name : effectiveName}
                onChange={(e) => {
                  setNameTouched(true);
                  setName(e.target.value);
                }}
                placeholder="gcp-audit-pubsub"
                className={INPUT_BASE}
              />
            </div>
          </div>
        )}

        {/* Azure Event Hubs */}
        {provider === 'azure_event_hubs' && (
          <div className="space-y-2.5">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label htmlFor="pull-eh-name" className={FIELD_LABEL}>Event Hub name *</Label>
                <Input
                  id="pull-eh-name"
                  value={String(conn.event_hub_name || '')}
                  onChange={(e) =>
                    setConn((prev) => ({ ...prev, event_hub_name: e.target.value.trim() }))
                  }
                  placeholder="insights-activity-logs"
                  className={INPUT_MONO}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="pull-eh-ns" className={FIELD_LABEL}>Namespace (optional with conn string)</Label>
                <Input
                  id="pull-eh-ns"
                  value={String(conn.namespace || '')}
                  onChange={(e) =>
                    setConn((prev) => ({ ...prev, namespace: e.target.value.trim() || undefined }))
                  }
                  placeholder="prod-logs.servicebus.windows.net"
                  className={INPUT_MONO}
                />
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label htmlFor="pull-eh-cg" className={FIELD_LABEL}>Consumer group</Label>
                <Input
                  id="pull-eh-cg"
                  value={String(conn.consumer_group || '$Default')}
                  onChange={(e) =>
                    setConn((prev) => ({ ...prev, consumer_group: e.target.value.trim() || '$Default' }))
                  }
                  placeholder="$Default"
                  className={INPUT_MONO}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="pull-source-name" className={FIELD_LABEL}>Pull source name</Label>
                <Input
                  id="pull-source-name"
                  value={nameTouched ? name : effectiveName}
                  onChange={(e) => {
                    setNameTouched(true);
                    setName(e.target.value);
                  }}
                  placeholder="azure-activity-eh"
                  className={INPUT_BASE}
                />
              </div>
            </div>
          </div>
        )}

        {/* Kafka */}
        {provider === 'kafka' && (
          <div className="space-y-2.5">
            <div className="space-y-1">
              <Label htmlFor="pull-kafka-brokers" className={FIELD_LABEL}>Bootstrap servers *</Label>
              <Input
                id="pull-kafka-brokers"
                value={String(conn.bootstrap_servers || '')}
                onChange={(e) =>
                  setConn((prev) => ({ ...prev, bootstrap_servers: e.target.value }))
                }
                placeholder="pkc-12345.us-east-1.aws.confluent.cloud:9092"
                className={INPUT_MONO}
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div className="space-y-1">
                <Label htmlFor="pull-kafka-topics" className={FIELD_LABEL}>Topic(s) *</Label>
                <Input
                  id="pull-kafka-topics"
                  value={kafkaTopicsText}
                  onChange={(e) => setKafkaTopicsText(e.target.value)}
                  placeholder="security-logs, audit-events"
                  className={INPUT_MONO}
                />
                <p className={HELP_TEXT}>Comma-separated topic names.</p>
              </div>
              <div className="space-y-1">
                <Label htmlFor="pull-source-name" className={FIELD_LABEL}>Pull source name</Label>
                <Input
                  id="pull-source-name"
                  value={nameTouched ? name : effectiveName}
                  onChange={(e) => {
                    setNameTouched(true);
                    setName(e.target.value);
                  }}
                  placeholder="kafka-security-logs"
                  className={INPUT_BASE}
                />
              </div>
            </div>
          </div>
        )}

        {/* Collapsible Advanced options */}
        <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
          <CollapsibleTrigger
            type="button"
            className="flex items-center gap-1.5 text-[11px] text-muted-foreground hover:text-foreground"
          >
            <ChevronRight className={cn('w-3 h-3 transition-transform', advancedOpen && 'rotate-90')} />
            <span>Advanced options (backlog, endpoint, tuning)</span>
          </CollapsibleTrigger>
          <CollapsibleContent className="mt-2 rounded-md border border-border bg-muted/20 p-3 space-y-2.5">
            {(provider === 'aws_s3' || provider === 'aws_sqs' || provider === 'gcp_pubsub') && (
              <label className="flex items-center gap-2 text-[11.5px] text-foreground cursor-pointer">
                <Checkbox
                  checked={conn.include_backlog === true}
                  onCheckedChange={(checked) =>
                    setConn((prev) => ({
                      ...prev,
                      include_backlog: checked === true ? true : undefined,
                    }))
                  }
                />
                <span>Ingest existing backlog (off by default — starts point-forward)</span>
              </label>
            )}
            {(provider === 'aws_s3' || provider === 'aws_sqs' || provider === 'crowdstrike_fdr') && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div className="space-y-1">
                  <Label className={FIELD_LABEL}>Custom endpoint (optional)</Label>
                  <Input
                    value={String(conn.endpoint || '')}
                    onChange={(e) =>
                      setConn((prev) => ({ ...prev, endpoint: e.target.value || undefined }))
                    }
                    placeholder="https://s3.custom.example.com"
                    className={INPUT_MONO}
                  />
                </div>
                <div className="space-y-1">
                  <Label className={FIELD_LABEL}>Visibility timeout (sec)</Label>
                  <Input
                    type="number"
                    min={1}
                    max={43200}
                    value={(conn.visibility_timeout_secs as number | undefined) ?? ''}
                    onChange={(e) =>
                      setConn((prev) => ({
                        ...prev,
                        visibility_timeout_secs: e.target.value ? Number(e.target.value) : undefined,
                      }))
                    }
                    placeholder={provider === 'aws_sqs' ? 'Queue default' : '300'}
                    className={INPUT_MONO}
                  />
                </div>
              </div>
            )}
            {provider === 'aws_s3' && (
              <div className="space-y-1">
                <Label className={FIELD_LABEL}>Compression</Label>
                <Select
                  value={String(conn.compression || 'auto')}
                  onValueChange={(v) =>
                    setConn((prev) => ({ ...prev, compression: v === 'auto' ? undefined : v }))
                  }
                >
                  <SelectTrigger className={INPUT_BASE}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto" className="text-[12px]">Auto-detect</SelectItem>
                    <SelectItem value="gzip" className="text-[12px]">Gzip</SelectItem>
                    <SelectItem value="zstd" className="text-[12px]">Zstd</SelectItem>
                    <SelectItem value="none" className="text-[12px]">None</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}
            {provider === 'kafka' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div className="space-y-1">
                  <Label className={FIELD_LABEL}>Consumer group ID</Label>
                  <Input
                    value={String(conn.group_id || '')}
                    onChange={(e) =>
                      setConn((prev) => ({ ...prev, group_id: e.target.value || undefined }))
                    }
                    placeholder="Auto-generated"
                    className={INPUT_MONO}
                  />
                </div>
                <div className="space-y-1">
                  <Label className={FIELD_LABEL}>Auto offset reset</Label>
                  <Select
                    value={String(conn.auto_offset_reset || 'latest')}
                    onValueChange={(v) => setConn((prev) => ({ ...prev, auto_offset_reset: v }))}
                  >
                    <SelectTrigger className={INPUT_BASE}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="latest" className="text-[12px]">Latest (new events only)</SelectItem>
                      <SelectItem value="earliest" className="text-[12px]">Earliest (full topic backlog)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
            )}
            {provider === 'azure_event_hubs' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div className="space-y-1">
                  <Label className={FIELD_LABEL}>Checkpoint container</Label>
                  <Input
                    value={String(conn.checkpoint_container || 'nano-checkpoints')}
                    onChange={(e) =>
                      setConn((prev) => ({
                        ...prev,
                        checkpoint_container: e.target.value.trim() || undefined,
                      }))
                    }
                    placeholder="nano-checkpoints"
                    className={INPUT_MONO}
                  />
                </div>
                <div className="space-y-1">
                  <Label className={FIELD_LABEL}>Storage account (optional)</Label>
                  <Input
                    value={String(conn.checkpoint_account || '')}
                    onChange={(e) =>
                      setConn((prev) => ({
                        ...prev,
                        checkpoint_account: e.target.value.trim() || undefined,
                      }))
                    }
                    placeholder="nanocheckpoints"
                    className={INPUT_MONO}
                  />
                </div>
              </div>
            )}
          </CollapsibleContent>
        </Collapsible>
      </div>

      {/* 3. Inline Credentials (zero tab-hopping!) */}
      <div className="space-y-2.5 pt-1 border-t border-border">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <KeyRound className="w-3.5 h-3.5 text-muted-foreground" />
            <Label className={FIELD_LABEL}>
              {providerLocked ? 'Credentials' : '3. Credentials'}
            </Label>
          </div>
          <div className="inline-flex rounded-md border border-border bg-muted/30 p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setCredMode('inline')}
              data-testid="cred-mode-inline"
              className={cn(
                'px-2 py-0.5 rounded-[4px] transition-colors',
                credMode === 'inline'
                  ? 'bg-background text-foreground shadow-xs font-medium'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              {editingConfig?.credential_id ? 'Replace secret' : 'Enter new'}
            </button>
            {(savedCredsForProvider.length > 0 || Boolean(editingConfig?.credential_id)) && (
              <button
                type="button"
                onClick={() => setCredMode('saved')}
                data-testid="cred-mode-saved"
                className={cn(
                  'px-2 py-0.5 rounded-[4px] transition-colors',
                  credMode === 'saved'
                    ? 'bg-background text-foreground shadow-xs font-medium'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                Use saved{savedCredsForProvider.length > 0 ? ` (${savedCredsForProvider.length})` : ''}
              </button>
            )}
            {!editingConfig?.credential_id && (
              <button
                type="button"
                onClick={() => setCredMode('ambient')}
                data-testid="cred-mode-ambient"
                className={cn(
                  'px-2 py-0.5 rounded-[4px] transition-colors',
                  credMode === 'ambient'
                    ? 'bg-background text-foreground shadow-xs font-medium'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                {ambientLabel}
              </button>
            )}
          </div>
        </div>

        {/* Mode: Saved vault credential */}
        {credMode === 'saved' && (
          <div className="space-y-1.5">
            {savedCredsForProvider.length > 0 ? (
              <Select value={selectedCredId} onValueChange={setSelectedCredId}>
                <SelectTrigger className={INPUT_BASE} aria-label="Saved credential">
                  <SelectValue placeholder="Pick a saved credential…" />
                </SelectTrigger>
                <SelectContent>
                  {savedCredsForProvider.map((c) => (
                    <SelectItem key={c.id} value={c.id} className="text-[12px]">
                      <span className="font-medium">{c.name}</span>
                      {c.region && <span className="text-muted-foreground ml-1.5">({c.region})</span>}
                      <span className="font-mono text-[10.5px] text-muted-foreground ml-1.5">
                        v{c.active_version}
                      </span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            ) : (
              <div className="rounded-md border border-border bg-muted/20 px-3 py-2 text-[11.5px] text-muted-foreground flex items-center gap-2">
                <Lock className="w-3.5 h-3.5 shrink-0" />
                <span>Keeping current saved credential (<span className="font-mono">••••</span>).</span>
              </div>
            )}
          </div>
        )}

        {/* Mode: Ambient / Host IAM Role / No Auth */}
        {credMode === 'ambient' && (
          <div className="rounded-md border border-border bg-muted/20 px-3 py-2 text-[11px] text-muted-foreground leading-relaxed">
            {credProvider === 'aws_s3' &&
              'Nano will authenticate using the host IAM instance profile, EKS IRSA, or ECS task role — no static keys stored.'}
            {credProvider === 'gcp_pubsub' &&
              'Nano will authenticate using GCE/GKE ambient metadata credentials — no JSON key stored.'}
            {credProvider === 'azure_event_hubs' &&
              'Nano will authenticate using Azure Managed Identity on the host.'}
            {credProvider === 'kafka' &&
              'Connects without SASL authentication (PLAINTEXT / network-isolated broker).'}
          </div>
        )}

        {/* Mode: Inline credential fields */}
        {credMode === 'inline' && credProvider === 'aws_s3' && (
          <div className="space-y-2.5">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setAwsAuth('keys')}
                className={cn(
                  'h-6 px-2 text-[11px] rounded border transition-colors',
                  awsAuth === 'keys'
                    ? 'border-primary bg-primary/10 text-primary font-medium'
                    : 'border-border text-muted-foreground hover:text-foreground',
                )}
              >
                Access keys
              </button>
              <button
                type="button"
                onClick={() => setAwsAuth('role')}
                className={cn(
                  'h-6 px-2 text-[11px] rounded border transition-colors',
                  awsAuth === 'role'
                    ? 'border-primary bg-primary/10 text-primary font-medium'
                    : 'border-border text-muted-foreground hover:text-foreground',
                )}
              >
                Cross-account IAM Role
              </button>
            </div>
            {awsAuth === 'keys' ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div className="space-y-1">
                  <Label htmlFor="inline-aws-ak" className={FIELD_LABEL}>Access Key ID</Label>
                  <Input
                    id="inline-aws-ak"
                    value={awsAccessKeyId}
                    onChange={(e) => setAwsAccessKeyId(e.target.value)}
                    placeholder="AKIA…"
                    autoComplete="off"
                    className={INPUT_MONO}
                  />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="inline-aws-sk" className={FIELD_LABEL}>Secret Access Key</Label>
                  <div className="relative">
                    <Input
                      id="inline-aws-sk"
                      type={showSecret ? 'text' : 'password'}
                      value={awsSecretAccessKey}
                      onChange={(e) => setAwsSecretAccessKey(e.target.value)}
                      placeholder="••••••••••••••••"
                      autoComplete="new-password"
                      className={cn(INPUT_MONO, 'pr-8')}
                    />
                    <button
                      type="button"
                      onClick={() => setShowSecret((s) => !s)}
                      aria-label={showSecret ? 'Hide secret' : 'Show secret'}
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                    >
                      {showSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>
              </div>
            ) : (
              <div className="space-y-2">
                <div className="space-y-1">
                  <Label htmlFor="inline-aws-role" className={FIELD_LABEL}>IAM Role ARN *</Label>
                  <Input
                    id="inline-aws-role"
                    value={awsAssumeRoleArn}
                    onChange={(e) => setAwsAssumeRoleArn(e.target.value)}
                    placeholder="arn:aws:iam::123456789012:role/nano-log-puller"
                    className={INPUT_MONO}
                  />
                </div>
                <div className="flex items-center justify-between gap-2 rounded border border-border bg-muted/20 px-2.5 py-1.5 text-[11px]">
                  <span className="text-muted-foreground">
                    External ID: <code className="font-mono text-foreground">{awsExternalId}</code>
                  </span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-6 px-2 text-[10.5px] gap-1"
                    onClick={() => void navigator.clipboard?.writeText(awsExternalId)}
                  >
                    <Copy className="w-3 h-3" /> Copy
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}

        {credMode === 'inline' && credProvider === 'gcp_pubsub' && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <Label htmlFor="inline-gcp-json" className={FIELD_LABEL}>Service Account JSON</Label>
              <div>
                <input
                  ref={gcpFileInputRef}
                  type="file"
                  accept=".json,application/json"
                  className="hidden"
                  onChange={(e) => handleGcpFileUpload(e.target.files?.[0])}
                />
                <button
                  type="button"
                  onClick={() => gcpFileInputRef.current?.click()}
                  className="inline-flex items-center gap-1 text-[10.5px] text-primary hover:underline"
                >
                  <Upload className="w-3 h-3" /> Upload key .json
                </button>
              </div>
            </div>
            <Textarea
              id="inline-gcp-json"
              rows={4}
              value={gcpServiceAccountJson}
              onChange={(e) => setGcpServiceAccountJson(e.target.value)}
              placeholder='{"type": "service_account", "project_id": "...", "private_key": "...", "client_email": "..."}'
              className="font-mono text-[11px] bg-card"
            />
          </div>
        )}

        {credMode === 'inline' && credProvider === 'azure_event_hubs' && (
          <div className="space-y-2.5">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => setAzureAuth('connection_string')}
                className={cn(
                  'h-6 px-2 text-[11px] rounded border transition-colors',
                  azureAuth === 'connection_string'
                    ? 'border-primary bg-primary/10 text-primary font-medium'
                    : 'border-border text-muted-foreground hover:text-foreground',
                )}
              >
                SAS Connection String
              </button>
              <button
                type="button"
                onClick={() => setAzureAuth('entra')}
                className={cn(
                  'h-6 px-2 text-[11px] rounded border transition-colors',
                  azureAuth === 'entra'
                    ? 'border-primary bg-primary/10 text-primary font-medium'
                    : 'border-border text-muted-foreground hover:text-foreground',
                )}
              >
                Entra ID App
              </button>
            </div>
            {azureAuth === 'connection_string' ? (
              <div className="space-y-2">
                <div className="space-y-1">
                  <Label htmlFor="inline-eh-cs" className={FIELD_LABEL}>Event Hubs Connection String</Label>
                  <div className="relative">
                    <Input
                      id="inline-eh-cs"
                      type={showSecret ? 'text' : 'password'}
                      value={azureConnString}
                      onChange={(e) => setAzureConnString(e.target.value)}
                      placeholder="Endpoint=sb://prod-logs.servicebus.windows.net/;SharedAccessKeyName=…;SharedAccessKey=…"
                      autoComplete="new-password"
                      className={cn(INPUT_MONO, 'pr-8')}
                    />
                    <button
                      type="button"
                      onClick={() => setShowSecret((s) => !s)}
                      aria-label={showSecret ? 'Hide secret' : 'Show secret'}
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                    >
                      {showSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="inline-eh-storage-cs" className={FIELD_LABEL}>
                    Storage Connection String (optional · checkpoints)
                  </Label>
                  <Input
                    id="inline-eh-storage-cs"
                    type="password"
                    value={azureStorageConnString}
                    onChange={(e) => setAzureStorageConnString(e.target.value)}
                    placeholder="DefaultEndpointsProtocol=https;AccountName=…;AccountKey=…"
                    autoComplete="new-password"
                    className={INPUT_MONO}
                  />
                </div>
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <div className="space-y-1">
                  <Label className={FIELD_LABEL}>Tenant ID</Label>
                  <Input
                    value={azureTenantId}
                    onChange={(e) => setAzureTenantId(e.target.value)}
                    placeholder="00000000-…"
                    className={INPUT_MONO}
                  />
                </div>
                <div className="space-y-1">
                  <Label className={FIELD_LABEL}>Client ID</Label>
                  <Input
                    value={azureClientId}
                    onChange={(e) => setAzureClientId(e.target.value)}
                    placeholder="00000000-…"
                    className={INPUT_MONO}
                  />
                </div>
                <div className="space-y-1">
                  <Label className={FIELD_LABEL}>Client Secret</Label>
                  <Input
                    type="password"
                    value={azureClientSecret}
                    onChange={(e) => setAzureClientSecret(e.target.value)}
                    placeholder="••••••••"
                    autoComplete="new-password"
                    className={INPUT_MONO}
                  />
                </div>
              </div>
            )}
          </div>
        )}

        {credMode === 'inline' && credProvider === 'kafka' && (
          <div className="space-y-2.5">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <div className="space-y-1">
                <Label className={FIELD_LABEL}>SASL Mechanism</Label>
                <Select
                  value={kafkaMechanism}
                  onValueChange={(v) => setKafkaMechanism(v as typeof kafkaMechanism)}
                >
                  <SelectTrigger className={INPUT_BASE}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="PLAIN" className="text-[12px]">PLAIN (Confluent / API Key)</SelectItem>
                    <SelectItem value="SCRAM-SHA-256" className="text-[12px]">SCRAM-SHA-256</SelectItem>
                    <SelectItem value="SCRAM-SHA-512" className="text-[12px]">SCRAM-SHA-512 (AWS MSK)</SelectItem>
                    <SelectItem value="NONE" className="text-[12px]">None (TLS only)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              {kafkaMechanism !== 'NONE' && (
                <>
                  <div className="space-y-1">
                    <Label htmlFor="inline-kafka-user" className={FIELD_LABEL}>Username / API Key</Label>
                    <Input
                      id="inline-kafka-user"
                      value={kafkaUsername}
                      onChange={(e) => setKafkaUsername(e.target.value)}
                      placeholder="username"
                      autoComplete="off"
                      className={INPUT_MONO}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="inline-kafka-pass" className={FIELD_LABEL}>Password / Secret</Label>
                    <Input
                      id="inline-kafka-pass"
                      type={showSecret ? 'text' : 'password'}
                      value={kafkaPassword}
                      onChange={(e) => setKafkaPassword(e.target.value)}
                      placeholder="••••••••"
                      autoComplete="new-password"
                      className={INPUT_MONO}
                    />
                  </div>
                </>
              )}
            </div>
            <label className="flex items-center gap-2 text-[11.5px] text-foreground cursor-pointer">
              <Checkbox
                checked={kafkaTls}
                onCheckedChange={(checked) => setKafkaTls(checked === true)}
              />
              <span>Use TLS encryption (recommended for cloud brokers)</span>
            </label>
          </div>
        )}

        {credMode === 'inline' && (
          <p className="flex items-center gap-1.5 text-[10.5px] text-muted-foreground">
            <Lock className="w-3 h-3 shrink-0" />
            <span>Credentials are encrypted into the vault when you save — never logged or displayed again.</span>
          </p>
        )}
      </div>

      {/* 4. Test & Pull Samples result banner */}
      {testError && (
        <div
          role="alert"
          data-testid="test-pull-error"
          className="rounded-md border border-destructive/40 bg-destructive/[0.06] px-3 py-2 text-[11.5px] flex items-start gap-2"
        >
          <AlertCircle className="w-4 h-4 text-destructive shrink-0 mt-0.5" />
          <div className="min-w-0 text-foreground">{testError}</div>
        </div>
      )}

      {testResult && (
        <div
          data-testid="test-pull-result"
          className={cn(
            'rounded-md border px-3 py-2.5 text-[11.5px] space-y-2',
            testResult.ok
              ? 'border-emerald-500/40 bg-emerald-500/[0.06]'
              : 'border-destructive/40 bg-destructive/[0.06]',
          )}
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-start gap-2 min-w-0">
              {testResult.ok ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
              ) : (
                <AlertCircle className="w-4 h-4 text-destructive shrink-0 mt-0.5" />
              )}
              <div className="min-w-0">
                <div className="font-medium text-foreground">
                  {testResult.ok ? testResult.summary : testResult.error || testResult.summary}
                </div>
                {testResult.hint && (
                  <p className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">
                    {testResult.hint}
                  </p>
                )}
              </div>
            </div>
            <span className="font-mono text-[10px] text-muted-foreground shrink-0 px-1.5 py-0.5 rounded bg-background/60 border border-border">
              {testResult.latency_ms}ms
            </span>
          </div>

          {testResult.samples.length > 0 && (
            <Collapsible open={samplesExpanded} onOpenChange={setSamplesExpanded}>
              <CollapsibleTrigger
                type="button"
                className="flex items-center gap-1.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-400 hover:underline"
              >
                <ChevronRight
                  className={cn('w-3 h-3 transition-transform', samplesExpanded && 'rotate-90')}
                />
                <CloudDownload className="w-3 h-3" strokeWidth={1.5} />
                <span>
                  {testResult.samples.length} live sample{testResult.samples.length === 1 ? '' : 's'} pulled (non-destructive)
                </span>
              </CollapsibleTrigger>
              <CollapsibleContent className="mt-2">
                <PullSampleViewer samples={testResult.samples} />
              </CollapsibleContent>
            </Collapsible>
          )}
        </div>
      )}

      {saveError && (
        <div
          role="alert"
          data-testid="save-pull-error"
          className="rounded-md border border-destructive/40 bg-destructive/[0.06] px-3 py-2 text-[11.5px] text-foreground"
        >
          {saveError}
        </div>
      )}

      {/* 5. Action bar: Test & pull samples | Save & start pulling */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-border">
        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8 gap-1.5 text-[11.5px]"
            disabled={testing || saving || Boolean(validationError)}
            onClick={() => void handleTestPull()}
            data-testid="test-pull-button"
          >
            {testing ? (
              <LoadingIcon className="w-3.5 h-3.5" />
            ) : (
              <Play className="w-3.5 h-3.5" />
            )}
            {testing ? 'Testing & peeking…' : 'Test & pull samples'}
          </Button>
          {onCancel && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-8 text-[11.5px]"
              disabled={saving}
              onClick={onCancel}
            >
              Cancel
            </Button>
          )}
        </div>

        <span
          className="inline-flex"
          title={
            isEditMode && editingConfig?.deployed && !hasEditChanges
              ? 'Already live and pulling. No changes to apply.'
              : undefined
          }
        >
          <Button
            type="button"
            size="sm"
            className="h-8 gap-1.5 text-[11.5px]"
            disabled={
              saving ||
              testing ||
              Boolean(validationError) ||
              (isEditMode && (!canEditSource || !hasEditChanges))
            }
            onClick={() => void handleSaveAndStart()}
            data-testid="save-pull-button"
          >
            {saving ? <LoadingIcon className="w-3.5 h-3.5" /> : <Rocket className="w-3.5 h-3.5" />}
            {isEditMode
              ? saving
                ? 'Saving…'
                : 'Save & apply'
              : saving
                ? 'Saving & starting…'
                : 'Save & start pulling'}
          </Button>
        </span>
      </div>
    </div>
  );
}
