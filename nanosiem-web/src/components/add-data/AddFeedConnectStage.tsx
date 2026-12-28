// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useState, type RefObject } from 'react';
import { Link } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, Cloud, ShieldCheck } from 'lucide-react';
import { CopyButton } from '@/components/add-data/CopyButton';
import { FirstEventPanel, type FirstEventAutoParseHandoff } from '@/components/add-data/FirstEventPanel';
import { IssueCredentialPanel } from '@/components/add-data/IssueCredentialPanel';
import { VectorMtlsBundleCard } from '@/components/add-data/VectorMtlsPanel';
import { summarizePullTarget } from '@/components/cloud-pull/CloudPullSetup';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { MetaRow } from '@/components/ui/page-header';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { StatusText } from '@/components/ui/status-text';
import { Term } from '@/components/ui/term';
import { useAuth } from '@/contexts/AuthContext';
import type { AddDataSource } from '@/lib/add-data-sources';
import { api, type IngestEndpoint, type RoutingRule } from '@/lib/api';
import {
  VECTOR_MTLS_CERTS_QUERY_KEY,
  VECTOR_MTLS_STATUS_QUERY_KEY,
  VECTOR_MTLS_VALIDITY_OPTIONS,
  sanitizeVectorSenderName,
  type IssuedVectorMtlsCertResponse,
} from '@/lib/api/vector-mtls';
import { CLOUD_PULL_PATH } from '@/lib/cloud-pull';
import type { ConnectStage } from '@/lib/connect-stage';
import { cn } from '@/lib/utils';
import {
  PULL_PROVIDER_OPTIONS,
  SOURCE_ICON_FOR_TYPE,
  WIZARD_PROTOCOL_LABEL,
  isTokenPushProtocol,
  type SourceConfigWithEvents,
  type WizardPushProtocol,
} from './add-feed-types';

export interface AddFeedConnectStageProps {
  headingRef: RefObject<HTMLHeadingElement | null>;
  endpoint?: IngestEndpoint;
  endpointError: Error | null;
  source: AddDataSource | null;
  sourceName?: string;
  logSourceId?: string;
  protocol: WizardPushProtocol;
  otlpSignal: string;
  pullConfig?: SourceConfigWithEvents;
  pullExistingRules?: RoutingRule[];
  canEditPullConfig?: boolean;
  onRebindPullDefault?: (targetSlug: string) => Promise<void>;
  initialPullSamples?: string[];
  searchField: string;
  receivingNow: boolean;
  connectStage: ConnectStage;
  onStageChange: (stage: ConnectStage) => void;
  onSearchableChange: (searchable: boolean) => void;
  onForgeReadyChange: (ready: boolean) => void;
  onIssued: () => void;
  onBusyChange?: (busy: boolean) => void;
  onTokenSaved?: () => void;
  onReviewParser?: (handoff: FirstEventAutoParseHandoff) => void;
  onFinishToSearch?: (searchHref: string) => void;
}

export function AddFeedConnectStage({
  headingRef,
  endpoint,
  endpointError,
  source,
  sourceName,
  logSourceId,
  protocol,
  otlpSignal,
  pullConfig,
  pullExistingRules,
  canEditPullConfig,
  onRebindPullDefault,
  initialPullSamples,
  searchField,
  receivingNow,
  connectStage,
  onStageChange,
  onSearchableChange,
  onForgeReadyChange,
  onIssued,
  onBusyChange,
  onTokenSaved,
  onReviewParser,
  onFinishToSearch,
}: AddFeedConnectStageProps) {
  const [rebindingPull, setRebindingPull] = useState(false);
  const [nativeOpenedAt] = useState(() => new Date().toISOString());
  const [resumedSinceIso] = useState(() => new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString());
  const isPull = Boolean(pullConfig);
  const parserHref = logSourceId
    ? `/ingestion/log-sources/new?source_id=${encodeURIComponent(logSourceId)}&stage=parse`
    : '/ingestion/log-sources';

  const pullTargetMismatch = Boolean(
    pullConfig &&
      source &&
      pullConfig.default_source_type &&
      pullConfig.default_source_type !== source.slug &&
      !(pullExistingRules ?? []).some((r) => r.target_source_type === source.slug),
  );
  const PullIcon = pullConfig ? SOURCE_ICON_FOR_TYPE(pullConfig.config_type) : Cloud;
  const pullProviderLabel = pullConfig
    ? (PULL_PROVIDER_OPTIONS.find((p) => p.id === pullConfig.config_type)?.label ?? pullConfig.config_type)
    : '';

  const subtitle = isPull
    ? 'Your cloud pull configuration is active. Live events appear below as they arrive.'
    : isTokenPushProtocol(protocol)
      ? 'Issue a one-time ingest token, copy the sender snippet, and verify your first event.'
      : 'Configure your sender using the instructions below and watch for your first event.';

  return (
    <section
      className="w-full px-4 sm:px-6 lg:px-8 pt-5 pb-8"
      data-testid="wizard-step-connect"
    >
      <div className="text-[11.5px] font-mono text-muted-foreground mb-1">
        {sourceName || source?.slug || 'Source'}
        {source?.slug ? ` (${searchField}=${source.slug})` : ''}
      </div>
      <h1
        ref={headingRef}
        tabIndex={-1}
        className="text-[22px] font-semibold tracking-tight leading-[28px] text-foreground focus:outline-none"
      >
        {isPull ? 'Pull & auto-parse' : 'Connect your log source'}
      </h1>
      <p className="mt-1 mb-5 text-[13px] text-muted-foreground">{subtitle}</p>

      <div className="space-y-4">
        {!isPull && endpointError ? (
          <div className="rounded-md border border-destructive/40 bg-destructive/[0.06] px-4 py-3 text-[12px] text-destructive" role="alert">
            Could not load your <Term id="ingest-endpoint">ingest endpoint</Term>: {endpointError.message}
          </div>
        ) : !isPull && !endpoint ? (
          <div className="text-[12.5px] text-muted-foreground">Loading your ingest endpoint…</div>
        ) : !source || !logSourceId ? (
          <div className="text-[12.5px] text-muted-foreground">
            Finish the <Term id="transport">transport</Term> step to create the source first.
          </div>
        ) : isPull && pullConfig ? (
          <>
            <div
              className="rounded-md border border-border bg-card px-4 py-3 space-y-2.5"
              data-testid="cloud-pull-connect-banner"
            >
              <div className="flex flex-wrap items-center gap-2.5">
                <div className="w-7 h-7 rounded bg-primary/10 text-primary flex items-center justify-center shrink-0">
                  <PullIcon className="w-3.5 h-3.5" strokeWidth={1.5} />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-[13px] font-medium text-foreground truncate">{pullConfig.name}</span>
                    <span className="text-[11.5px] text-muted-foreground">{pullProviderLabel}</span>
                    {pullConfig.enabled && pullConfig.deployed ? (
                      <StatusText tone="success">Pulling live</StatusText>
                    ) : (
                      <StatusText tone="warning">{pullConfig.enabled ? 'Not deployed' : 'Disabled'}</StatusText>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[10.5px] text-muted-foreground mt-0.5">
                    <span className="truncate">{summarizePullTarget(pullConfig)}</span>
                    <span className="text-muted-foreground/60">→</span>
                    <span className="text-foreground/85">
                      {searchField}={source.slug}
                    </span>
                  </div>
                </div>
                <Link
                  to={CLOUD_PULL_PATH}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-[11.5px] text-primary hover:underline shrink-0"
                >
                  Configure →
                </Link>
              </div>
              {pullTargetMismatch && (
                <div
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-warning/35 bg-warning/[0.06] px-2.5 py-1.5 text-[11px] text-warning"
                  data-testid="cloud-pull-target-mismatch"
                >
                  <span>
                    This pull source currently routes untagged events to{' '}
                    <span className="font-mono font-medium">{pullConfig.default_source_type}</span>.
                  </span>
                  {canEditPullConfig && onRebindPullDefault && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-6 px-2 text-[10.5px] font-mono text-foreground"
                      disabled={rebindingPull}
                      data-testid="cloud-pull-rebind-default"
                      onClick={() => {
                        setRebindingPull(true);
                        void onRebindPullDefault(source.slug).finally(() => setRebindingPull(false));
                      }}
                    >
                      {rebindingPull ? 'Updating…' : `Route to ${source.slug}`}
                    </Button>
                  )}
                </div>
              )}
            </div>
            <FirstEventPanel
              logSourceId={logSourceId}
              credentialId=""
              issuedAt={receivingNow ? resumedSinceIso : nativeOpenedAt}
              sourceSlugs={[source.slug]}
              sourceName={sourceName}
              parserHref={parserHref}
              searchField={searchField}
              autoParse
              tokenless
              protocol={pullConfig.config_type}
              pullSourceConfigId={pullConfig.id}
              initialSamples={initialPullSamples}
              onReviewParser={onReviewParser}
              onFinishToSearch={onFinishToSearch}
              onSearchableChange={onSearchableChange}
              onForgeReadyChange={onForgeReadyChange}
            />
          </>
        ) : isTokenPushProtocol(protocol) && endpoint ? (
          <>
            <IssueCredentialPanel
              endpoint={endpoint}
              source={source}
              sourceName={sourceName}
              logSourceId={logSourceId}
              initialProtocol={protocol}
              linear
              signal={otlpSignal}
              searchField={searchField}
              onStageChange={onStageChange}
              onTokenSaved={onTokenSaved}
              onIssued={onIssued}
              onBusyChange={onBusyChange}
              onReviewParser={onReviewParser}
              onFinishToSearch={onFinishToSearch}
              onSearchableChange={onSearchableChange}
            />
            {receivingNow && connectStage === 'none' && (
              <FirstEventPanel
                logSourceId={logSourceId}
                credentialId=""
                issuedAt={resumedSinceIso}
                sourceSlugs={[source.slug]}
                sourceName={sourceName}
                parserHref={parserHref}
                searchField={searchField}
                autoParse
                tokenless
                onReviewParser={onReviewParser}
                onFinishToSearch={onFinishToSearch}
                onSearchableChange={onSearchableChange}
                onForgeReadyChange={onForgeReadyChange}
              />
            )}
          </>
        ) : !isTokenPushProtocol(protocol) && endpoint ? (
          <>
            <NativeTransportSnippets protocol={protocol} hostname={endpoint.hostname} slug={source.slug} />
            <FirstEventPanel
              logSourceId={logSourceId}
              credentialId=""
              issuedAt={receivingNow ? resumedSinceIso : nativeOpenedAt}
              sourceSlugs={[source.slug]}
              sourceName={sourceName}
              parserHref={parserHref}
              searchField={searchField}
              autoParse
              tokenless
              protocol={protocol}
              onReviewParser={onReviewParser}
              onFinishToSearch={onFinishToSearch}
              onSearchableChange={onSearchableChange}
              onForgeReadyChange={onForgeReadyChange}
            />
          </>
        ) : null}
      </div>
    </section>
  );
}

function NativeTransportSnippets({
  protocol,
  hostname,
  slug,
}: {
  protocol: 'syslog' | 'vector_native';
  hostname: string;
  slug: string;
}) {
  const { hasPermission } = useAuth();
  const queryClient = useQueryClient();
  const canManageVectorCerts = hasPermission('settings:system');

  const [syslogTab, setSyslogTab] = useState<'rsyslog' | 'syslog_ng'>('rsyslog');
  const [senderName, setSenderName] = useState(() => sanitizeVectorSenderName(slug));
  const [validityDays, setValidityDays] = useState<string>('365');
  const [useCsr, setUseCsr] = useState(false);
  const [csrPem, setCsrPem] = useState('');
  const [minting, setMinting] = useState(false);
  const [mintError, setMintError] = useState<string | null>(null);
  const [issuedBundle, setIssuedBundle] = useState<IssuedVectorMtlsCertResponse | null>(null);

  useEffect(() => {
    setSenderName(sanitizeVectorSenderName(slug));
    setIssuedBundle(null);
    setMintError(null);
  }, [slug]);

  const safeId = slug.replace(/[^a-z0-9_]/g, '_') || 'source';
  const activeCertName = issuedBundle?.cert.name ?? 'client';

  const body = useMemo(() => {
    if (protocol === 'vector_native') {
      if (issuedBundle?.vector_toml) {
        return issuedBundle.vector_toml.trimEnd();
      }
      return `[transforms.tag_${safeId}]
type = "remap"
inputs = ["your_input"]
source = '''
."metadata.log_source" = "${slug}"
'''

[sinks.nano_vector]
type = "vector"
inputs = ["tag_${safeId}"]
address = "${hostname}:6000"
version = "2"
tls.enabled = true
tls.ca_file = "/etc/nano/ca.crt"
tls.crt_file = "/etc/nano/${activeCertName}.crt"
tls.key_file = "/etc/nano/${activeCertName}.key"`;
    }
    if (syslogTab === 'syslog_ng') {
      return `# /etc/syslog-ng/conf.d/90-nano-${slug}.conf
destination d_nano_${safeId} {
  syslog("${hostname}" transport("tcp") port(514));
};
log { source(s_src); destination(d_nano_${safeId}); };
# Route key: metadata.log_source="${slug}" (local dev: UDP 15514 / TCP 15515)`;
    }
    return `# /etc/rsyslog.d/90-nano-${slug}.conf
# Forward RFC 5424 syslog directly to nano (TCP 514 / TLS 6514; local dev UDP 15514 / TCP 15515)
*.* action(
  type="omfwd"
  target="${hostname}"
  port="514"
  protocol="tcp"
  template="RSYSLOG_SyslogProtocol23Format"
)
# Events tagged with metadata.log_source="${slug}" route directly into this draft.`;
  }, [activeCertName, hostname, issuedBundle, protocol, safeId, slug, syslogTab]);

  const certCmd = `./scripts/nano vector-client-cert ${slug} --out ./certs/${slug}`;

  const handleMintCert = async () => {
    if (!canManageVectorCerts || minting) return;
    setMinting(true);
    setMintError(null);
    try {
      const res = await api.vectorMtls.create({
        name: senderName.trim(),
        source_slug: slug || undefined,
        validity_days: Number(validityDays) || 365,
        csr_pem: useCsr ? csrPem.trim() : undefined,
      });
      setIssuedBundle(res);
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_CERTS_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_STATUS_QUERY_KEY });
    } catch (err) {
      setMintError(err instanceof Error ? err.message : 'Failed to mint client certificate');
    } finally {
      setMinting(false);
    }
  };

  return (
    <div className="space-y-3" data-testid="native-transport-snippets">
      {protocol === 'syslog' && (
        <div
          className="rounded-md border border-warning/40 bg-warning/10 px-3.5 py-2.5 flex items-start gap-2.5"
          data-testid="syslog-security-warning"
          role="note"
        >
          <AlertTriangle className="w-4 h-4 text-warning shrink-0 mt-0.5" strokeWidth={1.5} />
          <div className="space-y-1 text-[11.5px] leading-relaxed">
            <div className="font-medium text-foreground">
              Private networks only: do not expose Syslog to the internet
            </div>
            <p className="text-muted-foreground">
              Raw Syslog (<code>:514</code> TCP/UDP) has no built-in authentication. Never expose port{' '}
              <code>514</code> directly to the public internet. Keep it bound to a private VLAN, VPC, or VPN with
              firewall rules (and optionally <code>NANO_OCSF_SYSLOG_ALLOW_CIDRS</code>). For untrusted or internet
              senders, use HTTPS/<Term id="hec">HEC</Term>/<Term id="otlp">OTLP</Term> (token-authenticated) or Vector
              native (mutual TLS).
            </p>
          </div>
        </div>
      )}

      {protocol === 'vector_native' && (
        <div className="rounded-md border border-border bg-card" data-testid="vector-mtls-cert-guide">
          <div className="flex items-center gap-2 px-3.5 h-9 border-b border-border">
            <ShieldCheck className="w-3.5 h-3.5 text-success shrink-0" strokeWidth={1.5} />
            <span className="text-[12px] font-medium text-foreground">1. Generate client mTLS certificate</span>
            <MetaRow className="gap-x-2 font-mono text-[10.5px]">
              <span>ECDSA P-256</span>
              <span>:6000</span>
            </MetaRow>
            <span className="flex-1" />
            {issuedBundle && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-6 px-2 text-[10.5px]"
                onClick={() => {
                  setIssuedBundle(null);
                  setMintError(null);
                }}
              >
                Mint another
              </Button>
            )}
          </div>

          <div className="px-3.5 py-3 space-y-2.5">
            {issuedBundle ? (
              <VectorMtlsBundleCard bundle={issuedBundle} showVectorToml={false} />
            ) : (
              <div className="space-y-2.5">
                <p className="text-[11.5px] text-muted-foreground leading-relaxed">
                  Port <code>:6000</code> requires mutual TLS (no plaintext or token mode). Generate a dedicated
                  per-sender certificate here and nano hot-swaps its trust anchor onto your ingest nodes immediately.
                </p>

                <div className="grid grid-cols-1 sm:grid-cols-[minmax(0,320px)_130px_auto] gap-2 items-end">
                  <div className="space-y-1">
                    <label
                      htmlFor="addfeed-vmtls-name"
                      className="block text-[10.5px] font-mono text-muted-foreground"
                    >
                      Sender name
                    </label>
                    <Input
                      id="addfeed-vmtls-name"
                      value={senderName}
                      onChange={(e) => setSenderName(e.target.value)}
                      placeholder="edge-collector"
                      className="h-8 font-mono text-[11.5px]"
                      data-testid="addfeed-vector-mtls-name"
                    />
                  </div>
                  <div className="space-y-1">
                    <label
                      htmlFor="addfeed-vmtls-validity"
                      className="block text-[10.5px] font-mono text-muted-foreground"
                    >
                      Validity
                    </label>
                    <Select value={validityDays} onValueChange={setValidityDays}>
                      <SelectTrigger
                        id="addfeed-vmtls-validity"
                        className="h-8 text-[11.5px]"
                        data-testid="addfeed-vector-mtls-validity"
                      >
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {VECTOR_MTLS_VALIDITY_OPTIONS.map((opt) => (
                          <SelectItem key={opt.value} value={String(opt.value)} className="text-[11.5px]">
                            {opt.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    className="h-8 gap-1.5 text-[11.5px]"
                    disabled={
                      !canManageVectorCerts ||
                      minting ||
                      !senderName.trim() ||
                      (useCsr && !csrPem.trim())
                    }
                    onClick={() => void handleMintCert()}
                    data-testid="addfeed-vector-mtls-generate"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.5} />
                    {minting ? 'Issuing…' : useCsr ? 'Sign CSR' : 'Generate client certificate'}
                  </Button>
                </div>

                <div className="space-y-1.5">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer text-[11px] text-muted-foreground hover:text-foreground">
                    <Checkbox
                      checked={useCsr}
                      onCheckedChange={(checked) => setUseCsr(Boolean(checked))}
                      data-testid="addfeed-vector-mtls-csr-toggle"
                    />
                    Sign existing CSR (keep private key on sender)
                  </label>
                  {useCsr && (
                    <textarea
                      aria-label="Certificate Signing Request (PEM)"
                      value={csrPem}
                      onChange={(e) => setCsrPem(e.target.value)}
                      rows={4}
                      placeholder={'-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----'}
                      className="w-full rounded border border-border bg-background p-2 font-mono text-[10.5px] leading-[1.45] text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
                      data-testid="addfeed-vector-mtls-csr-input"
                    />
                  )}
                </div>

                {!canManageVectorCerts && (
                  <p className="text-[10.5px] text-muted-foreground">
                    Browser certificate generation requires administrator permissions (<code>settings:system</code>). Use
                    the CLI command below on your nano host instead.
                  </p>
                )}

                {mintError && (
                  <div className="rounded border border-destructive/40 bg-destructive/10 px-2.5 py-1.5 text-[11px] text-destructive">
                    {mintError}
                  </div>
                )}
              </div>
            )}

            <details className="border-t border-border pt-2">
              <summary className="cursor-pointer text-[11px] text-muted-foreground hover:text-foreground select-none">
                CLI alternative (run on your nano host)
              </summary>
              <div className="mt-2 space-y-1.5">
                <div className="flex items-center gap-2">
                  <pre className="flex-1 overflow-auto scrollbar-thin font-mono text-[11px] leading-[1.55] text-foreground/90 bg-background border border-border rounded p-2 whitespace-pre">
                    {certCmd}
                  </pre>
                  <CopyButton text={certCmd} aria-label="Copy certificate mint command" />
                </div>
                <p className="text-[10.5px] text-muted-foreground leading-relaxed">
                  Generates <code>ca.crt</code>, <code>{slug}.crt</code>, and <code>{slug}.key</code> on your nano host
                  and registers the sender CA; copy all three files into <code>/etc/nano/</code> on your sender.
                </p>
              </div>
            </details>
          </div>
        </div>
      )}

      <div className="rounded-md border border-border bg-card">
        <div className="flex items-center gap-2 px-3.5 h-9 border-b border-border">
          {protocol === 'syslog' ? (
            <div className="flex items-center gap-1" role="tablist" aria-label="Syslog forwarder">
              {(
                [
                  { id: 'rsyslog', label: 'rsyslog' },
                  { id: 'syslog_ng', label: 'syslog-ng' },
                ] as const
              ).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={syslogTab === t.id}
                  onClick={() => setSyslogTab(t.id)}
                  className={cn(
                    'h-6 px-2 rounded text-[11px] font-medium transition-colors',
                    syslogTab === t.id ? 'bg-accent text-foreground' : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  {t.label}
                </button>
              ))}
            </div>
          ) : (
            <span className="text-[12px] font-medium text-foreground">2. Add the Vector v2 sink config</span>
          )}
          <span className="font-mono text-[10.5px] text-muted-foreground/70">
            {protocol === 'vector_native' ? 'toml' : 'conf'}
          </span>
          <span className="flex-1" />
          <CopyButton text={body} aria-label={`Copy ${WIZARD_PROTOCOL_LABEL[protocol]} config`} />
        </div>
        <div className="px-3.5 py-2.5">
          <pre className="max-h-[320px] overflow-auto scrollbar-thin font-mono text-[11px] leading-[1.55] text-foreground/90 bg-background border border-border rounded p-2.5 whitespace-pre">
            {body}
          </pre>
        </div>
      </div>
    </div>
  );
}
