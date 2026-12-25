// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Vector native (:6000) mutual-TLS client certificate lifecycle manager.
 *
 * Exports:
 * - `VectorMtlsBundleCard`: reusable one-time download/copy view for a minted
 *   or renewed certificate bundle (`ca.crt`, `<name>.crt`, `<name>.key`, plus
 *   sync summary and optional `vector.toml`).
 * - `VectorMtlsPanel`: full certificate manager tab rendered inside
 *   `IngestCredentials.tsx` (status badge, list, Generate / Sign CSR flyout,
 *   Renew dialog, Revoke confirmation, manual Sync).
 */

import { useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';

import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { MetaRow } from '@/components/ui/page-header';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useAuth } from '@/contexts/AuthContext';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import {
  downloadTextFile,
  VECTOR_MTLS_CERTS_QUERY_KEY,
  VECTOR_MTLS_STATUS_QUERY_KEY,
  VECTOR_MTLS_VALIDITY_OPTIONS,
  type IssuedVectorMtlsCertResponse,
  type VectorMtlsCertSummary,
  type VectorMtlsSyncReport,
  type VectorNativeStatusResponse,
} from '@/lib/api/vector-mtls';
import { copyText } from '@/lib/clipboard';
import { cn } from '@/lib/utils';

function formatShortDate(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().slice(0, 10);
}

function formatExpiryCountdown(cert: VectorMtlsCertSummary): string {
  if (cert.status === 'revoked') return 'Revoked';
  if (cert.expired || cert.days_remaining <= 0) return 'Expired';
  return `${cert.days_remaining}d left`;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Request failed';
}

function CertStatusBadge({ cert }: { cert: VectorMtlsCertSummary }) {
  if (cert.status === 'revoked') {
    return (
      <span className="inline-flex items-center h-4 px-1.5 rounded-sm border border-border font-mono text-[10px] text-muted-foreground">
        Revoked
      </span>
    );
  }
  if (cert.expired) {
    return (
      <span className="inline-flex items-center h-4 px-1.5 rounded-sm border border-destructive/40 font-mono text-[10px] text-destructive">
        Expired
      </span>
    );
  }
  if (cert.expiring_soon) {
    return (
      <span className="inline-flex items-center h-4 px-1.5 rounded-sm border border-warning/40 font-mono text-[10px] text-warning">
        Expiring soon
      </span>
    );
  }
  return (
    <span className="inline-flex items-center h-4 px-1.5 rounded-sm border border-success/40 font-mono text-[10px] text-success">
      Active
    </span>
  );
}

function SyncSummaryBadge({ sync }: { sync: VectorMtlsSyncReport }) {
  if (sync.synced_nodes > 0 && sync.failed_nodes === 0) {
    return (
      <span
        data-testid="vector-mtls-sync-badge"
        className="inline-flex items-center gap-1 h-5 px-1.5 rounded-sm border border-success/40 font-mono text-[10px] text-success"
      >
        <Check className="w-3 h-3" strokeWidth={1.5} />
        Synced to {sync.synced_nodes}/{sync.total_nodes} nodes
      </span>
    );
  }
  if (sync.disabled_nodes > 0 && sync.synced_nodes === 0 && sync.failed_nodes === 0) {
    return (
      <span
        data-testid="vector-mtls-sync-badge"
        className="inline-flex items-center gap-1 h-5 px-1.5 rounded-sm border border-warning/40 font-mono text-[10px] text-warning"
      >
        <AlertTriangle className="w-3 h-3" strokeWidth={1.5} />
        Listener disabled — saved in registry
      </span>
    );
  }
  if (sync.total_nodes === 0) {
    if (sync.failed_nodes > 0 || sync.errors.length > 0) {
      return (
        <span
          data-testid="vector-mtls-sync-badge"
          className="inline-flex items-center gap-1 h-5 px-1.5 rounded-sm border border-warning/40 font-mono text-[10px] text-warning"
          title={sync.errors.join('; ')}
        >
          <AlertTriangle className="w-3 h-3" strokeWidth={1.5} />
          Sync error
        </span>
      );
    }
    return (
      <span
        data-testid="vector-mtls-sync-badge"
        className="inline-flex items-center gap-1 h-5 px-1.5 rounded-sm border border-border font-mono text-[10px] text-muted-foreground"
      >
        Saved in registry
      </span>
    );
  }
  return (
    <span
      data-testid="vector-mtls-sync-badge"
      className="inline-flex items-center gap-1 h-5 px-1.5 rounded-sm border border-warning/40 font-mono text-[10px] text-warning"
      title={sync.errors.join('; ')}
    >
      <AlertTriangle className="w-3 h-3" strokeWidth={1.5} />
      Synced {sync.synced_nodes}/{sync.total_nodes} ({sync.failed_nodes} failed)
    </span>
  );
}

/**
 * Reusable one-time certificate bundle download & copy card shown after minting
 * or renewing a Vector native mTLS client certificate.
 */
export function VectorMtlsBundleCard({
  bundle,
  showVectorToml = true,
  isRenewal = false,
}: {
  bundle: IssuedVectorMtlsCertResponse;
  showVectorToml?: boolean;
  isRenewal?: boolean;
}) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const name = bundle.cert.name;

  const handleCopy = async (id: string, value: string) => {
    const ok = await copyText(value);
    if (ok) {
      setCopiedKey(id);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === id ? null : prev));
      }, 1500);
    }
  };

  const files: Array<{
    id: string;
    filename: string;
    label: string;
    content: string | null;
    secret?: boolean;
    missingNote?: string;
  }> = [
    {
      id: 'ca',
      filename: 'ca.crt',
      label: 'Listener CA (tls.ca_file)',
      content: bundle.server_ca_pem,
      missingNote:
        'Enable NANO_VECTOR_NATIVE_ADDRESS and mount server-ca.crt (or fullchain server.crt) on ingest to fetch ca.crt automatically.',
    },
    {
      id: 'crt',
      filename: `${name}.crt`,
      label: 'Client certificate (tls.crt_file)',
      content: bundle.client_cert_pem,
    },
    ...(bundle.client_key_pem
      ? [
          {
            id: 'key',
            filename: `${name}.key`,
            label: 'Client private key (tls.key_file, chmod 0600)',
            content: bundle.client_key_pem,
            secret: true,
          },
        ]
      : []),
  ];

  return (
    <div className="space-y-2.5" data-testid="vector-mtls-issued-bundle">
      <div
        className={cn(
          'rounded border px-2.5 py-2 text-[11.5px] leading-relaxed flex items-start gap-2',
          bundle.client_key_pem
            ? 'border-warning/40 bg-warning/10 text-foreground'
            : 'border-border bg-muted/40 text-foreground',
        )}
      >
        <AlertTriangle
          className={cn(
            'w-3.5 h-3.5 shrink-0 mt-0.5',
            bundle.client_key_pem ? 'text-warning' : 'text-muted-foreground',
          )}
          strokeWidth={1.5}
        />
        <div className="min-w-0 space-y-1">
          <div className="font-medium text-[11.5px]">
            {bundle.client_key_pem
              ? 'Private key is shown once and never stored by nano'
              : 'Signed from your CSR — private key stayed on your sender'}
          </div>
          <p className="text-[11px] text-muted-foreground">
            {bundle.client_key_pem
              ? isRenewal
                ? 'Download or copy the renewed key and certificate now. Renewal reuses the same sender CA so the previous leaf stays trusted until expiry — if a private key was compromised, revoke the certificate instead.'
                : 'Download or copy the private key now and save it with mode 0600 on your sender. Once you leave or close this panel, the key cannot be recovered.'
              : isRenewal
                ? 'Download the renewed certificate and replace the previous .crt file on your sender. Renewal reuses the same sender CA so the previous leaf stays trusted until expiry — revoke instead if a key was compromised.'
                : 'Download the signed certificate and listener CA, and reference your sender’s existing private key in vector.toml.'}
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 text-[10.5px] font-mono text-muted-foreground">
        <MetaRow
          className="font-mono text-[10.5px]"
          items={[
            <span key="sender">
              sender <span className="text-foreground">{name}</span>
            </span>,
            <span key="serial">
              serial <span className="text-foreground">{bundle.cert.serial_hex.slice(0, 16)}</span>
            </span>,
            <span key="expires">
              expires <span className="text-foreground">{formatShortDate(bundle.cert.expires_at)}</span>
            </span>,
          ]}
        />
        <SyncSummaryBadge sync={bundle.sync} />
      </div>

      <div className="divide-y divide-border rounded border border-border bg-background">
        {files.map((file) => (
          <div
            key={file.id}
            className="flex items-center justify-between gap-2 px-2.5 py-2"
            data-testid={`vector-mtls-file-${file.id}`}
          >
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className="font-mono text-[11.5px] text-foreground">{file.filename}</span>
                {file.secret && (
                  <span className="font-mono text-[9.5px] px-1 py-0.5 rounded-sm border border-warning/40 text-warning">
                    one-time
                  </span>
                )}
              </div>
              <div className="text-[10.5px] text-muted-foreground truncate">
                {file.content ? file.label : file.missingNote}
              </div>
            </div>
            {file.content ? (
              <div className="flex items-center gap-1.5 shrink-0">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-6 px-2 gap-1 text-[11px]"
                  data-testid={`vector-mtls-download-${file.id}`}
                  onClick={() => downloadTextFile(file.filename, file.content!)}
                >
                  <Download className="w-3 h-3" strokeWidth={1.5} />
                  Download
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-6 px-2 gap-1 text-[11px]"
                  data-testid={`vector-mtls-copy-${file.id}`}
                  onClick={() => void handleCopy(file.id, file.content!)}
                >
                  {copiedKey === file.id ? (
                    <Check className="w-3 h-3 text-success" strokeWidth={1.5} />
                  ) : (
                    <Copy className="w-3 h-3" strokeWidth={1.5} />
                  )}
                  {copiedKey === file.id ? 'Copied' : 'Copy'}
                </Button>
              </div>
            ) : (
              <span className="font-mono text-[10px] text-muted-foreground shrink-0">
                Unavailable
              </span>
            )}
          </div>
        ))}
      </div>

      {showVectorToml && (
        <div className="rounded border border-border bg-card">
          <div className="flex items-center justify-between px-2.5 h-7 border-b border-border">
            <span className="text-[11px] font-medium text-foreground">vector.toml</span>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-5 px-1.5 gap-1 text-[10.5px]"
              onClick={() => void handleCopy('toml', bundle.vector_toml)}
            >
              {copiedKey === 'toml' ? (
                <Check className="w-3 h-3 text-success" strokeWidth={1.5} />
              ) : (
                <Copy className="w-3 h-3" strokeWidth={1.5} />
              )}
              {copiedKey === 'toml' ? 'Copied' : 'Copy'}
            </Button>
          </div>
          <pre className="max-h-[200px] overflow-auto p-2 font-mono text-[10.5px] leading-[1.5] text-foreground/90 bg-background whitespace-pre">
            {bundle.vector_toml}
          </pre>
        </div>
      )}
    </div>
  );
}

function ListenerStatusBar({
  status,
  loading,
  canManage,
  onSync,
  syncing,
  onOpenGenerate,
}: {
  status?: VectorNativeStatusResponse;
  loading?: boolean;
  canManage: boolean;
  onSync: () => void;
  syncing: boolean;
  onOpenGenerate: () => void;
}) {
  const enabled = Boolean(status?.enabled);
  const listenAddr = status?.listen_addr ?? ':6000';

  return (
    <div
      className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-card px-3 py-2.5"
      data-testid="vector-mtls-status-bar"
    >
      <div className="flex flex-wrap items-center gap-2.5 min-w-0">
        {loading && !status ? (
          <span
            data-testid="vector-mtls-listener-badge"
            className="inline-flex items-center gap-1.5 h-5 px-2 rounded-sm border border-border font-mono text-[10.5px] text-muted-foreground"
          >
            <LoadingIcon className="w-3 h-3" />
            Checking listener…
          </span>
        ) : enabled ? (
          <span
            data-testid="vector-mtls-listener-badge"
            className="inline-flex items-center gap-1.5 h-5 px-2 rounded-sm border border-success/40 bg-success/10 font-mono text-[10.5px] text-success"
          >
            <ShieldCheck className="w-3 h-3" strokeWidth={1.5} />
            Active on {listenAddr}
          </span>
        ) : (
          <span
            data-testid="vector-mtls-listener-badge"
            className="inline-flex items-center gap-1.5 h-5 px-2 rounded-sm border border-warning/40 bg-warning/10 font-mono text-[10.5px] text-warning"
          >
            <ShieldAlert className="w-3 h-3" strokeWidth={1.5} />
            Disabled — set NANO_VECTOR_NATIVE_ADDRESS
          </span>
        )}
        <div className="flex flex-wrap items-center gap-2 font-mono text-[10.5px] text-muted-foreground">
          {enabled && status && (
            <MetaRow
              className="font-mono text-[10.5px]"
              items={[
                `${status.client_ca_count} client CA${status.client_ca_count === 1 ? '' : 's'} loaded (${status.ui_client_ca_count} UI-managed)`,
                status.server_not_after ? `server cert expires ${formatShortDate(status.server_not_after)}` : null,
                `${status.ingest_nodes_enabled}/${status.ingest_nodes_total} nodes active`,
              ]}
            />
          )}
          {!loading && status && !enabled && (
            <span>
              Port :6000 mutual-TLS listener is off on ingest nodes. Configure{' '}
              <code>NANO_VECTOR_NATIVE_ADDRESS</code> to accept Vector v2 senders.
            </span>
          )}
        </div>
      </div>

      {canManage && (
        <div className="flex items-center gap-2 shrink-0">
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-7 gap-1.5 text-[11.5px]"
            disabled={syncing}
            onClick={onSync}
            data-testid="vector-mtls-sync-btn"
          >
            {syncing ? (
              <LoadingIcon className="w-3 h-3" />
            ) : (
              <RefreshCw className="w-3 h-3" strokeWidth={1.5} />
            )}
            Sync nodes
          </Button>
          <Button
            type="button"
            size="sm"
            className="h-7 gap-1.5 text-[11.5px]"
            onClick={onOpenGenerate}
            data-testid="vector-mtls-new-btn"
          >
            <Plus className="w-3.5 h-3.5" strokeWidth={1.5} />
            Generate / Sign CSR
          </Button>
        </div>
      )}
    </div>
  );
}

function GenerateCertSheet({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [sourceSlug, setSourceSlug] = useState('');
  const [validityDays, setValidityDays] = useState<string>('365');
  const [useCsr, setUseCsr] = useState(false);
  const [csrPem, setCsrPem] = useState('');
  const [issued, setIssued] = useState<IssuedVectorMtlsCertResponse | null>(null);
  const nameRef = useRef<HTMLInputElement>(null);

  const createMutation = useMutation({
    gcTime: 0,
    mutationFn: () =>
      api.vectorMtls.create({
        name: name.trim(),
        description: description.trim() || undefined,
        source_slug: sourceSlug.trim() || undefined,
        validity_days: Number(validityDays) || 365,
        csr_pem: useCsr ? csrPem.trim() : undefined,
      }),
    onSuccess: (res) => {
      setIssued(res);
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_CERTS_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_STATUS_QUERY_KEY });
      toast({
        title: `Issued certificate for ${res.cert.name}`,
        description: res.client_key_pem
          ? 'Download the private key now — it is shown once and never stored.'
          : 'CSR signed and per-sender CA synced to ingest nodes.',
      });
    },
  });

  const handleClose = (next: boolean) => {
    if (!next) {
      // Wipe one-time private key from memory immediately when closing.
      setIssued(null);
      setName('');
      setDescription('');
      setSourceSlug('');
      setValidityDays('365');
      setUseCsr(false);
      setCsrPem('');
      createMutation.reset();
    }
    onOpenChange(next);
  };

  const canSubmit =
    name.trim().length > 0 && (!useCsr || csrPem.trim().length > 0) && !createMutation.isPending;

  return (
    <DetailSheet
      open={open}
      onOpenChange={handleClose}
      size="md"
      breadcrumb={['Credentials', 'Vector mTLS']}
      title={issued ? `Certificate issued: ${issued.cert.name}` : 'Generate or sign Vector client certificate'}
      description={
        issued
          ? 'Save these files on your Vector sender and apply the sink configuration.'
          : 'Each sender receives an isolated ECDSA P-256 trust anchor so revoking one sender never affects others.'
      }
      onOpenAutoFocus={(event) => {
        if (!issued && nameRef.current) {
          event.preventDefault();
          nameRef.current.focus();
        }
      }}
      footer={
        issued ? (
          <Button type="button" size="sm" className="h-7 text-[11.5px]" onClick={() => handleClose(false)}>
            Done
          </Button>
        ) : (
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-7 text-[11.5px]"
              onClick={() => handleClose(false)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              size="sm"
              className="h-7 gap-1.5 text-[11.5px]"
              disabled={!canSubmit}
              onClick={() => createMutation.mutate()}
              data-testid="vector-mtls-submit-btn"
            >
              {createMutation.isPending ? (
                <LoadingIcon className="w-3 h-3" />
              ) : (
                <KeyRound className="w-3 h-3" strokeWidth={1.5} />
              )}
              {useCsr ? 'Sign CSR' : 'Generate certificate'}
            </Button>
          </div>
        )
      }
    >
      {issued ? (
        <VectorMtlsBundleCard bundle={issued} showVectorToml />
      ) : (
        <div className="space-y-3 text-[12px]">
          <div className="space-y-1">
            <label htmlFor="vmtls-name" className="block text-[11.5px] font-medium text-foreground">
              Sender name
            </label>
            <Input
              ref={nameRef}
              id="vmtls-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="edge-collector-us-east-1"
              className="h-7 font-mono text-[12px]"
              data-testid="vector-mtls-name-field"
            />
            <p className="text-[10.5px] text-muted-foreground">
              Lowercase letters, digits, dot, underscore, or hyphen (1–63 chars). Used as the certificate Common Name.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-2.5">
            <div className="space-y-1">
              <label htmlFor="vmtls-validity" className="block text-[11.5px] font-medium text-foreground">
                Validity
              </label>
              <Select value={validityDays} onValueChange={setValidityDays}>
                <SelectTrigger id="vmtls-validity" className="h-7 text-[12px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {VECTOR_MTLS_VALIDITY_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={String(opt.value)} className="text-[12px]">
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1">
              <label htmlFor="vmtls-source-slug" className="block text-[11.5px] font-medium text-foreground">
                Log source slug (optional)
              </label>
              <Input
                id="vmtls-source-slug"
                value={sourceSlug}
                onChange={(e) => setSourceSlug(e.target.value)}
                placeholder="firewall_edge"
                className="h-7 font-mono text-[12px]"
              />
            </div>
          </div>

          <div className="space-y-1">
            <label htmlFor="vmtls-desc" className="block text-[11.5px] font-medium text-foreground">
              Description (optional)
            </label>
            <Input
              id="vmtls-desc"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="DMZ Vector aggregator cluster"
              className="h-7 text-[12px]"
            />
          </div>

          <div className="rounded border border-border bg-background p-2.5 space-y-2">
            <label className="flex items-center gap-2 cursor-pointer text-[11.5px] font-medium text-foreground">
              <Checkbox
                checked={useCsr}
                onCheckedChange={(checked) => setUseCsr(Boolean(checked))}
                data-testid="vector-mtls-csr-toggle"
              />
              Sign existing CSR (keep private key on sender)
            </label>
            {useCsr ? (
              <div className="space-y-1">
                <textarea
                  aria-label="Certificate Signing Request (PEM)"
                  value={csrPem}
                  onChange={(e) => setCsrPem(e.target.value)}
                  rows={6}
                  placeholder={'-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----'}
                  className="w-full rounded border border-border bg-card p-2 font-mono text-[10.5px] leading-[1.45] text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
                  data-testid="vector-mtls-csr-textarea"
                />
                <p className="text-[10.5px] text-muted-foreground">
                  nano verifies the CSR signature and strictly enforces client-only leaf extensions (CA:FALSE, clientAuth).
                </p>
              </div>
            ) : (
              <p className="text-[10.5px] text-muted-foreground">
                nano generates a fresh ECDSA P-256 keypair, returns the private key once for download, and never persists it.
              </p>
            )}
          </div>

          {createMutation.isError && (
            <div className="rounded border border-destructive/40 bg-destructive/10 px-2.5 py-2 text-[11.5px] text-destructive">
              {errorMessage(createMutation.error)}
            </div>
          )}
        </div>
      )}
    </DetailSheet>
  );
}

function RenewCertDialog({
  cert,
  onClose,
}: {
  cert: VectorMtlsCertSummary | null;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [validityDays, setValidityDays] = useState<string>('365');
  const [useCsr, setUseCsr] = useState(false);
  const [csrPem, setCsrPem] = useState('');
  const [renewed, setRenewed] = useState<IssuedVectorMtlsCertResponse | null>(null);

  const renewMutation = useMutation({
    gcTime: 0,
    mutationFn: () => {
      if (!cert) throw new Error('No certificate selected');
      return api.vectorMtls.renew(cert.id, {
        validity_days: Number(validityDays) || 365,
        csr_pem: useCsr ? csrPem.trim() : undefined,
      });
    },
    onSuccess: (res) => {
      setRenewed(res);
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_CERTS_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_STATUS_QUERY_KEY });
      toast({
        title: `Renewed ${res.cert.name}`,
        description: 'Signed under the same sender CA for zero-downtime rollover.',
      });
    },
  });

  const handleOpenChange = (open: boolean) => {
    if (!open) {
      setRenewed(null);
      setValidityDays('365');
      setUseCsr(false);
      setCsrPem('');
      renewMutation.reset();
      onClose();
    }
  };

  return (
    <Dialog open={Boolean(cert)} onOpenChange={handleOpenChange}>
      <DialogContent className="sm:max-w-[540px]">
        <DialogHeader>
          <DialogTitle className="text-[14px]">
            {renewed ? `Renewed ${renewed.cert.name}` : `Renew ${cert?.name ?? ''}`}
          </DialogTitle>
          <DialogDescription className="text-[12px]">
            {renewed
              ? 'Deploy the renewed certificate to your sender. The previous leaf remains trusted until expiry — revoke instead if a key was compromised.'
              : 'Re-signs a new leaf certificate under the same per-sender CA anchor so rollout has zero downtime. Because the previous leaf stays trusted until expiry, revoke the certificate instead if a private key was compromised.'}
          </DialogDescription>
        </DialogHeader>

        {renewed ? (
          <VectorMtlsBundleCard bundle={renewed} showVectorToml isRenewal />
        ) : (
          <div className="space-y-3 text-[12px]">
            <div className="space-y-1">
              <label htmlFor="vmtls-renew-validity" className="block text-[11.5px] font-medium text-foreground">
                New validity
              </label>
              <Select value={validityDays} onValueChange={setValidityDays}>
                <SelectTrigger id="vmtls-renew-validity" className="h-7 text-[12px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {VECTOR_MTLS_VALIDITY_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={String(opt.value)} className="text-[12px]">
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="rounded border border-border bg-background p-2.5 space-y-2">
              <label className="flex items-center gap-2 cursor-pointer text-[11.5px] font-medium text-foreground">
                <Checkbox
                  checked={useCsr}
                  onCheckedChange={(checked) => setUseCsr(Boolean(checked))}
                />
                Sign existing CSR instead of generating a new keypair
              </label>
              {useCsr && (
                <textarea
                  aria-label="Certificate Signing Request (PEM)"
                  value={csrPem}
                  onChange={(e) => setCsrPem(e.target.value)}
                  rows={5}
                  placeholder={'-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----'}
                  className="w-full rounded border border-border bg-card p-2 font-mono text-[10.5px] leading-[1.45] text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
                />
              )}
            </div>

            {renewMutation.isError && (
              <div className="rounded border border-destructive/40 bg-destructive/10 px-2.5 py-2 text-[11.5px] text-destructive">
                {errorMessage(renewMutation.error)}
              </div>
            )}
          </div>
        )}

        <DialogFooter>
          {renewed ? (
            <Button type="button" size="sm" className="h-7 text-[11.5px]" onClick={() => handleOpenChange(false)}>
              Done
            </Button>
          ) : (
            <>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 text-[11.5px]"
                onClick={() => handleOpenChange(false)}
              >
                Cancel
              </Button>
              <Button
                type="button"
                size="sm"
                className="h-7 gap-1.5 text-[11.5px]"
                disabled={renewMutation.isPending || (useCsr && !csrPem.trim())}
                onClick={() => renewMutation.mutate()}
                data-testid="vector-mtls-confirm-renew-btn"
              >
                {renewMutation.isPending ? (
                  <LoadingIcon className="w-3 h-3" />
                ) : (
                  <RotateCw className="w-3 h-3" strokeWidth={1.5} />
                )}
                Renew certificate
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function VectorMtlsPanel() {
  const { hasPermission } = useAuth();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const canManage = hasPermission('settings:system');

  const [queryText, setQueryText] = useState('');
  const [showRevoked, setShowRevoked] = useState(true);
  const [generateOpen, setGenerateOpen] = useState(false);
  const [renewTarget, setRenewTarget] = useState<VectorMtlsCertSummary | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<VectorMtlsCertSummary | null>(null);

  const certsQuery = useQuery({
    queryKey: VECTOR_MTLS_CERTS_QUERY_KEY,
    queryFn: () => api.vectorMtls.list(),
  });

  const syncMutation = useMutation({
    mutationFn: () => api.vectorMtls.sync(),
    onSuccess: (rep) => {
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_CERTS_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_STATUS_QUERY_KEY });
      toast({
        title: 'Vector mTLS client CAs synced',
        description:
          rep.failed_nodes > 0
            ? `Synced ${rep.synced_nodes}/${rep.total_nodes} nodes (${rep.failed_nodes} failed).`
            : `Pushed ${rep.active_certs} active sender CA${rep.active_certs === 1 ? '' : 's'} to ${rep.synced_nodes} active node${rep.synced_nodes === 1 ? '' : 's'}.`,
      });
    },
    onError: (err) => {
      toast({
        title: 'Sync failed',
        description: errorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) => api.vectorMtls.revoke(id),
    onSuccess: (res) => {
      setRevokeTarget(null);
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_CERTS_QUERY_KEY });
      void queryClient.invalidateQueries({ queryKey: VECTOR_MTLS_STATUS_QUERY_KEY });
      toast({
        title: `Revoked ${res.cert.name}`,
        description:
          res.sync.synced_nodes > 0
            ? `Removed its CA from ${res.sync.synced_nodes}/${res.sync.total_nodes} ingest nodes immediately.`
            : 'Marked revoked in registry.',
      });
    },
    onError: (err) => {
      toast({
        title: 'Revoke failed',
        description: errorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const certs = useMemo(() => certsQuery.data?.certs ?? [], [certsQuery.data?.certs]);
  const filtered = useMemo(() => {
    const q = queryText.trim().toLowerCase();
    return certs.filter((c) => {
      if (!showRevoked && c.status === 'revoked') return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.description.toLowerCase().includes(q) ||
        (c.source_slug ?? '').toLowerCase().includes(q) ||
        c.serial_hex.toLowerCase().includes(q)
      );
    });
  }, [certs, queryText, showRevoked]);

  return (
    <div className="space-y-3" data-testid="vector-mtls-panel">
      <ListenerStatusBar
        status={certsQuery.data?.listener}
        loading={certsQuery.isLoading}
        canManage={canManage}
        onSync={() => syncMutation.mutate()}
        syncing={syncMutation.isPending}
        onOpenGenerate={() => setGenerateOpen(true)}
      />

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="relative w-full max-w-[280px]">
          <Search
            className="w-3.5 h-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
            strokeWidth={1.5}
          />
          <Input
            value={queryText}
            onChange={(e) => setQueryText(e.target.value)}
            placeholder="Filter senders or serials…"
            className="h-7 pl-8 text-[12px]"
          />
        </div>
        <div className="flex items-center gap-3 text-[11px] text-muted-foreground">
          {certsQuery.data && (
            <MetaRow
              className="font-mono text-[10.5px]"
              items={[
                `${certsQuery.data.active_count} active`,
                certsQuery.data.expiring_soon_count > 0 ? (
                  <span className="text-warning">{certsQuery.data.expiring_soon_count} expiring soon</span>
                ) : null,
                certsQuery.data.revoked_count > 0 ? `${certsQuery.data.revoked_count} revoked` : null,
              ]}
            />
          )}
          <label className="inline-flex items-center gap-1.5 cursor-pointer text-[11px]">
            <Checkbox
              checked={showRevoked}
              onCheckedChange={(checked) => setShowRevoked(Boolean(checked))}
            />
            Show revoked
          </label>
        </div>
      </div>

      {certsQuery.isLoading ? (
        <div className="rounded-md border border-border bg-card p-6 flex items-center justify-center gap-2 text-[12px] text-muted-foreground">
          <LoadingIcon className="w-3.5 h-3.5" /> Loading Vector mTLS certificates…
        </div>
      ) : certsQuery.isError ? (
        <div className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-[12px] text-destructive">
          Failed to load Vector mTLS certificates: {errorMessage(certsQuery.error)}
        </div>
      ) : filtered.length === 0 ? (
        <div className="rounded-md border border-border bg-card p-6 text-center space-y-2">
          <div className="text-[12.5px] font-medium text-foreground">
            {certs.length === 0
              ? 'No Vector native mTLS client certificates yet'
              : 'No certificates match your filter'}
          </div>
          <p className="text-[11.5px] text-muted-foreground max-w-[440px] mx-auto">
            {certs.length === 0
              ? 'Generate a client certificate or sign a CSR so remote Vector aggregators can push over port :6000 with mutual TLS.'
              : 'Clear the search filter or enable “Show revoked” to see all certificates.'}
          </p>
          {certs.length === 0 && canManage && (
            <Button
              type="button"
              size="sm"
              className="h-7 gap-1.5 text-[11.5px] mt-1"
              onClick={() => setGenerateOpen(true)}
            >
              <Plus className="w-3.5 h-3.5" strokeWidth={1.5} />
              Generate / Sign CSR
            </Button>
          )}
        </div>
      ) : (
        <div className="rounded-md border border-border bg-card overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="border-b border-border text-[11px] font-medium text-muted-foreground">
                <th className="py-1.5 px-3 font-medium">Sender</th>
                <th className="py-1.5 px-3 font-medium">Status</th>
                <th className="py-1.5 px-3 font-medium">Mode</th>
                <th className="py-1.5 px-3 font-medium">Serial</th>
                <th className="py-1.5 px-3 font-medium">Expires</th>
                <th className="py-1.5 px-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border text-[12px]">
              {filtered.map((cert) => (
                <tr key={cert.id} className="hover:bg-accent/30" data-testid={`vector-mtls-row-${cert.name}`}>
                  <td className="py-1.5 px-3">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-[11.5px] text-foreground">{cert.name}</span>
                      {cert.source_slug && (
                        <span className="font-mono text-[10px] px-1 rounded-sm border border-border text-muted-foreground">
                          {cert.source_slug}
                        </span>
                      )}
                    </div>
                    {cert.description && (
                      <div className="text-[11px] text-muted-foreground truncate max-w-[280px]">
                        {cert.description}
                      </div>
                    )}
                  </td>
                  <td className="py-1.5 px-3 whitespace-nowrap">
                    <CertStatusBadge cert={cert} />
                  </td>
                  <td className="py-1.5 px-3 whitespace-nowrap font-mono text-[10.5px] text-muted-foreground">
                    {cert.mode === 'csr' ? 'CSR' : 'Generated'}
                    {cert.renewed_count > 0 && (
                      <span className="ml-1.5 text-muted-foreground/80">({cert.renewed_count}× renewed)</span>
                    )}
                  </td>
                  <td
                    className="py-1.5 px-3 whitespace-nowrap font-mono text-[10.5px] text-muted-foreground"
                    title={`Serial: ${cert.serial_hex}\nSHA-256: ${cert.fingerprint_sha256}`}
                  >
                    {cert.serial_hex.slice(0, 16)}…
                  </td>
                  <td className="py-1.5 px-3 whitespace-nowrap">
                    <div className="font-mono text-[10.5px] text-foreground">
                      {formatShortDate(cert.expires_at)}
                    </div>
                    <div
                      className={cn(
                        'font-mono text-[10px]',
                        cert.status === 'revoked'
                          ? 'text-muted-foreground'
                          : cert.expired
                            ? 'text-destructive'
                            : cert.expiring_soon
                              ? 'text-warning'
                              : 'text-muted-foreground',
                      )}
                    >
                      {formatExpiryCountdown(cert)}
                    </div>
                  </td>
                  <td className="py-1.5 px-3 whitespace-nowrap text-right">
                    {canManage && cert.status === 'active' ? (
                      <div className="inline-flex items-center gap-1">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-6 px-2 gap-1 text-[11px]"
                          onClick={() => setRenewTarget(cert)}
                          data-testid={`vector-mtls-renew-${cert.name}`}
                        >
                          <RotateCw className="w-3 h-3" strokeWidth={1.5} />
                          Renew
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-6 px-2 gap-1 text-[11px] text-destructive hover:text-destructive"
                          onClick={() => setRevokeTarget(cert)}
                          data-testid={`vector-mtls-revoke-${cert.name}`}
                        >
                          <ShieldOff className="w-3 h-3" strokeWidth={1.5} />
                          Revoke
                        </Button>
                      </div>
                    ) : (
                      <span className="font-mono text-[10px] text-muted-foreground">—</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <GenerateCertSheet open={generateOpen} onOpenChange={setGenerateOpen} />
      <RenewCertDialog cert={renewTarget} onClose={() => setRenewTarget(null)} />
      <ConfirmDialog
        open={Boolean(revokeTarget)}
        onOpenChange={(open) => {
          if (!open) setRevokeTarget(null);
        }}
        title={`Revoke ${revokeTarget?.name ?? 'certificate'}?`}
        description={
          revokeTarget
            ? `Revoking removes ${revokeTarget.name}’s dedicated client CA from all ingest nodes immediately and drains its active connections. Other senders are unaffected.`
            : ''
        }
        confirmLabel="Revoke certificate"
        variant="danger"
        loading={revokeMutation.isPending}
        onConfirm={() => {
          if (revokeTarget) revokeMutation.mutate(revokeTarget.id);
        }}
      />
    </div>
  );
}
