// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useState } from 'react';
import { FormSheet } from '@/components/ui/detail-sheet';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import { AlertTriangle, Eye, EyeOff, Lock } from 'lucide-react';
import type {
  MarketplaceCatalogEntry,
  CredentialFieldDef,
  InstallRequest,
} from '@/lib/api/marketplace';
import {
  bulkFeedSupportsIpGeoReplacement,
  getBulkFeedSpec,
} from '@/lib/api/marketplace';
import { executionBackendLabel, humanizeEnum } from '@/lib/marketplace-labels';
import { VaultConnectionSelect } from '@/components/credentials/VaultConnectionSelect';

interface InstallDialogProps {
  entry: MarketplaceCatalogEntry | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onInstall: (slug: string, request?: InstallRequest) => Promise<void>;
}

export function InstallDialog({ entry, open, onOpenChange, onInstall }: InstallDialogProps) {
  const isBulkFeed = entry?.execution_backend === 'bulk_feed';
  const bulkFeedSpec = entry ? getBulkFeedSpec(entry) : null;
  const supportsIpGeoReplace = entry ? bulkFeedSupportsIpGeoReplacement(entry) : false;

  const [credentials, setCredentials] = useState<Record<string, string>>({});
  const [connectionId, setConnectionId] = useState<string | undefined>(undefined);
  // P2-27: Always default ip_geo replacement OFF so installing a pack never
  // silently replaces IPinfo Lite fleet-wide without explicit operator opt-in.
  const [replaceIpGeo, setReplaceIpGeo] = useState<boolean>(false);
  const [installing, setInstalling] = useState(false);
  const [showSecrets, setShowSecrets] = useState<Record<string, boolean>>({});

  useEffect(() => {
    if (!open) return;
    setCredentials({});
    setConnectionId(undefined);
    setReplaceIpGeo(false);
    setShowSecrets({});
  }, [entry?.slug, open]);

  if (!entry) return null;

  const credentialFields: CredentialFieldDef[] = entry.credential_fields || [];
  const needsCredentials = entry.requires_credential !== 'none' && credentialFields.length > 0;

  const hasNonEmptyCredentials = Object.values(credentials).some((v) => v.trim().length > 0);

  const handleInstall = async () => {
    setInstalling(true);
    try {
      const request: InstallRequest = {};
      if (needsCredentials && hasNonEmptyCredentials) {
        request.credentials = credentials;
      }
      if (isBulkFeed) {
        if (connectionId) {
          request.connection_id = connectionId;
        }
        if (supportsIpGeoReplace) {
          request.replaces_slot = replaceIpGeo ? 'ip_geo' : '';
        }
      }
      const hasBody = Object.keys(request).length > 0;
      await onInstall(entry.slug, hasBody ? request : undefined);
      onOpenChange(false);
      setCredentials({});
      setConnectionId(undefined);
    } finally {
      setInstalling(false);
    }
  };

  const canInstall = () => {
    if (entry.requires_credential === 'required') {
      if (isBulkFeed && connectionId) return true;
      return credentialFields
        .filter((f) => f.required)
        .every((f) => credentials[f.name]?.trim());
    }
    return true;
  };

  const backendLabel = executionBackendLabel(entry.execution_backend);

  return (
    <FormSheet
      open={open}
      onOpenChange={onOpenChange}
      size="md"
      breadcrumb={['Marketplace', 'Install']}
      title={entry.name}
      metaFont="sans"
      meta={
        <>
          <span>{humanizeEnum(entry.category)}</span>
          <span data-testid="install-backend-badge">{backendLabel}</span>
          {entry.author && <span className="font-mono">{entry.author}</span>}
        </>
      }
      description={entry.description}
      submitLabel="Install"
      pending={installing}
      submitDisabled={!canInstall()}
      onSubmit={() => {
        void handleInstall();
      }}
    >
      <div className="space-y-4">
        {/* Declarative BulkFeed options: saved vault connection + optional ip_geo slot replacement */}
        {isBulkFeed && (
          <div className="space-y-3">
            <VaultConnectionSelect
              label="Connection (optional)"
              value={connectionId}
              onChange={setConnectionId}
              noneLabel="None: enter feed credentials below (or public feed)"
              testId="bulk-feed-install-connection-select"
              helpText={
                connectionId
                  ? 'Vault connection credentials satisfy feed authentication; inline fields below are optional.'
                  : 'Bind a saved HTTP/SaaS vault credential to reuse and rotate keys centrally.'
              }
            />

            {bulkFeedSpec?.slot && (
              <div className="flex items-center gap-3 text-[11px] text-muted-foreground">
                <span>Slot <span className="font-mono text-foreground">{bulkFeedSpec.slot}</span></span>
                {bulkFeedSpec.schedule && (
                  <span>Schedule <span className="font-mono text-foreground">{bulkFeedSpec.schedule}</span></span>
                )}
              </div>
            )}

            {supportsIpGeoReplace && (
              <div className="space-y-2">
                <div
                  data-testid="bulk-feed-replaces-slot-row"
                  className="flex items-start gap-4"
                >
                  <div className="min-w-0 space-y-0.5">
                    <Label
                      htmlFor="install-replace-ip-geo"
                      className="text-[12px] font-medium text-foreground cursor-pointer"
                    >
                      Replace default IP geolocation (IPinfo Lite)
                    </Label>
                    <p className="text-[11px] text-muted-foreground leading-snug">
                      Opt in to route the <code className="font-mono text-[11px]">ip_geo</code> enrichment slot to
                      this feed (<code className="font-mono text-[11px]">replaces_slot: &quot;ip_geo&quot;</code>).
                      Off by default; IPinfo Lite remains active until enabled.
                    </p>
                  </div>
                  <Switch
                    id="install-replace-ip-geo"
                    data-testid="bulk-feed-replaces-slot-toggle"
                    checked={replaceIpGeo}
                    onCheckedChange={setReplaceIpGeo}
                  />
                </div>
                {replaceIpGeo && (
                  <div
                    data-testid="bulk-feed-install-ip-geo-warning"
                    className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning/10 px-2.5 py-2 text-[11px] text-warning"
                  >
                    <AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0" strokeWidth={1.75} />
                    <span>
                      Enabling this replaces the default <strong>IPinfo Lite</strong> IP geolocation provider
                      fleet-wide once synced. Disabling this option or uninstalling reverts geolocation to IPinfo Lite.
                    </span>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {needsCredentials && (
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
              <Lock className="w-3.5 h-3.5" strokeWidth={1.75} />
              <span>
                {entry.requires_credential === 'required'
                  ? isBulkFeed && connectionId
                    ? 'Inline credentials (optional, vault connection selected)'
                    : 'Credentials required'
                  : 'Credentials optional'}
              </span>
            </div>
            {credentialFields.map((field) => (
              <div key={field.name} className="space-y-1">
                <Label htmlFor={field.name} className="text-[11px] font-medium text-muted-foreground">
                  {field.label}
                  {field.required && !(isBulkFeed && connectionId) && (
                    <span className="text-destructive ml-1">*</span>
                  )}
                </Label>
                <div className="relative">
                  <Input
                    id={field.name}
                    type={field.field_type === 'secret' && !showSecrets[field.name] ? 'password' : 'text'}
                    placeholder={field.help || `Enter ${field.label}`}
                    value={credentials[field.name] || ''}
                    onChange={(e) => setCredentials((prev) => ({ ...prev, [field.name]: e.target.value }))}
                    className="h-8 font-mono text-[12px]"
                  />
                  {field.field_type === 'secret' && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      className="absolute right-1 top-1/2 -translate-y-1/2 h-7 w-7"
                      onClick={() => setShowSecrets((prev) => ({ ...prev, [field.name]: !prev[field.name] }))}
                    >
                      {showSecrets[field.name] ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </Button>
                  )}
                </div>
                {field.help && <p className="text-[11px] text-muted-foreground">{field.help}</p>}
              </div>
            ))}
          </div>
        )}

        {entry.allowed_domains.length > 0 && (
          <div className="text-[11px] text-muted-foreground">
            Network access:{' '}
            <span className="font-mono">{entry.allowed_domains.join(', ')}</span>
          </div>
        )}
      </div>
    </FormSheet>
  );
}
