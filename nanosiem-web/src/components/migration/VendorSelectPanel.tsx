// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Download,
  Eye,
  EyeOff,
  FileCode,
  KeyRound,
  Lock,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import {
  ALLOWED_DATADOG_SITES,
  ALLOWED_SUMO_REGIONS,
  isSelfManagedVendor,
  type PullCredentials,
  type PullMigrationRulesRequest,
  type VendorCatalogEntry,
  type VendorKind,
  type VendorPullOptions,
} from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { cn } from '@/lib/utils';

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MiB (matches backend MAX_PASTE_BYTES)

type UiPullMode = 'api' | 'paste';

interface DynamicFieldDef {
  id: string;
  target: 'endpointUrl' | 'credentials' | 'options';
  fieldKey: string;
  label: string;
  required: boolean;
  secret?: boolean;
  kind?: 'text' | 'url' | 'select';
  selectOptions?: readonly string[];
  placeholder?: string;
  help?: string;
}

const AUTH_MODE_LABELS: Readonly<Record<string, string>> = {
  bearer_token: 'Bearer token',
  splunk_session_key: 'Splunk session key',
  basic: 'Username + password',
  azure_bearer_token: 'Azure Bearer token',
  azure_client_credentials: 'Azure OAuth2 client credentials',
  gcp_oauth2_bearer: 'GCP OAuth2 Bearer token',
  api_key: 'Elastic API Key',
  wazuh_jwt: 'Wazuh JWT token',
  basic_to_jwt: 'Wazuh API user + password (auto JWT)',
  dd_api_and_app_key: 'Datadog API + Application Key',
  basic_access_key: 'Sumo Access ID + Access Key',
  sec_token: 'QRadar SEC token',
};

function fieldsForVendor(vendor: VendorKind, authMode: string): DynamicFieldDef[] {
  const fields: DynamicFieldDef[] = [];

  switch (vendor) {
    case 'splunk':
      fields.push({
        id: 'endpointUrl',
        target: 'endpointUrl',
        fieldKey: 'endpointUrl',
        label: 'Management URL',
        required: true,
        kind: 'url',
        placeholder: 'https://splunk.corp:8089',
      });
      if (authMode === 'basic') {
        fields.push(
          { id: 'username', target: 'credentials', fieldKey: 'username', label: 'Username', required: true },
          { id: 'password', target: 'credentials', fieldKey: 'password', label: 'Password', required: true, secret: true },
        );
      } else {
        fields.push({
          id: 'token',
          target: 'credentials',
          fieldKey: 'token',
          label: authMode === 'splunk_session_key' ? 'Splunk Session Key' : 'Read-only Bearer Token',
          required: true,
          secret: true,
        });
      }
      fields.push({
        id: 'app',
        target: 'options',
        fieldKey: 'app',
        label: 'App namespace (optional)',
        required: false,
        placeholder: 'SplunkEnterpriseSecuritySuite',
      });
      break;

    case 'sentinel':
      fields.push(
        { id: 'subscriptionId', target: 'options', fieldKey: 'subscriptionId', label: 'Azure Subscription ID', required: true },
        { id: 'resourceGroup', target: 'options', fieldKey: 'resourceGroup', label: 'Resource Group', required: true },
        { id: 'workspaceName', target: 'options', fieldKey: 'workspaceName', label: 'Workspace Name', required: true },
      );
      if (authMode === 'azure_client_credentials') {
        fields.push(
          { id: 'tenantId', target: 'credentials', fieldKey: 'tenantId', label: 'Azure Tenant ID', required: true },
          { id: 'clientId', target: 'credentials', fieldKey: 'clientId', label: 'Client ID', required: true },
          { id: 'clientSecret', target: 'credentials', fieldKey: 'clientSecret', label: 'Client Secret', required: true, secret: true },
        );
      } else {
        fields.push({
          id: 'token',
          target: 'credentials',
          fieldKey: 'token',
          label: 'Azure ARM Bearer Token',
          required: true,
          secret: true,
        });
      }
      break;

    case 'chronicle':
      fields.push(
        { id: 'projectId', target: 'options', fieldKey: 'projectId', label: 'GCP Project ID / Number', required: true },
        { id: 'location', target: 'options', fieldKey: 'location', label: 'GCP Location', required: true, placeholder: 'us or europe-west1' },
        { id: 'instanceId', target: 'options', fieldKey: 'instanceId', label: 'SecOps Instance ID', required: true },
        { id: 'token', target: 'credentials', fieldKey: 'token', label: 'GCP OAuth2 Bearer Token', required: true, secret: true },
      );
      break;

    case 'elastic':
      fields.push({
        id: 'endpointUrl',
        target: 'endpointUrl',
        fieldKey: 'endpointUrl',
        label: 'Kibana URL',
        required: true,
        kind: 'url',
        placeholder: 'https://kibana.corp:5601',
      });
      if (authMode === 'basic') {
        fields.push(
          { id: 'username', target: 'credentials', fieldKey: 'username', label: 'Username', required: true },
          { id: 'password', target: 'credentials', fieldKey: 'password', label: 'Password', required: true, secret: true },
        );
      } else {
        fields.push({
          id: 'apiKey',
          target: 'credentials',
          fieldKey: 'apiKey',
          label: 'Read-only Elastic API Key',
          required: true,
          secret: true,
        });
      }
      fields.push({
        id: 'spaceId',
        target: 'options',
        fieldKey: 'spaceId',
        label: 'Kibana Space ID (optional)',
        required: false,
        placeholder: 'default',
      });
      break;

    case 'wazuh':
      fields.push({
        id: 'endpointUrl',
        target: 'endpointUrl',
        fieldKey: 'endpointUrl',
        label: 'Wazuh Manager API URL',
        required: true,
        kind: 'url',
        placeholder: 'https://wazuh.corp:55000',
      });
      if (authMode === 'basic_to_jwt') {
        fields.push(
          { id: 'username', target: 'credentials', fieldKey: 'username', label: 'API Username', required: true },
          { id: 'password', target: 'credentials', fieldKey: 'password', label: 'API Password', required: true, secret: true },
        );
      } else {
        fields.push({
          id: 'token',
          target: 'credentials',
          fieldKey: 'token',
          label: 'Wazuh JWT Token',
          required: true,
          secret: true,
        });
      }
      break;

    case 'datadog':
      fields.push(
        {
          id: 'datadogSite',
          target: 'options',
          fieldKey: 'datadogSite',
          label: 'Datadog Site',
          required: true,
          kind: 'select',
          selectOptions: ALLOWED_DATADOG_SITES,
        },
        { id: 'apiKey', target: 'credentials', fieldKey: 'apiKey', label: 'DD-API-KEY', required: true, secret: true },
        { id: 'appKey', target: 'credentials', fieldKey: 'appKey', label: 'DD-APPLICATION-KEY', required: true, secret: true },
      );
      break;

    case 'sumo_logic':
      fields.push(
        {
          id: 'sumoRegion',
          target: 'options',
          fieldKey: 'sumoRegion',
          label: 'Sumo Logic Region',
          required: true,
          kind: 'select',
          selectOptions: ALLOWED_SUMO_REGIONS,
        },
        { id: 'username', target: 'credentials', fieldKey: 'username', label: 'Access ID', required: true },
        { id: 'password', target: 'credentials', fieldKey: 'password', label: 'Access Key', required: true, secret: true },
      );
      break;

    case 'qradar':
      fields.push(
        {
          id: 'endpointUrl',
          target: 'endpointUrl',
          fieldKey: 'endpointUrl',
          label: 'QRadar Console URL',
          required: true,
          kind: 'url',
          placeholder: 'https://qradar.corp',
        },
        { id: 'secToken', target: 'credentials', fieldKey: 'secToken', label: 'SEC Authorized Service Token', required: true, secret: true },
        {
          id: 'apiVersion',
          target: 'options',
          fieldKey: 'apiVersion',
          label: 'API Version header (optional)',
          required: false,
          placeholder: '20.0',
        },
      );
      break;

    case 'sigma':
      break;
  }

  return fields;
}

export interface VendorSelectPanelProps {
  vendors: readonly VendorCatalogEntry[];
  selectedVendorId: VendorKind | null;
  onSelectVendor: (vendor: VendorKind) => void;
  onPull: (request: PullMigrationRulesRequest) => void;
  pulling: boolean;
  canPull: boolean;
  error?: string | null;
  /** True on hosted enclaves where self-signed TLS bypass and RFC 1918 pulls are disabled. */
  hostedEnclave?: boolean;
  /** Whether server policy permits opt-in `allowInsecureTls` for self-managed vendors. */
  allowInsecureTlsPermitted?: boolean;
  /** Whether server policy permits RFC 1918 private-network pulls for self-managed vendors. */
  privateNetworksPermitted?: boolean;
}

export function VendorSelectPanel({
  vendors,
  selectedVendorId,
  onSelectVendor,
  onPull,
  pulling,
  canPull,
  error,
  hostedEnclave = false,
  allowInsecureTlsPermitted = !hostedEnclave,
  privateNetworksPermitted = !hostedEnclave,
}: VendorSelectPanelProps) {
  const selectedVendor =
    vendors.find((v) => v.vendor === selectedVendorId) ?? vendors[0] ?? null;
  const selfManagedSelected = Boolean(selectedVendor && isSelfManagedVendor(selectedVendor.vendor));
  const canAllowInsecureTls = allowInsecureTlsPermitted && !hostedEnclave;

  // Ephemeral in-memory form state ONLY — never written to localStorage / sessionStorage.
  const [mode, setMode] = useState<UiPullMode>('api');
  const [authMode, setAuthMode] = useState<string>('');
  const [values, setValues] = useState<Record<string, string>>({});
  const [correlationOnly, setCorrelationOnly] = useState(false);
  const [tlsSectionOpen, setTlsSectionOpen] = useState(false);
  const [caPem, setCaPem] = useState('');
  const [allowInsecureTls, setAllowInsecureTls] = useState(false);
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, boolean>>({});
  const [rawContent, setRawContent] = useState('');
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const authModesKey = selectedVendor?.authModes.join(',') ?? '';

  // Reset ephemeral credentials and TLS overrides whenever vendor changes.
  useEffect(() => {
    setValues({});
    setCorrelationOnly(false);
    setTlsSectionOpen(false);
    setCaPem('');
    setAllowInsecureTls(false);
    setRevealedSecrets({});
    setRawContent('');
    setUploadedFileName(null);
    setFileError(null);
    if (!selectedVendor) return;
    setMode(selectedVendor.supportsApiPull ? 'api' : 'paste');
    setAuthMode(selectedVendor.authModes[0] ?? '');
    if (selectedVendor.vendor === 'datadog') {
      setValues({ datadogSite: ALLOWED_DATADOG_SITES[0] });
    } else if (selectedVendor.vendor === 'sumo_logic') {
      setValues({ sumoRegion: ALLOWED_SUMO_REGIONS[0] });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedVendor?.vendor, selectedVendor?.supportsApiPull, authModesKey]);

  // Auto-open the on-prem TLS & Network disclosure when a TLS or private-network error occurs.
  useEffect(() => {
    if (
      selfManagedSelected &&
      error &&
      /tls|certificate|ca pem|self-signed|rfc 1918|private/i.test(error)
    ) {
      setTlsSectionOpen(true);
    }
  }, [error, selfManagedSelected]);

  // Clear ephemeral credentials and custom CA PEM on unmount.
  useEffect(() => {
    return () => {
      setValues({});
      setCaPem('');
      setAllowInsecureTls(false);
    };
  }, []);

  const dynamicFields = useMemo(
    () => (selectedVendor ? fieldsForVendor(selectedVendor.vendor, authMode) : []),
    [selectedVendor, authMode],
  );

  const handleFileChange = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      setFileError('Export file exceeds 5 MiB limit.');
      return;
    }
    setFileError(null);
    try {
      const text = await file.text();
      setUploadedFileName(file.name);
      setRawContent(text);
    } catch {
      setFileError('Could not read the selected file.');
    }
  };

  const canSubmitApi = useMemo(() => {
    if (!selectedVendor || !selectedVendor.supportsApiPull) return false;
    return dynamicFields.every((field) => {
      if (!field.required) return true;
      return Boolean((values[field.id] ?? '').trim());
    });
  }, [selectedVendor, dynamicFields, values]);

  const canSubmitPaste = Boolean(selectedVendor && rawContent.trim().length > 0);

  const handleSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!selectedVendor || pulling || !canPull) return;

    if (mode === 'api' && selectedVendor.supportsApiPull) {
      if (!canSubmitApi) return;
      let endpointUrl: string | undefined;
      const credentials: PullCredentials = {};
      const options: VendorPullOptions = {};

      for (const field of dynamicFields) {
        const val = (values[field.id] ?? '').trim();
        if (!val) continue;
        if (field.target === 'endpointUrl') {
          endpointUrl = val;
        } else if (field.target === 'credentials') {
          (credentials as Record<string, string>)[field.fieldKey] = val;
        } else if (field.target === 'options') {
          (options as Record<string, string>)[field.fieldKey] = val;
        }
      }
      if (selectedVendor.vendor === 'splunk') {
        if (authMode === 'splunk_session_key') {
          credentials.tokenScheme = 'splunk';
        } else if (authMode === 'bearer_token') {
          credentials.tokenScheme = 'bearer';
        }
        if (correlationOnly) {
          options.correlationOnly = true;
        }
      }

      const trimmedCaPem = selfManagedSelected ? caPem.trim() : '';
      const effectiveInsecureTls =
        selfManagedSelected && canAllowInsecureTls && allowInsecureTls;

      onPull({
        vendor: selectedVendor.vendor,
        mode: 'api_pull',
        ...(endpointUrl ? { endpointUrl } : {}),
        credentials,
        options,
        ...(trimmedCaPem ? { caPem: trimmedCaPem } : {}),
        ...(effectiveInsecureTls ? { allowInsecureTls: true } : {}),
      });
    } else {
      if (!canSubmitPaste) return;
      onPull({
        vendor: selectedVendor.vendor,
        mode: uploadedFileName ? 'file_upload' : 'manual_paste',
        format: selectedVendor.defaultFormat,
        content: rawContent,
      });
    }
  };

  return (
    <div className="space-y-4" data-testid="vendor-select-panel">
      {/* Step 1: Vendor Card Grid */}
      <section aria-labelledby="migration-vendor-grid-heading" className="space-y-2">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div>
            <h2 id="migration-vendor-grid-heading" className="text-[13px] font-semibold text-foreground">
              1. Select prior SIEM vendor
            </h2>
            <p className="text-[11.5px] text-muted-foreground">
              Pull existing detection rules read-only over API or paste an exported rule bundle.
            </p>
          </div>
          <span
            data-testid="readonly-scope-badge"
            className="inline-flex items-center gap-1.5 text-[11px] text-success"
          >
            <ShieldCheck className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
            Read-only: pulls rules only, never logs
          </span>
        </div>

        <div
          className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2"
          role="radiogroup"
          aria-label="Prior SIEM vendor"
        >
          {vendors.map((vendor) => {
            const active = selectedVendor?.vendor === vendor.vendor;
            return (
              <button
                key={vendor.vendor}
                type="button"
                role="radio"
                aria-checked={active}
                data-testid={`vendor-card-${vendor.vendor}`}
                onClick={() => onSelectVendor(vendor.vendor)}
                className={cn(
                  'text-left rounded-md border p-3 transition-colors bg-card focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring',
                  active
                    ? 'border-primary bg-primary/[0.04]'
                    : 'border-border hover:border-foreground/30 hover:bg-muted/20',
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12.5px] font-medium text-foreground truncate">
                    {vendor.displayName}
                  </span>
                  <span className="font-mono text-[10px] border border-border rounded-sm px-1.5 py-0.5 bg-muted/40 text-muted-foreground shrink-0">
                    {vendor.ruleLanguages[0] ?? vendor.defaultFormat}
                  </span>
                </div>
                <div className="mt-2 flex items-center gap-1.5 flex-wrap font-mono text-[10px] text-muted-foreground">
                  {vendor.supportsApiPull && (
                    <span className="inline-flex items-center gap-1 border border-border rounded-sm px-1.5 py-px">
                      <KeyRound className="w-2.5 h-2.5" strokeWidth={1.5} aria-hidden="true" />
                      API pull
                    </span>
                  )}
                  <span className="inline-flex items-center gap-1 border border-border rounded-sm px-1.5 py-px">
                    <FileCode className="w-2.5 h-2.5" strokeWidth={1.5} aria-hidden="true" />
                    Paste / upload
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Selected Vendor Connection / Paste Card */}
      {selectedVendor && (
        <section
          aria-labelledby="migration-connect-heading"
          className="border border-border rounded-md bg-card"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-2.5">
            <div className="flex items-center gap-2 min-w-0 flex-wrap">
              <h3 id="migration-connect-heading" className="text-[12.5px] font-semibold text-foreground truncate">
                {selectedVendor.displayName}
              </h3>
              {selectedVendor.ruleLanguages.slice(0, 3).map((lang) => (
                <span
                  key={lang}
                  className="font-mono text-[10.5px] text-muted-foreground border border-border rounded-sm px-1.5 py-px bg-muted/30"
                >
                  {lang}
                </span>
              ))}
            </div>

            <div className="flex items-center gap-1.5" role="group" aria-label="Import source mode">
              {selectedVendor.supportsApiPull && (
                <Button
                  type="button"
                  size="sm"
                  variant={mode === 'api' ? 'secondary' : 'ghost'}
                  className="h-7 px-2.5 text-[11.5px]"
                  onClick={() => setMode('api')}
                  data-testid="mode-api-btn"
                >
                  <KeyRound className="w-3 h-3" strokeWidth={1.5} />
                  Connect via API Token
                </Button>
              )}
              <Button
                type="button"
                size="sm"
                variant={mode === 'paste' ? 'secondary' : 'ghost'}
                className="h-7 px-2.5 text-[11.5px]"
                onClick={() => setMode('paste')}
                data-testid="mode-paste-btn"
              >
                <Upload className="w-3 h-3" strokeWidth={1.5} />
                Paste / Upload Export
              </Button>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="p-4 space-y-4">
            {/* Read-only scope notice */}
            <div className="rounded-sm border border-border bg-muted/25 px-3 py-2 text-[11.5px] space-y-1">
              <div className="flex items-start gap-2">
                <Lock className="w-3.5 h-3.5 text-success shrink-0 mt-0.5" strokeWidth={1.5} aria-hidden="true" />
                <div className="space-y-0.5 min-w-0">
                  <div className="font-medium text-foreground">
                    Read-only rule metadata scope
                  </div>
                  <p className="text-muted-foreground">{selectedVendor.docsNotes}</p>
                  {selectedVendor.readOnlyEndpoint && (
                    <code className="block font-mono text-[10.5px] text-muted-foreground break-all pt-0.5">
                      {selectedVendor.readOnlyEndpoint}
                    </code>
                  )}
                </div>
              </div>
            </div>

            {mode === 'api' && selectedVendor.supportsApiPull ? (
              <div className="space-y-3" data-testid="vendor-api-form">
                {selectedVendor.authModes.length > 1 && (
                  <div className="flex items-center gap-2 flex-wrap">
                    <Label htmlFor="migration-auth-mode" className="text-[11px] font-medium text-muted-foreground">
                      Auth mode
                    </Label>
                    <Select
                      value={authMode}
                      onValueChange={(next) => {
                        setAuthMode(next);
                        setValues((prev) => {
                          // Clear secrets when switching auth mode; keep endpoint/scoping.
                          const kept: Record<string, string> = {};
                          for (const k of ['endpointUrl', 'app', 'subscriptionId', 'resourceGroup', 'workspaceName', 'spaceId', 'datadogSite', 'sumoRegion', 'apiVersion']) {
                            if (prev[k]) kept[k] = prev[k];
                          }
                          return kept;
                        });
                      }}
                    >
                      <SelectTrigger id="migration-auth-mode" className="h-7 w-64 px-2.5 text-[11.5px]">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {selectedVendor.authModes.map((am) => (
                          <SelectItem key={am} value={am}>
                            {AUTH_MODE_LABELS[am] ?? am}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {dynamicFields.map((field) => {
                    const secret = Boolean(field.secret);
                    const revealed = Boolean(revealedSecrets[field.id]);
                    const inputId = `migration-auth-${selectedVendor.vendor}-${field.id}`;

                    return (
                      <div key={field.id} className="space-y-1">
                        <Label
                          htmlFor={inputId}
                          className="text-[11.5px] font-normal text-muted-foreground flex items-center gap-1"
                        >
                          <span>{field.label}</span>
                          {field.required && (
                            <span className="text-destructive" aria-hidden="true">*</span>
                          )}
                        </Label>

                        {field.kind === 'select' && field.selectOptions ? (
                          <Select
                            value={values[field.id] ?? field.selectOptions[0]}
                            onValueChange={(val) =>
                              setValues((prev) => ({ ...prev, [field.id]: val }))
                            }
                          >
                            <SelectTrigger id={inputId} className="h-8 font-mono text-[11.5px]">
                              <SelectValue />
                            </SelectTrigger>
                            <SelectContent>
                              {field.selectOptions.map((opt) => (
                                <SelectItem key={opt} value={opt} className="font-mono text-[11.5px]">
                                  {opt}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        ) : (
                          <div className="relative flex items-center">
                            <Input
                              id={inputId}
                              name={field.fieldKey}
                              type={
                                secret
                                  ? revealed
                                    ? 'text'
                                    : 'password'
                                  : field.kind === 'url'
                                    ? 'url'
                                    : 'text'
                              }
                              required={field.required}
                              autoComplete="off"
                              spellCheck={false}
                              placeholder={field.placeholder}
                              value={values[field.id] ?? ''}
                              onChange={(e) =>
                                setValues((prev) => ({ ...prev, [field.id]: e.target.value }))
                              }
                              className={cn('h-8 font-mono text-[11.5px]', secret && 'pr-8')}
                            />
                            {secret && (
                              <button
                                type="button"
                                aria-label={revealed ? `Hide ${field.label}` : `Show ${field.label}`}
                                onClick={() =>
                                  setRevealedSecrets((prev) => ({
                                    ...prev,
                                    [field.id]: !prev[field.id],
                                  }))
                                }
                                className="absolute right-2 text-muted-foreground hover:text-foreground"
                              >
                                {revealed ? (
                                  <EyeOff className="w-3.5 h-3.5" strokeWidth={1.5} />
                                ) : (
                                  <Eye className="w-3.5 h-3.5" strokeWidth={1.5} />
                                )}
                              </button>
                            )}
                          </div>
                        )}
                        {field.help && (
                          <p className="text-[10.5px] text-muted-foreground">{field.help}</p>
                        )}
                      </div>
                    );
                  })}
                </div>

                {selectedVendor.vendor === 'splunk' && (
                  <label className="inline-flex items-center gap-2 text-[11.5px] text-muted-foreground cursor-pointer">
                    <Checkbox
                      checked={correlationOnly}
                      onCheckedChange={(v) => setCorrelationOnly(v === true)}
                    />
                    <span>Pull Splunk ES correlation searches only (notable actions / SA-* / DA-*)</span>
                  </label>
                )}

                {selfManagedSelected && (
                  <div
                    className="border border-border rounded-sm bg-background"
                    data-testid="migration-tls-network-section"
                  >
                    <button
                      type="button"
                      aria-expanded={tlsSectionOpen}
                      aria-controls="migration-tls-network-panel"
                      data-testid="migration-tls-network-toggle"
                      onClick={() => setTlsSectionOpen((prev) => !prev)}
                      className="w-full flex items-center gap-2 px-3 py-2 text-left hover:bg-muted/25 transition-colors"
                    >
                      {tlsSectionOpen ? (
                        <ChevronDown className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} aria-hidden="true" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5 text-muted-foreground shrink-0" strokeWidth={1.5} aria-hidden="true" />
                      )}
                      <span className="text-[11.5px] font-medium text-foreground">
                        TLS &amp; Network (on-prem)
                      </span>
                      <span className="flex-1" />
                      <span className="font-mono text-[10.5px] text-muted-foreground">
                        {caPem.trim()
                          ? 'custom CA set'
                          : allowInsecureTls && canAllowInsecureTls
                            ? 'self-signed TLS enabled'
                            : hostedEnclave
                              ? 'public HTTPS · strict TLS'
                              : privateNetworksPermitted
                                ? 'RFC 1918 enabled · HTTPS'
                                : 'public HTTPS only'}
                      </span>
                    </button>

                    {tlsSectionOpen && (
                      <div
                        id="migration-tls-network-panel"
                        data-testid="migration-tls-network-panel"
                        className="border-t border-border px-3 py-3 space-y-3"
                      >
                        <p className="font-mono text-[10.5px] text-muted-foreground">
                          {hostedEnclave
                            ? 'Hosted enclave: public HTTPS with valid TLS verification required. RFC 1918 private networks and self-signed TLS bypass are disabled.'
                            : privateNetworksPermitted
                              ? 'Self-hosted: RFC 1918 private networks permitted for on-prem SIEMs. HTTPS required; loopback, link-local, and cloud metadata remain blocked.'
                              : 'Private RFC 1918 pulls are disabled by server policy (NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS=false).'}
                        </p>

                        <div className="space-y-1">
                          <Label
                            htmlFor="migration-tls-ca-pem"
                            className="text-[11.5px] font-normal text-muted-foreground"
                          >
                            Custom CA Certificate (PEM, optional)
                          </Label>
                          <Textarea
                            id="migration-tls-ca-pem"
                            name="caPem"
                            rows={4}
                            autoComplete="off"
                            spellCheck={false}
                            aria-describedby="migration-tls-ca-pem-help"
                            data-testid="migration-ca-pem-input"
                            placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
                            value={caPem}
                            onChange={(e) => setCaPem(e.target.value)}
                            className="font-mono text-[11px] leading-snug"
                          />
                          <p
                            id="migration-tls-ca-pem-help"
                            className="font-mono text-[10.5px] text-muted-foreground"
                          >
                            Paste one or more X.509 CA certificates (≤ 64 KiB) to verify an internal corporate CA without disabling TLS validation. Ephemeral; never logged or stored.
                          </p>
                        </div>

                        {canAllowInsecureTls ? (
                          <div className="space-y-1">
                            <label className="inline-flex items-center gap-2 text-[11.5px] text-foreground cursor-pointer">
                              <Checkbox
                                checked={allowInsecureTls}
                                onCheckedChange={(v) => setAllowInsecureTls(v === true)}
                                data-testid="migration-allow-insecure-tls-checkbox"
                              />
                              <span>Allow self-signed TLS certificate</span>
                            </label>
                            {allowInsecureTls && (
                              <p
                                role="status"
                                className="font-mono text-[10.5px] text-amber-700 dark:text-amber-400 pl-6"
                              >
                                TLS certificate verification will be skipped for this pull only. Prefer providing your internal CA PEM above when available.
                              </p>
                            )}
                          </div>
                        ) : (
                          <p
                            data-testid="migration-hosted-tls-notice"
                            className="font-mono text-[10.5px] text-muted-foreground border border-border rounded-sm bg-muted/20 px-2.5 py-1.5"
                          >
                            Self-signed TLS bypass is disabled on hosted enclaves. Provide your internal CA certificate (PEM) above, or use Paste / Upload Export.
                          </p>
                        )}
                      </div>
                    )}
                  </div>
                )}

                <p className="font-mono text-[10.5px] text-muted-foreground">
                  Tokens stay in ephemeral memory for this pull only, are zeroized on drop in nano, and are never saved to localStorage.
                </p>
              </div>
            ) : (
              <div className="space-y-3" data-testid="vendor-paste-form">
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".yml,.yaml,.json,.toml,.conf,.xml,.txt,.kql,.spl,.yaral,.ndjson"
                    className="sr-only"
                    aria-label="Upload exported rules file"
                    onChange={handleFileChange}
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 px-2.5 text-[11.5px]"
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <Upload className="w-3 h-3" strokeWidth={1.5} />
                    Choose export file…
                  </Button>
                  {uploadedFileName && (
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {uploadedFileName}
                    </span>
                  )}
                  {fileError && (
                    <span role="alert" className="text-[11px] text-destructive">
                      {fileError}
                    </span>
                  )}
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="migration-raw-content" className="text-[11.5px] font-normal text-muted-foreground">
                    Exported {selectedVendor.displayName} rules ({selectedVendor.defaultFormat})
                  </Label>
                  <Textarea
                    id="migration-raw-content"
                    name="content"
                    rows={8}
                    spellCheck={false}
                    placeholder={`Paste exported ${selectedVendor.displayName} rules (${selectedVendor.ruleLanguages.join(' / ')})…`}
                    value={rawContent}
                    onChange={(e) => {
                      setRawContent(e.target.value);
                      setUploadedFileName(null);
                    }}
                    className="font-mono text-[11.5px] leading-relaxed"
                  />
                </div>
              </div>
            )}

            {error && (
              <div
                role="alert"
                className="rounded-sm border border-destructive/40 bg-destructive/5 px-3 py-2 text-[11.5px] text-destructive"
              >
                {error}
              </div>
            )}

            <div className="flex items-center justify-between gap-2 pt-1 border-t border-border">
              <span className="font-mono text-[10.5px] text-muted-foreground">
                {canPull
                  ? 'Next: select rules to convert & prove against OCSF 1.10'
                  : 'Requires detections:create to pull and convert rules'}
              </span>
              <Button
                type="submit"
                size="sm"
                className="h-7 px-3 text-[11.5px]"
                disabled={!canPull || pulling || (mode === 'api' ? !canSubmitApi : !canSubmitPaste)}
                data-testid="migration-pull-submit"
              >
                {pulling ? (
                  <LoadingIcon className="w-3 h-3" />
                ) : (
                  <Download className="w-3 h-3" strokeWidth={1.5} />
                )}
                {mode === 'api' ? 'Pull rules (read-only)' : 'Load exported rules'}
              </Button>
            </div>
          </form>
        </section>
      )}
    </div>
  );
}
