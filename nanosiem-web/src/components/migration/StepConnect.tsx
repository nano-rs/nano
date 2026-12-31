// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useRef, useState, type RefObject } from 'react';
import { ChevronDown, ChevronRight, Eye, EyeOff } from 'lucide-react';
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
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { VendorLogo } from './VendorLogo';
import { getVendorUiMeta, validatePasteHint } from './vendor-catalog';
import { cn } from '@/lib/utils';

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024;
const EMAIL_RE = /^[^/\s]+@[^/\s]+$/;
const HTTPS_URL_RE = /^https:\/\/[^\s/]+/i;
const SENTINEL_ARM_RE =
  /\/subscriptions\/([^/]+)\/resourceGroups\/([^/]+)\/providers\/Microsoft\.OperationalInsights\/workspaces\/([^/?#]+)/i;

interface ConnectFieldDef {
  id: string;
  nonLoginName: string;
  target: 'endpointUrl' | 'credentials' | 'options';
  fieldKey: string;
  label: string;
  required: boolean;
  secret?: boolean;
  kind?: 'text' | 'url' | 'select';
  selectOptions?: readonly string[];
  placeholder?: string;
  help: string;
  inMore?: boolean;
}

const AUTH_MODE_LABELS: Readonly<Record<string, string>> = {
  bearer_token: 'Bearer token',
  splunk_session_key: 'Splunk session key',
  basic: 'Username and password',
  azure_bearer_token: 'Azure Bearer token',
  azure_client_credentials: 'Azure OAuth2 client credentials',
  gcp_oauth2_bearer: 'GCP OAuth2 Bearer token',
  api_key: 'Elastic API key',
  wazuh_jwt: 'Wazuh JWT token',
  basic_to_jwt: 'Wazuh API user and password (auto JWT)',
  dd_api_and_app_key: 'Datadog API and Application key',
  basic_access_key: 'Sumo Access ID and Access key',
  sec_token: 'QRadar SEC token',
};

function fieldsForVendor(vendor: VendorKind, authMode: string): ConnectFieldDef[] {
  const fields: ConnectFieldDef[] = [];

  switch (vendor) {
    case 'splunk':
      fields.push({
        id: 'endpointUrl',
        nonLoginName: 'mgmt_endpoint_addr',
        target: 'endpointUrl',
        fieldKey: 'endpointUrl',
        label: 'Management URL',
        required: true,
        kind: 'url',
        placeholder: 'https://splunk.example.com:8089',
        help: 'Starts with https://',
      });
      if (authMode === 'basic') {
        fields.push(
          {
            id: 'username',
            nonLoginName: 'api_account_handle',
            target: 'credentials',
            fieldKey: 'username',
            label: 'API username',
            required: true,
            placeholder: 'splunk_readonly',
            help: 'Read-only access is enough.',
          },
          {
            id: 'password',
            nonLoginName: 'api_account_secret',
            target: 'credentials',
            fieldKey: 'password',
            label: 'API password',
            required: true,
            secret: true,
            help: 'Read-only access is enough.',
          },
        );
      } else {
        fields.push({
          id: 'token',
          nonLoginName: 'api_bearer_secret',
          target: 'credentials',
          fieldKey: 'token',
          label: authMode === 'splunk_session_key' ? 'Splunk session key' : 'Bearer token',
          required: true,
          secret: true,
          help: 'Read-only access is enough.',
        });
      }
      fields.push({
        id: 'app',
        nonLoginName: 'splunk_app_ns',
        target: 'options',
        fieldKey: 'app',
        label: 'App namespace',
        required: false,
        placeholder: 'SplunkEnterpriseSecuritySuite',
        help: 'Optional. Leave blank to pull saved searches across apps.',
        inMore: true,
      });
      break;

    case 'sentinel':
      fields.push(
        {
          id: 'subscriptionId',
          nonLoginName: 'azure_sub_ref',
          target: 'options',
          fieldKey: 'subscriptionId',
          label: 'Azure subscription ID',
          required: true,
          placeholder: '00000000-0000-0000-0000-000000000000',
          help: 'In Azure, open your workspace and choose Properties. You can also paste the full workspace resource ID.',
        },
        {
          id: 'resourceGroup',
          nonLoginName: 'azure_rg_ref',
          target: 'options',
          fieldKey: 'resourceGroup',
          label: 'Resource group',
          required: true,
          placeholder: 'rg-secops-prod',
          help: 'The resource group containing your Sentinel workspace.',
        },
        {
          id: 'workspaceName',
          nonLoginName: 'azure_ws_ref',
          target: 'options',
          fieldKey: 'workspaceName',
          label: 'Workspace name',
          required: true,
          placeholder: 'soc-workspace',
          help: 'Your Log Analytics workspace name.',
        },
      );
      if (authMode === 'azure_client_credentials') {
        fields.push(
          {
            id: 'tenantId',
            nonLoginName: 'azure_dir_ref',
            target: 'credentials',
            fieldKey: 'tenantId',
            label: 'Azure tenant ID',
            required: true,
            placeholder: '00000000-0000-0000-0000-000000000000',
            help: 'Directory (tenant) ID from Microsoft Entra ID.',
          },
          {
            id: 'clientId',
            nonLoginName: 'azure_app_ref',
            target: 'credentials',
            fieldKey: 'clientId',
            label: 'Client ID',
            required: true,
            placeholder: '00000000-0000-0000-0000-000000000000',
            help: 'Application (client) ID with Microsoft Sentinel Reader role.',
          },
          {
            id: 'clientSecret',
            nonLoginName: 'azure_app_secret',
            target: 'credentials',
            fieldKey: 'clientSecret',
            label: 'Client secret',
            required: true,
            secret: true,
            help: 'Read-only access is enough.',
          },
        );
      } else {
        fields.push({
          id: 'token',
          nonLoginName: 'azure_arm_secret',
          target: 'credentials',
          fieldKey: 'token',
          label: 'Access token',
          required: true,
          secret: true,
          help: 'Read-only Azure ARM Bearer token is enough.',
        });
      }
      break;

    case 'chronicle':
      fields.push(
        {
          id: 'projectId',
          nonLoginName: 'gcp_project_ref',
          target: 'options',
          fieldKey: 'projectId',
          label: 'GCP project ID or number',
          required: true,
          placeholder: 'my-secops-project',
          help: 'Found in Google SecOps settings under SIEM settings.',
        },
        {
          id: 'location',
          nonLoginName: 'gcp_region_ref',
          target: 'options',
          fieldKey: 'location',
          label: 'GCP location',
          required: true,
          placeholder: 'us',
          help: 'For example: us, eu, or europe-west1.',
        },
        {
          id: 'instanceId',
          nonLoginName: 'gcp_instance_ref',
          target: 'options',
          fieldKey: 'instanceId',
          label: 'SecOps instance ID',
          required: true,
          placeholder: '00000000-0000-0000-0000-000000000000',
          help: 'Your Google SecOps customer instance UUID.',
        },
        {
          id: 'token',
          nonLoginName: 'gcp_oauth_secret',
          target: 'credentials',
          fieldKey: 'token',
          label: 'GCP OAuth2 access token',
          required: true,
          secret: true,
          help: 'Read-only Chronicle rules viewer access is enough.',
        },
        {
          id: 'endpointUrl',
          nonLoginName: 'gcp_custom_endpoint',
          target: 'endpointUrl',
          fieldKey: 'endpointUrl',
          label: 'Custom API endpoint URL',
          required: false,
          kind: 'url',
          placeholder: 'https://us-chronicle.googleapis.com',
          help: 'Optional. Leave blank to use the standard regional Google SecOps API.',
          inMore: true,
        },
      );
      break;

    case 'elastic':
      fields.push({
        id: 'endpointUrl',
        nonLoginName: 'kibana_endpoint_addr',
        target: 'endpointUrl',
        fieldKey: 'endpointUrl',
        label: 'Kibana URL',
        required: true,
        kind: 'url',
        placeholder: 'https://kibana.example.com',
        help: 'Starts with https://',
      });
      if (authMode === 'basic') {
        fields.push(
          {
            id: 'username',
            nonLoginName: 'elastic_account_handle',
            target: 'credentials',
            fieldKey: 'username',
            label: 'API username',
            required: true,
            help: 'Read-only access is enough.',
          },
          {
            id: 'password',
            nonLoginName: 'elastic_account_secret',
            target: 'credentials',
            fieldKey: 'password',
            label: 'API password',
            required: true,
            secret: true,
            help: 'Read-only access is enough.',
          },
        );
      } else {
        fields.push({
          id: 'apiKey',
          nonLoginName: 'elastic_api_secret',
          target: 'credentials',
          fieldKey: 'apiKey',
          label: 'API key',
          required: true,
          secret: true,
          help: 'Read-only access is enough.',
        });
      }
      fields.push({
        id: 'spaceId',
        nonLoginName: 'kibana_space_ref',
        target: 'options',
        fieldKey: 'spaceId',
        label: 'Kibana Space ID',
        required: false,
        placeholder: 'default',
        help: 'Optional. Leave blank to read from the default Kibana space.',
        inMore: true,
      });
      break;

    case 'wazuh':
      fields.push({
        id: 'endpointUrl',
        nonLoginName: 'wazuh_endpoint_addr',
        target: 'endpointUrl',
        fieldKey: 'endpointUrl',
        label: 'Manager URL',
        required: true,
        kind: 'url',
        placeholder: 'https://wazuh.example.com:55000',
        help: 'Starts with https://',
      });
      if (authMode === 'basic_to_jwt') {
        fields.push(
          {
            id: 'username',
            nonLoginName: 'wazuh_account_handle',
            target: 'credentials',
            fieldKey: 'username',
            label: 'API username',
            required: true,
            placeholder: 'wazuh-wui',
            help: 'Read-only access is enough.',
          },
          {
            id: 'password',
            nonLoginName: 'wazuh_account_secret',
            target: 'credentials',
            fieldKey: 'password',
            label: 'API password',
            required: true,
            secret: true,
            help: 'Exchanged for a short-lived Wazuh JWT in memory.',
          },
        );
      } else {
        fields.push({
          id: 'token',
          nonLoginName: 'wazuh_jwt_secret',
          target: 'credentials',
          fieldKey: 'token',
          label: 'API token',
          required: true,
          secret: true,
          help: 'Read-only access is enough.',
        });
      }
      break;

    case 'datadog':
      fields.push(
        {
          id: 'datadogSite',
          nonLoginName: 'dd_site_ref',
          target: 'options',
          fieldKey: 'datadogSite',
          label: 'Datadog site',
          required: true,
          kind: 'select',
          selectOptions: ALLOWED_DATADOG_SITES,
          help: 'Pick the regional site where your Datadog org runs.',
        },
        {
          id: 'apiKey',
          nonLoginName: 'dd_api_secret',
          target: 'credentials',
          fieldKey: 'apiKey',
          label: 'API key',
          required: true,
          secret: true,
          help: 'DD-API-KEY with read-only security rules access.',
        },
        {
          id: 'appKey',
          nonLoginName: 'dd_app_secret',
          target: 'credentials',
          fieldKey: 'appKey',
          label: 'Application key',
          required: true,
          secret: true,
          help: 'DD-APPLICATION-KEY with security_monitoring_rules_read scope.',
        },
      );
      break;

    case 'sumo_logic':
      fields.push(
        {
          id: 'sumoRegion',
          nonLoginName: 'sumo_region_ref',
          target: 'options',
          fieldKey: 'sumoRegion',
          label: 'Sumo Logic region',
          required: true,
          kind: 'select',
          selectOptions: ALLOWED_SUMO_REGIONS,
          help: 'Matches the deployment code in your Sumo Logic API endpoint.',
        },
        {
          id: 'username',
          nonLoginName: 'sumo_access_identifier',
          target: 'credentials',
          fieldKey: 'username',
          label: 'Access ID',
          required: true,
          placeholder: 'suABC123',
          help: 'Find it under Preferences, next to your access keys.',
        },
        {
          id: 'password',
          nonLoginName: 'sumo_access_secret',
          target: 'credentials',
          fieldKey: 'password',
          label: 'Access key',
          required: true,
          secret: true,
          help: 'Read-only access is enough.',
        },
      );
      break;

    case 'qradar':
      fields.push(
        {
          id: 'endpointUrl',
          nonLoginName: 'qradar_endpoint_addr',
          target: 'endpointUrl',
          fieldKey: 'endpointUrl',
          label: 'Console URL',
          required: true,
          kind: 'url',
          placeholder: 'https://qradar.example.com',
          help: 'Starts with https://',
        },
        {
          id: 'secToken',
          nonLoginName: 'qradar_sec_secret',
          target: 'credentials',
          fieldKey: 'secToken',
          label: 'Authorized service token',
          required: true,
          secret: true,
          help: 'Read-only access is enough.',
        },
        {
          id: 'apiVersion',
          nonLoginName: 'qradar_api_ver',
          target: 'options',
          fieldKey: 'apiVersion',
          label: 'API version header',
          required: false,
          placeholder: '20.0',
          help: 'Optional. Defaults to 20.0.',
          inMore: true,
        },
      );
      break;

    case 'sigma':
      break;
  }

  return fields;
}

export interface StepConnectProps {
  vendor: VendorCatalogEntry;
  mode: 'api' | 'paste';
  onModeChange: (mode: 'api' | 'paste') => void;
  pulling: boolean;
  canPull: boolean;
  serverError: string | null;
  onClearServerError: () => void;
  hostedEnclave: boolean;
  allowInsecureTlsPermitted: boolean;
  privateNetworksPermitted: boolean;
  /** Private addresses need an admin (`settings:system`). */
  canPullFromPrivateNetwork: boolean;
  headingRef: RefObject<HTMLHeadingElement | null>;
  motionClass: string;
  onPull: (request: PullMigrationRulesRequest) => void;
}

export function StepConnect({
  vendor,
  mode,
  onModeChange,
  pulling,
  canPull,
  serverError,
  onClearServerError,
  hostedEnclave,
  allowInsecureTlsPermitted,
  privateNetworksPermitted,
  canPullFromPrivateNetwork,
  headingRef,
  motionClass,
  onPull,
}: StepConnectProps) {
  const vendorMeta = getVendorUiMeta(vendor.vendor);
  const selfManaged = isSelfManagedVendor(vendor.vendor);
  const canAllowInsecureTls = allowInsecureTlsPermitted && !hostedEnclave;
  const effectiveMode: 'api' | 'paste' = vendor.supportsApiPull ? mode : 'paste';

  // Ephemeral in-memory form state ONLY. Never written to storage, URL, or query cache.
  const [authMode, setAuthMode] = useState<string>(vendor.authModes[0] ?? '');
  const [values, setValues] = useState<Record<string, string>>((): Record<string, string> => {
    if (vendor.vendor === 'datadog') return { datadogSite: ALLOWED_DATADOG_SITES[0] };
    if (vendor.vendor === 'sumo_logic') return { sumoRegion: ALLOWED_SUMO_REGIONS[0] };
    return {};
  });
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [moreOpen, setMoreOpen] = useState(false);
  const [correlationOnly, setCorrelationOnly] = useState(false);
  const [caPem, setCaPem] = useState('');
  const [allowInsecureTls, setAllowInsecureTls] = useState(false);
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, boolean>>({});
  const [paste, setPaste] = useState('');
  const [pasteErr, setPasteErr] = useState('');
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);

  const fieldRefs = useRef<Record<string, HTMLInputElement | null>>({});
  const pasteRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const authModesKey = vendor.authModes.join(',');

  // Reset ephemeral credentials and TLS overrides whenever the vendor changes.
  useEffect(() => {
    setAuthMode(vendor.authModes[0] ?? '');
    if (vendor.vendor === 'datadog') {
      setValues({ datadogSite: ALLOWED_DATADOG_SITES[0] });
    } else if (vendor.vendor === 'sumo_logic') {
      setValues({ sumoRegion: ALLOWED_SUMO_REGIONS[0] });
    } else {
      setValues({});
    }
    setFieldErrors({});
    setMoreOpen(false);
    setCorrelationOnly(false);
    setCaPem('');
    setAllowInsecureTls(false);
    setRevealedSecrets({});
    setPaste('');
    setPasteErr('');
    setUploadedFileName(null);
    setFileError(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vendor.vendor, authModesKey]);

  // Auto-open More options when a TLS or private-network error returns for on-prem SIEMs.
  useEffect(() => {
    if (
      selfManaged &&
      serverError &&
      /tls|certificate|ca pem|self-signed|rfc 1918|private/i.test(serverError)
    ) {
      setMoreOpen(true);
    }
  }, [selfManaged, serverError]);

  // Scrub ephemeral credentials & CA PEM on unmount.
  useEffect(() => {
    return () => {
      setValues({});
      setCaPem('');
      setAllowInsecureTls(false);
    };
  }, []);

  const allFields = useMemo(
    () => fieldsForVendor(vendor.vendor, authMode),
    [vendor.vendor, authMode],
  );
  const primaryFields = useMemo(() => allFields.filter((f) => !f.inMore), [allFields]);
  const moreFields = useMemo(() => allFields.filter((f) => f.inMore), [allFields]);
  const hasMoreSection =
    moreFields.length > 0 ||
    vendor.vendor === 'splunk' ||
    vendor.authModes.length > 1 ||
    selfManaged;

  const updateFieldValue = (field: ConnectFieldDef, nextVal: string) => {
    setValues((prev) => {
      const updated = { ...prev, [field.id]: nextVal };
      // Convenience for Sentinel: pasting a full ARM workspace resource ID fills all 3 fields.
      if (vendor.vendor === 'sentinel' && field.id === 'subscriptionId') {
        const match = SENTINEL_ARM_RE.exec(nextVal.trim());
        if (match) {
          updated.subscriptionId = match[1];
          updated.resourceGroup = match[2];
          updated.workspaceName = match[3];
        }
      }
      return updated;
    });
    setFieldErrors((prev) => (prev[field.id] ? { ...prev, [field.id]: '' } : prev));
    if (serverError) onClearServerError();
  };

  const handleFileChange = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      setFileError('Export file exceeds 5 MiB limit.');
      return;
    }
    setFileError(null);
    setPasteErr('');
    if (serverError) onClearServerError();
    try {
      const text = await file.text();
      setUploadedFileName(file.name);
      setPaste(text);
    } catch {
      setFileError('Could not read the selected file.');
    }
  };

  const handleSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (pulling || !canPull) return;

    if (effectiveMode === 'api') {
      const errs: Record<string, string> = {};
      let firstInvalidId: string | null = null;

      for (const field of allFields) {
        const val = (values[field.id] ?? '').trim();
        if (field.required && !val) {
          errs[field.id] = `Add your ${field.label} to continue.`;
        } else if (field.kind === 'url' && val) {
          if (EMAIL_RE.test(val)) {
            errs[field.id] = `That's an email address. We need the address of your ${vendorMeta.shortName} server.`;
          } else if (!HTTPS_URL_RE.test(val)) {
            errs[field.id] = 'Use the full address, starting with https://';
          }
        }
        if (errs[field.id] && !firstInvalidId) {
          firstInvalidId = field.id;
          if (field.inMore) setMoreOpen(true);
        }
      }

      if (Object.keys(errs).length > 0) {
        setFieldErrors(errs);
        if (firstInvalidId) {
          requestAnimationFrame(() => {
            fieldRefs.current[firstInvalidId!]?.focus();
          });
        }
        return;
      }

      setFieldErrors({});
      let endpointUrl: string | undefined;
      const credentials: PullCredentials = {};
      const options: VendorPullOptions = {};

      for (const field of allFields) {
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

      if (vendor.vendor === 'splunk') {
        if (authMode === 'splunk_session_key') {
          credentials.tokenScheme = 'splunk';
        } else if (authMode === 'bearer_token') {
          credentials.tokenScheme = 'bearer';
        }
        if (correlationOnly) {
          options.correlationOnly = true;
        }
      }

      const trimmedCaPem = selfManaged ? caPem.trim() : '';
      const effectiveInsecureTls = selfManaged && canAllowInsecureTls && allowInsecureTls;

      onPull({
        vendor: vendor.vendor,
        mode: 'api_pull',
        ...(endpointUrl ? { endpointUrl } : {}),
        credentials,
        options,
        ...(trimmedCaPem ? { caPem: trimmedCaPem } : {}),
        ...(effectiveInsecureTls ? { allowInsecureTls: true } : {}),
      });
      return;
    }

    // Paste or upload mode
    const hintErr = validatePasteHint(vendor.vendor, paste);
    if (hintErr) {
      setPasteErr(hintErr);
      pasteRef.current?.focus();
      return;
    }

    setPasteErr('');
    onPull({
      vendor: vendor.vendor,
      mode: uploadedFileName ? 'file_upload' : 'manual_paste',
      format: vendor.defaultFormat,
      content: paste,
    });
  };

  const title =
    vendor.vendor === 'sigma'
      ? 'Add your Sigma rules'
      : effectiveMode === 'api'
        ? `Connect to ${vendorMeta.shortName}`
        : `Add your ${vendorMeta.shortName} rules`;

  const subtitle =
    effectiveMode === 'api'
      ? "We'll read your rules once. Your credentials aren't saved."
      : 'Paste one rule or many. Put --- on its own line between them.';

  const renderField = (field: ConnectFieldDef) => {
    const inputId = `mig-${vendor.vendor}-${field.id}`;
    const helpId = `${inputId}-help`;
    const errText = fieldErrors[field.id] || '';
    const isSecret = Boolean(field.secret);
    const revealed = Boolean(revealedSecrets[field.id]);

    return (
      <div key={field.id} className="flex flex-col gap-1.5">
        <Label htmlFor={inputId} className="text-[13px] font-medium text-foreground">
          {field.label}
        </Label>

        {field.kind === 'select' && field.selectOptions ? (
          <Select
            value={values[field.id] ?? field.selectOptions[0]}
            onValueChange={(val) => updateFieldValue(field, val)}
          >
            <SelectTrigger
              id={inputId}
              aria-describedby={helpId}
              className="h-11 font-mono text-[13px]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {field.selectOptions.map((opt) => (
                <SelectItem key={opt} value={opt} className="font-mono">
                  {opt}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : (
          <div className="relative flex items-center">
            <Input
              ref={(el) => {
                fieldRefs.current[field.id] = el;
              }}
              id={inputId}
              name={`mig_${vendor.vendor}_${field.nonLoginName}`}
              type={isSecret ? (revealed ? 'text' : 'password') : 'text'}
              autoComplete={isSecret ? 'new-password' : 'off'}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              data-1p-ignore="true"
              data-lpignore="true"
              placeholder={field.placeholder}
              value={values[field.id] ?? ''}
              onChange={(e) => updateFieldValue(field, e.target.value)}
              aria-invalid={Boolean(errText)}
              aria-describedby={helpId}
              className={cn(
                'h-11 rounded-md px-3.5 font-mono text-[13px]',
                isSecret && 'pr-10',
                errText && 'border-destructive focus-visible:ring-destructive',
              )}
            />
            {isSecret && (
              <button
                type="button"
                aria-pressed={revealed}
                aria-label={revealed ? `Hide ${field.label}` : `Show ${field.label}`}
                onClick={() =>
                  setRevealedSecrets((prev) => ({ ...prev, [field.id]: !prev[field.id] }))
                }
                className="absolute right-2.5 p-1 text-muted-foreground hover:text-foreground rounded-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {revealed ? (
                  <EyeOff className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
                ) : (
                  <Eye className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
                )}
              </button>
            )}
          </div>
        )}

        <div
          id={helpId}
          role={errText ? 'alert' : undefined}
          className={cn(
            'text-[12px]',
            errText ? 'text-destructive' : 'text-muted-foreground',
          )}
        >
          {errText || field.help}
        </div>
      </div>
    );
  };

  const effectivePasteErr = pasteErr || (effectiveMode === 'paste' ? serverError ?? '' : '');

  return (
    <section
      className={cn(
        'w-full max-w-[608px] mx-auto px-4 sm:px-6 pt-8 sm:pt-14 pb-12 flex-1',
        motionClass,
      )}
      data-testid="wizard-step-connect"
    >
      <div className="flex items-start gap-3.5">
        <VendorLogo vendor={vendor.vendor} size="lg" className="mt-0.5" />
        <div className="min-w-0">
          <h1
            ref={headingRef}
            tabIndex={-1}
            className="text-[26px] sm:text-[32px] font-semibold tracking-tight leading-[1.2] text-foreground focus:outline-none"
          >
            {title}
          </h1>
          <p className="mt-2 text-[14px] text-muted-foreground">{subtitle}</p>
        </div>
      </div>

      <div className="mt-7">
        {pulling ? (
          <div
            role="status"
            data-testid="connect-pulling-status"
            className="rounded-md border border-border bg-card px-6 py-7 flex items-center gap-4"
          >
            <LoadingIcon variant="parse" className="w-7 h-7 text-primary shrink-0" />
            <div>
              <div className="text-[15px] font-medium text-foreground">
                {effectiveMode === 'api'
                  ? `Signing in to ${vendorMeta.shortName}`
                  : 'Reading your rules'}
              </div>
              <div className="text-[13px] text-muted-foreground mt-0.5">
                Pulling rule names, severity, and queries. This usually takes a few seconds.
              </div>
            </div>
          </div>
        ) : (
          <form
            id="migration-connect-form"
            noValidate
            onSubmit={handleSubmit}
            className="space-y-6"
          >
            {vendor.supportsApiPull && (
              <div
                role="group"
                aria-label="How to bring rules in"
                className="grid grid-cols-2 gap-1 p-1 rounded-md bg-muted border border-border"
              >
                <button
                  type="button"
                  aria-pressed={effectiveMode === 'api'}
                  data-testid="mode-api-btn"
                  onClick={() => {
                    onModeChange('api');
                    onClearServerError();
                  }}
                  className={cn(
                    'min-h-[40px] rounded-md text-[13px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                    effectiveMode === 'api'
                      ? 'bg-card text-foreground border border-border'
                      : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  Connect by API
                </button>
                <button
                  type="button"
                  aria-pressed={effectiveMode === 'paste'}
                  data-testid="mode-paste-btn"
                  onClick={() => {
                    onModeChange('paste');
                    onClearServerError();
                  }}
                  className={cn(
                    'min-h-[40px] rounded-md text-[13px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                    effectiveMode === 'paste'
                      ? 'bg-card text-foreground border border-border'
                      : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  Paste or upload
                </button>
              </div>
            )}

            {effectiveMode === 'api' ? (
              <div className="space-y-5" data-testid="vendor-api-form">
                {primaryFields.map(renderField)}

                {hasMoreSection && (
                  <div className="pt-1">
                    <button
                      type="button"
                      aria-expanded={moreOpen}
                      aria-controls="mig-more-options-panel"
                      data-testid="more-options-toggle"
                      onClick={() => setMoreOpen((prev) => !prev)}
                      className="min-h-[38px] inline-flex items-center gap-1.5 text-[13px] font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                    >
                      {moreOpen ? (
                        <ChevronDown className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5" strokeWidth={1.5} aria-hidden="true" />
                      )}
                      {moreOpen ? 'Hide options' : 'More options'}
                    </button>

                    {moreOpen && (
                      <div
                        id="mig-more-options-panel"
                        data-testid="more-options-panel"
                        className="mt-3 space-y-4 rounded-md border border-border bg-card p-4"
                      >
                        {vendor.authModes.length > 1 && (
                          <div className="flex flex-col gap-1.5">
                            <Label
                              htmlFor="mig-auth-mode"
                              className="text-[12.5px] font-medium text-foreground"
                            >
                              Authentication method
                            </Label>
                            <Select
                              value={authMode}
                              onValueChange={(next) => {
                                setAuthMode(next);
                                setFieldErrors({});
                                setValues((prev) => {
                                  const kept: Record<string, string> = {};
                                  for (const k of [
                                    'endpointUrl',
                                    'app',
                                    'subscriptionId',
                                    'resourceGroup',
                                    'workspaceName',
                                    'spaceId',
                                    'datadogSite',
                                    'sumoRegion',
                                    'apiVersion',
                                  ]) {
                                    if (prev[k]) kept[k] = prev[k];
                                  }
                                  return kept;
                                });
                              }}
                            >
                              <SelectTrigger id="mig-auth-mode" className="h-10 text-[12.5px]">
                                <SelectValue />
                              </SelectTrigger>
                              <SelectContent>
                                {vendor.authModes.map((am) => (
                                  <SelectItem key={am} value={am}>
                                    {AUTH_MODE_LABELS[am] ?? am}
                                  </SelectItem>
                                ))}
                              </SelectContent>
                            </Select>
                          </div>
                        )}

                        {moreFields.map(renderField)}

                        {vendor.vendor === 'splunk' && (
                          <label className="flex items-center gap-2.5 min-h-[38px] text-[13px] text-foreground cursor-pointer">
                            <Checkbox
                              checked={correlationOnly}
                              onCheckedChange={(v) => setCorrelationOnly(v === true)}
                              data-testid="splunk-correlation-only-checkbox"
                            />
                            <span>Only pull Enterprise Security correlation searches</span>
                          </label>
                        )}

                        {selfManaged && (
                          <div
                            className="border-t border-border pt-4 space-y-3"
                            data-testid="migration-tls-network-section"
                          >
                            <div className="text-[12px] font-medium text-foreground">
                              On-prem TLS and network
                            </div>
                            <p className="text-[11.5px] text-muted-foreground">
                              {hostedEnclave
                                ? 'Hosted enclave: public HTTPS with valid TLS verification required. Private networks and self-signed TLS bypass are disabled.'
                                : privateNetworksPermitted && !canPullFromPrivateNetwork
                                  ? 'You can pull from a public HTTPS address. If your SIEM is inside a private network, an admin with settings:system has to start the migration.'
                                  : privateNetworksPermitted
                                    ? 'Self-hosted: RFC 1918 private networks permitted for on-prem SIEMs. HTTPS required; loopback, link-local, and cloud metadata remain blocked.'
                                    : 'Private RFC 1918 pulls are disabled by server policy.'}
                            </p>

                            <div className="flex flex-col gap-1.5">
                              <Label
                                htmlFor="mig-ca-pem"
                                className="text-[12.5px] font-medium text-foreground"
                              >
                                Custom CA certificate (PEM, optional)
                              </Label>
                              <Textarea
                                id="mig-ca-pem"
                                name="mig_custom_ca_bundle"
                                rows={3}
                                autoComplete="off"
                                spellCheck={false}
                                data-testid="migration-ca-pem-input"
                                placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
                                value={caPem}
                                onChange={(e) => setCaPem(e.target.value)}
                                className="font-mono text-[11.5px] leading-snug"
                              />
                              <p className="text-[11.5px] text-muted-foreground">
                                Ephemeral X.509 CA bundle (up to 64 KiB) for internal CAs. Never logged or stored.
                              </p>
                            </div>

                            {canAllowInsecureTls ? (
                              <div className="space-y-1">
                                <label className="inline-flex items-center gap-2.5 text-[12.5px] text-foreground cursor-pointer">
                                  <Checkbox
                                    checked={allowInsecureTls}
                                    onCheckedChange={(v) => setAllowInsecureTls(v === true)}
                                    data-testid="migration-allow-insecure-tls-checkbox"
                                  />
                                  <span>Allow self-signed TLS certificate</span>
                                </label>
                                {allowInsecureTls && (
                                  <p role="status" className="text-[11.5px] text-warning pl-6">
                                    TLS verification will be skipped for this pull only. Prefer pasting your internal CA PEM above when available.
                                  </p>
                                )}
                              </div>
                            ) : (
                              <p
                                data-testid="migration-hosted-tls-notice"
                                className="text-[11.5px] text-muted-foreground border border-border rounded-sm bg-muted/30 px-2.5 py-2"
                              >
                                Self-signed TLS bypass is disabled on hosted enclaves. Provide your internal CA certificate (PEM) above, or use Paste or upload.
                              </p>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {serverError && (
                  <div
                    role="alert"
                    data-testid="connect-server-error"
                    className="rounded-md border border-destructive/40 bg-destructive/5 px-3.5 py-2.5 text-[12.5px] text-destructive"
                  >
                    {serverError}
                  </div>
                )}
              </div>
            ) : (
              <div className="flex flex-col gap-2.5" data-testid="vendor-paste-form">
                <div className="flex items-center justify-between gap-4">
                  <Label htmlFor="migration-paste-input" className="text-[13px] font-medium text-foreground">
                    {vendorMeta.langLabel} rules
                  </Label>
                  <button
                    type="button"
                    data-testid="use-sample-btn"
                    onClick={() => {
                      setPaste(vendorMeta.sampleRules);
                      setPasteErr('');
                      setUploadedFileName(null);
                      if (serverError) onClearServerError();
                    }}
                    className="min-h-[36px] text-[12.5px] font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                  >
                    Use a sample
                  </button>
                </div>

                <Textarea
                  ref={pasteRef}
                  id="migration-paste-input"
                  name="mig_rule_paste_content"
                  rows={10}
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder={vendorMeta.pastePlaceholder}
                  value={paste}
                  onChange={(e) => {
                    setPaste(e.target.value);
                    setPasteErr('');
                    setUploadedFileName(null);
                    if (serverError) onClearServerError();
                  }}
                  aria-invalid={Boolean(effectivePasteErr)}
                  aria-describedby="migration-paste-help"
                  data-testid="migration-paste-textarea"
                  className={cn(
                    'min-h-[220px] rounded-md px-3.5 py-3 font-mono text-[12.5px] leading-relaxed resize-y',
                    effectivePasteErr && 'border-destructive focus-visible:ring-destructive',
                  )}
                />

                <div
                  id="migration-paste-help"
                  role={effectivePasteErr ? 'alert' : undefined}
                  data-testid="migration-paste-help"
                  className={cn(
                    'text-[12px]',
                    effectivePasteErr ? 'text-destructive' : 'text-muted-foreground',
                  )}
                >
                  {effectivePasteErr || 'We check the format before anything is converted.'}
                </div>

                <div className="pt-2 flex flex-wrap items-center gap-3 text-[12.5px] text-muted-foreground">
                  <label className="inline-flex flex-wrap items-center gap-3 cursor-pointer">
                    <span>Or upload an export</span>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".yml,.yaml,.json,.toml,.conf,.xml,.txt,.kql,.spl,.yaral,.ndjson"
                      onChange={handleFileChange}
                      data-testid="migration-file-input"
                      className="text-[12px] text-foreground file:mr-2.5 file:rounded-sm file:border file:border-border file:bg-muted file:px-2.5 file:py-1 file:text-[12px] file:text-foreground hover:file:bg-muted/80"
                    />
                  </label>
                  {uploadedFileName && (
                    <span className="font-mono text-[11.5px] text-foreground">
                      {uploadedFileName}
                    </span>
                  )}
                  {fileError && (
                    <span role="alert" className="text-[12px] text-destructive">
                      {fileError}
                    </span>
                  )}
                </div>
              </div>
            )}

            {!canPull && (
              <div
                role="alert"
                className="rounded-md border border-border bg-muted/30 px-3.5 py-2.5 text-[12px] text-muted-foreground"
              >
                Requires <code className="font-mono text-foreground">detections:create</code> permission to pull and convert rules.
              </div>
            )}
          </form>
        )}
      </div>
    </section>
  );
}
