// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useId, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { KeyRound } from 'lucide-react';
import { api } from '@/lib/api';
import type { CloudCredential } from '@/lib/api/types';
import { useAuthOptional } from '@/contexts/AuthContext';
import {
  filterHttpCompatibleCredentials,
  vaultProviderLabel,
} from '@/lib/vault-connections';
import { cn } from '@/lib/utils';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';

/** Radix forbids an empty item value; this one stands for "no connection". */
const NO_CONNECTION = '_none';

export interface VaultConnectionSelectProps {
  value: string | undefined;
  onChange: (connectionId: string | undefined) => void;
  disabled?: boolean;
  label?: string;
  noneLabel?: string;
  helpText?: string;
  id?: string;
  testId?: string;
  className?: string;
  /** Override permission detection in callers/tests without AuthProvider. */
  canViewCredentials?: boolean;
  /** Optional pre-loaded credentials (skips fetch when provided). */
  credentialsOverride?: CloudCredential[];
}

/**
 * Shared vault connection picker backed by `/api/credentials`, filtered to
 * HTTP/SaaS-compatible credentials. Used by Lookup Table scheduled ingestion
 * and Marketplace declarative BulkFeed install/configure flows.
 */
export function VaultConnectionSelect({
  value,
  onChange,
  disabled = false,
  label = 'Connection',
  noneLabel = 'None (optional)',
  helpText,
  id,
  testId = 'vault-connection-select',
  className,
  canViewCredentials,
  credentialsOverride,
}: VaultConnectionSelectProps) {
  const generatedId = useId();
  const selectId = id ?? generatedId;
  const auth = useAuthOptional();
  const canView = canViewCredentials ?? (auth ? auth.hasPermission('credentials:view') : false);

  const [fetched, setFetched] = useState<CloudCredential[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (credentialsOverride) return;
    if (!canView || typeof api.listCredentials !== 'function') {
      setFetched([]);
      return;
    }
    let cancelled = false;
    setLoading(true);
    api
      .listCredentials()
      .then((res) => {
        if (!cancelled) {
          setFetched(Array.isArray(res?.credentials) ? res.credentials : []);
        }
      })
      .catch(() => {
        if (!cancelled) setFetched([]);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [canView, credentialsOverride]);

  const compatible = useMemo(
    () => filterHttpCompatibleCredentials(credentialsOverride ?? fetched),
    [credentialsOverride, fetched],
  );

  const currentValue = value?.trim() || '';
  const hasCurrentInList = !currentValue || compatible.some((c) => c.id === currentValue);

  return (
    <div className={cn('space-y-1.5', className)}>
      <div className="flex items-center gap-3">
        <label
          htmlFor={selectId}
          className="inline-flex items-center gap-1.5 text-[11px] text-muted-foreground/80"
        >
          <KeyRound className="w-3 h-3 text-muted-foreground" strokeWidth={1.75} />
          <span>{label}</span>
        </label>
        {canView && !disabled && (
          <Link
            to="/ingestion/log-sources/credentials"
            className="text-[11px] text-primary hover:underline"
          >
            Manage credentials
          </Link>
        )}
      </div>

      <Select
        value={currentValue || NO_CONNECTION}
        onValueChange={(next) => {
          // Inside a form, Radix can report '' while the options load; that is not a choice.
          if (next) onChange(next === NO_CONNECTION ? undefined : next);
        }}
        disabled={disabled}
      >
        <SelectTrigger id={selectId} data-testid={testId} aria-label={label} className="h-8 text-[12px]">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={NO_CONNECTION}>{loading ? 'Loading saved connections…' : noneLabel}</SelectItem>
          {!hasCurrentInList && currentValue && (
            <SelectItem value={currentValue}>Saved connection ({currentValue})</SelectItem>
          )}
          {compatible.map((cred) => (
            <SelectItem key={cred.id} value={cred.id}>
              {cred.name} ({vaultProviderLabel(String(cred.provider))}
              {cred.environment ? `, ${cred.environment}` : ''})
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      {helpText && (
        <p className="text-[11px] text-muted-foreground leading-snug">{helpText}</p>
      )}
      {!loading && canView && compatible.length === 0 && !currentValue && (
        <p className="text-[11px] text-muted-foreground">
          No HTTP/SaaS vault credentials saved yet.
        </p>
      )}
    </div>
  );
}
