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
      <div className="flex items-center justify-between gap-2">
        <label
          htmlFor={selectId}
          className="inline-flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-wider text-muted-foreground/80"
        >
          <KeyRound className="w-3 h-3 text-muted-foreground" strokeWidth={1.75} />
          <span>{label}</span>
        </label>
        {canView && !disabled && (
          <Link
            to="/ingestion/log-sources/credentials"
            className="text-[10.5px] font-mono text-primary hover:underline"
          >
            Manage credentials
          </Link>
        )}
      </div>

      <select
        id={selectId}
        data-testid={testId}
        aria-label={label}
        value={currentValue}
        disabled={disabled}
        onChange={(e) => {
          const next = e.target.value.trim();
          onChange(next ? next : undefined);
        }}
        className="h-[30px] w-full rounded-md border border-border bg-background px-2 text-[12px] text-foreground outline-none focus:border-primary/50 font-mono disabled:opacity-60"
      >
        <option value="">{loading ? 'Loading saved connections…' : noneLabel}</option>
        {!hasCurrentInList && currentValue && (
          <option value={currentValue}>Saved connection ({currentValue})</option>
        )}
        {compatible.map((cred) => (
          <option key={cred.id} value={cred.id}>
            {cred.name} ({vaultProviderLabel(String(cred.provider))}
            {cred.environment ? ` · ${cred.environment}` : ''})
          </option>
        ))}
      </select>

      {helpText && (
        <p className="text-[10.5px] text-muted-foreground leading-snug">{helpText}</p>
      )}
      {!loading && canView && compatible.length === 0 && !currentValue && (
        <p className="text-[10.5px] text-muted-foreground font-mono">
          No HTTP/SaaS vault credentials saved yet.
        </p>
      )}
    </div>
  );
}
