// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useRef, useState } from 'react';
import { Check, Copy, RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { copyText } from '@/lib/clipboard';
import { getEnclaveSlug } from '@/lib/enclave-isolation';
import { isHostedHttpsOnlyIngest } from '@/lib/hosted-ingest';
import { cn } from '@/lib/utils';

function randomUuidFallback(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    // RFC 4122 v4 variant bits
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
  throw new Error('Web Crypto API is unavailable; cannot mint a secure External ID');
}

/** Mint a random AWS sts:ExternalId value (`nano-<uuid>`). */
export function generateAwsExternalId(): string {
  const raw =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : randomUuidFallback();
  return `nano-${raw}`;
}

/** Hosted / MSSP deployments require a generated read-only External ID for confused-deputy isolation. */
export function isHostedOrMsspDeployment(): boolean {
  return isHostedHttpsOnlyIngest() || getEnclaveSlug() !== null;
}

/**
 * Default External ID for AWS IAM Role assumption:
 * - Self-hosted deployments default to blank (`''`) so operators pulling from their
 *   own AWS accounts are not forced to wire an unused sts:ExternalId condition.
 * - Hosted / MSSP enclaves always pre-fill a generated random ID (read-only and mandatory).
 */
export function defaultAwsExternalId(): string {
  return isHostedOrMsspDeployment() ? generateAwsExternalId() : '';
}

export interface AwsExternalIdFieldProps {
  id?: string;
  value: string;
  onChange: (next: string) => void;
  disabled?: boolean;
  /** Render the label inside this component. Set false when wrapped in an external FieldRow. */
  showLabel?: boolean;
  labelClassName?: string;
  className?: string;
}

export function AwsExternalIdField({
  id = 'aws-external-id',
  value,
  onChange,
  disabled = false,
  showLabel = true,
  labelClassName,
  className,
}: AwsExternalIdFieldProps) {
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);
  const hosted = isHostedOrMsspDeployment();
  const hasValue = value.trim() !== '';

  // On hosted/MSSP deployments, External ID is mandatory and never blank.
  useEffect(() => {
    if (hosted && !hasValue) {
      onChange(generateAwsExternalId());
    }
  }, [hosted, hasValue, onChange]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopy = async () => {
    if (!hasValue) return;
    const ok = await copyText(value.trim());
    if (!ok) {
      setCopied(false);
      return;
    }
    setCopied(true);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => {
      setCopied(false);
      copyTimerRef.current = null;
    }, 1800);
  };

  return (
    <div className={cn('space-y-1', className)}>
      {showLabel && (
        <Label
          htmlFor={id}
          className={cn('text-[11px] font-medium text-muted-foreground', labelClassName)}
        >
          {hosted ? 'External ID' : 'External ID (optional)'}
        </Label>
      )}
      <div className="flex items-center gap-1.5">
        <Input
          id={id}
          value={value}
          readOnly={hosted}
          onChange={hosted ? undefined : (e) => onChange(e.target.value)}
          disabled={disabled}
          placeholder={
            hosted
              ? 'Generated External ID'
              : 'Optional, leave blank unless required by your role trust policy'
          }
          aria-label="External ID"
          className={cn(
            'h-8 flex-1 min-w-0 bg-card font-mono text-[12px]',
            hosted && 'text-muted-foreground',
          )}
          data-testid="aws-external-id-input"
        />
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={disabled}
          className="h-8 shrink-0 gap-1 px-2.5 text-[11.5px]"
          onClick={() => onChange(generateAwsExternalId())}
          data-testid="aws-external-id-generate"
        >
          <RefreshCw className="h-3 w-3" strokeWidth={1.5} />
          {hosted ? 'Regenerate' : 'Generate'}
        </Button>
        {hasValue && (
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={disabled}
            className="h-8 shrink-0 gap-1 px-2.5 text-[11.5px]"
            onClick={() => void handleCopy()}
            data-testid="aws-external-id-copy"
          >
            {copied ? (
              <Check className="h-3 w-3 text-success" strokeWidth={1.5} />
            ) : (
              <Copy className="h-3 w-3" strokeWidth={1.5} />
            )}
            {copied ? 'Copied' : 'Copy'}
          </Button>
        )}
      </div>
      <p className="text-[11px] leading-snug text-muted-foreground">
        {hosted ? (
          <>
            Required on hosted deployments for confused-deputy protection. Include this{' '}
            <span className="font-mono text-foreground/80">sts:ExternalId</span> condition in your
            AWS IAM role trust policy.
          </>
        ) : (
          <>
            Optional for self-hosted AWS accounts. Leave blank unless your IAM role trust policy checks{' '}
            <span className="font-mono text-foreground/80">sts:ExternalId</span>, or click Generate to mint a random ID.
          </>
        )}
      </p>
    </div>
  );
}
