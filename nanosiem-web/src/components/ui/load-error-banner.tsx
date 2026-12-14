// SPDX-License-Identifier: AGPL-3.0-or-later

import { AlertTriangle, RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

/** Best-effort message from an API error (ApiClientError, Error or string). */
export function loadErrorMessage(error: unknown): string | null {
  if (!error) return null;
  if (typeof error === 'string') return error;
  if (typeof error === 'object' && error !== null && 'message' in error) {
    const message = (error as { message?: unknown }).message;
    if (typeof message === 'string' && message.trim()) return message;
  }
  return null;
}

/** HTTP status of an API error, when it carries one. */
function loadErrorStatus(error: unknown): number | null {
  if (typeof error === 'object' && error !== null && 'status' in error) {
    const status = (error as { status?: unknown }).status;
    if (typeof status === 'number') return status;
  }
  return null;
}

/**
 * A failed read, said as one: never rendered as "nothing here" / zero
 * counts. A 403 says the role cannot read it; anything else offers Retry.
 */
export function LoadErrorBanner({
  what,
  error,
  onRetry,
  retrying = false,
  className,
}: {
  /** What failed to load, e.g. "dashboards". */
  what: string;
  error: unknown;
  onRetry?: () => void;
  retrying?: boolean;
  className?: string;
}) {
  const status = loadErrorStatus(error);
  const forbidden = status === 403;
  const detail = forbidden
    ? 'Your role does not have permission to view this.'
    : loadErrorMessage(error) ?? 'The server did not return a result.';
  return (
    <div
      role="alert"
      data-testid="load-error-banner"
      className={cn(
        'flex items-start gap-2.5 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2.5',
        className,
      )}
    >
      <AlertTriangle className="w-4 h-4 text-destructive shrink-0 mt-0.5" />
      <div className="min-w-0 flex-1">
        <div className="text-[12.5px] text-foreground font-medium">
          Could not load {what}
          {status ? <span className="font-mono text-[10.5px] text-muted-foreground ml-1.5">HTTP {status}</span> : null}
        </div>
        <div className="text-[11.5px] text-muted-foreground mt-0.5 break-words">{detail}</div>
      </div>
      {onRetry && !forbidden && (
        <Button
          size="sm"
          variant="outline"
          className="h-7 rounded-md text-[12px] shrink-0"
          onClick={onRetry}
          disabled={retrying}
        >
          <RefreshCw className={cn('w-3.5 h-3.5', retrying && 'animate-spin')} /> Retry
        </Button>
      )}
    </div>
  );
}
