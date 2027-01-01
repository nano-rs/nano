// SPDX-License-Identifier: AGPL-3.0-or-later

// Accessible inline copy buttons for alert metadata chips, facts, and event
// table cells. Uses `<Button>` with an external polite live region so
// icon-only controls announce copy outcomes cleanly to screen readers while
// staying reachable by keyboard and touch.

import { useCallback, useEffect, useRef, useState, type MouseEvent } from 'react';
import { AlertCircle, Check, Copy } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useCopyStatus, type CopyStatus } from '@/hooks/use-copy-status';
import { copyText } from '@/lib/clipboard';
import { cn } from '@/lib/utils';

export interface CopyInlineButtonProps {
  /** Exact text written to the clipboard on activation. */
  value: string;
  /** Human-readable subject name used to disambiguate `aria-label` (e.g. "Alert ID", "Src IP"). */
  label: string;
  /** Keep visible at rest instead of revealing on container hover/focus. */
  alwaysVisible?: boolean;
  /** Optional Tailwind group reveal classes when `alwaysVisible` is false. */
  revealClassName?: string;
  /** Prevent click from bubbling to an interactive parent row. Defaults to true. */
  stopPropagation?: boolean;
  className?: string;
  'data-testid'?: string;
}

export function CopyInlineButton({
  value,
  label,
  alwaysVisible = false,
  revealClassName = 'group-hover:opacity-100 group-focus-within:opacity-100',
  stopPropagation = true,
  className,
  'data-testid': testId,
}: CopyInlineButtonProps) {
  const { status, copy } = useCopyStatus(value);
  const [repeatTick, setRepeatTick] = useState(0);

  if (!value) return null;

  const handleClick = (event: MouseEvent<HTMLButtonElement>) => {
    if (stopPropagation) event.stopPropagation();
    setRepeatTick((n) => n + 1);
    void copy();
  };

  // Append an alternating NBSP so VoiceOver re-announces consecutive copies.
  const announceSuffix = repeatTick % 2 === 1 ? '\u00A0' : '';
  const liveMessage =
    status === 'copied'
      ? `${label} copied${announceSuffix}`
      : status === 'failed'
        ? `Failed to copy ${label}${announceSuffix}`
        : '';

  const titleText =
    status === 'copied'
      ? `Copied ${label}`
      : status === 'failed'
        ? `Copy failed`
        : `Copy ${label}`;

  return (
    <span className="inline-flex shrink-0 items-center">
      <Button
        type="button"
        variant="ghost"
        size="icon-xs"
        onClick={handleClick}
        aria-label={`Copy ${label}`}
        title={titleText}
        data-copied={status === 'copied' ? '' : undefined}
        data-failed={status === 'failed' ? '' : undefined}
        data-testid={testId}
        className={cn(
          'min-h-6 min-w-6 h-6 w-6 rounded-sm text-muted-foreground hover:text-foreground transition-opacity focus-visible:opacity-100',
          !alwaysVisible &&
            status === 'idle' &&
            cn('opacity-0 [@media(hover:none)]:opacity-100', revealClassName),
          status !== 'idle' && 'opacity-100',
          status === 'copied' && 'text-success hover:text-success',
          status === 'failed' && 'text-destructive hover:text-destructive',
          className,
        )}
      >
        {status === 'copied' ? (
          <Check className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        ) : status === 'failed' ? (
          <AlertCircle className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        ) : (
          <Copy className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        )}
      </Button>
      <span className="sr-only" role="status" aria-live="polite">
        {liveMessage}
      </span>
    </span>
  );
}

export interface CopyTextActionButtonProps {
  /** Static text to copy (optional when `getValue` is provided for lazy serialization). */
  value?: string;
  /** Lazy value producer invoked only on click (avoids eager JSON serialization on render). */
  getValue?: () => string;
  /** Visible idle label (e.g. "Copy all events (JSON)"). */
  label: string;
  copiedLabel?: string;
  variant?: 'outline' | 'ghost' | 'secondary';
  size?: 'xs' | 'compact' | 'sm';
  className?: string;
  'data-testid'?: string;
}

export function CopyTextActionButton({
  value,
  getValue,
  label,
  copiedLabel = 'Copied',
  variant = 'outline',
  size = 'xs',
  className,
  'data-testid': testId,
}: CopyTextActionButtonProps) {
  const [status, setStatus] = useState<CopyStatus>('idle');
  const [repeatTick, setRepeatTick] = useState(0);
  const timerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, []);

  const triggerCopy = useCallback(async () => {
    let text = '';
    try {
      text = getValue ? getValue() : (value ?? '');
    } catch {
      text = '';
    }
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    const ok = text ? await copyText(text) : false;
    if (!mountedRef.current) return;
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    setStatus(ok ? 'copied' : 'failed');
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      if (mountedRef.current) setStatus('idle');
    }, 1500);
  }, [getValue, value]);

  if (!getValue && !value) return null;

  const handleClick = (event: MouseEvent<HTMLButtonElement>) => {
    event.stopPropagation();
    setRepeatTick((n) => n + 1);
    void triggerCopy();
  };

  const announceSuffix = repeatTick % 2 === 1 ? '\u00A0' : '';
  const liveMessage =
    status === 'copied'
      ? `${copiedLabel}${announceSuffix}`
      : status === 'failed'
        ? `Copy failed${announceSuffix}`
        : '';

  return (
    <span className="inline-flex shrink-0 items-center">
      <Button
        type="button"
        variant={variant}
        size={size}
        onClick={handleClick}
        data-copied={status === 'copied' ? '' : undefined}
        data-failed={status === 'failed' ? '' : undefined}
        data-testid={testId}
        className={cn(
          status === 'copied' && 'border-success/40 text-success hover:text-success',
          status === 'failed' && 'border-destructive/40 text-destructive hover:text-destructive',
          className,
        )}
      >
        {status === 'copied' ? (
          <Check className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        ) : status === 'failed' ? (
          <AlertCircle className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        ) : (
          <Copy className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        )}
        <span>{status === 'copied' ? copiedLabel : status === 'failed' ? 'Copy failed' : label}</span>
      </Button>
      <span className="sr-only" role="status" aria-live="polite">
        {liveMessage}
      </span>
    </span>
  );
}
