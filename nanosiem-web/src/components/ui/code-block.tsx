// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Check, ChevronRight, Copy } from 'lucide-react';
import {
  CODE_TOKEN_STYLES,
  safeFormatJson,
  tokenizeCode,
  type CodeBlockLanguage,
} from '@/lib/code-highlight';
import { copyText } from '@/lib/clipboard';
import { cn } from '@/lib/utils';

export type { CodeBlockLanguage };

function CopyCodeButton({ text, label }: { text: string; label?: string }) {
  const [status, setStatus] = useState<'idle' | 'copied' | 'failed'>('idle');
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const handleCopy = useCallback(async () => {
    if (!text) return;
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    const ok = await copyText(text);
    setStatus(ok ? 'copied' : 'failed');
    timerRef.current = window.setTimeout(() => {
      setStatus('idle');
      timerRef.current = null;
    }, 1500);
  }, [text]);

  const visibleLabel = status === 'copied' ? 'Copied' : status === 'failed' ? 'Failed' : 'Copy';

  return (
    <span className="absolute right-1.5 top-1.5 z-10 inline-flex items-center">
      <button
        type="button"
        onClick={() => void handleCopy()}
        title={label ?? 'Copy to clipboard'}
        data-copied={status === 'copied' ? '' : undefined}
        className={cn(
          'inline-flex h-6 min-w-6 items-center gap-1 rounded border border-border bg-background/95 px-1.5 font-sans text-[10.5px] font-medium text-muted-foreground transition-opacity hover:border-border-2 hover:text-foreground focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring',
          status === 'idle'
            ? 'opacity-0 group-hover/code:opacity-100 group-focus-within/code:opacity-100 [@media(hover:none)]:opacity-100'
            : 'opacity-100',
          status === 'copied' && 'border-success/40 text-success',
          status === 'failed' && 'border-destructive/40 text-destructive',
        )}
      >
        {status === 'copied' ? (
          <Check className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        ) : (
          <Copy className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
        )}
        <span>{visibleLabel}</span>
      </button>
      <span className="sr-only" role="status" aria-live="polite">
        {status === 'copied' ? 'Copied to clipboard' : status === 'failed' ? 'Copy failed' : ''}
      </span>
    </span>
  );
}

export interface CodeBlockProps {
  /** Raw source text to render. Takes precedence over `value`. */
  code?: string;
  /** Optional structured value serialized safely with `JSON.stringify(value, null, 2)`. */
  value?: unknown;
  /** Syntax language. Defaults to `'json'` when `value` is given, else `'text'`. */
  language?: CodeBlockLanguage;
  /** Show a subtle top-right Copy button with 1.5s "Copied" feedback. */
  copyable?: boolean;
  /** Tooltip text for the Copy button. */
  copyLabel?: string;
  /** Tailwind max-height class for the scrollable `<pre>` (default: `max-h-56`). */
  maxHeightClassName?: string;
  /** Optional explicit numeric max-height (px), overriding `maxHeightClassName`. */
  maxHeight?: number;
  /** Render collapsed inside a native `<details>` disclosure. */
  collapsible?: boolean;
  /** Open state when `collapsible` is true (default: false). */
  defaultOpen?: boolean;
  /** Disclosure trigger label when `collapsible` is true. */
  summaryLabel?: string;
  /** Omit outer border and background when inside an already-bordered card. */
  borderless?: boolean;
  /** Soft-wrap long lines (default: true). */
  wrap?: boolean;
  className?: string;
  preClassName?: string;
  'data-testid'?: string;
}

export function CodeBlock({
  code,
  value,
  language,
  copyable = false,
  copyLabel,
  maxHeightClassName = 'max-h-56',
  maxHeight,
  collapsible = false,
  defaultOpen = false,
  summaryLabel,
  borderless = false,
  wrap = true,
  className,
  preClassName,
  'data-testid': testId,
}: CodeBlockProps) {
  const resolvedLanguage: CodeBlockLanguage =
    language ?? (code === undefined && value !== undefined ? 'json' : 'text');

  const text = useMemo(() => {
    if (code !== undefined) return code;
    if (value === undefined) return '';
    if (resolvedLanguage === 'text' && typeof value === 'string') return value;
    return safeFormatJson(value);
  }, [code, value, resolvedLanguage]);

  const tokens = useMemo(
    () => tokenizeCode(text, resolvedLanguage),
    [text, resolvedLanguage],
  );

  const rendered = (
    <div className={cn('group/code relative min-w-0', !collapsible && className)}>
      <pre
        data-testid={collapsible ? undefined : testId}
        style={maxHeight !== undefined ? { maxHeight } : undefined}
        className={cn(
          'overflow-auto font-mono text-[11px] leading-[1.6] text-foreground',
          !borderless && 'rounded-md border border-border bg-muted/25 px-2.5 py-2',
          borderless && 'px-2.5 py-2',
          maxHeight === undefined && maxHeightClassName,
          wrap ? 'whitespace-pre-wrap break-all' : 'whitespace-pre',
          copyable && 'pr-16',
          preClassName,
        )}
      >
        <code>
          {tokens.map((token, idx) =>
            token.kind === 'text' ? (
              token.value
            ) : (
              <span
                key={idx}
                data-syntax-token={token.kind}
                style={CODE_TOKEN_STYLES[token.kind]}
              >
                {token.value}
              </span>
            ),
          )}
        </code>
      </pre>
      {copyable && text.length > 0 && <CopyCodeButton text={text} label={copyLabel} />}
    </div>
  );

  if (!collapsible) return rendered;

  const resolvedLabel = summaryLabel ?? (resolvedLanguage === 'json' ? 'Raw JSON' : 'Code');

  return (
    <details
      data-testid={testId}
      open={defaultOpen ? true : undefined}
      className={cn('group/cb min-w-0', className)}
    >
      <summary className="inline-flex cursor-pointer select-none list-none items-center gap-1 py-0.5 text-[11px] font-medium text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden">
        <ChevronRight
          className="h-3 w-3 shrink-0 transition-transform group-open/cb:rotate-90"
          strokeWidth={1.5}
          aria-hidden="true"
        />
        <span>{resolvedLabel}</span>
      </summary>
      <div className="mt-1.5">{rendered}</div>
    </details>
  );
}
