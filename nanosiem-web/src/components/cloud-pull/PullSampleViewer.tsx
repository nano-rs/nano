// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo, useState } from 'react';
import { Check, ChevronLeft, ChevronRight, Copy, WrapText } from 'lucide-react';

import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { copyText } from '@/lib/clipboard';

interface FormattedSample {
  text: string;
  isJson: boolean;
  lineCount: number;
  bytes: number;
}

function formatSample(raw: string, pretty: boolean): FormattedSample {
  const bytes = new TextEncoder().encode(raw).length;
  let isJson = false;
  let text = raw;
  const trimmed = raw.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      isJson = true;
      if (pretty) {
        text = JSON.stringify(parsed, null, 2);
      }
    } catch {
      isJson = false;
    }
  }
  const lineCount = text.split('\n').length;
  return { text, isJson, lineCount, bytes };
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

/**
 * Scrollable, single-event sample inspector for Cloud Pull non-destructive
 * test peeks. Replaces cramped `line-clamp` blocks with full vertical +
 * horizontal scrolling, Pretty JSON formatting, soft-wrap toggle, and
 * sample-by-sample navigation.
 */
export function PullSampleViewer({
  samples,
  maxHeightClass = 'max-h-72',
  className,
}: {
  samples: readonly string[];
  maxHeightClass?: string;
  className?: string;
}) {
  const [index, setIndex] = useState(0);
  const [pretty, setPretty] = useState(true);
  const [wrap, setWrap] = useState(false);
  const [copied, setCopied] = useState(false);

  const safeIndex = samples.length > 0 ? Math.min(index, samples.length - 1) : 0;
  const currentRaw = samples[safeIndex] ?? '';

  const formatted = useMemo(
    () => formatSample(currentRaw, pretty),
    [currentRaw, pretty],
  );

  // Default plain-text/syslog lines to wrapped unless user explicitly toggles,
  // while keeping structured JSON cleanly horizontally scrollable.
  const effectiveWrap = wrap || !formatted.isJson;

  const handleCopy = async () => {
    const ok = await copyText(formatted.text);
    setCopied(ok);
    if (ok) setTimeout(() => setCopied(false), 1500);
  };

  if (samples.length === 0) return null;

  return (
    <div
      data-testid="pull-sample-viewer"
      className={cn(
        'rounded-md border border-border overflow-hidden',
        className,
      )}
    >
      {/* Toolbar: event switcher + Pretty/Raw + Wrap + Copy */}
      <div className="flex items-center justify-between gap-2 px-2.5 py-1.5 border-b border-border flex-wrap">
        <div className="flex items-center gap-1 min-w-0">
          {samples.length > 1 ? (
            <>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-6 w-6 p-0"
                disabled={safeIndex <= 0}
                onClick={() => setIndex((i) => Math.max(0, i - 1))}
                aria-label="Previous sample"
                data-testid="sample-prev"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </Button>
              <div className="flex items-center gap-0.5 overflow-x-auto">
                {samples.map((_, i) => (
                  <button
                    key={i}
                    type="button"
                    onClick={() => setIndex(i)}
                    aria-label={`Sample ${i + 1}`}
                    aria-current={i === safeIndex ? 'true' : undefined}
                    data-testid={`sample-tab-${i + 1}`}
                    className={cn(
                      'h-5 min-w-[20px] px-1.5 rounded font-mono text-[11px] tabular-nums transition-colors',
                      i === safeIndex
                        ? 'bg-muted text-foreground font-medium'
                        : 'text-muted-foreground hover:text-foreground hover:bg-muted',
                    )}
                  >
                    {i + 1}
                  </button>
                ))}
              </div>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-6 w-6 p-0"
                disabled={safeIndex >= samples.length - 1}
                onClick={() => setIndex((i) => Math.min(samples.length - 1, i + 1))}
                aria-label="Next sample"
                data-testid="sample-next"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </Button>
            </>
          ) : (
            <span className="font-mono text-[11px] text-muted-foreground px-1">
              Sample 1 of 1
            </span>
          )}
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {formatted.isJson && (
            <div className="inline-flex items-center gap-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setPretty(true)}
                data-testid="sample-format-pretty"
                className={cn(
                  'h-6 px-1.5 rounded-sm transition-colors',
                  pretty
                    ? 'bg-muted text-foreground font-medium'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                Pretty
              </button>
              <button
                type="button"
                onClick={() => setPretty(false)}
                data-testid="sample-format-raw"
                className={cn(
                  'h-6 px-1.5 rounded-sm transition-colors',
                  !pretty
                    ? 'bg-muted text-foreground font-medium'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                Raw
              </button>
            </div>
          )}
          {formatted.isJson && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setWrap((w) => !w)}
              aria-pressed={wrap}
              title={wrap ? 'Disable line wrap' : 'Wrap long lines'}
              className={cn(
                'h-6 px-1.5 text-[11px] gap-1',
                wrap ? 'text-primary bg-primary/10' : 'text-muted-foreground',
              )}
            >
              <WrapText className="w-3 h-3" />
            </Button>
          )}
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => void handleCopy()}
            className="h-6 px-2 text-[11px] gap-1 text-muted-foreground hover:text-foreground"
            data-testid="sample-copy"
          >
            {copied ? <Check className="w-3 h-3 text-success" /> : <Copy className="w-3 h-3" />}
            {copied ? 'Copied' : 'Copy'}
          </Button>
        </div>
      </div>

      {/* Full scrollable log viewport — zero line-clamp truncation */}
      <div
        tabIndex={0}
        role="region"
        aria-label={`Pulled sample ${safeIndex + 1} of ${samples.length}`}
        className={cn(
          'overflow-auto p-3 focus:outline-none focus-visible:ring-1 focus-visible:ring-primary',
          maxHeightClass,
        )}
        data-testid="pull-sample-viewport"
      >
        <pre
          className={cn(
            'm-0 text-[11px] leading-[1.55] font-mono text-foreground/95 select-text',
            effectiveWrap ? 'whitespace-pre-wrap break-words' : 'whitespace-pre',
          )}
          data-testid="pull-sample-content"
        >
          {formatted.text}
        </pre>
      </div>

      {/* Compact metadata footer */}
      <div className="flex items-center gap-4 px-3 py-1 text-[11px] text-muted-foreground tabular-nums">
        <span>
          Event {safeIndex + 1} / {samples.length}
        </span>
        <span>{formatted.isJson ? 'JSON' : 'Text'}</span>
        <span>
          {formatted.lineCount} line{formatted.lineCount === 1 ? '' : 's'}
        </span>
        <span>{formatBytes(formatted.bytes)}</span>
      </div>
    </div>
  );
}
