// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * QueryBlock: an nPL query with its first few result rows, a Copy button and
 * an "Open in search" link (NAN-6263). Builds on the shared CodeBlock.
 *
 * It shows only what the caller passes. Callers must not pass a query, count
 * or field from a source the viewer cannot see.
 */

import * as React from 'react';
import { Check, Copy } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { CodeBlock } from '@/components/ui/code-block';
import { useCopyStatus } from '@/hooks/use-copy-status';
import { cn } from '@/lib/utils';

export interface QueryBlockRow {
  left: string;
  right: string;
}

export interface QueryBlockProps extends Omit<React.HTMLAttributes<HTMLDivElement>, 'title'> {
  query: string;
  /** What the query is for, above the code. */
  title?: React.ReactNode;
  /** First few result rows. */
  rows?: QueryBlockRow[];
  /** In-app Search link that runs this query. */
  href?: string | null;
  /** Name for the scrollable code region. */
  queryLabel?: string;
  /** Test id for the "Open in search" link. */
  linkTestId?: string;
}

export function QueryBlock({
  query,
  title,
  rows = [],
  href,
  queryLabel = 'Query',
  linkTestId,
  className,
  ...props
}: QueryBlockProps) {
  const { status, copy } = useCopyStatus(query);
  return (
    <div
      data-slot="query-block"
      className={cn('min-w-0 overflow-hidden rounded-md border border-border bg-card', className)}
      {...props}
    >
      {title && (
        <div className="break-words px-2.5 pt-2 text-[12.5px] leading-[1.45] text-foreground">{title}</div>
      )}
      {/* A long query scrolls, so the region takes focus for keyboard users. */}
      <div
        role="region"
        aria-label={queryLabel}
        tabIndex={0}
        className="max-h-56 overflow-auto focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring"
      >
        <CodeBlock
          code={query}
          language="npl"
          borderless
          maxHeightClassName="max-h-none"
          preClassName="m-0 break-normal text-[12px] leading-[19px] [overflow-wrap:anywhere]"
        />
      </div>
      {rows.length > 0 && (
        <ul className="m-0 list-none border-t border-border px-2.5 py-2 font-mono text-[11.5px] text-muted-foreground">
          {rows.map((row, i) => (
            <li key={i} className="flex items-baseline justify-between gap-4 py-0.5">
              <span className="min-w-0 truncate" title={row.left}>
                {row.left}
              </span>
              <span className="max-w-[60%] shrink-0 truncate tabular-nums text-foreground/90" title={row.right}>
                {row.right}
              </span>
            </li>
          ))}
        </ul>
      )}
      <div className="flex items-center gap-2 border-t border-border px-2.5 py-1">
        {href && (
          <Button asChild variant="link" size="inline" className="text-[12px] font-medium">
            <Link to={href} data-testid={linkTestId}>
              Open in search
            </Link>
          </Button>
        )}
        <Button
          type="button"
          variant="ghost"
          size="xs"
          onClick={() => void copy()}
          className={cn(
            'ml-auto text-muted-foreground hover:text-foreground',
            status === 'failed' && 'text-destructive',
          )}
        >
          {status === 'copied' ? (
            <Check aria-hidden="true" className="h-3 w-3" strokeWidth={1.5} />
          ) : (
            <Copy aria-hidden="true" className="h-3 w-3" strokeWidth={1.5} />
          )}
          {status === 'copied' ? 'Copied' : status === 'failed' ? 'Copy failed' : 'Copy query'}
        </Button>
        <span className="sr-only" role="status" aria-live="polite">
          {status === 'copied' ? 'Query copied' : status === 'failed' ? 'Copy failed' : ''}
        </span>
      </div>
    </div>
  );
}
